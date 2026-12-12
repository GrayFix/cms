package audit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"strings"
	"sync"
	"time"
	"unicode"
)

const (
	// siemQueueSize — буфер асинхронной очереди; при переполнении событие
	// отбрасывается, чтобы не блокировать HTTP-запрос.
	siemQueueSize = 1024
	// siemCloseTimeout — сколько Close ждёт отправки очереди.
	siemCloseTimeout = 6 * time.Second
	// siemDialTimeout — таймаут установки TCP-соединения.
	siemDialTimeout = 5 * time.Second
	// siemWriteTimeout — таймаут одной записи в syslog.
	siemWriteTimeout = 5 * time.Second
	// siemBackoffInitial и siemBackoffMax ограничивают reconnect TCP.
	siemBackoffInitial = time.Second
	siemBackoffMax     = 30 * time.Second
	// siemMsgIDMax — максимальная длина MSGID по RFC 5424.
	siemMsgIDMax = 32
	// siemMaxIDLength — предел для hostname/app-name в заголовке.
	siemMaxIDLength = 255

	// Уровни серьёзности syslog.
	severityInfo    = 6
	severityWarning = 4
	severityError   = 3
)

// SIEMConfig — параметры выгрузки аудита в syslog (RFC 5424, JSON-тело).
type SIEMConfig struct {
	Enabled  bool
	Network  string // tcp | udp
	Addr     string // host:514
	Facility int    // local0 = 16
	AppName  string
	Hostname string
}

// SIEMDroppedCounter учитывает события, не попавшие в syslog. Реализуется
// metrics.Metrics; интерфейс объявлен здесь, у потребителя.
type SIEMDroppedCounter interface {
	IncSIEMDropped()
}

// SIEMWriter асинхронно отправляет события аудита в syslog. Write никогда не
// блокирует вызывающего: при переполнении очереди событие отбрасывается и
// учитывается в cms_siem_dropped_total.
type SIEMWriter struct {
	cfg    SIEMConfig
	logger *slog.Logger
	pid    int
	now    func() time.Time
	dial   func(network, addr string) (net.Conn, error)

	queue chan []byte
	done  chan struct{}

	mu      sync.RWMutex
	closed  bool
	metrics SIEMDroppedCounter

	// beforeWrite — тестовый хук: вызывается перед первой отправкой.
	beforeWrite func()

	// Поля соединения меняет только goroutine run.
	conn        net.Conn
	backoff     time.Duration
	nextAttempt time.Time
	lastUDPLog  time.Time
}

// NewSIEMWriter создаёт writer и запускает goroutine отправки. Для UDP
// соединение открывается сразу; для TCP — лениво, с backoff.
func NewSIEMWriter(cfg SIEMConfig, logger *slog.Logger) (*SIEMWriter, error) {
	if logger == nil {
		logger = slog.Default()
	}
	cfg.Network = strings.ToLower(strings.TrimSpace(cfg.Network))
	if cfg.Network == "" {
		cfg.Network = "tcp"
	}
	if cfg.Network != "tcp" && cfg.Network != "udp" {
		return nil, fmt.Errorf("audit: unsupported SIEM network %q", cfg.Network)
	}
	cfg.Addr = strings.TrimSpace(cfg.Addr)
	if cfg.Addr == "" {
		return nil, errors.New("audit: SIEM address is empty")
	}
	if cfg.Facility < 0 || cfg.Facility > 23 {
		return nil, fmt.Errorf("audit: SIEM facility must be between 0 and 23")
	}
	if cfg.AppName == "" {
		cfg.AppName = "cms"
	}
	if cfg.Hostname == "" {
		if hostname, err := os.Hostname(); err == nil {
			cfg.Hostname = hostname
		}
	}
	if cfg.Hostname == "" {
		cfg.Hostname = "cms"
	}

	writer := &SIEMWriter{
		cfg:    cfg,
		logger: logger,
		pid:    os.Getpid(),
		now:    time.Now,
		dial: func(network, addr string) (net.Conn, error) {
			return net.DialTimeout(network, addr, siemDialTimeout)
		},
		queue: make(chan []byte, siemQueueSize),
		done:  make(chan struct{}),
	}
	if cfg.Network == "udp" {
		conn, err := writer.dial("udp", cfg.Addr)
		if err != nil {
			return nil, fmt.Errorf("audit: connect SIEM: %w", err)
		}
		writer.conn = conn
	}
	go writer.run()
	return writer, nil
}

// SetMetrics подключает счётчик потерь. Вызывается до начала работы.
func (w *SIEMWriter) SetMetrics(metrics SIEMDroppedCounter) {
	w.metrics = metrics
}

// Write ставит событие в очередь. Метод не блокируется: при полной очереди
// событие отбрасывается и учитывается метрикой.
func (w *SIEMWriter) Write(_ context.Context, e Event) error {
	payload, err := w.format(e)
	if err != nil {
		return err
	}

	w.mu.RLock()
	defer w.mu.RUnlock()
	if w.closed {
		w.drop(e.Action)
		return nil
	}
	select {
	case w.queue <- payload:
		return nil
	default:
		w.drop(e.Action)
		return nil
	}
}

// Close прекращает приём событий и ждёт опустошения очереди с таймаутом.
func (w *SIEMWriter) Close() error {
	w.mu.Lock()
	if !w.closed {
		w.closed = true
		close(w.queue)
	}
	w.mu.Unlock()

	select {
	case <-w.done:
		return nil
	case <-time.After(siemCloseTimeout):
		return errors.New("audit: SIEM close timed out")
	}
}

// run отправляет очередь последовательно и закрывает соединение.
func (w *SIEMWriter) run() {
	defer close(w.done)
	for payload := range w.queue {
		w.send(payload)
	}
	w.closeConn()
}

// send отправляет одно сообщение. Для UDP reconnect не выполняется; для TCP
// соединение переустанавливается с backoff.
func (w *SIEMWriter) send(payload []byte) {
	if w.beforeWrite != nil {
		w.beforeWrite()
	}
	if w.cfg.Network == "udp" {
		if w.conn == nil {
			w.drop("")
			return
		}
		_ = w.conn.SetWriteDeadline(w.now().Add(siemWriteTimeout))
		if _, err := w.conn.Write(payload); err != nil {
			// UDP не переподключается; логируем не чаще раза в минуту, чтобы
			// недоступный коллектор не залил журнал.
			now := w.now()
			if w.lastUDPLog.IsZero() || now.Sub(w.lastUDPLog) >= time.Minute {
				w.logger.Warn("SIEM UDP send failed", slog.String("error", err.Error()))
				w.lastUDPLog = now
			}
		}
		return
	}

	conn, ok := w.tcpConn()
	if !ok {
		return
	}
	_ = conn.SetWriteDeadline(w.now().Add(siemWriteTimeout))
	if _, err := conn.Write(append(payload, '\n')); err != nil {
		w.closeConn()
		w.scheduleReconnect(w.now())
		w.logger.Warn("SIEM TCP send failed",
			slog.String("error", err.Error()),
			slog.Duration("retry_in", w.backoff))
	}
}

// tcpConn возвращает активное соединение или пытается подключиться с backoff.
// Вызывается только из run, поэтому поля conn/backoff не требуют мьютекса.
func (w *SIEMWriter) tcpConn() (net.Conn, bool) {
	if w.conn != nil {
		return w.conn, true
	}
	now := w.now()
	if now.Before(w.nextAttempt) {
		w.drop("")
		return nil, false
	}

	conn, err := w.dial("tcp", w.cfg.Addr)
	if err != nil {
		w.scheduleReconnect(now)
		w.logger.Warn("SIEM reconnect failed",
			slog.String("error", err.Error()),
			slog.Duration("retry_in", w.backoff))
		w.drop("")
		return nil, false
	}

	w.conn = conn
	w.backoff = 0
	w.nextAttempt = time.Time{}
	w.logger.Info("SIEM connected", slog.String("addr", w.cfg.Addr))
	return conn, true
}

// scheduleReconnect увеличивает backoff и откладывает следующую попытку.
func (w *SIEMWriter) scheduleReconnect(now time.Time) {
	if w.backoff == 0 {
		w.backoff = siemBackoffInitial
	} else {
		w.backoff *= 2
		if w.backoff > siemBackoffMax {
			w.backoff = siemBackoffMax
		}
	}
	w.nextAttempt = now.Add(w.backoff)
}

// closeConn закрывает текущее соединение.
func (w *SIEMWriter) closeConn() {
	if w.conn == nil {
		return
	}
	_ = w.conn.Close()
	w.conn = nil
}

// drop учитывает отброшенное событие.
func (w *SIEMWriter) drop(action string) {
	if w.metrics != nil {
		w.metrics.IncSIEMDropped()
	}
	w.logger.Debug("SIEM event dropped", slog.String("action", action))
}

// siemEvent — JSON-тело syslog-сообщения. Секретов здесь нет: details уже
// очищены вызывающим кодом.
type siemEvent struct {
	OrgID        *string         `json:"org_id"`
	ActorType    string          `json:"actor_type"`
	ActorID      string          `json:"actor_id"`
	Action       string          `json:"action"`
	ResourceType string          `json:"resource_type"`
	ResourceID   string          `json:"resource_id"`
	IP           string          `json:"ip"`
	UserAgent    string          `json:"user_agent"`
	Details      json.RawMessage `json:"details"`
	CreatedAt    time.Time       `json:"created_at"`
}

// format собирает сообщение RFC 5424: PRI, версия, timestamp, host, app, pid,
// msgid, STRUCTURED-DATA "-" и JSON-тело.
func (w *SIEMWriter) format(e Event) ([]byte, error) {
	now := w.now().UTC()
	details := e.Details
	if details == nil {
		details = map[string]any{}
	}
	encodedDetails, err := json.Marshal(details)
	if err != nil {
		encodedDetails = []byte("{}")
	}

	var orgID *string
	if e.OrgID != nil {
		value := e.OrgID.String()
		orgID = &value
	}

	payload, err := json.Marshal(siemEvent{
		OrgID:        orgID,
		ActorType:    e.ActorType,
		ActorID:      e.ActorID,
		Action:       e.Action,
		ResourceType: e.ResourceType,
		ResourceID:   e.ResourceID,
		IP:           e.IP,
		UserAgent:    e.UserAgent,
		Details:      encodedDetails,
		CreatedAt:    now,
	})
	if err != nil {
		return nil, fmt.Errorf("audit: marshal SIEM event: %w", err)
	}

	priority := w.cfg.Facility*8 + eventSeverity(e)
	header := fmt.Sprintf("<%d>1 %s %s %s %d %s - ",
		priority,
		now.Format(time.RFC3339Nano),
		sanitizeHeaderField(w.cfg.Hostname, siemMaxIDLength),
		sanitizeHeaderField(w.cfg.AppName, siemMaxIDLength),
		w.pid,
		msgID(e.Action),
	)
	return append([]byte(header), payload...), nil
}

// eventSeverity выбирает syslog severity: по умолчанию info, но
// details.severity может задать warning/error.
func eventSeverity(e Event) int {
	raw, ok := e.Details["severity"].(string)
	if !ok {
		return severityInfo
	}
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "warning", "warn":
		return severityWarning
	case "error", "err", "critical":
		return severityError
	default:
		return severityInfo
	}
}

// msgID формирует MSGID из действия аудита, оставляя только безопасные ASCII
// символы и ограничивая длину 32 байтами.
func msgID(action string) string {
	action = strings.TrimSpace(action)
	if action == "" {
		return "-"
	}
	var builder strings.Builder
	for _, r := range action {
		if r > unicode.MaxASCII || !safeMsgIDRune(r) {
			builder.WriteByte('_')
			continue
		}
		builder.WriteRune(r)
		if builder.Len() >= siemMsgIDMax {
			break
		}
	}
	if builder.Len() == 0 {
		return "-"
	}
	return builder.String()
}

// safeMsgIDRune разрешает в MSGID только буквы, цифры, точку, дефис и подчёркивание.
func safeMsgIDRune(r rune) bool {
	if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' {
		return true
	}
	return r == '.' || r == '-' || r == '_'
}

// sanitizeHeaderField заменяет пробелы и управляющие символы, чтобы заголовок
// RFC 5424 оставался разбираемым.
func sanitizeHeaderField(value string, limit int) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return "-"
	}
	var builder strings.Builder
	for _, r := range value {
		if r > unicode.MaxASCII || !unicode.IsPrint(r) || unicode.IsSpace(r) {
			builder.WriteByte('_')
		} else {
			builder.WriteRune(r)
		}
		if builder.Len() >= limit {
			break
		}
	}
	if builder.Len() == 0 {
		return "-"
	}
	return builder.String()
}

// MultiWriter — composite writer: пишет во все вложенные writer'ы и объединяет
// ошибки. Используется, чтобы audit.Service и middleware писали и в БД, и в SIEM.
type MultiWriter struct {
	writers []Writer
}

// NewMultiWriter создаёт composite writer, пропуская nil.
func NewMultiWriter(writers ...Writer) Writer {
	filtered := make([]Writer, 0, len(writers))
	for _, writer := range writers {
		if writer != nil {
			filtered = append(filtered, writer)
		}
	}
	if len(filtered) == 1 {
		return filtered[0]
	}
	return &MultiWriter{writers: filtered}
}

// Write пишет событие во все writer'ы. Ошибка одного не мешает остальным.
func (m *MultiWriter) Write(ctx context.Context, e Event) error {
	var errs []error
	for _, writer := range m.writers {
		if err := writer.Write(ctx, e); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
