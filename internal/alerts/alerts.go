// Package alerts открывает и закрывает алерты с дедупликацией по стабильному
// ключу. Открытие алерта идемпотентно: пока алерт открыт, повторный Open не
// создаёт запись и не отправляет второе уведомление.
package alerts

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"cms/internal/domain"
	"cms/internal/metrics"
	"cms/internal/notify"
	"cms/internal/store"
)

// Виды алертов. Значения совпадают с CHECK в alert_events.kind.
const (
	KindExpiry        = "expiry"
	KindRenewalFailed = "renewal_failed"
	KindMismatch      = "mismatch"
	KindProbeError    = "probe_error"
	KindDowntime      = "downtime"
	KindWindowMissed  = "window_missed"
)

// Уровни важности алертов.
const (
	SeverityInfo     = "info"
	SeverityWarning  = "warning"
	SeverityCritical = "critical"
)

// Статусы алертов.
const (
	StatusOpen     = "open"
	StatusResolved = "resolved"
)

// defaultListLimit ограничивает выборку алертов, если limit не задан.
const defaultListLimit int32 = 100

// maxListLimit — верхняя граница limit.
const maxListLimit int32 = 500

// validKinds — допустимые виды алертов.
var validKinds = map[string]struct{}{
	KindExpiry:        {},
	KindRenewalFailed: {},
	KindMismatch:      {},
	KindProbeError:    {},
	KindDowntime:      {},
	KindWindowMissed:  {},
}

// validSeverities — допустимые уровни важности.
var validSeverities = map[string]struct{}{
	SeverityInfo:     {},
	SeverityWarning:  {},
	SeverityCritical: {},
}

// Event — алерт до сохранения.
type Event struct {
	OrgID         uuid.UUID
	CertificateID *uuid.UUID
	ProbeID       *uuid.UUID
	Kind          string
	Severity      string
	ThresholdDays *int
	DedupKey      string
	Message       string
}

// ListFilter — фильтр списка алертов организации.
type ListFilter struct {
	OrgID  uuid.UUID
	Status string
	Kind   string
	Limit  int32
}

// Repository — хранилище алертов, необходимое сервису.
type Repository interface {
	// Create вставляет алерт, если открытого с таким dedup_key ещё нет.
	// Возвращает true, если запись действительно создана.
	Create(ctx context.Context, event Event) (bool, error)
	// Resolve закрывает алерт по dedup_key. Повторный вызов — no-op.
	Resolve(ctx context.Context, dedupKey string) (bool, error)
	// ResolvePrefix закрывает все открытые алерты с префиксом ключа.
	ResolvePrefix(ctx context.Context, prefix string) (int64, error)
	// List возвращает алерты организации по фильтру.
	List(ctx context.Context, filter ListFilter) ([]store.AlertEvent, error)
	// ListAll возвращает алерты всех организаций для UI.
	ListAll(ctx context.Context, status, kind string, limit int32) ([]store.ListAllAlertsRow, error)
	// ListRecent возвращает последние алерты всех организаций для дашборда.
	ListRecent(ctx context.Context, limit int32) ([]store.ListRecentAlertsRow, error)
	// GetByID возвращает алерт организации.
	GetByID(ctx context.Context, orgID, id uuid.UUID) (store.AlertEvent, error)
	// ResolveByID закрывает алерт организации. Возвращает true при изменении.
	ResolveByID(ctx context.Context, orgID, id uuid.UUID) (bool, error)
	// CountOpen возвращает число открытых алертов.
	CountOpen(ctx context.Context) (int64, error)
	// CountOpenByKind возвращает число открытых алертов по видам.
	CountOpenByKind(ctx context.Context) (map[string]int64, error)
}

// Notifier отправляет уведомления об открытии алерта.
type Notifier interface {
	Send(ctx context.Context, m notify.Message) error
}

// Service управляет жизненным циклом алертов.
type Service struct {
	mu       sync.RWMutex
	repo     Repository
	notifier Notifier
	emailTo  []string
	logger   *slog.Logger
	metrics  *metrics.Metrics
}

// NewService создаёт сервис алертов. Nil-notifier допустим: алерты пишутся без
// уведомлений (например, в тестах и при полностью отключённых каналах).
func NewService(repo Repository, notifier Notifier, logger *slog.Logger) *Service {
	if logger == nil {
		logger = slog.Default()
	}
	return &Service{repo: repo, notifier: notifier, logger: logger}
}

// SetMetrics подключает метрики. Nil допустим.
func (s *Service) SetMetrics(m *metrics.Metrics) {
	s.metrics = m
}

// SetEmailTo задаёт получателей e-mail для алертов.
func (s *Service) SetEmailTo(to []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.emailTo = append([]string(nil), to...)
}

// SetNotifier заменяет каналы уведомлений без перезапуска.
func (s *Service) SetNotifier(notifier Notifier) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.notifier = notifier
}

// RefreshMetrics пересчитывает cms_alerts_open{kind} из БД. Вызывается при
// старте, чтобы gauge отражал уже открытые алерты, а не только новые.
func (s *Service) RefreshMetrics(ctx context.Context) {
	s.refreshOpenMetrics(ctx)
}

// Open открывает алерт. Если открытый алерт с тем же dedup_key уже есть,
// вызов ничего не делает и уведомление не отправляется. Ошибка уведомления не
// отменяет алерт: она логируется и учитывается метрикой.
func (s *Service) Open(ctx context.Context, event Event) error {
	if err := normalizeEvent(&event); err != nil {
		return err
	}

	opened, err := s.repo.Create(ctx, event)
	if err != nil {
		return fmt.Errorf("open %s alert: %w", event.Kind, err)
	}
	if !opened {
		return nil
	}

	if event.Kind == KindRenewalFailed && s.metrics != nil {
		s.metrics.IncRenewalFailure(event.OrgID.String())
	}
	s.refreshOpenMetrics(ctx)
	s.notify(ctx, event)
	return nil
}

// Resolve закрывает открытый алерт по dedup_key. Повторный resolve и отсутствие
// алерта — no-op.
func (s *Service) Resolve(ctx context.Context, dedupKey string) error {
	dedupKey = strings.TrimSpace(dedupKey)
	if dedupKey == "" {
		return domain.Validation(domain.FieldError{Field: "dedup_key", Message: "dedup_key must not be empty"})
	}

	resolved, err := s.repo.Resolve(ctx, dedupKey)
	if err != nil {
		return fmt.Errorf("resolve alert: %w", err)
	}
	if resolved {
		s.refreshOpenMetrics(ctx)
	}
	return nil
}

// ResolvePrefix закрывает все открытые алерты с префиксом ключа.
func (s *Service) ResolvePrefix(ctx context.Context, prefix string) error {
	prefix = strings.TrimSpace(prefix)
	if prefix == "" {
		return domain.Validation(domain.FieldError{Field: "prefix", Message: "prefix must not be empty"})
	}
	resolved, err := s.repo.ResolvePrefix(ctx, prefix)
	if err != nil {
		return fmt.Errorf("resolve alerts by prefix: %w", err)
	}
	if resolved > 0 {
		s.refreshOpenMetrics(ctx)
	}
	return nil
}

// OpenForOrg возвращает открытые алерты организации.
func (s *Service) OpenForOrg(ctx context.Context, orgID uuid.UUID) ([]Event, error) {
	alerts, err := s.repo.List(ctx, ListFilter{
		OrgID:  orgID,
		Status: StatusOpen,
		Limit:  maxListLimit,
	})
	if err != nil {
		return nil, fmt.Errorf("list open alerts: %w", err)
	}
	events := make([]Event, 0, len(alerts))
	for _, alert := range alerts {
		events = append(events, eventFromStore(alert))
	}
	return events, nil
}

// List возвращает алерты организации с фильтрами status и kind.
func (s *Service) List(ctx context.Context, filter ListFilter) ([]store.AlertEvent, error) {
	filter.Status = strings.TrimSpace(filter.Status)
	filter.Kind = strings.TrimSpace(filter.Kind)
	if filter.Status != "" && filter.Status != StatusOpen && filter.Status != StatusResolved {
		return nil, domain.Validation(domain.FieldError{
			Field: "status", Message: "status must be open or resolved",
		})
	}
	if filter.Kind != "" {
		if _, ok := validKinds[filter.Kind]; !ok {
			return nil, domain.Validation(domain.FieldError{Field: "kind", Message: "unsupported alert kind"})
		}
	}
	if filter.Limit <= 0 {
		filter.Limit = defaultListLimit
	}
	if filter.Limit > maxListLimit {
		filter.Limit = maxListLimit
	}
	alerts, err := s.repo.List(ctx, filter)
	if err != nil {
		return nil, fmt.Errorf("list alerts: %w", err)
	}
	return alerts, nil
}

// ResolveByID закрывает алерт организации по идентификатору и возвращает его
// актуальное состояние. Повторный resolve уже закрытого алерта — успех.
func (s *Service) ResolveByID(ctx context.Context, orgID, alertID uuid.UUID) (store.AlertEvent, error) {
	alert, err := s.repo.GetByID(ctx, orgID, alertID)
	if err != nil {
		return store.AlertEvent{}, err
	}
	if alert.Status == StatusResolved {
		return alert, nil
	}
	if _, err := s.repo.ResolveByID(ctx, orgID, alertID); err != nil {
		return store.AlertEvent{}, fmt.Errorf("resolve alert: %w", err)
	}
	s.refreshOpenMetrics(ctx)
	return s.repo.GetByID(ctx, orgID, alertID)
}

// CountOpen возвращает число открытых алертов.
func (s *Service) CountOpen(ctx context.Context) (int64, error) {
	count, err := s.repo.CountOpen(ctx)
	if err != nil {
		return 0, fmt.Errorf("count open alerts: %w", err)
	}
	return count, nil
}

// CountOpenByKind возвращает число открытых алертов по видам.
func (s *Service) CountOpenByKind(ctx context.Context) (map[string]int64, error) {
	counts, err := s.repo.CountOpenByKind(ctx)
	if err != nil {
		return nil, fmt.Errorf("count open alerts: %w", err)
	}
	return counts, nil
}

// ListAll возвращает алерты всех организаций для UI. status и kind проверяются
// теми же правилами, что и в List.
func (s *Service) ListAll(ctx context.Context, status, kind string, limit int32) ([]store.ListAllAlertsRow, error) {
	status = strings.TrimSpace(status)
	kind = strings.TrimSpace(kind)
	if status != "" && status != StatusOpen && status != StatusResolved {
		return nil, domain.Validation(domain.FieldError{Field: "status", Message: "status must be open or resolved"})
	}
	if kind != "" {
		if _, ok := validKinds[kind]; !ok {
			return nil, domain.Validation(domain.FieldError{Field: "kind", Message: "unsupported alert kind"})
		}
	}
	if limit <= 0 {
		limit = defaultListLimit
	}
	if limit > maxListLimit {
		limit = maxListLimit
	}
	alerts, err := s.repo.ListAll(ctx, status, kind, limit)
	if err != nil {
		return nil, fmt.Errorf("list all alerts: %w", err)
	}
	return alerts, nil
}

// ListRecent возвращает последние алерты всех организаций для дашборда.
func (s *Service) ListRecent(ctx context.Context, limit int32) ([]store.ListRecentAlertsRow, error) {
	if limit <= 0 {
		limit = 10
	}
	alerts, err := s.repo.ListRecent(ctx, limit)
	if err != nil {
		return nil, fmt.Errorf("list recent alerts: %w", err)
	}
	return alerts, nil
}

// OpenExpiry открывает алерт о приближающемся истечении сертификата.
func (s *Service) OpenExpiry(ctx context.Context, orgID, certificateID uuid.UUID, domain string, days, threshold int) error {
	severity := SeverityWarning
	if threshold <= 3 {
		severity = SeverityCritical
	}
	return s.Open(ctx, Event{
		OrgID:         orgID,
		CertificateID: &certificateID,
		Kind:          KindExpiry,
		Severity:      severity,
		ThresholdDays: &threshold,
		DedupKey:      ExpiryKey(certificateID, threshold),
		Message: fmt.Sprintf("Сертификат %s истекает через %d дн. (порог %d дн.)",
			domain, days, threshold),
	})
}

// ResolveExpiry закрывает все expiry-алерты сертификата (при продлении или
// выпуске новой версии).
func (s *Service) ResolveExpiry(ctx context.Context, certificateID uuid.UUID) error {
	return s.ResolvePrefix(ctx, "expiry:"+certificateID.String()+":")
}

// OpenRenewalFailed открывает алерт о неудачном продлении.
func (s *Service) OpenRenewalFailed(ctx context.Context, orgID, certificateID uuid.UUID, domain, message string) error {
	if strings.TrimSpace(message) == "" {
		message = "Не удалось выпустить или продлить сертификат"
	}
	if domain != "" {
		message = fmt.Sprintf("Сертификат %s: %s", domain, message)
	}
	return s.Open(ctx, Event{
		OrgID:         orgID,
		CertificateID: &certificateID,
		Kind:          KindRenewalFailed,
		Severity:      SeverityCritical,
		DedupKey:      RenewalFailedKey(certificateID),
		Message:       message,
	})
}

// ResolveRenewalFailed закрывает алерт о неудачном продлении.
func (s *Service) ResolveRenewalFailed(ctx context.Context, certificateID uuid.UUID) error {
	return s.Resolve(ctx, RenewalFailedKey(certificateID))
}

// refreshOpenMetrics обновляет cms_alerts_open{kind}. Ошибка БД не влияет на
// основной сценарий: метрика обновится при следующем вызове.
func (s *Service) refreshOpenMetrics(ctx context.Context) {
	if s.metrics == nil {
		return
	}
	counts, err := s.repo.CountOpenByKind(ctx)
	if err != nil {
		s.logger.Warn("count open alerts for metrics", slog.String("error", err.Error()))
		return
	}
	all := make(map[string]int64, len(validKinds))
	for kind := range validKinds {
		all[kind] = 0
	}
	for kind, count := range counts {
		all[kind] = count
	}
	s.metrics.ReplaceOpenAlerts(all)
}

// notify отправляет уведомление и не меняет результат Open при ошибке.
func (s *Service) notify(ctx context.Context, event Event) {
	s.mu.RLock()
	notifier := s.notifier
	emailTo := append([]string(nil), s.emailTo...)
	s.mu.RUnlock()
	if notifier == nil {
		return
	}
	message := notify.Message{
		To:      emailTo,
		Subject: buildSubject(event),
		Body:    buildBody(event),
	}
	if err := notifier.Send(ctx, message); err != nil {
		s.logger.Error("alert notification failed",
			slog.String("kind", event.Kind),
			slog.String("org_id", event.OrgID.String()),
			slog.String("error", err.Error()),
		)
		if s.metrics != nil {
			s.metrics.IncAlertNotifyFailure(event.Kind)
		}
	}
}

// normalizeEvent проверяет и дополняет событие обязательными полями.
func normalizeEvent(event *Event) error {
	if event.OrgID == uuid.Nil {
		return domain.Validation(domain.FieldError{Field: "org_id", Message: "org_id is required"})
	}
	if event.CertificateID == nil && event.ProbeID == nil {
		return domain.Validation(domain.FieldError{
			Field: "certificate_id", Message: "certificate_id or probe_id is required",
		})
	}
	event.Kind = strings.TrimSpace(event.Kind)
	if _, ok := validKinds[event.Kind]; !ok {
		return domain.Validation(domain.FieldError{Field: "kind", Message: "unsupported alert kind"})
	}
	event.DedupKey = strings.TrimSpace(event.DedupKey)
	if event.DedupKey == "" {
		return domain.Validation(domain.FieldError{Field: "dedup_key", Message: "dedup_key is required"})
	}
	if event.Severity == "" {
		event.Severity = SeverityWarning
	}
	if _, ok := validSeverities[event.Severity]; !ok {
		return domain.Validation(domain.FieldError{Field: "severity", Message: "unsupported severity"})
	}
	return nil
}

// buildSubject собирает тему письма/сообщения без URL и секретов.
func buildSubject(event Event) string {
	return fmt.Sprintf("[CMS][%s] %s", event.Severity, event.Kind)
}

// buildBody собирает текст уведомления.
func buildBody(event Event) string {
	var b strings.Builder
	b.WriteString(event.Message)
	b.WriteString("\n\n")
	fmt.Fprintf(&b, "Вид: %s\nВажность: %s\n", event.Kind, event.Severity)
	if event.ThresholdDays != nil {
		fmt.Fprintf(&b, "Порог: %d дн.\n", *event.ThresholdDays)
	}
	fmt.Fprintf(&b, "Организация: %s\n", event.OrgID)
	if event.CertificateID != nil {
		fmt.Fprintf(&b, "Сертификат: %s\n", *event.CertificateID)
	}
	if event.ProbeID != nil {
		fmt.Fprintf(&b, "Проба: %s\n", *event.ProbeID)
	}
	fmt.Fprintf(&b, "Ключ дедупликации: %s\n", event.DedupKey)
	fmt.Fprintf(&b, "Время: %s\n", time.Now().UTC().Format(time.RFC3339))
	return b.String()
}

// eventFromStore конвертирует запись БД в событие.
func eventFromStore(alert store.AlertEvent) Event {
	event := Event{
		OrgID:    alert.OrgID,
		Kind:     alert.Kind,
		Severity: alert.Severity,
		DedupKey: alert.DedupKey,
		Message:  alert.Message,
	}
	if alert.CertificateID.Valid {
		id := uuid.UUID(alert.CertificateID.Bytes)
		event.CertificateID = &id
	}
	if alert.ProbeID.Valid {
		id := uuid.UUID(alert.ProbeID.Bytes)
		event.ProbeID = &id
	}
	if alert.ThresholdDays != nil {
		threshold := int(*alert.ThresholdDays)
		event.ThresholdDays = &threshold
	}
	return event
}

// ExpiryKey возвращает dedup_key алерта об истечении.
func ExpiryKey(certificateID uuid.UUID, thresholdDays int) string {
	return fmt.Sprintf("expiry:%s:%d", certificateID, thresholdDays)
}

// RenewalFailedKey возвращает dedup_key алерта о неудачном продлении.
func RenewalFailedKey(certificateID uuid.UUID) string {
	return "renewal_failed:" + certificateID.String()
}

// MismatchKey возвращает dedup_key алерта о расхождении отпечатка.
func MismatchKey(probeID uuid.UUID) string {
	return "mismatch:" + probeID.String()
}

// ProbeErrorKey возвращает dedup_key алерта об ошибке пробы.
func ProbeErrorKey(probeID uuid.UUID) string {
	return "probe_error:" + probeID.String()
}

// DowntimeKey возвращает dedup_key алерта о downtime.
func DowntimeKey(probeID uuid.UUID) string {
	return "downtime:" + probeID.String()
}

// WindowMissedKey возвращает dedup_key алерта о пропущенном окне.
func WindowMissedKey(jobID uuid.UUID) string {
	return "window_missed:" + jobID.String()
}
