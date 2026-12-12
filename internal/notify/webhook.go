package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Webhook отправляет JSON POST на HTTPS-эндпоинт. Используется для
// CMS_ALERT_WEBHOOK_URL и CMS_MAX_WEBHOOK_URL; канал MAX отличается только
// именем, формат тела совместим.
type Webhook struct {
	Name     string
	URL      string
	Client   *http.Client
	Attempts int
	// Delay — базовая задержка перед повтором; растёт экспоненциально.
	Delay time.Duration
}

// webhookPayload — тело запроса. URL канала в тело не попадает.
type webhookPayload struct {
	Subject string `json:"subject"`
	Body    string `json:"body"`
	Text    string `json:"text"`
	Source  string `json:"source"`
}

// NewWebhook создаёт канал. Пустой rawURL отключает канал и возвращает nil.
// Разрешён только HTTPS без userinfo: HTTP-эндпоинты отклоняются.
func NewWebhook(name, rawURL string, timeout time.Duration) (*Webhook, error) {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return nil, nil
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return nil, errors.New("notify: webhook URL is invalid")
	}
	if parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil {
		return nil, errors.New("notify: webhook URL must be HTTPS without userinfo")
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	if strings.TrimSpace(name) == "" {
		name = "webhook"
	}
	return &Webhook{
		Name:     name,
		URL:      parsed.String(),
		Client:   &http.Client{Timeout: timeout},
		Attempts: 3,
		Delay:    500 * time.Millisecond,
	}, nil
}

// Send выполняет JSON POST с не более чем Attempts попытками и экспоненциальной
// задержкой. Ошибки не содержат URL и тело ответа.
func (w *Webhook) Send(ctx context.Context, message Message) error {
	if w == nil {
		return nil
	}
	payload, err := json.Marshal(webhookPayload{
		Subject: message.Subject,
		Body:    message.Body,
		Text:    message.Subject + "\n\n" + message.Body,
		Source:  "cms",
	})
	if err != nil {
		return errors.New("webhook: encode payload failed")
	}

	attempts := w.Attempts
	if attempts <= 0 {
		attempts = 1
	}
	var lastErr error
	for attempt := 0; attempt < attempts; attempt++ {
		if attempt > 0 {
			if err := sleepContext(ctx, w.retryDelay(attempt)); err != nil {
				return err
			}
		}

		lastErr = w.post(ctx, payload)
		if lastErr == nil {
			return nil
		}
		if errors.Is(lastErr, errPermanent) || ctx.Err() != nil {
			break
		}
	}
	if lastErr == nil {
		lastErr = errors.New("webhook: delivery failed")
	}
	return lastErr
}

// errPermanent маркирует ответ 4xx, который не имеет смысла повторять.
var errPermanent = errors.New("permanent delivery error")

// post отправляет одну попытку. Ошибка санитизирована: без URL и тела ответа.
func (w *Webhook) post(ctx context.Context, payload []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.URL, bytes.NewReader(payload))
	if err != nil {
		return errors.New("webhook: request failed")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "cms-notifier/1")

	resp, err := w.Client.Do(req)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			return errors.New("webhook: request timed out")
		}
		return errors.New("webhook: request failed")
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}
	if resp.StatusCode >= 400 && resp.StatusCode < 500 {
		return errPermanent
	}
	return errors.New("webhook: endpoint returned an error")
}

// retryDelay возвращает экспоненциальную задержку: base, 2*base, 4*base.
func (w *Webhook) retryDelay(attempt int) time.Duration {
	delay := w.Delay
	if delay <= 0 {
		return 0
	}
	for i := 1; i < attempt; i++ {
		delay *= 2
	}
	return delay
}

// sleepContext ждёт d или отмены контекста.
func sleepContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
