package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"
)

const (
	// maxMessageLen ограничивает сообщение отчёта.
	maxMessageLen = 1000
	// maxCommandOutput ограничивает диагностический вывод команды.
	maxCommandOutput = 500
)

// bundleResponse — ответ сервера на запрос бандла.
type bundleResponse struct {
	status int
	data   []byte
	etag   string
}

// Agent выполняет один цикл pull-раздачи или работает в режиме watch.
type Agent struct {
	cfg        Config
	logger     *slog.Logger
	client     *http.Client
	now        func() time.Time
	runCommand func(ctx context.Context, name string, args ...string) error
	retryBase  time.Duration
	maxTries   int
}

// New создаёт агент с конфигурацией. Logger может быть nil.
func New(cfg Config, logger *slog.Logger) *Agent {
	if logger == nil {
		logger = slog.Default()
	}
	return &Agent{
		cfg:        cfg,
		logger:     logger,
		client:     &http.Client{Timeout: 60 * time.Second},
		now:        func() time.Time { return time.Now().UTC() },
		runCommand: runExternalCommand,
		retryBase:  2 * time.Second,
		maxTries:   3,
	}
}

// SetHTTPClient подменяет HTTP-клиент (тесты).
func (a *Agent) SetHTTPClient(client *http.Client) {
	if client != nil {
		a.client = client
	}
}

// SetClock подменяет часы (тесты).
func (a *Agent) SetClock(now func() time.Time) {
	if now != nil {
		a.now = now
	}
}

// SetCommandRunner подменяет исполнитель pre/reload-команд (тесты).
func (a *Agent) SetCommandRunner(run func(ctx context.Context, name string, args ...string) error) {
	if run != nil {
		a.runCommand = run
	}
}

// SetRetry задаёт базу экспоненциального backoff и число попыток.
func (a *Agent) SetRetry(base time.Duration, attempts int) {
	if base < 0 {
		base = 0
	}
	if attempts < 1 {
		attempts = 1
	}
	a.retryBase = base
	a.maxTries = attempts
}

// RunOnce выполняет один цикл: бандл, проверка, запись, команды, отчёт.
// 304 от сервера означает, что версия уже применена: без записи и reload.
func (a *Agent) RunOnce(ctx context.Context) error {
	state, err := loadState(a.cfg.StatePath)
	if err != nil {
		return err
	}
	password, err := a.readPassword()
	if err != nil {
		return err
	}

	response, err := a.fetchBundle(ctx, state.Fingerprint, password)
	if err != nil {
		return err
	}
	if response.status == http.StatusNotModified {
		state.LastSuccess = a.now().UTC()
		state.LastError = ""
		if err := saveState(a.cfg.StatePath, state); err != nil {
			return err
		}
		a.logger.Info("deployment is up to date", slog.String("fingerprint", state.Fingerprint))
		return a.report(ctx, "success", state.Fingerprint, "not modified")
	}

	fingerprint := normalizeETag(response.etag)
	bundle, err := decodeBundle(response.data, a.cfg.Format, password, a.cfg.ExpectedDNS, a.now())
	if err != nil {
		return a.fail(ctx, state, fingerprint, err)
	}
	if fingerprint == "" {
		fingerprint = bundle.fingerprint
	}

	restore, err := applyFiles(a.fileSpecs(bundle))
	if err != nil {
		return a.fail(ctx, state, fingerprint, err)
	}

	if err := a.runConfigured(ctx, a.cfg.PreCommand); err != nil {
		restoreErr := restore()
		return a.fail(ctx, state, fingerprint, errors.Join(fmt.Errorf("pre_command: %w", err), restoreErr))
	}
	if err := a.runConfigured(ctx, a.cfg.ReloadCommand); err != nil {
		restoreErr := restore()
		return a.fail(ctx, state, fingerprint, errors.Join(fmt.Errorf("reload_command: %w", err), restoreErr))
	}

	state.Fingerprint = fingerprint
	state.LastSuccess = a.now().UTC()
	state.LastError = ""
	if err := saveState(a.cfg.StatePath, state); err != nil {
		return err
	}

	a.logger.Info("certificate applied", slog.String("fingerprint", fingerprint))
	return a.report(ctx, "success", fingerprint, "applied")
}

// RunWatch выполняет цикл сразу и затем с интервалом до отмены контекста.
func (a *Agent) RunWatch(ctx context.Context) error {
	ticker := time.NewTicker(a.cfg.interval())
	defer ticker.Stop()

	for {
		if err := a.RunOnce(ctx); err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return nil
			}
			a.logger.Error("deployment cycle failed", slog.String("error", err.Error()))
		}

		select {
		case <-ctx.Done():
			a.logger.Info("agent stopped")
			return nil
		case <-ticker.C:
		}
	}
}

// fileSpecs строит список файлов для записи.
func (a *Agent) fileSpecs(bundle verifiedBundle) []fileSpec {
	switch bundle.format {
	case FormatPEM:
		specs := []fileSpec{
			{path: a.cfg.CertPath, data: bundle.certData, mode: 0o644},
		}
		if a.cfg.ChainPath != "" {
			specs = append(specs, fileSpec{path: a.cfg.ChainPath, data: bundle.chainData, mode: 0o644})
		}
		specs = append(specs, fileSpec{path: a.cfg.KeyPath, data: bundle.keyData, mode: 0o600})
		return specs
	default:
		// PFX/JKS содержат ключ, поэтому файл закрыт правами 0600.
		return []fileSpec{{path: a.cfg.CertPath, data: bundle.certData, mode: 0o600}}
	}
}

// readPassword читает пароль PFX/JKS из локального файла.
func (a *Agent) readPassword() (string, error) {
	if a.cfg.PasswordFile == "" {
		return "", nil
	}
	data, err := os.ReadFile(a.cfg.PasswordFile)
	if err != nil {
		return "", fmt.Errorf("read password file: %w", err)
	}
	return strings.TrimRight(string(data), "\r\n"), nil
}

// fetchBundle запрашивает бандл с retry для сетевых и 5xx-ошибок.
func (a *Agent) fetchBundle(ctx context.Context, fingerprint, password string) (bundleResponse, error) {
	payload := map[string]string{"format": a.cfg.Format}
	if password != "" {
		payload["password"] = password
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return bundleResponse{}, fmt.Errorf("encode bundle request: %w", err)
	}
	endpoint := a.cfg.Server + "/api/v1/deployments/" + a.cfg.DeploymentID + "/bundle"

	var lastErr error
	for attempt := 1; attempt <= a.maxTries; attempt++ {
		if attempt > 1 {
			if err := sleepContext(ctx, a.backoff(attempt-1)); err != nil {
				return bundleResponse{}, err
			}
		}

		request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
		if err != nil {
			return bundleResponse{}, fmt.Errorf("create bundle request: %w", err)
		}
		request.Header.Set("Authorization", "Bearer "+a.cfg.Token)
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Accept", "application/zip, application/x-pkcs12, application/x-java-keystore")
		if fingerprint != "" {
			request.Header.Set("If-None-Match", quoteETag(fingerprint))
		}

		response, err := a.client.Do(request)
		if err != nil {
			lastErr = fmt.Errorf("bundle request: %w", err)
			if ctx.Err() != nil {
				return bundleResponse{}, ctx.Err()
			}
			continue
		}
		data, readErr := io.ReadAll(io.LimitReader(response.Body, maxBundleFile+1))
		closeErr := response.Body.Close()

		switch {
		case readErr != nil:
			lastErr = fmt.Errorf("read bundle: %w", readErr)
			continue
		case closeErr != nil:
			lastErr = fmt.Errorf("close bundle response: %w", closeErr)
			continue
		case response.StatusCode == http.StatusNotModified:
			return bundleResponse{status: http.StatusNotModified}, nil
		case response.StatusCode == http.StatusOK:
			if len(data) > maxBundleFile {
				return bundleResponse{}, fmt.Errorf("bundle is too large")
			}
			return bundleResponse{
				status: http.StatusOK,
				data:   data,
				etag:   normalizeETag(response.Header.Get("ETag")),
			}, nil
		case response.StatusCode >= 500 || response.StatusCode == http.StatusTooManyRequests:
			lastErr = fmt.Errorf("bundle request failed: status %d", response.StatusCode)
			continue
		default:
			return bundleResponse{}, fmt.Errorf("bundle request failed: status %d", response.StatusCode)
		}
	}
	return bundleResponse{}, lastErr
}

// report отправляет отчёт о применении с retry.
func (a *Agent) report(ctx context.Context, status, fingerprint, message string) error {
	payload, err := json.Marshal(map[string]string{
		"status":      status,
		"fingerprint": fingerprint,
		"message":     truncateMessage(message),
	})
	if err != nil {
		return fmt.Errorf("encode report: %w", err)
	}
	endpoint := a.cfg.Server + "/api/v1/deployments/" + a.cfg.DeploymentID + "/report"

	var lastErr error
	for attempt := 1; attempt <= a.maxTries; attempt++ {
		if attempt > 1 {
			if err := sleepContext(ctx, a.backoff(attempt-1)); err != nil {
				return err
			}
		}

		request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
		if err != nil {
			return fmt.Errorf("create report request: %w", err)
		}
		request.Header.Set("Authorization", "Bearer "+a.cfg.Token)
		request.Header.Set("Content-Type", "application/json")

		response, err := a.client.Do(request)
		if err != nil {
			lastErr = fmt.Errorf("report request: %w", err)
			if ctx.Err() != nil {
				return ctx.Err()
			}
			continue
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
		_ = response.Body.Close()
		if response.StatusCode >= 200 && response.StatusCode < 300 {
			return nil
		}
		lastErr = fmt.Errorf("report failed: status %d", response.StatusCode)
		if response.StatusCode < 500 && response.StatusCode != http.StatusTooManyRequests {
			return lastErr
		}
	}
	return lastErr
}

// fail сохраняет ошибку, откатывает файлы (вызывающий) и отправляет failed.
func (a *Agent) fail(ctx context.Context, state State, fingerprint string, cause error) error {
	message := truncateMessage(cause.Error())
	state.LastError = message
	if err := saveState(a.cfg.StatePath, state); err != nil {
		return errors.Join(cause, err)
	}
	if fingerprint == "" {
		fingerprint = state.Fingerprint
	}
	if err := a.report(ctx, "failed", fingerprint, message); err != nil {
		return errors.Join(cause, fmt.Errorf("report failed: %w", err))
	}
	return cause
}

// runConfigured выполняет локальную команду из конфигурации без shell.
func (a *Agent) runConfigured(ctx context.Context, command []string) error {
	if len(command) == 0 {
		return nil
	}
	if strings.TrimSpace(command[0]) == "" {
		return fmt.Errorf("command name is empty")
	}
	return a.runCommand(ctx, command[0], command[1:]...)
}

// backoff возвращает задержку перед попыткой.
func (a *Agent) backoff(attempt int) time.Duration {
	if a.retryBase <= 0 {
		return 0
	}
	delay := a.retryBase
	for i := 1; i < attempt; i++ {
		delay *= 2
	}
	return delay
}

// runExternalCommand выполняет команду без интерполяции строк.
func runExternalCommand(ctx context.Context, name string, args ...string) error {
	command := exec.CommandContext(ctx, name, args...)
	output, err := command.CombinedOutput()
	if err == nil {
		return nil
	}
	message := strings.TrimSpace(string(output))
	if len(message) > maxCommandOutput {
		message = message[:maxCommandOutput]
	}
	if message == "" {
		return fmt.Errorf("%s: %w", name, err)
	}
	return fmt.Errorf("%s: %w: %s", name, err, message)
}

// sleepContext ждёт delay или отмены контекста.
func sleepContext(ctx context.Context, delay time.Duration) error {
	if delay <= 0 {
		return nil
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// truncateMessage ограничивает сообщение отчёта.
func truncateMessage(message string) string {
	message = strings.TrimSpace(message)
	if len(message) <= maxMessageLen {
		return message
	}
	return message[:maxMessageLen]
}

// normalizeETag убирает кавычки и weak-префикс.
func normalizeETag(etag string) string {
	etag = strings.TrimSpace(etag)
	etag = strings.TrimPrefix(etag, "W/")
	return strings.Trim(etag, `"`)
}

// quoteETag оборачивает отпечаток в сильный ETag.
func quoteETag(fingerprint string) string {
	return `"` + fingerprint + `"`
}
