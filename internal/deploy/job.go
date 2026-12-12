package deploy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"github.com/google/uuid"

	"cms/internal/domain"
	"cms/internal/jobs"
)

// JobTypeDeploy — тип задачи очереди для push-доставки сертификата.
const JobTypeDeploy = "deploy"

// DeployJobPayload — payload задачи deploy: какой deployment и для какого
// сертификата доставлять. Manual отличает ручной запуск от автоматического:
// только автоматический ограничен окном обслуживания.
type DeployJobPayload struct {
	DeploymentID  uuid.UUID `json:"deployment_id"`
	CertificateID uuid.UUID `json:"certificate_id"`
	Manual        bool      `json:"manual,omitempty"`
}

// ParseDeployPayload разбирает payload задачи deploy.
func ParseDeployPayload(raw []byte) (DeployJobPayload, error) {
	var payload DeployJobPayload
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &payload); err != nil {
			return DeployJobPayload{}, domain.Validation(domain.FieldError{
				Field:   "payload",
				Message: "deploy payload must be a JSON object",
			})
		}
	}
	if payload.DeploymentID == uuid.Nil {
		return DeployJobPayload{}, domain.Validation(domain.FieldError{
			Field:   "deployment_id",
			Message: "deployment_id is required",
		})
	}
	return payload, nil
}

// RegisterJobHandlers регистрирует обработчик deploy в очереди задач.
func RegisterJobHandlers(runner *jobs.Runner, service *Service) {
	if runner == nil || service == nil {
		return
	}
	runner.Register(JobTypeDeploy, jobs.HandlerFunc(func(ctx context.Context, job jobs.Job) error {
		return service.ProcessDeployJob(ctx, job)
	}))
}

// ProcessDeployJob доставляет сертификат на цель: загружает текущую версию,
// расшифровывает секрет только перед Deliver, вызывает target и записывает
// запуск с обновлением last_*. Возвращённая ошибка не содержит секретов.
func (s *Service) ProcessDeployJob(ctx context.Context, job jobs.Job) error {
	payload, err := ParseDeployPayload(job.Payload)
	if err != nil {
		return err
	}

	item, err := s.repo.Get(ctx, job.OrgID, payload.DeploymentID)
	if err != nil {
		return err
	}
	if payload.CertificateID != uuid.Nil && payload.CertificateID != item.CertificateID {
		return domain.Conflict("deployment_certificate_mismatch",
			"deployment does not belong to the certificate")
	}
	if item.TargetType == TargetPull {
		return domain.Conflict("deployment_not_push",
			"deployment is delivered by the agent, a job is not required")
	}
	if !item.Enabled {
		return domain.Conflict("deployment_disabled", "deployment is disabled")
	}

	// Автоматическая доставка выполняется только в окне обслуживания; ручная
	// запускается вне окна. Deferral не расходует попытку.
	if !payload.Manual && s.window != nil {
		now := s.now().UTC()
		if !s.window.Contains(now) {
			return &jobs.Deferral{RunAfter: s.window.NextStart(now)}
		}
	}
	if s.certs == nil {
		return errors.New("deploy: certificate source is not configured")
	}

	// Материалы сертификата: ключ расшифровывается внутри certificates и живёт
	// только в памяти воркера.
	material, err := s.certs.Download(ctx, item.OrgID, item.CertificateID)
	if err != nil {
		return fmt.Errorf("load certificate: %w", err)
	}

	config, err := Config(item.Config)
	if err != nil {
		return err
	}

	// Секрет цели расшифровывается непосредственно перед доставкой.
	secret, err := s.decryptSecret(ctx, item.OrgID, item.ID)
	if err != nil {
		return err
	}
	target, err := s.registry.Target(item.TargetType, config, secret)
	if err != nil {
		return err
	}

	bundle := Bundle{
		CertPEM:     material.CertPEM,
		ChainPEM:    material.ChainPEM,
		KeyPEM:      material.KeyPEM,
		Fingerprint: item.CertificateFingerprint,
	}
	if deliverErr := target.Deliver(ctx, bundle); deliverErr != nil {
		message := sanitizeError(deliverErr, secret)
		s.finishRun(ctx, item, RunFailed, message)
		// Ошибка возвращается в очередь очищенной: она попадёт в last_error и
		// в лог воркера, где секретов быть не должно.
		return errors.New(message)
	}

	s.finishRun(ctx, item, RunSuccess, "")
	return nil
}

// finishRun пишет запуск в историю, обновляет last_*, метрику и аудит.
func (s *Service) finishRun(ctx context.Context, item Deployment, status, message string) {
	var lastError *string
	if status == RunFailed {
		if message == "" {
			message = "deployment failed"
		}
		lastError = &message
	}

	if _, err := s.repo.RecordRun(ctx, RecordRunParams{
		OrgID:        item.OrgID,
		DeploymentID: item.ID,
		Status:       status,
		Fingerprint:  item.CertificateFingerprint,
		Message:      message,
		LastError:    lastError,
	}); err != nil {
		s.logger.Error("record deployment run",
			slog.String("deployment_id", item.ID.String()),
			slog.String("error", err.Error()),
		)
	}

	if s.metrics != nil {
		s.metrics.IncDeploy(item.TargetType, status)
	}
	if status == RunSuccess {
		s.writeAudit(ctx, "deployment.succeeded", item, map[string]any{
			"fingerprint": item.CertificateFingerprint,
		})
		return
	}
	s.writeAudit(ctx, "deployment.failed", item, map[string]any{
		"error": message,
	})
}

// ReportPermanentFailure фиксирует окончательную неудачу deploy после
// исчерпания попыток: аудит и запись в лог. История попыток уже записана
// воркером.
func (s *Service) ReportPermanentFailure(ctx context.Context, job jobs.Job, cause error) {
	payload, err := ParseDeployPayload(job.Payload)
	if err != nil {
		s.logger.Warn("deploy job failed permanently without valid payload",
			slog.String("job_id", job.ID.String()),
			slog.String("error", err.Error()),
		)
		return
	}
	item, err := s.repo.GetAny(ctx, payload.DeploymentID)
	if err != nil {
		s.logger.Warn("deploy job failed permanently without deployment",
			slog.String("job_id", job.ID.String()),
			slog.String("deployment_id", payload.DeploymentID.String()),
			slog.String("error", err.Error()),
		)
		return
	}

	message := "deployment failed after all attempts"
	if cause != nil {
		message = truncateMessage(cause.Error())
	}
	s.writeAudit(ctx, "deployment.failed", item, map[string]any{
		"error":     message,
		"attempts":  int(job.Attempt),
		"permanent": true,
	})
	s.logger.Error("deployment failed permanently",
		slog.String("deployment_id", item.ID.String()),
		slog.String("target_type", item.TargetType),
		slog.Int("attempts", int(job.Attempt)),
	)
}

// sanitizeError готовит текст ошибки для истории, аудита и очереди: значения
// секрета заменяются на ***, длина ограничивается.
func sanitizeError(err error, secret []byte) string {
	if err == nil {
		return ""
	}
	message := err.Error()
	for _, value := range secretValues(secret) {
		message = strings.ReplaceAll(message, value, "***")
	}
	return truncateMessage(message)
}

// secretValues возвращает строковые значения секрета длиной от 4 символов:
// короткие значения заменять бессмысленно, они встречаются в обычном тексте.
func secretValues(secret []byte) []string {
	if len(secret) == 0 {
		return nil
	}
	var fields map[string]any
	if err := json.Unmarshal(secret, &fields); err != nil {
		return nil
	}
	values := make([]string, 0, len(fields))
	for _, value := range fields {
		if text, ok := value.(string); ok && len(text) >= 4 {
			values = append(values, text)
		}
	}
	return values
}

// truncateMessage обрезает текст до предела колонки message.
func truncateMessage(message string) string {
	if len(message) <= maxMessageLen {
		return message
	}
	return message[:maxMessageLen]
}
