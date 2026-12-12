package certificates

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"

	"github.com/google/uuid"

	"cms/internal/domain"
	"cms/internal/jobs"
)

// Типы задач, которые выполняет сервис сертификатов.
const (
	JobTypeIssue = "issue"
	JobTypeRenew = "renew"
)

// RegisterJobHandlers регистрирует обработчики очереди для выпуска и продления.
// Обработчики используют тот же код, что и синхронный CLI.
func RegisterJobHandlers(runner *jobs.Runner, service *Service) {
	handler := jobs.HandlerFunc(func(ctx context.Context, job jobs.Job) error {
		return service.ProcessJob(ctx, job)
	})
	runner.Register(JobTypeIssue, handler)
	runner.Register(JobTypeRenew, handler)
}

// ProcessJob выполняет задачу очереди: issue создаёт сертификат, renew —
// новую версию существующего. Плановое продление вне окна обслуживания
// переносится на ближайший старт окна без расхода попытки; ручное продление
// окном не ограничено.
func (s *Service) ProcessJob(ctx context.Context, job jobs.Job) error {
	keyType := keyTypeFromPayload(job.Payload)
	switch job.Type {
	case JobTypeIssue:
		return s.ProcessIssue(ctx, job.CertificateID, keyType)
	case JobTypeRenew:
		if !manualFromPayload(job.Payload) && s.window != nil {
			now := s.now().UTC()
			if !s.window.Contains(now) {
				return &jobs.Deferral{RunAfter: s.window.NextStart(now)}
			}
		}
		return s.ProcessRenew(ctx, job.CertificateID, keyType)
	default:
		return domain.New(domain.KindUnknown, "unknown_job_type", fmt.Sprintf("unsupported job type %q", job.Type))
	}
}

// manualFromPayload сообщает, что продление запущено вручную.
func manualFromPayload(payload json.RawMessage) bool {
	var body struct {
		Manual bool `json:"manual"`
	}
	if err := json.Unmarshal(payload, &body); err != nil {
		return false
	}
	return body.Manual
}

// ReportPermanentFailure открывает алерт renewal_failed после исчерпания
// попыток задачи. Текст причины в уведомление не попадает: он может содержать
// детали ACME и URL.
func (s *Service) ReportPermanentFailure(ctx context.Context, orgID, certificateID uuid.UUID, cause error) {
	if err := s.deps.Repo.ResetRenewalStatus(ctx, certificateID); err != nil {
		s.log.Warn("reset renewal status",
			slog.String("certificate_id", certificateID.String()),
			slog.String("error", err.Error()),
		)
	}
	if s.alerts == nil {
		return
	}
	domainName := ""
	if certificate, err := s.deps.Repo.GetCertificateByID(ctx, certificateID); err == nil {
		domainName = certificate.PrimaryDomain
	} else {
		s.log.Warn("load certificate for renewal_failed alert",
			slog.String("certificate_id", certificateID.String()),
			slog.String("error", err.Error()),
		)
	}
	if err := s.alerts.OpenRenewalFailed(ctx, orgID, certificateID, domainName,
		"Исчерпаны попытки выпуска или продления сертификата"); err != nil {
		s.log.Error("open renewal_failed alert",
			slog.String("certificate_id", certificateID.String()),
			slog.String("error", err.Error()),
		)
	}
	if cause != nil {
		s.log.Warn("job failed permanently",
			slog.String("certificate_id", certificateID.String()),
			slog.String("error", cause.Error()),
		)
	}
}

// resolveAlerts закрывает expiry- и renewal_failed-алерты после успешного
// выпуска новой версии. Ошибки алертов не отменяют выпуск.
func (s *Service) resolveAlerts(ctx context.Context, certificateID uuid.UUID) {
	if s.alerts == nil {
		return
	}
	if err := s.alerts.ResolveExpiry(ctx, certificateID); err != nil {
		s.log.Warn("resolve expiry alerts",
			slog.String("certificate_id", certificateID.String()),
			slog.String("error", err.Error()),
		)
	}
	if err := s.alerts.ResolveRenewalFailed(ctx, certificateID); err != nil {
		s.log.Warn("resolve renewal_failed alert",
			slog.String("certificate_id", certificateID.String()),
			slog.String("error", err.Error()),
		)
	}
}

// scheduleAutoDeploy ставит push-доставку после успешного выпуска или
// продления. Ошибка постановки не отменяет выпуск: сертификат уже сохранён,
// поэтому ошибка только логируется.
func (s *Service) scheduleAutoDeploy(ctx context.Context, orgID, certificateID uuid.UUID) {
	if s.autoDeploy == nil {
		return
	}
	if err := s.autoDeploy.ScheduleAutoDeploy(ctx, orgID, certificateID); err != nil {
		s.log.Warn("schedule auto deploy",
			slog.String("certificate_id", certificateID.String()),
			slog.String("error", err.Error()),
		)
	}
}

// keyTypeFromPayload достаёт key_type из payload задачи. Пустое или
// повреждённое значение означает выбор по умолчанию внутри сервиса.
func keyTypeFromPayload(payload json.RawMessage) string {
	var body struct {
		KeyType string `json:"key_type"`
	}
	if err := json.Unmarshal(payload, &body); err != nil {
		return ""
	}
	return body.KeyType
}
