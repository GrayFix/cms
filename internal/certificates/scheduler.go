package certificates

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"strings"
	"time"

	"github.com/google/uuid"

	"cms/internal/acme"
	"cms/internal/domain"
	"cms/internal/metrics"
	"cms/internal/schedule"
	"cms/internal/store"
)

const (
	// renewalJitterSpan — база для jitter ±10%: половина срока продления
	// (30 суток при 90-дневном сертификате). Итоговый разброс — ±3 суток.
	renewalJitterSpan = 30 * 24 * time.Hour
	// schedulerBatchLimit — сколько кандидатов разбирать за один прогон.
	schedulerBatchLimit int32 = 100
	// defaultSchedulerInterval — период планировщика.
	defaultSchedulerInterval = time.Hour
)

// ScheduleRepository — источник кандидатов и приёмник задач продления.
type ScheduleRepository interface {
	// ListDueForRenewal возвращает сертификаты с наступившим сроком продления.
	ListDueForRenewal(ctx context.Context, dueAt, ariNow time.Time, limit int32) ([]store.Certificate, error)
	// CreateRenewJob ставит задачу продления.
	CreateRenewJob(ctx context.Context, req CreateRenewJobRequest) (uuid.UUID, error)
	// CountByStatus возвращает распределение сертификатов по статусам.
	CountByStatus(ctx context.Context) (map[string]int64, error)
	// ListForARICheck возвращает сертификаты со устаревшим ARI.
	ListForARICheck(ctx context.Context, now, staleBefore time.Time, limit int32) ([]ARICandidate, error)
	// UpdateCertificateARI сохраняет окно, предложенное CA.
	UpdateCertificateARI(ctx context.Context, req UpdateCertificateARIRequest) error
	// ClearCertificateARI сбрасывает окно и ставит резервный срок.
	ClearCertificateARI(ctx context.Context, req ClearCertificateARIRequest) error
}

// SchedulerDeps — зависимости планировщика.
type SchedulerDeps struct {
	Repo     ScheduleRepository
	Window   schedule.Window
	Logger   *slog.Logger
	Metrics  *metrics.Metrics
	Interval time.Duration
	Now      func() time.Time
	// ARI запрашивает окно продления у CA. Nil отключает ARI и оставляет
	// резервное правило not_after - lifetime/3.
	ARI acme.ARIProvider
}

// Scheduler раз в час ставит задачи продления сертификатам, у которых наступил
// next_renewal_at. Задачи не выполняются вне окна обслуживания: run_after
// переносится на ближайший старт окна, а воркер дополнительно проверяет окно.
type Scheduler struct {
	repo     ScheduleRepository
	window   schedule.Window
	logger   *slog.Logger
	metrics  *metrics.Metrics
	interval time.Duration
	now      func() time.Time
	ari      acme.ARIProvider
}

// NewScheduler создаёт планировщик продлений.
func NewScheduler(deps SchedulerDeps) *Scheduler {
	logger := deps.Logger
	if logger == nil {
		logger = slog.Default()
	}
	interval := deps.Interval
	if interval <= 0 {
		interval = defaultSchedulerInterval
	}
	now := deps.Now
	if now == nil {
		now = time.Now
	}
	return &Scheduler{
		repo:     deps.Repo,
		window:   deps.Window,
		logger:   logger,
		metrics:  deps.Metrics,
		interval: interval,
		now:      now,
		ari:      deps.ARI,
	}
}

// Run запускает планировщик: первый прогон сразу, затем раз в interval, до
// отмены контекста.
func (s *Scheduler) Run(ctx context.Context) error {
	timer := time.NewTimer(0)
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-timer.C:
		}

		enqueued, err := s.RunOnce(ctx)
		if err != nil && ctx.Err() == nil {
			s.logger.Error("renewal scheduler run", slog.String("error", err.Error()))
		} else if enqueued > 0 {
			s.logger.Info("renewal jobs enqueued", slog.Int("count", enqueued))
		}
		timer.Reset(s.interval)
	}
}

// RunOnce выполняет один прогон и возвращает число поставленных задач.
func (s *Scheduler) RunOnce(ctx context.Context) (int, error) {
	now := s.now().UTC()

	// Сначала обновляем окна ARI, затем ставим задачи: свежее окно может
	// открыться уже сейчас.
	s.checkARI(ctx, now)

	// Берём кандидатов с запасом на максимальный положительный jitter.
	horizon := now.Add(renewalJitterSpan / 10)
	candidates, err := s.repo.ListDueForRenewal(ctx, horizon, now, schedulerBatchLimit)
	if err != nil {
		return 0, fmt.Errorf("list due certificates: %w", err)
	}

	enqueued := 0
	for _, certificate := range candidates {
		offset := renewalJitter(certificate.ID)
		due := certificate.NextRenewalAt.Valid &&
			!certificate.NextRenewalAt.Time.After(now.Add(offset))
		// Окно CA уже открылось, а выбранный случайный срок ещё не наступил:
		// продлеваем в ближайшем окне обслуживания, не дожидаясь next_renewal_at.
		windowOpen := certificate.AriWindowStart.Valid &&
			!certificate.AriWindowStart.Time.After(now)
		if !due && !windowOpen {
			continue
		}

		runAfter := now
		if windowStart := s.window.NextStart(now); windowStart.After(runAfter) {
			runAfter = windowStart
		}

		_, err := s.repo.CreateRenewJob(ctx, CreateRenewJobRequest{
			OrgID:         certificate.OrgID,
			CertificateID: certificate.ID,
			KeyType:       keyTypeOrDefault(certificate.KeyAlgorithm),
			RunAfter:      runAfter,
			Manual:        false,
			MarkRenewing:  true,
		})
		if err != nil {
			if errors.Is(err, domain.ErrConflict) {
				// Активная задача уже есть — это нормальная гонка с воркером.
				continue
			}
			return enqueued, fmt.Errorf("enqueue renewal for %s: %w", certificate.ID, err)
		}
		enqueued++
	}

	s.updateMetrics(ctx)
	return enqueued, nil
}

// checkARI обновляет окна продления у сертификатов, которые не проверялись
// дольше ariCheckInterval. Любая ошибка ARI не прерывает продление: сертификат
// получает резервный срок not_after - lifetime/3.
func (s *Scheduler) checkARI(ctx context.Context, now time.Time) {
	if s.ari == nil {
		return
	}

	candidates, err := s.repo.ListForARICheck(ctx, now, now.Add(-ariCheckInterval), ariBatchLimit)
	if err != nil {
		s.logger.Warn("list certificates for ARI check", slog.String("error", err.Error()))
		return
	}

	var updated, unsupported, failed int
	var firstErr error
	for _, candidate := range candidates {
		if strings.TrimSpace(candidate.CertPEM) == "" {
			continue
		}

		info, err := s.ari.RenewalInfo(ctx, candidate.CertPEM)
		if err != nil {
			fallback := clampRenewalTime(
				fallbackRenewalAt(candidate.NotBefore, candidate.NotAfter),
				now, candidate.NotAfter,
			)
			if repoErr := s.repo.ClearCertificateARI(ctx, ClearCertificateARIRequest{
				CertificateID: candidate.ID,
				CheckedAt:     now,
				NextRenewalAt: fallback,
			}); repoErr != nil {
				s.logger.Error("clear ARI window",
					slog.String("certificate_id", candidate.ID.String()),
					slog.String("error", repoErr.Error()))
				continue
			}
			if errors.Is(err, acme.ErrARINotSupported) {
				unsupported++
				s.incARICheck("unsupported")
			} else {
				failed++
				s.incARICheck("error")
			}
			if firstErr == nil {
				firstErr = err
			}
			continue
		}

		next := renewalInWindow(info.Start, info.End, now, candidate.NotAfter)
		if repoErr := s.repo.UpdateCertificateARI(ctx, UpdateCertificateARIRequest{
			CertificateID: candidate.ID,
			CheckedAt:     now,
			WindowStart:   info.Start,
			WindowEnd:     info.End,
			NextRenewalAt: next,
		}); repoErr != nil {
			s.logger.Error("save ARI window",
				slog.String("certificate_id", candidate.ID.String()),
				slog.String("error", repoErr.Error()))
			continue
		}
		updated++
		s.incARICheck("ok")
	}

	if unsupported+failed > 0 {
		// Один warn на прогон, а не на каждый сертификат: при CA без ARI
		// иначе журнал превращается в шум.
		s.logger.Warn("ARI unavailable, using one-third lifetime fallback",
			slog.Int("unsupported", unsupported),
			slog.Int("errors", failed),
			slog.String("error", errText(firstErr)),
		)
	}
	if updated > 0 {
		s.logger.Debug("ARI windows updated", slog.Int("count", updated))
	}
}

// incARICheck учитывает результат ARI-проверки в
// cms_ari_checks_total{result}. Nil-метрики в CLI/тестах допустимы.
func (s *Scheduler) incARICheck(result string) {
	if s.metrics == nil {
		return
	}
	s.metrics.IncARICheck(result)
}

// errText возвращает текст ошибки или пустую строку.
func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// updateMetrics обновляет cms_certificates_total{status}. Ошибка не ломает
// планировщик: метрика пересчитается на следующем прогоне.
func (s *Scheduler) updateMetrics(ctx context.Context) {
	if s.metrics == nil {
		return
	}
	counts, err := s.repo.CountByStatus(ctx)
	if err != nil {
		s.logger.Warn("count certificates for metrics", slog.String("error", err.Error()))
		return
	}
	s.metrics.SetCertificateCounts(counts)
}

// renewalJitter возвращает детерминированный сдвиг в ±10% от
// renewalJitterSpan: одинаковый id всегда даёт один и тот же сдвиг.
func renewalJitter(id uuid.UUID) time.Duration {
	sum := sha256.Sum256(id[:])
	raw := binary.BigEndian.Uint64(sum[:8])
	// Нормализуем в [-1, 1) и масштабируем в ±10% базового интервала.
	fraction := float64(raw)/float64(math.MaxUint64)*2 - 1
	return time.Duration(fraction * float64(renewalJitterSpan) / 10)
}

// keyTypeOrDefault возвращает сохранённый алгоритм или EC256.
func keyTypeOrDefault(algorithm *string) string {
	if algorithm == nil || *algorithm == "" {
		return "EC256"
	}
	return *algorithm
}
