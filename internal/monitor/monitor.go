// Package monitor периодически проверяет сроки сертификатов, открывает
// expiry-алерты по порогам и выставляет статусы expiring/expired. Дополнительно
// он сигнализирует о задачах, чей run_after вышел за окно обслуживания.
package monitor

import (
	"context"
	"fmt"
	"log/slog"
	"math"
	"time"

	"github.com/google/uuid"

	"cms/internal/alerts"
	"cms/internal/metrics"
	"cms/internal/schedule"
	"cms/internal/store"
)

const (
	// defaultInterval — период проверки сроков.
	defaultInterval = time.Hour
	// defaultBatch ограничивает число сертификатов за один прогон.
	defaultBatch int32 = 500
	// defaultExpiringDays — порог статуса expiring.
	defaultExpiringDays = 30
	// statsLimit — сколько строк показывать на дашборде.
	statsLimit int32 = 5
)

// Repository — БД-операции мониторинга.
type Repository interface {
	ListExpiryCandidates(ctx context.Context, limit int32) ([]store.ListExpiryCandidatesRow, error)
	UpdateCertificateStatus(ctx context.Context, id uuid.UUID, status string) error
	ListOverdueQueuedJobs(ctx context.Context, before time.Time, limit int32) ([]store.ListOverdueQueuedJobsRow, error)
	CountCertificatesExpiringWithin(ctx context.Context, days int32) (int64, error)
	CountProbeErrors(ctx context.Context) (int64, error)
	ListNearestExpirations(ctx context.Context, limit int32) ([]store.ListNearestExpirationsRow, error)
}

// Alerter — операции с алертами, необходимые мониторингу.
type Alerter interface {
	OpenExpiry(ctx context.Context, orgID, certificateID uuid.UUID, domain string, days, threshold int) error
	Open(ctx context.Context, event alerts.Event) error
	CountOpen(ctx context.Context) (int64, error)
	ListRecent(ctx context.Context, limit int32) ([]store.ListRecentAlertsRow, error)
}

// Stats — данные для карточек и списков дашборда.
type Stats struct {
	Expiring30   int64
	Expiring7    int64
	ProbeErrors  int64
	OpenAlerts   int64
	Nearest      []store.ListNearestExpirationsRow
	RecentAlerts []store.ListRecentAlertsRow
}

// Deps — зависимости мониторинга.
type Deps struct {
	Repo         Repository
	Alerts       Alerter
	Window       schedule.Window
	Thresholds   []int
	ExpiringDays int
	Interval     time.Duration
	Batch        int32
	Logger       *slog.Logger
	Metrics      *metrics.Metrics
	Now          func() time.Time
}

// Service проверяет сроки сертификатов и состояние окна обслуживания.
type Service struct {
	repo         Repository
	alerts       Alerter
	window       schedule.Window
	thresholds   []int
	expiringDays int
	interval     time.Duration
	batch        int32
	logger       *slog.Logger
	metrics      *metrics.Metrics
	now          func() time.Time
}

// NewService создаёт мониторинг сроков.
func NewService(deps Deps) *Service {
	logger := deps.Logger
	if logger == nil {
		logger = slog.Default()
	}
	interval := deps.Interval
	if interval <= 0 {
		interval = defaultInterval
	}
	batch := deps.Batch
	if batch <= 0 {
		batch = defaultBatch
	}
	expiringDays := deps.ExpiringDays
	if expiringDays <= 0 {
		expiringDays = defaultExpiringDays
	}
	now := deps.Now
	if now == nil {
		now = time.Now
	}
	thresholds := append([]int(nil), deps.Thresholds...)
	return &Service{
		repo:         deps.Repo,
		alerts:       deps.Alerts,
		window:       deps.Window,
		thresholds:   thresholds,
		expiringDays: expiringDays,
		interval:     interval,
		batch:        batch,
		logger:       logger,
		metrics:      deps.Metrics,
		now:          now,
	}
}

// Run выполняет проверку сразу при старте и затем раз в interval.
func (s *Service) Run(ctx context.Context) error {
	if s.repo == nil {
		return fmt.Errorf("monitor: repository is required")
	}
	timer := time.NewTimer(0)
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-timer.C:
		}
		if err := s.RunOnce(ctx); err != nil && ctx.Err() == nil {
			s.logger.Error("expiry monitor run", slog.String("error", err.Error()))
		}
		timer.Reset(s.interval)
	}
}

// RunOnce выполняет один прогон: пороги, статусы, метрики и window_missed.
func (s *Service) RunOnce(ctx context.Context) error {
	now := s.now().UTC()
	certificates, err := s.repo.ListExpiryCandidates(ctx, s.batch)
	if err != nil {
		return fmt.Errorf("list expiry candidates: %w", err)
	}

	for _, certificate := range certificates {
		if !certificate.NotAfter.Valid {
			continue
		}
		days := daysUntil(certificate.NotAfter.Time, now)
		if s.metrics != nil {
			s.metrics.SetCertExpiry(certificate.OrgID.String(), certificate.PrimaryDomain, float64(days))
		}

		if s.alerts != nil {
			for _, threshold := range s.thresholds {
				if days > threshold {
					continue
				}
				if err := s.alerts.OpenExpiry(ctx, certificate.OrgID, certificate.ID,
					certificate.PrimaryDomain, days, threshold); err != nil {
					s.logger.Warn("open expiry alert",
						slog.String("certificate_id", certificate.ID.String()),
						slog.Int("threshold_days", threshold),
						slog.String("error", err.Error()),
					)
				}
			}
		}

		target := expiryStatus(days, s.expiringDays)
		if certificate.Status == target {
			continue
		}
		if err := s.repo.UpdateCertificateStatus(ctx, certificate.ID, target); err != nil {
			s.logger.Warn("update certificate expiry status",
				slog.String("certificate_id", certificate.ID.String()),
				slog.String("status", target),
				slog.String("error", err.Error()),
			)
		}
	}

	s.checkMissedWindows(ctx, now)
	return nil
}

// checkMissedWindows открывает window_missed для задач, чей run_after оказался
// вне окна обслуживания (например, retry с backoff пересёк 04:00).
func (s *Service) checkMissedWindows(ctx context.Context, now time.Time) {
	if s.alerts == nil || s.window.Location() == nil {
		return
	}
	jobs, err := s.repo.ListOverdueQueuedJobs(ctx, now, s.batch)
	if err != nil {
		s.logger.Warn("list overdue jobs", slog.String("error", err.Error()))
		return
	}
	for _, job := range jobs {
		if !job.RunAfter.Valid || s.window.Contains(job.RunAfter.Time) {
			continue
		}
		event := alerts.Event{
			OrgID:         job.OrgID,
			CertificateID: &job.CertificateID,
			Kind:          alerts.KindWindowMissed,
			Severity:      alerts.SeverityWarning,
			DedupKey:      alerts.WindowMissedKey(job.ID),
			Message: fmt.Sprintf("Задача %s должна была выполниться в %s, но вышла за окно обслуживания %s",
				job.ID, job.RunAfter.Time.UTC().Format(time.RFC3339), s.window.String()),
		}
		if err := s.alerts.Open(ctx, event); err != nil {
			s.logger.Warn("open window_missed alert",
				slog.String("job_id", job.ID.String()),
				slog.String("error", err.Error()),
			)
		}
	}
}

// Stats возвращает данные дашборда: счётчики, ближайшие истечения и последние
// алерты.
func (s *Service) Stats(ctx context.Context) (Stats, error) {
	if s.repo == nil {
		return Stats{}, fmt.Errorf("monitor: repository is required")
	}
	stats := Stats{}

	expiring30, err := s.repo.CountCertificatesExpiringWithin(ctx, int32(s.expiringDays)) //nolint:gosec // порог задаётся конфигурацией.
	if err != nil {
		return Stats{}, fmt.Errorf("count expiring certificates: %w", err)
	}
	stats.Expiring30 = expiring30

	expiring7, err := s.repo.CountCertificatesExpiringWithin(ctx, 7)
	if err != nil {
		return Stats{}, fmt.Errorf("count certificates expiring in 7 days: %w", err)
	}
	stats.Expiring7 = expiring7

	probeErrors, err := s.repo.CountProbeErrors(ctx)
	if err != nil {
		return Stats{}, fmt.Errorf("count probe errors: %w", err)
	}
	stats.ProbeErrors = probeErrors

	nearest, err := s.repo.ListNearestExpirations(ctx, statsLimit)
	if err != nil {
		return Stats{}, fmt.Errorf("list nearest expirations: %w", err)
	}
	stats.Nearest = nearest

	if s.alerts != nil {
		open, err := s.alerts.CountOpen(ctx)
		if err != nil {
			return Stats{}, fmt.Errorf("count open alerts: %w", err)
		}
		stats.OpenAlerts = open

		recent, err := s.alerts.ListRecent(ctx, statsLimit)
		if err != nil {
			return Stats{}, fmt.Errorf("list recent alerts: %w", err)
		}
		stats.RecentAlerts = recent
	}
	return stats, nil
}

// daysUntil округляет срок вниз до целых суток.
func daysUntil(notAfter, now time.Time) int {
	return int(math.Floor(notAfter.Sub(now).Hours() / 24))
}

// expiryStatus выбирает статус сертификата по числу дней до истечения.
func expiryStatus(days, expiringDays int) string {
	switch {
	case days < 0:
		return "expired"
	case days <= expiringDays:
		return "expiring"
	default:
		return "active"
	}
}
