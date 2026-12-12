package probe

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"cms/internal/domain"
	"cms/internal/store"
)

// PGRepository — реализация RunnerRepository и CRUDRepository поверх
// PostgreSQL/sqlc.
type PGRepository struct {
	queries *store.Queries
}

// NewPGRepository создаёт репозиторий проб.
func NewPGRepository(pool *pgxpool.Pool) *PGRepository {
	return &PGRepository{queries: store.New(pool)}
}

// ClaimDue захватывает due-пробы через FOR UPDATE SKIP LOCKED.
func (r *PGRepository) ClaimDue(ctx context.Context, limit int32) ([]store.ClaimDueProbesRow, error) {
	return r.queries.ClaimDueProbes(ctx, limit)
}

// UpdateResult сохраняет результат проверки.
func (r *PGRepository) UpdateResult(ctx context.Context, result UpdateResult) error {
	return r.queries.UpdateProbeResult(ctx, store.UpdateProbeResultParams{
		ID:                  result.ProbeID,
		LastCheckedAt:       pgtype.Timestamptz{Time: result.CheckedAt.UTC(), Valid: true},
		LastNotAfter:        pgTimestamptz(result.NotAfter),
		LastFingerprint:     result.Fingerprint,
		LastError:           result.LastError,
		LastDowntimeSeconds: result.DowntimeSeconds,
		Status:              &result.Status,
	})
}

// CreateProbe создаёт пробу.
func (r *PGRepository) CreateProbe(ctx context.Context, req CreateRequest) (store.Probe, error) {
	probe, err := r.queries.CreateProbe(ctx, store.CreateProbeParams{
		OrgID:         req.OrgID,
		CertificateID: nullableUUID(req.CertificateID),
		Host:          req.Host,
		Port:          int32(req.Port), //nolint:gosec // порт проверен в диапазоне 1..65535.
		Servername:    stringPtr(req.ServerName),
		IntervalSec:   int32(req.IntervalSec),
	})
	if err != nil {
		return store.Probe{}, fmt.Errorf("create probe: %w", err)
	}
	return probe, nil
}

// GetProbe возвращает пробу организации.
func (r *PGRepository) GetProbe(ctx context.Context, orgID, id uuid.UUID) (store.Probe, error) {
	probe, err := r.queries.GetProbeByIDForOrg(ctx, store.GetProbeByIDForOrgParams{ID: id, OrgID: orgID})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return store.Probe{}, domain.NotFound("probe_not_found", "probe not found")
		}
		return store.Probe{}, fmt.Errorf("get probe: %w", err)
	}
	return probe, nil
}

// ListProbes возвращает пробы организации.
func (r *PGRepository) ListProbes(ctx context.Context, orgID uuid.UUID, teamID *uuid.UUID) ([]store.ListProbesRow, error) {
	probes, err := r.queries.ListProbes(ctx, store.ListProbesParams{
		OrgID:  orgID,
		TeamID: nullableUUID(teamID),
	})
	if err != nil {
		return nil, fmt.Errorf("list probes: %w", err)
	}
	return probes, nil
}

// ListAllProbes возвращает пробы всех организаций для UI.
func (r *PGRepository) ListAllProbes(ctx context.Context, limit int32) ([]store.ListAllProbesRow, error) {
	probes, err := r.queries.ListAllProbes(ctx, limit)
	if err != nil {
		return nil, fmt.Errorf("list all probes: %w", err)
	}
	return probes, nil
}

// DeleteProbe удаляет пробу организации.
func (r *PGRepository) DeleteProbe(ctx context.Context, orgID, id uuid.UUID) (bool, error) {
	deleted, err := r.queries.DeleteProbe(ctx, store.DeleteProbeParams{ID: id, OrgID: orgID})
	if err != nil {
		return false, fmt.Errorf("delete probe: %w", err)
	}
	return deleted > 0, nil
}

// CountProbeErrors возвращает число проб в статусе error.
func (r *PGRepository) CountProbeErrors(ctx context.Context) (int64, error) {
	return r.queries.CountProbeErrors(ctx)
}

// CertificateOrg возвращает организацию сертификата.
func (r *PGRepository) CertificateOrg(ctx context.Context, id uuid.UUID) (uuid.UUID, error) {
	certificate, err := r.queries.GetCertificateByID(ctx, id)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return uuid.Nil, domain.NotFound("certificate_not_found", "certificate not found")
		}
		return uuid.Nil, fmt.Errorf("get certificate: %w", err)
	}
	return certificate.OrgID, nil
}

// nullableUUID конвертирует необязательный UUID в pgtype.UUID.
func nullableUUID(id *uuid.UUID) pgtype.UUID {
	if id == nil {
		return pgtype.UUID{}
	}
	return pgtype.UUID{Bytes: *id, Valid: true}
}

// stringPtr возвращает nil для пустой строки.
func stringPtr(value string) *string {
	if value == "" {
		return nil
	}
	return &value
}
