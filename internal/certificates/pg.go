package certificates

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"cms/internal/domain"
	"cms/internal/store"
)

// lockUnlockTimeout ограничивает снятие advisory lock при отменённом контексте.
const lockUnlockTimeout = 5 * time.Second

// PGRepository — реализация Repository поверх PostgreSQL/sqlc.
type PGRepository struct {
	pool    *pgxpool.Pool
	queries *store.Queries
}

// NewPGRepository создаёт репозиторий сертификатов.
func NewPGRepository(pool *pgxpool.Pool) *PGRepository {
	return &PGRepository{pool: pool, queries: store.New(pool)}
}

// GetOrganization возвращает организацию.
func (r *PGRepository) GetOrganization(ctx context.Context, id uuid.UUID) (store.Organization, error) {
	org, err := r.queries.GetOrganization(ctx, id)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return store.Organization{}, domain.NotFound("organization_not_found", "organization not found")
		}
		return store.Organization{}, fmt.Errorf("get organization: %w", err)
	}
	return org, nil
}

// GetTeam возвращает команду организации.
func (r *PGRepository) GetTeam(ctx context.Context, orgID, teamID uuid.UUID) (store.Team, error) {
	team, err := r.queries.GetTeam(ctx, store.GetTeamParams{ID: teamID, OrgID: orgID})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return store.Team{}, domain.NotFound("team_not_found", "team not found")
		}
		return store.Team{}, fmt.Errorf("get team: %w", err)
	}
	return team, nil
}

// GetIssuer возвращает issuer организации по имени.
func (r *PGRepository) GetIssuer(ctx context.Context, orgID uuid.UUID, name string) (store.Issuer, error) {
	issuer, err := r.queries.GetIssuerByOrgAndName(ctx, store.GetIssuerByOrgAndNameParams{
		OrgID: orgID,
		Name:  name,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return store.Issuer{}, domain.NotFound("issuer_not_found", "issuer not found")
		}
		return store.Issuer{}, fmt.Errorf("get issuer: %w", err)
	}
	return issuer, nil
}

// GetAccount возвращает ACME-аккаунт issuer.
func (r *PGRepository) GetAccount(ctx context.Context, issuerID uuid.UUID) (store.AcmeAccount, error) {
	account, err := r.queries.GetAcmeAccountByIssuer(ctx, issuerID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return store.AcmeAccount{}, domain.NotFound("acme_account_not_found", "ACME account not found")
		}
		return store.AcmeAccount{}, fmt.Errorf("get ACME account: %w", err)
	}
	return account, nil
}

// ListDomains возвращает доменные шаблоны организации.
func (r *PGRepository) ListDomains(ctx context.Context, orgID uuid.UUID) ([]store.Domain, error) {
	domains, err := r.queries.ListDomainsByOrg(ctx, orgID)
	if err != nil {
		return nil, fmt.Errorf("list domains: %w", err)
	}
	return domains, nil
}

// CreateIssuer создаёт issuer.
func (r *PGRepository) CreateIssuer(ctx context.Context, req CreateIssuerRequest) (store.Issuer, error) {
	config := req.Config
	if len(config) == 0 {
		config = []byte("{}")
	}
	issuer, err := r.queries.CreateIssuer(ctx, store.CreateIssuerParams{
		OrgID:     req.OrgID,
		Type:      req.Type,
		Name:      req.Name,
		Config:    config,
		IsDefault: req.IsDefault,
	})
	if err != nil {
		return store.Issuer{}, fmt.Errorf("create issuer: %w", err)
	}
	return issuer, nil
}

// CreateAccount создаёт ACME-аккаунт.
func (r *PGRepository) CreateAccount(ctx context.Context, req CreateAccountRequest) (store.AcmeAccount, error) {
	account, err := r.queries.CreateAcmeAccount(ctx, store.CreateAcmeAccountParams{
		IssuerID:        req.IssuerID,
		Email:           req.Email,
		AccountKeyEnc:   req.AccountKeyEnc,
		RegistrationUrl: stringPtr(req.RegistrationURL),
		KekID:           stringPtr(req.KEKID),
	})
	if err != nil {
		return store.AcmeAccount{}, fmt.Errorf("create ACME account: %w", err)
	}
	return account, nil
}

// AcquireIssueLock берёт session-level advisory lock на (issuer, sorted(domains)).
// Возвращённая функция освобождает соединение и снимает lock.
func (r *PGRepository) AcquireIssueLock(ctx context.Context, issuer string, domains []string) (func(), error) {
	conn, err := r.pool.Acquire(ctx)
	if err != nil {
		return nil, fmt.Errorf("acquire connection: %w", err)
	}

	key := advisoryKey(issuer, domains)
	var locked bool
	if err := conn.QueryRow(ctx, `SELECT pg_try_advisory_lock($1)`, key).Scan(&locked); err != nil {
		conn.Release()
		return nil, fmt.Errorf("acquire advisory lock: %w", err)
	}
	if !locked {
		conn.Release()
		return nil, domain.Conflict("issue_in_progress", "another issuance for the same issuer and domains is in progress")
	}

	return func() {
		unlockCtx, cancel := context.WithTimeout(context.Background(), lockUnlockTimeout)
		defer cancel()
		_, _ = conn.Exec(unlockCtx, `SELECT pg_advisory_unlock($1)`, key)
		conn.Release()
	}, nil
}

// advisoryKey строит стабильный 64-битный ключ блокировки.
func advisoryKey(issuer string, domains []string) int64 {
	payload := issuer + "\x00" + strings.Join(domains, "\x00")
	sum := sha256.Sum256([]byte(payload))
	return int64(binary.BigEndian.Uint64(sum[:8])) //nolint:gosec // advisory lock key is intentionally any 64-bit value.
}

// timestamptz конвертирует время в pgtype.Timestamptz.
func timestamptz(value time.Time) pgtype.Timestamptz {
	return pgtype.Timestamptz{Time: value.UTC(), Valid: true}
}

// stringPtr возвращает nil для пустой строки.
func stringPtr(value string) *string {
	if value == "" {
		return nil
	}
	return &value
}

// actorType задаёт тип актора по умолчанию.
func actorType(value string) string {
	if value == "" {
		return "system"
	}
	return value
}

// actorID задаёт идентификатор актора по умолчанию.
func actorID(value string) string {
	if value == "" {
		return "cms"
	}
	return value
}

// versionDetails сериализует детали события аудита выпуска версии.
func versionDetails(certificateID uuid.UUID, req SaveVersionRequest) string {
	details, err := json.Marshal(map[string]any{
		"certificate_id": certificateID.String(),
		"domains":        req.Domains,
		"key_algorithm":  req.Algorithm,
		"serial":         req.Serial,
	})
	if err != nil {
		return "{}"
	}
	return string(details)
}
