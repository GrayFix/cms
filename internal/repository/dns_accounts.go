package repository

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"cms/internal/dnsaccounts"
	"cms/internal/domain"
	"cms/internal/store"
)

// uniqueViolation — код PostgreSQL для нарушения уникальности.
const uniqueViolation = "23505"

// DNSAccountRepository — репозиторий учётных записей DNS-провайдеров поверх sqlc.
type DNSAccountRepository struct {
	pool    *pgxpool.Pool
	queries *store.Queries
}

// NewDNSAccountRepository создаёт репозиторий учётных записей.
func NewDNSAccountRepository(pool *pgxpool.Pool) *DNSAccountRepository {
	return &DNSAccountRepository{pool: pool, queries: store.New(pool)}
}

// Create вставляет учётную запись; is_default всегда false, default выставляется отдельно.
func (r *DNSAccountRepository) Create(ctx context.Context, params dnsaccounts.CreateParams) (dnsaccounts.Record, error) {
	record, err := r.queries.CreateDNSAccount(ctx, store.CreateDNSAccountParams{
		OrgID:        params.OrgID,
		ProviderType: params.ProviderType,
		Name:         params.Name,
		Username:     params.Username,
		SecretEnc:    params.SecretEnc,
		DekEnc:       params.DekEnc,
		KekID:        params.KekID,
		IsDefault:    false,
	})
	if err != nil {
		return dnsaccounts.Record{}, dnsAccountError(err, "dns account with this name already exists")
	}
	return recordFromStore(record), nil
}

// List возвращает учётные записи организации.
func (r *DNSAccountRepository) List(ctx context.Context, orgID uuid.UUID) ([]dnsaccounts.Record, error) {
	records, err := r.queries.ListDNSAccounts(ctx, orgID)
	if err != nil {
		return nil, fmt.Errorf("list dns accounts: %w", err)
	}
	out := make([]dnsaccounts.Record, 0, len(records))
	for _, record := range records {
		out = append(out, recordFromStore(record))
	}
	return out, nil
}

// Get возвращает учётную запись организации.
func (r *DNSAccountRepository) Get(ctx context.Context, orgID, id uuid.UUID) (dnsaccounts.Record, error) {
	record, err := r.queries.GetDNSAccount(ctx, store.GetDNSAccountParams{OrgID: orgID, ID: id})
	if err != nil {
		return dnsaccounts.Record{}, dnsAccountError(err, "")
	}
	return recordFromStore(record), nil
}

// Update обновляет учётную запись; is_default сбрасывается и выставляется отдельно.
func (r *DNSAccountRepository) Update(ctx context.Context, params dnsaccounts.UpdateParams) (dnsaccounts.Record, error) {
	record, err := r.queries.UpdateDNSAccount(ctx, store.UpdateDNSAccountParams{
		OrgID:        params.OrgID,
		ID:           params.ID,
		ProviderType: params.ProviderType,
		Name:         params.Name,
		Username:     params.Username,
		SecretEnc:    params.SecretEnc,
		DekEnc:       params.DekEnc,
		KekID:        params.KekID,
		IsDefault:    false,
	})
	if err != nil {
		return dnsaccounts.Record{}, dnsAccountError(err, "dns account with this name already exists")
	}
	return recordFromStore(record), nil
}

// Delete удаляет учётную запись организации.
func (r *DNSAccountRepository) Delete(ctx context.Context, orgID, id uuid.UUID) error {
	deleted, err := r.queries.DeleteDNSAccount(ctx, store.DeleteDNSAccountParams{OrgID: orgID, ID: id})
	if err != nil {
		return fmt.Errorf("delete dns account: %w", err)
	}
	if deleted == 0 {
		return domain.NotFound("dns_account_not_found", "DNS account not found")
	}
	return nil
}

// SetDefault снимает прошлый default и назначает новый в одной транзакции.
func (r *DNSAccountRepository) SetDefault(ctx context.Context, orgID, id uuid.UUID) error {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin dns account transaction: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	q := store.New(tx)
	target, err := q.GetDNSAccount(ctx, store.GetDNSAccountParams{OrgID: orgID, ID: id})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return domain.NotFound("dns_account_not_found", "DNS account not found")
		}
		return fmt.Errorf("get dns account: %w", err)
	}

	if err := q.ClearDefaultDNSAccounts(ctx, store.ClearDefaultDNSAccountsParams{
		OrgID:        orgID,
		ProviderType: target.ProviderType,
		ID:           id,
	}); err != nil {
		return fmt.Errorf("clear default dns accounts: %w", err)
	}

	marked, err := q.MarkDNSAccountDefault(ctx, store.MarkDNSAccountDefaultParams{
		OrgID: orgID,
		ID:    id,
	})
	if err != nil {
		return fmt.Errorf("set default dns account: %w", err)
	}
	if marked == 0 {
		return domain.NotFound("dns_account_not_found", "DNS account not found")
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit dns account transaction: %w", err)
	}
	return nil
}

// GetDefault возвращает default-учётную запись организации.
func (r *DNSAccountRepository) GetDefault(ctx context.Context, orgID uuid.UUID) (dnsaccounts.Record, error) {
	record, err := r.queries.GetDefaultDNSAccount(ctx, orgID)
	if err != nil {
		return dnsaccounts.Record{}, dnsAccountError(err, "")
	}
	return recordFromStore(record), nil
}

// ListDomains возвращает доменные шаблоны организации с привязкой к учётным записям.
func (r *DNSAccountRepository) ListDomains(ctx context.Context, orgID uuid.UUID) ([]dnsaccounts.DomainAssignment, error) {
	domains, err := r.queries.ListDomainsByOrg(ctx, orgID)
	if err != nil {
		return nil, fmt.Errorf("list domains: %w", err)
	}
	out := make([]dnsaccounts.DomainAssignment, 0, len(domains))
	for _, domainRow := range domains {
		assignment := dnsaccounts.DomainAssignment{Pattern: domainRow.Pattern}
		if domainRow.AccountID.Valid {
			id := uuid.UUID(domainRow.AccountID.Bytes)
			assignment.AccountID = &id
		}
		out = append(out, assignment)
	}
	return out, nil
}

// recordFromStore конвертирует строку sqlc в доменную запись.
func recordFromStore(record store.DnsAccount) dnsaccounts.Record {
	return dnsaccounts.Record{
		ID:           record.ID,
		OrgID:        record.OrgID,
		ProviderType: record.ProviderType,
		Name:         record.Name,
		Username:     record.Username,
		SecretEnc:    record.SecretEnc,
		DekEnc:       record.DekEnc,
		KekID:        record.KekID,
		IsDefault:    record.IsDefault,
	}
}

// dnsAccountError переводит ошибки БД в доменные.
func dnsAccountError(err error, conflictMessage string) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.NotFound("dns_account_not_found", "DNS account not found")
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == uniqueViolation {
		if conflictMessage == "" {
			conflictMessage = "dns account conflicts with an existing one"
		}
		return domain.Conflict("dns_account_conflict", conflictMessage)
	}
	return fmt.Errorf("dns account: %w", err)
}
