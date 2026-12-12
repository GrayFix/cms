package invitations

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"cms/internal/domain"
	"cms/internal/rbac"
	"cms/internal/store"
)

// Repository — хранилище приглашений поверх sqlc.
type Repository struct {
	pool    *pgxpool.Pool
	queries *store.Queries
}

// NewRepository создаёт репозиторий приглашений.
func NewRepository(pool *pgxpool.Pool) *Repository {
	return &Repository{pool: pool, queries: store.New(pool)}
}

// Organization возвращает организацию приглашения.
func (r *Repository) Organization(ctx context.Context, orgID uuid.UUID) (store.Organization, error) {
	org, err := r.queries.GetOrganization(ctx, orgID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return store.Organization{}, domain.NotFound("organization_not_found", "organization not found")
		}
		return store.Organization{}, fmt.Errorf("get invitation organization: %w", err)
	}
	return org, nil
}

// Team возвращает команду приглашения.
func (r *Repository) Team(ctx context.Context, teamID uuid.UUID) (store.Team, error) {
	team, err := r.queries.GetTeamByID(ctx, teamID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return store.Team{}, domain.NotFound("team_not_found", "team not found")
		}
		return store.Team{}, fmt.Errorf("get invitation team: %w", err)
	}
	return team, nil
}

// Create сохраняет приглашение и возвращает его без сырого токена.
func (r *Repository) Create(ctx context.Context, params CreateParams) (Invitation, error) {
	row, err := r.queries.CreateInvitation(ctx, store.CreateInvitationParams{
		OrgID:     params.OrgID,
		TeamID:    nullableUUID(params.TeamID),
		Email:     params.Email,
		Role:      string(params.Role),
		TokenHash: params.TokenHash,
		InvitedBy: nullableUUID(params.InvitedBy),
		ExpiresAt: pgtype.Timestamptz{Time: params.ExpiresAt, Valid: true},
	})
	if err != nil {
		return Invitation{}, fmt.Errorf("create invitation: %w", err)
	}
	return invitationFromRow(row), nil
}

// GetByID возвращает приглашение организации.
func (r *Repository) GetByID(ctx context.Context, orgID, id uuid.UUID) (Invitation, error) {
	row, err := r.queries.GetInvitationByID(ctx, store.GetInvitationByIDParams{ID: id, OrgID: orgID})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Invitation{}, domain.NotFound("invitation_not_found", "invitation not found")
		}
		return Invitation{}, fmt.Errorf("get invitation: %w", err)
	}
	return invitationFromByID(row), nil
}

// GetByTokenHash возвращает приглашение по хешу токена.
func (r *Repository) GetByTokenHash(ctx context.Context, hash []byte) (Invitation, error) {
	row, err := r.queries.GetInvitationByTokenHash(ctx, hash)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Invitation{}, domain.NotFound("invitation_not_found", "invitation not found")
		}
		return Invitation{}, fmt.Errorf("get invitation by token: %w", err)
	}
	return invitationFromToken(row), nil
}

// ListPending возвращает ожидающие приглашения организации.
func (r *Repository) ListPending(ctx context.Context, orgID uuid.UUID) ([]Invitation, error) {
	rows, err := r.queries.ListPendingInvitations(ctx, orgID)
	if err != nil {
		return nil, fmt.Errorf("list invitations: %w", err)
	}
	out := make([]Invitation, 0, len(rows))
	for _, row := range rows {
		out = append(out, invitationFromPending(row))
	}
	return out, nil
}

// Delete удаляет приглашение; отсутствующее считается не найденным.
func (r *Repository) Delete(ctx context.Context, orgID, id uuid.UUID) error {
	removed, err := r.queries.DeleteInvitation(ctx, store.DeleteInvitationParams{ID: id, OrgID: orgID})
	if err != nil {
		return fmt.Errorf("delete invitation: %w", err)
	}
	if removed == 0 {
		return domain.NotFound("invitation_not_found", "invitation not found")
	}
	return nil
}

// Accept атомарно помечает приглашение принятым и выдаёт членство. Повторное
// принятие возвращает конфликт.
func (r *Repository) Accept(ctx context.Context, invitationID, userID uuid.UUID) (Invitation, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return Invitation{}, fmt.Errorf("begin accept invitation: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	queries := r.queries.WithTx(tx)

	accepted, err := queries.AcceptInvitation(ctx, invitationID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Invitation{}, domain.Conflict("invitation_accepted", "invitation is already accepted or expired")
		}
		return Invitation{}, fmt.Errorf("accept invitation: %w", err)
	}
	if accepted.TeamID.Valid {
		err = queries.UpsertInvitedTeamMember(ctx, store.UpsertInvitedTeamMemberParams{
			TeamID: uuid.UUID(accepted.TeamID.Bytes),
			UserID: userID,
			Role:   accepted.Role,
		})
	} else {
		err = queries.UpsertInvitedOrgMember(ctx, store.UpsertInvitedOrgMemberParams{
			OrgID:  accepted.OrgID,
			UserID: userID,
			Role:   accepted.Role,
		})
	}
	if err != nil {
		return Invitation{}, fmt.Errorf("apply invitation: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return Invitation{}, fmt.Errorf("commit accept invitation: %w", err)
	}
	return invitationFromRow(accepted), nil
}

// invitationFromRow конвертирует строку sqlc.
func invitationFromRow(row store.Invitation) Invitation {
	return Invitation{
		ID:         row.ID,
		OrgID:      row.OrgID,
		TeamID:     uuidPtr(row.TeamID),
		Email:      row.Email,
		Role:       rbac.Role(row.Role),
		InvitedBy:  uuidPtr(row.InvitedBy),
		ExpiresAt:  row.ExpiresAt.Time.UTC(),
		AcceptedAt: timePtr(row.AcceptedAt),
		CreatedAt:  row.CreatedAt.Time.UTC(),
	}
}

// invitationFromByID конвертирует строку с названиями организации и команды.
func invitationFromByID(row store.GetInvitationByIDRow) Invitation {
	return Invitation{
		ID:         row.ID,
		OrgID:      row.OrgID,
		OrgName:    row.OrgName,
		TeamID:     uuidPtr(row.TeamID),
		TeamName:   row.TeamName,
		Email:      row.Email,
		Role:       rbac.Role(row.Role),
		InvitedBy:  uuidPtr(row.InvitedBy),
		ExpiresAt:  row.ExpiresAt.Time.UTC(),
		AcceptedAt: timePtr(row.AcceptedAt),
		CreatedAt:  row.CreatedAt.Time.UTC(),
	}
}

// invitationFromToken конвертирует строку поиска по токену.
func invitationFromToken(row store.GetInvitationByTokenHashRow) Invitation {
	return Invitation{
		ID:         row.ID,
		OrgID:      row.OrgID,
		OrgName:    row.OrgName,
		TeamID:     uuidPtr(row.TeamID),
		TeamName:   row.TeamName,
		Email:      row.Email,
		Role:       rbac.Role(row.Role),
		InvitedBy:  uuidPtr(row.InvitedBy),
		ExpiresAt:  row.ExpiresAt.Time.UTC(),
		AcceptedAt: timePtr(row.AcceptedAt),
		CreatedAt:  row.CreatedAt.Time.UTC(),
	}
}

// invitationFromPending конвертирует строку списка ожидающих.
func invitationFromPending(row store.ListPendingInvitationsRow) Invitation {
	return Invitation{
		ID:         row.ID,
		OrgID:      row.OrgID,
		OrgName:    row.OrgName,
		TeamID:     uuidPtr(row.TeamID),
		TeamName:   row.TeamName,
		Email:      row.Email,
		Role:       rbac.Role(row.Role),
		InvitedBy:  uuidPtr(row.InvitedBy),
		ExpiresAt:  row.ExpiresAt.Time.UTC(),
		AcceptedAt: timePtr(row.AcceptedAt),
		CreatedAt:  row.CreatedAt.Time.UTC(),
	}
}

// nullableUUID превращает необязательный UUID в pgtype.
func nullableUUID(id *uuid.UUID) pgtype.UUID {
	if id == nil {
		return pgtype.UUID{}
	}
	return pgtype.UUID{Bytes: *id, Valid: true}
}

// uuidPtr превращает pgtype.UUID в необязательный UUID.
func uuidPtr(value pgtype.UUID) *uuid.UUID {
	if !value.Valid {
		return nil
	}
	id := uuid.UUID(value.Bytes)
	return &id
}

// timePtr превращает pgtype.Timestamptz в необязательное время.
func timePtr(value pgtype.Timestamptz) *time.Time {
	if !value.Valid {
		return nil
	}
	at := value.Time.UTC()
	return &at
}
