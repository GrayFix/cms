package repository

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"cms/internal/auth"
	"cms/internal/domain"
	"cms/internal/store"
)

// TokenRepository — репозиторий персональных токенов. Токен всегда принадлежит
// организации: чтение и отзыв выполняются только с её org_id.
type TokenRepository struct {
	queries *store.Queries
}

// NewTokenRepository создаёт репозиторий персональных токенов.
func NewTokenRepository(pool *pgxpool.Pool) *TokenRepository {
	return &TokenRepository{queries: store.New(pool)}
}

// CreateToken сохраняет хеш токена и возвращает созданную запись.
func (r *TokenRepository) CreateToken(ctx context.Context, p auth.CreateTokenParams) (store.ApiToken, error) {
	token, err := r.queries.CreateToken(ctx, store.CreateTokenParams{
		OrgID:           p.OrgID,
		TeamID:          pgUUID(p.TeamID),
		Name:            p.Name,
		TokenHash:       p.TokenHash,
		Scopes:          p.Scopes,
		ExpiresAt:       pgTimestamptz(p.ExpiresAt),
		IsPlatformAdmin: p.PlatformAdmin,
	})
	if err != nil {
		return store.ApiToken{}, fmt.Errorf("create token: %w", err)
	}
	return token, nil
}

// GetTokenByHash возвращает токен по SHA-256 хешу. Неизвестный хеш считается
// отсутствующим ресурсом.
func (r *TokenRepository) GetTokenByHash(ctx context.Context, hash []byte) (store.ApiToken, error) {
	token, err := r.queries.GetTokenByHash(ctx, hash)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return store.ApiToken{}, domain.NotFound("token_not_found", "token not found")
		}
		return store.ApiToken{}, fmt.Errorf("get token by hash: %w", err)
	}
	return token, nil
}

// ListTokens возвращает токены организации orgID. Выборка не содержит
// token_hash и is_platform_admin, поэтому секреты не попадают в DTO списка.
func (r *TokenRepository) ListTokens(ctx context.Context, orgID uuid.UUID) ([]store.ListTokensByOrgRow, error) {
	rows, err := r.queries.ListTokensByOrg(ctx, orgID)
	if err != nil {
		return nil, fmt.Errorf("list tokens: %w", err)
	}
	return rows, nil
}

// RevokeToken отзывает токен tokenID организации orgID. Токен другой
// организации не отзывается и считается несуществующим.
func (r *TokenRepository) RevokeToken(ctx context.Context, orgID, tokenID uuid.UUID) error {
	affected, err := r.queries.RevokeToken(ctx, store.RevokeTokenParams{
		ID:    tokenID,
		OrgID: orgID,
	})
	if err != nil {
		return fmt.Errorf("revoke token: %w", err)
	}
	if affected == 0 {
		return domain.NotFound("token_not_found", "token not found")
	}
	return nil
}

// TouchToken обновляет время последнего использования токена.
func (r *TokenRepository) TouchToken(ctx context.Context, tokenID uuid.UUID) error {
	if err := r.queries.TouchToken(ctx, tokenID); err != nil {
		return fmt.Errorf("touch token: %w", err)
	}
	return nil
}

// pgUUID конвертирует необязательный UUID в pgtype.UUID.
func pgUUID(id *uuid.UUID) pgtype.UUID {
	if id == nil {
		return pgtype.UUID{}
	}
	return pgtype.UUID{Bytes: *id, Valid: true}
}

// pgTimestamptz конвертирует необязательное время в pgtype.Timestamptz в UTC.
func pgTimestamptz(t *time.Time) pgtype.Timestamptz {
	if t == nil {
		return pgtype.Timestamptz{}
	}
	return pgtype.Timestamptz{Time: t.UTC(), Valid: true}
}
