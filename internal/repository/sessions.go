package repository

import (
	"context"
	"errors"
	"fmt"
	"net/netip"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"cms/internal/auth"
	"cms/internal/domain"
	"cms/internal/store"
)

// SessionRepository — репозиторий серверных сессий.
type SessionRepository struct {
	queries *store.Queries
}

// NewSessionRepository создаёт репозиторий сессий.
func NewSessionRepository(pool *pgxpool.Pool) *SessionRepository {
	return &SessionRepository{queries: store.New(pool)}
}

// CreateSession сохраняет сессию и возвращает её публичные поля.
func (r *SessionRepository) CreateSession(ctx context.Context, p auth.CreateSessionParams) (auth.Session, error) {
	row, err := r.queries.CreateSession(ctx, store.CreateSessionParams{
		UserID:    p.UserID,
		TokenHash: p.TokenHash,
		CsrfToken: p.CSRF,
		ExpiresAt: pgtype.Timestamptz{Time: p.ExpiresAt.UTC(), Valid: true},
		UserAgent: nullableString(p.UserAgent),
	})
	if err != nil {
		return auth.Session{}, fmt.Errorf("create session: %w", err)
	}

	// IP — метаданные сессии: ошибка его записи не должна отменять вход.
	if addr, parseErr := netip.ParseAddr(p.IP); parseErr == nil {
		_ = r.queries.SetSessionIP(ctx, store.SetSessionIPParams{Ip: addr, ID: row.ID})
	}

	return auth.Session{
		ID:         row.ID,
		UserID:     row.UserID,
		CSRF:       row.CsrfToken,
		ExpiresAt:  row.ExpiresAt.Time.UTC(),
		LastSeenAt: row.LastSeenAt.Time.UTC(),
	}, nil
}

// GetSessionByTokenHash возвращает активную сессию по хешу токена. Запрос
// соединяет users, поэтому сессия отключённого пользователя не находится.
func (r *SessionRepository) GetSessionByTokenHash(ctx context.Context, hash []byte) (auth.Session, error) {
	row, err := r.queries.GetSessionByTokenHash(ctx, hash)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return auth.Session{}, domain.NotFound("session_not_found", "session not found")
		}
		return auth.Session{}, fmt.Errorf("get session: %w", err)
	}
	return auth.Session{
		ID:         row.ID,
		UserID:     row.UserID,
		CSRF:       row.CsrfToken,
		ExpiresAt:  row.ExpiresAt.Time.UTC(),
		LastSeenAt: row.LastSeenAt.Time.UTC(),
	}, nil
}

// TouchSession обновляет last_seen_at сессии.
func (r *SessionRepository) TouchSession(ctx context.Context, id uuid.UUID) error {
	if err := r.queries.TouchSession(ctx, id); err != nil {
		return fmt.Errorf("touch session: %w", err)
	}
	return nil
}

// DeleteSession удаляет сессию по идентификатору.
func (r *SessionRepository) DeleteSession(ctx context.Context, id uuid.UUID) error {
	if err := r.queries.DeleteSession(ctx, id); err != nil {
		return fmt.Errorf("delete session: %w", err)
	}
	return nil
}

// DeleteExpiredSessions удаляет все сессии с истёкшим сроком.
func (r *SessionRepository) DeleteExpiredSessions(ctx context.Context) error {
	if err := r.queries.DeleteExpiredSessions(ctx); err != nil {
		return fmt.Errorf("delete expired sessions: %w", err)
	}
	return nil
}

// nullableString возвращает nil для пустой строки, чтобы в БД писался NULL.
func nullableString(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}
