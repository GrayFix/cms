package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"time"

	"github.com/google/uuid"

	"cms/internal/domain"
)

const (
	// sessionTokenBytes — размер случайного session-токена.
	sessionTokenBytes = 32
	// csrfTokenBytes — размер случайного CSRF-токена.
	csrfTokenBytes = 32
	// defaultSessionTTL применяется, если сервис создан с неположительным TTL.
	defaultSessionTTL = 12 * time.Hour
	// sessionTouchInterval ограничивает частоту обновления last_seen_at.
	sessionTouchInterval = 5 * time.Minute
)

// Session — серверная сессия пользователя. Сырой токен в ней не хранится: в БД
// лежит только его SHA-256 хеш, а здесь — публичные поля для приложения.
type Session struct {
	ID         uuid.UUID
	UserID     uuid.UUID
	CSRF       string
	ExpiresAt  time.Time
	LastSeenAt time.Time
}

// CreateSessionParams — параметры создания сессии. TokenHash уже вычислен
// сервисом; сырой токен в репозиторий не передаётся.
type CreateSessionParams struct {
	UserID    uuid.UUID
	TokenHash []byte
	CSRF      string
	ExpiresAt time.Time
	IP        string
	UserAgent string
}

// SessionRepository — хранилище серверных сессий.
type SessionRepository interface {
	CreateSession(ctx context.Context, p CreateSessionParams) (Session, error)
	GetSessionByTokenHash(ctx context.Context, hash []byte) (Session, error)
	TouchSession(ctx context.Context, id uuid.UUID) error
	DeleteSession(ctx context.Context, id uuid.UUID) error
}

// SessionService создаёт, проверяет и удаляет серверные сессии.
type SessionService struct {
	repo SessionRepository
	ttl  time.Duration
	now  func() time.Time
}

// NewSessionService создаёт сервис сессий с абсолютным TTL.
func NewSessionService(repo SessionRepository, ttl time.Duration) *SessionService {
	if ttl <= 0 {
		ttl = defaultSessionTTL
	}
	return &SessionService{
		repo: repo,
		ttl:  ttl,
		now:  time.Now,
	}
}

// Create создаёт сессию пользователя и возвращает её сырой токен. Сырой токен
// возвращается вызывающему коду один раз для установки cookie.
func (s *SessionService) Create(ctx context.Context, userID uuid.UUID, ip, ua string) (string, Session, error) {
	raw, err := randomToken(sessionTokenBytes)
	if err != nil {
		return "", Session{}, fmt.Errorf("generate session token: %w", err)
	}
	csrf, err := randomToken(csrfTokenBytes)
	if err != nil {
		return "", Session{}, fmt.Errorf("generate csrf token: %w", err)
	}

	now := s.now().UTC()
	params := CreateSessionParams{
		UserID:    userID,
		TokenHash: hashSessionToken(raw),
		CSRF:      csrf,
		ExpiresAt: now.Add(s.ttl),
		IP:        ip,
		UserAgent: ua,
	}
	sess, err := s.repo.CreateSession(ctx, params)
	if err != nil {
		return "", Session{}, fmt.Errorf("create session: %w", err)
	}
	if sess.CSRF == "" {
		sess.CSRF = csrf
	}
	if sess.ExpiresAt.IsZero() {
		sess.ExpiresAt = params.ExpiresAt
	}
	if sess.LastSeenAt.IsZero() {
		sess.LastSeenAt = now
	}
	return raw, sess, nil
}

// Authenticate проверяет сырой session-токен. Неизвестная, просроченная и
// отключённая сессия дают одну и ту же ошибку domain.ErrUnauthorized.
func (s *SessionService) Authenticate(ctx context.Context, raw string) (Session, error) {
	if raw == "" {
		return Session{}, domain.ErrUnauthorized
	}

	sess, err := s.repo.GetSessionByTokenHash(ctx, hashSessionToken(raw))
	if err != nil {
		return Session{}, domain.ErrUnauthorized
	}

	now := s.now().UTC()
	if !sess.ExpiresAt.After(now) {
		// Просроченную сессию удаляем best-effort: результат аутентификации от
		// этого не зависит.
		_ = s.repo.DeleteSession(ctx, sess.ID)
		return Session{}, domain.ErrUnauthorized
	}

	if sess.LastSeenAt.IsZero() || now.Sub(sess.LastSeenAt) >= sessionTouchInterval {
		// Обновление метаданных не должно ломать запрос.
		_ = s.repo.TouchSession(ctx, sess.ID)
		sess.LastSeenAt = now
	}
	return sess, nil
}

// Destroy удаляет сессию по сырому токену. Повторный вызов для неизвестной
// сессии считается успешным: выход из системы идемпотентен.
func (s *SessionService) Destroy(ctx context.Context, raw string) error {
	if raw == "" {
		return nil
	}
	sess, err := s.repo.GetSessionByTokenHash(ctx, hashSessionToken(raw))
	if err != nil {
		return nil
	}
	if err := s.repo.DeleteSession(ctx, sess.ID); err != nil {
		return fmt.Errorf("delete session: %w", err)
	}
	return nil
}

// hashSessionToken вычисляет SHA-256 сырого session-токена.
func hashSessionToken(raw string) []byte {
	sum := sha256.Sum256([]byte(raw))
	return sum[:]
}

// randomToken возвращает случайный токен в base64url без padding.
func randomToken(size int) (string, error) {
	buf := make([]byte, size)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}
