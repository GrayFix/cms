package auth

import (
	"context"
	"crypto/subtle"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"cms/internal/domain"
	"cms/internal/store"
)

// Допустимые scopes персонального токена.
const (
	// ScopeCertRead разрешает чтение сертификатов и метаданных.
	ScopeCertRead = "cert:read"
	// ScopeCertIssue разрешает выпуск и продление сертификатов.
	ScopeCertIssue = "cert:issue"
	// ScopeCertDownload разрешает скачивание приватных ключей.
	ScopeCertDownload = "cert:download"
	// ScopeDeployRun разрешает запуск деплойментов.
	ScopeDeployRun = "deploy:run"
	// ScopeAdmin разрешает административные операции организации.
	ScopeAdmin = "admin"
)

// allowedScopes — множество допустимых scopes.
var allowedScopes = map[string]struct{}{
	ScopeCertRead:     {},
	ScopeCertIssue:    {},
	ScopeCertDownload: {},
	ScopeDeployRun:    {},
	ScopeAdmin:        {},
}

// scopeOrder — порядок scopes в API и UI.
var scopeOrder = []string{
	ScopeCertRead,
	ScopeCertIssue,
	ScopeCertDownload,
	ScopeDeployRun,
	ScopeAdmin,
}

// IsAllowedScope сообщает, входит ли scope в allowlist персонального токена.
// Пустой и неизвестный scope запрещены.
func IsAllowedScope(scope string) bool {
	_, ok := allowedScopes[scope]
	return ok
}

// AllowedScopes возвращает копию allowlist в порядке объявления. Список нужен
// API и UI, чтобы не дублировать перечень допустимых scopes.
func AllowedScopes() []string {
	return slices.Clone(scopeOrder)
}

// touchTimeout ограничивает best-effort обновление last_used_at.
const touchTimeout = 5 * time.Second

// CreateTokenParams — параметры создания персонального токена. Хеш уже
// вычислен сервисом; полный токен в репозиторий не передаётся.
type CreateTokenParams struct {
	OrgID     uuid.UUID
	TeamID    *uuid.UUID
	Name      string
	TokenHash []byte
	Scopes    []string
	ExpiresAt *time.Time
	// PlatformAdmin — временный флаг до RBAC (этап 3).
	PlatformAdmin bool
}

// Repository — хранилище персональных токенов, необходимое сервису.
type Repository interface {
	CreateToken(ctx context.Context, p CreateTokenParams) (store.ApiToken, error)
	GetTokenByHash(ctx context.Context, hash []byte) (store.ApiToken, error)
	RevokeToken(ctx context.Context, orgID, tokenID uuid.UUID) error
	TouchToken(ctx context.Context, tokenID uuid.UUID) error
}

// Service создаёт, проверяет и отзывает персональные токены.
type Service struct {
	repo   Repository
	now    func() time.Time
	logger *slog.Logger
}

// NewService создаёт сервис токенов поверх репозитория.
func NewService(repo Repository) *Service {
	return &Service{
		repo:   repo,
		now:    time.Now,
		logger: slog.Default(),
	}
}

// SetLogger заменяет логгер, которым сервис сообщает об ошибках best-effort
// обновления last_used_at. Вызывается при старте, до обработки запросов.
func (s *Service) SetLogger(logger *slog.Logger) {
	if logger != nil {
		s.logger = logger
	}
}

// Create создаёт персональный токен для организации orgID. Полный токен
// возвращается один раз; в базе сохраняется только его SHA-256 хеш.
// platformAdmin — временный флаг администратора платформы до RBAC (этап 3).
func (s *Service) Create(
	ctx context.Context,
	orgID uuid.UUID,
	teamID *uuid.UUID,
	name string,
	scopes []string,
	expiresAt *time.Time,
	platformAdmin bool,
) (string, store.ApiToken, error) {
	if fields := validateTokenFields(name, scopes); len(fields) > 0 {
		return "", store.ApiToken{}, domain.Validation(fields...)
	}

	raw, hash, err := GenerateToken()
	if err != nil {
		return "", store.ApiToken{}, err
	}

	token, err := s.repo.CreateToken(ctx, CreateTokenParams{
		OrgID:         orgID,
		TeamID:        cloneUUID(teamID),
		Name:          name,
		TokenHash:     hash,
		Scopes:        slices.Clone(scopes),
		ExpiresAt:     cloneTime(expiresAt),
		PlatformAdmin: platformAdmin,
	})
	if err != nil {
		return "", store.ApiToken{}, fmt.Errorf("create token: %w", err)
	}
	return raw, token, nil
}

// Authenticate проверяет полный токен и возвращает principal. Любая причина
// отказа (неизвестный, отозванный, просроченный токен) даёт одну и ту же
// ошибку domain.ErrUnauthorized, чтобы не раскрывать состояние токена.
func (s *Service) Authenticate(ctx context.Context, raw string) (Principal, error) {
	if !strings.HasPrefix(raw, Prefix) || len(raw) != tokenLength {
		return Principal{}, domain.ErrUnauthorized
	}

	hash := HashToken(raw)
	token, err := s.repo.GetTokenByHash(ctx, hash)
	if err != nil {
		return Principal{}, domain.ErrUnauthorized
	}
	// Хеш в базе и вычисленный хеш сравниваются за константное время.
	if subtle.ConstantTimeCompare(token.TokenHash, hash) != 1 {
		return Principal{}, domain.ErrUnauthorized
	}
	if token.RevokedAt.Valid {
		return Principal{}, domain.ErrUnauthorized
	}

	now := s.now().UTC()
	if token.ExpiresAt.Valid && !token.ExpiresAt.Time.After(now) {
		return Principal{}, domain.ErrUnauthorized
	}

	p := Principal{
		TokenID:       token.ID,
		OrgID:         token.OrgID,
		Scopes:        slices.Clone(token.Scopes),
		PlatformAdmin: token.IsPlatformAdmin,
	}
	if token.TeamID.Valid {
		teamID := uuid.UUID(token.TeamID.Bytes)
		p.TeamID = &teamID
		p.TeamIDs = []uuid.UUID{teamID}
	}

	// Обновление last_used_at не должно задерживать и тем более ломать запрос.
	go s.touch(ctx, token.ID)
	return p, nil
}

// Revoke отзывает токен tokenID организации orgID. Токен другой организации
// считается несуществующим.
func (s *Service) Revoke(ctx context.Context, orgID, tokenID uuid.UUID) error {
	if err := s.repo.RevokeToken(ctx, orgID, tokenID); err != nil {
		return fmt.Errorf("revoke token: %w", err)
	}
	return nil
}

// touch обновляет last_used_at в фоне, не используя отмену исходного запроса.
func (s *Service) touch(ctx context.Context, tokenID uuid.UUID) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), touchTimeout)
	defer cancel()

	if err := s.repo.TouchToken(ctx, tokenID); err != nil {
		logger := s.logger
		if logger == nil {
			logger = slog.Default()
		}
		logger.Warn("touch token failed",
			slog.String("token_id", tokenID.String()),
			slog.String("error", err.Error()),
		)
	}
}

// maxTokenNameLength ограничивает имя токена в рунах.
const maxTokenNameLength = 128

// validateTokenFields проверяет имя и scopes создаваемого токена.
func validateTokenFields(name string, scopes []string) []domain.FieldError {
	var fields []domain.FieldError
	if strings.TrimSpace(name) == "" || utf8.RuneCountInString(name) > maxTokenNameLength {
		fields = append(fields, domain.FieldError{
			Field:   "name",
			Message: "name must contain from 1 to 128 characters",
		})
	}
	if len(scopes) == 0 {
		fields = append(fields, domain.FieldError{Field: "scopes", Message: "at least one scope is required"})
	}
	for _, scope := range scopes {
		if _, ok := allowedScopes[scope]; !ok {
			fields = append(fields, domain.FieldError{
				Field:   "scopes",
				Message: fmt.Sprintf("unsupported scope %q", scope),
			})
		}
	}
	return fields
}

// cloneUUID копирует необязательный идентификатор.
func cloneUUID(id *uuid.UUID) *uuid.UUID {
	if id == nil {
		return nil
	}
	clone := *id
	return &clone
}

// cloneTime копирует необязательную временную метку в UTC.
func cloneTime(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	clone := t.UTC()
	return &clone
}
