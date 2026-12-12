// Package tokens управляет персональными API-токенами (PAT) организации:
// выдачей, списком и отзывом. Проверки прав, scopes, команды и срока выполняются
// здесь, поэтому API и UI используют одно и то же правило. Пакет не знает про
// HTTP: зависимость от генератора токенов и репозиториев передаётся интерфейсами.
package tokens

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"cms/internal/auth"
	"cms/internal/domain"
	"cms/internal/rbac"
	"cms/internal/store"
)

const (
	// DefaultExpiry — срок действия токена по умолчанию.
	DefaultExpiry = 90 * 24 * time.Hour
	// MaxExpiry — максимальный срок действия токена.
	MaxExpiry = 365 * 24 * time.Hour
	// MaxNameLength — максимальная длина имени токена в рунах.
	MaxNameLength = 128
)

// Статусы токена для UI и API.
const (
	StatusActive  = "active"
	StatusRevoked = "revoked"
	StatusExpired = "expired"
)

// Token — безопасное представление PAT. Хеш токена и флаг platform admin сюда
// не входят и наружу не отдаются.
type Token struct {
	ID         uuid.UUID
	OrgID      uuid.UUID
	TeamID     *uuid.UUID
	Name       string
	Scopes     []string
	ExpiresAt  *time.Time
	LastUsedAt *time.Time
	RevokedAt  *time.Time
	CreatedAt  time.Time
}

// Status возвращает состояние токена на момент now: отозван, истёк или активен.
func (t Token) Status(now time.Time) string {
	switch {
	case t.RevokedAt != nil:
		return StatusRevoked
	case t.ExpiresAt != nil && !t.ExpiresAt.After(now):
		return StatusExpired
	default:
		return StatusActive
	}
}

// CreateRequest — параметры выдачи PAT. OrgID берётся из сессии или PAT, а не
// из тела запроса.
type CreateRequest struct {
	OrgID     uuid.UUID
	TeamID    *uuid.UUID
	Name      string
	Scopes    []string
	ExpiresAt *time.Time
}

// Created — выданный токен и его единственная копия raw-значения. Raw
// возвращается один раз и нигде не сохраняется.
type Created struct {
	Token Token
	Raw   string
}

// Issuer генерирует и отзывает токены; реализуется auth.Service.
type Issuer interface {
	Create(ctx context.Context, orgID uuid.UUID, teamID *uuid.UUID, name string, scopes []string, expiresAt *time.Time, platformAdmin bool) (string, store.ApiToken, error)
	Revoke(ctx context.Context, orgID, tokenID uuid.UUID) error
}

// Repository читает токены организации. Запрос не выбирает token_hash и
// is_platform_admin, поэтому они не могут утечь в DTO.
type Repository interface {
	ListTokens(ctx context.Context, orgID uuid.UUID) ([]store.ListTokensByOrgRow, error)
}

// TeamRepository проверяет, что команда принадлежит организации.
type TeamRepository interface {
	Get(ctx context.Context, orgID, id uuid.UUID) (store.Team, error)
}

// Service — выдача, список и отзыв PAT в границах организации.
type Service struct {
	issuer Issuer
	repo   Repository
	teams  TeamRepository
	now    func() time.Time
}

// NewService собирает сервис поверх генератора токенов и репозиториев.
func NewService(issuer Issuer, repo Repository, teams TeamRepository) *Service {
	return &Service{
		issuer: issuer,
		repo:   repo,
		teams:  teams,
		now:    time.Now,
	}
}

// SetClock подменяет часы; используется в тестах срока действия.
func (s *Service) SetClock(now func() time.Time) {
	if now != nil {
		s.now = now
	}
}

// List возвращает токены организации orgID. Право token.manage проверяется до
// обращения к БД; чужая организация для не-платформенного субъекта даёт 404.
func (s *Service) List(ctx context.Context, actor rbac.Principal, orgID uuid.UUID) ([]Token, error) {
	if err := allowManage(actor, orgID, nil); err != nil {
		return nil, err
	}
	rows, err := s.repo.ListTokens(ctx, orgID)
	if err != nil {
		return nil, fmt.Errorf("list tokens: %w", err)
	}
	out := make([]Token, 0, len(rows))
	for _, row := range rows {
		out = append(out, tokenFromRow(row))
	}
	return out, nil
}

// Create выдаёт новый PAT организации. Перед созданием проверяются право
// token.manage, принадлежность команды организации, allowlist scopes и срок.
// Флаг platform admin через этот путь не выдаётся никогда.
func (s *Service) Create(ctx context.Context, actor rbac.Principal, req CreateRequest) (Created, error) {
	if req.OrgID == uuid.Nil {
		return Created{}, domain.Validation(domain.FieldError{
			Field: "org_id", Message: "organization is required",
		})
	}
	// Право организации проверяется до обращения к команде, чтобы не
	// раскрывать существование чужих команд.
	if err := allowManage(actor, req.OrgID, nil); err != nil {
		return Created{}, err
	}
	// Токен, выданный на команду, не создаёт токен на всю организацию: иначе
	// он вышел бы за границы своей команды.
	if req.TeamID == nil && teamBound(actor) {
		return Created{}, domain.Validation(domain.FieldError{
			Field: "team_id", Message: "team_id is required for a team-bound token",
		})
	}
	if req.TeamID != nil {
		if *req.TeamID == uuid.Nil {
			return Created{}, domain.Validation(domain.FieldError{
				Field: "team_id", Message: "team_id must be a valid UUID",
			})
		}
		team, err := s.teams.Get(ctx, req.OrgID, *req.TeamID)
		if err != nil {
			if errors.Is(err, domain.ErrNotFound) {
				return Created{}, domain.NotFound("team_not_found", "team not found")
			}
			return Created{}, fmt.Errorf("load team: %w", err)
		}
		if team.OrgID != req.OrgID {
			return Created{}, domain.NotFound("team_not_found", "team not found")
		}
		if err := allowManage(actor, req.OrgID, req.TeamID); err != nil {
			return Created{}, err
		}
	}

	name, scopes, expiresAt, fields := normalize(req, s.now().UTC())
	if len(fields) > 0 {
		return Created{}, domain.Validation(fields...)
	}
	// Scope admin даёт все права организации, поэтому выдаётся только
	// platform_admin или токену, у которого он уже есть. Иначе API стал бы
	// способом повышения прав.
	if slices.Contains(scopes, auth.ScopeAdmin) && !canGrantAdmin(actor) {
		return Created{}, domain.Forbidden("admin_scope_forbidden", "admin scope is not allowed")
	}

	raw, created, err := s.issuer.Create(ctx, req.OrgID, cloneUUID(req.TeamID), name, scopes, expiresAt, false)
	if err != nil {
		return Created{}, fmt.Errorf("create token: %w", err)
	}
	return Created{Token: tokenFromStore(created), Raw: raw}, nil
}

// Revoke отзывает токен организации. Повторный вызов идемпотентен: время
// первого отзыва не меняется. Чужой токен считается несуществующим.
func (s *Service) Revoke(ctx context.Context, actor rbac.Principal, orgID, tokenID uuid.UUID) error {
	if tokenID == uuid.Nil {
		return domain.Validation(domain.FieldError{
			Field: "id", Message: "id must be a valid UUID",
		})
	}
	if err := allowManage(actor, orgID, nil); err != nil {
		return err
	}
	if err := s.issuer.Revoke(ctx, orgID, tokenID); err != nil {
		return fmt.Errorf("revoke token: %w", err)
	}
	return nil
}

// teamBound сообщает, ограничен ли субъект командами: у PAT без роли
// организации и без platform admin заполнены TeamIDs.
func teamBound(actor rbac.Principal) bool {
	if actor.IsPlatformAdmin() || len(actor.TeamIDs) == 0 {
		return false
	}
	return !slices.Contains(actor.Roles, rbac.RoleOrgAdmin) &&
		!slices.Contains(actor.Roles, rbac.RoleOrgAuditor)
}

// allowManage проверяет членство в организации и право token.manage. Для
// team-bound PAT команда должна входить в его TeamIDs.
func allowManage(actor rbac.Principal, orgID uuid.UUID, teamID *uuid.UUID) error {
	if orgID == uuid.Nil {
		return domain.Validation(domain.FieldError{
			Field: "org_id", Message: "organization is required",
		})
	}
	if !actor.IsPlatformAdmin() && actor.OrgID != orgID {
		return domain.NotFound("organization_not_found", "organization not found")
	}
	allowed := false
	if teamID != nil {
		allowed = rbac.Allowed(actor, rbac.PermTokenManage, rbac.Resource{OrgID: orgID, TeamID: teamID})
	} else {
		allowed = rbac.AllowedOrg(actor, rbac.PermTokenManage, orgID)
	}
	if !allowed {
		return domain.Forbidden("forbidden", "forbidden")
	}
	return nil
}

// normalize проверяет и нормализует поля запроса. Срок по умолчанию — 90 дней;
// явный срок должен быть в будущем и не дальше 365 дней.
func normalize(req CreateRequest, now time.Time) (string, []string, *time.Time, []domain.FieldError) {
	var fields []domain.FieldError

	name := strings.TrimSpace(req.Name)
	if name == "" || utf8.RuneCountInString(name) > MaxNameLength {
		fields = append(fields, domain.FieldError{
			Field: "name", Message: "name must contain from 1 to 128 characters",
		})
	}

	scopes := make([]string, 0, len(req.Scopes))
	for _, raw := range req.Scopes {
		scope := strings.TrimSpace(raw)
		if !auth.IsAllowedScope(scope) {
			fields = append(fields, domain.FieldError{
				Field: "scopes", Message: fmt.Sprintf("unsupported scope %q", scope),
			})
			continue
		}
		if !slices.Contains(scopes, scope) {
			scopes = append(scopes, scope)
		}
	}
	if len(scopes) == 0 {
		fields = append(fields, domain.FieldError{
			Field: "scopes", Message: "at least one scope is required",
		})
	}

	expiresAt := req.ExpiresAt
	if expiresAt == nil {
		byDefault := now.Add(DefaultExpiry)
		expiresAt = &byDefault
	} else {
		value := expiresAt.UTC()
		expiresAt = &value
		switch {
		case !value.After(now):
			fields = append(fields, domain.FieldError{
				Field: "expires_at", Message: "expires_at must be in the future",
			})
		case value.After(now.Add(MaxExpiry)):
			fields = append(fields, domain.FieldError{
				Field: "expires_at", Message: "expires_at must be within 365 days",
			})
		}
	}
	return name, scopes, expiresAt, fields
}

// canGrantAdmin сообщает, вправе ли actor выдать scope admin. admin даёт все
// права организации, поэтому его может выдать только platform_admin или
// субъект, у которого этот scope уже есть. Роль org_admin сюда не входит:
// правило задано явно и не расширяется ролями UI.
func canGrantAdmin(actor rbac.Principal) bool {
	return actor.IsPlatformAdmin() || slices.Contains(actor.Scopes, auth.ScopeAdmin)
}

// tokenFromRow конвертирует строку списка в DTO.
func tokenFromRow(row store.ListTokensByOrgRow) Token {
	return Token{
		ID:         row.ID,
		OrgID:      row.OrgID,
		TeamID:     uuidPtr(row.TeamID),
		Name:       row.Name,
		Scopes:     slices.Clone(row.Scopes),
		ExpiresAt:  timePtr(row.ExpiresAt),
		LastUsedAt: timePtr(row.LastUsedAt),
		RevokedAt:  timePtr(row.RevokedAt),
		CreatedAt:  row.CreatedAt.Time.UTC(),
	}
}

// tokenFromStore конвертирует запись api_tokens в DTO, отбрасывая хеш и флаг
// platform admin.
func tokenFromStore(token store.ApiToken) Token {
	return Token{
		ID:         token.ID,
		OrgID:      token.OrgID,
		TeamID:     uuidPtr(token.TeamID),
		Name:       token.Name,
		Scopes:     slices.Clone(token.Scopes),
		ExpiresAt:  timePtr(token.ExpiresAt),
		LastUsedAt: timePtr(token.LastUsedAt),
		RevokedAt:  timePtr(token.RevokedAt),
		CreatedAt:  token.CreatedAt.Time.UTC(),
	}
}

// uuidPtr конвертирует nullable UUID в указатель.
func uuidPtr(value pgtype.UUID) *uuid.UUID {
	if !value.Valid {
		return nil
	}
	id := uuid.UUID(value.Bytes)
	return &id
}

// timePtr конвертирует nullable timestamp в указатель UTC.
func timePtr(value pgtype.Timestamptz) *time.Time {
	if !value.Valid {
		return nil
	}
	at := value.Time.UTC()
	return &at
}

// cloneUUID копирует необязательный идентификатор.
func cloneUUID(id *uuid.UUID) *uuid.UUID {
	if id == nil {
		return nil
	}
	clone := *id
	return &clone
}
