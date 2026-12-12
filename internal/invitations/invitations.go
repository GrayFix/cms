// Package invitations управляет одноразовыми приглашениями в организации и
// команды: создание, список, отзыв и принятие по токену.
package invitations

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"log/slog"
	"net/mail"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"cms/internal/domain"
	"cms/internal/members"
	"cms/internal/rbac"
	"cms/internal/store"
)

const (
	// tokenBytes — размер случайного токена приглашения.
	tokenBytes = 32
	// defaultTTL — срок жизни приглашения.
	defaultTTL = 7 * 24 * time.Hour
)

// Invitation — приглашение в организацию или команду. Сырой токен в БД не
// хранится: только SHA-256 хеш.
type Invitation struct {
	ID         uuid.UUID
	OrgID      uuid.UUID
	OrgName    string
	TeamID     *uuid.UUID
	TeamName   string
	Email      string
	Role       rbac.Role
	InvitedBy  *uuid.UUID
	ExpiresAt  time.Time
	AcceptedAt *time.Time
	CreatedAt  time.Time
}

// TeamScoped сообщает, выдано ли приглашение на команду.
func (i Invitation) TeamScoped() bool {
	return i.TeamID != nil
}

// CreateRequest — параметры приглашения.
type CreateRequest struct {
	Email  string
	Role   rbac.Role
	TeamID *uuid.UUID
}

// CreateParams — проверенные параметры для репозитория.
type CreateParams struct {
	OrgID     uuid.UUID
	TeamID    *uuid.UUID
	Email     string
	Role      rbac.Role
	TokenHash []byte
	InvitedBy *uuid.UUID
	ExpiresAt time.Time
}

// storeRepository — операции хранилища, необходимые сервису.
type storeRepository interface {
	Organization(ctx context.Context, orgID uuid.UUID) (store.Organization, error)
	Team(ctx context.Context, teamID uuid.UUID) (store.Team, error)
	Create(ctx context.Context, params CreateParams) (Invitation, error)
	GetByID(ctx context.Context, orgID, id uuid.UUID) (Invitation, error)
	GetByTokenHash(ctx context.Context, hash []byte) (Invitation, error)
	ListPending(ctx context.Context, orgID uuid.UUID) ([]Invitation, error)
	Delete(ctx context.Context, orgID, id uuid.UUID) error
	Accept(ctx context.Context, invitationID, userID uuid.UUID) (Invitation, error)
}

// Service создаёт и принимает приглашения, проверяя RBAC и одноразовость.
type Service struct {
	mu            sync.RWMutex
	repo          storeRepository
	now           func() time.Time
	ttl           time.Duration
	mailer        Mailer
	publicBaseURL string
	logger        *slog.Logger
}

// NewService создаёт сервис приглашений.
func NewService(repo *Repository) *Service {
	return &Service{repo: repo, now: time.Now, ttl: defaultTTL, logger: slog.Default()}
}

// SetMailer подключает отправку приглашений по почте. Nil отключает письма.
func (s *Service) SetMailer(mailer Mailer) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.mailer = mailer
}

// SetPublicBaseURL задаёт внешний адрес UI для ссылки приглашения.
func (s *Service) SetPublicBaseURL(baseURL string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.publicBaseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
}

// SetLogger заменяет логгер ошибок отправки почты.
func (s *Service) SetLogger(logger *slog.Logger) {
	if logger != nil {
		s.logger = logger
	}
}

// Create создаёт приглашение и возвращает одноразовый токен для ссылки.
func (s *Service) Create(ctx context.Context, actor rbac.Principal, orgID uuid.UUID, req CreateRequest) (Invitation, string, error) {
	email, err := normalizeEmail(req.Email)
	if err != nil {
		return Invitation{}, "", err
	}

	org, err := s.repo.Organization(ctx, orgID)
	if err != nil {
		return Invitation{}, "", err
	}

	var team *store.Team
	if req.TeamID != nil {
		resolved, teamErr := s.repo.Team(ctx, *req.TeamID)
		if teamErr != nil {
			return Invitation{}, "", teamErr
		}
		if resolved.OrgID != orgID {
			return Invitation{}, "", domain.NotFound("team_not_found", "team not found")
		}
		team = &resolved
		if !members.ValidTeamRole(req.Role) {
			return Invitation{}, "", domain.Validation(domain.FieldError{
				Field: "role", Message: "role must be team_owner, issuer, reader or deployer",
			})
		}
		if !rbac.Allowed(actor, rbac.PermTeamManage, rbac.Resource{OrgID: orgID, TeamID: req.TeamID}) {
			return Invitation{}, "", domain.Forbidden("forbidden", "forbidden")
		}
	} else {
		if !members.ValidOrgRole(req.Role) {
			return Invitation{}, "", domain.Validation(domain.FieldError{
				Field: "role", Message: "role must be org_admin or org_auditor",
			})
		}
		if req.Role == rbac.RoleOrgAdmin && !actor.IsPlatformAdmin() {
			return Invitation{}, "", domain.Forbidden("forbidden", "only platform admin can invite org_admin")
		}
		if !rbac.Allowed(actor, rbac.PermOrgManage, rbac.Resource{OrgID: orgID}) {
			return Invitation{}, "", domain.Forbidden("forbidden", "forbidden")
		}
	}

	raw, hash, err := generateToken()
	if err != nil {
		return Invitation{}, "", err
	}
	var invitedBy *uuid.UUID
	if actor.UserID != uuid.Nil {
		userID := actor.UserID
		invitedBy = &userID
	}
	expiresAt := s.now().UTC().Add(s.ttl)

	created, err := s.repo.Create(ctx, CreateParams{
		OrgID:     orgID,
		TeamID:    cloneUUID(req.TeamID),
		Email:     email,
		Role:      req.Role,
		TokenHash: hash,
		InvitedBy: invitedBy,
		ExpiresAt: expiresAt,
	})
	if err != nil {
		return Invitation{}, "", err
	}
	created.OrgName = org.Name
	if team != nil {
		created.TeamName = team.Name
	}
	s.mu.RLock()
	mailer := s.mailer
	baseURL := s.publicBaseURL
	s.mu.RUnlock()
	if mailer != nil && baseURL != "" {
		link := baseURL + "/invite/" + raw
		if err := mailer.SendInvitation(ctx, created.Email, link); err != nil {
			// Ошибка почты не отменяет приглашение: токен уже возвращён
			// вызывающему коду для ссылки.
			s.logger.Warn("send invitation email failed",
				slog.String("invitation_id", created.ID.String()),
				slog.String("error", err.Error()),
			)
		}
	}
	return created, raw, nil
}

// List возвращает ожидающие приглашения организации.
func (s *Service) List(ctx context.Context, actor rbac.Principal, orgID uuid.UUID) ([]Invitation, error) {
	if !rbac.Allowed(actor, rbac.PermOrgManage, rbac.Resource{OrgID: orgID}) {
		return nil, domain.Forbidden("forbidden", "forbidden")
	}
	return s.repo.ListPending(ctx, orgID)
}

// Delete отзывает приглашение.
func (s *Service) Delete(ctx context.Context, actor rbac.Principal, orgID, id uuid.UUID) error {
	invitation, err := s.repo.GetByID(ctx, orgID, id)
	if err != nil {
		return err
	}
	if err := s.authorizeManage(actor, invitation); err != nil {
		return err
	}
	return s.repo.Delete(ctx, orgID, id)
}

// Resend создаёт новое приглашение с теми же email/role/team и отзывает старое.
// Старый токен после этого недействителен.
func (s *Service) Resend(ctx context.Context, actor rbac.Principal, orgID, id uuid.UUID) (Invitation, string, error) {
	old, err := s.repo.GetByID(ctx, orgID, id)
	if err != nil {
		return Invitation{}, "", err
	}
	if old.AcceptedAt != nil {
		return Invitation{}, "", domain.Conflict("invitation_accepted", "invitation already accepted")
	}
	if err := s.authorizeManage(actor, old); err != nil {
		return Invitation{}, "", err
	}
	created, raw, err := s.Create(ctx, actor, orgID, CreateRequest{
		Email:  old.Email,
		Role:   old.Role,
		TeamID: old.TeamID,
	})
	if err != nil {
		return Invitation{}, "", err
	}
	if err := s.repo.Delete(ctx, orgID, id); err != nil {
		// Новое приглашение уже действует; старую запись не удалили, но
		// пользователь может воспользоваться новой ссылкой.
		s.logger.Warn("delete old invitation after resend failed",
			slog.String("invitation_id", id.String()),
			slog.String("error", err.Error()),
		)
	}
	return created, raw, nil
}

// Lookup проверяет токен и возвращает приглашение. Принятое и истёкшее
// приглашение дают разные доменные ошибки.
func (s *Service) Lookup(ctx context.Context, token string) (Invitation, error) {
	token = strings.TrimSpace(token)
	if token == "" {
		return Invitation{}, domain.NotFound("invitation_not_found", "invitation not found")
	}
	invitation, err := s.repo.GetByTokenHash(ctx, hashToken(token))
	if err != nil {
		return Invitation{}, err
	}
	if invitation.AcceptedAt != nil {
		return Invitation{}, domain.Conflict("invitation_accepted", "invitation already accepted")
	}
	if !invitation.ExpiresAt.After(s.now().UTC()) {
		return Invitation{}, domain.Conflict("invitation_expired", "invitation expired")
	}
	return invitation, nil
}

// Accept принимает приглашение от имени аутентифицированного пользователя.
// Email пользователя должен совпасть с приглашением (case-insensitive), а
// повторное принятие невозможно.
func (s *Service) Accept(ctx context.Context, token string, user store.User) (Invitation, error) {
	invitation, err := s.Lookup(ctx, token)
	if err != nil {
		return Invitation{}, err
	}
	if !strings.EqualFold(strings.TrimSpace(invitation.Email), strings.TrimSpace(user.Email)) {
		return Invitation{}, domain.Forbidden("invitation_email_mismatch", "invitation is issued for another email")
	}
	accepted, err := s.repo.Accept(ctx, invitation.ID, user.ID)
	if err != nil {
		return Invitation{}, err
	}
	accepted.OrgName = invitation.OrgName
	accepted.TeamName = invitation.TeamName
	return accepted, nil
}

// authorizeManage проверяет право на управление приглашением.
func (s *Service) authorizeManage(actor rbac.Principal, invitation Invitation) error {
	if invitation.TeamID != nil {
		if rbac.Allowed(actor, rbac.PermTeamManage, rbac.Resource{OrgID: invitation.OrgID, TeamID: invitation.TeamID}) {
			return nil
		}
		return domain.Forbidden("forbidden", "forbidden")
	}
	if rbac.Allowed(actor, rbac.PermOrgManage, rbac.Resource{OrgID: invitation.OrgID}) {
		return nil
	}
	return domain.Forbidden("forbidden", "forbidden")
}

// normalizeEmail проверяет email приглашения.
func normalizeEmail(raw string) (string, error) {
	email := strings.TrimSpace(raw)
	address, err := mail.ParseAddress(email)
	if err != nil || address.Address != email {
		return "", domain.Validation(domain.FieldError{
			Field: "email", Message: "email must be a valid address",
		})
	}
	return email, nil
}

// generateToken возвращает сырой токен и его SHA-256.
func generateToken() (string, []byte, error) {
	buf := make([]byte, tokenBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", nil, fmt.Errorf("generate invitation token: %w", err)
	}
	raw := base64.RawURLEncoding.EncodeToString(buf)
	return raw, hashToken(raw), nil
}

// hashToken вычисляет SHA-256 токена приглашения.
func hashToken(raw string) []byte {
	sum := sha256.Sum256([]byte(raw))
	return sum[:]
}

// cloneUUID копирует необязательный идентификатор.
func cloneUUID(id *uuid.UUID) *uuid.UUID {
	if id == nil {
		return nil
	}
	clone := *id
	return &clone
}
