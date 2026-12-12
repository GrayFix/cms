package invitations

import (
	"context"
	"errors"
	"log/slog"
	"testing"
	"time"

	"github.com/google/uuid"

	"cms/internal/domain"
	"cms/internal/rbac"
	"cms/internal/store"
)

// fakeRepository — in-memory storeRepository.
type fakeRepository struct {
	orgs  map[uuid.UUID]store.Organization
	teams map[uuid.UUID]store.Team

	items    map[uuid.UUID]Invitation
	hashes   map[uuid.UUID][]byte
	byHash   map[string]uuid.UUID
	accepted map[uuid.UUID]uuid.UUID
}

func newFakeRepository() *fakeRepository {
	return &fakeRepository{
		orgs:     make(map[uuid.UUID]store.Organization),
		teams:    make(map[uuid.UUID]store.Team),
		items:    make(map[uuid.UUID]Invitation),
		hashes:   make(map[uuid.UUID][]byte),
		byHash:   make(map[string]uuid.UUID),
		accepted: make(map[uuid.UUID]uuid.UUID),
	}
}

func (f *fakeRepository) Organization(_ context.Context, orgID uuid.UUID) (store.Organization, error) {
	org, ok := f.orgs[orgID]
	if !ok {
		return store.Organization{}, domain.NotFound("organization_not_found", "organization not found")
	}
	return org, nil
}

func (f *fakeRepository) Team(_ context.Context, teamID uuid.UUID) (store.Team, error) {
	team, ok := f.teams[teamID]
	if !ok {
		return store.Team{}, domain.NotFound("team_not_found", "team not found")
	}
	return team, nil
}

func (f *fakeRepository) Create(_ context.Context, params CreateParams) (Invitation, error) {
	invitation := Invitation{
		ID: uuid.New(), OrgID: params.OrgID, TeamID: params.TeamID,
		Email: params.Email, Role: params.Role, InvitedBy: params.InvitedBy,
		ExpiresAt: params.ExpiresAt, CreatedAt: time.Now().UTC(),
	}
	f.items[invitation.ID] = invitation
	f.hashes[invitation.ID] = append([]byte(nil), params.TokenHash...)
	f.byHash[string(params.TokenHash)] = invitation.ID
	return invitation, nil
}

func (f *fakeRepository) GetByID(_ context.Context, orgID, id uuid.UUID) (Invitation, error) {
	invitation, ok := f.items[id]
	if !ok || invitation.OrgID != orgID {
		return Invitation{}, domain.NotFound("invitation_not_found", "invitation not found")
	}
	return invitation, nil
}

func (f *fakeRepository) GetByTokenHash(_ context.Context, hash []byte) (Invitation, error) {
	id, ok := f.byHash[string(hash)]
	if !ok {
		return Invitation{}, domain.NotFound("invitation_not_found", "invitation not found")
	}
	return f.items[id], nil
}

func (f *fakeRepository) ListPending(_ context.Context, orgID uuid.UUID) ([]Invitation, error) {
	out := make([]Invitation, 0)
	for _, item := range f.items {
		if item.OrgID == orgID && item.AcceptedAt == nil && item.ExpiresAt.After(time.Now().UTC()) {
			out = append(out, item)
		}
	}
	return out, nil
}

func (f *fakeRepository) Delete(_ context.Context, orgID, id uuid.UUID) error {
	invitation, ok := f.items[id]
	if !ok || invitation.OrgID != orgID {
		return domain.NotFound("invitation_not_found", "invitation not found")
	}
	delete(f.items, id)
	return nil
}

func (f *fakeRepository) Accept(_ context.Context, invitationID, userID uuid.UUID) (Invitation, error) {
	invitation, ok := f.items[invitationID]
	if !ok || invitation.AcceptedAt != nil || !invitation.ExpiresAt.After(time.Now().UTC()) {
		return Invitation{}, domain.Conflict("invitation_accepted", "invitation is already accepted or expired")
	}
	now := time.Now().UTC()
	invitation.AcceptedAt = &now
	f.items[invitationID] = invitation
	f.accepted[invitationID] = userID
	return invitation, nil
}

// acceptedUser возвращает пользователя, принявшего приглашение.
func (f *fakeRepository) acceptedUser(id uuid.UUID) (uuid.UUID, bool) {
	userID, ok := f.accepted[id]
	return userID, ok
}

func newTestService(t *testing.T) (*Service, *fakeRepository, uuid.UUID, uuid.UUID) {
	t.Helper()
	repo := newFakeRepository()
	orgID := uuid.New()
	teamID := uuid.New()
	repo.orgs[orgID] = store.Organization{ID: orgID, Name: "Acme", Slug: "acme"}
	repo.teams[teamID] = store.Team{ID: teamID, OrgID: orgID, Name: "Core", Slug: "core"}
	return &Service{repo: repo, now: time.Now, ttl: defaultTTL, logger: slog.Default()}, repo, orgID, teamID
}

// fakeMailer запоминает письмо приглашения.
type fakeMailer struct {
	to    string
	link  string
	calls int
	err   error
}

func (f *fakeMailer) SendInvitation(_ context.Context, to, link string) error {
	f.calls++
	f.to, f.link = to, link
	return f.err
}

func TestCreateSendsInvitationMail(t *testing.T) {
	service, _, orgID, _ := newTestService(t)
	mailer := &fakeMailer{}
	service.publicBaseURL = "https://cms.example.com"
	service.mailer = mailer

	_, token, err := service.Create(context.Background(), platformActor(), orgID, CreateRequest{
		Email: "user@example.com", Role: rbac.RoleOrgAuditor,
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if mailer.calls != 1 || mailer.to != "user@example.com" {
		t.Fatalf("mailer = %+v", mailer)
	}
	if want := "https://cms.example.com/invite/" + token; mailer.link != want {
		t.Errorf("link = %q, want %q", mailer.link, want)
	}
}

func TestInvitationMailErrorDoesNotCancel(t *testing.T) {
	service, _, orgID, _ := newTestService(t)
	mailer := &fakeMailer{err: errors.New("smtp: connection failed")}
	service.publicBaseURL = "https://cms.example.com"
	service.mailer = mailer

	invitation, token, err := service.Create(context.Background(), platformActor(), orgID, CreateRequest{
		Email: "user@example.com", Role: rbac.RoleOrgAuditor,
	})
	if err != nil {
		t.Fatalf("Create must not fail on mail error: %v", err)
	}
	if invitation.ID == uuid.Nil || token == "" {
		t.Error("invitation or token is empty")
	}
	if mailer.calls != 1 {
		t.Errorf("mail attempts = %d, want 1", mailer.calls)
	}
}

func TestResendInvitationReplacesOld(t *testing.T) {
	service, repo, orgID, _ := newTestService(t)
	old, _, err := service.Create(context.Background(), platformActor(), orgID, CreateRequest{
		Email: "user@example.com", Role: rbac.RoleOrgAuditor,
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	resent, token, err := service.Resend(context.Background(), platformActor(), orgID, old.ID)
	if err != nil {
		t.Fatalf("Resend: %v", err)
	}
	if token == "" {
		t.Error("resend token is empty")
	}
	if resent.ID == old.ID {
		t.Error("resend must create a new invitation")
	}
	if resent.Email != old.Email || resent.Role != old.Role {
		t.Errorf("resend changed invitation: %+v", resent)
	}
	if _, ok := repo.items[old.ID]; ok {
		t.Error("old invitation must be deleted")
	}
	if _, ok := repo.items[resent.ID]; !ok {
		t.Error("new invitation is not stored")
	}
}

func TestResendRejectsAcceptedInvitation(t *testing.T) {
	service, repo, orgID, _ := newTestService(t)
	old, _, err := service.Create(context.Background(), platformActor(), orgID, CreateRequest{
		Email: "user@example.com", Role: rbac.RoleOrgAuditor,
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	accepted := old
	now := time.Now().UTC()
	accepted.AcceptedAt = &now
	repo.items[old.ID] = accepted

	if _, _, err := service.Resend(context.Background(), platformActor(), orgID, old.ID); err == nil {
		t.Fatal("Resend accepted invitation must fail")
	}
}

func TestInvitationMailSkippedWithoutBaseURL(t *testing.T) {
	service, _, orgID, _ := newTestService(t)
	mailer := &fakeMailer{}
	service.mailer = mailer

	if _, _, err := service.Create(context.Background(), platformActor(), orgID, CreateRequest{
		Email: "user@example.com", Role: rbac.RoleOrgAuditor,
	}); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if mailer.calls != 0 {
		t.Errorf("mail attempts = %d, want 0 without public base URL", mailer.calls)
	}
}

func platformActor() rbac.Principal {
	return rbac.Principal{UserID: uuid.New(), PlatformAdmin: true}
}

func orgAdminActor(orgID uuid.UUID) rbac.Principal {
	return rbac.Principal{UserID: uuid.New(), OrgID: orgID, Roles: []rbac.Role{rbac.RoleOrgAdmin}}
}

func TestCreateOrganizationInvitation(t *testing.T) {
	service, repo, orgID, _ := newTestService(t)
	service.repo = repo

	invitation, token, err := service.Create(context.Background(), platformActor(), orgID, CreateRequest{
		Email: "user@example.com",
		Role:  rbac.RoleOrgAuditor,
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if len(token) != 43 {
		t.Errorf("token length = %d, want 43", len(token))
	}
	if invitation.Email != "user@example.com" || invitation.Role != rbac.RoleOrgAuditor {
		t.Errorf("invitation = %+v", invitation)
	}
	if invitation.OrgName != "Acme" {
		t.Errorf("OrgName = %q", invitation.OrgName)
	}
	stored := repo.hashes[invitation.ID]
	if string(stored) == token {
		t.Error("raw token is stored instead of its hash")
	}
	if len(stored) != 32 {
		t.Errorf("token hash length = %d, want 32", len(stored))
	}
	if invitation.ExpiresAt.Sub(time.Now().UTC()) < 6*24*time.Hour {
		t.Errorf("ExpiresAt = %v, want about 7 days", invitation.ExpiresAt)
	}
}

func TestCreateInvitationValidatesEmailAndRole(t *testing.T) {
	service, repo, orgID, teamID := newTestService(t)
	service.repo = repo

	tests := []struct {
		name string
		req  CreateRequest
	}{
		{"bad email", CreateRequest{Email: "not-an-email", Role: rbac.RoleOrgAuditor}},
		{"org role for team", CreateRequest{Email: "u@example.com", Role: rbac.RoleOrgAdmin, TeamID: &teamID}},
		{"team role for org", CreateRequest{Email: "u@example.com", Role: rbac.RoleReader}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := service.Create(context.Background(), platformActor(), orgID, tc.req); !errors.Is(err, domain.ErrValidation) {
				t.Fatalf("error = %v, want validation", err)
			}
		})
	}
}

func TestCreateInvitationChecksTeamOrganization(t *testing.T) {
	service, repo, orgID, teamID := newTestService(t)
	service.repo = repo
	otherOrg := uuid.New()
	repo.teams[teamID] = store.Team{ID: teamID, OrgID: otherOrg, Name: "Core", Slug: "core"}

	if _, _, err := service.Create(context.Background(), platformActor(), orgID, CreateRequest{
		Email: "u@example.com", Role: rbac.RoleReader, TeamID: &teamID,
	}); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("error = %v, want not found", err)
	}
}

func TestCreateInvitationAuthorization(t *testing.T) {
	service, repo, orgID, teamID := newTestService(t)
	service.repo = repo

	if _, _, err := service.Create(context.Background(), orgAdminActor(orgID), orgID, CreateRequest{
		Email: "u@example.com", Role: rbac.RoleOrgAdmin,
	}); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("org_admin inviting org_admin error = %v, want forbidden", err)
	}

	teamOwner := rbac.Principal{
		UserID:    uuid.New(),
		OrgID:     orgID,
		Roles:     []rbac.Role{rbac.RoleTeamOwner},
		TeamIDs:   []uuid.UUID{teamID},
		TeamRoles: map[uuid.UUID][]rbac.Role{teamID: {rbac.RoleTeamOwner}},
	}
	if _, _, err := service.Create(context.Background(), teamOwner, orgID, CreateRequest{
		Email: "u@example.com", Role: rbac.RoleReader, TeamID: &teamID,
	}); err != nil {
		t.Fatalf("team owner invite: %v", err)
	}
	if _, _, err := service.Create(context.Background(), teamOwner, orgID, CreateRequest{
		Email: "u@example.com", Role: rbac.RoleOrgAuditor,
	}); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("team owner org invite error = %v, want forbidden", err)
	}
}

func TestAcceptInvitation(t *testing.T) {
	service, repo, orgID, teamID := newTestService(t)
	service.repo = repo

	invitation, token, err := service.Create(context.Background(), platformActor(), orgID, CreateRequest{
		Email: "User@Example.com", Role: rbac.RoleReader, TeamID: &teamID,
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	user := store.User{ID: uuid.New(), Email: "user@example.com", IsActive: true}

	accepted, err := service.Accept(context.Background(), token, user)
	if err != nil {
		t.Fatalf("Accept: %v", err)
	}
	if accepted.AcceptedAt == nil {
		t.Error("accepted_at is not set")
	}
	if acceptedUser, ok := repo.acceptedUser(invitation.ID); !ok || acceptedUser != user.ID {
		t.Errorf("membership applied to %s, want %s", acceptedUser, user.ID)
	}
	if _, err := service.Accept(context.Background(), token, user); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("second accept error = %v, want conflict", err)
	}
}

func TestAcceptInvitationRejectsWrongEmail(t *testing.T) {
	service, repo, orgID, _ := newTestService(t)
	service.repo = repo

	_, token, err := service.Create(context.Background(), platformActor(), orgID, CreateRequest{
		Email: "invited@example.com", Role: rbac.RoleOrgAuditor,
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	_, err = service.Accept(context.Background(), token, store.User{ID: uuid.New(), Email: "other@example.com"})
	if !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("error = %v, want forbidden", err)
	}
}

func TestAcceptExpiredInvitation(t *testing.T) {
	service, repo, orgID, _ := newTestService(t)
	service.repo = repo

	invitation, token, err := service.Create(context.Background(), platformActor(), orgID, CreateRequest{
		Email: "user@example.com", Role: rbac.RoleOrgAuditor,
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	stored := repo.items[invitation.ID]
	stored.ExpiresAt = time.Now().UTC().Add(-time.Minute)
	repo.items[invitation.ID] = stored

	_, err = service.Accept(context.Background(), token, store.User{ID: uuid.New(), Email: "user@example.com"})
	if !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("error = %v, want conflict", err)
	}
	var domainErr *domain.Error
	if !errors.As(err, &domainErr) || domainErr.Code != "invitation_expired" {
		t.Errorf("error code = %v, want invitation_expired", err)
	}
}

func TestListAndDeleteAuthorization(t *testing.T) {
	service, repo, orgID, teamID := newTestService(t)
	service.repo = repo
	invitation, _, err := service.Create(context.Background(), platformActor(), orgID, CreateRequest{
		Email: "user@example.com", Role: rbac.RoleReader, TeamID: &teamID,
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	auditor := rbac.Principal{UserID: uuid.New(), OrgID: orgID, Roles: []rbac.Role{rbac.RoleOrgAuditor}}
	if _, err := service.List(context.Background(), auditor, orgID); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("auditor list error = %v, want forbidden", err)
	}
	if list, err := service.List(context.Background(), orgAdminActor(orgID), orgID); err != nil || len(list) != 1 {
		t.Fatalf("org admin list = %v, %v", list, err)
	}

	teamOwner := rbac.Principal{
		UserID:    uuid.New(),
		OrgID:     orgID,
		Roles:     []rbac.Role{rbac.RoleTeamOwner},
		TeamIDs:   []uuid.UUID{teamID},
		TeamRoles: map[uuid.UUID][]rbac.Role{teamID: {rbac.RoleTeamOwner}},
	}
	if err := service.Delete(context.Background(), teamOwner, orgID, invitation.ID); err != nil {
		t.Fatalf("team owner delete: %v", err)
	}
	if len(repo.items) != 0 {
		t.Error("invitation is not deleted")
	}
}
