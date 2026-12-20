package web

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/google/uuid"

	"cms/internal/auth"
	"cms/internal/domain"
	"cms/internal/members"
	"cms/internal/rbac"
	"cms/internal/store"
)

// fakeAccessService — стаб загрузки членств.
type fakeAccessService struct {
	byUser map[uuid.UUID]auth.Access
}

func (f *fakeAccessService) Load(_ context.Context, userID uuid.UUID) (auth.Access, error) {
	return f.byUser[userID], nil
}

// fakeMembersUI — стаб MemberService для UI.
type fakeMembersUI struct {
	orgMembers  []members.Member
	teamMembers []members.Member
	lastOrg     bool
	lastTeam    bool
	addErr      error
}

func (f *fakeMembersUI) ListOrg(_ context.Context, _ rbac.Principal, _ uuid.UUID) ([]members.Member, error) {
	return f.orgMembers, nil
}

func (f *fakeMembersUI) AddOrg(_ context.Context, actor rbac.Principal, _ uuid.UUID, email string, role rbac.Role) (members.Change, error) {
	if f.addErr != nil {
		return members.Change{}, f.addErr
	}
	if role == rbac.RoleOrgAdmin && !actor.PlatformAdmin {
		return members.Change{}, domain.Forbidden("forbidden", "only platform admin can assign org_admin")
	}
	f.lastOrg = true
	return members.Change{Member: members.Member{UserID: uuid.New(), Email: email, Role: role}, Created: true}, nil
}

func (f *fakeMembersUI) RemoveOrg(_ context.Context, _ rbac.Principal, _, userID uuid.UUID) (members.Member, error) {
	return members.Member{UserID: userID, Email: "removed@example.com", Role: rbac.RoleOrgAuditor}, nil
}

func (f *fakeMembersUI) ListTeam(_ context.Context, _ rbac.Principal, _ uuid.UUID) ([]members.Member, error) {
	return f.teamMembers, nil
}

func (f *fakeMembersUI) AddTeam(_ context.Context, _ rbac.Principal, _ uuid.UUID, email string, role rbac.Role) (members.Change, error) {
	f.lastTeam = true
	return members.Change{Member: members.Member{UserID: uuid.New(), Email: email, Role: role}, Created: true}, nil
}

func (f *fakeMembersUI) RemoveTeam(_ context.Context, _ rbac.Principal, _, userID uuid.UUID) (members.Member, error) {
	return members.Member{UserID: userID, Email: "removed@example.com", Role: rbac.RoleReader}, nil
}

func (f *fakeMembersUI) TeamOrg(_ context.Context, _ uuid.UUID) (uuid.UUID, error) {
	return uuid.Nil, nil
}

// newMembersWebEnv собирает UI с Access и Members.
func newMembersWebEnv(t *testing.T) (*webTestEnv, *fakeAccessService, *fakeMembersUI) {
	t.Helper()

	env := newWebTestEnv(t)
	access := &fakeAccessService{byUser: make(map[uuid.UUID]auth.Access)}
	uiMembers := &fakeMembersUI{
		orgMembers: []members.Member{
			{UserID: uuid.New(), Email: "org@example.com", DisplayName: "Org", Role: rbac.RoleOrgAuditor},
		},
		teamMembers: []members.Member{
			{UserID: uuid.New(), Email: "team@example.com", DisplayName: "Team", Role: rbac.RoleReader},
		},
	}
	handler, err := New(Deps{
		Users:             env.users,
		Sessions:          env.sessions,
		LocalAdminEnabled: true,
		Organizations:     env.orgs,
		Teams:             env.teams,
		Access:            access,
		Members:           uiMembers,
		Certificates:      env.certs,
		Deployments:       env.deploy,
		DNS:               env.dns,
		Domains:           env.domains,
		Probes:            env.probes,
		Alerts:            env.alerts,
		Monitor:           env.monitor,
		Audit:             env.audit,
		CookieSecure:      false,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	env.handler = handler.Handler()
	return env, access, uiMembers
}

// TestMembersUIPlatformAdmin проверяет страницу участников и добавление.
func TestMembersUIPlatformAdmin(t *testing.T) {
	env, _, uiMembers := newMembersWebEnv(t)
	org, err := env.orgs.Create(context.Background(), "Acme", "acme")
	if err != nil {
		t.Fatalf("create org: %v", err)
	}
	if _, err := env.teams.Create(context.Background(), org.ID, "Core", "core"); err != nil {
		t.Fatalf("create team: %v", err)
	}

	cookie, csrf, _ := env.login(t, env.admin.Email, "/members")
	rec := env.request(t, http.MethodGet, "/members?org_id="+org.ID.String(), nil, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /members status = %d: %s", rec.Code, rec.Body.String())
	}
	if body := rec.Body.String(); !strings.Contains(body, "org@example.com") || !strings.Contains(body, "core") {
		t.Fatalf("members page misses data: %s", body)
	}
	body := rec.Body.String()
	for _, marker := range []string{
		"Пользователь", "Организация", "Роли и области", "org@example.com", "team@example.com",
		"Core (core)", "Acme · Организация", "Acme / Core (core)",
		"Администратор платформы",
		`data-dialog-open="member-add-dialog"`, `data-dialog-open="member-invite-dialog"`,
		`class="icon-btn icon-btn-primary" title=`,
		`data-org-field`, `data-org-id=`,
	} {
		if !strings.Contains(body, marker) {
			t.Errorf("members page does not contain %q", marker)
		}
	}
	if strings.Contains(body, `action="/settings/users/members" class="form form-inline"`) {
		t.Error("organization selector must be removed from the members page")
	}
	if strings.Contains(body, "Добавить участника организации") {
		t.Error("inline add form must be moved into the dialog")
	}
	addStart := strings.Index(body, `id="member-add-dialog"`)
	if addStart < 0 {
		t.Fatal("add member dialog is missing")
	}
	addEnd := strings.Index(body[addStart:], "</dialog>")
	if addEnd < 0 {
		t.Fatal("add member dialog is not closed")
	}
	addDialog := body[addStart : addStart+addEnd]
	rolePos := strings.Index(addDialog, "data-org-role")
	emailPos := strings.Index(addDialog, `name="email"`)
	if rolePos < 0 || emailPos < 0 || rolePos > emailPos {
		t.Errorf("role must be above email in the add dialog: role=%d email=%d", rolePos, emailPos)
	}

	rec = env.request(t, http.MethodPost, "/members", url.Values{
		"csrf":   {csrf},
		"org_id": {org.ID.String()},
		"target": {"org"},
		"email":  {"new@example.com"},
		"role":   {"org_auditor"},
	}, cookie)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("POST /members status = %d: %s", rec.Code, rec.Body.String())
	}
	if !uiMembers.lastOrg {
		t.Fatal("AddOrg was not called")
	}
}

func TestMembersAddUnknownUserShowsInviteAction(t *testing.T) {
	env, _, uiMembers := newMembersWebEnv(t)
	org, err := env.orgs.Create(context.Background(), "Acme", "acme")
	if err != nil {
		t.Fatalf("create org: %v", err)
	}
	uiMembers.addErr = domain.NotFound("user_not_found", "user not found")

	cookie, csrf, _ := env.login(t, env.admin.Email, "/members")
	rec := env.request(t, http.MethodPost, "/members", url.Values{
		"csrf":   {csrf},
		"org_id": {org.ID.String()},
		"target": {"org"},
		"email":  {"new@example.com"},
		"role":   {"org_auditor"},
	}, cookie)

	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{
		"Пользователь ещё не входил в CMS",
		"Пригласить этого пользователя",
		`value="new@example.com"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("body does not contain %q", want)
		}
	}
}

// TestMembersUIOrgAdminIsolation проверяет, что org_admin видит только свою
// организацию и не может назначить org_admin.
func TestMembersListShowsADFSUserWithoutRoles(t *testing.T) {
	env, _, _ := newMembersWebEnv(t)
	if _, err := env.orgs.Create(context.Background(), "Acme", "acme"); err != nil {
		t.Fatalf("create org: %v", err)
	}
	subject := "new-adfs-subject"
	oidcUser := store.User{
		ID: uuid.New(), Email: "adfs-no-roles@example.com", DisplayName: "ADFS No Roles",
		IsActive: true, OidcSubject: &subject,
	}
	env.users.add(oidcUser)

	cookie, _, _ := env.login(t, env.admin.Email, "/members")
	rec := env.request(t, http.MethodGet, "/members", nil, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, marker := range []string{"adfs-no-roles@example.com", "Роль не назначена"} {
		if !strings.Contains(body, marker) {
			t.Errorf("body does not contain %q", marker)
		}
	}
}

func TestMembersUIOrgAdminIsolation(t *testing.T) {
	env, access, _ := newMembersWebEnv(t)
	org, err := env.orgs.Create(context.Background(), "Own", "own")
	if err != nil {
		t.Fatalf("create org: %v", err)
	}
	foreign, err := env.orgs.Create(context.Background(), "Foreign", "foreign")
	if err != nil {
		t.Fatalf("create org: %v", err)
	}
	team, err := env.teams.Create(context.Background(), org.ID, "Core", "core")
	if err != nil {
		t.Fatalf("create team: %v", err)
	}
	access.byUser[env.viewer.ID] = auth.Access{Orgs: []auth.OrgAccess{{
		OrgID: org.ID,
		Role:  rbac.RoleOrgAdmin,
		Teams: []auth.TeamAccess{{TeamID: team.ID, Role: rbac.RoleTeamOwner}},
	}}}

	cookie, csrf, _ := env.login(t, env.viewer.Email, "/members")
	rec := env.request(t, http.MethodGet, "/members?org_id="+org.ID.String(), nil, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("own org members status = %d: %s", rec.Code, rec.Body.String())
	}
	rec = env.request(t, http.MethodGet, "/members?org_id="+foreign.ID.String(), nil, cookie)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("foreign org members status = %d, want 404", rec.Code)
	}

	rec = env.request(t, http.MethodPost, "/members", url.Values{
		"csrf":   {csrf},
		"org_id": {org.ID.String()},
		"target": {"org"},
		"email":  {"admin@example.com"},
		"role":   {"org_admin"},
	}, cookie)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("assign org_admin status = %d, want 403", rec.Code)
	}
}
