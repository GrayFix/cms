package web

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"cms/internal/domain"
	"cms/internal/invitations"
	"cms/internal/rbac"
)

func TestInvitePageRedirectsAnonymous(t *testing.T) {
	env := newWebTestEnv(t)
	invites := env.enableInvitations(t)
	invites.invitation = invitations.Invitation{
		ID: uuid.New(), OrgID: uuid.New(), OrgName: "Acme", Email: "user@example.com",
		Role: rbac.RoleOrgAuditor, ExpiresAt: time.Now().Add(time.Hour),
	}

	rec := env.request(t, http.MethodGet, "/invite/token-1", nil)
	assertStatus(t, rec, http.StatusFound)
	if got := rec.Header().Get("Location"); !strings.HasPrefix(got, "/login?next=") {
		t.Errorf("Location = %q, want login redirect", got)
	}
}

func TestInvitePageRejectsWrongEmail(t *testing.T) {
	env := newWebTestEnv(t)
	invites := env.enableInvitations(t)
	invites.invitation = invitations.Invitation{
		ID: uuid.New(), OrgID: uuid.New(), OrgName: "Acme", Email: "someone-else@example.com",
		Role: rbac.RoleOrgAuditor, ExpiresAt: time.Now().Add(time.Hour),
	}
	session, _, _ := env.login(t, env.viewer.Email, "/")

	rec := env.request(t, http.MethodGet, "/invite/token-1", nil, session)
	assertStatus(t, rec, http.StatusForbidden)
	assertContains(t, rec.Body.String(), "выдано на другой email")
}

func TestInvitePageAndAccept(t *testing.T) {
	env := newWebTestEnv(t)
	invites := env.enableInvitations(t)
	orgID := uuid.New()
	invites.invitation = invitations.Invitation{
		ID: uuid.New(), OrgID: orgID, OrgName: "Acme", TeamName: "Core",
		Email: env.viewer.Email, Role: rbac.RoleReader, ExpiresAt: time.Now().Add(time.Hour),
	}
	session, csrf, _ := env.login(t, env.viewer.Email, "/")

	page := env.request(t, http.MethodGet, "/invite/token-1", nil, session)
	assertStatus(t, page, http.StatusOK)
	assertContains(t, page.Body.String(), "Acme")
	assertContains(t, page.Body.String(), "Принять приглашение")

	rec := env.request(t, http.MethodPost, "/invite/token-1", url.Values{"csrf": {csrf}}, session)
	assertStatus(t, rec, http.StatusSeeOther)
	if got := rec.Header().Get("Location"); got != "/settings/users/members?org_id="+orgID.String() {
		t.Errorf("Location = %q", got)
	}
	if !invites.accepted {
		t.Error("invitation was not accepted")
	}
	event, err := env.audit.last("invitation.accepted")
	if err != nil {
		t.Fatalf("audit: %v", err)
	}
	if event.ActorID != "user:"+env.viewer.ID.String() {
		t.Errorf("actor_id = %q", event.ActorID)
	}
}

func TestInvitePageExpired(t *testing.T) {
	env := newWebTestEnv(t)
	invites := env.enableInvitations(t)
	invites.invitation = invitations.Invitation{ID: uuid.New(), Email: env.viewer.Email}
	invites.lookupErr = domain.Conflict("invitation_expired", "invitation expired")

	rec := env.request(t, http.MethodGet, "/invite/token-1", nil)
	assertStatus(t, rec, http.StatusGone)
	assertContains(t, rec.Body.String(), "Срок приглашения истёк")
}

func TestInviteCreateFromMembers(t *testing.T) {
	env := newWebTestEnv(t)
	invites := env.enableInvitations(t)
	session, csrf, _ := env.login(t, env.admin.Email, "/members")
	orgID := uuid.New()

	rec := env.request(t, http.MethodPost, "/members/invitations", url.Values{
		"csrf":   {csrf},
		"org_id": {orgID.String()},
		"email":  {"new@example.com"},
		"role":   {"org_auditor"},
	}, session)
	assertStatus(t, rec, http.StatusSeeOther)
	linkCookie := cookieByName(rec, inviteLinkCookie)
	if linkCookie == nil {
		t.Fatal("invite link cookie is not set")
	}
	if !strings.HasSuffix(linkCookie.Value, "/invite/created-token") {
		t.Errorf("invite link = %q", linkCookie.Value)
	}
	if !invites.created {
		t.Fatal("Create was not called")
	}
	if invites.createdReq.Email != "new@example.com" || invites.createdReq.Role != rbac.RoleOrgAuditor {
		t.Errorf("Create request = %+v", invites.createdReq)
	}
	event, err := env.audit.last("invitation.created")
	if err != nil {
		t.Fatalf("audit: %v", err)
	}
	if event.OrgID == nil || *event.OrgID != orgID {
		t.Errorf("audit org_id = %v, want %s", event.OrgID, orgID)
	}
}

func TestInviteResendAndIconActions(t *testing.T) {
	env, _ := newSettingsTabsEnv(t)
	invites := env.enableInvitations(t)
	org, _ := env.seedCertificates(t)
	invitationID := uuid.New()
	invites.list = []invitations.Invitation{{
		ID: invitationID, OrgID: org.ID, OrgName: org.Name,
		Email: "pending@example.com", Role: rbac.RoleOrgAuditor,
		ExpiresAt: time.Now().UTC().Add(time.Hour),
	}}

	session, csrf, _ := env.login(t, env.admin.Email, "/settings/users/members")
	page := env.request(t, http.MethodGet, "/settings/users/members?org_id="+org.ID.String(), nil, session)
	assertStatus(t, page, http.StatusOK)
	body := page.Body.String()
	for _, marker := range []string{
		`action="/settings/users/members/invitations/` + invitationID.String() + `/resend"`,
		`action="/settings/users/members/invitations/` + invitationID.String() + `/remove"`,
		`class="icon-btn" title="Отправить повторно"`,
		`class="icon-btn icon-btn-danger" title="Отозвать"`,
	} {
		if !strings.Contains(body, marker) {
			t.Errorf("members page does not contain %q", marker)
		}
	}
	if strings.Contains(body, `>Отозвать<`) {
		t.Error("revoke action is still rendered as text")
	}
	pendingPos := strings.Index(body, "Ожидают принятия")
	if pendingPos < 0 {
		t.Fatal("pending invitations section is missing")
	}
	pending := body[pendingPos:]
	rolePos := strings.Index(pending, "<th>Роль</th>")
	orgPos := strings.Index(pending, "<th>Организация</th>")
	if rolePos < 0 || orgPos < 0 || rolePos > orgPos {
		t.Errorf("role column must be before organization: role=%d org=%d", rolePos, orgPos)
	}

	rec := env.request(t, http.MethodPost, "/settings/users/members/invitations/"+invitationID.String()+"/resend", url.Values{
		"csrf":   {csrf},
		"org_id": {org.ID.String()},
	}, session)
	assertStatus(t, rec, http.StatusSeeOther)
	if invites.resent != invitationID {
		t.Errorf("Resend id = %s, want %s", invites.resent, invitationID)
	}
	if cookie := cookieByName(rec, inviteLinkCookie); cookie == nil {
		t.Error("resend does not set the invite link cookie")
	}
	if _, err := env.audit.last("invitation.resent"); err != nil {
		t.Fatalf("audit: %v", err)
	}
}

func TestInviteCreateRejectsCrossOrg(t *testing.T) {
	env := newWebTestEnv(t)
	invites := env.enableInvitations(t)
	session, csrf, _ := env.login(t, env.viewer.Email, "/")

	rec := env.request(t, http.MethodPost, "/members/invitations", url.Values{
		"csrf":   {csrf},
		"org_id": {uuid.New().String()},
		"email":  {"new@example.com"},
		"role":   {"org_auditor"},
	}, session)
	assertStatus(t, rec, http.StatusNotFound)
	if invites.created {
		t.Error("Create must not be called for a foreign organization")
	}
}
