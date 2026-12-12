package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"

	"cms/internal/rbac"
	"cms/internal/settings"
)

// fakeSettingsAPI — стаб SettingsService.
type fakeSettingsAPI struct {
	state     settings.State
	updateErr error
	testErr   error
	updated   bool
	lastPatch settings.Patch
	lastTo    string
	lastKind  string
}

func (f *fakeSettingsAPI) State(context.Context) (settings.State, error) {
	return f.state, nil
}

func (f *fakeSettingsAPI) Update(_ context.Context, _ rbac.Principal, patch settings.Patch) (settings.Result, error) {
	if f.updateErr != nil {
		return settings.Result{}, f.updateErr
	}
	f.updated = true
	f.lastPatch = patch
	return settings.Result{Global: f.state.Global, ChangedKeys: []string{"smtp.addr"}}, nil
}

func (f *fakeSettingsAPI) TestSMTP(_ context.Context, to string) error {
	f.lastTo = to
	return f.testErr
}

func (f *fakeSettingsAPI) TestOIDC(context.Context) error {
	return f.testErr
}

func (f *fakeSettingsAPI) TestWebhook(_ context.Context, kind string) error {
	f.lastKind = kind
	return f.testErr
}

func TestSettingsAPIPermissionsAndSecrets(t *testing.T) {
	orgID := uuid.New()
	fake := &fakeSettingsAPI{state: settings.State{
		Global: settings.Global{
			SMTPAddr: "smtp.example.com:587", SMTPFrom: "cms@example.com",
			SMTPPassword: "super-secret", OIDCClientSecret: "client-secret",
			AlertWebhookURL:        "https://hooks.example.com/alert",
			OIDCEnabled:            true,
			SMTPInsecureSkipVerify: true,
		},
		Metadata: settings.Metadata{
			Sources:         map[string]string{"smtp.addr": "db"},
			HasSMTPPassword: true, HasOIDCClientSecret: true,
			HasAlertWebhook: true, HasWebhook: true,
		},
	}}
	tokens := stubAuthenticator{
		"platform": {TokenID: uuid.New(), OrgID: orgID, PlatformAdmin: true, Scopes: []string{"admin"}},
		"org":      {TokenID: uuid.New(), OrgID: orgID, Roles: []rbac.Role{rbac.RoleOrgAdmin}},
		"team":     {TokenID: uuid.New(), OrgID: orgID, Roles: []rbac.Role{rbac.RoleTeamOwner}},
	}
	handler := New(Deps{
		Logger:   slog.New(slog.NewJSONHandler(io.Discard, nil)),
		Auth:     tokens,
		Settings: fake,
	})

	request := func(method, path, token string, body any) *httptest.ResponseRecorder {
		var reader io.Reader
		if body != nil {
			raw, err := json.Marshal(body)
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
			reader = bytes.NewReader(raw)
		}
		req := httptest.NewRequest(method, path, reader)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if token != "" {
			req.Header.Set(authorizationHeader, "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	for _, token := range []string{"org", "team"} {
		if rec := request(http.MethodGet, "/api/v1/settings", token, nil); rec.Code != http.StatusForbidden {
			t.Errorf("%s settings status = %d, want 403", token, rec.Code)
		}
	}

	rec := request(http.MethodGet, "/api/v1/settings", "platform", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET settings = %d: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, secret := range []string{"super-secret", "client-secret", "hooks.example.com"} {
		if strings.Contains(body, secret) {
			t.Errorf("secret %q leaked into response", secret)
		}
	}
	if !strings.Contains(body, `"has_password":true`) || !strings.Contains(body, `"has_webhook":true`) {
		t.Errorf("response misses secret flags: %s", body)
	}
	if !strings.Contains(body, `"smtp_insecure_skip_verify":true`) {
		t.Errorf("response misses smtp_insecure_skip_verify: %s", body)
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("Cache-Control = %q", rec.Header().Get("Cache-Control"))
	}

	rec = request(http.MethodPut, "/api/v1/settings", "platform", map[string]any{
		"smtp_addr":                 "smtp.db:25",
		"smtp_insecure_skip_verify": true,
	})
	if rec.Code != http.StatusOK || !fake.updated {
		t.Fatalf("PUT settings = %d, updated=%v: %s", rec.Code, fake.updated, rec.Body.String())
	}
	if fake.lastPatch.SMTPAddr == nil || *fake.lastPatch.SMTPAddr != "smtp.db:25" {
		t.Errorf("patch = %+v", fake.lastPatch)
	}
	if fake.lastPatch.SMTPInsecureSkipVerify == nil || !*fake.lastPatch.SMTPInsecureSkipVerify {
		t.Errorf("smtp_insecure_skip_verify patch = %v", fake.lastPatch.SMTPInsecureSkipVerify)
	}

	if rec := request(http.MethodPost, "/api/v1/settings/test/smtp", "platform", map[string]string{"to": "ops@example.com"}); rec.Code != http.StatusNoContent {
		t.Fatalf("test smtp = %d: %s", rec.Code, rec.Body.String())
	}
	if fake.lastTo != "ops@example.com" {
		t.Errorf("smtp to = %q", fake.lastTo)
	}
	if rec := request(http.MethodPost, "/api/v1/settings/test/oidc", "platform", nil); rec.Code != http.StatusNoContent {
		t.Fatalf("test oidc = %d", rec.Code)
	}
	if rec := request(http.MethodPost, "/api/v1/settings/test/webhook", "platform", map[string]string{"kind": "max"}); rec.Code != http.StatusNoContent {
		t.Fatalf("test webhook = %d", rec.Code)
	}
	if fake.lastKind != "max" {
		t.Errorf("webhook kind = %q", fake.lastKind)
	}
}
