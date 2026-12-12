package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"

	"cms/internal/invitations"
	"cms/internal/rbac"
)

// fakeInvitationAPI — стаб InvitationService для HTTP-тестов.
type fakeInvitationAPI struct {
	items   []invitations.Invitation
	err     error
	lastOrg uuid.UUID
	deleted uuid.UUID
}

func (f *fakeInvitationAPI) Create(_ context.Context, _ rbac.Principal, orgID uuid.UUID, req invitations.CreateRequest) (invitations.Invitation, string, error) {
	if f.err != nil {
		return invitations.Invitation{}, "", f.err
	}
	f.lastOrg = orgID
	item := invitations.Invitation{
		ID: uuid.New(), OrgID: orgID, Email: req.Email, Role: req.Role, TeamID: req.TeamID,
		ExpiresAt: time.Now().UTC().Add(time.Hour), CreatedAt: time.Now().UTC(),
	}
	f.items = append(f.items, item)
	return item, "raw-token", nil
}

func (f *fakeInvitationAPI) List(context.Context, rbac.Principal, uuid.UUID) ([]invitations.Invitation, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.items, nil
}

func (f *fakeInvitationAPI) Delete(_ context.Context, _ rbac.Principal, _, id uuid.UUID) error {
	if f.err != nil {
		return f.err
	}
	f.deleted = id
	return nil
}

func TestInvitationsAPI(t *testing.T) {
	orgID := uuid.New()
	fake := &fakeInvitationAPI{}
	tokens := stubAuthenticator{
		"admin": {TokenID: uuid.New(), OrgID: orgID, Scopes: []string{"admin"}},
	}
	handler := New(Deps{
		Logger:      slog.New(slog.NewJSONHandler(io.Discard, nil)),
		Auth:        tokens,
		Invitations: fake,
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

	if rec := request(http.MethodPost, "/api/v1/invitations", "", map[string]string{"email": "u@example.com", "role": "org_auditor"}); rec.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous status = %d, want 401", rec.Code)
	}

	rec := request(http.MethodPost, "/api/v1/invitations", "admin", map[string]string{
		"email": "u@example.com", "role": "org_auditor",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create status = %d: %s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}
	var created invitationResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode create: %v", err)
	}
	if created.Token != "raw-token" || created.Email != "u@example.com" || created.OrgID != orgID {
		t.Errorf("created = %+v", created)
	}
	if fake.lastOrg != orgID {
		t.Errorf("org_id = %s, want token org %s", fake.lastOrg, orgID)
	}

	rec = request(http.MethodGet, "/api/v1/invitations", "admin", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("list status = %d: %s", rec.Code, rec.Body.String())
	}
	var list invitationListResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatalf("decode list: %v", err)
	}
	if len(list.Items) != 1 || list.Items[0].Token != "" {
		t.Errorf("list = %+v", list.Items)
	}

	id := uuid.New()
	if rec := request(http.MethodDelete, "/api/v1/invitations/"+id.String(), "admin", nil); rec.Code != http.StatusNoContent {
		t.Fatalf("delete status = %d", rec.Code)
	}
	if fake.deleted != id {
		t.Errorf("deleted = %s, want %s", fake.deleted, id)
	}
}
