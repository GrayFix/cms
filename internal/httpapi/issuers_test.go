package httpapi

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"cms/internal/certificates"
	"cms/internal/domain"
)

func TestListIssuersAPI(t *testing.T) {
	env := newCertTestEnv(t)
	now := time.Now().UTC()
	env.stub.issuerInfos = []certificates.IssuerInfo{{
		ID:           uuid.New(),
		OrgID:        env.orgID,
		Name:         "letsencrypt",
		Type:         certificates.IssuerTypeLetsEncrypt,
		DirectoryURL: "https://acme-v02.api.letsencrypt.org/directory",
		CreatedAt:    now,
	}}

	rec := env.request(t, http.MethodGet, "/api/v1/issuers", certAdminToken, nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	list := decodeJSON[issuerListResponse](t, rec)
	if len(list.Items) != 1 || list.Items[0].Name != "letsencrypt" {
		t.Fatalf("items = %+v", list.Items)
	}
	if list.Items[0].DirectoryURL == "" {
		t.Error("directory_url is empty")
	}
	body := rec.Body.String()
	for _, secret := range []string{"account_key_enc", "kek_id", "registration_url"} {
		if strings.Contains(body, secret) {
			t.Errorf("response contains secret field %q", secret)
		}
	}

	noScope := env.request(t, http.MethodGet, "/api/v1/issuers", certReadToken, nil, nil)
	assertProblem(t, noScope, http.StatusForbidden, "forbidden")

	invalidOrg := env.request(t, http.MethodGet, "/api/v1/issuers?org_id=bad", certAdminToken, nil, nil)
	assertProblem(t, invalidOrg, http.StatusBadRequest, "validation_failed")
}

func TestCreateIssuerAPI(t *testing.T) {
	env := newCertTestEnv(t)
	issuerID := uuid.New()
	env.stub.issuerInit = certificates.InitIssuerResult{
		IssuerID:     issuerID,
		Name:         "le-staging",
		Type:         certificates.IssuerTypeLetsEncryptStaging,
		DirectoryURL: "https://acme-staging-v02.api.letsencrypt.org/directory",
	}

	body := map[string]any{
		"name":          "le-staging",
		"type":          certificates.IssuerTypeLetsEncryptStaging,
		"email":         "ssl@example.com",
		"directory_url": "https://acme-staging-v02.api.letsencrypt.org/directory",
	}
	rec := env.request(t, http.MethodPost, "/api/v1/issuers", certAdminToken, body, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	created := decodeJSON[issuerResponse](t, rec)
	if created.ID != issuerID || created.Name != "le-staging" {
		t.Errorf("created = %+v", created)
	}
	if env.stub.lastIssuerInit.OrgID != env.orgID {
		t.Errorf("org = %s, want %s", env.stub.lastIssuerInit.OrgID, env.orgID)
	}
	if env.stub.lastIssuerInit.Email != "ssl@example.com" {
		t.Errorf("email = %q", env.stub.lastIssuerInit.Email)
	}

	otherOrg := uuid.New()
	platformBody := map[string]any{
		"org_id": otherOrg.String(),
		"name":   "le-staging",
		"type":   certificates.IssuerTypeLetsEncryptStaging,
		"email":  "ssl@example.com",
	}
	platform := env.request(t, http.MethodPost, "/api/v1/issuers", certPlatformToken, platformBody, nil)
	if platform.Code != http.StatusCreated {
		t.Fatalf("platform create status = %d: %s", platform.Code, platform.Body.String())
	}
	if env.stub.lastIssuerInit.OrgID != otherOrg {
		t.Errorf("platform org = %s, want %s", env.stub.lastIssuerInit.OrgID, otherOrg)
	}

	forbidden := env.request(t, http.MethodPost, "/api/v1/issuers", certAdminToken, platformBody, nil)
	assertProblem(t, forbidden, http.StatusNotFound, "organization_not_found")

	noScope := env.request(t, http.MethodPost, "/api/v1/issuers", certReadToken, body, nil)
	assertProblem(t, noScope, http.StatusForbidden, "forbidden")

	env.stub.issuerErr = domain.Conflict("issuer_conflict", "issuer conflict")
	conflict := env.request(t, http.MethodPost, "/api/v1/issuers", certAdminToken, body, nil)
	assertProblem(t, conflict, http.StatusConflict, "issuer_conflict")
}

func TestGetIssuerAPI(t *testing.T) {
	env := newCertTestEnv(t)
	issuerID := uuid.New()
	env.stub.issuerInfo = certificates.IssuerInfo{
		ID:           issuerID,
		OrgID:        env.orgID,
		Name:         "custom",
		Type:         certificates.IssuerTypeCustomACME,
		DirectoryURL: "https://acme.example.com/directory",
	}
	rec := env.request(t, http.MethodGet, "/api/v1/issuers/"+issuerID.String(), certAdminToken, nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	got := decodeJSON[issuerResponse](t, rec)
	if got.DirectoryURL != "https://acme.example.com/directory" {
		t.Errorf("directory_url = %q", got.DirectoryURL)
	}

	env.stub.issuerErr = domain.NotFound("issuer_not_found", "issuer not found")
	missing := env.request(t, http.MethodGet, "/api/v1/issuers/"+uuid.NewString(), certAdminToken, nil, nil)
	assertProblem(t, missing, http.StatusNotFound, "issuer_not_found")
}
