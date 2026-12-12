package web

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"cms/internal/certificates"
	"cms/internal/domain"
)

func TestIssuersPage(t *testing.T) {
	env := newWebTestEnv(t)
	org, _ := env.seedCertificates(t)
	env.certs.issuerInfos = map[uuid.UUID][]certificates.IssuerInfo{
		org.ID: {{
			ID:           uuid.New(),
			OrgID:        org.ID,
			Name:         "letsencrypt",
			Type:         certificates.IssuerTypeLetsEncrypt,
			DirectoryURL: "https://acme-v02.api.letsencrypt.org/directory",
			CreatedAt:    time.Now().UTC(),
		}},
	}

	session, _, _ := env.login(t, env.admin.Email, "")
	rec := env.request(t, http.MethodGet, "/issuers", nil, session)
	assertStatus(t, rec, http.StatusOK)

	body := rec.Body.String()
	assertContains(t, body, "ACME-аккаунты")
	assertContains(t, body, "letsencrypt")
	assertContains(t, body, "https://acme-v02.api.letsencrypt.org/directory")
	assertContains(t, body, `name="type"`)
	assertContains(t, body, `name="directory_url"`)
	assertContains(t, body, `name="org_id"`)
}

func TestCreateIssuerFromUI(t *testing.T) {
	env := newWebTestEnv(t)
	org, _ := env.seedCertificates(t)
	env.certs.issuerInitResult = certificates.InitIssuerResult{
		IssuerID:     uuid.New(),
		Name:         "custom-acme",
		Type:         certificates.IssuerTypeCustomACME,
		DirectoryURL: "https://acme.example.com/directory",
	}

	session, csrf, _ := env.login(t, env.admin.Email, "")
	form := url.Values{
		"csrf":          {csrf},
		"org_id":        {org.ID.String()},
		"name":          {"custom-acme"},
		"type":          {certificates.IssuerTypeCustomACME},
		"email":         {"ssl@example.com"},
		"directory_url": {"https://acme.example.com/directory"},
	}
	rec := env.request(t, http.MethodPost, "/issuers", form, session)
	assertStatus(t, rec, http.StatusSeeOther)
	if location := rec.Header().Get("Location"); location != "/settings/pki/issuers" {
		t.Errorf("Location = %q", location)
	}
	if env.certs.lastIssuerInit.OrgID != org.ID {
		t.Errorf("org = %s", env.certs.lastIssuerInit.OrgID)
	}
	if env.certs.lastIssuerInit.Type != certificates.IssuerTypeCustomACME {
		t.Errorf("type = %q", env.certs.lastIssuerInit.Type)
	}
	if env.certs.lastIssuerInit.ActorType != "user" {
		t.Errorf("actor type = %q", env.certs.lastIssuerInit.ActorType)
	}

	env.certs.issuerInitErr = domain.Conflict("issuer_conflict", "issuer conflict")
	conflict := env.request(t, http.MethodPost, "/issuers", form, session)
	assertStatus(t, conflict, http.StatusConflict)
	assertContains(t, conflict.Body.String(), "уже существует с другим типом")
}

func TestCertificateNewUsesIssuerSelect(t *testing.T) {
	env := newWebTestEnv(t)
	org, _ := env.seedCertificates(t)
	env.certs.issuerInfos = map[uuid.UUID][]certificates.IssuerInfo{
		org.ID: {{
			ID:           uuid.New(),
			OrgID:        org.ID,
			Name:         "le-staging",
			Type:         certificates.IssuerTypeLetsEncryptStaging,
			DirectoryURL: "https://acme-staging-v02.api.letsencrypt.org/directory",
		}},
	}

	session, _, _ := env.login(t, env.admin.Email, "")
	rec := env.request(t, http.MethodGet, "/certificates/new", nil, session)
	assertStatus(t, rec, http.StatusOK)
	body := rec.Body.String()
	assertContains(t, body, `<select name="issuer"`)
	assertContains(t, body, `le-staging (letsencrypt_staging)`)
	if strings.Contains(body, `<input type="text" name="issuer"`) {
		t.Error("issuer is still rendered as a text input")
	}
}

func TestCertificateNewWithoutIssuers(t *testing.T) {
	env := newWebTestEnv(t)
	env.seedCertificates(t)

	session, _, _ := env.login(t, env.admin.Email, "")
	rec := env.request(t, http.MethodGet, "/certificates/new", nil, session)
	assertStatus(t, rec, http.StatusOK)
	body := rec.Body.String()
	assertContains(t, body, "У выбранной организации нет")
	assertContains(t, body, "disabled")
	assertContains(t, body, `href="/settings/pki/issuers"`)
}

func TestCreateIssuerPageError(t *testing.T) {
	env := newWebTestEnv(t)
	org, _ := env.seedCertificates(t)
	env.certs.issuerInitErr = domain.Validation(domain.FieldError{
		Field:   "directory_url",
		Message: "bad URL",
	})

	session, csrf, _ := env.login(t, env.admin.Email, "")
	form := url.Values{
		"csrf":          {csrf},
		"org_id":        {org.ID.String()},
		"name":          {"custom"},
		"type":          {certificates.IssuerTypeCustomACME},
		"email":         {"ssl@example.com"},
		"directory_url": {"http://localhost/directory"},
	}
	rec := env.request(t, http.MethodPost, "/issuers", form, session)
	assertStatus(t, rec, http.StatusBadRequest)
	assertContains(t, rec.Body.String(), "https без localhost")
}
