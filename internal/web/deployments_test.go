package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"cms/internal/certificates"
	"cms/internal/deploy"
	"cms/internal/domain"
	"cms/internal/store"
)

// fakeDeploymentService — in-memory DeploymentService для UI-тестов.
type fakeDeploymentService struct {
	items     []deploy.Deployment
	created   []deploy.CreateRequest
	updated   []deploy.UpdateRequest
	deleted   []uuid.UUID
	run       []deploy.RunRequest
	bundle    deploy.AgentBundle
	bundleErr error
	bundleReq []deploy.BundleRequest
}

func (f *fakeDeploymentService) Create(_ context.Context, req deploy.CreateRequest) (deploy.Deployment, error) {
	f.created = append(f.created, req)
	return deploy.Deployment{
		Deployment: store.Deployment{
			ID:            uuid.New(),
			OrgID:         req.OrgID,
			CertificateID: req.CertificateID,
			Name:          req.Name,
			TargetType:    deploy.TargetPull,
			Format:        req.Format,
			Enabled:       true,
			AutoDeploy:    req.AutoDeploy,
		},
		CertificateDomain: "example.com",
	}, nil
}

// Update изменяет deployment и запоминает запрос.
func (f *fakeDeploymentService) Update(_ context.Context, req deploy.UpdateRequest) (deploy.Deployment, error) {
	f.updated = append(f.updated, req)
	for _, item := range f.items {
		if item.ID == req.DeploymentID && item.OrgID == req.OrgID {
			return item, nil
		}
	}
	return deploy.Deployment{}, domain.NotFound("deployment_not_found", "deployment not found")
}

// Run ставит задачу и запоминает запрос.
func (f *fakeDeploymentService) Run(_ context.Context, req deploy.RunRequest) (deploy.RunResult, error) {
	f.run = append(f.run, req)
	for _, item := range f.items {
		if item.ID == req.DeploymentID && item.OrgID == req.OrgID {
			return deploy.RunResult{JobID: uuid.New(), Created: true}, nil
		}
	}
	return deploy.RunResult{}, domain.NotFound("deployment_not_found", "deployment not found")
}

func (f *fakeDeploymentService) ListAll(_ context.Context, _ int32) ([]deploy.Deployment, error) {
	return f.items, nil
}

func (f *fakeDeploymentService) ListByCertificate(_ context.Context, certificateID uuid.UUID) ([]deploy.Deployment, error) {
	var items []deploy.Deployment
	for _, item := range f.items {
		if item.CertificateID == certificateID {
			items = append(items, item)
		}
	}
	return items, nil
}

func (f *fakeDeploymentService) GetAny(_ context.Context, id uuid.UUID) (deploy.Deployment, error) {
	for _, item := range f.items {
		if item.ID == id {
			return item, nil
		}
	}
	return deploy.Deployment{}, domain.NotFound("deployment_not_found", "deployment not found")
}

func (f *fakeDeploymentService) Delete(_ context.Context, orgID, id uuid.UUID) error {
	for _, item := range f.items {
		if item.ID == id && item.OrgID == orgID {
			f.deleted = append(f.deleted, id)
			return nil
		}
	}
	return domain.NotFound("deployment_not_found", "deployment not found")
}

func (f *fakeDeploymentService) Bundle(_ context.Context, req deploy.BundleRequest) (deploy.AgentBundle, error) {
	f.bundleReq = append(f.bundleReq, req)
	if f.bundleErr != nil {
		return deploy.AgentBundle{}, f.bundleErr
	}
	return f.bundle, nil
}

// testDeployment собирает deployment для UI-тестов.
func testDeployment(orgID, certificateID uuid.UUID) deploy.Deployment {
	now := time.Now().UTC()
	return deploy.Deployment{
		Deployment: store.Deployment{
			ID:            uuid.New(),
			OrgID:         orgID,
			CertificateID: certificateID,
			Name:          "nginx-site",
			TargetType:    deploy.TargetPull,
			Format:        "pem",
			Enabled:       true,
			LastRunAt:     pgtype.Timestamptz{Time: now, Valid: true},
			LastStatus:    webStringPointer("success"),
		},
		CertificateDomain: "example.com",
		OrganizationName:  "Acme",
	}
}

func TestDeploymentsPage(t *testing.T) {
	env := newWebTestEnv(t)
	org, team := env.seedCertificates(t)
	card := testCard(org.ID, team.ID)
	env.certs.card = card
	env.certs.summaries = []certificates.CertificateSummary{{
		ID:            card.Certificate.ID,
		PrimaryDomain: card.Certificate.PrimaryDomain,
		Sans:          card.Certificate.Sans,
		Status:        "active",
		OrgName:       org.Name,
	}}
	env.deploy.items = []deploy.Deployment{testDeployment(org.ID, card.Certificate.ID)}

	session, _, _ := env.login(t, env.admin.Email, "/deployments")
	rec := env.request(t, http.MethodGet, "/deployments", nil, session)
	assertStatus(t, rec, http.StatusOK)

	body := rec.Body.String()
	assertContains(t, body, "Раздача сертификатов")
	assertContains(t, body, "nginx-site")
	assertContains(t, body, "Успешно")
	assertContains(t, body, "example.com")
	assertContains(t, body, `href="/deployments"`)

	// В списке сначала название раздачи, затем сертификат.
	nameIdx := strings.Index(body, "<th>Название</th>")
	certIdx := strings.Index(body, "<th>Сертификат</th>")
	if nameIdx < 0 || certIdx < 0 {
		t.Fatalf("deployment table headers not found: name=%d cert=%d", nameIdx, certIdx)
	}
	if nameIdx > certIdx {
		t.Error("deployment name column must precede the certificate column")
	}
}

func TestDeploymentCreateFromUI(t *testing.T) {
	env := newWebTestEnv(t)
	org, team := env.seedCertificates(t)
	card := testCard(org.ID, team.ID)
	env.certs.card = card

	session, csrf, _ := env.login(t, env.admin.Email, "/deployments")
	form := url.Values{
		"csrf":           {csrf},
		"certificate_id": {card.Certificate.ID.String()},
		"name":           {"nginx-site"},
		"format":         {"pem"},
	}
	rec := env.request(t, http.MethodPost, "/deployments", form, session)
	assertStatus(t, rec, http.StatusSeeOther)
	if rec.Header().Get("Location") != "/deployments" {
		t.Errorf("Location = %q", rec.Header().Get("Location"))
	}
	if len(env.deploy.created) != 1 {
		t.Fatalf("created = %d, want 1", len(env.deploy.created))
	}
	if env.deploy.created[0].OrgID != org.ID {
		t.Errorf("org = %s, want %s", env.deploy.created[0].OrgID, org.ID)
	}
	if !env.audit.hasAction("deployment.created") {
		t.Error("deployment.created audit event is missing")
	}
}

func TestDeploymentBundleAndDeleteFromUI(t *testing.T) {
	env := newWebTestEnv(t)
	org, team := env.seedCertificates(t)
	card := testCard(org.ID, team.ID)
	item := testDeployment(org.ID, card.Certificate.ID)
	env.deploy.items = []deploy.Deployment{item}
	env.deploy.bundle = deploy.AgentBundle{
		Data:        []byte("bundle"),
		ContentType: "application/zip",
		Filename:    "bundle.zip",
		Format:      "pem",
		ETag:        "fp-1",
	}

	session, csrf, _ := env.login(t, env.admin.Email, "/deployments")

	rec := env.request(t, http.MethodPost, "/deployments/"+item.ID.String()+"/bundle",
		url.Values{"csrf": {csrf}}, session)
	assertStatus(t, rec, http.StatusOK)
	if rec.Body.String() != "bundle" {
		t.Errorf("body = %q", rec.Body.String())
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("Cache-Control = %q", rec.Header().Get("Cache-Control"))
	}
	if !env.audit.hasAction("deployment.bundle") {
		t.Error("deployment.bundle audit event is missing")
	}

	rec = env.request(t, http.MethodPost, "/deployments/"+item.ID.String()+"/delete",
		url.Values{"csrf": {csrf}}, session)
	assertStatus(t, rec, http.StatusSeeOther)
	if len(env.deploy.deleted) != 1 || env.deploy.deleted[0] != item.ID {
		t.Errorf("deleted = %v", env.deploy.deleted)
	}
	if !env.audit.hasAction("deployment.deleted") {
		t.Error("deployment.deleted audit event is missing")
	}
}

func TestCertificatePageHidesDeployments(t *testing.T) {
	env := newWebTestEnv(t)
	org, team := env.seedCertificates(t)
	card := testCard(org.ID, team.ID)
	env.certs.card = card
	item := testDeployment(org.ID, card.Certificate.ID)
	item.TargetType = deploy.TargetSSH
	env.deploy.items = []deploy.Deployment{item}

	session, _, _ := env.login(t, env.admin.Email, "")
	rec := env.request(t, http.MethodGet, "/certificates/"+card.Certificate.ID.String(), nil, session)
	assertStatus(t, rec, http.StatusOK)
	body := rec.Body.String()
	if strings.Contains(body, "/deployments/"+item.ID.String()) {
		t.Error("certificate page still shows deployments")
	}
}

// deploymentConfigValue читает одно поле сохранённой конфигурации.
func deploymentConfigValue(t *testing.T, raw []byte, key string) string {
	t.Helper()
	config, err := deploy.Config(raw)
	if err != nil {
		t.Fatalf("Config: %v", err)
	}
	return config[key]
}

func TestDeploymentCreateSSHFromUI(t *testing.T) {
	env := newWebTestEnv(t)
	org, team := env.seedCertificates(t)
	card := testCard(org.ID, team.ID)
	env.certs.card = card

	session, csrf, _ := env.login(t, env.admin.Email, "/deployments")
	form := url.Values{
		"csrf":                     {csrf},
		"certificate_id":           {card.Certificate.ID.String()},
		"name":                     {"ssh-site"},
		"target_type":              {"ssh"},
		"format":                   {"pem"},
		"auto_deploy":              {"1"},
		"ssh_host":                 {"deploy.example.com"},
		"ssh_port":                 {"2222"},
		"ssh_user":                 {"deployer"},
		"ssh_remote_cert":          {"/etc/nginx/ssl/site.crt"},
		"ssh_remote_key":           {"/etc/nginx/ssl/site.key"},
		"ssh_host_key_fingerprint": {"SHA256:abc"},
		"ssh_pre_commands":         {"nginx -t\nsystemctl reload nginx"},
		"ssh_private_key":          {"-----BEGIN KEY-----"},
	}
	rec := env.request(t, http.MethodPost, "/deployments", form, session)
	assertStatus(t, rec, http.StatusSeeOther)
	if len(env.deploy.created) != 1 {
		t.Fatalf("created = %d, want 1", len(env.deploy.created))
	}
	created := env.deploy.created[0]
	if created.TargetType != deploy.TargetSSH || !created.AutoDeploy {
		t.Errorf("created = %+v", created)
	}
	if created.OrgID != org.ID || created.CertificateID != card.Certificate.ID {
		t.Errorf("org/certificate = %s/%s", created.OrgID, created.CertificateID)
	}
	if host := deploymentConfigValue(t, created.Config, "host"); host != "deploy.example.com" {
		t.Errorf("host = %q", host)
	}
	if commands := deploymentConfigValue(t, created.Config, "pre_commands"); commands != `[["nginx","-t"],["systemctl","reload","nginx"]]` {
		t.Errorf("pre_commands = %q", commands)
	}
	var secret map[string]string
	if err := json.Unmarshal(created.Secret, &secret); err != nil {
		t.Fatalf("secret json: %v", err)
	}
	if secret["private_key"] == "" {
		t.Errorf("secret = %v", secret)
	}
	if !env.audit.hasAction("deployment.created") {
		t.Error("deployment.created audit event is missing")
	}
}

func TestDeploymentDetailPage(t *testing.T) {
	env := newWebTestEnv(t)
	org, team := env.seedCertificates(t)
	card := testCard(org.ID, team.ID)
	item := testDeployment(org.ID, card.Certificate.ID)
	item.Runs = []store.DeploymentRun{{
		ID: uuid.New(), DeploymentID: item.ID, OrgID: org.ID, Status: "success",
		Message: "applied", FinishedAt: pgtype.Timestamptz{Time: time.Now().UTC(), Valid: true},
	}}
	env.deploy.items = []deploy.Deployment{item}

	session, _, _ := env.login(t, env.admin.Email, "/deployments")
	rec := env.request(t, http.MethodGet, "/deployments/"+item.ID.String(), nil, session)
	assertStatus(t, rec, http.StatusOK)
	body := rec.Body.String()
	assertContains(t, body, item.Name)
	assertContains(t, body, "История запусков")
	assertContains(t, body, "Аудит раздачи")
	assertContains(t, body, "Успешно")
	assertContains(t, body, "Acme")
}

func TestDeploymentEditKeepsSecretWhenEmpty(t *testing.T) {
	env := newWebTestEnv(t)
	org, team := env.seedCertificates(t)
	card := testCard(org.ID, team.ID)
	item := testDeployment(org.ID, card.Certificate.ID)
	item.TargetType = deploy.TargetSSH
	item.Config = []byte(`{"host":"old.example.com","user":"deployer","pre_commands":[["nginx","-t"]]}`)
	env.deploy.items = []deploy.Deployment{item}

	session, csrf, _ := env.login(t, env.admin.Email, "/deployments")

	rec := env.request(t, http.MethodGet, "/deployments/"+item.ID.String()+"/edit", nil, session)
	assertStatus(t, rec, http.StatusOK)
	page := rec.Body.String()
	assertContains(t, page, `value="old.example.com"`)
	assertContains(t, page, `name="ssh_key_id"`)
	assertContains(t, page, `name="ssh_location_id"`)

	form := url.Values{
		"csrf":                     {csrf},
		"name":                     {"renamed-site"},
		"target_type":              {"ssh"},
		"format":                   {"pem"},
		"enabled":                  {"1"},
		"ssh_host":                 {"new.example.com"},
		"ssh_user":                 {"deployer"},
		"ssh_remote_cert":          {"/etc/nginx/ssl/site.crt"},
		"ssh_remote_key":           {"/etc/nginx/ssl/site.key"},
		"ssh_host_key_fingerprint": {"SHA256:abc"},
		"ssh_pre_commands":         {"nginx -t"},
	}
	rec = env.request(t, http.MethodPost, "/deployments/"+item.ID.String()+"/update", form, session)
	assertStatus(t, rec, http.StatusSeeOther)
	if len(env.deploy.updated) != 1 {
		t.Fatalf("updated = %d, want 1", len(env.deploy.updated))
	}
	updated := env.deploy.updated[0]
	if updated.Secret != nil {
		t.Errorf("empty secret field replaced the secret: %q", updated.Secret)
	}
	if updated.Name == nil || *updated.Name != "renamed-site" {
		t.Errorf("name = %v", updated.Name)
	}
	if host := deploymentConfigValue(t, updated.Config, "host"); host != "new.example.com" {
		t.Errorf("host = %q", host)
	}
	if !env.audit.hasAction("deployment.updated") {
		t.Error("deployment.updated audit event is missing")
	}
}

func TestDeploymentRunFromUI(t *testing.T) {
	env := newWebTestEnv(t)
	org, team := env.seedCertificates(t)
	card := testCard(org.ID, team.ID)
	item := testDeployment(org.ID, card.Certificate.ID)
	item.TargetType = deploy.TargetSSH
	env.deploy.items = []deploy.Deployment{item}

	session, csrf, _ := env.login(t, env.admin.Email, "/deployments")
	rec := env.request(t, http.MethodPost, "/deployments/"+item.ID.String()+"/run", url.Values{
		"csrf": {csrf},
		"next": {"/certificates/" + card.Certificate.ID.String()},
	}, session)
	assertStatus(t, rec, http.StatusSeeOther)
	if got := rec.Header().Get("Location"); got != "/certificates/"+card.Certificate.ID.String() {
		t.Errorf("Location = %q", got)
	}
	if len(env.deploy.run) != 1 || env.deploy.run[0].DeploymentID != item.ID {
		t.Errorf("run requests = %+v", env.deploy.run)
	}
	if !env.audit.hasAction("deployment.run") {
		t.Error("deployment.run audit event is missing")
	}
}
