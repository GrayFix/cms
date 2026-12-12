package settings

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/google/uuid"

	"cms/internal/config"
	"cms/internal/domain"
	"cms/internal/keystore"
	"cms/internal/rbac"
)

type memRepository struct {
	rows map[string]Row
}

func newMemRepository() *memRepository {
	return &memRepository{rows: make(map[string]Row)}
}

func (m *memRepository) List(context.Context) ([]Row, error) {
	out := make([]Row, 0, len(m.rows))
	for _, row := range m.rows {
		out = append(out, row)
	}
	return out, nil
}

func (m *memRepository) Upsert(_ context.Context, rows []Row, _ uuid.UUID) error {
	for _, row := range rows {
		m.rows[row.Key] = row
	}
	return nil
}

type fakeRuntime struct {
	prepared Global
	applied  bool
	err      error
}

func (f *fakeRuntime) Prepare(_ context.Context, global Global) (func(), error) {
	f.prepared = global
	if f.err != nil {
		return nil, f.err
	}
	return func() { f.applied = true }, nil
}

func newTestService(t *testing.T) (*Service, *memRepository, *config.Config) {
	t.Helper()
	keys, err := keystore.New(make([]byte, keystore.KeySize), "test-kek")
	if err != nil {
		t.Fatalf("keystore: %v", err)
	}
	env := &config.Config{
		SMTPAddr: "smtp.env:587", SMTPFrom: "env@example.com",
		SMTPTLSMode:       "starttls",
		OIDCScopes:        []string{"openid", "profile"},
		LocalAdminEnabled: true,
	}
	repo := newMemRepository()
	return NewService(repo, keys, env), repo, env
}

func strPtr(value string) *string { return &value }
func boolPtr(value bool) *bool    { return &value }

func TestMergeDBOverEnv(t *testing.T) {
	service, repo, _ := newTestService(t)
	actor := rbac.Principal{UserID: uuid.New(), PlatformAdmin: true}

	if _, err := service.Update(context.Background(), actor, Patch{
		SMTPAddr: strPtr("smtp.db:2525"),
		SMTPFrom: strPtr("db@example.com"),
	}); err != nil {
		t.Fatalf("Update: %v", err)
	}
	state, err := service.State(context.Background())
	if err != nil {
		t.Fatalf("State: %v", err)
	}
	if state.Global.SMTPAddr != "smtp.db:2525" || state.Global.SMTPFrom != "db@example.com" {
		t.Errorf("global = %+v", state.Global)
	}
	if state.Metadata.Sources[KeySMTPAddr] != "db" {
		t.Errorf("source smtp.addr = %q, want db", state.Metadata.Sources[KeySMTPAddr])
	}
	row, ok := repo.rows[KeySMTPAddr]
	if !ok || len(row.ValueEnc) == 0 {
		t.Fatal("setting is not stored")
	}
	var envelope sealedValue
	if err := json.Unmarshal(row.ValueEnc, &envelope); err != nil {
		t.Fatalf("envelope: %v", err)
	}
	if string(row.ValueEnc) == "smtp.db:2525" {
		t.Fatal("setting is stored as plaintext")
	}
}

func TestEmptySecretDoesNotChange(t *testing.T) {
	service, _, _ := newTestService(t)
	actor := rbac.Principal{UserID: uuid.New(), PlatformAdmin: true}

	if _, err := service.Update(context.Background(), actor, Patch{
		SMTPPassword: strPtr("first-secret"),
	}); err != nil {
		t.Fatalf("first update: %v", err)
	}
	result, err := service.Update(context.Background(), actor, Patch{
		SMTPPassword: strPtr(""),
	})
	if err != nil {
		t.Fatalf("second update: %v", err)
	}
	if result.Global.SMTPPassword != "first-secret" {
		t.Errorf("password = %q, want unchanged", result.Global.SMTPPassword)
	}
	if len(result.ChangedKeys) != 0 {
		t.Errorf("changed keys = %v, want none", result.ChangedKeys)
	}
}

func TestSMTPInsecureSkipVerifyPersisted(t *testing.T) {
	service, _, _ := newTestService(t)
	actor := rbac.Principal{UserID: uuid.New(), PlatformAdmin: true}

	before, err := service.State(context.Background())
	if err != nil {
		t.Fatalf("state: %v", err)
	}
	if before.Global.SMTPInsecureSkipVerify {
		t.Fatal("smtp.insecure_skip_verify must default to false")
	}

	result, err := service.Update(context.Background(), actor, Patch{
		SMTPInsecureSkipVerify: boolPtr(true),
	})
	if err != nil {
		t.Fatalf("update: %v", err)
	}
	if !result.Global.SMTPInsecureSkipVerify {
		t.Error("result does not contain smtp.insecure_skip_verify")
	}
	found := false
	for _, key := range result.ChangedKeys {
		if key == KeySMTPInsecureSkipVerify {
			found = true
		}
	}
	if !found {
		t.Errorf("changed keys = %v, want %s", result.ChangedKeys, KeySMTPInsecureSkipVerify)
	}

	state, err := service.State(context.Background())
	if err != nil {
		t.Fatalf("state after update: %v", err)
	}
	if !state.Global.SMTPInsecureSkipVerify {
		t.Error("state does not contain smtp.insecure_skip_verify")
	}
}

func TestValidationRequiresOIDCForLocalAdmin(t *testing.T) {
	service, _, _ := newTestService(t)
	actor := rbac.Principal{UserID: uuid.New(), PlatformAdmin: true}

	_, err := service.Update(context.Background(), actor, Patch{
		OIDCEnabled:           boolPtr(false),
		OIDCLocalAdminEnabled: boolPtr(false),
	})
	if !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("error = %v, want validation", err)
	}
	_, err = service.Update(context.Background(), actor, Patch{
		OIDCEnabled: boolPtr(true),
	})
	if !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("OIDC without issuer error = %v, want validation", err)
	}
}

func TestUpdateAppliesRuntime(t *testing.T) {
	service, _, _ := newTestService(t)
	runtime := &fakeRuntime{}
	service.SetRuntime(runtime)
	actor := rbac.Principal{UserID: uuid.New(), PlatformAdmin: true}

	if _, err := service.Update(context.Background(), actor, Patch{
		SMTPAddr: strPtr("smtp.db:2525"), SMTPFrom: strPtr("db@example.com"),
	}); err != nil {
		t.Fatalf("Update: %v", err)
	}
	if !runtime.applied {
		t.Error("runtime was not applied")
	}
	if runtime.prepared.SMTPAddr != "smtp.db:2525" {
		t.Errorf("prepared addr = %q", runtime.prepared.SMTPAddr)
	}
}

func TestRuntimeFailureDoesNotWrite(t *testing.T) {
	service, repo, _ := newTestService(t)
	service.SetRuntime(&fakeRuntime{err: errors.New("oidc discovery failed")})
	actor := rbac.Principal{UserID: uuid.New(), PlatformAdmin: true}

	_, err := service.Update(context.Background(), actor, Patch{
		SMTPAddr: strPtr("smtp.db:2525"), SMTPFrom: strPtr("db@example.com"),
	})
	if !errors.Is(err, domain.ErrUnprocessable) {
		t.Fatalf("error = %v, want unprocessable", err)
	}
	if len(repo.rows) != 0 {
		t.Errorf("settings were written despite runtime error: %v", repo.rows)
	}
}

func TestOIDCChangeRequiresRestart(t *testing.T) {
	service, _, _ := newTestService(t)
	actor := rbac.Principal{UserID: uuid.New(), PlatformAdmin: true}

	result, err := service.Update(context.Background(), actor, Patch{
		OIDCIssuer: strPtr("https://adfs.example.com/adfs"),
	})
	if err != nil {
		t.Fatalf("Update: %v", err)
	}
	if !result.RequiresRestart {
		t.Error("OIDC change must require restart")
	}
}

func TestTestCommandsWithMissingConfiguration(t *testing.T) {
	service, _, env := newTestService(t)
	env.SMTPAddr = ""
	env.OIDCEnabled = false
	env.AlertWebhookURL = ""
	if err := service.TestSMTP(context.Background(), "ops@example.com"); !errors.Is(err, domain.ErrValidation) {
		t.Errorf("TestSMTP error = %v, want validation", err)
	}
	if err := service.TestOIDC(context.Background()); !errors.Is(err, domain.ErrValidation) {
		t.Errorf("TestOIDC error = %v, want validation", err)
	}
	if err := service.TestWebhook(context.Background(), "alert"); !errors.Is(err, domain.ErrValidation) {
		t.Errorf("TestWebhook error = %v, want validation", err)
	}
}
