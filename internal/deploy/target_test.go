package deploy

import (
	"context"
	"errors"
	"strings"
	"testing"

	"cms/internal/domain"
)

// validSSHConfig — минимальная корректная конфигурация SSH-цели.
func validSSHConfig() map[string]string {
	return map[string]string{
		"host":                 "deploy.example.com",
		"port":                 "2222",
		"user":                 "deployer",
		"remote_cert":          "/etc/nginx/ssl/site.crt",
		"remote_key":           "/etc/nginx/ssl/site.key",
		"remote_chain":         "/etc/nginx/ssl/site-chain.pem",
		"host_key_fingerprint": "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU",
	}
}

// validationFields возвращает ошибки полей доменной валидации.
func validationFields(err error) []domain.FieldError {
	var domainErr *domain.Error
	if errors.As(err, &domainErr) {
		return domainErr.Fields
	}
	return nil
}

func TestConfigFlattensJSONValues(t *testing.T) {
	config, err := Config([]byte(`{
		"host": "example.com",
		"port": 2222,
		"path_style": true,
		"prefix": "certs/",
		"pre_commands": [["nginx", "-t"]],
		"empty": null
	}`))
	if err != nil {
		t.Fatalf("Config: %v", err)
	}
	if config["host"] != "example.com" || config["prefix"] != "certs/" {
		t.Errorf("strings = %v", config)
	}
	if config["port"] != "2222" || config["path_style"] != "true" {
		t.Errorf("scalars = %v", config)
	}
	if config["pre_commands"] != `[["nginx","-t"]]` {
		t.Errorf("commands = %q", config["pre_commands"])
	}
	if config["empty"] != "" {
		t.Errorf("null = %q", config["empty"])
	}

	if _, err := Config(nil); err != nil {
		t.Errorf("empty config: %v", err)
	}
	if _, err := Config([]byte(`["x"]`)); !errors.Is(err, domain.ErrValidation) {
		t.Errorf("array config error = %v, want validation", err)
	}
	if _, err := Config([]byte(`{"x": {bad}`)); !errors.Is(err, domain.ErrValidation) {
		t.Errorf("broken config error = %v, want validation", err)
	}
}

func TestRegistryOnlyPushTypes(t *testing.T) {
	registry := NewRegistry()
	types := registry.Types()
	want := []string{TargetS3, TargetSSH, TargetWebhook}
	if len(types) != len(want) {
		t.Fatalf("types = %v, want %v", types, want)
	}
	for i := range want {
		if types[i] != want[i] {
			t.Fatalf("types = %v, want %v", types, want)
		}
	}

	if err := registry.Validate(TargetPull, nil); !errors.Is(err, domain.ErrValidation) {
		t.Errorf("pull validate error = %v, want validation", err)
	}
	if _, err := registry.Target(TargetPull, nil, nil); !errors.Is(err, domain.ErrValidation) {
		t.Errorf("pull target error = %v, want validation", err)
	}
}

func TestRegistryValidateKeepsConfigErrors(t *testing.T) {
	registry := NewRegistry()
	if err := registry.Validate(TargetSSH, validSSHConfig()); err != nil {
		t.Fatalf("valid config: %v", err)
	}

	tests := []struct {
		name   string
		mutate func(map[string]string)
		field  string
	}{
		{"no host", func(c map[string]string) { delete(c, "host") }, "config.host"},
		{"no user", func(c map[string]string) { delete(c, "user") }, "config.user"},
		{"no fingerprint", func(c map[string]string) { delete(c, "host_key_fingerprint") }, "config.host_key_fingerprint"},
		{"fingerprint without prefix", func(c map[string]string) { c["host_key_fingerprint"] = "abc" }, "config.host_key_fingerprint"},
		{"relative cert", func(c map[string]string) { c["remote_cert"] = "site.crt" }, "config.remote_cert"},
		{"path traversal", func(c map[string]string) { c["remote_key"] = "/etc/../etc/shadow" }, "config.remote_key"},
		{"bad port", func(c map[string]string) { c["port"] = "70000" }, "config.port"},
		{"host with scheme", func(c map[string]string) { c["host"] = "ssh://example.com" }, "config.host"},
		{"empty command", func(c map[string]string) { c["pre_commands"] = `[[]]` }, "config.pre_commands"},
		{"shell metacharacters", func(c map[string]string) {
			c["post_commands"] = `[["systemctl","reload; rm -rf /"]]`
		}, "config.post_commands"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			config := validSSHConfig()
			tc.mutate(config)
			err := registry.Validate(TargetSSH, config)
			if !errors.Is(err, domain.ErrValidation) {
				t.Fatalf("error = %v, want validation", err)
			}
			fields := validationFields(err)
			if len(fields) == 0 || fields[0].Field != tc.field {
				t.Errorf("fields = %+v, want %s", fields, tc.field)
			}
			if strings.Contains(err.Error(), "SHA256:47DEQ") && tc.field != "config.host_key_fingerprint" {
				t.Errorf("error leaks fingerprint: %v", err)
			}
		})
	}
}

func TestRegistryWebhookAllowlist(t *testing.T) {
	config := map[string]string{"url": "https://hooks.example.com/cms"}

	withoutAllowlist := NewRegistry()
	if err := withoutAllowlist.Validate(TargetWebhook, config); !errors.Is(err, domain.ErrValidation) {
		t.Errorf("empty allowlist error = %v, want validation", err)
	}

	withAllowlist := NewRegistry(WithWebhookAllowlist([]string{"hooks.example.com"}))
	if err := withAllowlist.Validate(TargetWebhook, config); err != nil {
		t.Errorf("allowed host error = %v", err)
	}
	if _, err := withAllowlist.Target(TargetWebhook, config, []byte(`{"secret":"s"}`)); err != nil {
		t.Errorf("Target: %v", err)
	}

	other := NewRegistry(WithWebhookAllowlist([]string{"hooks.example.com"}))
	if err := other.Validate(TargetWebhook, map[string]string{"url": "https://evil.example.com/cms"}); !errors.Is(err, domain.ErrValidation) {
		t.Errorf("foreign host error = %v, want validation", err)
	}
}

func TestRegistryWebhookAllowPrivate(t *testing.T) {
	config := map[string]string{"url": "https://127.0.0.1:9443/cms"}
	allowlist := []string{"127.0.0.1"}

	restricted := NewRegistry(WithWebhookAllowlist(allowlist))
	if err := restricted.Validate(TargetWebhook, config); !errors.Is(err, domain.ErrValidation) {
		t.Errorf("loopback error = %v, want validation", err)
	}

	permissive := NewRegistry(WithWebhookAllowlist(allowlist), WithWebhookAllowPrivate(true))
	if err := permissive.Validate(TargetWebhook, config); err != nil {
		t.Errorf("allowPrivate error = %v", err)
	}
	if _, err := permissive.Target(TargetWebhook, config, []byte(`{"secret":"s"}`)); err != nil {
		t.Errorf("Target: %v", err)
	}
}

func TestRegistryTargetRequiresSecret(t *testing.T) {
	registry := NewRegistry()
	config := validSSHConfig()

	if _, err := registry.Target(TargetSSH, config, nil); !errors.Is(err, domain.ErrValidation) {
		t.Errorf("no secret error = %v, want validation", err)
	}
	if _, err := registry.Target(TargetSSH, config, []byte(`{"private_key":"not a key"}`)); !errors.Is(err, domain.ErrValidation) {
		t.Errorf("broken key error = %v, want validation", err)
	}

	target, err := registry.Target(TargetSSH, config, []byte(`{"password":"topsecret"}`))
	if err != nil {
		t.Fatalf("password secret: %v", err)
	}
	if target.Type() != TargetSSH {
		t.Errorf("type = %q", target.Type())
	}
	if err := target.Validate(config); err != nil {
		t.Errorf("Validate: %v", err)
	}
}

// fakeTarget — target, который записывает Bundle и возвращает заданную ошибку.
type fakeTarget struct {
	targetType string
	delivered  []Bundle
	err        error
}

// Type возвращает тип цели.
func (f *fakeTarget) Type() string { return f.targetType }

// Validate принимает любую конфигурацию.
func (f *fakeTarget) Validate(map[string]string) error { return nil }

// Deliver записывает Bundle и возвращает заданную ошибку.
func (f *fakeTarget) Deliver(_ context.Context, b Bundle) error {
	f.delivered = append(f.delivered, b)
	return f.err
}

func TestRegistryDeliversWithConfiguredTarget(t *testing.T) {
	registry := NewRegistry()
	target := &fakeTarget{targetType: "fake"}
	registry.Register("fake", targetSpec{
		validate: func(map[string]string) error { return nil },
		new:      func(map[string]string, []byte) (Target, error) { return target, nil },
	})
	delivery, err := registry.Target("fake", map[string]string{}, nil)
	if err != nil {
		t.Fatalf("Target: %v", err)
	}
	if err := delivery.Deliver(context.Background(), Bundle{CertPEM: "CERT"}); err != nil {
		t.Fatalf("Deliver: %v", err)
	}
	if len(target.delivered) != 1 || target.delivered[0].CertPEM != "CERT" {
		t.Errorf("delivered = %+v", target.delivered)
	}
}
