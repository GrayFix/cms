package dnsprovider

import (
	"errors"
	"testing"

	"cms/internal/domain"
)

func TestRegistryRegru(t *testing.T) {
	registry := NewRegistry()

	provider, err := registry.Get("regru")
	if err != nil {
		t.Fatalf("Get(regru): %v", err)
	}
	if provider.Type() != TypeRegru || provider.Title() != "reg.ru" {
		t.Errorf("provider = %s/%s", provider.Type(), provider.Title())
	}

	fields := provider.Fields()
	if len(fields) != 2 {
		t.Fatalf("fields = %+v", fields)
	}
	if fields[0].Key != FieldUsername || fields[0].Secret || !fields[0].Required {
		t.Errorf("username field = %+v", fields[0])
	}
	if fields[1].Key != FieldSecret || !fields[1].Secret || !fields[1].Required {
		t.Errorf("secret field = %+v", fields[1])
	}

	if err := provider.Validate(map[string]string{
		FieldUsername: "user", FieldSecret: "secret",
	}); err != nil {
		t.Errorf("Validate: %v", err)
	}
	if err := provider.Validate(map[string]string{FieldUsername: "user"}); err == nil {
		t.Error("Validate accepted missing secret")
	}

	challengeProvider, err := provider.Challenge(map[string]string{
		FieldUsername: "user", FieldSecret: "secret",
	})
	if err != nil {
		t.Fatalf("Challenge: %v", err)
	}
	if challengeProvider == nil {
		t.Error("Challenge returned nil")
	}

	if list := registry.List(); len(list) != 1 || list[0].Type() != TypeRegru {
		t.Errorf("List = %+v", list)
	}
}

func TestRegistryUnknownProvider(t *testing.T) {
	registry := NewRegistry()

	_, err := registry.Get("unknown")
	var domainErr *domain.Error
	if !errors.As(err, &domainErr) || domainErr.Code != "dns_provider_unknown" {
		t.Fatalf("Get(unknown) error = %v, want dns_provider_unknown", err)
	}
	if !errors.Is(err, domain.ErrValidation) {
		t.Errorf("error kind = %v, want validation", err)
	}
}
