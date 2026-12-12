package dnsprovider

import (
	"strings"
	"time"

	"github.com/go-acme/lego/v5/challenge"
	"github.com/go-acme/lego/v5/providers/dns/regru"
)

const (
	// TypeRegru — тип провайдера reg.ru.
	TypeRegru = "regru"

	// FieldUsername и FieldSecret — ключи конфигурации reg.ru.
	FieldUsername = "username"
	FieldSecret   = "secret"
)

// regruProvider — DNS-провайдер reg.ru.
type regruProvider struct{}

// Type возвращает машинный тип провайдера.
func (regruProvider) Type() string { return TypeRegru }

// Title возвращает человекочитаемое название.
func (regruProvider) Title() string { return "reg.ru" }

// Fields описывает поля учётной записи reg.ru.
func (regruProvider) Fields() []Field {
	return []Field{
		{Key: FieldUsername, Label: "Логин/аккаунт", Required: true},
		{Key: FieldSecret, Label: "Пароль/токен", Secret: true, Required: true},
	}
}

// Validate проверяет username и секрет.
func (regruProvider) Validate(config map[string]string) error {
	if strings.TrimSpace(config[FieldUsername]) == "" {
		return ConfigError(FieldUsername, "username is required")
	}
	if strings.TrimSpace(config[FieldSecret]) == "" {
		return ConfigError(FieldSecret, "secret is required")
	}
	return nil
}

// Challenge собирает reg.ru DNS-01 провайдера.
func (regruProvider) Challenge(config map[string]string) (challenge.Provider, error) {
	cfg := regru.NewDefaultConfig()
	cfg.Username = strings.TrimSpace(config[FieldUsername])
	cfg.Password = config[FieldSecret]
	cfg.PropagationTimeout = 2 * time.Minute
	cfg.PollingInterval = 5 * time.Second

	provider, err := regru.NewDNSProviderConfig(cfg)
	if err != nil {
		return nil, ConfigError(FieldSecret, "failed to configure reg.ru DNS provider")
	}
	return provider, nil
}
