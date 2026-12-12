// Package dnsprovider описывает типы DNS-провайдеров и собирает их
// challenge.Provider по сохранённой учётной записи.
package dnsprovider

import (
	"fmt"
	"sort"
	"strings"

	"github.com/go-acme/lego/v5/challenge"

	"cms/internal/domain"
)

// Field описывает поле конфигурации провайдера для API/UI.
type Field struct {
	Key      string `json:"key"`
	Label    string `json:"label"`
	Secret   bool   `json:"secret"`
	Required bool   `json:"required"`
}

// Provider — тип DNS-провайдера. Новые провайдеры добавляются файлом и
// регистрацией в Registry, без изменения схемы БД.
type Provider interface {
	Type() string
	Title() string
	Fields() []Field
	Validate(config map[string]string) error
	Challenge(config map[string]string) (challenge.Provider, error)
}

// Registry — реестр типов DNS-провайдеров.
type Registry struct {
	providers map[string]Provider
}

// NewRegistry создаёт реестр со встроенным reg.ru.
func NewRegistry() *Registry {
	registry := &Registry{providers: make(map[string]Provider)}
	registry.Register(regruProvider{})
	return registry
}

// Register добавляет провайдера; повторная регистрация заменяет предыдущую.
func (r *Registry) Register(provider Provider) {
	if provider == nil {
		return
	}
	r.providers[strings.ToLower(strings.TrimSpace(provider.Type()))] = provider
}

// Get возвращает провайдера по типу или dns_provider_unknown.
func (r *Registry) Get(providerType string) (Provider, error) {
	key := strings.ToLower(strings.TrimSpace(providerType))
	if provider, ok := r.providers[key]; ok {
		return provider, nil
	}
	return nil, domain.ValidationCode("dns_provider_unknown",
		fmt.Sprintf("DNS provider %q is not supported", providerType))
}

// List возвращает провайдеров в стабильном порядке.
func (r *Registry) List() []Provider {
	out := make([]Provider, 0, len(r.providers))
	for _, provider := range r.providers {
		out = append(out, provider)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Type() < out[j].Type() })
	return out
}

// Validate проверяет конфигурацию типа провайдера.
func (r *Registry) Validate(providerType string, config map[string]string) error {
	provider, err := r.Get(providerType)
	if err != nil {
		return err
	}
	return provider.Validate(config)
}

// Challenge собирает challenge.Provider для сохранённой конфигурации.
func (r *Registry) Challenge(providerType string, config map[string]string) (challenge.Provider, error) {
	provider, err := r.Get(providerType)
	if err != nil {
		return nil, err
	}
	if err := provider.Validate(config); err != nil {
		return nil, err
	}
	return provider.Challenge(config)
}

// ConfigError возвращает ошибку валидации поля провайдера.
func ConfigError(field, message string) error {
	return domain.ValidationCode("dns_account_invalid", message,
		domain.FieldError{Field: field, Message: message})
}
