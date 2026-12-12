package deploy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"

	"cms/internal/domain"
)

// Типы целей push-доставки. Тип pull обслуживается отдельным путём (bundle по
// API) и в push-registry не входит.
const (
	// TargetSSH — доставка по SSH/SFTP с атомарной заменой файлов.
	TargetSSH = "ssh"
	// TargetS3 — доставка в S3-совместимое хранилище.
	TargetS3 = "s3"
	// TargetWebhook — доставка POST'ом на HTTPS-эндпоинт.
	TargetWebhook = "webhook"
)

// Bundle — материалы сертификата для доставки на цель. KeyPEM содержит
// расшифрованный приватный ключ и существует только в памяти воркера.
type Bundle struct {
	CertPEM     string
	ChainPEM    string
	KeyPEM      string
	Fingerprint string
}

// Target — точка доставки сертификата. Конфигурация и секрет передаются в
// конструкторе target'а; Validate проверяет только несекретные поля, чтобы её
// можно было вызывать при создании deployment'а без секрета.
type Target interface {
	// Type возвращает тип цели (ssh, s3, webhook).
	Type() string
	// Validate проверяет несекретную конфигурацию.
	Validate(config map[string]string) error
	// Deliver доставляет сертификат. Ошибка не должна содержать секретов.
	Deliver(ctx context.Context, b Bundle) error
}

// targetSpec — конструктор и валидатор одного типа цели.
type targetSpec struct {
	// validate проверяет конфигурацию без секрета.
	validate func(config map[string]string) error
	// new создаёт target с расшифрованным секретом.
	new func(config map[string]string, secret []byte) (Target, error)
}

// Registry — набор поддерживаемых push-типов. Registry не хранит секретов:
// они передаются только в конструктор конкретного target'а.
type Registry struct {
	specs map[string]targetSpec
	mu    sync.RWMutex
	// webhookAllowlist — хосты, на которые разрешена webhook-доставка.
	webhookAllowlist []string
	// webhookAllowPrivate разрешает webhook на приватные и loopback-адреса.
	webhookAllowPrivate bool
}

// RegistryOption настраивает registry до регистрации типов.
type RegistryOption func(*Registry)

// WithWebhookAllowlist задаёт allowlist хостов для webhook-доставки (csv из
// CMS_DEPLOY_ALLOWED_HOSTS). Пустой список запрещает webhook-цели.
func WithWebhookAllowlist(hosts []string) RegistryOption {
	return func(registry *Registry) {
		registry.webhookAllowlist = append([]string(nil), hosts...)
	}
}

// SetWebhookAllowlist обновляет allowlist без пересоздания registry.
func (r *Registry) SetWebhookAllowlist(hosts []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.webhookAllowlist = append([]string(nil), hosts...)
}

// webhookPolicy возвращает текущие allowlist и флаг приватных адресов.
func (r *Registry) webhookPolicy() ([]string, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return append([]string(nil), r.webhookAllowlist...), r.webhookAllowPrivate
}

// WithWebhookAllowPrivate разрешает webhook-цели на приватные и loopback-адреса
// (CMS_DEPLOY_ALLOW_PRIVATE). По умолчанию такие адреса запрещены (SSRF).
func WithWebhookAllowPrivate(allow bool) RegistryOption {
	return func(registry *Registry) {
		registry.webhookAllowPrivate = allow
	}
}

// NewRegistry создаёт registry push-целей: ssh, s3 и webhook. pull в registry
// не входит — его бандл отдаётся агенту по API.
func NewRegistry(opts ...RegistryOption) *Registry {
	registry := &Registry{specs: make(map[string]targetSpec, 3), webhookAllowlist: nil}
	for _, option := range opts {
		if option != nil {
			option(registry)
		}
	}
	registry.Register(TargetSSH, targetSpec{
		validate: validateSSHConfig,
		new:      newSSHTarget,
	})
	registry.Register(TargetS3, targetSpec{
		validate: validateS3Config,
		new:      newS3Target,
	})
	// Webhook проверяет allowlist в момент создания цели: список берётся из
	// конфигурации сервиса, а не из запроса.
	registry.Register(TargetWebhook, targetSpec{
		validate: func(config map[string]string) error {
			hosts, allowPrivate := registry.webhookPolicy()
			return validateWebhookConfig(config, hosts, allowPrivate)
		},
		new: func(config map[string]string, secret []byte) (Target, error) {
			hosts, allowPrivate := registry.webhookPolicy()
			return newWebhookTarget(config, secret, hosts, allowPrivate)
		},
	})
	return registry
}

// Register добавляет тип цели. Повторная регистрация заменяет предыдущую;
// пустой тип и nil-конструктор игнорируются.
func (r *Registry) Register(targetType string, spec targetSpec) {
	targetType = normalizeTargetType(targetType)
	if targetType == "" || spec.validate == nil || spec.new == nil {
		return
	}
	r.specs[targetType] = spec
}

// Types возвращает поддерживаемые типы в алфавитном порядке.
func (r *Registry) Types() []string {
	types := make([]string, 0, len(r.specs))
	for targetType := range r.specs {
		types = append(types, targetType)
	}
	sort.Strings(types)
	return types
}

// Validate проверяет тип и несекретную конфигурацию цели. pull отклоняется:
// для него нет push-цели, бандл отдаётся по API.
func (r *Registry) Validate(targetType string, config map[string]string) error {
	spec, ok := r.specs[normalizeTargetType(targetType)]
	if !ok {
		return unsupportedTarget(targetType)
	}
	return spec.validate(config)
}

// Target создаёт цель с расшифрованным секретом. Секрет не сохраняется в
// registry и не попадает в тексты ошибок.
func (r *Registry) Target(targetType string, config map[string]string, secret []byte) (Target, error) {
	spec, ok := r.specs[normalizeTargetType(targetType)]
	if !ok {
		return nil, unsupportedTarget(targetType)
	}
	target, err := spec.new(config, secret)
	if err != nil {
		return nil, err
	}
	return target, nil
}

// Config возвращает несекретную конфигурацию deployment'а плоской картой:
// скаляры становятся строками, массивы и объекты — их JSON-представлением.
// Плоская карта выбрана как общий формат для всех типов целей.
func Config(raw []byte) (map[string]string, error) {
	config := make(map[string]string)
	if len(raw) == 0 {
		return config, nil
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return nil, domain.Validation(domain.FieldError{
			Field:   "config",
			Message: "config must be a JSON object",
		})
	}
	for name, value := range fields {
		flattened, err := flattenValue(value)
		if err != nil {
			return nil, domain.Validation(domain.FieldError{
				Field:   "config." + name,
				Message: "config value must be a scalar, array or object",
			})
		}
		config[name] = flattened
	}
	return config, nil
}

// flattenValue приводит значение jsonb к строке.
func flattenValue(raw json.RawMessage) (string, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return "", nil
	}
	switch trimmed[0] {
	case '"':
		var value string
		if err := json.Unmarshal(raw, &value); err != nil {
			return "", err
		}
		return value, nil
	case '{', '[':
		var compacted bytes.Buffer
		if err := json.Compact(&compacted, raw); err != nil {
			return "", err
		}
		return compacted.String(), nil
	default:
		var value any
		if err := json.Unmarshal(raw, &value); err != nil {
			return "", err
		}
		switch typed := value.(type) {
		case bool:
			return strconv.FormatBool(typed), nil
		case float64:
			return strconv.FormatFloat(typed, 'f', -1, 64), nil
		default:
			return "", fmt.Errorf("unsupported config value")
		}
	}
}

// normalizeTargetType приводит тип цели к нижнему регистру.
func normalizeTargetType(raw string) string {
	return strings.ToLower(strings.TrimSpace(raw))
}

// unsupportedTarget возвращает ошибку валидации для неизвестного типа.
func unsupportedTarget(targetType string) error {
	return domain.Validation(domain.FieldError{
		Field:   "target_type",
		Message: fmt.Sprintf("target_type %q is not supported for push delivery", strings.TrimSpace(targetType)),
	})
}

// fieldError строит доменную ошибку валидации по имени поля конфигурации.
func fieldError(field, message string) error {
	return domain.Validation(domain.FieldError{Field: field, Message: message})
}
