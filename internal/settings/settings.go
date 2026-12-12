// Package settings хранит глобальные настройки CMS в БД (шифротекстом) и
// сливает их с env: значение из БД имеет приоритет, env остаётся bootstrap и
// fallback.
package settings

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/mail"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"cms/internal/auth"
	"cms/internal/config"
	"cms/internal/domain"
	"cms/internal/keystore"
	"cms/internal/notify"
	"cms/internal/rbac"
)

// Ключи system_settings.
const (
	KeySMTPAddr     = "smtp.addr"
	KeySMTPUser     = "smtp.user"
	KeySMTPPassword = "smtp.password"
	KeySMTPFrom     = "smtp.from"
	KeySMTPTLSMode  = "smtp.tls_mode"
	// KeySMTPInsecureSkipVerify отключает проверку TLS-сертификата SMTP.
	KeySMTPInsecureSkipVerify = "smtp.insecure_skip_verify"
	KeyAlertEmailTo           = "alerts.email_to"
	KeyAlertWebhookURL        = "alerts.webhook_url"
	KeyMaxWebhookURL          = "max.webhook_url"
	KeyOIDCEnabled            = "oidc.enabled"
	KeyOIDCIssuer             = "oidc.issuer"
	KeyOIDCClientID           = "oidc.client_id"
	KeyOIDCClientSecret       = "oidc.client_secret"
	KeyOIDCRedirectURL        = "oidc.redirect_url"
	KeyOIDCScopes             = "oidc.scopes"
	KeyOIDCGroupsClaim        = "oidc.groups_claim"
	KeyOIDCGroupsFilterType   = "oidc.groups_filter_type"
	KeyOIDCGroupsFilter       = "oidc.groups_filter"
	KeyOIDCLocalAdmin         = "oidc.local_admin_enabled"
	KeyPublicBaseURL          = "ui.public_base_url"
	KeyDeployAllowedHosts     = "deploy.allowed_hosts"
)

// secretKeys — ключи, значения которых не возвращаются в API/UI.
var secretKeys = map[string]bool{
	KeySMTPPassword:     true,
	KeyOIDCClientSecret: true,
	KeyAlertWebhookURL:  true,
	KeyMaxWebhookURL:    true,
}

// Global — эффективные глобальные настройки (DB > env).
type Global struct {
	SMTPAddr     string
	SMTPUser     string
	SMTPPassword string
	SMTPFrom     string
	SMTPTLSMode  string
	// SMTPInsecureSkipVerify отключает проверку сертификата SMTP-сервера.
	SMTPInsecureSkipVerify bool
	AlertEmailTo           string
	AlertWebhookURL        string
	MaxWebhookURL          string
	OIDCEnabled            bool
	OIDCIssuer             string
	OIDCClientID           string
	OIDCClientSecret       string
	OIDCRedirectURL        string
	OIDCScopes             string
	OIDCGroupsClaim        string
	OIDCGroupsFilterType   string
	OIDCGroupsFilter       string
	OIDCLocalAdminEnabled  bool
	PublicBaseURL          string
	DeployAllowedHosts     string
}

// Metadata — источник значений и наличие секретов для UI/API.
type Metadata struct {
	Sources             map[string]string
	HasSMTPPassword     bool
	HasOIDCClientSecret bool
	HasAlertWebhook     bool
	HasMaxWebhook       bool
	HasWebhook          bool
}

// State — значения вместе с метаданными.
type State struct {
	Global   Global
	Metadata Metadata
}

// Patch — частичное обновление. Nil-поле означает «не менять»; для
// smtp.password и oidc.client_secret пустая строка тоже означает «не менять».
type Patch struct {
	SMTPAddr               *string `json:"smtp_addr"`
	SMTPUser               *string `json:"smtp_user"`
	SMTPPassword           *string `json:"smtp_password"`
	SMTPFrom               *string `json:"smtp_from"`
	SMTPTLSMode            *string `json:"smtp_tls_mode"`
	SMTPInsecureSkipVerify *bool   `json:"smtp_insecure_skip_verify"`
	AlertEmailTo           *string `json:"alert_email_to"`
	AlertWebhookURL        *string `json:"alert_webhook_url"`
	MaxWebhookURL          *string `json:"max_webhook_url"`
	OIDCEnabled            *bool   `json:"oidc_enabled"`
	OIDCIssuer             *string `json:"oidc_issuer"`
	OIDCClientID           *string `json:"oidc_client_id"`
	OIDCClientSecret       *string `json:"oidc_client_secret"`
	OIDCRedirectURL        *string `json:"oidc_redirect_url"`
	OIDCScopes             *string `json:"oidc_scopes"`
	OIDCGroupsClaim        *string `json:"oidc_groups_claim"`
	OIDCGroupsFilterType   *string `json:"oidc_groups_filter_type"`
	OIDCGroupsFilter       *string `json:"oidc_groups_filter"`
	OIDCLocalAdminEnabled  *bool   `json:"oidc_local_admin_enabled"`
	PublicBaseURL          *string `json:"public_base_url"`
	DeployAllowedHosts     *string `json:"deploy_allowed_hosts"`
}

// Result — итог обновления.
type Result struct {
	Global          Global
	ChangedKeys     []string
	RequiresRestart bool
}

// EffectiveOIDCRedirectURL возвращает явный redirect URL или вычисляет его
// из публичного адреса UI.
func (g Global) EffectiveOIDCRedirectURL() string {
	if redirect := strings.TrimSpace(g.OIDCRedirectURL); redirect != "" {
		return redirect
	}
	base := strings.TrimRight(strings.TrimSpace(g.PublicBaseURL), "/")
	if base == "" {
		return ""
	}
	return base + "/auth/callback"
}

// Runtime применяет настройки к живым компонентам. Prepare валидирует и
// готовит изменения до записи в БД и возвращает функцию только с атомарными
// переключениями (без сетевых вызовов).
type Runtime interface {
	Prepare(ctx context.Context, global Global) (apply func(), err error)
}

// Repository — хранилище зашифрованных значений.
type Repository interface {
	List(ctx context.Context) ([]Row, error)
	Upsert(ctx context.Context, rows []Row, actor uuid.UUID) error
}

// Row — строка system_settings.
type Row struct {
	Key      string
	ValueEnc []byte
	IsSecret bool
}

// Service управляет глобальными настройками.
type Service struct {
	updateMu sync.Mutex
	repo     Repository
	keys     keystore.KeyStore
	env      *config.Config
	runtime  Runtime
	logger   *slog.Logger
}

// NewService создаёт сервис настроек.
func NewService(repo Repository, keys keystore.KeyStore, env *config.Config) *Service {
	return &Service{repo: repo, keys: keys, env: env, logger: slog.Default()}
}

// SetRuntime подключает применение настроек без перезапуска.
func (s *Service) SetRuntime(runtime Runtime) {
	s.runtime = runtime
}

// SetLogger заменяет логгер.
func (s *Service) SetLogger(logger *slog.Logger) {
	if logger != nil {
		s.logger = logger
	}
}

// Load возвращает эффективные настройки.
func (s *Service) Load(ctx context.Context) (Global, error) {
	state, err := s.State(ctx)
	if err != nil {
		return Global{}, err
	}
	return state.Global, nil
}

// State возвращает настройки, источники и признаки секретов.
func (s *Service) State(ctx context.Context) (State, error) {
	dbValues, err := s.decryptRows(ctx)
	if err != nil {
		return State{}, err
	}
	global := s.fromEnv()
	sources := make(map[string]string, len(dbValues))
	s.applyDB(&global, dbValues, sources)
	return State{
		Global: global,
		Metadata: Metadata{
			Sources:             sources,
			HasSMTPPassword:     global.SMTPPassword != "",
			HasOIDCClientSecret: global.OIDCClientSecret != "",
			HasAlertWebhook:     global.AlertWebhookURL != "",
			HasMaxWebhook:       global.MaxWebhookURL != "",
			HasWebhook:          global.AlertWebhookURL != "" || global.MaxWebhookURL != "",
		},
	}, nil
}

// Update проверяет, подготавливает runtime, сохраняет изменённые ключи и
// применяет runtime. При ошибке до записи БД остаётся прежней.
func (s *Service) Update(ctx context.Context, actor rbac.Principal, patch Patch) (Result, error) {
	s.updateMu.Lock()
	defer s.updateMu.Unlock()
	current, err := s.Load(ctx)
	if err != nil {
		return Result{}, err
	}
	candidate, changed, oidcChanged := applyPatch(current, patch)
	if err := s.validate(candidate); err != nil {
		return Result{}, err
	}

	var apply func()
	if s.runtime != nil && notifierChanged(changed) {
		apply, err = s.runtime.Prepare(ctx, candidate)
		if err != nil {
			return Result{}, domain.Unprocessable("settings_apply_failed", "settings were not applied")
		}
	}

	if len(changed) > 0 {
		rows, err := s.sealRows(ctx, candidate, changed)
		if err != nil {
			return Result{}, err
		}
		if err := s.repo.Upsert(ctx, rows, actor.UserID); err != nil {
			return Result{}, fmt.Errorf("save settings: %w", err)
		}
	}
	if apply != nil {
		apply()
	}
	return Result{Global: candidate, ChangedKeys: changed, RequiresRestart: oidcChanged}, nil
}

// TestSMTP отправляет тестовое письмо на to, используя сохранённые настройки.
func (s *Service) TestSMTP(ctx context.Context, to string) error {
	global, err := s.Load(ctx)
	if err != nil {
		return err
	}
	if strings.TrimSpace(to) == "" {
		return domain.Validation(domain.FieldError{Field: "to", Message: "recipient is required"})
	}
	if _, err := mail.ParseAddress(to); err != nil {
		return domain.Validation(domain.FieldError{Field: "to", Message: "recipient is invalid"})
	}
	smtp, err := notify.NewSMTP(global.SMTPAddr, global.SMTPUser, global.SMTPPassword, global.SMTPFrom, global.SMTPTLSMode)
	if err != nil || smtp == nil {
		return domain.Validation(domain.FieldError{Field: "smtp.addr", Message: "SMTP is not configured"})
	}
	smtp.SetInsecureSkipVerify(global.SMTPInsecureSkipVerify)
	if err := smtp.Send(ctx, notify.Message{
		To:      []string{to},
		Subject: "CMS SMTP test",
		Body:    "SMTP settings work.",
	}); err != nil {
		return domain.Unprocessable("smtp_test_failed", "SMTP test failed")
	}
	return nil
}

// TestOIDC выполняет discovery с сохранёнными настройками.
func (s *Service) TestOIDC(ctx context.Context) error {
	global, err := s.Load(ctx)
	if err != nil {
		return err
	}
	if !global.OIDCEnabled {
		return domain.Validation(domain.FieldError{Field: "oidc.enabled", Message: "OIDC is disabled"})
	}
	if _, err := newOIDCProvider(ctx, global); err != nil {
		return domain.Unprocessable("oidc_test_failed", "OIDC discovery failed")
	}
	return nil
}

// newOIDCProvider собирает провайдер из сохранённых значений.
func newOIDCProvider(ctx context.Context, global Global) (*auth.OIDCProvider, error) {
	return auth.NewOIDCProvider(ctx, auth.OIDCConfig{
		Issuer:       global.OIDCIssuer,
		ClientID:     global.OIDCClientID,
		ClientSecret: global.OIDCClientSecret,
		RedirectURL:  global.EffectiveOIDCRedirectURL(),
		Scopes:       splitCSV(global.OIDCScopes),
		GroupsClaim:  global.OIDCGroupsClaim,
	})
}

// TestWebhook отправляет тестовое сообщение в alert или MAX webhook.
func (s *Service) TestWebhook(ctx context.Context, kind string) error {
	global, err := s.Load(ctx)
	if err != nil {
		return err
	}
	var raw, name string
	switch kind {
	case "alert":
		raw, name = global.AlertWebhookURL, "alert webhook"
	case "max":
		raw, name = global.MaxWebhookURL, "MAX webhook"
	default:
		return domain.Validation(domain.FieldError{Field: "kind", Message: "kind must be alert or max"})
	}
	if strings.TrimSpace(raw) == "" {
		return domain.Validation(domain.FieldError{Field: "webhook", Message: name + " is not configured"})
	}
	webhook, err := notify.NewWebhook(kind, raw, 10*time.Second)
	if err != nil {
		return domain.Validation(domain.FieldError{Field: "webhook", Message: name + " is invalid"})
	}
	if err := webhook.Send(ctx, notify.Message{Subject: "CMS webhook test", Body: "webhook settings work"}); err != nil {
		return domain.Unprocessable("webhook_test_failed", "webhook test failed")
	}
	return nil
}

// sealedValue — конверт DEK/KEK для system_settings.
type sealedValue struct {
	Ciphertext []byte `json:"ct"`
	DEK        []byte `json:"dek"`
	KEKID      string `json:"kek"`
}

// decryptRows расшифровывает все строки.
func (s *Service) decryptRows(ctx context.Context) (map[string]string, error) {
	rows, err := s.repo.List(ctx)
	if err != nil {
		return nil, fmt.Errorf("list settings: %w", err)
	}
	out := make(map[string]string, len(rows))
	for _, row := range rows {
		var envelope sealedValue
		if err := json.Unmarshal(row.ValueEnc, &envelope); err != nil {
			return nil, fmt.Errorf("decode setting %s: %w", row.Key, err)
		}
		plaintext, err := s.keys.Decrypt(ctx, envelope.Ciphertext, envelope.DEK, envelope.KEKID)
		if err != nil {
			return nil, fmt.Errorf("decrypt setting %s: %w", row.Key, err)
		}
		out[row.Key] = string(plaintext)
	}
	return out, nil
}

// sealRows шифрует изменённые значения.
func (s *Service) sealRows(ctx context.Context, global Global, changed []string) ([]Row, error) {
	values := map[string]string{
		KeySMTPAddr: global.SMTPAddr, KeySMTPUser: global.SMTPUser,
		KeySMTPPassword: global.SMTPPassword, KeySMTPFrom: global.SMTPFrom,
		KeySMTPTLSMode: global.SMTPTLSMode, KeyAlertEmailTo: global.AlertEmailTo,
		KeySMTPInsecureSkipVerify: strconv.FormatBool(global.SMTPInsecureSkipVerify),
		KeyAlertWebhookURL:        global.AlertWebhookURL, KeyMaxWebhookURL: global.MaxWebhookURL,
		KeyOIDCEnabled: strconv.FormatBool(global.OIDCEnabled), KeyOIDCIssuer: global.OIDCIssuer,
		KeyOIDCClientID: global.OIDCClientID, KeyOIDCClientSecret: global.OIDCClientSecret,
		KeyOIDCRedirectURL: global.OIDCRedirectURL, KeyOIDCScopes: global.OIDCScopes,
		KeyOIDCGroupsClaim:      global.OIDCGroupsClaim,
		KeyOIDCGroupsFilterType: global.OIDCGroupsFilterType,
		KeyOIDCGroupsFilter:     global.OIDCGroupsFilter,
		KeyOIDCLocalAdmin:       strconv.FormatBool(global.OIDCLocalAdminEnabled),
		KeyPublicBaseURL:        global.PublicBaseURL,
		KeyDeployAllowedHosts:   global.DeployAllowedHosts,
	}
	rows := make([]Row, 0, len(changed))
	for _, key := range changed {
		value := values[key]
		ciphertext, dek, kekID, err := s.keys.Encrypt(ctx, []byte(value))
		if err != nil {
			return nil, fmt.Errorf("encrypt setting %s: %w", key, err)
		}
		envelope, err := json.Marshal(sealedValue{Ciphertext: ciphertext, DEK: dek, KEKID: kekID})
		if err != nil {
			return nil, fmt.Errorf("encode setting %s: %w", key, err)
		}
		rows = append(rows, Row{Key: key, ValueEnc: envelope, IsSecret: secretKeys[key]})
	}
	return rows, nil
}

// fromEnv строит значения из env как fallback.
func (s *Service) fromEnv() Global {
	global := Global{}
	if s.env == nil {
		return global
	}
	return Global{
		SMTPAddr: s.env.SMTPAddr, SMTPUser: s.env.SMTPUser,
		SMTPPassword: s.env.SMTPPassword, SMTPFrom: s.env.SMTPFrom,
		SMTPTLSMode:            s.env.SMTPTLSMode,
		SMTPInsecureSkipVerify: s.env.SMTPInsecureSkipVerify,
		AlertEmailTo:           strings.Join(s.env.AlertEmailTo, ","),
		AlertWebhookURL:        s.env.AlertWebhookURL, MaxWebhookURL: s.env.MaxWebhookURL,
		OIDCEnabled: s.env.OIDCEnabled, OIDCIssuer: s.env.OIDCIssuer,
		OIDCClientID: s.env.OIDCClientID, OIDCClientSecret: s.env.OIDCClientSecret,
		OIDCRedirectURL: s.env.OIDCRedirectURL, OIDCScopes: strings.Join(s.env.OIDCScopes, ","),
		OIDCGroupsClaim: s.env.OIDCGroupsClaim, OIDCLocalAdminEnabled: s.env.LocalAdminEnabled,
		OIDCGroupsFilterType: s.env.OIDCGroupsFilterType,
		OIDCGroupsFilter:     s.env.OIDCGroupsFilter,
		PublicBaseURL:        s.env.PublicBaseURL,
		DeployAllowedHosts:   strings.Join(s.env.DeployAllowedHosts, ","),
	}
}

// applyDB накладывает значения БД и заполняет источники.
func (s *Service) applyDB(global *Global, db map[string]string, sources map[string]string) {
	for key, value := range db {
		switch key {
		case KeySMTPAddr:
			global.SMTPAddr = value
		case KeySMTPUser:
			global.SMTPUser = value
		case KeySMTPPassword:
			global.SMTPPassword = value
		case KeySMTPFrom:
			global.SMTPFrom = value
		case KeySMTPTLSMode:
			global.SMTPTLSMode = value
		case KeySMTPInsecureSkipVerify:
			global.SMTPInsecureSkipVerify, _ = strconv.ParseBool(value)
		case KeyAlertEmailTo:
			global.AlertEmailTo = value
		case KeyAlertWebhookURL:
			global.AlertWebhookURL = value
		case KeyMaxWebhookURL:
			global.MaxWebhookURL = value
		case KeyOIDCEnabled:
			global.OIDCEnabled, _ = strconv.ParseBool(value)
		case KeyOIDCIssuer:
			global.OIDCIssuer = value
		case KeyOIDCClientID:
			global.OIDCClientID = value
		case KeyOIDCClientSecret:
			global.OIDCClientSecret = value
		case KeyOIDCRedirectURL:
			global.OIDCRedirectURL = value
		case KeyOIDCScopes:
			global.OIDCScopes = value
		case KeyOIDCGroupsClaim:
			global.OIDCGroupsClaim = value
		case KeyOIDCGroupsFilterType:
			global.OIDCGroupsFilterType = value
		case KeyOIDCGroupsFilter:
			global.OIDCGroupsFilter = value
		case KeyOIDCLocalAdmin:
			global.OIDCLocalAdminEnabled, _ = strconv.ParseBool(value)
		case KeyPublicBaseURL:
			global.PublicBaseURL = value
		case KeyDeployAllowedHosts:
			global.DeployAllowedHosts = value
		default:
			continue
		}
		sources[key] = "db"
	}
	envValues := s.envValues()
	for key, value := range envValues {
		if _, ok := sources[key]; ok {
			continue
		}
		if value != "" {
			sources[key] = "env"
		} else {
			sources[key] = "default"
		}
	}
}

// envValues возвращает непустые env-значения по ключам.
func (s *Service) envValues() map[string]string {
	out := map[string]string{}
	if s.env == nil {
		return out
	}
	out[KeySMTPAddr] = s.env.SMTPAddr
	out[KeySMTPUser] = s.env.SMTPUser
	out[KeySMTPPassword] = s.env.SMTPPassword
	out[KeySMTPFrom] = s.env.SMTPFrom
	out[KeySMTPTLSMode] = s.env.SMTPTLSMode
	out[KeySMTPInsecureSkipVerify] = strconv.FormatBool(s.env.SMTPInsecureSkipVerify)
	out[KeyAlertEmailTo] = strings.Join(s.env.AlertEmailTo, ",")
	out[KeyAlertWebhookURL] = s.env.AlertWebhookURL
	out[KeyMaxWebhookURL] = s.env.MaxWebhookURL
	out[KeyOIDCIssuer] = s.env.OIDCIssuer
	out[KeyOIDCClientID] = s.env.OIDCClientID
	out[KeyOIDCClientSecret] = s.env.OIDCClientSecret
	out[KeyOIDCRedirectURL] = s.env.OIDCRedirectURL
	out[KeyOIDCScopes] = strings.Join(s.env.OIDCScopes, ",")
	out[KeyOIDCGroupsClaim] = s.env.OIDCGroupsClaim
	out[KeyOIDCGroupsFilterType] = s.env.OIDCGroupsFilterType
	out[KeyOIDCGroupsFilter] = s.env.OIDCGroupsFilter
	out[KeyPublicBaseURL] = s.env.PublicBaseURL
	out[KeyDeployAllowedHosts] = strings.Join(s.env.DeployAllowedHosts, ",")
	out[KeyOIDCEnabled] = strconv.FormatBool(s.env.OIDCEnabled)
	out[KeyOIDCLocalAdmin] = strconv.FormatBool(s.env.LocalAdminEnabled)
	return out
}

// validate проверяет итоговые значения.
func (s *Service) validate(global Global) error {
	var fields []domain.FieldError

	if strings.TrimSpace(global.SMTPAddr) != "" {
		smtp, err := notify.NewSMTP(global.SMTPAddr, global.SMTPUser, global.SMTPPassword,
			global.SMTPFrom, global.SMTPTLSMode)
		if err != nil {
			fields = append(fields, domain.FieldError{Field: "smtp", Message: err.Error()})
		} else {
			smtp.SetInsecureSkipVerify(global.SMTPInsecureSkipVerify)
		}
	}
	for _, email := range splitCSV(global.AlertEmailTo) {
		if _, err := mail.ParseAddress(email); err != nil {
			fields = append(fields, domain.FieldError{Field: "alerts.email_to", Message: "invalid email"})
			break
		}
	}
	if global.AlertWebhookURL != "" {
		if _, err := notify.NewWebhook("alert", global.AlertWebhookURL, time.Second); err != nil {
			fields = append(fields, domain.FieldError{Field: "alerts.webhook_url", Message: "invalid webhook URL"})
		}
	}
	if global.MaxWebhookURL != "" {
		if _, err := notify.NewWebhook("max", global.MaxWebhookURL, time.Second); err != nil {
			fields = append(fields, domain.FieldError{Field: "max.webhook_url", Message: "invalid webhook URL"})
		}
	}
	if global.OIDCEnabled {
		if strings.TrimSpace(global.OIDCIssuer) == "" {
			fields = append(fields, domain.FieldError{Field: "oidc.issuer", Message: "issuer is required"})
		} else if err := validateHTTPSURL(global.OIDCIssuer); err != nil {
			fields = append(fields, domain.FieldError{Field: "oidc.issuer", Message: err.Error()})
		}
		if strings.TrimSpace(global.OIDCClientID) == "" {
			fields = append(fields, domain.FieldError{Field: "oidc.client_id", Message: "client id is required"})
		}
		if strings.TrimSpace(global.OIDCRedirectURL) != "" {
			if err := validateHTTPSURL(global.OIDCRedirectURL); err != nil {
				fields = append(fields, domain.FieldError{Field: "oidc.redirect_url", Message: err.Error()})
			}
		} else if global.EffectiveOIDCRedirectURL() == "" {
			fields = append(fields, domain.FieldError{Field: "oidc.redirect_url", Message: "redirect URL or public base URL is required"})
		}
		if !containsScope(global.OIDCScopes, "openid") {
			fields = append(fields, domain.FieldError{Field: "oidc.scopes", Message: "openid scope is required"})
		}
		if _, err := auth.NewGroupFilter(global.OIDCGroupsFilterType, global.OIDCGroupsFilter); err != nil {
			fields = append(fields, domain.FieldError{Field: "oidc.groups_filter", Message: err.Error()})
		}
	}
	if !global.OIDCLocalAdminEnabled && !global.OIDCEnabled {
		fields = append(fields, domain.FieldError{
			Field: "oidc.local_admin_enabled", Message: "local admin requires OIDC to be enabled",
		})
	}
	if global.PublicBaseURL != "" {
		if err := validateHTTPSURL(global.PublicBaseURL); err != nil {
			fields = append(fields, domain.FieldError{Field: "public_base_url", Message: err.Error()})
		}
	}
	for _, host := range splitCSV(global.DeployAllowedHosts) {
		if err := validateDeployHost(host); err != nil {
			fields = append(fields, domain.FieldError{Field: "deploy.allowed_hosts", Message: err.Error()})
			break
		}
	}
	if len(fields) > 0 {
		return domain.Validation(fields...)
	}
	return nil
}

// validateDeployHost проверяет хост webhook-allowlist.
func validateDeployHost(host string) error {
	if host == "" || strings.ContainsAny(host, "/:@ \t\r\n") || strings.Contains(host, "://") {
		return fmt.Errorf("host must not contain scheme, port or path")
	}
	if strings.Contains(host, "*") && !strings.HasPrefix(host, "*.") {
		return fmt.Errorf("wildcard must be at the beginning")
	}
	if len(host) > 253 {
		return fmt.Errorf("host is too long")
	}
	return nil
}

// applyPatch применяет патч к текущим значениям и возвращает изменённые ключи.
func applyPatch(current Global, patch Patch) (Global, []string, bool) {
	changed := make([]string, 0, 16)
	setString := func(dst *string, value *string, key string, secret bool) {
		if value == nil {
			return
		}
		if secret && *value == "" {
			return
		}
		if *dst != *value {
			*dst = *value
			changed = append(changed, key)
		}
	}
	setBool := func(dst *bool, value *bool, key string) {
		if value == nil {
			return
		}
		if *dst != *value {
			*dst = *value
			changed = append(changed, key)
		}
	}
	candidate := current
	setString(&candidate.SMTPAddr, patch.SMTPAddr, KeySMTPAddr, false)
	setString(&candidate.SMTPUser, patch.SMTPUser, KeySMTPUser, false)
	setString(&candidate.SMTPPassword, patch.SMTPPassword, KeySMTPPassword, true)
	setString(&candidate.SMTPFrom, patch.SMTPFrom, KeySMTPFrom, false)
	setString(&candidate.SMTPTLSMode, patch.SMTPTLSMode, KeySMTPTLSMode, false)
	setBool(&candidate.SMTPInsecureSkipVerify, patch.SMTPInsecureSkipVerify, KeySMTPInsecureSkipVerify)
	setString(&candidate.AlertEmailTo, patch.AlertEmailTo, KeyAlertEmailTo, false)
	setString(&candidate.AlertWebhookURL, patch.AlertWebhookURL, KeyAlertWebhookURL, false)
	setString(&candidate.MaxWebhookURL, patch.MaxWebhookURL, KeyMaxWebhookURL, false)
	setBool(&candidate.OIDCEnabled, patch.OIDCEnabled, KeyOIDCEnabled)
	setString(&candidate.OIDCIssuer, patch.OIDCIssuer, KeyOIDCIssuer, false)
	setString(&candidate.OIDCClientID, patch.OIDCClientID, KeyOIDCClientID, false)
	setString(&candidate.OIDCClientSecret, patch.OIDCClientSecret, KeyOIDCClientSecret, true)
	setString(&candidate.OIDCRedirectURL, patch.OIDCRedirectURL, KeyOIDCRedirectURL, false)
	setString(&candidate.OIDCScopes, patch.OIDCScopes, KeyOIDCScopes, false)
	setString(&candidate.OIDCGroupsClaim, patch.OIDCGroupsClaim, KeyOIDCGroupsClaim, false)
	setString(&candidate.OIDCGroupsFilterType, patch.OIDCGroupsFilterType, KeyOIDCGroupsFilterType, false)
	setString(&candidate.OIDCGroupsFilter, patch.OIDCGroupsFilter, KeyOIDCGroupsFilter, false)
	setBool(&candidate.OIDCLocalAdminEnabled, patch.OIDCLocalAdminEnabled, KeyOIDCLocalAdmin)
	setString(&candidate.PublicBaseURL, patch.PublicBaseURL, KeyPublicBaseURL, false)
	setString(&candidate.DeployAllowedHosts, patch.DeployAllowedHosts, KeyDeployAllowedHosts, false)
	oidcChanged := false
	for _, key := range changed {
		if strings.HasPrefix(key, "oidc.") {
			oidcChanged = true
		}
	}
	return candidate, changed, oidcChanged
}

// notifierChanged сообщает, нужно ли пересобрать notifier.
func notifierChanged(changed []string) bool {
	for _, key := range changed {
		switch key {
		case KeySMTPAddr, KeySMTPUser, KeySMTPPassword, KeySMTPFrom, KeySMTPTLSMode,
			KeySMTPInsecureSkipVerify,
			KeyAlertEmailTo, KeyAlertWebhookURL, KeyMaxWebhookURL, KeyPublicBaseURL,
			KeyDeployAllowedHosts:
			return true
		}
	}
	return false
}

// splitCSV разбивает CSV и убирает пустые элементы.
func splitCSV(raw string) []string {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if value := strings.TrimSpace(part); value != "" {
			out = append(out, value)
		}
	}
	return out
}

// containsScope проверяет наличие scope.
func containsScope(raw, scope string) bool {
	for _, item := range splitCSV(raw) {
		if item == scope {
			return true
		}
	}
	return false
}

// validateHTTPSURL требует https, кроме localhost.
func validateHTTPSURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return fmt.Errorf("must be an absolute URL")
	}
	if u.Scheme == "https" {
		return nil
	}
	if u.Scheme == "http" && isLocalHost(u.Hostname()) {
		return nil
	}
	return fmt.Errorf("must use https (http is allowed for localhost)")
}

// isLocalHost проверяет localhost/loopback.
func isLocalHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
