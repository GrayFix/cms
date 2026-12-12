// Package config загружает и валидирует конфигурацию сервиса.
package config

import (
	"fmt"
	"net/mail"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	// Встраиваем tzdata, чтобы окно обслуживания работало в distroless-образе.
	_ "time/tzdata"
)

// Config — параметры запуска CMS.
type Config struct {
	HTTPAddr string
	LogLevel string

	// InstanceID — идентификатор экземпляра в логах и метриках. При нескольких
	// репликах за LB позволяет отличить их друг от друга (CMS_INSTANCE_ID,
	// по умолчанию — hostname).
	InstanceID string

	DBDSN      string
	DBMaxConns int32

	KEKFile string
	KEKID   string

	// OIDC (ADFS): вход по Authorization Code + PKCE.
	OIDCEnabled          bool
	OIDCIssuer           string
	OIDCClientID         string
	OIDCClientSecret     string
	OIDCRedirectURL      string
	OIDCGroupsClaim      string
	OIDCGroupsFilterType string
	OIDCGroupsFilter     string
	OIDCScopes           []string
	LocalAdminEnabled    bool

	LEEmail       string
	RegruUsername string
	RegruPassword string
	ACMEStaging   bool

	ACMEDirectoryURL string
	ACMEEmail        string
	ACMETimeout      time.Duration
	ACMEDNSServers   []string

	RenewBefore        time.Duration
	MaintenanceWindow  string
	MaintenanceTZ      string
	MaxReloadDowntime  time.Duration
	AlertThresholds    []int
	AuditRetentionDays int

	// Probe — периодические TLS-пробы фактических эндпоинтов.
	ProbeInterval     time.Duration
	ProbeTimeout      time.Duration
	ProbeAllowPrivate bool
	// MonitoringEnabled запускает пробы и мониторинг сроков в процессе serve.
	MonitoringEnabled bool

	SMTPAddr     string
	SMTPUser     string
	SMTPPassword string
	SMTPFrom     string
	SMTPTLSMode  string
	// SMTPInsecureSkipVerify отключает проверку сертификата SMTP-сервера.
	SMTPInsecureSkipVerify bool
	AlertEmailTo           []string
	MaxWebhookURL          string
	AlertWebhookURL        string
	// PublicBaseURL — внешний адрес UI для ссылок в письмах.
	PublicBaseURL string

	// UI настраивается отдельно: API-only инсталляции отключают веб-слой.
	CookieSecure bool
	SessionTTL   time.Duration
	UIEnabled    bool

	// SIEM — выгрузка событий аудита в syslog JSON (RFC 5424).
	SIEMEnabled  bool
	SIEMNetwork  string
	SIEMAddr     string
	SIEMFacility int
	SIEMAppName  string
	SIEMHostname string

	// Worker — фоновый воркер очереди certificate_jobs.
	WorkerEnabled     bool
	WorkerConcurrency int32

	// DeployAllowedHosts — allowlist хостов для webhook-доставки сертификатов.
	// Пустой список запрещает webhook-цели (SSRF).
	DeployAllowedHosts []string
	// DeployAllowPrivate разрешает webhook-цели на приватные и loopback-адреса
	// (внутренние приёмники). По умолчанию запрещено.
	DeployAllowPrivate bool
}

// Load читает конфигурацию из окружения и валидирует её.
func Load() (Config, error) {
	var c Config
	var err error

	c.HTTPAddr = getenv("CMS_HTTP_ADDR", ":8080")
	c.LogLevel = getenv("CMS_LOG_LEVEL", "info")
	c.InstanceID = instanceID(getenv("CMS_INSTANCE_ID", ""))
	c.DBDSN = getenv("CMS_DB_DSN", "")
	c.KEKFile = getenv("CMS_KEK_FILE", "")
	c.KEKID = getenv("CMS_KEK_ID", "local-v1")
	c.OIDCIssuer = getenv("CMS_OIDC_ISSUER", "")
	c.OIDCClientID = getenv("CMS_OIDC_CLIENT_ID", "")
	c.OIDCClientSecret = getenv("CMS_OIDC_CLIENT_SECRET", "")
	c.OIDCRedirectURL = getenv("CMS_OIDC_REDIRECT_URL", "")
	c.OIDCGroupsClaim = getenv("CMS_OIDC_GROUPS_CLAIM", "groups")
	c.OIDCGroupsFilterType = strings.ToLower(strings.TrimSpace(getenv("CMS_OIDC_GROUPS_FILTER_TYPE", "none")))
	c.OIDCGroupsFilter = getenv("CMS_OIDC_GROUPS_FILTER", "")
	if c.OIDCEnabled, err = getenvBool("CMS_OIDC_ENABLED", false); err != nil {
		return Config{}, err
	}
	if c.LocalAdminEnabled, err = getenvBool("CMS_LOCAL_ADMIN_ENABLED", true); err != nil {
		return Config{}, err
	}
	if c.OIDCScopes, err = getenvCSV("CMS_OIDC_SCOPES"); err != nil {
		return Config{}, err
	}
	if len(c.OIDCScopes) == 0 {
		c.OIDCScopes = []string{"openid", "profile", "email"}
	}
	c.LEEmail = getenv("CMS_LE_EMAIL", "")
	c.RegruUsername = getenv("CMS_REGRU_USERNAME", "")
	c.RegruPassword = getenv("CMS_REGRU_PASSWORD", "")
	c.ACMEDirectoryURL = getenv("CMS_ACME_DIRECTORY_URL", "")
	c.ACMEEmail = getenv("CMS_ACME_EMAIL", c.LEEmail)
	c.MaintenanceWindow = getenv("CMS_MAINTENANCE_WINDOW", "02:00-04:00")
	c.MaintenanceTZ = getenv("CMS_MAINTENANCE_TZ", "Asia/Yekaterinburg")
	c.SMTPAddr = getenv("CMS_SMTP_ADDR", "")
	c.SMTPUser = getenv("CMS_SMTP_USER", "")
	c.SMTPPassword = getenv("CMS_SMTP_PASSWORD", "")
	c.SMTPFrom = getenv("CMS_SMTP_FROM", "")
	c.SMTPTLSMode = strings.ToLower(strings.TrimSpace(getenv("CMS_SMTP_TLS_MODE", "starttls")))
	if c.SMTPInsecureSkipVerify, err = getenvBool("CMS_SMTP_INSECURE_SKIP_VERIFY", false); err != nil {
		return Config{}, err
	}
	c.MaxWebhookURL = getenv("CMS_MAX_WEBHOOK_URL", "")
	c.AlertWebhookURL = getenv("CMS_ALERT_WEBHOOK_URL", "")
	c.PublicBaseURL = strings.TrimRight(strings.TrimSpace(getenv("CMS_PUBLIC_BASE_URL", "")), "/")
	if c.AlertEmailTo, err = getenvCSV("CMS_ALERTS_EMAIL_TO"); err != nil {
		return Config{}, err
	}
	c.SIEMNetwork = strings.ToLower(strings.TrimSpace(getenv("CMS_SIEM_NETWORK", "tcp")))
	c.SIEMAddr = getenv("CMS_SIEM_ADDR", "")
	c.SIEMAppName = getenv("CMS_SIEM_APPNAME", "cms")
	c.SIEMHostname = getenv("CMS_SIEM_HOSTNAME", "")

	if c.DBMaxConns, err = getenvInt32("CMS_DB_MAX_CONNS", 10); err != nil {
		return Config{}, err
	}
	if c.ACMEStaging, err = getenvBool("CMS_ACME_STAGING", false); err != nil {
		return Config{}, err
	}
	if c.ACMETimeout, err = getenvDuration("CMS_ACME_TIMEOUT", 5*time.Minute); err != nil {
		return Config{}, err
	}
	if c.ACMEDNSServers, err = getenvCSV("CMS_ACME_DNS_SERVERS"); err != nil {
		return Config{}, err
	}
	if c.ACMEDirectoryURL == "" {
		c.ACMEDirectoryURL = directoryURL(c.ACMEStaging)
	}
	if c.CookieSecure, err = getenvBool("CMS_COOKIE_SECURE", false); err != nil {
		return Config{}, err
	}
	if c.UIEnabled, err = getenvBool("CMS_UI_ENABLED", true); err != nil {
		return Config{}, err
	}
	if c.SessionTTL, err = getenvDuration("CMS_SESSION_TTL", 12*time.Hour); err != nil {
		return Config{}, err
	}
	if c.WorkerEnabled, err = getenvBool("CMS_WORKER_ENABLED", true); err != nil {
		return Config{}, err
	}
	if c.WorkerConcurrency, err = getenvInt32("CMS_WORKER_CONCURRENCY", 2); err != nil {
		return Config{}, err
	}
	if c.SIEMEnabled, err = getenvBool("CMS_SIEM_ENABLED", false); err != nil {
		return Config{}, err
	}
	if c.SIEMFacility, err = getenvInt("CMS_SIEM_FACILITY", 16); err != nil {
		return Config{}, err
	}
	if c.RenewBefore, err = getenvDuration("CMS_RENEW_BEFORE", 720*time.Hour); err != nil {
		return Config{}, err
	}
	if c.MaxReloadDowntime, err = getenvDuration("CMS_MAX_RELOAD_DOWNTIME", 10*time.Minute); err != nil {
		return Config{}, err
	}
	if c.AlertThresholds, err = getenvIntCSV("CMS_ALERT_THRESHOLDS", []int{30, 14, 7, 3, 1}); err != nil {
		return Config{}, err
	}
	if c.ProbeInterval, err = getenvDuration("CMS_PROBE_INTERVAL", time.Minute); err != nil {
		return Config{}, err
	}
	if c.ProbeTimeout, err = getenvDuration("CMS_PROBE_TIMEOUT", 10*time.Second); err != nil {
		return Config{}, err
	}
	if c.ProbeAllowPrivate, err = getenvBool("CMS_PROBE_ALLOW_PRIVATE", false); err != nil {
		return Config{}, err
	}
	if c.MonitoringEnabled, err = getenvBool("CMS_MONITORING_ENABLED", true); err != nil {
		return Config{}, err
	}
	if c.AuditRetentionDays, err = getenvInt("CMS_AUDIT_RETENTION_DAYS", 365); err != nil {
		return Config{}, err
	}
	if c.DeployAllowedHosts, err = getenvCSV("CMS_DEPLOY_ALLOWED_HOSTS"); err != nil {
		return Config{}, err
	}
	if c.DeployAllowPrivate, err = getenvBool("CMS_DEPLOY_ALLOW_PRIVATE", false); err != nil {
		return Config{}, err
	}

	if err := c.Validate(); err != nil {
		return Config{}, err
	}
	return c, nil
}

// Validate проверяет обязательные поля и форматы.
func (c *Config) Validate() error {
	if c.DBDSN == "" {
		return fmt.Errorf("CMS_DB_DSN is required")
	}
	if c.DBMaxConns <= 0 {
		return fmt.Errorf("CMS_DB_MAX_CONNS must be positive")
	}
	if c.HTTPAddr == "" {
		return fmt.Errorf("CMS_HTTP_ADDR must not be empty")
	}
	if c.KEKFile == "" {
		return fmt.Errorf("CMS_KEK_FILE is required")
	}
	if err := validateKEKFile(c.KEKFile); err != nil {
		return err
	}
	if err := c.validateOIDC(); err != nil {
		return err
	}
	for _, email := range c.AlertEmailTo {
		if _, err := mail.ParseAddress(email); err != nil {
			return fmt.Errorf("CMS_ALERTS_EMAIL_TO: invalid email address")
		}
	}
	switch c.SMTPTLSMode {
	case "starttls", "implicit", "none":
	default:
		return fmt.Errorf("CMS_SMTP_TLS_MODE must be one of starttls, implicit, none")
	}
	if c.PublicBaseURL != "" {
		if err := validateHTTPURL("CMS_PUBLIC_BASE_URL", c.PublicBaseURL); err != nil {
			return err
		}
	}
	if c.ACMEEmail != "" {
		if _, err := mail.ParseAddress(c.ACMEEmail); err != nil {
			return fmt.Errorf("CMS_ACME_EMAIL: invalid email address")
		}
	}
	if c.ACMETimeout <= 0 {
		return fmt.Errorf("CMS_ACME_TIMEOUT must be positive")
	}
	if c.ACMEDirectoryURL == "" {
		return fmt.Errorf("CMS_ACME_DIRECTORY_URL must not be empty")
	}
	switch c.LogLevel {
	case "debug", "info", "warn", "error":
	default:
		return fmt.Errorf("CMS_LOG_LEVEL must be one of debug, info, warn, error")
	}
	if _, _, err := ParseWindow(c.MaintenanceWindow); err != nil {
		return fmt.Errorf("CMS_MAINTENANCE_WINDOW: %w", err)
	}
	if _, err := time.LoadLocation(c.MaintenanceTZ); err != nil {
		return fmt.Errorf("CMS_MAINTENANCE_TZ: %w", err)
	}
	if c.RenewBefore <= 0 {
		return fmt.Errorf("CMS_RENEW_BEFORE must be positive")
	}
	if c.MaxReloadDowntime <= 0 {
		return fmt.Errorf("CMS_MAX_RELOAD_DOWNTIME must be positive")
	}
	if c.ProbeInterval <= 0 {
		return fmt.Errorf("CMS_PROBE_INTERVAL must be positive")
	}
	if c.ProbeTimeout <= 0 {
		return fmt.Errorf("CMS_PROBE_TIMEOUT must be positive")
	}
	if len(c.AlertThresholds) == 0 {
		return fmt.Errorf("CMS_ALERT_THRESHOLDS must not be empty")
	}
	for i, d := range c.AlertThresholds {
		if d <= 0 {
			return fmt.Errorf("CMS_ALERT_THRESHOLDS must contain positive days")
		}
		if i > 0 && d >= c.AlertThresholds[i-1] {
			return fmt.Errorf("CMS_ALERT_THRESHOLDS must be strictly descending")
		}
	}
	if c.AuditRetentionDays <= 0 {
		return fmt.Errorf("CMS_AUDIT_RETENTION_DAYS must be positive")
	}
	for _, host := range c.DeployAllowedHosts {
		if err := validateAllowedHost(host); err != nil {
			return err
		}
	}
	if c.SessionTTL <= 0 {
		return fmt.Errorf("CMS_SESSION_TTL must be positive")
	}
	if c.WorkerConcurrency <= 0 {
		return fmt.Errorf("CMS_WORKER_CONCURRENCY must be positive")
	}
	if c.SIEMEnabled {
		if c.SIEMNetwork != "tcp" && c.SIEMNetwork != "udp" {
			return fmt.Errorf("CMS_SIEM_NETWORK must be one of tcp, udp")
		}
		if strings.TrimSpace(c.SIEMAddr) == "" {
			return fmt.Errorf("CMS_SIEM_ADDR is required when CMS_SIEM_ENABLED=true")
		}
		if c.SIEMFacility < 0 || c.SIEMFacility > 23 {
			return fmt.Errorf("CMS_SIEM_FACILITY must be between 0 and 23")
		}
		if strings.TrimSpace(c.SIEMAppName) == "" {
			return fmt.Errorf("CMS_SIEM_APPNAME must not be empty")
		}
	}
	return nil
}

// validateOIDC проверяет настройки входа через ADFS. Секрет не обязателен:
// ADFS может быть public client с PKCE. Значения секрета в ошибки не попадают.
func (c *Config) validateOIDC() error {
	if !c.OIDCEnabled {
		if c.UIEnabled && !c.LocalAdminEnabled {
			return fmt.Errorf("CMS_LOCAL_ADMIN_ENABLED=false requires CMS_OIDC_ENABLED=true")
		}
		return nil
	}
	if strings.TrimSpace(c.OIDCIssuer) == "" {
		return fmt.Errorf("CMS_OIDC_ISSUER is required when CMS_OIDC_ENABLED=true")
	}
	if err := validateHTTPURL("CMS_OIDC_ISSUER", c.OIDCIssuer); err != nil {
		return err
	}
	if strings.TrimSpace(c.OIDCClientID) == "" {
		return fmt.Errorf("CMS_OIDC_CLIENT_ID is required when CMS_OIDC_ENABLED=true")
	}
	if strings.TrimSpace(c.OIDCRedirectURL) == "" && strings.TrimSpace(c.PublicBaseURL) != "" {
		c.OIDCRedirectURL = strings.TrimRight(c.PublicBaseURL, "/") + "/auth/callback"
	}
	if strings.TrimSpace(c.OIDCRedirectURL) != "" {
		if err := validateHTTPURL("CMS_OIDC_REDIRECT_URL", c.OIDCRedirectURL); err != nil {
			return err
		}
	}
	if !slices.Contains(c.OIDCScopes, "openid") {
		return fmt.Errorf("CMS_OIDC_SCOPES must contain openid")
	}
	if err := validateOIDCGroupsFilter(c.OIDCGroupsFilterType, c.OIDCGroupsFilter); err != nil {
		return err
	}
	return nil
}

func validateOIDCGroupsFilter(kind, pattern string) error {
	kind = strings.ToLower(strings.TrimSpace(kind))
	pattern = strings.TrimSpace(pattern)
	switch kind {
	case "", "none":
		return nil
	case "prefix":
		if pattern == "" {
			return fmt.Errorf("CMS_OIDC_GROUPS_FILTER is required for prefix filter")
		}
		return nil
	case "regexp":
		if pattern == "" {
			return fmt.Errorf("CMS_OIDC_GROUPS_FILTER is required for regexp filter")
		}
		if _, err := regexp.Compile(pattern); err != nil {
			return fmt.Errorf("CMS_OIDC_GROUPS_FILTER: invalid regexp: %w", err)
		}
		return nil
	default:
		return fmt.Errorf("CMS_OIDC_GROUPS_FILTER_TYPE must be none, prefix or regexp")
	}
}

// validateAllowedHost проверяет запись allowlist webhook-хостов: имя хоста,
// IP или wildcard-шаблон *.example.com без схемы, пути и порта.
func validateAllowedHost(raw string) error {
	host := strings.TrimSuffix(strings.TrimSpace(raw), ".")
	if host == "" {
		return fmt.Errorf("CMS_DEPLOY_ALLOWED_HOSTS: empty host")
	}
	if strings.HasPrefix(host, "*.") {
		host = strings.TrimPrefix(host, "*.")
		if host == "" {
			return fmt.Errorf("CMS_DEPLOY_ALLOWED_HOSTS: invalid wildcard host")
		}
	}
	if strings.ContainsAny(host, "/:@ \t\r\n") {
		return fmt.Errorf("CMS_DEPLOY_ALLOWED_HOSTS: %q must be a host name without scheme, port or path", raw)
	}
	if len(host) > 253 {
		return fmt.Errorf("CMS_DEPLOY_ALLOWED_HOSTS: %q is too long", raw)
	}
	for _, r := range host {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') ||
			r == '.' || r == '-' || r == '_' || r == ':' {
			continue
		}
		return fmt.Errorf("CMS_DEPLOY_ALLOWED_HOSTS: %q contains invalid characters", raw)
	}
	return nil
}

// validateHTTPURL требует абсолютный http(s) URL.
func validateHTTPURL(name, raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("%s must be an absolute http(s) URL", name)
	}
	return nil
}

// ParseWindow разбирает окно вида "02:00-04:00" в UTC-минуты суток.
func ParseWindow(raw string) (start, end int, err error) {
	parts := strings.Split(raw, "-")
	if len(parts) != 2 {
		return 0, 0, fmt.Errorf("want HH:MM-HH:MM, got %q", raw)
	}
	start, err = parseClock(parts[0])
	if err != nil {
		return 0, 0, err
	}
	end, err = parseClock(parts[1])
	if err != nil {
		return 0, 0, err
	}
	if start >= end {
		return 0, 0, fmt.Errorf("window start must be before end")
	}
	return start, end, nil
}

func parseClock(s string) (int, error) {
	t, err := time.Parse("15:04", strings.TrimSpace(s))
	if err != nil {
		return 0, fmt.Errorf("invalid time %q", s)
	}
	return t.Hour()*60 + t.Minute(), nil
}

func getenv(key, def string) string {
	if v, ok := os.LookupEnv(key); ok {
		return v
	}
	return def
}

func getenvInt(key string, def int) (int, error) {
	raw, ok := os.LookupEnv(key)
	if !ok || raw == "" {
		return def, nil
	}
	v, err := strconv.Atoi(raw)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", key, err)
	}
	return v, nil
}

func getenvBool(key string, def bool) (bool, error) {
	raw, ok := os.LookupEnv(key)
	if !ok || raw == "" {
		return def, nil
	}
	v, err := strconv.ParseBool(raw)
	if err != nil {
		return false, fmt.Errorf("%s: %w", key, err)
	}
	return v, nil
}

func getenvDuration(key string, def time.Duration) (time.Duration, error) {
	raw, ok := os.LookupEnv(key)
	if !ok || raw == "" {
		return def, nil
	}
	v, err := time.ParseDuration(raw)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", key, err)
	}
	return v, nil
}

func getenvInt32(key string, def int32) (int32, error) {
	raw, ok := os.LookupEnv(key)
	if !ok || raw == "" {
		return def, nil
	}
	v, err := strconv.ParseInt(raw, 10, 32)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", key, err)
	}
	return int32(v), nil //nolint:gosec // bitSize 32 guarantees the range.
}

func getenvIntCSV(key string, def []int) ([]int, error) {
	raw, ok := os.LookupEnv(key)
	if !ok || raw == "" {
		return def, nil
	}
	parts := strings.Split(raw, ",")
	out := make([]int, 0, len(parts))
	for _, p := range parts {
		v, err := strconv.Atoi(strings.TrimSpace(p))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", key, err)
		}
		out = append(out, v)
	}
	return out, nil
}

// getenvCSV читает список строк через запятую.
func getenvCSV(key string) ([]string, error) {
	raw, ok := os.LookupEnv(key)
	if !ok || strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		value := strings.TrimSpace(p)
		if value == "" {
			return nil, fmt.Errorf("%s: empty value", key)
		}
		out = append(out, value)
	}
	return out, nil
}

// instanceID нормализует CMS_INSTANCE_ID: пустое значение заменяется именем
// хоста, чтобы логи и метрики всегда содержали идентификатор экземпляра.
func instanceID(raw string) string {
	if id := strings.TrimSpace(raw); id != "" {
		return id
	}
	hostname, err := os.Hostname()
	if err != nil {
		return "cms"
	}
	if hostname = strings.TrimSpace(hostname); hostname == "" {
		return "cms"
	}
	return hostname
}

// directoryURL возвращает directory URL Let's Encrypt по режиму.
func directoryURL(staging bool) string {
	if staging {
		return "https://acme-staging-v02.api.letsencrypt.org/directory"
	}
	return "https://acme-v02.api.letsencrypt.org/directory"
}

// validateKEKFile проверяет, что файл KEK существует и содержит ровно 32 байта.
func validateKEKFile(path string) error {
	raw, err := os.ReadFile(path) //nolint:gosec // KEK path comes from trusted configuration.
	if err != nil {
		return fmt.Errorf("CMS_KEK_FILE: %w", err)
	}
	if len(raw) != 32 {
		return fmt.Errorf("CMS_KEK_FILE must contain exactly 32 bytes")
	}
	return nil
}
