package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func setBaseEnv(t *testing.T) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "kek")
	if err := os.WriteFile(path, make([]byte, 32), 0o600); err != nil {
		t.Fatalf("write test KEK: %v", err)
	}
	t.Setenv("CMS_DB_DSN", "postgres://cms:cms@localhost:5432/cms?sslmode=disable")
	t.Setenv("CMS_KEK_FILE", path)
}

func TestLoadDeployAllowedHosts(t *testing.T) {
	setBaseEnv(t)
	t.Setenv("CMS_DEPLOY_ALLOWED_HOSTS", "hooks.example.com, *.internal.example.com")

	c, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(c.DeployAllowedHosts) != 2 {
		t.Fatalf("DeployAllowedHosts = %v", c.DeployAllowedHosts)
	}
	if c.DeployAllowedHosts[0] != "hooks.example.com" || c.DeployAllowedHosts[1] != "*.internal.example.com" {
		t.Errorf("DeployAllowedHosts = %v", c.DeployAllowedHosts)
	}
}

func TestLoadDeployAllowedHostsRejectsScheme(t *testing.T) {
	setBaseEnv(t)
	t.Setenv("CMS_DEPLOY_ALLOWED_HOSTS", "https://hooks.example.com/path")
	if _, err := Load(); err == nil {
		t.Fatal("Load accepted a URL in CMS_DEPLOY_ALLOWED_HOSTS")
	}
}

func TestLoadDefaults(t *testing.T) {
	setBaseEnv(t)
	c, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.HTTPAddr != ":8080" {
		t.Errorf("HTTPAddr = %q", c.HTTPAddr)
	}
	if c.DBMaxConns != 10 {
		t.Errorf("DBMaxConns = %d", c.DBMaxConns)
	}
	if c.MaintenanceWindow != "02:00-04:00" {
		t.Errorf("MaintenanceWindow = %q", c.MaintenanceWindow)
	}
	if c.RenewBefore != 720*time.Hour {
		t.Errorf("RenewBefore = %v", c.RenewBefore)
	}
	if got := c.AlertThresholds; len(got) != 5 || got[0] != 30 || got[4] != 1 {
		t.Errorf("AlertThresholds = %v", got)
	}
	if c.AuditRetentionDays != 365 {
		t.Errorf("AuditRetentionDays = %d", c.AuditRetentionDays)
	}
	if c.CookieSecure {
		t.Error("CookieSecure = true, want false")
	}
	if c.SessionTTL != 12*time.Hour {
		t.Errorf("SessionTTL = %v, want 12h", c.SessionTTL)
	}
	if !c.UIEnabled {
		t.Error("UIEnabled = false, want true")
	}
	if c.ACMETimeout != 5*time.Minute {
		t.Errorf("ACMETimeout = %v, want 5m", c.ACMETimeout)
	}
	if c.ACMEDirectoryURL != "https://acme-v02.api.letsencrypt.org/directory" {
		t.Errorf("ACMEDirectoryURL = %q", c.ACMEDirectoryURL)
	}
	if c.ACMEEmail != "" {
		t.Errorf("ACMEEmail = %q, want empty", c.ACMEEmail)
	}
	if !c.WorkerEnabled {
		t.Error("WorkerEnabled = false, want true")
	}
	if c.WorkerConcurrency != 2 {
		t.Errorf("WorkerConcurrency = %d, want 2", c.WorkerConcurrency)
	}
	if c.ProbeInterval != time.Minute {
		t.Errorf("ProbeInterval = %v, want 1m", c.ProbeInterval)
	}
	if c.ProbeTimeout != 10*time.Second {
		t.Errorf("ProbeTimeout = %v, want 10s", c.ProbeTimeout)
	}
	if c.ProbeAllowPrivate {
		t.Error("ProbeAllowPrivate = true, want false")
	}
	if !c.MonitoringEnabled {
		t.Error("MonitoringEnabled = false, want true")
	}
	if c.SIEMEnabled {
		t.Error("SIEMEnabled = true, want false")
	}
	if c.SIEMNetwork != "tcp" || c.SIEMAppName != "cms" || c.SIEMFacility != 16 {
		t.Errorf("SIEM defaults = %q/%q/%d", c.SIEMNetwork, c.SIEMAppName, c.SIEMFacility)
	}
	if c.OIDCEnabled {
		t.Error("OIDCEnabled = true, want false")
	}
	if !c.LocalAdminEnabled {
		t.Error("LocalAdminEnabled = false, want true")
	}
	if got := c.OIDCScopes; len(got) != 3 || got[0] != "openid" || got[2] != "email" {
		t.Errorf("OIDCScopes = %v", got)
	}
	if len(c.AlertEmailTo) != 0 {
		t.Errorf("AlertEmailTo = %v, want empty", c.AlertEmailTo)
	}
	if c.PublicBaseURL != "" {
		t.Errorf("PublicBaseURL = %q, want empty", c.PublicBaseURL)
	}
	if c.SMTPTLSMode != "starttls" {
		t.Errorf("SMTPTLSMode = %q, want starttls", c.SMTPTLSMode)
	}
}

func TestLoadAlertEmailAndPublicBaseURL(t *testing.T) {
	setBaseEnv(t)
	t.Setenv("CMS_ALERTS_EMAIL_TO", "ops@example.com, oncall@example.com")
	t.Setenv("CMS_PUBLIC_BASE_URL", "https://cms.example.com/")

	c, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := c.AlertEmailTo; len(got) != 2 || got[0] != "ops@example.com" || got[1] != "oncall@example.com" {
		t.Errorf("AlertEmailTo = %v", got)
	}
	if c.PublicBaseURL != "https://cms.example.com" {
		t.Errorf("PublicBaseURL = %q, want without trailing slash", c.PublicBaseURL)
	}
}

func TestLoadOIDC(t *testing.T) {
	setBaseEnv(t)
	t.Setenv("CMS_OIDC_ENABLED", "true")
	t.Setenv("CMS_OIDC_ISSUER", "https://adfs.example.com/adfs")
	t.Setenv("CMS_OIDC_CLIENT_ID", "cms")
	t.Setenv("CMS_OIDC_CLIENT_SECRET", "top-secret")
	t.Setenv("CMS_OIDC_REDIRECT_URL", "https://cms.example.com/auth/callback")
	t.Setenv("CMS_OIDC_SCOPES", "openid,profile,email,groups")
	t.Setenv("CMS_LOCAL_ADMIN_ENABLED", "false")

	c, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !c.OIDCEnabled {
		t.Error("OIDCEnabled = false, want true")
	}
	if c.LocalAdminEnabled {
		t.Error("LocalAdminEnabled = true, want false")
	}
	if c.OIDCIssuer != "https://adfs.example.com/adfs" || c.OIDCClientID != "cms" {
		t.Errorf("issuer/client = %q/%q", c.OIDCIssuer, c.OIDCClientID)
	}
	if got := c.OIDCScopes; len(got) != 4 || got[3] != "groups" {
		t.Errorf("OIDCScopes = %v", got)
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
}

func TestOIDCRedirectDerivedFromPublicBaseURL(t *testing.T) {
	setBaseEnv(t)
	t.Setenv("CMS_OIDC_ENABLED", "true")
	t.Setenv("CMS_OIDC_ISSUER", "https://adfs.example.com/adfs")
	t.Setenv("CMS_OIDC_CLIENT_ID", "cms")
	t.Setenv("CMS_OIDC_REDIRECT_URL", "")
	t.Setenv("CMS_PUBLIC_BASE_URL", "https://cms.example.com/")
	t.Setenv("CMS_LOCAL_ADMIN_ENABLED", "false")

	c, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if c.OIDCRedirectURL != "https://cms.example.com/auth/callback" {
		t.Errorf("OIDCRedirectURL = %q", c.OIDCRedirectURL)
	}
}

func TestOIDCGroupsFilterValidation(t *testing.T) {
	setBaseEnv(t)
	t.Setenv("CMS_OIDC_ENABLED", "true")
	t.Setenv("CMS_OIDC_ISSUER", "https://adfs.example.com/adfs")
	t.Setenv("CMS_OIDC_CLIENT_ID", "cms")
	t.Setenv("CMS_OIDC_REDIRECT_URL", "https://cms.example.com/auth/callback")
	t.Setenv("CMS_LOCAL_ADMIN_ENABLED", "false")

	t.Setenv("CMS_OIDC_GROUPS_FILTER_TYPE", "regexp")
	t.Setenv("CMS_OIDC_GROUPS_FILTER", "[")
	if _, err := Load(); err == nil {
		t.Fatal("Load accepted invalid regexp")
	}

	t.Setenv("CMS_OIDC_GROUPS_FILTER_TYPE", "prefix")
	t.Setenv("CMS_OIDC_GROUPS_FILTER", "")
	if _, err := Load(); err == nil {
		t.Fatal("Load accepted empty prefix")
	}
}

func TestLoadACMEStaging(t *testing.T) {
	setBaseEnv(t)
	t.Setenv("CMS_ACME_STAGING", "true")
	t.Setenv("CMS_ACME_EMAIL", "ssl@example.com")
	t.Setenv("CMS_ACME_DNS_SERVERS", "1.1.1.1:53, 8.8.8.8:53")

	c, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.ACMEDirectoryURL != "https://acme-staging-v02.api.letsencrypt.org/directory" {
		t.Errorf("ACMEDirectoryURL = %q", c.ACMEDirectoryURL)
	}
	if c.ACMEEmail != "ssl@example.com" {
		t.Errorf("ACMEEmail = %q", c.ACMEEmail)
	}
	if got := c.ACMEDNSServers; len(got) != 2 || got[0] != "1.1.1.1:53" || got[1] != "8.8.8.8:53" {
		t.Errorf("ACMEDNSServers = %v", got)
	}
}

func TestACMEDirectoryURLExplicitWins(t *testing.T) {
	setBaseEnv(t)
	t.Setenv("CMS_ACME_STAGING", "true")
	t.Setenv("CMS_ACME_DIRECTORY_URL", "https://acme.example/directory")

	c, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.ACMEDirectoryURL != "https://acme.example/directory" {
		t.Errorf("ACMEDirectoryURL = %q", c.ACMEDirectoryURL)
	}
}

func TestLoadSIEM(t *testing.T) {
	setBaseEnv(t)
	t.Setenv("CMS_SIEM_ENABLED", "true")
	t.Setenv("CMS_SIEM_NETWORK", "UDP")
	t.Setenv("CMS_SIEM_ADDR", "siem.example.com:514")
	t.Setenv("CMS_SIEM_FACILITY", "17")
	t.Setenv("CMS_SIEM_APPNAME", "cert-service")
	t.Setenv("CMS_SIEM_HOSTNAME", "cms-01")

	c, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !c.SIEMEnabled {
		t.Error("SIEMEnabled = false")
	}
	if c.SIEMNetwork != "udp" {
		t.Errorf("SIEMNetwork = %q", c.SIEMNetwork)
	}
	if c.SIEMAddr != "siem.example.com:514" || c.SIEMFacility != 17 {
		t.Errorf("SIEM addr/facility = %q/%d", c.SIEMAddr, c.SIEMFacility)
	}
	if c.SIEMAppName != "cert-service" || c.SIEMHostname != "cms-01" {
		t.Errorf("SIEM app/host = %q/%q", c.SIEMAppName, c.SIEMHostname)
	}
}

func TestValidateErrors(t *testing.T) {
	tests := []struct {
		name string
		mut  func(t *testing.T)
	}{
		{"missing dsn", func(t *testing.T) { t.Setenv("CMS_DB_DSN", "") }},
		{"missing kek", func(t *testing.T) { t.Setenv("CMS_KEK_FILE", "") }},
		{"bad log level", func(t *testing.T) { t.Setenv("CMS_LOG_LEVEL", "verbose") }},
		{"bad window", func(t *testing.T) { t.Setenv("CMS_MAINTENANCE_WINDOW", "4:00-2:00") }},
		{"inverted window", func(t *testing.T) { t.Setenv("CMS_MAINTENANCE_WINDOW", "04:00-02:00") }},
		{"bad tz", func(t *testing.T) { t.Setenv("CMS_MAINTENANCE_TZ", "Mars/Olympus") }},
		{"bad threshold", func(t *testing.T) { t.Setenv("CMS_ALERT_THRESHOLDS", "30,14,abc") }},
		{"ascending thresholds", func(t *testing.T) { t.Setenv("CMS_ALERT_THRESHOLDS", "1,7,30") }},
		{"bad duration", func(t *testing.T) { t.Setenv("CMS_RENEW_BEFORE", "30d") }},
		{"bad bool", func(t *testing.T) { t.Setenv("CMS_ACME_STAGING", "yes") }},
		{"bad session ttl", func(t *testing.T) { t.Setenv("CMS_SESSION_TTL", "0s") }},
		{"bad cookie bool", func(t *testing.T) { t.Setenv("CMS_COOKIE_SECURE", "yes") }},
		{"bad ui bool", func(t *testing.T) { t.Setenv("CMS_UI_ENABLED", "yes") }},
		{"bad oidc bool", func(t *testing.T) { t.Setenv("CMS_OIDC_ENABLED", "yes") }},
		{"bad alert email", func(t *testing.T) { t.Setenv("CMS_ALERTS_EMAIL_TO", "not-an-email") }},
		{"bad public base url", func(t *testing.T) { t.Setenv("CMS_PUBLIC_BASE_URL", "cms.example.com") }},
		{"bad smtp tls mode", func(t *testing.T) { t.Setenv("CMS_SMTP_TLS_MODE", "ssl") }},
		{"bad local admin bool", func(t *testing.T) { t.Setenv("CMS_LOCAL_ADMIN_ENABLED", "yes") }},
		{"no login methods", func(t *testing.T) { t.Setenv("CMS_LOCAL_ADMIN_ENABLED", "false") }},
		{"oidc without issuer", func(t *testing.T) {
			t.Setenv("CMS_OIDC_ENABLED", "true")
			t.Setenv("CMS_OIDC_ISSUER", "")
		}},
		{"oidc bad issuer", func(t *testing.T) {
			t.Setenv("CMS_OIDC_ENABLED", "true")
			t.Setenv("CMS_OIDC_ISSUER", "adfs.example.com")
		}},
		{"oidc without client id", func(t *testing.T) {
			t.Setenv("CMS_OIDC_ENABLED", "true")
			t.Setenv("CMS_OIDC_ISSUER", "https://adfs.example.com/adfs")
			t.Setenv("CMS_OIDC_CLIENT_ID", "")
		}},
		{"oidc without openid scope", func(t *testing.T) {
			t.Setenv("CMS_OIDC_ENABLED", "true")
			t.Setenv("CMS_OIDC_ISSUER", "https://adfs.example.com/adfs")
			t.Setenv("CMS_OIDC_CLIENT_ID", "cms")
			t.Setenv("CMS_OIDC_REDIRECT_URL", "https://cms.example.com/auth/callback")
			t.Setenv("CMS_OIDC_SCOPES", "profile,email")
		}},
		{"bad worker bool", func(t *testing.T) { t.Setenv("CMS_WORKER_ENABLED", "yes") }},
		{"bad worker concurrency", func(t *testing.T) { t.Setenv("CMS_WORKER_CONCURRENCY", "0") }},
		{"bad acme timeout", func(t *testing.T) { t.Setenv("CMS_ACME_TIMEOUT", "0s") }},
		{"bad acme email", func(t *testing.T) { t.Setenv("CMS_ACME_EMAIL", "not-an-email") }},
		{"bad acme dns", func(t *testing.T) { t.Setenv("CMS_ACME_DNS_SERVERS", "1.1.1.1:53,,8.8.8.8:53") }},
		{"bad siem bool", func(t *testing.T) { t.Setenv("CMS_SIEM_ENABLED", "yes") }},
		{"siem without addr", func(t *testing.T) {
			t.Setenv("CMS_SIEM_ENABLED", "true")
			t.Setenv("CMS_SIEM_ADDR", "")
		}},
		{"bad siem network", func(t *testing.T) {
			t.Setenv("CMS_SIEM_ENABLED", "true")
			t.Setenv("CMS_SIEM_ADDR", "siem.example.com:514")
			t.Setenv("CMS_SIEM_NETWORK", "unix")
		}},
		{"bad siem facility", func(t *testing.T) {
			t.Setenv("CMS_SIEM_ENABLED", "true")
			t.Setenv("CMS_SIEM_ADDR", "siem.example.com:514")
			t.Setenv("CMS_SIEM_FACILITY", "24")
		}},
		{"empty siem app name", func(t *testing.T) {
			t.Setenv("CMS_SIEM_ENABLED", "true")
			t.Setenv("CMS_SIEM_ADDR", "siem.example.com:514")
			t.Setenv("CMS_SIEM_APPNAME", " ")
		}},
		{"short kek", func(t *testing.T) {
			path := os.Getenv("CMS_KEK_FILE")
			if err := os.WriteFile(path, make([]byte, 31), 0o600); err != nil {
				t.Fatalf("write short KEK: %v", err)
			}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setBaseEnv(t)
			tt.mut(t)
			if _, err := Load(); err == nil {
				t.Fatalf("expected error")
			}
		})
	}
}

func TestParseWindow(t *testing.T) {
	tests := []struct {
		raw   string
		start int
		end   int
		ok    bool
	}{
		{"02:00-04:00", 120, 240, true},
		{"00:00-23:59", 0, 1439, true},
		{"aa:bb-cc:dd", 0, 0, false},
		{"04:00-02:00", 0, 0, false},
		{"02:00", 0, 0, false},
	}
	for _, tt := range tests {
		start, end, err := ParseWindow(tt.raw)
		if tt.ok && err != nil {
			t.Errorf("%q: unexpected error: %v", tt.raw, err)
		}
		if !tt.ok && err == nil {
			t.Errorf("%q: expected error", tt.raw)
		}
		if tt.ok && (start != tt.start || end != tt.end) {
			t.Errorf("%q: got %d-%d", tt.raw, start, end)
		}
	}
}
