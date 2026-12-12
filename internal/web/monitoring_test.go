package web

import (
	"context"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"cms/internal/monitor"
	"cms/internal/store"
)

// stringValue возвращает указатель на строку.
func stringValue(value string) *string {
	return &value
}

// monitorStatsFixture возвращает заполненные статистики дашборда.
func monitorStatsFixture() monitor.Stats {
	now := time.Now().UTC()
	return monitor.Stats{
		Expiring30:  4,
		Expiring7:   2,
		ProbeErrors: 1,
		OpenAlerts:  3,
		Nearest: []store.ListNearestExpirationsRow{{
			ID: uuid.New(), PrimaryDomain: "soon.example.com", OrgName: "Org",
			NotAfter: pgtype.Timestamptz{Time: now.Add(48 * time.Hour), Valid: true},
		}},
		RecentAlerts: []store.ListRecentAlertsRow{{
			ID: uuid.New(), Kind: "expiry", Severity: "warning", Status: "open",
			Message: "expires soon", OrgName: "Org",
			CreatedAt: pgtype.Timestamptz{Time: now, Valid: true},
		}},
	}
}

// TestProbesPageCRUD проверяет страницу проб, создание и удаление.
func TestProbesPageCRUD(t *testing.T) {
	env := newWebTestEnv(t)
	org, err := env.orgs.Create(context.Background(), "Org", "org-one")
	if err != nil {
		t.Fatalf("create org: %v", err)
	}
	probeID := uuid.New()
	env.probes.items = []store.ListAllProbesRow{{
		ID: probeID, OrgID: org.ID, Host: "nginx.example.com", Port: 443,
		IntervalSec: 3600, Status: stringValue("ok"), OrgName: "Org",
	}}

	session, csrf, _ := env.login(t, env.admin.Email, "/probes")
	page := env.request(t, http.MethodGet, "/probes", nil, session)
	assertStatus(t, page, http.StatusOK)
	assertContains(t, page.Body.String(), "nginx.example.com")
	assertContains(t, page.Body.String(), "Org")

	created := env.request(t, http.MethodPost, "/probes", url.Values{
		"csrf":         {csrf},
		"org_id":       {org.ID.String()},
		"host":         {"tls.example.com"},
		"port":         {"8443"},
		"servername":   {"tls.example.com"},
		"interval_sec": {"300"},
	}, session)
	assertStatus(t, created, http.StatusSeeOther)
	if env.probes.created.Host != "tls.example.com" || env.probes.created.Port != 8443 {
		t.Fatalf("created probe = %+v", env.probes.created)
	}

	deleted := env.request(t, http.MethodPost, "/probes/"+probeID.String()+"/delete",
		url.Values{"csrf": {csrf}}, session)
	assertStatus(t, deleted, http.StatusSeeOther)
	if env.probes.deleted != probeID {
		t.Fatalf("deleted = %s, want %s", env.probes.deleted, probeID)
	}
}

// TestAlertsPageAndResolve проверяет список алертов и кнопку Resolve.
func TestAlertsPageAndResolve(t *testing.T) {
	env := newWebTestEnv(t)
	org, err := env.orgs.Create(context.Background(), "Org", "org-alerts")
	if err != nil {
		t.Fatalf("create org: %v", err)
	}
	alertID := uuid.New()
	env.alerts.items = []store.ListAllAlertsRow{{
		ID: alertID, OrgID: org.ID, Kind: "expiry", Severity: "warning",
		Status: "open", Message: "Сертификат истекает", OrgName: "Org",
		CreatedAt: pgtype.Timestamptz{Time: time.Now().UTC(), Valid: true},
	}}

	session, csrf, _ := env.login(t, env.admin.Email, "/alerts")
	page := env.request(t, http.MethodGet, "/alerts?status=open", nil, session)
	assertStatus(t, page, http.StatusOK)
	assertContains(t, page.Body.String(), "Сертификат истекает")
	assertContains(t, page.Body.String(), "expiry")

	resolved := env.request(t, http.MethodPost, "/alerts/"+alertID.String()+"/resolve",
		url.Values{"csrf": {csrf}}, session)
	assertStatus(t, resolved, http.StatusSeeOther)
	if env.alerts.resolved != alertID {
		t.Fatalf("resolved = %s, want %s", env.alerts.resolved, alertID)
	}
}

// TestDashboardMonitoringCards проверяет карточки и списки дашборда.
func TestDashboardMonitoringCards(t *testing.T) {
	env := newWebTestEnv(t)
	env.monitor.stats = monitorStatsFixture()
	session, _, _ := env.login(t, env.admin.Email, "/")

	page := env.request(t, http.MethodGet, "/", nil, session)
	assertStatus(t, page, http.StatusOK)
	body := page.Body.String()
	assertContains(t, body, "Истекают ≤30 дней")
	assertContains(t, body, "Ближайшие истечения")
	assertContains(t, body, "Последние алерты")
	assertContains(t, body, "soon.example.com")
}
