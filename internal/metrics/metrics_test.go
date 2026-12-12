package metrics

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

// counterName — полное имя счётчика запросов.
const counterName = "cms_http_requests_total"

// newTestRouter собирает chi-роутер с middleware метрик и заданными маршрутами.
func newTestRouter(m *Metrics, register func(r chi.Router)) *chi.Mux {
	r := chi.NewRouter()
	r.Use(m.Middleware)
	register(r)
	return r
}

// TestMiddlewareCountsRequest проверяет счётчик, статус по умолчанию 200 и
// отсутствие инструментирования /metrics.
func TestMiddlewareCountsRequest(t *testing.T) {
	m := New()
	r := newTestRouter(m, func(r chi.Router) {
		r.Get("/test", func(w http.ResponseWriter, _ *http.Request) {
			// WriteHeader не вызывается: статус должен считаться как 200.
			_, _ = w.Write([]byte("ok"))
		})
		r.Handle(metricsPath, m.Handler())
	})

	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/test", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}

	got := testutil.ToFloat64(m.requests.WithLabelValues(http.MethodGet, "/test", "200"))
	if got != 1 {
		t.Fatalf("%s{method=GET,route=/test,status=200} = %v, want 1", counterName, got)
	}

	// Скрейп /metrics не должен добавлять серию с route="/metrics".
	if count := testutil.CollectAndCount(m.requests, counterName); count != 1 {
		t.Fatalf("got %d request series before scrape, want 1", count)
	}
	scrape := httptest.NewRecorder()
	r.ServeHTTP(scrape, httptest.NewRequest(http.MethodGet, metricsPath, nil))
	if count := testutil.CollectAndCount(m.requests, counterName); count != 1 {
		t.Fatalf("/metrics was instrumented: got %d request series, want 1", count)
	}
}

// TestMetricsHandler проверяет, что /metrics отдаёт 200 и счётчик запросов.
func TestMetricsHandler(t *testing.T) {
	m := New()
	r := newTestRouter(m, func(r chi.Router) {
		r.Get("/test", func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		})
		r.Handle(metricsPath, m.Handler())
	})

	r.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/test", nil))

	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, metricsPath, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	if body := rec.Body.String(); !strings.Contains(body, counterName) {
		t.Fatalf("/metrics body does not contain %s:\n%s", counterName, body)
	}
}

// TestMiddlewareUsesRouteTemplate проверяет, что разные пути одного шаблона не
// создают новые значения метки route.
func TestMiddlewareUsesRouteTemplate(t *testing.T) {
	m := New()
	r := newTestRouter(m, func(r chi.Router) {
		r.Get("/things/{id}", func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		})
	})

	for _, path := range []string{"/things/1", "/things/2"} {
		r.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, path, nil))
	}

	if count := testutil.CollectAndCount(m.requests, counterName); count != 1 {
		t.Fatalf("got %d request series, want 1 shared by route template", count)
	}
	got := testutil.ToFloat64(m.requests.WithLabelValues(http.MethodGet, "/things/{id}", "200"))
	if got != 2 {
		t.Fatalf("%s{route=/things/{id}} = %v, want 2", counterName, got)
	}
}

// TestMonitoringMetrics проверяет новые gauges и counters мониторинга.
func TestMonitoringMetrics(t *testing.T) {
	m := New()

	m.SetCertExpiry("org-1", "example.com", 5)
	if got := testutil.ToFloat64(m.certExpiry.WithLabelValues("org-1", "example.com")); got != 5 {
		t.Fatalf("cms_cert_expiry_days = %v, want 5", got)
	}

	m.IncRenewalFailure("org-1")
	m.IncRenewalFailure("org-1")
	if got := testutil.ToFloat64(m.renewalFailures.WithLabelValues("org-1")); got != 2 {
		t.Fatalf("cms_renewal_failures_total = %v, want 2", got)
	}

	m.IncProbeFailure("timeout")
	if got := testutil.ToFloat64(m.probeFailures.WithLabelValues("timeout")); got != 1 {
		t.Fatalf("cms_probe_failures_total = %v, want 1", got)
	}

	m.SetProbeDowntime("probe-1", 12.5)
	if got := testutil.ToFloat64(m.probeDowntime.WithLabelValues("probe-1")); got != 12.5 {
		t.Fatalf("cms_probe_downtime_seconds = %v, want 12.5", got)
	}

	m.ReplaceOpenAlerts(map[string]int64{"expiry": 2, "downtime": 1})
	if got := testutil.ToFloat64(m.alertsOpen.WithLabelValues("expiry")); got != 2 {
		t.Fatalf("cms_alerts_open{expiry} = %v, want 2", got)
	}
	m.ReplaceOpenAlerts(map[string]int64{"expiry": 0})
	if count := testutil.CollectAndCount(m.alertsOpen, "cms_alerts_open"); count != 1 {
		t.Fatalf("cms_alerts_open series = %d, want 1 after reset", count)
	}

	m.IncAlertNotifyFailure("expiry")
	if got := testutil.ToFloat64(m.alertNotifyFail.WithLabelValues("expiry")); got != 1 {
		t.Fatalf("cms_alert_notify_failures_total = %v, want 1", got)
	}
}

// TestMiddlewareTracksInflight проверяет рост и сброс in-flight во время запроса.
func TestMiddlewareTracksInflight(t *testing.T) {
	m := New()
	var during float64
	r := newTestRouter(m, func(r chi.Router) {
		r.Get("/slow", func(w http.ResponseWriter, _ *http.Request) {
			during = testutil.ToFloat64(m.inflight)
			w.WriteHeader(http.StatusNoContent)
		})
	})

	r.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/slow", nil))

	if during != 1 {
		t.Fatalf("inflight during request = %v, want 1", during)
	}
	if after := testutil.ToFloat64(m.inflight); after != 0 {
		t.Fatalf("inflight after request = %v, want 0", after)
	}
}
