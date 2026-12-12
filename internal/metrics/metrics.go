// Package metrics регистрирует метрики Prometheus и инструментирует HTTP-слой.
package metrics

import (
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

const (
	// metricsPath — путь, который не инструментируется, чтобы запросы самого
	// скрейпера не попадали в статистику HTTP.
	metricsPath = "/metrics"
	// unmatchedRoute — значение метки route для запросов, не совпавших с
	// зарегистрированным шаблоном. Сырой URL.Path в метку не попадает.
	unmatchedRoute = "unmatched"
)

// Metrics — набор HTTP-метрик сервиса с собственным реестром. Глобальный
// реестр Prometheus не используется: сервис не должен зависеть от чужого
// состояния и регистраций.
type Metrics struct {
	registry *prometheus.Registry
	requests *prometheus.CounterVec
	duration *prometheus.HistogramVec
	inflight prometheus.Gauge
	jobs     *prometheus.CounterVec
	jobTime  *prometheus.HistogramVec
	certs    *prometheus.GaugeVec
	deploy   *prometheus.CounterVec

	certExpiry      *prometheus.GaugeVec
	renewalFailures *prometheus.CounterVec
	probeFailures   *prometheus.CounterVec
	probeDowntime   *prometheus.GaugeVec
	alertsOpen      *prometheus.GaugeVec
	alertNotifyFail *prometheus.CounterVec
	ariChecks       *prometheus.CounterVec
	siemDropped     prometheus.Counter

	leader        *prometheus.GaugeVec
	leaderChanges *prometheus.CounterVec
	instanceInfo  *prometheus.GaugeVec
	jobsRequeued  *prometheus.CounterVec
}

// New создаёт метрики и регистрирует их в новом реестре. В реестр также
// попадают стандартные метрики процесса и runtime Go.
func New() *Metrics {
	registry := prometheus.NewRegistry()

	m := &Metrics{
		registry: registry,
		requests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "cms",
			Subsystem: "http",
			Name:      "requests_total",
			Help:      "Total number of HTTP requests handled by the service.",
		}, []string{"method", "route", "status"}),
		duration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Namespace: "cms",
			Subsystem: "http",
			Name:      "request_duration_seconds",
			Help:      "HTTP request duration in seconds.",
			Buckets:   prometheus.DefBuckets,
		}, []string{"method", "route"}),
		inflight: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: "cms",
			Subsystem: "http",
			Name:      "inflight_requests",
			Help:      "Current number of HTTP requests being processed.",
		}),
		jobs: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "cms",
			Name:      "jobs_total",
			Help:      "Total number of background jobs by type and resulting status.",
		}, []string{"type", "status"}),
		jobTime: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Namespace: "cms",
			Name:      "jobs_duration_seconds",
			Help:      "Background job execution duration in seconds.",
			Buckets:   []float64{0.1, 0.5, 1, 5, 15, 30, 60, 300},
		}, []string{"type"}),
		certs: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Namespace: "cms",
			Name:      "certificates_total",
			Help:      "Current number of certificates by status.",
		}, []string{"status"}),
		deploy: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "cms",
			Name:      "deploy_total",
			Help:      "Total number of push delivery attempts by target type and status.",
		}, []string{"type", "status"}),
		certExpiry: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Namespace: "cms",
			Name:      "cert_expiry_days",
			Help:      "Days until certificate expiry; negative means already expired.",
		}, []string{"org", "domain"}),
		renewalFailures: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "cms",
			Name:      "renewal_failures_total",
			Help:      "Total number of permanently failed certificate issuances and renewals.",
		}, []string{"org"}),
		probeFailures: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "cms",
			Name:      "probe_failures_total",
			Help:      "Total number of failed TLS probes by failure reason.",
		}, []string{"reason"}),
		probeDowntime: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Namespace: "cms",
			Name:      "probe_downtime_seconds",
			Help:      "Observed endpoint downtime in seconds for the last probe.",
		}, []string{"probe"}),
		alertsOpen: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Namespace: "cms",
			Name:      "alerts_open",
			Help:      "Current number of open alerts by kind.",
		}, []string{"kind"}),
		alertNotifyFail: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "cms",
			Name:      "alert_notify_failures_total",
			Help:      "Total number of alert notifications that could not be delivered.",
		}, []string{"kind"}),
		ariChecks: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "cms",
			Name:      "ari_checks_total",
			Help:      "Total number of ARI checks by result (ok, unsupported, error).",
		}, []string{"result"}),
		siemDropped: prometheus.NewCounter(prometheus.CounterOpts{
			Namespace: "cms",
			Name:      "siem_dropped_total",
			Help:      "Total number of audit events dropped by the SIEM writer.",
		}),
		leader: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Namespace: "cms",
			Name:      "leader",
			Help:      "1 if this instance holds the named leader lock, 0 otherwise.",
		}, []string{"name"}),
		leaderChanges: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "cms",
			Name:      "leader_changes_total",
			Help:      "Total number of leader lock acquisitions by name.",
		}, []string{"name"}),
		instanceInfo: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Namespace: "cms",
			Name:      "instance_info",
			Help:      "Build/instance information: always 1, the instance label identifies the process.",
		}, []string{"instance"}),
		jobsRequeued: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "cms",
			Name:      "jobs_requeued_total",
			Help:      "Total number of jobs returned to the queue by reason (stale, shutdown).",
		}, []string{"reason"}),
	}

	registry.MustRegister(
		m.requests,
		m.duration,
		m.inflight,
		m.jobs,
		m.jobTime,
		m.certs,
		m.deploy,
		m.certExpiry,
		m.renewalFailures,
		m.probeFailures,
		m.probeDowntime,
		m.alertsOpen,
		m.alertNotifyFail,
		m.ariChecks,
		m.siemDropped,
		m.leader,
		m.leaderChanges,
		m.instanceInfo,
		m.jobsRequeued,
		prometheus.NewGoCollector(),
		prometheus.NewProcessCollector(prometheus.ProcessCollectorOpts{}),
	)
	return m
}

// SetCertExpiry устанавливает cms_cert_expiry_days{org,domain}. org — UUID или
// slug организации из БД; domain — primary_domain сертификата.
func (m *Metrics) SetCertExpiry(org, domain string, days float64) {
	m.certExpiry.WithLabelValues(org, domain).Set(days)
}

// IncRenewalFailure увеличивает cms_renewal_failures_total{org} на единицу.
func (m *Metrics) IncRenewalFailure(org string) {
	m.renewalFailures.WithLabelValues(org).Inc()
}

// IncProbeFailure увеличивает cms_probe_failures_total{reason}. Допустимые
// причины: connect, tls, timeout.
func (m *Metrics) IncProbeFailure(reason string) {
	m.probeFailures.WithLabelValues(reason).Inc()
}

// SetProbeDowntime устанавливает cms_probe_downtime_seconds{probe}.
func (m *Metrics) SetProbeDowntime(probe string, seconds float64) {
	m.probeDowntime.WithLabelValues(probe).Set(seconds)
}

// SetOpenAlerts устанавливает cms_alerts_open{kind}.
func (m *Metrics) SetOpenAlerts(kind string, count int64) {
	m.alertsOpen.WithLabelValues(kind).Set(float64(count))
}

// ReplaceOpenAlerts заменяет значения cms_alerts_open{kind} результатом
// агрегата, удаляя серии для видов, которых больше нет среди открытых.
func (m *Metrics) ReplaceOpenAlerts(counts map[string]int64) {
	m.alertsOpen.Reset()
	for kind, count := range counts {
		m.SetOpenAlerts(kind, count)
	}
}

// IncAlertNotifyFailure увеличивает cms_alert_notify_failures_total{kind}.
func (m *Metrics) IncAlertNotifyFailure(kind string) {
	m.alertNotifyFail.WithLabelValues(kind).Inc()
}

// IncARICheck увеличивает cms_ari_checks_total{result}. Допустимые значения:
// ok, unsupported, error.
func (m *Metrics) IncARICheck(result string) {
	m.ariChecks.WithLabelValues(result).Inc()
}

// IncSIEMDropped увеличивает cms_siem_dropped_total: событие не попало в
// syslog из-за переполнения очереди или недоступности приёмника.
func (m *Metrics) IncSIEMDropped() {
	m.siemDropped.Inc()
}

// SetInstanceInfo публикует cms_instance_info{instance}: метка отличает
// реплики за балансировщиком, значение всегда 1.
func (m *Metrics) SetInstanceInfo(instance string) {
	m.instanceInfo.WithLabelValues(instance).Set(1)
}

// AddJobRequeued увеличивает cms_jobs_requeued_total{reason} на count. reason:
// stale (задача зависла после падения экземпляра) или shutdown.
func (m *Metrics) AddJobRequeued(reason string, count int64) {
	if count <= 0 {
		return
	}
	m.jobsRequeued.WithLabelValues(reason).Add(float64(count))
}

// SetLeader публикует cms_leader{name}: 1 — экземпляр держит блокировку
// лидера, 0 — не держит.
func (m *Metrics) SetLeader(name string, leader bool) {
	value := 0.0
	if leader {
		value = 1
	}
	m.leader.WithLabelValues(name).Set(value)
}

// IncLeaderChange увеличивает cms_leader_changes_total{name}: экземпляр получил
// блокировку лидера.
func (m *Metrics) IncLeaderChange(name string) {
	m.leaderChanges.WithLabelValues(name).Inc()
}

// SetCertificateCounts заменяет значения cms_certificates_total{status}.
func (m *Metrics) SetCertificateCounts(counts map[string]int64) {
	m.certs.Reset()
	for status, count := range counts {
		m.certs.WithLabelValues(status).Set(float64(count))
	}
}

// JobFinished фиксирует завершение фоновой задачи: счётчик по типу и
// итоговому статусу (succeeded/failed/queued) и длительность выполнения.
func (m *Metrics) JobFinished(jobType, status string, duration time.Duration) {
	m.jobs.WithLabelValues(jobType, status).Inc()
	m.jobTime.WithLabelValues(jobType).Observe(duration.Seconds())
}

// IncDeploy увеличивает cms_deploy_total{type,status}: попытка push-доставки
// сертификата на цель. status — success или failed.
func (m *Metrics) IncDeploy(targetType, status string) {
	m.deploy.WithLabelValues(targetType, status).Inc()
}

// Handler возвращает обработчик /metrics, отдающий метрики собственного
// реестра в текстовом формате Prometheus.
func (m *Metrics) Handler() http.Handler {
	return promhttp.HandlerFor(m.registry, promhttp.HandlerOpts{})
}

// Middleware инструментирует HTTP-запросы: считает in-flight, статус ответа и
// длительность. Метка route берётся из шаблона chi, а не из сырого URL, чтобы
// кардинальность не росла вместе с числом уникальных путей. Запросы к /metrics
// не инструментируются.
func (m *Metrics) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == metricsPath {
			next.ServeHTTP(w, r)
			return
		}

		m.inflight.Inc()
		defer m.inflight.Dec()

		start := time.Now()
		sw := &statusWriter{ResponseWriter: w}
		next.ServeHTTP(sw, r)

		status := sw.status
		if status == 0 {
			// Обработчик ничего не записал: net/http отправит 200.
			status = http.StatusOK
		}

		route := unmatchedRoute
		if rctx := chi.RouteContext(r.Context()); rctx != nil {
			if pattern := rctx.RoutePattern(); pattern != "" {
				route = pattern
			}
		}

		m.requests.WithLabelValues(r.Method, route, strconv.Itoa(status)).Inc()
		m.duration.WithLabelValues(r.Method, route).Observe(time.Since(start).Seconds())
	})
}

// statusWriter запоминает первый записанный статус ответа.
type statusWriter struct {
	http.ResponseWriter
	status int
}

// Unwrap возвращает исходный ResponseWriter для http.ResponseController.
func (w *statusWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

// WriteHeader запоминает первый записанный статус.
func (w *statusWriter) WriteHeader(status int) {
	if w.status != 0 {
		return
	}
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}

// Write записывает тело и считает неявный статус 200.
func (w *statusWriter) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(p)
}
