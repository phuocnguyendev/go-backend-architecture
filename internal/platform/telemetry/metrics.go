package telemetry

import (
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
)

// Metrics holds the application's instruments.
//
// The set is deliberately small and follows the RED method (Rate, Errors,
// Duration) plus saturation signals for the two resources that actually run
// out: the database pool and the outbox backlog. Every metric here answers a
// question someone will ask during an incident. Metrics that answer no
// question are pure cost — each label combination is a separate time series
// stored forever.
type Metrics struct {
	Registry *prometheus.Registry

	HTTPRequests    *prometheus.CounterVec
	HTTPDuration    *prometheus.HistogramVec
	HTTPInFlight    prometheus.Gauge
	DBPoolInUse     prometheus.Gauge
	DBPoolIdle      prometheus.Gauge
	DBPoolWaits     prometheus.Gauge
	OutboxPending   prometheus.Gauge
	OutboxPublished *prometheus.CounterVec
	OutboxParked    prometheus.Gauge
	LoginAttempts   *prometheus.CounterVec
}

// NewMetrics builds a dedicated registry rather than using the global default.
// An explicit registry keeps tests isolated (no duplicate-registration panics)
// and keeps third-party libraries from silently adding series.
func NewMetrics(namespace string) *Metrics {
	reg := prometheus.NewRegistry()

	m := &Metrics{
		Registry: reg,
		HTTPRequests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: namespace,
			Name:      "http_requests_total",
			Help:      "Total HTTP requests by route, method and status class.",
			// Label on the route TEMPLATE ("/api/v1/users/:id"), never the raw
			// path. Using the raw path creates one time series per user id and
			// will take down Prometheus.
		}, []string{"method", "route", "status"}),

		HTTPDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Namespace: namespace,
			Name:      "http_request_duration_seconds",
			Help:      "HTTP request latency.",
			// Buckets chosen around the SLO boundaries we care about, not the
			// library defaults. You cannot compute a useful p99 against
			// buckets that do not straddle your target.
			Buckets: []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5},
		}, []string{"method", "route"}),

		HTTPInFlight: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: namespace,
			Name:      "http_requests_in_flight",
			Help:      "Requests currently being served.",
		}),

		DBPoolInUse: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: namespace, Name: "db_pool_in_use",
			Help: "Connections currently checked out of the pool.",
		}),
		DBPoolIdle: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: namespace, Name: "db_pool_idle",
			Help: "Idle connections in the pool.",
		}),
		DBPoolWaits: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: namespace, Name: "db_pool_wait_total",
			Help: "Cumulative number of waits for a connection. A rising value means the pool is saturated.",
		}),
		OutboxPending: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: namespace, Name: "outbox_pending_messages",
			Help: "Unpublished outbox rows. Sustained growth means the publisher is stuck.",
		}),
		OutboxPublished: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: namespace, Name: "outbox_messages_total",
			Help: "Outbox rows the relay has handled, by outcome.",
		}, []string{"outcome"}),
		OutboxParked: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: namespace, Name: "outbox_parked_messages",
			// Rows that exhausted their retries. They are not lost — they are
			// still in the table — but nobody is going to publish them
			// without a human, so any value above zero is an alert.
			Help: "Outbox rows that have exhausted their retry budget and need manual attention.",
		}),
		LoginAttempts: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: namespace, Name: "login_attempts_total",
			Help: "Login attempts by outcome. A spike in 'failure' is the credential-stuffing signal.",
		}, []string{"outcome"}),
	}

	reg.MustRegister(
		m.HTTPRequests, m.HTTPDuration, m.HTTPInFlight,
		m.DBPoolInUse, m.DBPoolIdle, m.DBPoolWaits,
		m.OutboxPending, m.OutboxPublished, m.OutboxParked, m.LoginAttempts,
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
	)

	return m
}
