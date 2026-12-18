package telemetry

import (
	"net/http"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"go.opentelemetry.io/otel"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"
)

// Metrics holds Prometheus collectors for ToolGate observability.
type Metrics struct {
	Registry           *prometheus.Registry
	RequestsTotal      *prometheus.CounterVec
	PolicyDecisions    *prometheus.CounterVec
	StageOverheadSecs  *prometheus.HistogramVec
	SanitizerRedacts   *prometheus.CounterVec
	ManifestDriftTotal *prometheus.CounterVec
	Tracer             trace.Tracer
}

func NewMetrics() *Metrics {
	reg := prometheus.NewRegistry()
	m := &Metrics{
		Registry: reg,
		RequestsTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "toolgate_requests_total",
			Help: "Total MCP requests handled by ToolGate.",
		}, []string{"server", "method", "outcome"}),
		PolicyDecisions: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "toolgate_policy_decisions_total",
			Help: "Policy decisions by effect and tool.",
		}, []string{"server", "tool", "effect"}),
		StageOverheadSecs: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "toolgate_proxy_overhead_seconds",
			Help:    "Latency added by each ToolGate proxy stage in seconds.",
			Buckets: []float64{0.0001, 0.00025, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1},
		}, []string{"stage"}),
		SanitizerRedacts: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "toolgate_sanitizer_redactions_total",
			Help: "Count of redacted secrets or PII items by category.",
		}, []string{"category"}),
		ManifestDriftTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "toolgate_manifest_drift_total",
			Help: "Count of detected tool description or schema drift events.",
		}, []string{"server", "tool"}),
	}

	reg.MustRegister(
		m.RequestsTotal,
		m.PolicyDecisions,
		m.StageOverheadSecs,
		m.SanitizerRedacts,
		m.ManifestDriftTotal,
	)

	tp := sdktrace.NewTracerProvider()
	otel.SetTracerProvider(tp)
	m.Tracer = tp.Tracer("github.com/rajat-blr/toolgate")
	return m
}

func (m *Metrics) Handler() http.Handler {
	return promhttp.HandlerFor(m.Registry, promhttp.HandlerOpts{})
}
