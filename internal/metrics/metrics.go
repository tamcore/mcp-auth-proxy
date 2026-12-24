// Package metrics holds the Prometheus instrumentation. Labels are bounded by
// configuration and the database: user names, key labels, upstream and tool
// names, and fixed outcome words. Arguments, results, codes and tokens never
// become a label.
package metrics

import (
	"context"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
	"github.com/tamcore/mcp-auth-proxy/internal/version"
)

// Tool call outcomes.
const (
	ToolSuccess       = "success"
	ToolError         = "tool_error" // the upstream answered with an error result
	ToolUpstreamError = "upstream_error"
	ToolBlocked       = "blocked"
)

// Auth tool results.
const (
	AuthGranted     = "granted"
	AuthWrongCode   = "wrong_code"
	AuthExpired     = "expired"
	AuthExhausted   = "exhausted"
	AuthNoChallenge = "no_challenge"
	AuthWaiting     = "waiting" // too many wrong codes; the code was not checked
	AuthError       = "error"   // the gate failed, e.g. a database error
)

const (
	metricsNamespace = "mcp_proxy"
	labelUser        = "user"
	labelKey         = "key"
	labelUpstream    = "upstream"
	labelTool        = "tool"
	scrapeTimeout    = 5 * time.Second

	// maxLabelRunes cuts user-chosen label values (key labels, names) short.
	maxLabelRunes = 64
	// maxToolSeries caps distinct upstream/tool pairs: a user's own upstream
	// could rename its tools endlessly, and users can add upstreams under new
	// names. Further pairs count as upstream "other", tool "other".
	maxToolSeries = 500
	otherLabel    = "other"
	// unknownUser marks an owned key whose owner could not be read, so it is
	// not mistaken for a key without an owner (user "").
	unknownUser = "unknown"
)

// clean makes s a valid, bounded label value: Prometheus rejects invalid
// UTF-8, and the collectors panic on it.
func clean(s string) string {
	s = strings.ToValidUTF8(s, "?")
	if r := []rune(s); len(r) > maxLabelRunes {
		s = string(r[:maxLabelRunes])
	}
	return s
}

// lowerClean is clean for the user and key labels, which are lowercase.
func lowerClean(s string) string { return clean(strings.ToLower(strings.ToValidUTF8(s, "?"))) }

// Who names the key behind an event: the owner's username and the key label,
// both lowercase. User is "" for a key without an owner.
type Who struct {
	User string
	Key  string
}

// WhoOf builds the labels for key; the owner's name is read from st.
func WhoOf(ctx context.Context, st *store.Store, key *store.Key) Who {
	w := Who{Key: lowerClean(key.Label)}
	if key.UserID != nil && st != nil {
		w.User = unknownUser
		if u, err := st.UserByID(ctx, *key.UserID); err == nil {
			w.User = lowerClean(u.Username)
		}
	}
	return w
}

// KeyStates is the database view the key gauges are read from at scrape time.
type KeyStates interface {
	KeyStates(ctx context.Context, now time.Time) ([]store.KeyState, error)
}

// Metrics is the registry-bound instrumentation set.
type Metrics struct {
	mu    sync.Mutex
	tools map[string]bool // upstream/tool pairs that have their own series

	registry     *prometheus.Registry
	toolCalls    *prometheus.CounterVec
	toolDuration *prometheus.HistogramVec
	auth         *prometheus.CounterVec
	challenges   *prometheus.CounterVec
	auditPurged  prometheus.Gauge
	cached       prometheus.Gauge
}

// New registers the Go and process collectors, build_info, the event metrics,
// and, when keys is not nil, the per-key state gauges on reg (or a fresh
// registry when reg is nil).
func New(reg *prometheus.Registry, keys KeyStates, logger *slog.Logger) *Metrics {
	if reg == nil {
		reg = prometheus.NewRegistry()
	}
	m := &Metrics{
		tools:    map[string]bool{},
		registry: reg,
		toolCalls: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: metricsNamespace, Name: "tool_calls_total",
			Help: "Proxied tool calls by user, key, upstream, tool and outcome (success, tool_error, upstream_error, blocked).",
		}, []string{labelUser, labelKey, labelUpstream, labelTool, "outcome"}),
		toolDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Namespace: metricsNamespace, Name: "tool_duration_seconds",
			Help:    "Latency of proxied tool calls that reached the upstream.",
			Buckets: []float64{0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60},
		}, []string{labelUpstream, labelTool}),
		auth: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: metricsNamespace, Name: "auth_events_total",
			Help: "Auth tool calls by user, key and result.",
		}, []string{labelUser, labelKey, "result"}),
		challenges: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: metricsNamespace, Name: "challenges_total",
			Help: "One-time-code challenges created, by user and key.",
		}, []string{labelUser, labelKey}),
		auditPurged: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: metricsNamespace, Name: "audit_purge_last_success_timestamp_seconds",
			Help: "Last time expired audit entries were removed without an error; 0 if never.",
		}),
		cached: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: metricsNamespace, Name: "cached_key_servers",
			Help: "Keys whose MCP server with its tool list is in memory.",
		}),
	}
	buildInfo := prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Namespace: metricsNamespace, Name: "build_info",
		Help: "Always 1, labelled with the build identity.",
	}, []string{"version", "commit"})
	buildInfo.WithLabelValues(version.Version, version.Commit).Set(1)
	reg.MustRegister(
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
		buildInfo, m.toolCalls, m.toolDuration, m.auth, m.challenges, m.auditPurged, m.cached,
	)
	if keys != nil {
		reg.MustRegister(newKeyCollector(keys, logger))
	}
	return m
}

// Registry returns the underlying registry.
func (m *Metrics) Registry() *prometheus.Registry { return m.registry }

// Handler serves /metrics. A failed key-state read drops only those gauges
// (and is logged), so the target never looks down because of one query.
func (m *Metrics) Handler() http.Handler {
	return promhttp.HandlerFor(m.registry, promhttp.HandlerOpts{ErrorHandling: promhttp.ContinueOnError})
}

// ToolCall counts one proxied tool call; took is observed only for calls that
// reached the upstream (took > 0).
func (m *Metrics) ToolCall(w Who, upstream, tool, outcome string, took time.Duration) {
	upstream, tool = m.toolLabels(clean(upstream), clean(tool))
	m.toolCalls.WithLabelValues(w.User, w.Key, upstream, tool, outcome).Inc()
	if took > 0 {
		m.toolDuration.WithLabelValues(upstream, tool).Observe(took.Seconds())
	}
}

// toolLabels returns upstream and tool, or "other" for both once
// maxToolSeries pairs are in use.
func (m *Metrics) toolLabels(upstream, tool string) (string, string) {
	k := upstream + "\x00" + tool
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.tools[k] {
		return upstream, tool
	}
	if len(m.tools) >= maxToolSeries {
		return otherLabel, otherLabel
	}
	m.tools[k] = true
	return upstream, tool
}

// Auth counts one auth tool call.
func (m *Metrics) Auth(w Who, result string) { m.auth.WithLabelValues(w.User, w.Key, result).Inc() }

// Challenge counts a newly created challenge.
func (m *Metrics) Challenge(w Who) { m.challenges.WithLabelValues(w.User, w.Key).Inc() }

// CachedServers records how many keys have their MCP server in memory.
func (m *Metrics) CachedServers(n int) { m.cached.Set(float64(n)) }

// AuditPurged records a successful removal of expired audit entries.
func (m *Metrics) AuditPurged(at time.Time) { m.auditPurged.Set(float64(at.Unix())) }
