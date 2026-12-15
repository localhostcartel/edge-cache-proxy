package metrics

import (
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

var defaultBuckets = []float64{0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0}

// PrometheusRecorder is a zero-dependency, concurrency-safe metrics collector
// exposing Prometheus 0.0.4 text exposition format on /metrics.
type PrometheusRecorder struct {
	mu              sync.RWMutex
	httpReqs        map[httpReqKey]uint64
	httpDurations   map[string]*histogramData
	upstreamReqs    map[upstreamReqKey]uint64
	upstreamDur     map[string]*histogramData
	securityBlocks  map[string]uint64
	cacheStatsFn    func() (entries int, bytes int64)
}

type httpReqKey struct {
	method string
	status string
	cache  string
}

type upstreamReqKey struct {
	target  string
	status  string
	outcome string
}

type histogramData struct {
	buckets []uint64
	count   uint64
	sum     float64
}

// NewPrometheusRecorder constructs a PrometheusRecorder.
func NewPrometheusRecorder() *PrometheusRecorder {
	return &PrometheusRecorder{
		httpReqs:       make(map[httpReqKey]uint64),
		httpDurations:  make(map[string]*histogramData),
		upstreamReqs:   make(map[upstreamReqKey]uint64),
		upstreamDur:    make(map[string]*histogramData),
		securityBlocks: make(map[string]uint64),
	}
}

// RegisterCacheStats attaches a callback queried on /metrics scrapes for cache
// entry count and byte footprint gauges.
func (p *PrometheusRecorder) RegisterCacheStats(fn func() (entries int, bytes int64)) {
	p.mu.Lock()
	p.cacheStatsFn = fn
	p.mu.Unlock()
}

// ObserveRequest records an edge HTTP request count and duration.
func (p *PrometheusRecorder) ObserveRequest(method string, statusCode int, cacheStatus string, duration time.Duration) {
	m := normalizeMethod(method)
	s := strconv.Itoa(statusCode)
	c := normalizeLabel(cacheStatus, "BYPASS")
	secs := duration.Seconds()
	if secs < 0 {
		secs = 0
	}

	p.mu.Lock()
	p.httpReqs[httpReqKey{method: m, status: s, cache: c}]++
	hist := p.httpDurations[c]
	if hist == nil {
		hist = newHistogramData()
		p.httpDurations[c] = hist
	}
	hist.observe(secs)
	p.mu.Unlock()
}

// ObserveUpstream records an upstream origin round-trip count and duration.
func (p *PrometheusRecorder) ObserveUpstream(target string, statusCode int, duration time.Duration, err error) {
	t := normalizeLabel(target, "unknown")
	s := strconv.Itoa(statusCode)
	outcome := "ok"
	if err != nil {
		outcome = "error"
	}
	secs := duration.Seconds()
	if secs < 0 {
		secs = 0
	}

	p.mu.Lock()
	p.upstreamReqs[upstreamReqKey{target: t, status: s, outcome: outcome}]++
	hist := p.upstreamDur[t]
	if hist == nil {
		hist = newHistogramData()
		p.upstreamDur[t] = hist
	}
	hist.observe(secs)
	p.mu.Unlock()
}

// ObserveSecurityBlock increments the counter for a security enforcement rule.
func (p *PrometheusRecorder) ObserveSecurityBlock(rule string) {
	r := normalizeLabel(rule, "unknown")
	p.mu.Lock()
	p.securityBlocks[r]++
	p.mu.Unlock()
}

// Handler returns an http.Handler serving Prometheus 0.0.4 text format.
func (p *PrometheusRecorder) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		p.WritePrometheus(w)
	})
}

// WritePrometheus writes all collected metric families in Prometheus text format.
func (p *PrometheusRecorder) WritePrometheus(w io.Writer) {
	p.mu.RLock()
	httpReqs := make([]struct {
		k httpReqKey
		v uint64
	}, 0, len(p.httpReqs))
	for k, v := range p.httpReqs {
		httpReqs = append(httpReqs, struct {
			k httpReqKey
			v uint64
		}{k: k, v: v})
	}

	httpDurs := make(map[string]histogramSnapshot, len(p.httpDurations))
	for k, h := range p.httpDurations {
		httpDurs[k] = h.snapshot()
	}

	upReqs := make([]struct {
		k upstreamReqKey
		v uint64
	}, 0, len(p.upstreamReqs))
	for k, v := range p.upstreamReqs {
		upReqs = append(upReqs, struct {
			k upstreamReqKey
			v uint64
		}{k: k, v: v})
	}

	upDurs := make(map[string]histogramSnapshot, len(p.upstreamDur))
	for k, h := range p.upstreamDur {
		upDurs[k] = h.snapshot()
	}

	secBlocks := make([]struct {
		rule string
		v    uint64
	}, 0, len(p.securityBlocks))
	for k, v := range p.securityBlocks {
		secBlocks = append(secBlocks, struct {
			rule string
			v    uint64
		}{rule: k, v: v})
	}
	cacheStatsFn := p.cacheStatsFn
	p.mu.RUnlock()

	sort.Slice(httpReqs, func(i, j int) bool {
		if httpReqs[i].k.method != httpReqs[j].k.method {
			return httpReqs[i].k.method < httpReqs[j].k.method
		}
		if httpReqs[i].k.status != httpReqs[j].k.status {
			return httpReqs[i].k.status < httpReqs[j].k.status
		}
		return httpReqs[i].k.cache < httpReqs[j].k.cache
	})

	fmt.Fprintln(w, "# HELP edgeproxy_http_requests_total Total HTTP requests handled by edgeproxy.")
	fmt.Fprintln(w, "# TYPE edgeproxy_http_requests_total counter")
	for _, item := range httpReqs {
		fmt.Fprintf(w, "edgeproxy_http_requests_total{method=%q,status=%q,cache=%q} %d\n",
			item.k.method, item.k.status, item.k.cache, item.v)
	}

	writeHistogramFamily(w,
		"edgeproxy_http_request_duration_seconds",
		"Edgeproxy HTTP request latency distribution in seconds.",
		"cache",
		httpDurs,
	)

	sort.Slice(upReqs, func(i, j int) bool {
		if upReqs[i].k.target != upReqs[j].k.target {
			return upReqs[i].k.target < upReqs[j].k.target
		}
		if upReqs[i].k.status != upReqs[j].k.status {
			return upReqs[i].k.status < upReqs[j].k.status
		}
		return upReqs[i].k.outcome < upReqs[j].k.outcome
	})

	fmt.Fprintln(w, "# HELP edgeproxy_upstream_requests_total Total upstream origin fetch attempts.")
	fmt.Fprintln(w, "# TYPE edgeproxy_upstream_requests_total counter")
	for _, item := range upReqs {
		fmt.Fprintf(w, "edgeproxy_upstream_requests_total{target=%q,status=%q,outcome=%q} %d\n",
			item.k.target, item.k.status, item.k.outcome, item.v)
	}

	writeHistogramFamily(w,
		"edgeproxy_upstream_request_duration_seconds",
		"Upstream origin round-trip latency distribution in seconds.",
		"target",
		upDurs,
	)

	sort.Slice(secBlocks, func(i, j int) bool {
		return secBlocks[i].rule < secBlocks[j].rule
	})
	fmt.Fprintln(w, "# HELP edgeproxy_security_blocks_total Total requests blocked by edge rate limiter or WAF.")
	fmt.Fprintln(w, "# TYPE edgeproxy_security_blocks_total counter")
	for _, item := range secBlocks {
		fmt.Fprintf(w, "edgeproxy_security_blocks_total{rule=%q} %d\n", item.rule, item.v)
	}

	if cacheStatsFn != nil {
		entries, bytes := cacheStatsFn()
		fmt.Fprintln(w, "# HELP edgeproxy_cache_entries Current number of cached entries.")
		fmt.Fprintln(w, "# TYPE edgeproxy_cache_entries gauge")
		fmt.Fprintf(w, "edgeproxy_cache_entries %d\n", entries)
		fmt.Fprintln(w, "# HELP edgeproxy_cache_bytes Current estimated memory footprint of cached entries in bytes.")
		fmt.Fprintln(w, "# TYPE edgeproxy_cache_bytes gauge")
		fmt.Fprintf(w, "edgeproxy_cache_bytes %d\n", bytes)
	}
}

type histogramSnapshot struct {
	buckets []uint64
	count   uint64
	sum     float64
}

func newHistogramData() *histogramData {
	return &histogramData{
		buckets: make([]uint64, len(defaultBuckets)),
	}
}

func (h *histogramData) observe(v float64) {
	h.count++
	h.sum += v
	for i, upper := range defaultBuckets {
		if v <= upper {
			h.buckets[i]++
		}
	}
}

func (h *histogramData) snapshot() histogramSnapshot {
	cp := make([]uint64, len(h.buckets))
	copy(cp, h.buckets)
	return histogramSnapshot{
		buckets: cp,
		count:   h.count,
		sum:     h.sum,
	}
}

func writeHistogramFamily(w io.Writer, name, help, labelName string, series map[string]histogramSnapshot) {
	fmt.Fprintf(w, "# HELP %s %s\n", name, help)
	fmt.Fprintf(w, "# TYPE %s histogram\n", name)

	keys := make([]string, 0, len(series))
	for k := range series {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, labelVal := range keys {
		snap := series[labelVal]
		for i, upper := range defaultBuckets {
			fmt.Fprintf(w, "%s_bucket{%s=%q,le=%q} %d\n",
				name, labelName, labelVal, strconv.FormatFloat(upper, 'g', -1, 64), snap.buckets[i])
		}
		fmt.Fprintf(w, "%s_bucket{%s=%q,le=\"+Inf\"} %d\n", name, labelName, labelVal, snap.count)
		fmt.Fprintf(w, "%s_sum{%s=%q} %s\n", name, labelName, labelVal, strconv.FormatFloat(snap.sum, 'g', -1, 64))
		fmt.Fprintf(w, "%s_count{%s=%q} %d\n", name, labelName, labelVal, snap.count)
	}
}

func normalizeMethod(m string) string {
	switch strings.ToUpper(strings.TrimSpace(m)) {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions:
		return strings.ToUpper(strings.TrimSpace(m))
	default:
		return "OTHER"
	}
}

func normalizeLabel(val, fallback string) string {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" {
		return fallback
	}
	return trimmed
}
