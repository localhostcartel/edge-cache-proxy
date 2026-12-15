package metrics

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestPrometheusRecorderExpositionAndConcurrency(t *testing.T) {
	t.Parallel()

	rec := NewPrometheusRecorder()
	rec.RegisterCacheStats(func() (int, int64) { return 42, 8192 })

	rec.ObserveRequest(http.MethodGet, http.StatusOK, "HIT", 3*time.Millisecond)
	rec.ObserveRequest(http.MethodGet, http.StatusOK, "MISS", 20*time.Millisecond)
	rec.ObserveRequest("CUSTOM", http.StatusMethodNotAllowed, "BYPASS", 1*time.Millisecond)
	rec.ObserveUpstream("origin:9001", http.StatusOK, 15*time.Millisecond, nil)
	rec.ObserveUpstream("origin:9001", 0, 50*time.Millisecond, errors.New("dial timeout"))
	rec.ObserveSecurityBlock("sqli")

	rr := httptest.NewRecorder()
	rec.Handler().ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/metrics", nil))

	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr.Code)
	}
	if ct := rr.Header().Get("Content-Type"); !strings.Contains(ct, "text/plain; version=0.0.4") {
		t.Fatalf("unexpected content-type %q", ct)
	}

	body := rr.Body.String()
	expected := []string{
		`edgeproxy_http_requests_total{method="GET",status="200",cache="HIT"} 1`,
		`edgeproxy_http_requests_total{method="OTHER",status="405",cache="BYPASS"} 1`,
		`edgeproxy_http_request_duration_seconds_bucket{cache="HIT",le="0.005"} 1`,
		`edgeproxy_http_request_duration_seconds_bucket{cache="HIT",le="+Inf"} 1`,
		`edgeproxy_upstream_requests_total{target="origin:9001",status="200",outcome="ok"} 1`,
		`edgeproxy_upstream_requests_total{target="origin:9001",status="0",outcome="error"} 1`,
		`edgeproxy_security_blocks_total{rule="sqli"} 1`,
		`edgeproxy_cache_entries 42`,
		`edgeproxy_cache_bytes 8192`,
	}
	for _, want := range expected {
		if !strings.Contains(body, want) {
			t.Fatalf("metrics output missing %q\nfull output:\n%s", want, body)
		}
	}

	// Concurrent stress test under -race.
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 50 {
				rec.ObserveRequest(http.MethodGet, http.StatusOK, "HIT", 2*time.Millisecond)
				rec.ObserveUpstream("origin:9001", http.StatusOK, 5*time.Millisecond, nil)
				rec.ObserveSecurityBlock("rate_limit")
				var sb strings.Builder
				rec.WritePrometheus(&sb)
			}
		}()
	}
	wg.Wait()
}
