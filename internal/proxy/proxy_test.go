package proxy

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/localhostcartel/edge-cache-proxy/internal/config"
	"github.com/localhostcartel/edge-cache-proxy/internal/security"
)

// roundTripFunc adapts a function into an http.RoundTripper so tests run without sockets.
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestStaticRouterPrecedenceAndPrefixBoundary(t *testing.T) {
	t.Parallel()

	router, err := NewStaticRouter(config.UpstreamConfig{
		DefaultTarget: "http://default-origin:9000",
		Routes: []config.RouteConfig{
			{Name: "api", PathPrefix: "/api", Target: "http://api-origin:9001", StripPrefix: true},
			{Name: "api-v2", PathPrefix: "/api/v2", Target: "http://api-v2-origin:9002", StripPrefix: true},
			{Name: "cdn-host", Host: "cdn.example.com", PathPrefix: "/assets", Target: "http://cdn-origin:9003"},
		},
	})
	if err != nil {
		t.Fatalf("NewStaticRouter error: %v", err)
	}

	tests := []struct {
		name       string
		host       string
		path       string
		wantTarget string
	}{
		{name: "longest prefix wins", host: "edge.local", path: "/api/v2/users", wantTarget: "http://api-v2-origin:9002"},
		{name: "exact prefix match", host: "edge.local", path: "/api", wantTarget: "http://api-origin:9001"},
		{name: "prefix boundary respected", host: "edge.local", path: "/apiv2/users", wantTarget: "http://default-origin:9000"},
		{name: "host scoped route wins", host: "cdn.example.com:8080", path: "/assets/app.js", wantTarget: "http://cdn-origin:9003"},
		{name: "default fallback", host: "edge.local", path: "/index.html", wantTarget: "http://default-origin:9000"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			req := httptest.NewRequest(http.MethodGet, "http://"+tc.host+tc.path, nil)
			rt, err := router.Resolve(req)
			if err != nil {
				t.Fatalf("Resolve error: %v", err)
			}
			if rt.Target.String() != tc.wantTarget {
				t.Fatalf("got target %q, want %q", rt.Target.String(), tc.wantTarget)
			}
		})
	}
}

func TestHandlerForwardsStripsHopByHopAndSetsForwardingHeaders(t *testing.T) {
	t.Parallel()

	router, err := NewStaticRouter(config.UpstreamConfig{
		Routes: []config.RouteConfig{
			{Name: "api", PathPrefix: "/api", Target: "http://origin.internal:9001/base", StripPrefix: true},
		},
	})
	if err != nil {
		t.Fatalf("NewStaticRouter error: %v", err)
	}

	var captured *http.Request
	transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		captured = req
		hdr := make(http.Header)
		hdr.Set("Content-Type", "application/json")
		hdr.Set("Connection", "X-Custom-Hop")
		hdr.Set("X-Custom-Hop", "drop-me")
		hdr.Set("Keep-Alive", "timeout=5")
		hdr.Set("Transfer-Encoding", "chunked")
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     hdr,
			Body:       io.NopCloser(strings.NewReader(`{"ok":true}`)),
		}, nil
	})

	h, err := NewHandler(Options{
		Router:    router,
		Transport: transport,
	})
	if err != nil {
		t.Fatalf("NewHandler error: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://edge.example.com/api/items?page=2", nil)
	req.RemoteAddr = "203.0.113.42:51234"
	req.Header.Set("Connection", "X-Req-Hop, Upgrade")
	req.Header.Set("X-Req-Hop", "secret-hop")
	req.Header.Set("Upgrade", "h2c")
	req.Header.Set("X-Trace-ID", "trace-123")

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", rec.Code)
	}
	if rec.Body.String() != `{"ok":true}` {
		t.Fatalf("unexpected body %q", rec.Body.String())
	}

	// Verify upstream request path/query/host and header stripping.
	if captured == nil {
		t.Fatal("upstream transport was not called")
	}
	if captured.URL.String() != "http://origin.internal:9001/base/items?page=2" {
		t.Fatalf("unexpected upstream URL %q", captured.URL.String())
	}
	if captured.Host != "origin.internal:9001" {
		t.Fatalf("expected upstream Host header origin.internal:9001, got %q", captured.Host)
	}
	for _, stripped := range []string{"Connection", "X-Req-Hop", "Upgrade"} {
		if got := captured.Header.Get(stripped); got != "" {
			t.Fatalf("expected request hop-by-hop header %s to be stripped, got %q", stripped, got)
		}
	}
	if captured.Header.Get("X-Trace-ID") != "trace-123" {
		t.Fatalf("expected end-to-end header X-Trace-ID preserved")
	}
	if captured.Header.Get("X-Forwarded-For") != "203.0.113.42" {
		t.Fatalf("unexpected X-Forwarded-For: %q", captured.Header.Get("X-Forwarded-For"))
	}
	if captured.Header.Get("X-Forwarded-Host") != "edge.example.com" {
		t.Fatalf("unexpected X-Forwarded-Host: %q", captured.Header.Get("X-Forwarded-Host"))
	}
	if captured.Header.Get("X-Forwarded-Proto") != "http" {
		t.Fatalf("unexpected X-Forwarded-Proto: %q", captured.Header.Get("X-Forwarded-Proto"))
	}
	if !strings.Contains(captured.Header.Get("Via"), "edgeproxy") {
		t.Fatalf("expected Via header to include edgeproxy, got %q", captured.Header.Get("Via"))
	}

	// Verify response hop-by-hop stripping and X-Cache header.
	for _, stripped := range []string{"Connection", "X-Custom-Hop", "Keep-Alive", "Transfer-Encoding"} {
		if got := rec.Header().Get(stripped); got != "" {
			t.Fatalf("expected response hop-by-hop header %s to be stripped, got %q", stripped, got)
		}
	}
	if rec.Header().Get("X-Cache") != "BYPASS" {
		t.Fatalf("expected X-Cache=BYPASS, got %q", rec.Header().Get("X-Cache"))
	}
}

func TestHandlerUpstreamErrorsAndTimeout(t *testing.T) {
	t.Parallel()

	router, err := NewStaticRouter(config.UpstreamConfig{
		DefaultTarget: "http://origin.internal:9001",
	})
	if err != nil {
		t.Fatalf("NewStaticRouter error: %v", err)
	}

	t.Run("upstream transport failure returns 502", func(t *testing.T) {
		t.Parallel()
		h, err := NewHandler(Options{
			Router: router,
			Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				return nil, errors.New("connection refused")
			}),
		})
		if err != nil {
			t.Fatalf("NewHandler error: %v", err)
		}

		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://edge.local/test", nil))
		if rec.Code != http.StatusBadGateway {
			t.Fatalf("expected 502 Bad Gateway, got %d", rec.Code)
		}
	})

	t.Run("upstream timeout returns 504", func(t *testing.T) {
		t.Parallel()
		h, err := NewHandler(Options{
			Router:         router,
			RequestTimeout: 20 * time.Millisecond,
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				<-req.Context().Done()
				return nil, req.Context().Err()
			}),
		})
		if err != nil {
			t.Fatalf("NewHandler error: %v", err)
		}

		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://edge.local/slow", nil))
		if rec.Code != http.StatusGatewayTimeout {
			t.Fatalf("expected 504 Gateway Timeout, got %d", rec.Code)
		}
	})

	t.Run("security rejection short-circuits upstream", func(t *testing.T) {
		t.Parallel()
		called := false
		h, err := NewHandler(Options{
			Router: router,
			Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				called = true
				return nil, nil
			}),
			Security: inspectorFunc(func(context.Context, *http.Request) security.Decision {
				return security.Decision{Allowed: false, StatusCode: http.StatusTooManyRequests, Reason: "rate limited"}
			}),
		})
		if err != nil {
			t.Fatalf("NewHandler error: %v", err)
		}

		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://edge.local/blocked", nil))
		if rec.Code != http.StatusTooManyRequests {
			t.Fatalf("expected 429, got %d", rec.Code)
		}
		if called {
			t.Fatal("upstream should not be called when security inspector blocks request")
		}
	})
}

type inspectorFunc func(context.Context, *http.Request) security.Decision

func (f inspectorFunc) Inspect(ctx context.Context, r *http.Request) security.Decision {
	return f(ctx, r)
}
