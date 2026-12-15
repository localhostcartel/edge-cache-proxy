package proxy

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/textproto"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/localhostcartel/edge-cache-proxy/internal/cache"
	"github.com/localhostcartel/edge-cache-proxy/internal/config"
	"github.com/localhostcartel/edge-cache-proxy/internal/metrics"
	"github.com/localhostcartel/edge-cache-proxy/internal/security"
)

const (
	defaultMaxObjectBytes int64 = 4 << 20
	maxCoalescedBodyBytes int64 = 32 << 20
	defaultSWRConcurrency       = 64
)

// Standard hop-by-hop headers per RFC 9110 §7.6.1.
var hopByHopHeaders = map[string]struct{}{
	"Connection":          {},
	"Proxy-Connection":    {},
	"Keep-Alive":          {},
	"Proxy-Authenticate":  {},
	"Proxy-Authorization": {},
	"Te":                  {},
	"Trailer":             {},
	"Transfer-Encoding":   {},
	"Upgrade":             {},
}

// Options configures a Handler via decoupled interfaces so all components can
// be unit-tested without live network sockets.
type Options struct {
	Router              Router
	Transport           http.RoundTripper
	Cache               cache.Store
	CacheDefaultTTL     time.Duration
	CacheMaxObjectBytes int64
	Security            security.Inspector
	SecurityHeaders     bool
	TLSEnabled          bool
	Metrics             metrics.Recorder
	Logger              *slog.Logger
	RequestTimeout      time.Duration
	Now                 func() time.Time
}

// Handler is the HTTP edge reverse proxy core with request collapsing and
// stale-while-revalidate caching.
type Handler struct {
	router              Router
	transport           http.RoundTripper
	cache               cache.Store
	cacheDefaultTTL     time.Duration
	cacheMaxObjectBytes int64
	security            security.Inspector
	securityHeaders     bool
	tlsEnabled          bool
	metrics             metrics.Recorder
	logger              *slog.Logger
	requestTimeout      time.Duration
	now                 func() time.Time

	sfGroup singleflight.Group
	bgSem   chan struct{}
	bgWg    sync.WaitGroup
}

type fetchedResponse struct {
	statusCode  int
	header      http.Header
	body        []byte
	cacheStatus cache.Status
}

// NewTransport constructs a pooled HTTP/1.1 + HTTP/2 RoundTripper suitable for
// high-throughput origin connections.
func NewTransport(cfg config.UpstreamConfig) *http.Transport {
	dialer := &net.Dialer{
		Timeout:   cfg.DialTimeout,
		KeepAlive: 30 * time.Second,
	}
	return &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           dialer.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          cfg.MaxIdleConns,
		MaxIdleConnsPerHost:   cfg.MaxIdleConnsPerHost,
		IdleConnTimeout:       cfg.IdleConnTimeout,
		TLSHandshakeTimeout:   cfg.TLSHandshakeTimeout,
		ExpectContinueTimeout: 1 * time.Second,
		// Preserve upstream Content-Encoding and Content-Length transparently.
		DisableCompression: true,
	}
}

// NewHandler creates a reverse proxy Handler with safe defaults for optional dependencies.
func NewHandler(opts Options) (*Handler, error) {
	if opts.Router == nil {
		return nil, errors.New("proxy: router is required")
	}
	if opts.Transport == nil {
		return nil, errors.New("proxy: transport is required")
	}
	if opts.Security == nil {
		opts.Security = security.AllowAll{}
	}
	if opts.Metrics == nil {
		opts.Metrics = metrics.Noop{}
	}
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.NewJSONHandler(io.Discard, nil))
	}
	if opts.RequestTimeout <= 0 {
		opts.RequestTimeout = 15 * time.Second
	}
	if opts.CacheMaxObjectBytes <= 0 {
		opts.CacheMaxObjectBytes = defaultMaxObjectBytes
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}

	return &Handler{
		router:              opts.Router,
		transport:           opts.Transport,
		cache:               opts.Cache,
		cacheDefaultTTL:     opts.CacheDefaultTTL,
		cacheMaxObjectBytes: opts.CacheMaxObjectBytes,
		security:            opts.Security,
		securityHeaders:     opts.SecurityHeaders,
		tlsEnabled:          opts.TLSEnabled,
		metrics:             opts.Metrics,
		logger:              opts.Logger,
		requestTimeout:      opts.RequestTimeout,
		now:                 opts.Now,
		bgSem:               make(chan struct{}, defaultSWRConcurrency),
	}, nil
}

// WaitBackground waits for any in-flight stale-while-revalidate background
// refreshes to finish or for ctx to expire.
func (h *Handler) WaitBackground(ctx context.Context) error {
	done := make(chan struct{})
	go func() {
		h.bgWg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// ServeHTTP processes an incoming client request, enforces security checks,
// serves cached responses (HIT/STALE with background SWR), coalesces concurrent
// misses via singleflight, and writes the sanitized response.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := h.now()
	bypass := string(cache.StatusBypass)

	if decision := h.security.Inspect(r.Context(), r); !decision.Allowed {
		status := decision.StatusCode
		if status == 0 {
			status = http.StatusForbidden
		}
		h.metrics.ObserveSecurityBlock(decision.Rule)
		if h.securityHeaders {
			security.ApplySecurityHeaders(w.Header(), h.tlsEnabled)
		}
		http.Error(w, http.StatusText(status), status)
		h.recordRequest(r, status, bypass, start, decision.Reason)
		return
	}

	route, err := h.router.Resolve(r)
	if err != nil {
		status := http.StatusBadGateway
		if errors.Is(err, ErrNoRoute) {
			status = http.StatusNotFound
		}
		http.Error(w, http.StatusText(status), status)
		h.recordRequest(r, status, bypass, start, err.Error())
		return
	}

	if h.cache == nil {
		h.forwardDirect(w, r, route, start)
		return
	}

	reqPolicy := cache.EvaluateRequest(r)
	if !reqPolicy.Cacheable {
		h.forwardDirect(w, r, route, start)
		return
	}

	key := cache.BuildKey(r)
	if !reqPolicy.BypassRead {
		if entry, status, ok := h.cache.Get(r.Context(), key); ok {
			if status == cache.StatusStale {
				h.triggerBackgroundRefresh(key, r, route)
			}
			h.writeCachedResponse(w, r, entry, status)
			h.recordRequest(r, entry.StatusCode, string(status), start, "")
			return
		}
	}

	// Explicit client revalidation (no-cache / max-age=0) bypasses shared
	// singleflight waiting so the caller receives a fresh origin fetch.
	if reqPolicy.BypassRead {
		reqSnap := r.Clone(context.Background())
		res, fetchErr := h.fetchAndStore(context.Background(), key, reqSnap, route)
		if fetchErr != nil {
			h.writeUpstreamError(w, r, string(cache.StatusBypass), start, fetchErr)
			return
		}
		h.writeFetchedResponse(w, r, res)
		h.recordRequest(r, res.statusCode, string(res.cacheStatus), start, "")
		return
	}

	// Coalesce concurrent cache misses for the same key into a single origin fetch.
	// Detach the origin fetch from any single caller's cancellation so one client
	// disconnecting does not abort the shared fetch for other waiters.
	reqSnap := r.Clone(context.Background())
	ch := h.sfGroup.DoChan(key, func() (any, error) {
		return h.fetchAndStore(context.Background(), key, reqSnap, route)
	})

	select {
	case <-r.Context().Done():
		status := http.StatusGatewayTimeout
		if !errors.Is(r.Context().Err(), context.DeadlineExceeded) {
			status = 499 // Client Closed Request
		}
		h.recordRequest(r, status, string(cache.StatusMiss), start, r.Context().Err().Error())
		return
	case sfRes := <-ch:
		if sfRes.Err != nil {
			h.writeUpstreamError(w, r, string(cache.StatusMiss), start, sfRes.Err)
			return
		}
		res := sfRes.Val.(*fetchedResponse)
		h.writeFetchedResponse(w, r, res)
		h.recordRequest(r, res.statusCode, string(res.cacheStatus), start, "")
	}
}

func (h *Handler) fetchAndStore(parentCtx context.Context, key string, r *http.Request, route *Route) (*fetchedResponse, error) {
	ctx, cancel := context.WithTimeout(parentCtx, h.requestTimeout)
	defer cancel()

	outReq := h.buildUpstreamRequest(ctx, r, route)

	upStart := h.now()
	resp, err := h.transport.RoundTrip(outReq)
	upDur := h.now().Sub(upStart)
	if err != nil {
		h.metrics.ObserveUpstream(route.Target.Host, 0, upDur, err)
		return nil, err
	}
	defer resp.Body.Close()

	h.metrics.ObserveUpstream(route.Target.Host, resp.StatusCode, upDur, nil)

	maxRead := h.cacheMaxObjectBytes
	if maxRead < maxCoalescedBodyBytes {
		maxRead = maxCoalescedBodyBytes
	}

	var body []byte
	if r.Method != http.MethodHead {
		limited := io.LimitReader(resp.Body, maxRead+1)
		body, err = io.ReadAll(limited)
		if err != nil {
			return nil, err
		}
		if int64(len(body)) > maxRead {
			return nil, errors.New("upstream response exceeded coalesced buffer limit")
		}
	}

	cleanHdr := make(http.Header)
	copyResponseHeaders(cleanHdr, resp.Header)

	cacheStatus := cache.StatusBypass
	pol := cache.EvaluateResponse(r, resp.StatusCode, cleanHdr, h.cacheDefaultTTL)
	if pol.Storeable && int64(len(body)) <= h.cacheMaxObjectBytes {
		now := h.now()
		expiresAt := now.Add(pol.FreshTTL)
		staleUntil := expiresAt.Add(pol.SWRWindow)
		h.cache.Set(parentCtx, key, &cache.Entry{
			Key:        key,
			URLPath:    cache.RequestURLPath(r),
			StatusCode: resp.StatusCode,
			Header:     cleanHdr,
			Body:       body,
			StoredAt:   now,
			ExpiresAt:  expiresAt,
			StaleUntil: staleUntil,
			Tags:       pol.Tags,
		})
		cacheStatus = cache.StatusMiss
	}

	return &fetchedResponse{
		statusCode:  resp.StatusCode,
		header:      cleanHdr,
		body:        body,
		cacheStatus: cacheStatus,
	}, nil
}

func (h *Handler) triggerBackgroundRefresh(key string, r *http.Request, route *Route) {
	select {
	case h.bgSem <- struct{}{}:
	default:
		return
	}

	reqSnap := r.Clone(context.Background())
	h.bgWg.Add(1)
	go func() {
		defer func() {
			<-h.bgSem
			h.bgWg.Done()
		}()
		_, err, _ := h.sfGroup.Do(key, func() (any, error) {
			return h.fetchAndStore(context.Background(), key, reqSnap, route)
		})
		if err != nil {
			h.logger.Warn("background stale-while-revalidate refresh failed",
				slog.String("key", key),
				slog.String("error", err.Error()),
			)
		}
	}()
}

func (h *Handler) forwardDirect(w http.ResponseWriter, r *http.Request, route *Route, start time.Time) {
	cacheStatus := string(cache.StatusBypass)
	ctx, cancel := context.WithTimeout(r.Context(), h.requestTimeout)
	defer cancel()

	outReq := h.buildUpstreamRequest(ctx, r, route)

	upStart := h.now()
	resp, err := h.transport.RoundTrip(outReq)
	upDur := h.now().Sub(upStart)
	if err != nil {
		h.metrics.ObserveUpstream(route.Target.Host, 0, upDur, err)
		h.writeUpstreamError(w, r, cacheStatus, start, err)
		return
	}
	defer resp.Body.Close()

	h.metrics.ObserveUpstream(route.Target.Host, resp.StatusCode, upDur, nil)

	copyResponseHeaders(w.Header(), resp.Header)
	if h.securityHeaders {
		security.ApplySecurityHeaders(w.Header(), h.tlsEnabled)
	}
	w.Header().Set("X-Cache", cacheStatus)
	w.WriteHeader(resp.StatusCode)

	if r.Method != http.MethodHead {
		if _, copyErr := io.Copy(w, resp.Body); copyErr != nil {
			h.logger.Warn("stream response body failed",
				slog.String("method", r.Method),
				slog.String("path", r.URL.Path),
				slog.String("error", copyErr.Error()),
			)
		}
	}

	h.recordRequest(r, resp.StatusCode, cacheStatus, start, "")
}

func (h *Handler) writeCachedResponse(w http.ResponseWriter, r *http.Request, entry *cache.Entry, status cache.Status) {
	copyHeaders(w.Header(), entry.Header)
	if h.securityHeaders {
		security.ApplySecurityHeaders(w.Header(), h.tlsEnabled)
	}
	w.Header().Set("X-Cache", string(status))
	if ageSecs := int(h.now().Sub(entry.StoredAt).Seconds()); ageSecs >= 0 {
		w.Header().Set("Age", strconv.Itoa(ageSecs))
	}
	w.WriteHeader(entry.StatusCode)
	if r.Method != http.MethodHead && len(entry.Body) > 0 {
		_, _ = w.Write(entry.Body)
	}
}

func (h *Handler) writeFetchedResponse(w http.ResponseWriter, r *http.Request, res *fetchedResponse) {
	copyHeaders(w.Header(), res.header)
	if h.securityHeaders {
		security.ApplySecurityHeaders(w.Header(), h.tlsEnabled)
	}
	w.Header().Set("X-Cache", string(res.cacheStatus))
	w.WriteHeader(res.statusCode)
	if r.Method != http.MethodHead && len(res.body) > 0 {
		_, _ = w.Write(res.body)
	}
}

func (h *Handler) writeUpstreamError(w http.ResponseWriter, r *http.Request, cacheStatus string, start time.Time, err error) {
	status := http.StatusBadGateway
	if errors.Is(err, context.DeadlineExceeded) {
		status = http.StatusGatewayTimeout
	}
	http.Error(w, http.StatusText(status), status)
	h.recordRequest(r, status, cacheStatus, start, err.Error())
}

func (h *Handler) buildUpstreamRequest(ctx context.Context, in *http.Request, route *Route) *http.Request {
	out := in.Clone(ctx)
	out.RequestURI = ""

	targetURL := *route.Target
	reqPath := in.URL.Path
	if route.StripPrefix && route.PathPrefix != "" {
		reqPath = strings.TrimPrefix(reqPath, route.PathPrefix)
		if !strings.HasPrefix(reqPath, "/") {
			reqPath = "/" + reqPath
		}
	}

	out.URL.Scheme = targetURL.Scheme
	out.URL.Host = targetURL.Host
	out.URL.Path = singleJoiningSlash(targetURL.Path, reqPath)
	out.URL.RawPath = ""
	if targetURL.RawQuery != "" || in.URL.RawQuery != "" {
		out.URL.RawQuery = mergeQuery(targetURL.RawQuery, in.URL.RawQuery)
	}
	out.Host = targetURL.Host

	stripHopByHopHeaders(out.Header)
	addForwardingHeaders(out.Header, in)

	return out
}

func stripHopByHopHeaders(h http.Header) {
	for _, connVal := range h.Values("Connection") {
		for _, field := range strings.Split(connVal, ",") {
			if trimmed := strings.TrimSpace(field); trimmed != "" {
				h.Del(textproto.CanonicalMIMEHeaderKey(trimmed))
			}
		}
	}
	for hdr := range hopByHopHeaders {
		h.Del(hdr)
	}
}

func copyResponseHeaders(dst, src http.Header) {
	connTokens := make(map[string]struct{})
	for _, connVal := range src.Values("Connection") {
		for _, field := range strings.Split(connVal, ",") {
			if trimmed := strings.TrimSpace(field); trimmed != "" {
				connTokens[textproto.CanonicalMIMEHeaderKey(trimmed)] = struct{}{}
			}
		}
	}

	for k, vv := range src {
		canon := textproto.CanonicalMIMEHeaderKey(k)
		if _, isHop := hopByHopHeaders[canon]; isHop {
			continue
		}
		if _, isConnHop := connTokens[canon]; isConnHop {
			continue
		}
		for _, v := range vv {
			dst.Add(k, v)
		}
	}
}

func copyHeaders(dst, src http.Header) {
	for k, vv := range src {
		for _, v := range vv {
			dst.Add(k, v)
		}
	}
}

func addForwardingHeaders(dst http.Header, in *http.Request) {
	if clientIP, _, err := net.SplitHostPort(in.RemoteAddr); err == nil && clientIP != "" {
		if prior := dst.Get("X-Forwarded-For"); prior != "" {
			dst.Set("X-Forwarded-For", prior+", "+clientIP)
		} else {
			dst.Set("X-Forwarded-For", clientIP)
		}
	}

	proto := "http"
	if in.TLS != nil {
		proto = "https"
	} else if priorProto := in.Header.Get("X-Forwarded-Proto"); priorProto != "" {
		proto = priorProto
	}
	dst.Set("X-Forwarded-Proto", proto)

	if in.Host != "" && dst.Get("X-Forwarded-Host") == "" {
		dst.Set("X-Forwarded-Host", in.Host)
	}

	viaToken := "1.1 edgeproxy"
	if priorVia := dst.Get("Via"); priorVia != "" {
		dst.Set("Via", priorVia+", "+viaToken)
	} else {
		dst.Set("Via", viaToken)
	}
}

func singleJoiningSlash(a, b string) string {
	aSlash := strings.HasSuffix(a, "/")
	bSlash := strings.HasPrefix(b, "/")
	switch {
	case a == "" || a == "/":
		if bSlash {
			return b
		}
		return "/" + b
	case aSlash && bSlash:
		return a + b[1:]
	case !aSlash && !bSlash:
		return a + "/" + b
	default:
		return a + b
	}
}

func mergeQuery(a, b string) string {
	if a == "" {
		return b
	}
	if b == "" {
		return a
	}
	return a + "&" + b
}

func (h *Handler) recordRequest(r *http.Request, status int, cacheStatus string, start time.Time, errMsg string) {
	dur := h.now().Sub(start)
	h.metrics.ObserveRequest(r.Method, status, cacheStatus, dur)

	attrs := []any{
		slog.String("method", r.Method),
		slog.String("host", r.Host),
		slog.String("path", r.URL.Path),
		slog.Int("status", status),
		slog.String("cache", cacheStatus),
		slog.Duration("duration", dur),
		slog.String("remote_addr", r.RemoteAddr),
	}
	if errMsg != "" {
		attrs = append(attrs, slog.String("error", errMsg))
		h.logger.Warn("request completed with error", attrs...)
		return
	}
	h.logger.Info("request completed", attrs...)
}
