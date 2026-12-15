package cache

import (
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Directives captures parsed RFC 9111 Cache-Control directives.
type Directives struct {
	NoStore              bool
	NoCache              bool
	Private              bool
	Public               bool
	MustRevalidate       bool
	HasMaxAge            bool
	MaxAge               time.Duration
	HasSMaxAge           bool
	SMaxAge              time.Duration
	HasSWR               bool
	StaleWhileRevalidate time.Duration
}

// RequestPolicy describes how an incoming request interacts with the cache.
type RequestPolicy struct {
	Cacheable   bool
	BypassRead  bool
	BypassStore bool
}

// ResponsePolicy describes whether and how long an upstream response may be cached.
type ResponsePolicy struct {
	Storeable bool
	FreshTTL  time.Duration
	SWRWindow time.Duration
	Tags      []string
}

// BuildKey constructs a deterministic, normalized cache key from method, host,
// path, and canonicalized query parameters.
func BuildKey(r *http.Request) string {
	host := strings.ToLower(strings.TrimSpace(r.Host))
	path := r.URL.Path
	if path == "" {
		path = "/"
	}

	var b strings.Builder
	b.Grow(len(r.Method) + len(host) + len(path) + len(r.URL.RawQuery) + 4)
	b.WriteString(r.Method)
	b.WriteByte('|')
	b.WriteString(host)
	b.WriteByte('|')
	b.WriteString(path)

	if r.URL.RawQuery != "" {
		if canonical := canonicalQuery(r.URL.RawQuery); canonical != "" {
			b.WriteByte('?')
			b.WriteString(canonical)
		}
	}
	return b.String()
}

// RequestURLPath returns the normalized path and query string used for prefix purging.
func RequestURLPath(r *http.Request) string {
	path := r.URL.Path
	if path == "" {
		path = "/"
	}
	if r.URL.RawQuery != "" {
		return path + "?" + r.URL.RawQuery
	}
	return path
}

func canonicalQuery(raw string) string {
	vals, err := url.ParseQuery(raw)
	if err != nil {
		return raw
	}
	for k := range vals {
		if len(vals[k]) > 1 {
			sort.Strings(vals[k])
		}
	}
	return vals.Encode()
}

// ParseCacheControl parses one or more Cache-Control header values per RFC 9111 §5.2.
func ParseCacheControl(values []string) Directives {
	var d Directives
	for _, raw := range values {
		for _, token := range splitDirectives(raw) {
			name, val, hasVal := strings.Cut(token, "=")
			name = strings.ToLower(strings.TrimSpace(name))
			val = strings.Trim(strings.TrimSpace(val), `"`)

			switch name {
			case "no-store":
				d.NoStore = true
			case "no-cache":
				d.NoCache = true
			case "private":
				d.Private = true
			case "public":
				d.Public = true
			case "must-revalidate":
				d.MustRevalidate = true
			case "max-age":
				if hasVal {
					if secs, ok := parseNonNegSeconds(val); ok {
						d.HasMaxAge = true
						d.MaxAge = secs
					}
				}
			case "s-maxage":
				if hasVal {
					if secs, ok := parseNonNegSeconds(val); ok {
						d.HasSMaxAge = true
						d.SMaxAge = secs
					}
				}
			case "stale-while-revalidate":
				if hasVal {
					if secs, ok := parseNonNegSeconds(val); ok {
						d.HasSWR = true
						d.StaleWhileRevalidate = secs
					}
				}
			}
		}
	}
	return d
}

func splitDirectives(raw string) []string {
	var out []string
	var cur strings.Builder
	inQuotes := false
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c == '"' {
			inQuotes = !inQuotes
			cur.WriteByte(c)
			continue
		}
		if c == ',' && !inQuotes {
			if s := strings.TrimSpace(cur.String()); s != "" {
				out = append(out, s)
			}
			cur.Reset()
			continue
		}
		cur.WriteByte(c)
	}
	if s := strings.TrimSpace(cur.String()); s != "" {
		out = append(out, s)
	}
	return out
}

func parseNonNegSeconds(s string) (time.Duration, bool) {
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 0 {
		return 0, false
	}
	return time.Duration(n) * time.Second, true
}

// EvaluateRequest determines cache eligibility for an incoming HTTP request.
func EvaluateRequest(r *http.Request) RequestPolicy {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return RequestPolicy{Cacheable: false, BypassRead: true, BypassStore: true}
	}

	cc := ParseCacheControl(r.Header.Values("Cache-Control"))
	if cc.NoStore {
		return RequestPolicy{Cacheable: false, BypassRead: true, BypassStore: true}
	}

	bypassRead := cc.NoCache || (cc.HasMaxAge && cc.MaxAge == 0)
	if !bypassRead && strings.Contains(strings.ToLower(r.Header.Get("Pragma")), "no-cache") {
		bypassRead = true
	}

	return RequestPolicy{
		Cacheable:   true,
		BypassRead:  bypassRead,
		BypassStore: false,
	}
}

// EvaluateResponse determines whether an upstream response may be stored in a
// shared cache and computes its freshness TTL, SWR window, and Surrogate-Keys.
func EvaluateResponse(req *http.Request, statusCode int, hdr http.Header, defaultTTL time.Duration) ResponsePolicy {
	if !isCacheableStatus(statusCode) {
		return ResponsePolicy{}
	}

	// RFC 9111 §4.1: Vary: * indicates uncacheable variance; Vary on Cookie or
	// Authorization prevents cross-user/tenant cache leakage in shared caches.
	for _, vary := range hdr.Values("Vary") {
		for _, field := range strings.Split(vary, ",") {
			switch strings.ToLower(strings.TrimSpace(field)) {
			case "*", "cookie", "authorization":
				return ResponsePolicy{}
			}
		}
	}

	cc := ParseCacheControl(hdr.Values("Cache-Control"))
	if cc.NoStore || cc.Private || cc.NoCache {
		return ResponsePolicy{}
	}

	// RFC 9111 §3.5: shared caches must not store responses to authenticated requests
	// unless explicitly marked public or s-maxage.
	if req != nil && req.Header.Get("Authorization") != "" && !cc.Public && !cc.HasSMaxAge {
		return ResponsePolicy{}
	}

	// Never store responses containing Set-Cookie / Set-Cookie2 or auth challenges
	// in a shared cache to prevent cross-client session leakage.
	if len(hdr.Values("Set-Cookie")) > 0 || len(hdr.Values("Set-Cookie2")) > 0 || len(hdr.Values("Www-Authenticate")) > 0 {
		return ResponsePolicy{}
	}

	var freshTTL time.Duration
	switch {
	case cc.HasSMaxAge:
		freshTTL = cc.SMaxAge
	case cc.HasMaxAge:
		freshTTL = cc.MaxAge
	default:
		freshTTL = defaultTTL
	}

	var swr time.Duration
	if cc.HasSWR {
		swr = cc.StaleWhileRevalidate
	}

	// Nothing to keep if neither fresh lifetime nor SWR window is positive.
	if freshTTL <= 0 && swr <= 0 {
		return ResponsePolicy{}
	}

	return ResponsePolicy{
		Storeable: true,
		FreshTTL:  freshTTL,
		SWRWindow: swr,
		Tags:      ParseSurrogateKeys(hdr.Values("Surrogate-Key")),
	}
}

// ParseSurrogateKeys parses space-delimited Surrogate-Key header values into a
// deduplicated slice of tags.
func ParseSurrogateKeys(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	seen := make(map[string]struct{})
	var tags []string
	for _, raw := range values {
		for _, tok := range strings.Fields(raw) {
			if _, exists := seen[tok]; !exists {
				seen[tok] = struct{}{}
				tags = append(tags, tok)
			}
		}
	}
	return tags
}

func isCacheableStatus(code int) bool {
	switch code {
	case http.StatusOK,
		http.StatusNonAuthoritativeInfo,
		http.StatusNoContent,
		http.StatusPartialContent,
		http.StatusMultipleChoices,
		http.StatusMovedPermanently,
		http.StatusNotFound,
		http.StatusMethodNotAllowed,
		http.StatusGone,
		http.StatusRequestURITooLong,
		http.StatusNotImplemented:
		return true
	default:
		return false
	}
}
