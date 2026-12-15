package security

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

// WAFConfig configures lightweight edge request inspection rules.
type WAFConfig struct {
	MaxHeaderBytes     int
	BlockPathTraversal bool
	BlockSQLi          bool
	ExtraPatterns      []string
}

// WAF inspects incoming requests for oversized headers, path traversal,
// SQL injection signatures, and optional custom patterns.
type WAF struct {
	maxHeaderBytes     int
	blockPathTraversal bool
	blockSQLi          bool
	sqliPatterns       []*regexp.Regexp
	extraPatterns      []*regexp.Regexp
}

var defaultSQLiRegexes = []string{
	`(?i)\bunion\s+(all\s+)?select\b`,
	`(?i)'\s*(or|and)\s+'?\d+'?\s*=\s*'?\d+`,
	`(?i)\b(or|and)\s+1\s*=\s*1\b`,
	`(?i);\s*(drop|delete|insert|update|alter)\s+(table|from|into)\b`,
	`(?i)\b(sleep|benchmark)\s*\(\s*\d+`,
	`(?i)(/\*|\*/|--\s*$)`,
}

// NewWAF compiles WAF rules and validates any custom regex patterns.
func NewWAF(cfg WAFConfig) (*WAF, error) {
	sqli := make([]*regexp.Regexp, 0, len(defaultSQLiRegexes))
	if cfg.BlockSQLi {
		for _, pat := range defaultSQLiRegexes {
			re, err := regexp.Compile(pat)
			if err != nil {
				return nil, fmt.Errorf("compile builtin sqli pattern: %w", err)
			}
			sqli = append(sqli, re)
		}
	}

	extra := make([]*regexp.Regexp, 0, len(cfg.ExtraPatterns))
	for i, pat := range cfg.ExtraPatterns {
		re, err := regexp.Compile(pat)
		if err != nil {
			return nil, fmt.Errorf("compile extra_waf_patterns[%d]: %w", i, err)
		}
		extra = append(extra, re)
	}

	return &WAF{
		maxHeaderBytes:     cfg.MaxHeaderBytes,
		blockPathTraversal: cfg.BlockPathTraversal,
		blockSQLi:          cfg.BlockSQLi,
		sqliPatterns:       sqli,
		extraPatterns:      extra,
	}, nil
}

// Inspect checks headers, path, and query parameters against configured WAF rules.
func (w *WAF) Inspect(_ context.Context, r *http.Request) Decision {
	if w.maxHeaderBytes > 0 && headerSizeBytes(r.Header) > w.maxHeaderBytes {
		return Decision{
			Allowed:    false,
			StatusCode: http.StatusRequestHeaderFieldsTooLarge,
			Reason:     "request headers exceed max_header_bytes",
			Rule:       "oversized_headers",
		}
	}

	candidates := collectInspectCandidates(r)

	if w.blockPathTraversal {
		for _, c := range candidates {
			if hasPathTraversal(c) {
				return Decision{
					Allowed:    false,
					StatusCode: http.StatusForbidden,
					Reason:     "path traversal detected",
					Rule:       "path_traversal",
				}
			}
		}
	}

	if w.blockSQLi {
		for _, c := range candidates {
			for _, re := range w.sqliPatterns {
				if re.MatchString(c) {
					return Decision{
						Allowed:    false,
						StatusCode: http.StatusForbidden,
						Reason:     "sqli pattern detected",
						Rule:       "sqli",
					}
				}
			}
		}
	}

	for _, c := range candidates {
		for _, re := range w.extraPatterns {
			if re.MatchString(c) {
				return Decision{
					Allowed:    false,
					StatusCode: http.StatusForbidden,
					Reason:     "custom waf rule matched",
					Rule:       "custom_waf",
				}
			}
		}
	}

	return Decision{Allowed: true}
}

func headerSizeBytes(h http.Header) int {
	total := 0
	for k, vv := range h {
		for _, v := range vv {
			// Account for ": " and "\r\n" per HTTP/1.1 header line.
			total += len(k) + len(v) + 4
		}
	}
	return total
}

func collectInspectCandidates(r *http.Request) []string {
	out := make([]string, 0, 6)
	addWithDecoded := func(raw string) {
		if raw == "" {
			return
		}
		out = append(out, raw)
		cur := raw
		// Decode up to two layers to catch double-encoded payloads (%252e%252e).
		for range 2 {
			dec, err := url.QueryUnescape(cur)
			if err != nil || dec == cur {
				break
			}
			out = append(out, dec)
			cur = dec
		}
	}

	addWithDecoded(r.URL.Path)
	if r.URL.RawPath != "" && r.URL.RawPath != r.URL.Path {
		addWithDecoded(r.URL.RawPath)
	}
	if r.RequestURI != "" {
		addWithDecoded(r.RequestURI)
	}
	addWithDecoded(r.URL.RawQuery)
	return out
}

func hasPathTraversal(s string) bool {
	if strings.ContainsRune(s, '\x00') {
		return true
	}
	lower := strings.ToLower(s)
	// Normalize Windows backslashes so "..\" is caught identically to "../".
	norm := strings.ReplaceAll(lower, `\`, "/")
	if norm == ".." ||
		strings.HasPrefix(norm, "../") ||
		strings.HasSuffix(norm, "/..") ||
		strings.Contains(norm, "/../") {
		return true
	}
	return false
}
