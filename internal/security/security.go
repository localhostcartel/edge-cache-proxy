package security

import (
	"context"
	"net/http"
)

// Decision represents the outcome of an edge security check.
type Decision struct {
	Allowed    bool
	StatusCode int
	Reason     string
	Rule       string
}

// Inspector evaluates an incoming HTTP request before upstream forwarding.
type Inspector interface {
	Inspect(ctx context.Context, r *http.Request) Decision
}

// AllowAll is a no-op Inspector used when edge security policies are disabled.
type AllowAll struct{}

// Inspect always permits the request.
func (AllowAll) Inspect(context.Context, *http.Request) Decision {
	return Decision{Allowed: true}
}

// Chain composes multiple Inspectors sequentially, stopping at the first denial.
type Chain struct {
	inspectors []Inspector
}

// NewChain creates a composite Inspector skipping nil entries.
func NewChain(inspectors ...Inspector) Inspector {
	filtered := make([]Inspector, 0, len(inspectors))
	for _, ins := range inspectors {
		if ins != nil {
			filtered = append(filtered, ins)
		}
	}
	if len(filtered) == 0 {
		return AllowAll{}
	}
	return &Chain{inspectors: filtered}
}

// Inspect evaluates each Inspector in order.
func (c *Chain) Inspect(ctx context.Context, r *http.Request) Decision {
	for _, ins := range c.inspectors {
		if dec := ins.Inspect(ctx, r); !dec.Allowed {
			return dec
		}
	}
	return Decision{Allowed: true}
}

// ApplySecurityHeaders injects hardened edge response headers while respecting
// explicit TLS context for HSTS.
func ApplySecurityHeaders(h http.Header, tlsEnabled bool) {
	if h == nil {
		return
	}
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
	h.Set("X-XSS-Protection", "0")
	if tlsEnabled {
		h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
	}
}
