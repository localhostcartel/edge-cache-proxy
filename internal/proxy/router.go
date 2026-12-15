package proxy

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"github.com/localhostcartel/edge-cache-proxy/internal/config"
)

// ErrNoRoute is returned when no configured route or default upstream matches a request.
var ErrNoRoute = errors.New("no matching upstream route")

// Route represents a resolved upstream destination for an incoming request.
type Route struct {
	Name        string
	Target      *url.URL
	PathPrefix  string
	StripPrefix bool
}

// Router resolves an incoming HTTP request to an upstream Route.
type Router interface {
	Resolve(r *http.Request) (*Route, error)
}

// StaticRouter implements Router using static host and path-prefix rules.
// Rules are ordered from most specific (host + longest prefix) to least specific.
type StaticRouter struct {
	routes        []compiledRoute
	defaultTarget *url.URL
}

type compiledRoute struct {
	name        string
	host        string
	pathPrefix  string
	stripPrefix bool
	target      *url.URL
}

// NewStaticRouter compiles the upstream configuration into an immutable Router.
func NewStaticRouter(cfg config.UpstreamConfig) (*StaticRouter, error) {
	var defaultURL *url.URL
	if strings.TrimSpace(cfg.DefaultTarget) != "" {
		u, err := url.Parse(cfg.DefaultTarget)
		if err != nil {
			return nil, fmt.Errorf("parse default target: %w", err)
		}
		defaultURL = u
	}

	compiled := make([]compiledRoute, 0, len(cfg.Routes))
	for i, rt := range cfg.Routes {
		u, err := url.Parse(rt.Target)
		if err != nil {
			return nil, fmt.Errorf("parse route[%d] target: %w", i, err)
		}
		compiled = append(compiled, compiledRoute{
			name:        rt.Name,
			host:        strings.ToLower(strings.TrimSpace(rt.Host)),
			pathPrefix:  rt.PathPrefix,
			stripPrefix: rt.StripPrefix,
			target:      u,
		})
	}

	// Deterministic precedence: host-scoped routes first, then longest path prefix.
	sort.SliceStable(compiled, func(i, j int) bool {
		iHasHost := compiled[i].host != ""
		jHasHost := compiled[j].host != ""
		if iHasHost != jHasHost {
			return iHasHost
		}
		return len(compiled[i].pathPrefix) > len(compiled[j].pathPrefix)
	})

	return &StaticRouter{
		routes:        compiled,
		defaultTarget: defaultURL,
	}, nil
}

// Resolve selects the best matching upstream Route for r.
func (sr *StaticRouter) Resolve(r *http.Request) (*Route, error) {
	reqHost := stripPort(strings.ToLower(r.Host))
	reqPath := r.URL.Path

	for _, cr := range sr.routes {
		if cr.host != "" && cr.host != reqHost && cr.host != strings.ToLower(r.Host) {
			continue
		}
		if cr.pathPrefix != "" && !matchesPrefix(reqPath, cr.pathPrefix) {
			continue
		}
		return &Route{
			Name:        cr.name,
			Target:      cr.target,
			PathPrefix:  cr.pathPrefix,
			StripPrefix: cr.stripPrefix,
		}, nil
	}

	if sr.defaultTarget != nil {
		return &Route{
			Name:   "default",
			Target: sr.defaultTarget,
		}, nil
	}

	return nil, ErrNoRoute
}

func matchesPrefix(path, prefix string) bool {
	if prefix == "/" {
		return strings.HasPrefix(path, "/")
	}
	if !strings.HasPrefix(path, prefix) {
		return false
	}
	// Ensure boundary match so "/api" matches "/api" and "/api/v1" but not "/apiv2".
	return len(path) == len(prefix) || path[len(prefix)] == '/'
}

func stripPort(hostport string) string {
	if host, _, err := net.SplitHostPort(hostport); err == nil {
		return host
	}
	return hostport
}
