package proxy

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strings"

	"github.com/localhostcartel/edge-cache-proxy/internal/cache"
)

const maxPurgePayloadBytes int64 = 1 << 20 // 1 MiB

// PurgeRequest defines the JSON payload accepted by POST /admin/purge.
type PurgeRequest struct {
	SurrogateKeys []string `json:"surrogate_keys"`
	Prefixes      []string `json:"prefixes"`
}

// PurgeResponse reports the number of invalidation targets processed and cache
// entries evicted.
type PurgeResponse struct {
	PurgedKeys     int `json:"purged_keys"`
	PurgedPrefixes int `json:"purged_prefixes"`
	PurgedEntries  int `json:"purged_entries"`
}

// AdminHandler serves authenticated cache invalidation requests.
type AdminHandler struct {
	store  cache.Store
	token  string
	logger *slog.Logger
}

// NewAdminHandler creates an authenticated admin handler for cache purging.
func NewAdminHandler(store cache.Store, bearerToken string, logger *slog.Logger) *AdminHandler {
	if logger == nil {
		logger = slog.New(slog.NewJSONHandler(io.Discard, nil))
	}
	return &AdminHandler{
		store:  store,
		token:  bearerToken,
		logger: logger,
	}
}

// ServeHTTP handles POST /admin/purge.
func (a *AdminHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
		return
	}

	if !a.authorize(r.Header.Get("Authorization")) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="edgeproxy-admin"`)
		http.Error(w, http.StatusText(http.StatusUnauthorized), http.StatusUnauthorized)
		return
	}

	var req PurgeRequest
	dec := json.NewDecoder(io.LimitReader(r.Body, maxPurgePayloadBytes))
	if err := dec.Decode(&req); err != nil {
		http.Error(w, "invalid JSON payload", http.StatusBadRequest)
		return
	}

	keys := compactNonEmpty(req.SurrogateKeys)
	prefixes := compactNonEmpty(req.Prefixes)
	if len(keys) == 0 && len(prefixes) == 0 {
		http.Error(w, "at least one surrogate_key or prefix is required", http.StatusBadRequest)
		return
	}

	var resp PurgeResponse
	if a.store != nil {
		for _, k := range keys {
			resp.PurgedEntries += a.store.PurgeByKey(r.Context(), k)
			resp.PurgedKeys++
		}
		for _, p := range prefixes {
			resp.PurgedEntries += a.store.PurgeByPrefix(r.Context(), p)
			resp.PurgedPrefixes++
		}
	}

	a.logger.Info("cache purge executed",
		slog.Int("purged_keys", resp.PurgedKeys),
		slog.Int("purged_prefixes", resp.PurgedPrefixes),
		slog.Int("purged_entries", resp.PurgedEntries),
		slog.String("remote_addr", r.RemoteAddr),
	)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(resp)
}

func (a *AdminHandler) authorize(authHeader string) bool {
	if a.token == "" {
		return false
	}
	scheme, token, ok := strings.Cut(authHeader, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return false
	}
	provided := strings.TrimSpace(token)
	// Hash both tokens before constant-time comparison so token length is not leaked.
	providedDigest := sha256.Sum256([]byte(provided))
	expectedDigest := sha256.Sum256([]byte(a.token))
	return subtle.ConstantTimeCompare(providedDigest[:], expectedDigest[:]) == 1
}

func compactNonEmpty(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		if trimmed := strings.TrimSpace(s); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}
