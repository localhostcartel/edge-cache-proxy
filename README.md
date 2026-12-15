# Edge Cache Proxy (`edgeproxy`)

A lightweight, high-performance programmable CDN edge reverse proxy written in Go 1.27. Designed to terminate TLS/HTTP2, shield origins against thundering herds via `singleflight` request collapsing, serve cached responses with `stale-while-revalidate` (SWR) background refresh, support instant surrogate-key invalidation, and enforce per-IP rate limiting and WAF inspection.

---

## Architecture

```mermaid
flowchart LR
    Client["Client (HTTP/1.1, HTTP/2, TLS 1.2/1.3)"] --> Edge["Edge Server (cmd/edgeproxy)"]
    Edge --> Sec["Security Chain\n(Sharded Token Bucket + WAF)"]
    Sec -- "429 / 403 / 431" --> Block["Reject + Security Headers\n+ Prometheus Counter"]
    Sec -- Allowed --> Router["StaticRouter\n(Host + Longest Prefix)"]
    Router --> Cache{"ShardedStore\n(64-Shard LRU/TTL)"}
    Cache -- "HIT (Fresh)" --> Resp["Client Response\n(X-Cache: HIT, Age)"]
    Cache -- "STALE (SWR)" --> RespStale["Client Response\n(X-Cache: STALE, Age)"]
    Cache -- "STALE (SWR)" --> BG["Bounded Async Refresh\n(singleflight.Do)"]
    Cache -- "MISS" --> SF["Origin Shield\n(singleflight.DoChan)"]
    BG --> Origin["Pooled HTTP/2 Origin Transport"]
    SF --> Origin
    Admin["POST /admin/purge\n(Bearer Token)"] --> Cache
    Prom["Prometheus"] -- "GET /metrics" --> Edge
```

### Core Capabilities
- **TLS / HTTP2 Reverse Proxy Core:** Configurable host and longest-prefix upstream routing, pooled HTTP/1.1 + HTTP/2 `http.Transport` (`DisableCompression: true`), RFC 9110 `Connection`-aware hop-by-hop header stripping, `X-Forwarded-*` / `Via` injection, and graceful shutdown draining in-flight requests and background SWR refreshes.
- **Sharded LRU/TTL Cache Engine:** 64-shard in-memory store with byte-budget LRU eviction, canonicalized cache keys (`Method|Host|Path?SortedQuery`), RFC 9111 `Cache-Control` evaluation (`s-maxage` > `max-age`, `no-store`, `no-cache`, `private`, `Vary: *`, `stale-while-revalidate`), `Age`, and `X-Cache` (`HIT`, `MISS`, `STALE`, `BYPASS`) telemetry headers.
- **Origin Shielding (Request Collapsing):** `golang.org/x/sync/singleflight` (`DoChan`) collapses concurrent misses for the same key into a single origin fetch using a detached timeout context so one client disconnect does not abort shared waiters.
- **Surrogate-Key Purging Admin API:** Constant-time Bearer-authenticated `POST /admin/purge` supporting instant invalidation by `Surrogate-Key` tag (O(1) per-shard tag index) or URL prefix.
- **Edge Security & Observability:** 32-shard per-IP token-bucket rate limiter with background stale-entry eviction, lightweight WAF (oversized headers, single/double-encoded path traversal, SQLi signatures, custom regexes), hardened security response headers (with HSTS under TLS), JSON `log/slog` access logs, and zero-dependency Prometheus `/metrics` exposition.

---

## Observed Benchmarks

Measured with `go test -bench=. -benchmem -benchtime=2s ./internal/cache ./internal/proxy` on Linux (`amd64`, AMD Ryzen 7 7735HS, Go 1.27.5):

| Benchmark | Mean Latency | Memory / Op | Allocs / Op | Notes |
| --- | ---: | ---: | ---: | --- |
| `BenchmarkShardedStoreGetParallel-16` | **255.1 ns/op** | 617 B/op | 5 allocs/op | 64-shard concurrent LRU `HIT` lookup |
| `BenchmarkProxyWarmCacheHit-16` | **2,456 ns/op** (2.46 µs) | 2,778 B/op | 32 allocs/op | Full proxy handler + security headers (`X-Cache: HIT`) |
| `BenchmarkProxyColdMissSimulated50msOrigin-16` | **50,292,288 ns/op** (50.29 ms) | 14,565 B/op | 84 allocs/op | Cold `MISS` through WAF + 50 ms simulated origin |

Run local HTTP load benchmarks against the proxy using `k6` (with `wrk` and Go fallback):

```bash
./scripts/bench.sh
```

---

## Quickstart

### 1. Local Go Run (Proxy + Mock Origin)

```bash
# Terminal 1: Start simulated origin (50ms default latency)
go run ./cmd/mockorigin -addr :9001 -delay 50ms

# Terminal 2: Start edgeproxy
cp .env.example .env
go run ./cmd/edgeproxy -config configs/edgeproxy.yaml
```

Verify cache miss -> hit transition:

```bash
curl -i http://127.0.0.1:8080/catalog/item
curl -i http://127.0.0.1:8080/catalog/item   # X-Cache: HIT
curl -s http://127.0.0.1:8080/metrics | head -n 20
```

### 2. Local TLS / HTTP2 Dev Setup

```bash
./scripts/gen-dev-certs.sh
EDGE_TLS_ENABLED=true go run ./cmd/edgeproxy -config configs/edgeproxy.yaml
curl -k --http2 -i https://127.0.0.1:8080/healthz
```

### 3. Docker Compose Demo (Proxy + Mock Origin + Prometheus)

Sized comfortably within Oracle Cloud Always Free Ampere A1 limits (2 OCPU / 12 GB RAM):

```bash
docker compose up --build
```

- Proxy: `http://127.0.0.1:8080`
- Mock Origin: `http://127.0.0.1:9001`
- Prometheus UI: `http://127.0.0.1:9090`

### 4. Surrogate-Key & Prefix Purging

Enable the admin endpoint with a strong random token (never commit secrets):

```bash
export EDGE_ADMIN_ENABLED=true
export EDGE_ADMIN_TOKEN="$(openssl rand -hex 32)"
go run ./cmd/edgeproxy -config configs/edgeproxy.yaml
```

Purge by `Surrogate-Key` or URL prefix:

```bash
curl -X POST http://127.0.0.1:8080/admin/purge \
  -H "Authorization: Bearer $EDGE_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"surrogate_keys": ["mock-origin"], "prefixes": ["/catalog/"]}'
```

---

## Verification

```bash
go vet ./...
go test -race -count=1 -v ./...
go build ./...
```

---

## Project Layout

```text
.
├── cmd/
│   ├── edgeproxy/          # Proxy entrypoint, TLS/HTTP2 server, E2E tests
│   └── mockorigin/         # Simulated origin server with configurable latency
├── configs/
│   └── edgeproxy.yaml      # Default YAML configuration
├── deploy/
│   └── prometheus/         # Prometheus scrape configuration
├── internal/
│   ├── cache/              # Sharded LRU/TTL store & RFC 9111 Cache-Control policy
│   ├── config/             # YAML + EDGE_* environment loader and validator
│   ├── metrics/            # Zero-dependency Prometheus 0.0.4 metrics collector
│   ├── proxy/              # Router, singleflight proxy handler, /admin/purge
│   └── security/           # Sharded token-bucket rate limiter, WAF, security headers
├── scripts/
│   ├── bench.js            # k6 cold vs. warm cache latency & hit-ratio script
│   ├── bench.sh            # Benchmark runner (k6 / wrk / go test -bench)
│   └── gen-dev-certs.sh    # Self-signed ECDSA P-256 dev cert generator
├── Dockerfile              # Multi-stage distroless build (edgeproxy + mockorigin)
└── docker-compose.yml      # Proxy + mockorigin + Prometheus stack
```

---

## Security, Contributing & License

- Security policy & hardened defaults: [SECURITY.md](SECURITY.md)
- Contribution guidelines: [CONTRIBUTING.md](CONTRIBUTING.md)
- Licensed under the [MIT License](LICENSE)
