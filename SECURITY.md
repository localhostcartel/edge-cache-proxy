# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `edge-cache-proxy`, please **do not** open a public GitHub issue with exploit details. Instead, report it privately via GitHub Security Advisories (`Security` -> `Advisories` -> `Report a vulnerability`) or contact the repository maintainer directly.

Please include:
- A description of the vulnerability and affected component/package
- Steps to reproduce or a minimal proof of concept
- Any suggested remediation

## Security Design & Hardened Defaults

- **No Shared-Cache Data Leakage:**
  - Responses containing `Set-Cookie`, `Set-Cookie2`, `WWW-Authenticate`, `Cache-Control: private`, `no-store`, `no-cache`, `Vary: *`, `Vary: Cookie`, or `Vary: Authorization` are never stored in the shared cache.
  - Responses to requests carrying `Authorization` are not cached unless the origin explicitly sets `Cache-Control: public` or `s-maxage`.
  - Request headers (`Cookie`, `Authorization`) are never persisted in cached entries.
- **Admin API Authentication:** `POST /admin/purge` is disabled by default (`admin.enabled: false`), has no default token, and compares SHA-256 digests of Bearer tokens using `crypto/subtle.ConstantTimeCompare`.
- **Spoofing Protection:** `security.trust_forwarded_for` defaults to `false` so clients cannot bypass per-IP rate limits by spoofing `X-Forwarded-For`.
- **No Raw Error Leakage:** Upstream transport failures return generic HTTP status text (`502 Bad Gateway` / `504 Gateway Timeout`) to clients while logging details server-side via structured `slog`.
- **TLS Posture:** Enforces TLS 1.2+ (configurable to TLS 1.3) with AEAD cipher suites and ALPN HTTP/2 negotiation, plus HSTS when TLS is enabled.
