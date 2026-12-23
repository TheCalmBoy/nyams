# nyams-rust-http (prototype module)

std-only dashboard HTTP server for the nyams Rust port. Zero deps.
Implements the design in `~/workspace/nyams-rust-dashboard-design.md`,
with bounded thread-per-connection (cap 32, excess = immediate 503)
instead of a worker pool — same bound, simpler, threads only exist
while a connection does.

## Run
```
NYAMS_DASHBOARD_PASSWORD=... NYAMS_DASHBOARD_PORT=8765 cargo run --release
# env: NYAMS_DASHBOARD_HOST (127.0.0.1), NYAMS_DASHBOARD_MAX_CONNS (32)
```

## Routes
GET `/` (auth, else 303→/login), GET/POST `/login` (password-only),
POST `/logout`, GET `/api/state` (auth, JSON via `Config::state_json`
callback), GET `/healthz`. One request per connection, Connection: close.

## Security invariants
Strict reject-by-default parser (≤2KB request line, ≤64 headers,
≤16KB header block, 5s/10s timeouts, CL required on POST + per-route
caps 4KB login/128KB other, any Transfer-Encoding→400, dup CL→400,
HTTP/1.0|1.1 only, Expect→417). Login rate limit 5 failures/5min/IP
with slot reserved before credential check; map capped 1024 IPs.
Sessions: 32B /dev/urandom, only SHA-256(sid) stored, credential-
fingerprint bound (rotation revokes), 24h absolute TTL, cap 64
evict-oldest, HttpOnly SameSite=Strict. Password compare: SHA-256
both sides + constant-time. Host allowlist + Origin check canonicalize
127.0.0.1/localhost/[::1]. HTML errors on browser routes, JSON only
under /api/. CSP nonce per response, nosniff/DENY/Referrer-Policy: same-origin/no-store.

Hand-rolled SHA-256 in src/sha256.rs (NIST-vector tested) — delete if
the main binary takes `sha2` anyway.

## Measured (2026-12-23, rustc 1.100.1, opt=z lto strip panic=abort, glibc dynamic)
- Binary: 369,496 B (placeholder templates; real 122KB templates via
  include_str! will add ~that)
- Idle RSS: 2,060 kB (1 thread)
- After login + 50× /api/state polls: 2,344 kB
- 32 held slowloris conns (cap): 3,104 kB peak; 33rd conn → 503
- vs Python dashboard ~30–50MB: ~15–20× lighter; beats <6MB target

## Tests
`cargo test --release` — 7 pass: NIST SHA-256 vectors, login/session/
logout flow, non-ASCII + short passwords, parallel rate-limit burst
(exactly 5×401 + 15×429), parser smuggling-shape rejects, bounded-conn
503 + recovery, session-cap eviction.

## Not yet (integration work)
Real templates, /configure + /api/services/<svc>/<action> +
/api/logs/<svc> + /api/jobs/<id> routes, CSRF token on state-changing
POSTs beyond SameSite/Origin, password persistence to .env 0600,
snapshot cache/single-flight behind state_json, parser fuzz corpus.
