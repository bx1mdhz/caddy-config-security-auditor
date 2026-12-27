# Caddy Config Security Auditor

Offline Caddy web-server config auditor: admin API exposure, automatic HTTPS/TLS, security headers, basic/forward auth, reverse-proxy trust, rate limiting, logging and file permissions.

By **KADIM Mohamed**. Defensive/offline only: it analyses text you provide
from your own systems, never connects to any server, needs no credentials,
redacts secret-looking values, and never stores the raw input.

![KADIM Mohamed](static/signature.svg)

## Run the web UI (port 3131)

```bash
pip install -r requirements.txt
python app.py          # http://127.0.0.1:3131
```

## CLI

```bash
python cli.py --demo good
python cli.py --demo bad
python cli.py --demo mixed
python cli.py --file my-config.txt --out report.md
python cli.py --text "admin_api_publicly_exposed = true" --no-save
python cli.py --list
```

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest -q
```

## Checks (41)

- [critical] Caddy admin API is publicly exposed (admin)
- [high] Admin API listens on 0.0.0.0 (all interfaces) (admin)
- [medium] Admin API origin enforcement is off (admin)
- [high] Automatic HTTPS is disabled (tls)
- [high] Old TLS minimum version allowed (tls)
- [medium] No ACME account email configured (tls)
- [medium] HTTP is not redirected to HTTPS (tls)
- [high] On-demand TLS has no restrictions (tls)
- [medium] On-demand TLS ask endpoint is not configured (tls)
- [high] Strict-Transport-Security header is missing (headers)
- [medium] HSTS max-age is shorter than 180 days (headers)
- [medium] X-Content-Type-Options header is missing (headers)
- [medium] X-Frame-Options / frame-ancestors is missing (headers)
- [low] Referrer-Policy header is missing (headers)
- [medium] Content-Security-Policy header is missing (headers)
- [low] Server header reveals Caddy/version (headers)
- [low] X-Powered-By header is exposed (headers)
- [high] Basic-auth passwords use a weak hash (auth)
- [critical] Basic auth is served over plain HTTP (auth)
- [medium] No forward-auth / SSO in front of admin areas (auth)
- [medium] Mutual TLS is not used for admin access (auth)
- [high] Reverse-proxy upstream TLS verification is off (proxy)
- [high] Reverse proxy upstream uses plain HTTP (proxy)
- [high] Trusted proxies include everyone (0.0.0.0/0 or *) (proxy)
- [high] Client IP is taken from untrusted headers (proxy)
- [medium] No request body size limit (proxy)
- [medium] No upstream timeouts configured (proxy)
- [medium] No rate-limit policy on public sites (network)
- [high] Site binds all interfaces with no firewall in front (network)
- [high] File server directory browsing (browse) is on (network)
- [high] Access logging is off (logging)
- [low] Access logs are plain text, not JSON (logging)
- [medium] Log rotation is not configured (logging)
- [medium] Metrics endpoint is publicly exposed (logging)
- [high] Debug mode is enabled (operations)
- [high] Caddy runs as root (operations)
- [high] Caddyfile is world-writable (777) (operations)
- [high] Data directory (certificates/keys) is world-writable (777) (operations)
- [medium] Templates directive is enabled on public content (operations)
- [low] Detailed internal errors are shown to visitors (operations)
- [low] Caddy version is over 180 days old (operations)

## License

MIT — see [LICENSE](LICENSE).
