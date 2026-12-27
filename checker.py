"""Caddy Config Security Auditor — offline auditor.

Analyses only the text you provide, locally, with the Python standard
library. It never connects to any server, never runs the audited software
and needs no credentials. Secret-looking values are redacted from every
finding and the raw input is never stored — only a summary + findings.
"""
import re

SEVERITY_POINTS = {"critical": 20, "high": 12, "medium": 6, "low": 2, "info": 0}
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

# Each rule: id, title, severity, category, kind, key, values, good, fix.
# kind: eq / contains / missing / lt / gt (see _triggered).
RULES = [{'id': 'admin-api-public', 'title': 'Caddy admin API is publicly exposed', 'severity': 'critical', 'category': 'admin', 'kind': 'eq', 'key': 'admin_api_publicly_exposed', 'values': ['true'], 'good': 'false', 'fix': 'Keep the admin API on localhost/private network only; never expose port 2019.'}, {'id': 'admin-bind-all', 'title': 'Admin API listens on 0.0.0.0 (all interfaces)', 'severity': 'high', 'category': 'admin', 'kind': 'contains', 'key': 'admin_listen', 'values': ['0.0.0.0'], 'good': '127.0.0.1:2019', 'fix': 'Bind the admin API to 127.0.0.1 unless you truly need remote admin.'}, {'id': 'admin-origin-check-off', 'title': 'Admin API origin enforcement is off', 'severity': 'medium', 'category': 'admin', 'kind': 'eq', 'key': 'admin_enforce_origin', 'values': ['false'], 'good': 'true', 'fix': 'Keep enforce_origin on so browsers cannot drive the admin API cross-site.'}, {'id': 'auto-https-off', 'title': 'Automatic HTTPS is disabled', 'severity': 'high', 'category': 'tls', 'kind': 'eq', 'key': 'auto_https_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Let Caddy manage certificates with automatic HTTPS.'}, {'id': 'tls-min-old', 'title': 'Old TLS minimum version allowed', 'severity': 'high', 'category': 'tls', 'kind': 'contains', 'key': 'tls_min_version', 'values': ['tls1.0', 'tls1.1', 'sslv3'], 'good': 'tls1.2', 'fix': 'Require TLS 1.2 or newer (tls_min).'}, {'id': 'acme-email-missing', 'title': 'No ACME account email configured', 'severity': 'medium', 'category': 'tls', 'kind': 'missing', 'key': 'acme_email', 'values': [], 'good': 'ops@example.internal', 'fix': 'Set an email so certificate expiry/problem notices reach you.'}, {'id': 'http-redirect-off', 'title': 'HTTP is not redirected to HTTPS', 'severity': 'medium', 'category': 'tls', 'kind': 'eq', 'key': 'http_to_https_redirect', 'values': ['false'], 'good': 'true', 'fix': 'Redirect plain HTTP to HTTPS for every site.'}, {'id': 'on-demand-tls-unrestricted', 'title': 'On-demand TLS has no restrictions', 'severity': 'high', 'category': 'tls', 'kind': 'eq', 'key': 'on_demand_tls_unrestricted', 'values': ['true'], 'good': 'false', 'fix': 'Restrict on-demand TLS with an ask endpoint / allowlist or it can be abused.'}, {'id': 'on-demand-ask-missing', 'title': 'On-demand TLS ask endpoint is not configured', 'severity': 'medium', 'category': 'tls', 'kind': 'missing', 'key': 'on_demand_tls_ask_url', 'values': [], 'good': 'https://internal.example/ask', 'fix': 'Configure the ask URL that approves each on-demand certificate.'}, {'id': 'hsts-missing', 'title': 'Strict-Transport-Security header is missing', 'severity': 'high', 'category': 'headers', 'kind': 'missing', 'key': 'header_strict_transport_security', 'values': [], 'good': 'max-age=31536000', 'fix': 'Send HSTS so browsers never downgrade to HTTP.'}, {'id': 'hsts-short', 'title': 'HSTS max-age is shorter than 180 days', 'severity': 'medium', 'category': 'headers', 'kind': 'lt', 'key': 'hsts_max_age_days', 'values': ['180'], 'good': '365', 'fix': 'Use an HSTS max-age of at least 180-365 days.'}, {'id': 'x-content-type-options-missing', 'title': 'X-Content-Type-Options header is missing', 'severity': 'medium', 'category': 'headers', 'kind': 'missing', 'key': 'header_x_content_type_options', 'values': [], 'good': 'nosniff', 'fix': 'Send X-Content-Type-Options: nosniff.'}, {'id': 'x-frame-options-missing', 'title': 'X-Frame-Options / frame-ancestors is missing', 'severity': 'medium', 'category': 'headers', 'kind': 'missing', 'key': 'header_x_frame_options', 'values': [], 'good': 'DENY', 'fix': 'Block framing (clickjacking) with X-Frame-Options or CSP frame-ancestors.'}, {'id': 'referrer-policy-missing', 'title': 'Referrer-Policy header is missing', 'severity': 'low', 'category': 'headers', 'kind': 'missing', 'key': 'header_referrer_policy', 'values': [], 'good': 'strict-origin-when-cross-origin', 'fix': 'Set a Referrer-Policy so URLs do not leak to other sites.'}, {'id': 'csp-missing', 'title': 'Content-Security-Policy header is missing', 'severity': 'medium', 'category': 'headers', 'kind': 'missing', 'key': 'header_content_security_policy', 'values': [], 'good': 'default-src-self', 'fix': 'Add a CSP to limit where scripts/styles may load from.'}, {'id': 'server-header-exposed', 'title': 'Server header reveals Caddy/version', 'severity': 'low', 'category': 'headers', 'kind': 'eq', 'key': 'server_header_exposed', 'values': ['true'], 'good': 'false', 'fix': 'Remove the Server header to give attackers less fingerprinting data.'}, {'id': 'powered-by-exposed', 'title': 'X-Powered-By header is exposed', 'severity': 'low', 'category': 'headers', 'kind': 'eq', 'key': 'x_powered_by_exposed', 'values': ['true'], 'good': 'false', 'fix': 'Strip X-Powered-By from upstream responses.'}, {'id': 'basic-auth-weak-hash', 'title': 'Basic-auth passwords use a weak hash', 'severity': 'high', 'category': 'auth', 'kind': 'eq', 'key': 'basic_auth_hash', 'values': ['md5', 'sha1', 'plain'], 'good': 'bcrypt', 'fix': 'Hash basic-auth passwords with bcrypt (caddy hash-password).'}, {'id': 'basic-auth-over-http', 'title': 'Basic auth is served over plain HTTP', 'severity': 'critical', 'category': 'auth', 'kind': 'eq', 'key': 'basic_auth_over_http', 'values': ['true'], 'good': 'false', 'fix': 'Only serve basic auth over HTTPS; credentials are base64, not encrypted.'}, {'id': 'admin-area-no-auth', 'title': 'No forward-auth / SSO in front of admin areas', 'severity': 'medium', 'category': 'auth', 'kind': 'missing', 'key': 'admin_area_auth_provider', 'values': [], 'good': 'authelia.internal', 'fix': 'Put admin areas behind forward_auth to your SSO/identity provider.'}, {'id': 'admin-mtls-off', 'title': 'Mutual TLS is not used for admin access', 'severity': 'medium', 'category': 'auth', 'kind': 'eq', 'key': 'admin_mtls_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Require client certificates for the most sensitive admin paths.'}, {'id': 'upstream-tls-verify-off', 'title': 'Reverse-proxy upstream TLS verification is off', 'severity': 'high', 'category': 'proxy', 'kind': 'eq', 'key': 'upstream_tls_verify', 'values': ['false'], 'good': 'true', 'fix': 'Verify upstream certificates; do not use insecure_skip_verify in production.'}, {'id': 'upstream-http', 'title': 'Reverse proxy upstream uses plain HTTP', 'severity': 'high', 'category': 'proxy', 'kind': 'contains', 'key': 'upstream_url', 'values': ['http://'], 'good': 'https://app.internal', 'fix': 'Use HTTPS to upstreams, especially across networks.'}, {'id': 'trusted-proxies-wildcard', 'title': 'Trusted proxies include everyone (0.0.0.0/0 or *)', 'severity': 'high', 'category': 'proxy', 'kind': 'contains', 'key': 'trusted_proxies', 'values': ['0.0.0.0/0', '*'], 'good': '10.0.0.0/8', 'fix': 'Trust X-Forwarded-For only from your real proxy ranges.'}, {'id': 'real-ip-spoofing', 'title': 'Client IP is taken from untrusted headers', 'severity': 'high', 'category': 'proxy', 'kind': 'eq', 'key': 'real_ip_from_untrusted_headers', 'values': ['true'], 'good': 'false', 'fix': 'Only honour forwarded headers from trusted proxies, else IPs can be spoofed.'}, {'id': 'body-limit-missing', 'title': 'No request body size limit', 'severity': 'medium', 'category': 'proxy', 'kind': 'missing', 'key': 'request_body_max_size', 'values': [], 'good': '10MB', 'fix': 'Set request_body max_size to stop upload-based denial of service.'}, {'id': 'upstream-timeout-missing', 'title': 'No upstream timeouts configured', 'severity': 'medium', 'category': 'proxy', 'kind': 'missing', 'key': 'upstream_timeout', 'values': [], 'good': '30s', 'fix': 'Set dial/response timeouts so slow upstreams cannot pile up connections.'}, {'id': 'rate-limit-missing', 'title': 'No rate-limit policy on public sites', 'severity': 'medium', 'category': 'network', 'kind': 'missing', 'key': 'rate_limit_policy', 'values': [], 'good': '100r/m', 'fix': 'Rate-limit login/public endpoints to slow brute force and scraping.'}, {'id': 'bind-all-no-firewall', 'title': 'Site binds all interfaces with no firewall in front', 'severity': 'high', 'category': 'network', 'kind': 'eq', 'key': 'bind_all_no_firewall', 'values': ['true'], 'good': 'false', 'fix': 'Firewall the host so only 80/443 (and admin from private nets) are reachable.'}, {'id': 'directory-listing-on', 'title': 'File server directory browsing (browse) is on', 'severity': 'high', 'category': 'network', 'kind': 'eq', 'key': 'file_server_browse_enabled', 'values': ['true'], 'good': 'false', 'fix': 'Disable browse; directory listings leak file names and structure.'}, {'id': 'access-log-off', 'title': 'Access logging is off', 'severity': 'high', 'category': 'logging', 'kind': 'eq', 'key': 'access_logging_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Enable access logs; you cannot investigate what you did not record.'}, {'id': 'log-format-plain', 'title': 'Access logs are plain text, not JSON', 'severity': 'low', 'category': 'logging', 'kind': 'eq', 'key': 'access_log_format', 'values': ['plain', 'text'], 'good': 'json', 'fix': 'Use JSON logs so your SIEM/log tools can parse them reliably.'}, {'id': 'log-rotation-off', 'title': 'Log rotation is not configured', 'severity': 'medium', 'category': 'logging', 'kind': 'eq', 'key': 'log_rotation_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Rotate/compress logs so disks do not fill up.'}, {'id': 'metrics-public', 'title': 'Metrics endpoint is publicly exposed', 'severity': 'medium', 'category': 'logging', 'kind': 'eq', 'key': 'metrics_publicly_exposed', 'values': ['true'], 'good': 'false', 'fix': 'Keep /metrics private; it reveals traffic and internals.'}, {'id': 'debug-mode-on', 'title': 'Debug mode is enabled', 'severity': 'high', 'category': 'operations', 'kind': 'eq', 'key': 'debug_mode_enabled', 'values': ['true'], 'good': 'false', 'fix': 'Turn debug off in production; it is verbose and can leak internals.'}, {'id': 'run-as-root', 'title': 'Caddy runs as root', 'severity': 'high', 'category': 'operations', 'kind': 'eq', 'key': 'run_as_root', 'values': ['true'], 'good': 'false', 'fix': 'Run Caddy as a dedicated unprivileged user (cap_net_bind_service for 80/443).'}, {'id': 'caddyfile-perms', 'title': 'Caddyfile is world-writable (777)', 'severity': 'high', 'category': 'operations', 'kind': 'contains', 'key': 'caddyfile_permissions', 'values': ['777'], 'good': '0640', 'fix': 'Set Caddyfile permissions to 0640; it may contain secrets.'}, {'id': 'data-dir-perms', 'title': 'Data directory (certificates/keys) is world-writable (777)', 'severity': 'high', 'category': 'operations', 'kind': 'contains', 'key': 'data_dir_permissions', 'values': ['777'], 'good': '0750', 'fix': 'Set the data directory to 0750; it holds private keys.'}, {'id': 'templates-enabled', 'title': 'Templates directive is enabled on public content', 'severity': 'medium', 'category': 'operations', 'kind': 'eq', 'key': 'templates_directive_enabled', 'values': ['true'], 'good': 'false', 'fix': 'Only enable templates where needed; template execution widens attack surface.'}, {'id': 'detailed-errors-exposed', 'title': 'Detailed internal errors are shown to visitors', 'severity': 'low', 'category': 'operations', 'kind': 'eq', 'key': 'detailed_errors_exposed', 'values': ['true'], 'good': 'false', 'fix': 'Show generic error pages publicly; keep details in logs.'}, {'id': 'version-stale', 'title': 'Caddy version is over 180 days old', 'severity': 'low', 'category': 'operations', 'kind': 'gt', 'key': 'caddy_version_age_days', 'values': ['180'], 'good': '30', 'fix': 'Update Caddy regularly for security fixes.'}]

def canon(k):
    return k.strip().strip('"').strip("'").lower().replace("-", "_")


def redact(text):
    """Redact secret-looking values from evidence text."""
    if not text:
        return ""
    out = str(text)
    out = re.sub(
        r"(?i)\b([\w-]*(?:password|passwd|private_?key|preshared_?key|secret|"
        r"cookie|token|api_?key|credential|basic_auth)[\w-]*)\s*[=:]\s*\S+",
        r"\1=[REDACTED]", out)
    out = re.sub(r"[A-Za-z0-9+/]{40,}={0,2}", "[REDACTED]", out)
    return " ".join(out.split())[:220]


def parse(text):
    """Parse 'key = value' / 'key: value' / 'key value' lines into a dict."""
    data = {}
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("[") and line.endswith("]"):
            continue
        line = line.split(" #", 1)[0].split(" ;", 1)[0].strip()
        if "=" in line:
            k, v = line.split("=", 1)
        elif ":" in line and "://" not in line:
            k, v = line.split(":", 1)
        else:
            parts = line.split(None, 1)
            k = parts[0]
            v = parts[1] if len(parts) > 1 else ""
        k = canon(k)
        v = v.strip().strip(",").strip('"').strip("'")
        if k:
            data.setdefault(k, []).append(v)
    return data


def _num(v):
    m = re.search(r"-?\d+(\.\d+)?", str(v).replace(",", ""))
    return float(m.group()) if m else None


def _triggered(rule, data):
    vals = data.get(canon(rule["key"]), [])
    kind = rule["kind"]
    targets = [str(t).lower() for t in rule["values"]]
    if kind == "missing":
        return not vals
    if kind == "missing_or_empty":
        return (not vals) or all(not v.strip() for v in vals)
    if kind == "present":
        return bool(vals)
    if kind == "duplicate":
        return len(vals) > 1
    if not vals:
        return False
    low = [v.lower().strip().strip('"').strip("'") for v in vals]
    if kind == "eq":
        return any(v in targets for v in low)
    if kind == "contains":
        return any(t in v for v in low for t in targets)
    if kind == "notin_contains":
        return not any(t in v for v in low for t in targets)
    if kind in ("lt", "gt"):
        lim = float(targets[0])
        for v in vals:
            n = _num(v)
            if n is None:
                continue
            if kind == "lt" and n < lim:
                return True
            if kind == "gt" and n > lim:
                return True
        return False
    return False


def audit_text(text, name="Audit"):
    """Audit config/posture text and return score, grade and findings."""
    text = text or ""
    data = parse(text)
    findings = []
    for rule in RULES:
        if _triggered(rule, data):
            vals = data.get(canon(rule["key"]), [])
            ev = f"{rule['key']}={vals[0]}" if vals else f"{rule['key']} is missing"
            findings.append({"id": rule["id"], "title": rule["title"],
                             "severity": rule["severity"], "category": rule["category"],
                             "fix": rule["fix"], "evidence": redact(ev)})
    if not text.strip():
        findings.append({"id": "empty-input", "title": "Empty input", "severity": "info",
                         "category": "input",
                         "fix": "Paste a config / answers to audit.", "evidence": ""})
    findings.sort(key=lambda f: (SEVERITY_ORDER[f["severity"]], f["id"]))
    score = max(0, 100 - sum(SEVERITY_POINTS[f["severity"]] for f in findings))
    grade = "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 40 else "F"
    cats = {}
    for rule in RULES:
        cats.setdefault(rule["category"], {"total": 0, "failed": 0})
    for rule in RULES:
        cats[rule["category"]]["total"] += 1
    for f in findings:
        if f["category"] in cats:
            cats[f["category"]]["failed"] += 1
    for c in cats.values():
        c["score"] = round(100 * (c["total"] - c["failed"]) / c["total"]) if c["total"] else 100
    return {"name": name or "Audit", "score": score, "grade": grade,
            "findings": findings, "categories": cats,
            "summary": {"keys_found": len(data), "rules_checked": len(RULES),
                        "findings": len(findings)}}
