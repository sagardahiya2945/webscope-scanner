#!/usr/bin/env python3
"""
scanner.py -- WebScope: a small web application vulnerability scanner.

Built as a learning/portfolio project. It performs a focused set of
non-destructive checks against a web app you own or have permission to
test (the bundled vuln_app.py is the safe demo target):

  1. Security headers audit      (CSP, X-Frame-Options, HSTS, ...)
  2. Cookie flag audit           (HttpOnly, Secure, SameSite)
  3. Reflected XSS probe         (unique marker + unencoded reflection)
  4. Error-based SQLi probe      (DB error strings vs. a clean baseline)
  5. Open redirect probe         (external URL in redirect parameters)
  6. Sensitive-path discovery    (/.env, /.git/HEAD, /admin, ...)

Usage:
    python3 scanner.py --url http://127.0.0.1:8080 --format md
    python3 scanner.py --url http://127.0.0.1:8080 --format json -o out.json

Only Python's standard library is used (urllib), so there is nothing to
install. RESPONSIBLE USE: only scan systems you own or have explicit
permission to test. Scanning other people's systems without permission
is illegal in most jurisdictions.
"""

import argparse
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timezone

USER_AGENT = "WebScopeScanner/1.0 (educational; localhost demos)"
TIMEOUT = 5  # seconds per request

SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}

# ---------------------------------------------------------------------------
# HTTP plumbing
# ---------------------------------------------------------------------------


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse to follow redirects so 3xx responses can be inspected."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


class Response:
    def __init__(self, status, headers, body):
        self.status = status
        self.headers = headers  # http.client.HTTPMessage (case-insensitive)
        self.body = body

    def header(self, name, default=None):
        return self.headers.get(name, default) if self.headers else default

    def all_headers(self, name):
        if not self.headers:
            return []
        try:
            return self.headers.get_all(name) or []
        except AttributeError:
            value = self.headers.get(name)
            return [value] if value else []


def fetch(url):
    """GET a URL without following redirects. Returns Response or None."""
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with _OPENER.open(req, timeout=TIMEOUT) as resp:
            body = resp.read(200_000).decode("utf-8", "replace")
            return Response(resp.status, resp.headers, body)
    except urllib.error.HTTPError as err:
        # 3xx (redirect refused), 4xx and 5xx still carry useful evidence.
        try:
            body = err.read(200_000).decode("utf-8", "replace")
        except Exception:
            body = ""
        return Response(err.code, err.headers, body)
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Findings
# ---------------------------------------------------------------------------


class Findings:
    def __init__(self):
        self._items = []
        self._seen = set()

    def add(self, check, severity, title, url, evidence, remediation):
        key = (check, title, url)
        if key in self._seen:
            return
        self._seen.add(key)
        self._items.append({
            "check": check,
            "severity": severity,
            "title": title,
            "url": url,
            "evidence": evidence.strip()[:300],
            "remediation": remediation,
        })

    def sorted(self):
        return sorted(self._items,
                      key=lambda f: (SEVERITY_ORDER[f["severity"]], f["title"]))

    def __len__(self):
        return len(self._items)


def snippet(text, needle, width=140):
    """Return a short excerpt of `text` around the first hit of `needle`."""
    idx = text.lower().find(needle.lower())
    if idx < 0:
        return text[:width].replace("\n", " ").strip()
    start = max(0, idx - 40)
    return text[start:idx + width].replace("\n", " ").strip()


# ---------------------------------------------------------------------------
# Check 1+2: security headers and cookie flags
# ---------------------------------------------------------------------------


def audit_headers(base_url, resp, findings):
    h = {k.lower(): v for k, v in resp.headers.items()} if resp.headers else {}

    if "content-security-policy" not in h:
        findings.add(
            "headers", "Medium", "Missing Content-Security-Policy header",
            base_url, "Response has no Content-Security-Policy header.",
            "Add a Content-Security-Policy header (e.g. \"default-src "
            "'self'\") to limit what the browser will load/execute, which "
            "blunts the impact of any XSS that slips through.")
    elif "unsafe-inline" in h["content-security-policy"]:
        findings.add(
            "headers", "Low", "CSP allows 'unsafe-inline'",
            base_url, "CSP: " + h["content-security-policy"],
            "Remove 'unsafe-inline' from script-src/style-src; use nonces "
            "or hashes for inline code instead.")

    if "x-frame-options" not in h and "frame-ancestors" not in \
            h.get("content-security-policy", ""):
        findings.add(
            "headers", "Low", "Missing X-Frame-Options (clickjacking)",
            base_url, "No X-Frame-Options header and no CSP "
                      "frame-ancestors directive.",
            "Send \"X-Frame-Options: DENY\" (or SAMEORIGIN) or a CSP "
            "frame-ancestors directive so other sites cannot frame yours.")

    if h.get("x-content-type-options", "").lower() != "nosniff":
        findings.add(
            "headers", "Low", "Missing X-Content-Type-Options: nosniff",
            base_url, "Response has no \"X-Content-Type-Options: nosniff\".",
            "Add \"X-Content-Type-Options: nosniff\" so browsers do not "
            "MIME-sniff responses into executable content types.")

    scheme = urllib.parse.urlparse(base_url).scheme
    if "strict-transport-security" not in h:
        if scheme == "https":
            findings.add(
                "headers", "Medium", "Missing HSTS header on HTTPS site",
                base_url, "No Strict-Transport-Security header over HTTPS.",
                "Add Strict-Transport-Security (e.g. max-age=31536000) so "
                "browsers refuse plain-HTTP downgrade.")
        else:
            findings.add(
                "headers", "Info", "HSTS not present (target is plain HTTP)",
                base_url, "Target speaks HTTP, so HSTS cannot be verified.",
                "Serve the site over HTTPS and add "
                "Strict-Transport-Security; HSTS only applies to HTTPS.")

    if "referrer-policy" not in h:
        findings.add(
            "headers", "Low", "Missing Referrer-Policy header",
            base_url, "Response has no Referrer-Policy header.",
            "Add e.g. \"Referrer-Policy: no-referrer\" or "
            "\"strict-origin-when-cross-origin\" to stop URLs (which may "
            "contain tokens) leaking to third parties.")

    if "permissions-policy" not in h:
        findings.add(
            "headers", "Info", "Missing Permissions-Policy header",
            base_url, "Response has no Permissions-Policy header.",
            "Add a Permissions-Policy header disabling browser features "
            "the site does not need (camera, microphone, geolocation).")

    # Cookie flags -- audit every Set-Cookie on the landing response.
    for cookie in resp.all_headers("Set-Cookie"):
        name = cookie.split("=", 1)[0].strip()
        low = cookie.lower()
        if "httponly" not in low:
            findings.add(
                "cookies", "Low", f"Cookie '{name}' missing HttpOnly flag",
                base_url, "Set-Cookie: " + cookie,
                "Set the HttpOnly flag so JavaScript cannot read the "
                "cookie; this limits session theft via XSS.")
        if "secure" not in low:
            findings.add(
                "cookies", "Low", f"Cookie '{name}' missing Secure flag",
                base_url, "Set-Cookie: " + cookie,
                "Set the Secure flag so the cookie is only sent over "
                "HTTPS connections.")
        if "samesite" not in low:
            findings.add(
                "cookies", "Low", f"Cookie '{name}' missing SameSite flag",
                base_url, "Set-Cookie: " + cookie,
                "Set SameSite=Lax (or Strict) so the cookie is not sent "
                "on cross-site requests, reducing CSRF risk.")


# ---------------------------------------------------------------------------
# Link / parameter discovery
# ---------------------------------------------------------------------------

HREF_RE = re.compile(r"""href\s*=\s*["']([^"'#]+)["']""", re.IGNORECASE)


def discover_urls(base_url, body):
    """Collect same-host URLs (with their query params) linked from a page."""
    found = {base_url}
    for href in HREF_RE.findall(body or ""):
        absolute = urllib.parse.urljoin(base_url, href)
        if urllib.parse.urlparse(absolute).netloc == \
                urllib.parse.urlparse(base_url).netloc:
            found.add(absolute.split("#")[0])
    return sorted(found)


def with_param(url, param, value):
    """Return `url` with one query parameter replaced by `value`."""
    parts = urllib.parse.urlparse(url)
    pairs = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
    pairs = [(k, value if k == param else v) for k, v in pairs]
    return urllib.parse.urlunparse(parts._replace(
        query=urllib.parse.urlencode(pairs)))


def params_of(url):
    return [k for k, _ in urllib.parse.parse_qsl(
        urllib.parse.urlparse(url).query, keep_blank_values=True)]


# ---------------------------------------------------------------------------
# Check 3: reflected XSS
# ---------------------------------------------------------------------------


def probe_xss(url, param, baseline, findings):
    # A unique marker makes the reflection attributable to THIS probe, and
    # the HTML metacharacters after it are the actual test: if they come
    # back byte-for-byte, the page is not encoding its output.
    marker = "wscan" + uuid.uuid4().hex[:8]
    payload = marker + '"><svg onload=alert(1)>'
    resp = fetch(with_param(url, param, payload))
    if resp is None:
        return
    if payload in resp.body:
        findings.add(
            "xss", "High", f"Reflected XSS in parameter '{param}'",
            with_param(url, param, payload),
            "Payload reflected unencoded: " + snippet(resp.body, marker),
            "Encode all user input for the HTML context before reflecting "
            "it (e.g. html.escape in Python), and deploy a "
            "Content-Security-Policy as defence in depth.")
    elif marker in resp.body:
        # Reflected, but the metacharacters were encoded -- that is the
        # safe behaviour, so no finding. (This branch is what keeps the
        # bundled /secure page clean.)
        pass


# ---------------------------------------------------------------------------
# Check 4: error-based SQL injection
# ---------------------------------------------------------------------------

SQL_ERROR_SIGNATURES = [
    "you have an error in your sql syntax",
    "warning: mysql",
    "mysql_fetch",
    "supplied argument is not a valid mysql",
    "unclosed quotation mark",
    "quoted string not properly terminated",
    "syntax error at or near",          # PostgreSQL
    "pg_query()",
    "sqlite3.",                          # SQLite driver leaks
    "unrecognized token:",               # SQLite
    "ora-01756",                         # Oracle
    "ora-00933",
    "microsoft ole db",                  # MSSQL via OLE DB
    "odbc sql server driver",
]

SQLI_PAYLOADS = ["'", '"', "' OR '1'='1", "' OR 1=1-- ", "') OR ('1'='1"]


def _sql_errors_in(body):
    low = (body or "").lower()
    return [sig for sig in SQL_ERROR_SIGNATURES if sig in low]


def probe_sqli(url, param, baseline, findings):
    # False-positive control: only report an error string if the BASELINE
    # response (original parameter value) did not already contain it.
    # Pages that always print an error-looking string are not findings.
    baseline_errors = set(_sql_errors_in(baseline.body if baseline else ""))
    for payload in SQLI_PAYLOADS:
        resp = fetch(with_param(url, param, payload))
        if resp is None:
            continue
        new_errors = [e for e in _sql_errors_in(resp.body)
                      if e not in baseline_errors]
        if new_errors:
            findings.add(
                "sqli", "High",
                f"Error-based SQL injection in parameter '{param}'",
                with_param(url, param, payload),
                "Payload %r triggered DB error %r: %s"
                % (payload, new_errors[0], snippet(resp.body, new_errors[0])),
                "Use parameterised queries / prepared statements for ALL "
                "database access; never build SQL by string concatenation, "
                "and show users generic error pages instead of raw DB "
                "errors.")
            return  # one finding per parameter is enough


# ---------------------------------------------------------------------------
# Check 5: open redirect
# ---------------------------------------------------------------------------

REDIRECT_TEST_VALUE = "https://example.org/wscan-redirect-check"


def probe_redirect(url, param, findings):
    resp = fetch(with_param(url, param, REDIRECT_TEST_VALUE))
    if resp is None:
        return
    location = resp.header("Location", "") or ""
    if resp.status in (301, 302, 303, 307, 308) and \
            location.startswith(REDIRECT_TEST_VALUE):
        findings.add(
            "redirect", "Medium",
            f"Open redirect in parameter '{param}'",
            with_param(url, param, REDIRECT_TEST_VALUE),
            f"HTTP {resp.status} with Location: {location}",
            "Validate redirect targets against an allowlist of local "
            "paths or trusted domains; never redirect to a raw "
            "user-supplied URL (a classic phishing amplifier).")


# ---------------------------------------------------------------------------
# Check 6: sensitive-path discovery
# ---------------------------------------------------------------------------

SENSITIVE_PATHS = [
    ("/.env", "High", "Environment file (.env) exposed",
     "Move secrets out of the web root and block dotfiles at the server; "
     "rotate any credentials that were in the exposed file."),
    ("/.git/HEAD", "High", "Git repository metadata (.git/HEAD) exposed",
     "Never deploy the .git directory to a web server; block /.git/ in "
     "the server config and redeploy from a clean export."),
    ("/.git/config", "High", "Git config (.git/config) exposed",
     "Never deploy the .git directory to a web server; block /.git/ in "
     "the server config."),
    ("/backup.sql", "High", "Database backup (backup.sql) exposed",
     "Remove backup files from the web root; store backups in access-"
     "controlled storage, never under a guessable URL."),
    ("/db.sql", "High", "Database dump (db.sql) exposed",
     "Remove database dumps from the web root immediately."),
    ("/backup.zip", "Medium", "Backup archive (backup.zip) exposed",
     "Remove backup archives from the web root; they usually contain "
     "full source code and credentials."),
    ("/phpinfo.php", "Medium", "phpinfo() page exposed",
     "Delete diagnostic pages like phpinfo.php from production; they "
     "leak paths, versions and configuration."),
    ("/config.php", "Medium", "Config file (config.php) reachable",
     "Keep configuration outside the web root or deny direct access to "
     "it in the server config."),
    ("/admin", "Low", "Admin interface reachable",
     "Restrict admin interfaces by IP allowlist and/or strong "
     "authentication with MFA; consider a non-obvious path as a minor "
     "extra layer, not the control itself."),
    ("/.DS_Store", "Low", ".DS_Store file exposed",
     "Remove .DS_Store files from deployments; they reveal directory "
     "listings."),
    ("/server-status", "Low", "Server status page exposed",
     "Restrict /server-status to localhost in the Apache config."),
]


def probe_sensitive_paths(base_url, findings):
    parts = urllib.parse.urlparse(base_url)
    origin = f"{parts.scheme}://{parts.netloc}"
    for path, severity, title, remediation in SENSITIVE_PATHS:
        url = origin + path
        resp = fetch(url)
        if resp is not None and resp.status == 200 and resp.body.strip():
            findings.add(
                "paths", severity, title, url,
                f"HTTP 200, {len(resp.body)} bytes. First bytes: "
                + snippet(resp.body, "", 100),
                remediation)


# ---------------------------------------------------------------------------
# Scan driver + reporting
# ---------------------------------------------------------------------------


def run_scan(base_url):
    """Run all checks against base_url. Returns the report dict."""
    findings = Findings()
    base_resp = fetch(base_url)
    if base_resp is None:
        raise RuntimeError(f"Could not fetch {base_url} -- is the target up?")

    audit_headers(base_url, base_resp, findings)

    for url in discover_urls(base_url, base_resp.body):
        params = params_of(url)
        if not params:
            continue
        baseline = fetch(url)
        for param in params:
            probe_xss(url, param, baseline, findings)
            probe_sqli(url, param, baseline, findings)
            probe_redirect(url, param, findings)

    probe_sensitive_paths(base_url, findings)

    items = findings.sorted()
    by_severity = {}
    for item in items:
        by_severity[item["severity"]] = by_severity.get(item["severity"], 0) + 1
    worst = next((s for s in ("Critical", "High", "Medium", "Low", "Info")
                  if by_severity.get(s)), "None")

    return {
        "tool": "WebScope Scanner 1.0",
        "target": base_url,
        "scanned_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "summary": {
            "total_findings": len(items),
            "by_severity": by_severity,
            "overall_risk": worst if items else "None",
        },
        "findings": items,
    }


def render_markdown(report):
    s = report["summary"]
    lines = [
        f"# WebScope Scan Report",
        "",
        f"- **Target:** {report['target']}",
        f"- **Scanned at:** {report['scanned_at']}",
        f"- **Overall risk:** {s['overall_risk']}",
        f"- **Total findings:** {s['total_findings']}",
        "",
        "## Summary by severity",
        "",
        "| Severity | Count |",
        "|---|---|",
    ]
    for sev in ("Critical", "High", "Medium", "Low", "Info"):
        if s["by_severity"].get(sev):
            lines.append(f"| {sev} | {s['by_severity'][sev]} |")
    lines += ["", "## Findings", ""]
    if not report["findings"]:
        lines.append("No findings. (Either a very secure target, or the "
                     "checks did not apply.)")
    for i, f in enumerate(report["findings"], 1):
        lines += [
            f"### {i}. [{f['severity']}] {f['title']}",
            "",
            f"- **Check:** {f['check']}",
            f"- **URL:** {f['url']}",
            f"- **Evidence:** `{f['evidence']}`",
            f"- **Remediation:** {f['remediation']}",
            "",
        ]
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="WebScope -- small web app vulnerability scanner. "
                    "Only scan systems you own or may test.")
    parser.add_argument("--url", required=True,
                        help="Base URL of the target, e.g. "
                             "http://127.0.0.1:8080")
    parser.add_argument("--format", choices=["md", "json"], default="md",
                        help="Report format (default: md)")
    parser.add_argument("-o", "--output",
                        help="Write the report to this file instead of "
                             "stdout")
    args = parser.parse_args(argv)

    try:
        report = run_scan(args.url)
    except RuntimeError as err:
        print(f"error: {err}", file=sys.stderr)
        return 2

    text = render_markdown(report) if args.format == "md" \
        else json.dumps(report, indent=2)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
        s = report["summary"]
        print(f"Wrote {args.output}: {s['total_findings']} findings, "
              f"overall risk {s['overall_risk']}")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
