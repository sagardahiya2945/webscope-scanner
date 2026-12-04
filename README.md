# WebScope Scanner

A small web application vulnerability scanner I built in Python to learn
how the checks behind tools like Burp Suite and OWASP ZAP actually work —
by writing them myself. It audits a web app for a focused set of common,
high-signal issues and produces a readable report with evidence and
remediation advice for every finding.

It ships with its own **deliberately vulnerable demo app**, so the whole
project runs safely on localhost: no external targets, no permission
questions, and a built-in "control" page that is properly secured so you
can watch the scanner *not* flag it.

> **Responsible use:** Only scan systems you own or have explicit,
> written permission to test. Scanning other people's systems without
> permission is illegal in most jurisdictions. The bundled `vuln_app.py`
> is the intended demo target — it is intentionally insecure and must
> never be deployed anywhere reachable by others.

---

## What it checks

| # | Check | How it works | Severity range |
|---|-------|--------------|----------------|
| 1 | Security headers | Audits the response for CSP, X-Frame-Options / frame-ancestors, X-Content-Type-Options, HSTS, Referrer-Policy, Permissions-Policy | Info – Medium |
| 2 | Cookie flags | Parses every `Set-Cookie` for missing HttpOnly, Secure, SameSite | Low |
| 3 | Reflected XSS | Injects a unique marker payload with HTML metacharacters into each query parameter and checks whether it comes back **unencoded** | High |
| 4 | SQL injection (error-based) | Sends classic payloads (`'`, `' OR '1'='1`, …) and looks for database error strings that were **not** in the baseline response | High |
| 5 | Open redirect | Replaces redirect-style parameters with an external URL and inspects the `Location` header of the 3xx response (redirects are never followed) | Medium |
| 6 | Sensitive paths | Probes a small built-in wordlist (`/.env`, `/.git/HEAD`, `/backup.zip`, `/phpinfo.php`, `/admin`, …) and reports the ones that actually answer 200 | Low – High |

Findings carry CVSS-style severity labels (Critical / High / Medium /
Low / Info), an evidence snippet from the real response, and a concrete
remediation for each issue.

## Quick start

No dependencies — Python 3 standard library only.

```bash
# 1. Start the deliberately vulnerable demo app (terminal 1)
python3 vuln_app.py 8099

# 2. Scan it (terminal 2)
python3 scanner.py --url http://127.0.0.1:8099 --format md

# JSON instead, saved to a file:
python3 scanner.py --url http://127.0.0.1:8099 --format json -o report.json
```

## Demo results

Scanning the bundled app produces **16 findings — overall risk: High**
(5 High, 2 Medium, 7 Low, 2 Info). Full reports are committed under
[`demo/`](demo/scan-report.md):

| Severity | Finding |
|----------|---------|
| High | Reflected XSS in `q` on `/search` |
| High | Error-based SQL injection in `id` on `/item` |
| High | Reflected XSS in `id` on `/item` (input echoed inside the DB error page) |
| High | `/.env` exposed |
| High | `/.git/HEAD` exposed |
| Medium | Missing Content-Security-Policy |
| Medium | Open redirect in `next` on `/redirect` |
| Low | `/admin` reachable; cookie missing HttpOnly / Secure / SameSite; missing X-Frame-Options, X-Content-Type-Options, Referrer-Policy |
| Info | HSTS not verifiable over HTTP; missing Permissions-Policy |

Just as important: **`/secure` — the one page in the demo app that
encodes its output and sets proper headers — produces zero XSS/SQLi
findings.** The test suite asserts this explicitly (see below).

## How it works

- **Discovery.** The scanner fetches the landing page, extracts same-host
  links, and tests every query parameter it finds. Probing is
  parameter-by-parameter so each finding points at the exact input.
- **XSS marker technique.** Each probe payload starts with a unique
  random marker (`wscan` + 8 hex chars) followed by
  `"><svg onload=alert(1)>`. A finding requires the *whole payload* —
  metacharacters included — to come back byte-for-byte. If only the
  marker returns, the page reflected the input but encoded the dangerous
  characters, which is the safe behaviour and is **not** reported. The
  unique marker also means a "reflection" can never be confused with
  content that was already on the page.
- **Error-based SQLi without false positives.** Before probing, the
  scanner records which database error signatures (MySQL, PostgreSQL,
  SQLite, MSSQL, Oracle) appear in the *baseline* response for the
  original parameter value. A payload only becomes a finding when it
  triggers an error string the baseline did not contain. A page that
  always prints an error-looking string therefore can't produce a
  finding, and neither can a page that swallows bad input silently
  (that case needs timing/blind techniques — out of scope, see below).
- **Redirects are never followed.** A custom `HTTPRedirectHandler`
  refuses redirects so the scanner can inspect the raw 3xx +
  `Location` — both for the open-redirect check and to avoid being led
  off-target mid-scan.

## Tests

The suite starts the vulnerable app on an ephemeral port, runs the real
scanner end-to-end, and asserts both directions: every intentional flaw
is found, absent paths are *not* reported, and `/secure` stays clean.

```bash
python3 -m pytest tests/ -v     # 10 passed
python3 tests/test_scanner.py   # same suite, no pytest required
```

## Project layout

```
webscope-scanner/
├── scanner.py            # the scanner CLI (stdlib only)
├── vuln_app.py           # deliberately vulnerable demo target
├── tests/
│   └── test_scanner.py   # end-to-end: app up -> scan -> assertions
├── demo/
│   ├── scan-report.md    # real scan of the bundled app
│   └── scan-report.json
└── README.md
```

## Limitations & what I learned

- Error-based SQLi detection only catches apps that leak database
  errors. Blind/time-based detection, stored XSS, and authenticated
  scanning are natural next steps — I deliberately kept v1 to checks
  whose evidence I can show in one response snippet.
- Writing the *target* taught me as much as writing the scanner: the
  `/item` page ended up with a genuine second bug I hadn't planned —
  it echoes input unencoded inside its own error page, and the scanner
  caught it as reflected XSS. That is exactly the kind of thing audits
  are for.
- The hardest part was false-positive discipline: baseline comparison
  for SQLi, whole-payload matching for XSS, and a secured control page
  in the test fixture. A scanner that flags everything proves nothing.

## Author

Sagar Dahiya — final-year BSc Cyber Security student. Built as a
portfolio project while preparing for penetration-tester /
application-security roles.
