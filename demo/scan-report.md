# WebScope Scan Report

- **Target:** http://127.0.0.1:8099
- **Scanned at:** 2026-11-28T06:46:14+00:00
- **Overall risk:** High
- **Total findings:** 16

## Summary by severity

| Severity | Count |
|---|---|
| High | 5 |
| Medium | 2 |
| Low | 7 |
| Info | 2 |

## Findings

### 1. [High] Environment file (.env) exposed

- **Check:** paths
- **URL:** http://127.0.0.1:8099/.env
- **Evidence:** `HTTP 200, 178 bytes. First bytes: # demo .env -- fake values, for scanner demonstration only APP_ENV=production APP_SECRET=demo-secret`
- **Remediation:** Move secrets out of the web root and block dotfiles at the server; rotate any credentials that were in the exposed file.

### 2. [High] Error-based SQL injection in parameter 'id'

- **Check:** sqli
- **URL:** http://127.0.0.1:8099/item?id=%27
- **Evidence:** `Payload "'" triggered DB error 'you have an error in your sql syntax': <html><body> <h1>Database error</h1> <p>You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near ''' at`
- **Remediation:** Use parameterised queries / prepared statements for ALL database access; never build SQL by string concatenation, and show users generic error pages instead of raw DB errors.

### 3. [High] Git repository metadata (.git/HEAD) exposed

- **Check:** paths
- **URL:** http://127.0.0.1:8099/.git/HEAD
- **Evidence:** `HTTP 200, 21 bytes. First bytes: ref: refs/heads/main`
- **Remediation:** Never deploy the .git directory to a web server; block /.git/ in the server config and redeploy from a clean export.

### 4. [High] Reflected XSS in parameter 'id'

- **Check:** xss
- **URL:** http://127.0.0.1:8099/item?id=wscan1127fa89%22%3E%3Csvg+onload%3Dalert%281%29%3E
- **Evidence:** `Payload reflected unencoded: rsion for the right syntax to use near 'wscan1127fa89"><svg onload=alert(1)>' at line 1</p> <p>Warning: mysql_fetch_array() expects parameter 1 to be resource, boolean given in /va`
- **Remediation:** Encode all user input for the HTML context before reflecting it (e.g. html.escape in Python), and deploy a Content-Security-Policy as defence in depth.

### 5. [High] Reflected XSS in parameter 'q'

- **Check:** xss
- **URL:** http://127.0.0.1:8099/search?q=wscan282088fa%22%3E%3Csvg+onload%3Dalert%281%29%3E
- **Evidence:** `Payload reflected unencoded: ml><body><h1>Search</h1><p>Results for: wscan282088fa"><svg onload=alert(1)></p><p>No products matched your search.</p></body></html>`
- **Remediation:** Encode all user input for the HTML context before reflecting it (e.g. html.escape in Python), and deploy a Content-Security-Policy as defence in depth.

### 6. [Medium] Missing Content-Security-Policy header

- **Check:** headers
- **URL:** http://127.0.0.1:8099
- **Evidence:** `Response has no Content-Security-Policy header.`
- **Remediation:** Add a Content-Security-Policy header (e.g. "default-src 'self'") to limit what the browser will load/execute, which blunts the impact of any XSS that slips through.

### 7. [Medium] Open redirect in parameter 'next'

- **Check:** redirect
- **URL:** http://127.0.0.1:8099/redirect?next=https%3A%2F%2Fexample.org%2Fwscan-redirect-check
- **Evidence:** `HTTP 302 with Location: https://example.org/wscan-redirect-check`
- **Remediation:** Validate redirect targets against an allowlist of local paths or trusted domains; never redirect to a raw user-supplied URL (a classic phishing amplifier).

### 8. [Low] Admin interface reachable

- **Check:** paths
- **URL:** http://127.0.0.1:8099/admin
- **Evidence:** `HTTP 200, 70 bytes. First bytes: <html><body><h1>Admin login</h1><p>Demo admin panel.</p></body></html>`
- **Remediation:** Restrict admin interfaces by IP allowlist and/or strong authentication with MFA; consider a non-obvious path as a minor extra layer, not the control itself.

### 9. [Low] Cookie 'sessionid' missing HttpOnly flag

- **Check:** cookies
- **URL:** http://127.0.0.1:8099
- **Evidence:** `Set-Cookie: sessionid=demo-session-123; Path=/`
- **Remediation:** Set the HttpOnly flag so JavaScript cannot read the cookie; this limits session theft via XSS.

### 10. [Low] Cookie 'sessionid' missing SameSite flag

- **Check:** cookies
- **URL:** http://127.0.0.1:8099
- **Evidence:** `Set-Cookie: sessionid=demo-session-123; Path=/`
- **Remediation:** Set SameSite=Lax (or Strict) so the cookie is not sent on cross-site requests, reducing CSRF risk.

### 11. [Low] Cookie 'sessionid' missing Secure flag

- **Check:** cookies
- **URL:** http://127.0.0.1:8099
- **Evidence:** `Set-Cookie: sessionid=demo-session-123; Path=/`
- **Remediation:** Set the Secure flag so the cookie is only sent over HTTPS connections.

### 12. [Low] Missing Referrer-Policy header

- **Check:** headers
- **URL:** http://127.0.0.1:8099
- **Evidence:** `Response has no Referrer-Policy header.`
- **Remediation:** Add e.g. "Referrer-Policy: no-referrer" or "strict-origin-when-cross-origin" to stop URLs (which may contain tokens) leaking to third parties.

### 13. [Low] Missing X-Content-Type-Options: nosniff

- **Check:** headers
- **URL:** http://127.0.0.1:8099
- **Evidence:** `Response has no "X-Content-Type-Options: nosniff".`
- **Remediation:** Add "X-Content-Type-Options: nosniff" so browsers do not MIME-sniff responses into executable content types.

### 14. [Low] Missing X-Frame-Options (clickjacking)

- **Check:** headers
- **URL:** http://127.0.0.1:8099
- **Evidence:** `No X-Frame-Options header and no CSP frame-ancestors directive.`
- **Remediation:** Send "X-Frame-Options: DENY" (or SAMEORIGIN) or a CSP frame-ancestors directive so other sites cannot frame yours.

### 15. [Info] HSTS not present (target is plain HTTP)

- **Check:** headers
- **URL:** http://127.0.0.1:8099
- **Evidence:** `Target speaks HTTP, so HSTS cannot be verified.`
- **Remediation:** Serve the site over HTTPS and add Strict-Transport-Security; HSTS only applies to HTTPS.

### 16. [Info] Missing Permissions-Policy header

- **Check:** headers
- **URL:** http://127.0.0.1:8099
- **Evidence:** `Response has no Permissions-Policy header.`
- **Remediation:** Add a Permissions-Policy header disabling browser features the site does not need (camera, microphone, geolocation).

