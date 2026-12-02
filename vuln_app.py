#!/usr/bin/env python3
"""
vuln_app.py -- a DELIBERATELY VULNERABLE demo web app.

WARNING: This app is intentionally insecure. It exists only so the scanner
in this repo (scanner.py) has a safe, local target to demonstrate against.
Never deploy it anywhere reachable by anyone else. Bind is localhost only.

Intentional flaws (one per scanner check):
  * /search?q=...     reflects input into the page WITHOUT encoding (XSS)
  * /item?id=...      leaks a raw database error when the input contains a
                      quote (error-based SQL injection signal)
  * /redirect?next=.. redirects to whatever URL it is given (open redirect)
  * /.env, /.git/HEAD reachable "sensitive files"
  * /admin            reachable admin page
  * most pages        send NO security headers and set a session cookie
                      with no HttpOnly / Secure / SameSite flags

The control case:
  * /secure?msg=...   does everything right: output is HTML-escaped, full
                      security headers are sent, and its cookie carries all
                      three flags. The scanner must report this page CLEAN
                      for XSS/SQLi -- that is how we know it discriminates
                      instead of just flagging everything.

Usage:
    python3 vuln_app.py [port]        # default port 8080, 127.0.0.1 only
"""

import html
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

# A realistic-looking MySQL error, leaked verbatim by the /item page when
# the query input contains a quote -- exactly the kind of error string an
# error-based SQLi probe looks for.
SQL_ERROR_PAGE = """<html><body>
<h1>Database error</h1>
<p>You have an error in your SQL syntax; check the manual that corresponds
to your MySQL server version for the right syntax to use near '%s' at line 1</p>
<p>Warning: mysql_fetch_array() expects parameter 1 to be resource, boolean
given in /var/www/html/item.php on line 42</p>
</body></html>"""

FAKE_ENV = """# demo .env -- fake values, for scanner demonstration only
APP_ENV=production
APP_SECRET=demo-secret-do-not-use
DB_HOST=localhost
DB_USER=shopadmin
DB_PASSWORD=demo-password-123
"""

HOME_PAGE = """<html><head><title>Demo Shop (vulnerable)</title></head><body>
<h1>Demo Shop</h1>
<p>A deliberately vulnerable practice target. Try:</p>
<ul>
  <li><a href="/search?q=shoes">Search the catalogue</a></li>
  <li><a href="/item?id=1">View item #1</a></li>
  <li><a href="/redirect?next=/home">Continue to your account</a></li>
  <li><a href="/admin">Admin</a></li>
  <li><a href="/secure?msg=hello">The one secure page</a></li>
</ul>
</body></html>"""

# Headers the /secure page sends -- the full set the scanner audits for.
SECURE_HEADERS = {
    "Content-Security-Policy": "default-src 'self'",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "Permissions-Policy": "geolocation=(), camera=()",
}


class VulnHandler(BaseHTTPRequestHandler):
    server_version = "VulnDemo/1.0"

    # Keep test output readable.
    def log_message(self, fmt, *args):  # noqa: D102
        pass

    # -- helpers ---------------------------------------------------------
    def _send(self, code, body, extra_headers=None,
              content_type="text/html; charset=utf-8"):
        data = body.encode("utf-8", "replace")
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        for key, value in (extra_headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(data)

    def _bad_cookie(self):
        # Session cookie with NO HttpOnly, NO Secure, NO SameSite.
        return {"Set-Cookie": "sessionid=demo-session-123; Path=/"}

    # -- routing ---------------------------------------------------------
    def do_GET(self):  # noqa: N802 (stdlib naming)
        parsed = urlparse(self.path)
        path = parsed.path
        params = parse_qs(parsed.query)

        if path == "/":
            self._send(200, HOME_PAGE, self._bad_cookie())

        elif path == "/home":
            self._send(200, "<html><body><h1>Welcome back!</h1></body></html>",
                       self._bad_cookie())

        elif path == "/search":
            q = params.get("q", [""])[0]
            # VULNERABLE: q is reflected into the page with no encoding.
            body = ("<html><body><h1>Search</h1>"
                    f"<p>Results for: {q}</p>"
                    "<p>No products matched your search.</p></body></html>")
            self._send(200, body, self._bad_cookie())

        elif path == "/item":
            item_id = params.get("id", ["1"])[0]
            if "'" in item_id or '"' in item_id:
                # VULNERABLE: raw database error leaked to the user.
                self._send(500, SQL_ERROR_PAGE % item_id.replace("%", "%%"))
            else:
                body = ("<html><body><h1>Item #%s</h1>"
                        "<p>Demo product, price $19.99.</p></body></html>"
                        % html.escape(item_id))
                self._send(200, body, self._bad_cookie())

        elif path == "/redirect":
            target = params.get("next", ["/"])[0]
            # VULNERABLE: redirects to any URL it is handed, unchecked.
            self.send_response(302)
            self.send_header("Location", target)
            self.send_header("Content-Length", "0")
            self.end_headers()

        elif path == "/secure":
            msg = params.get("msg", [""])[0]
            headers = dict(SECURE_HEADERS)
            headers["Set-Cookie"] = (
                "sessionid=demo-session-123; Path=/; HttpOnly; Secure; "
                "SameSite=Strict")
            # SAFE: output is HTML-escaped, headers + cookie flags set.
            body = ("<html><body><h1>Secure page</h1>"
                    f"<p>Your message: {html.escape(msg)}</p>"
                    "</body></html>")
            self._send(200, body, headers)

        elif path == "/.env":
            # VULNERABLE: environment file web-reachable.
            self._send(200, FAKE_ENV, content_type="text/plain")

        elif path == "/.git/HEAD":
            # VULNERABLE: git metadata web-reachable.
            self._send(200, "ref: refs/heads/main\n",
                       content_type="text/plain")

        elif path == "/admin":
            # VULNERABLE-ish: admin interface reachable by anyone.
            self._send(200, "<html><body><h1>Admin login</h1>"
                            "<p>Demo admin panel.</p></body></html>")

        else:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")


def make_server(port=8080):
    """Create (but do not start) the demo server bound to localhost."""
    return ThreadingHTTPServer(("127.0.0.1", port), VulnHandler)


def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8080
    server = make_server(port)
    print(f"Vulnerable demo app on http://127.0.0.1:{port}  (Ctrl+C to stop)")
    print("WARNING: intentionally insecure -- localhost demo use only.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
