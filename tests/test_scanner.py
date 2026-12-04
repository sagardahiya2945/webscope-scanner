"""
End-to-end tests for WebScope Scanner.

Strategy: start the bundled vulnerable app on an ephemeral localhost
port, run the real scanner against it, and assert BOTH directions:

  * the intentional flaws ARE found (search XSS, item SQLi, open
    redirect, missing headers, bad cookie flags, exposed /.env...), and
  * the one properly-secured page (/secure) produces NO XSS and NO SQLi
    findings -- proving the scanner discriminates instead of flagging
    everything it touches.

Run with:  python3 -m pytest tests/ -v
       or:  python3 tests/test_scanner.py     (no pytest needed)
"""

import sys
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import scanner          # noqa: E402
import vuln_app         # noqa: E402


# ---------------------------------------------------------------------------
# Fixtures (pytest-style, with a manual fallback in __main__)
# ---------------------------------------------------------------------------

def _start_app():
    server = vuln_app.make_server(port=0)  # port 0 = OS picks a free one
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{port}"


try:
    import pytest

    @pytest.fixture(scope="module")
    def base_url():
        server, url = _start_app()
        yield url
        server.shutdown()

    @pytest.fixture(scope="module")
    def report(base_url):
        return scanner.run_scan(base_url)

except ImportError:  # pragma: no cover -- pytest is expected to exist
    pass


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _findings(report, check=None, path_part=None):
    out = report["findings"]
    if check:
        out = [f for f in out if f["check"] == check]
    if path_part:
        out = [f for f in out if path_part in f["url"]]
    return out


# ---------------------------------------------------------------------------
# The intentional flaws must be found
# ---------------------------------------------------------------------------

def test_reflected_xss_found_on_search(report):
    hits = _findings(report, check="xss", path_part="/search")
    assert hits, "expected a reflected XSS finding for /search"
    assert hits[0]["severity"] == "High"


def test_error_based_sqli_found_on_item(report):
    hits = _findings(report, check="sqli", path_part="/item")
    assert hits, "expected an error-based SQLi finding for /item"
    assert hits[0]["severity"] == "High"


def test_open_redirect_found(report):
    hits = _findings(report, check="redirect", path_part="/redirect")
    assert hits, "expected an open redirect finding for /redirect"
    assert hits[0]["severity"] == "Medium"


def test_missing_security_headers_found(report):
    titles = {f["title"] for f in _findings(report, check="headers")}
    assert any("Content-Security-Policy" in t for t in titles)
    assert any("X-Frame-Options" in t for t in titles)
    assert any("X-Content-Type-Options" in t for t in titles)
    assert any("Referrer-Policy" in t for t in titles)


def test_cookie_flags_found(report):
    titles = {f["title"] for f in _findings(report, check="cookies")}
    assert any("HttpOnly" in t for t in titles)
    assert any("Secure" in t for t in titles)
    assert any("SameSite" in t for t in titles)


def test_sensitive_paths_found(report):
    urls = {f["url"] for f in _findings(report, check="paths")}
    assert any(u.endswith("/.env") for u in urls)
    assert any(u.endswith("/.git/HEAD") for u in urls)
    assert any(u.endswith("/admin") for u in urls)


def test_no_false_positive_paths(report):
    """Paths the app does NOT expose must not be reported."""
    urls = {f["url"] for f in _findings(report, check="paths")}
    for absent in ("/backup.zip", "/phpinfo.php", "/.git/config",
                   "/backup.sql"):
        assert not any(u.endswith(absent) for u in urls), \
            f"false positive: {absent} reported but the app 404s it"


def test_summary_counts_match(report):
    s = report["summary"]
    assert s["total_findings"] == len(report["findings"])
    assert sum(s["by_severity"].values()) == s["total_findings"]
    assert s["overall_risk"] == "High"  # XSS + SQLi + exposed .env


# ---------------------------------------------------------------------------
# The secure page must come back clean (discrimination)
# ---------------------------------------------------------------------------

def test_secure_page_has_no_xss_or_sqli(report):
    bad = [f for f in report["findings"]
           if f["check"] in ("xss", "sqli") and "/secure" in f["url"]]
    assert bad == [], f"/secure must be clean, got: {bad}"


def test_secure_page_has_no_redirect_finding(report):
    bad = [f for f in report["findings"]
           if f["check"] == "redirect" and "/secure" in f["url"]]
    assert bad == []


# ---------------------------------------------------------------------------
# Manual runner (so the suite also works without pytest)
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    server, url = _start_app()
    try:
        rep = scanner.run_scan(url)
        tests = [(name, fn) for name, fn in sorted(globals().items())
                 if name.startswith("test_") and callable(fn)]
        failed = 0
        for name, fn in tests:
            try:
                fn(rep)
                print(f"PASS {name}")
            except AssertionError as err:
                failed += 1
                print(f"FAIL {name}: {err}")
        print(f"\n{len(tests) - failed}/{len(tests)} tests passed")
        sys.exit(1 if failed else 0)
    finally:
        server.shutdown()
