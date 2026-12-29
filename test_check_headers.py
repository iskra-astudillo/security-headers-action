import contextlib
import io
import os
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import check_headers as c

FULL = {
    "Strict-Transport-Security": "max-age=1",
    "Content-Security-Policy": "default-src 'self'",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=()",
}


def run(env, headers=None, url="https://example.test/"):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = c.main(env, lambda u: (url, 200, headers or {}))
    return code, out.getvalue()


class Rules(unittest.TestCase):
    def test_all_present(self):
        self.assertEqual(c.missing_headers("https://a/", FULL), [])

    def test_none_present(self):
        self.assertEqual(c.missing_headers("https://a/", {}), c.HEADERS)

    def test_frame_ancestors_replaces_xfo(self):
        h = dict(FULL, **{"Content-Security-Policy": "frame-ancestors 'none'"})
        del h["X-Frame-Options"]
        self.assertEqual(c.missing_headers("https://a/", h), [])

    def test_wrong_nosniff_value(self):
        h = dict(FULL, **{"X-Content-Type-Options": "x"})
        self.assertEqual(c.missing_headers("https://a/", h), ["X-Content-Type-Options"])

    def test_hsts_over_http_does_not_count(self):
        self.assertEqual(c.missing_headers("http://a/", FULL), ["Strict-Transport-Security"])

    def test_names_are_case_insensitive(self):
        h = {k.lower(): v for k, v in FULL.items()}
        self.assertEqual(c.missing_headers("https://a/", h), [])


class Main(unittest.TestCase):
    def test_default_does_not_fail(self):
        code, out = run({"INPUT_URL": "https://example.test/"})
        self.assertEqual(code, 0)
        self.assertIn("6 of 6", out)

    def test_fails_when_asked(self):
        env = {"INPUT_URL": "https://example.test/", "INPUT_FAIL_ON_MISSING": "true"}
        self.assertEqual(run(env)[0], 1)
        self.assertEqual(run(env, FULL)[0], 0)

    def test_bad_input(self):
        self.assertEqual(run({"INPUT_URL": "file:///etc/hostname"})[0], 2)
        self.assertEqual(run({"INPUT_URL": "https://a/", "INPUT_FAIL_ON_MISSING": "yes"})[0], 2)

    def test_writes_outputs(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "out")
            run({"INPUT_URL": "https://a/", "GITHUB_OUTPUT": path}, FULL)
            with open(path) as fh:
                self.assertEqual(fh.read(), "missing-count=0\nmissing=\n")


class RealRequest(unittest.TestCase):
    """Against a server on this machine; one path returns an error page."""

    def test_fetch_ok_and_error_page(self):
        class H(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(404 if self.path == "/no" else 200)
                self.send_header("Referrer-Policy", "no-referrer")
                self.end_headers()

            def log_message(self, *a):
                pass

        srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            base = f"http://127.0.0.1:{srv.server_port}"
            for path, want in (("/", 200), ("/no", 404)):
                _, status, headers = c.fetch(base + path)
                self.assertEqual(status, want)
                self.assertNotIn("Referrer-Policy", c.missing_headers(base, headers))
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
