"""Verify the public preview guard without starting or connecting to a database."""
import hashlib
from io import BytesIO
import secrets
import unittest
from unittest.mock import Mock

from render_preview import gated


class PreviewTest(unittest.TestCase):
    def setUp(self):
        self.code = secrets.token_hex(30)
        self.host = "test-preview.onrender.com"
        self.app = Mock(return_value=[b"private portal"])
        self.gate = gated(self.app, self.host, hashlib.sha256(self.code.encode()).hexdigest())

    def request(self, path="/", code="", cookie="", **options):
        body = ("code=" + code).encode()
        env = dict(HTTP_HOST=self.host, HTTP_ORIGIN="https://" + self.host, HTTP_COOKIE=cookie,
                   REQUEST_METHOD="POST" if code else "GET", PATH_INFO=path, CONTENT_LENGTH=str(len(body)))
        env["wsgi.input"] = BytesIO(body)
        start = Mock()
        self.gate({**env, **options}, start)
        if start.called:
            status, headers = start.call_args.args
            self.assertIn("no-store", dict(headers)["Cache-Control"])
            return int(status[:3]), dict(headers)

    def test_only_liveness_is_public(self):
        self.assertEqual(self.request("/_preview_health")[0], 200)
        for path in ("/", "/api/auth/login", "/api/health", "/static/clinical_ops.js"):
            self.assertEqual(self.request(path)[0], 401)
        self.assertEqual(self.request("/", HTTP_HOST="other.invalid")[0], 403)
        self.app.assert_not_called()

    def test_reject_wrong_origin_code_and_large_body(self):
        for code, options in ((self.code, {"HTTP_ORIGIN": "https://invalid.test"}),
                              ("wrong", {}), (self.code, {"CONTENT_LENGTH": "300"})):
            self.assertEqual(self.request("/preview-unlock", code, **options)[0], 403)
        self.app.assert_not_called()

    def test_unlock_is_scoped_and_preserves_portal_cookies(self):
        status, headers = self.request("/preview-unlock", self.code)
        self.assertEqual(status, 303)
        cookie = headers["Set-Cookie"]
        self.assertNotIn(self.code, cookie)
        for option in ("Secure", "HttpOnly", "SameSite=Strict", "Path=/"):
            self.assertIn(option, cookie)
        self.request(cookie=cookie.split(";")[0] + "; sh_session=example")
        self.assertEqual(self.app.call_args.args[0]["HTTP_COOKIE"], "sh_session=example")
        self.assertEqual(self.request(cookie="__Host-shc-preview=invalid")[0], 401)


if __name__ == "__main__":
    unittest.main()
