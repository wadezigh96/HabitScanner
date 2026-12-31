"""Hosted-demo solc provisioning (point 6): the Render demo must run
the solc_ast layer, and must never break when provisioning fails.

No network: downloads are mocked. Local/CI runs must never download
implicitly -- only Render's RENDER=true platform variable or an
explicit HABITSCANNER_FETCH_SOLC=1 opts in.
"""
import hashlib
import io
import json
import os
import tempfile
import threading
import unittest
import urllib.request
from unittest import mock

import solc_ast

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FAKE = b"#!/bin/sh\necho fake-solc\n"
FAKE_SHA = hashlib.sha256(FAKE).hexdigest()


class _Resp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()


class HostedSolcCase(unittest.TestCase):
    def setUp(self):
        self._env = dict(os.environ)
        for k in ("RENDER", "HABITSCANNER_FETCH_SOLC",
                  "HABITSCANNER_NO_SOLC", "HABITSCANNER_SOLC",
                  "HABITSCANNER_SOLC_CACHE_DIR"):
            os.environ.pop(k, None)
        self.tmp = tempfile.mkdtemp()
        os.environ["HABITSCANNER_SOLC_CACHE_DIR"] = self.tmp
        solc_ast._last_fetch_error = None
        solc_ast._last_fetch_failed_at = 0.0

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self._env)
        solc_ast._last_fetch_error = None
        solc_ast._last_fetch_failed_at = 0.0


class TestFetchGating(HostedSolcCase):
    def test_no_implicit_download_locally(self):
        self.assertFalse(solc_ast._fetch_allowed())

    def test_render_platform_var_opts_in(self):
        os.environ["RENDER"] = "true"
        self.assertTrue(solc_ast._fetch_allowed())

    def test_explicit_opt_in_and_out(self):
        os.environ["HABITSCANNER_FETCH_SOLC"] = "1"
        self.assertTrue(solc_ast._fetch_allowed())
        os.environ["RENDER"] = "true"
        os.environ["HABITSCANNER_FETCH_SOLC"] = "0"
        self.assertFalse(solc_ast._fetch_allowed())

    def test_no_solc_wins_over_render(self):
        os.environ["RENDER"] = "true"
        os.environ["HABITSCANNER_NO_SOLC"] = "1"
        self.assertFalse(solc_ast._fetch_allowed())
        self.assertIsNone(solc_ast.find_compiler())
        self.assertFalse(solc_ast.compiler_status()["available"])


class TestFetchPinned(HostedSolcCase):
    def _fetch(self, payload, sha=FAKE_SHA):
        with mock.patch.object(solc_ast, "PINNED_SOLC_SHA256", sha), \
                mock.patch.object(
                    urllib.request, "urlopen",
                    return_value=_Resp(payload)) as urlopen:
            path = solc_ast.fetch_pinned_solc()
        return path, urlopen

    def test_fetch_verifies_and_installs_executable(self):
        path, urlopen = self._fetch(FAKE)
        self.assertEqual(path, solc_ast._cache_path())
        self.assertTrue(os.access(path, os.X_OK))
        with open(path, "rb") as fh:
            self.assertEqual(fh.read(), FAKE)
        req = urlopen.call_args[0][0]
        self.assertTrue(req.full_url.startswith(
            "https://binaries.soliditylang.org/linux-amd64/"))

    def test_checksum_mismatch_never_installs(self):
        path, _ = self._fetch(b"tampered", sha=FAKE_SHA)
        self.assertIsNone(path)
        self.assertFalse(os.path.exists(solc_ast._cache_path()))
        self.assertIn("SHA-256 mismatch", solc_ast._last_fetch_error)
        status = solc_ast.compiler_status()
        if not solc_ast._local_compiler():
            self.assertIn("fetch failed", status["status"])

    def test_network_failure_is_honest_fallback(self):
        with mock.patch.object(urllib.request, "urlopen",
                               side_effect=OSError("boom")):
            self.assertIsNone(solc_ast.fetch_pinned_solc())
        self.assertIn("boom", solc_ast._last_fetch_error)

    def test_recent_failure_backs_off_instead_of_retaxing_scans(self):
        os.environ["RENDER"] = "true"
        with mock.patch.object(solc_ast, "_local_compiler",
                               return_value=None), \
                mock.patch.object(urllib.request, "urlopen",
                                  side_effect=OSError("down")) as urlopen:
            self.assertIsNone(solc_ast.find_compiler())
            self.assertIsNone(solc_ast.find_compiler())
            self.assertEqual(urlopen.call_count, 1)

    def test_tampered_cache_is_not_executed(self):
        cache = solc_ast._cache_path()
        os.makedirs(os.path.dirname(cache), exist_ok=True)
        with open(cache, "wb") as fh:
            fh.write(b"planted")
        os.chmod(cache, 0o755)
        # Real pin: planted bytes do not match, cache is ignored.
        self.assertNotEqual(solc_ast._local_compiler(), cache)


class TestRenderConfig(unittest.TestCase):
    def test_render_yaml_wires_build_fetch_and_env(self):
        with open(os.path.join(ROOT, "render.yaml")) as fh:
            cfg = fh.read()
        self.assertIn("python3 solc_ast.py --fetch .solc/solc", cfg)
        self.assertIn("startCommand: python3 app.py", cfg)
        self.assertIn("HABITSCANNER_SOLC", cfg)
        self.assertIn("/opt/render/project/src/.solc/solc", cfg)
        self.assertIn("HABITSCANNER_FETCH_SOLC", cfg)

    def test_pinned_is_latest_08_line(self):
        # 0.9.x would reject `pragma solidity ^0.8.x` sources.
        self.assertTrue(solc_ast.PINNED_SOLC_VERSION.startswith("0.8."))
        self.assertIn(solc_ast.PINNED_SOLC_VERSION,
                      solc_ast.PINNED_SOLC_FILE)
        self.assertEqual(len(solc_ast.PINNED_SOLC_SHA256), 64)


class TestHealthReportsSolc(HostedSolcCase):
    def test_health_includes_solc_ast_status(self):
        import app
        server = app.HabitHTTPServer(("127.0.0.1", 0), app.Handler)
        port = server.server_address[1]
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            with urllib.request.urlopen(
                    f"http://127.0.0.1:{port}/api/health",
                    timeout=10) as resp:
                data = json.loads(resp.read())
        finally:
            server.shutdown()
            server.server_close()
        self.assertTrue(data["ok"])
        self.assertIn("solc_ast", data)
        self.assertIn("available", data["solc_ast"])
        self.assertEqual(data["solc_ast"]["pinned_solc"],
                         solc_ast.PINNED_SOLC_VERSION)


if __name__ == "__main__":
    unittest.main()
