"""Regression tests for the scan-timeout fix (2026-12-29).

User screenshot: Base minimal-proxy address timed out in the browser.
Measured cause: every upstream call was sequential (Sourcify, then
Blockscout, then eth_getCode, then three proxy-slot RPCs, then the
implementation source fetch), Blockscout answering a Cloudflare 403
labelled the result partial, and partial results were never cached —
so a retry paid the full latency again, on top of free-host wake-up.
"""
import time
import unittest
import urllib.error
from unittest import mock

import app


def ids(r):
    return {f["id"] for f in r["findings"]}


class ParallelProviders(unittest.TestCase):
    def test_source_providers_run_in_parallel(self):
        def slow(url, payload=None, timeout=15, **k):
            time.sleep(0.4)
            raise urllib.error.HTTPError(url, 404, "nf", None, None)
        t0 = time.monotonic()
        with mock.patch.object(app, "http_json", slow):
            src, origin, errors = app.fetch_evm_source_status(
                "ethereum", "0x" + "1" * 40)
        elapsed = time.monotonic() - t0
        self.assertIsNone(src)
        self.assertEqual(errors, [])  # 404 = answered "not verified"
        # Sequential would be >= 0.8s; parallel is bounded by one call.
        self.assertLess(elapsed, 0.7)

    def test_slow_blockscout_does_not_delay_sourcify_hit(self):
        def fake(url, payload=None, timeout=15, **k):
            if "sourcify" in url:
                return {"sources": [{"name": "T.sol",
                                     "content": "contract T {}"}]}
            time.sleep(0.4)
            raise urllib.error.HTTPError(url, 403, "cf", None, None)
        with mock.patch.object(app, "http_json", fake):
            src, origin, errors = app.fetch_evm_source_status(
                "base", "0x" + "2" * 40)
        self.assertIn("contract T", src)
        self.assertEqual(origin, "Sourcify (verified source)")
        self.assertEqual(errors, [])  # sourcify hit: errors not reported

    def test_provider_failure_still_labelled(self):
        def fake(url, payload=None, timeout=15, **k):
            raise urllib.error.HTTPError(url, 403, "cf", None, None)
        with mock.patch.object(app, "http_json", fake):
            src, origin, errors = app.fetch_evm_source_status(
                "base", "0x" + "3" * 40)
        self.assertIsNone(src)
        self.assertIn("Sourcify HTTP 403", errors)
        self.assertIn("Blockscout HTTP 403", errors)


class ParallelEvmScan(unittest.TestCase):
    def test_unverified_proxy_scan_calls_overlap(self):
        # Minimal proxy on Base, implementation source on Sourcify:
        # the shape of the user's timed-out scan, with slow upstreams.
        impl = "5d" * 20
        clone = "0x363d3d373d3d3d363d73" + impl + \
            "5af43d82803e903d91602b57fd5bf3"

        def fake(url, payload=None, timeout=15, **k):
            time.sleep(0.25)
            if "sourcify" in url:
                if impl in url:
                    return {"sources": [{"name": "I.sol", "content":
                                         "contract I { function f() "
                                         "public {} }"}]}
                raise urllib.error.HTTPError(url, 404, "nf", None, None)
            if "blockscout" in url:
                raise urllib.error.HTTPError(url, 403, "cf", None, None)
            method = payload.get("method")
            if method == "eth_getCode":
                return {"result": clone}
            return {"result": "0x" + "0" * 64}
        t0 = time.monotonic()
        with mock.patch.object(app, "http_json", fake):
            r = app.scan_evm_address("base", "0x" + "4" * 40)
        elapsed = time.monotonic() - t0
        self.assertIn("minimal-proxy", ids(r))
        self.assertEqual(r["meta"]["proxy_implementation"], "0x" + impl)
        # 7 upstream calls at 0.25s: sequential >= 1.75s. Parallel
        # batches (source+code, proxy slots, impl source) ~= 0.75s.
        self.assertLess(elapsed, 1.4)


class PartialCache(unittest.TestCase):
    def test_partial_result_cached_briefly(self):
        app._scan_cache.clear()
        calls = []

        def fake(addr):
            calls.append(addr)
            return app.summarize(
                "solana",
                [app.finding("coverage-unverified", "x", "medium",
                             "high", "", "why", "fix")], {})
        addr = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"
        with mock.patch.object(app, "scan_solana_address", fake):
            app.handle_scan({"kind": "solana", "address": addr})
            app.handle_scan({"kind": "solana", "address": addr})
        # Retry after a timeout reads the finished partial result
        # instead of re-running every upstream call.
        self.assertEqual(len(calls), 1)
        # ...but only briefly: partial coverage must not go stale.
        key = next(iter(app._scan_cache))
        self.assertEqual(app._scan_cache[key][2], app._PARTIAL_CACHE_TTL)
        self.assertLess(app._PARTIAL_CACHE_TTL, app._CACHE_TTL)
        app._scan_cache.clear()


if __name__ == "__main__":
    unittest.main()


class HardDeadline(unittest.TestCase):
    """v1.6.2: first live scan after deploy took 87s against a 45s
    deadline. Socket timeouts bound each recv, not DNS/TLS/a
    trickling body, and _parallel joined workers unbounded, so
    sequential provider batches multiplied the overrun."""

    def test_parallel_join_bounded_by_deadline(self):
        app._deadline.at = time.monotonic() + 0.5
        try:
            t0 = time.monotonic()
            r = app._parallel([lambda: time.sleep(3) or "done"])
            elapsed = time.monotonic() - t0
        finally:
            app._deadline.at = None
        self.assertLess(elapsed, 1.5)
        self.assertIsInstance(r[0], TimeoutError)

    def test_handle_scan_hard_cap_unscored_partial(self):
        app._scan_cache.clear()
        calls = []

        def slow(addr):
            calls.append(addr)
            time.sleep(2)
            return app.summarize("solana", [], {})

        addr = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"
        with mock.patch.object(app, "SCAN_DEADLINE_SECONDS", 0.5), \
                mock.patch.object(app, "scan_solana_address", slow):
            t0 = time.monotonic()
            r = app.handle_scan({"kind": "solana", "address": addr})
            elapsed = time.monotonic() - t0
            self.assertLess(elapsed, 1.8)  # deadline + grace, not 2s+
            self.assertIsNone(r["score"])  # never a partial guess
            self.assertIn("scan-timeout", ids(r))
            self.assertIn("partial", r["meta"]["coverage"])
            # The abandoned worker still caches its finished result,
            # so the retry is instant instead of a second slow scan.
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                r2 = app.handle_scan({"kind": "solana", "address": addr})
                if r2["score"] is not None:
                    break
                time.sleep(0.1)
            self.assertEqual(r2["score"], 100)
            self.assertEqual(len(calls), 1)
        app._scan_cache.clear()

    def test_read_bounded_total_budget_not_per_chunk(self):
        class Trickle:
            fp = None

            def read1(self, n):
                time.sleep(0.2)  # each chunk beats a per-recv timeout
                return b"x" * 10

        app._deadline.at = None
        t0 = time.monotonic()
        with self.assertRaises(TimeoutError):
            app._read_bounded(Trickle(), timeout=0.45)
        self.assertLess(time.monotonic() - t0, 1.2)

    def test_no_retry_once_deadline_spent(self):
        calls = []

        def fail(req, timeout=None):
            calls.append(1)
            raise urllib.error.URLError("down")

        app._deadline.at = time.monotonic() + 0.2
        try:
            with mock.patch.object(app._OPENER, "open", fail):
                with self.assertRaises(urllib.error.URLError):
                    app.http_json("https://example.com/x", retries=5)
        finally:
            app._deadline.at = None
        self.assertEqual(len(calls), 1)
