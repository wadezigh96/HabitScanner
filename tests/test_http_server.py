"""Regression tests for the HTTP connection layer (v1.7.2, 2026-12-29).

Live evidence: v1.7.1 (separate pasted-source pool) still saw a
small paste scan time out client-side at 100.5s with no response
while an address scan finished in 55.3s. The scan pools were not
the queue any more — the stdlib HTTP defaults were:
request_queue_size=5 (new connections sit in the TCP accept
backlog behind SYN retransmits once a few handlers are busy;
measured locally 50 slow connections opened in 6.18s against the
default backlog vs 0.01s against 128) and unbounded handler
threads for hanging/slow connections on the single instance.

Fix: HabitHTTPServer with backlog 128, bounded handler threads
with fast-fail 503, daemon threads on the class, explicit
Connection: close, bounded/flushed response writes, and quiet
broken-pipe handling. Health and paste scans must be accepted
and answered while slow connections/scans are in flight; genuine
connection saturation refuses immediately, never queues silently.
"""
import json
import socket
import threading
import time
import unittest
import urllib.error
import urllib.request
from unittest import mock

import app

RUST = "pub fn mint(ctx: Context<Mint>) -> Result<()> { Ok(()) }"


class HttpServerLayer(unittest.TestCase):
    def setUp(self):
        self.server = app.HabitHTTPServer(("127.0.0.1", 0), app.Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(
            target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.socks = []

    def tearDown(self):
        for s in self.socks:
            try:
                s.close()
            except OSError:
                pass
        self.server.shutdown()
        self.server.server_close()

    def slow_conn(self):
        s = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        s.sendall(b"POST /api/scan HTTP/1.1\r\nHost: x\r\n"
                  b"Content-Type: application/json\r\n"
                  b"Content-Length: 100\r\n\r\n{")
        self.socks.append(s)
        return s

    def get_health(self, timeout=10):
        t0 = time.monotonic()
        with urllib.request.urlopen(
                f"http://127.0.0.1:{self.port}/api/health",
                timeout=timeout) as r:
            body = json.loads(r.read())
            return time.monotonic() - t0, r.status, r.headers, body

    def post_paste(self, timeout=10):
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}/api/scan",
            data=json.dumps({"kind": "rust", "source": RUST}).encode(),
            headers={"Content-Type": "application/json"})
        t0 = time.monotonic()
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = json.loads(r.read())
            return time.monotonic() - t0, r.status, r.headers, body

    def test_backlog_and_daemon_defaults(self):
        self.assertGreaterEqual(
            app.HabitHTTPServer.request_queue_size, 128)
        self.assertTrue(app.HabitHTTPServer.daemon_threads)
        self.assertFalse(app.HabitHTTPServer.block_on_close)

    def test_health_and_paste_during_many_slow_connections(self):
        # 30 hanging partial-body connections must not queue a new
        # health/paste connection in the accept backlog.
        for _ in range(30):
            self.slow_conn()
        dt, status, headers, body = self.get_health()
        self.assertEqual(status, 200)
        self.assertTrue(body["ok"])
        self.assertLess(dt, 5)
        self.assertEqual(headers.get("Connection"), "close")
        with mock.patch.object(app, "_RATE_PER_MIN", 100000):
            dt, status, _h, body = self.post_paste()
        self.assertEqual(status, 200)
        self.assertIsNotNone(body["score"])
        self.assertLess(dt, 5)

    def test_connection_cap_fast_fails_not_queues(self):
        # Cap of 2 handler threads, both held by slow connections:
        # the next connection gets an immediate honest 503, not a
        # silent backlog wait; after they close, health works again.
        self.server._conn_slots = threading.BoundedSemaphore(2)
        self.slow_conn()
        self.slow_conn()
        time.sleep(0.3)  # both handlers parked in body read
        t0 = time.monotonic()
        with self.assertRaises(urllib.error.HTTPError) as cm:
            self.get_health(timeout=10)
        self.assertEqual(cm.exception.code, 503)
        self.assertLess(time.monotonic() - t0, 5)
        for s in self.socks:
            s.close()
        self.socks.clear()
        deadline = time.monotonic() + 10
        while True:
            try:
                _dt, status, _h, _b = self.get_health(timeout=5)
                break
            except urllib.error.HTTPError:
                if time.monotonic() > deadline:
                    raise
                time.sleep(0.1)
        self.assertEqual(status, 200)

    def test_paste_during_slow_address_scans(self):
        # Slow address scans in flight (network-wait stragglers)
        # must not delay acceptance/answer of a paste scan or health.
        started = threading.Event()

        def slow(addr):
            started.set()
            time.sleep(5)
            return app.summarize("solana", [], {})

        addrs = [app.b58encode(bytes([i + 1]) * 32) for i in range(6)]

        def post_addr(a):
            req = urllib.request.Request(
                f"http://127.0.0.1:{self.port}/api/scan",
                data=json.dumps(
                    {"kind": "solana", "address": a}).encode(),
                headers={"Content-Type": "application/json"})
            try:
                urllib.request.urlopen(req, timeout=15).read()
            except Exception:
                pass

        with mock.patch.object(app, "_RATE_PER_MIN", 100000), \
                mock.patch.object(app, "scan_solana_address", slow), \
                mock.patch.object(app, "SCAN_DEADLINE_SECONDS", 1.0):
            app._scan_cache.clear()
            threads = [threading.Thread(target=post_addr, args=(a,),
                                         daemon=True) for a in addrs]
            for t in threads:
                t.start()
            self.assertTrue(started.wait(timeout=5))
            dt, status, _h, body = self.post_paste()
            self.assertEqual(status, 200)
            self.assertIsNotNone(body["score"])
            self.assertLess(dt, 5)
            dt, status, _h, _b = self.get_health()
            self.assertEqual(status, 200)
            self.assertLess(dt, 5)
            for t in threads:
                t.join(timeout=15)
        app._scan_cache.clear()


if __name__ == "__main__":
    unittest.main()
