"""Regression tests for the scan-queue clog fix (v1.7.1, 2026-12-29).

Live evidence: health answered in 1.2s while scans timed out
client-side at 100-150s repeatedly and one small scan took 35s in
the queue. Cause: the concurrency slot was held by the WORKER until
the upstream finished, long past the response deadline, so abandoned
workers clogged every slot and new scans (including local
pasted-source scans) were refused or waited behind them.

Fix: response slots are released by the caller when its response
returns (deadline at the latest); a separate bounded worker cap
limits total live threads including stragglers; pasted-source scans
have their own pools; genuine saturation still refuses honestly
(ScanBusyError -> 503); in-flight dedupe is unchanged.
"""
import threading
import time
import unittest
from unittest import mock

import app

ADDR = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"
ADDR2 = "11111111111111111111111111111111"
SOL = "contract T { function f() public {} }"


def wait_free(sem, capacity=1, timeout=10):
    # All permits back = every worker truly finished (a single free
    # permit in a cap-4 pool proves nothing about stragglers).
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        got = 0
        while got < capacity and sem.acquire(blocking=False):
            got += 1
        for _ in range(got):
            sem.release()
        if got == capacity:
            return True
        time.sleep(0.05)
    return False


class QueueFixes(unittest.TestCase):
    def setUp(self):
        app._scan_cache.clear()

    def tearDown(self):
        app._scan_cache.clear()

    def test_response_slot_released_at_deadline(self):
        # One response slot: first scan times out at the deadline
        # while its worker keeps sleeping upstream; a second scan
        # must start immediately, not wait for the straggler.
        slots = threading.BoundedSemaphore(1)
        workers = threading.BoundedSemaphore(4)
        started = threading.Event()

        def fake(addr):
            if addr == ADDR:
                started.set()
                time.sleep(3)
            return app.summarize("solana", [], {})

        with mock.patch.object(app, "_SCAN_SLOTS", slots), \
                mock.patch.object(app, "_SCAN_WORKERS", workers), \
                mock.patch.object(app, "SCAN_DEADLINE_SECONDS", 0.2), \
                mock.patch.object(app, "scan_solana_address", fake):
            r = app.handle_scan({"kind": "solana", "address": ADDR})
            self.assertIsNone(r["score"])  # deadline partial
            self.assertTrue(started.is_set())
            t0 = time.monotonic()
            r2 = app.handle_scan({"kind": "solana", "address": ADDR2})
            self.assertLess(time.monotonic() - t0, 2.0)
            self.assertEqual(r2["score"], 100)
            self.assertTrue(wait_free(workers, 4))  # straggler ends

    def test_source_scan_not_blocked_by_address_clog(self):
        slots = threading.BoundedSemaphore(1)
        workers = threading.BoundedSemaphore(4)
        started = threading.Event()

        def slow(addr):
            started.set()
            time.sleep(3)
            return app.summarize("solana", [], {})

        with mock.patch.object(app, "_SCAN_SLOTS", slots), \
                mock.patch.object(app, "_SCAN_WORKERS", workers), \
                mock.patch.object(app, "SCAN_DEADLINE_SECONDS", 0.2), \
                mock.patch.object(app, "scan_solana_address", slow):
            r = app.handle_scan({"kind": "solana", "address": ADDR})
            self.assertIsNone(r["score"])
            self.assertTrue(started.is_set())
            # Address response slot is free again, but even while the
            # straggler lives a pasted-source scan runs at once.
            t0 = time.monotonic()
            rs = app.handle_scan({"kind": "solidity", "source": SOL})
            self.assertLess(time.monotonic() - t0, 2.0)
            self.assertIsNotNone(rs["score"])
            self.assertTrue(wait_free(workers, 4))

    def test_straggler_cap_bounds_threads_honest_busy(self):
        # Response slots are plentiful but the worker cap is 1: once
        # one straggler lives past its deadline, the next distinct
        # scan is refused honestly instead of spawning unbounded
        # threads; source scans still run on their own pool.
        slots = threading.BoundedSemaphore(4)
        workers = threading.BoundedSemaphore(1)

        def slow(addr):
            time.sleep(3)
            return app.summarize("solana", [], {})

        with mock.patch.object(app, "_SCAN_SLOTS", slots), \
                mock.patch.object(app, "_SCAN_WORKERS", workers), \
                mock.patch.object(app, "SCAN_DEADLINE_SECONDS", 0.2), \
                mock.patch.object(app, "scan_solana_address", slow):
            r = app.handle_scan({"kind": "solana", "address": ADDR})
            self.assertIsNone(r["score"])
            with self.assertRaises(app.ScanBusyError):
                app.handle_scan({"kind": "solana", "address": ADDR2})
            rs = app.handle_scan({"kind": "solidity", "source": SOL})
            self.assertIsNotNone(rs["score"])
            self.assertTrue(wait_free(workers))
            # After the straggler finishes, scans run again.
            r3 = app.handle_scan({"kind": "solana", "address": ADDR2})
            self.assertIsNone(r3["score"])  # slow again, but accepted
            self.assertTrue(wait_free(workers))

    def test_source_saturation_busy_but_address_runs(self):
        src_slots = threading.BoundedSemaphore(1)
        self.assertTrue(src_slots.acquire(blocking=False))
        try:
            with mock.patch.object(app, "_SOURCE_SLOTS", src_slots), \
                    mock.patch.object(
                        app, "scan_solana_address",
                        lambda a: app.summarize("solana", [], {})):
                with self.assertRaises(app.ScanBusyError):
                    app.handle_scan({"kind": "solidity", "source": SOL})
                r = app.handle_scan({"kind": "solana", "address": ADDR})
                self.assertEqual(r["score"], 100)
        finally:
            src_slots.release()

    def test_inflight_dedupe_still_single_worker(self):
        calls = []
        started = threading.Event()
        release = threading.Event()

        def slow(addr):
            calls.append(addr)
            started.set()
            release.wait(timeout=10)
            return app.summarize("solana", [], {})

        results = {}

        def run(name):
            results[name] = app.handle_scan(
                {"kind": "solana", "address": ADDR})

        with mock.patch.object(app, "scan_solana_address", slow):
            t1 = threading.Thread(target=run, args=("a",))
            t1.start()
            self.assertTrue(started.wait(timeout=5))
            t2 = threading.Thread(target=run, args=("b",))
            t2.start()
            time.sleep(0.3)
            release.set()
            t1.join(timeout=10)
            t2.join(timeout=10)
        self.assertEqual(len(calls), 1)  # one upstream fan-out
        self.assertEqual(results["a"]["score"], 100)
        self.assertEqual(results["b"]["score"], 100)


if __name__ == "__main__":
    unittest.main()
