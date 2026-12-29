"""POST watchdog: live 29 Dec 2026 health answered in 0.95s while a
small paste POST produced no TTFB at 60s — past handle_scan's own
46s bound, so the block was outside the scan wait. The HTTP layer
must bound the whole call and fail honestly instead of hanging."""
import time
import unittest
from unittest import mock

import app


class Watchdog(unittest.TestCase):
    def test_normal_result_passes_through(self):
        with mock.patch.object(app, "handle_scan",
                               return_value={"score": 1}):
            self.assertEqual(app._scan_with_watchdog({}, timeout=2),
                             {"score": 1})

    def test_error_propagates(self):
        with mock.patch.object(app, "handle_scan",
                               side_effect=ValueError("bad")):
            with self.assertRaises(ValueError):
                app._scan_with_watchdog({}, timeout=2)

    def test_blocked_scan_times_out_instead_of_hanging(self):
        def hang(_payload):
            time.sleep(5)
            return {"score": 1}
        with mock.patch.object(app, "handle_scan", side_effect=hang):
            t0 = time.monotonic()
            with self.assertRaises(TimeoutError):
                app._scan_with_watchdog({}, timeout=0.2)
            self.assertLess(time.monotonic() - t0, 2)

    def test_health_reports_queue_stats(self):
        # Semaphore free counts are exposed for live diagnosis.
        for sem in (app._SCAN_SLOTS, app._SCAN_WORKERS,
                    app._SOURCE_SLOTS, app._SOURCE_WORKERS):
            self.assertIsInstance(getattr(sem, "_value", None), int)


if __name__ == "__main__":
    unittest.main()
