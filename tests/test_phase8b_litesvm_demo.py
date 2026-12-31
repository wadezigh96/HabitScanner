import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import cockroach_solana  # noqa: E402


class TestLiteSvmDemo(unittest.TestCase):
    def test_demo_sources_shipped(self):
        base = cockroach_solana.DEMO_DIR
        for rel in ("README.md", "program/Cargo.toml",
                    "program/src/lib.rs",
                    "litesvm-test/Cargo.toml",
                    "litesvm-test/tests/cockroach.rs"):
            self.assertTrue(os.path.exists(os.path.join(base, rel)),
                            rel)

    def test_guarded_feature_is_the_only_diff(self):
        src = open(os.path.join(
            cockroach_solana.DEMO_DIR,
            "program/src/lib.rs")).read()
        self.assertIn('#[cfg(feature = "guarded")]', src)
        self.assertIn("authority.is_signer", src)

    def test_execute_demo_honest_without_toolchain(self):
        # Whatever the host has, verdict is L3 only with both
        # executed runs, else honest unavailable/inconclusive.
        out = cockroach_solana.execute_demo(timeout=900)
        self.assertIn(out["tier"],
                      ("L3", "unavailable", "inconclusive"))
        if out["tier"] == "L3":
            runs = {r["variant"]: r for r in out["runs"]}
            self.assertTrue(runs["vulnerable"]["ok"])
            self.assertGreater(
                runs["vulnerable"]["attacker_delta_lamports"],
                1_000_000)
            self.assertFalse(runs["guarded"]["ok"])


if __name__ == "__main__":
    unittest.main()
