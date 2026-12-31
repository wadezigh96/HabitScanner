"""Phase-1 fixes from the 2026-12-31 gap audit: fake guards must
flag, reversed-operand revert guards must not, permit spender must
be bound into the signed hash, noise rules downgraded, and the
seeded FP/FN benchmark must stay clean on its seed set."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "benchmark"))
import app  # noqa: E402
import benchmark  # noqa: E402

HEAD = "pragma solidity 0.8.24;\n"


def severities(src):
    return {f["id"]: f["severity"]
            for f in app.scan_solidity(src)["findings"]}


def has_critical_or_high(src):
    return any(s in ("critical", "high")
               for s in severities(src).values())


class FakeGuard(unittest.TestCase):
    def test_fake_guard_upgrade_flags(self):
        src = HEAD + """contract P { address public owner;
          address public implementation;
          function upgradeTo(address impl) external {
            bool isOwner = msg.sender == owner;
            implementation = impl;
          } }"""
        self.assertTrue(has_critical_or_high(src))

    def test_fake_guard_mint_flags(self):
        src = HEAD + """contract T { address public owner;
          uint256 public totalSupply;
          function mint(address to, uint256 amt) external {
            bool ok = msg.sender == owner;
            totalSupply += amt;
          } }"""
        self.assertTrue(has_critical_or_high(src))

    def test_fake_guard_setfee_flags(self):
        src = HEAD + """contract F { address public owner;
          uint256 public fee;
          function setFee(uint256 f) external {
            bool isAdmin = msg.sender == owner;
            fee = f;
          } }"""
        self.assertTrue(has_critical_or_high(src))

    def test_fake_guard_predicate_call_flags(self):
        src = HEAD + """contract F { address public owner;
          uint256 public fee;
          function isOwner(address a) public view returns (bool) {
            return a == owner;
          }
          function setFee(uint256 f) external {
            bool ok = isOwner(msg.sender);
            fee = f;
          } }"""
        self.assertTrue(has_critical_or_high(src))


    def test_enforce_after_external_call_flags(self):
        src = HEAD + """contract F { address public owner;
          uint256 public fee;
          function setFee(uint256 f, address target) external {
            bool ok = msg.sender == owner;
            fee = f;
            target.call("");
            require(ok, "not owner");
          } }"""
        self.assertTrue(has_critical_or_high(src))


class RealGuardsStayClean(unittest.TestCase):
    def test_reversed_revert_guard(self):
        src = HEAD + """contract F { address public owner;
          uint256 public fee;
          function setFee(uint256 f) external {
            if (owner != msg.sender) revert();
            fee = f;
          } }"""
        self.assertFalse(has_critical_or_high(src))

    def test_revert_guard(self):
        src = HEAD + """contract F { address public owner;
          uint256 public fee;
          function setFee(uint256 f) external {
            if (msg.sender != owner) revert();
            fee = f;
          } }"""
        self.assertFalse(has_critical_or_high(src))

    def test_bool_then_require(self):
        src = HEAD + """contract F { address public owner;
          uint256 public fee;
          function setFee(uint256 f) external {
            bool isOwner = msg.sender == owner;
            require(isOwner, "not owner");
            fee = f;
          } }"""
        self.assertFalse(has_critical_or_high(src))

    def test_reversed_require(self):
        src = HEAD + """contract F { address public owner;
          uint256 public fee;
          function setFee(uint256 f) external {
            require(owner == msg.sender, "not owner");
            fee = f;
          } }"""
        self.assertFalse(has_critical_or_high(src))


class PermitSpenderBinding(unittest.TestCase):
    TEMPLATE = HEAD + """contract T {
      mapping(address => uint256) public nonces;
      mapping(address => mapping(address => uint256)) public allowance;
      bytes32 public DOMAIN_SEPARATOR;
      function permit(address owner, address spender, uint256 value,
                      uint256 deadline, uint8 v, bytes32 r, bytes32 s)
          external {
        require(block.timestamp <= deadline, "expired");
        bytes32 hash = keccak256(abi.encode(%s));
        address signer = ecrecover(hash, v, r, s);
        require(signer == owner && signer != address(0), "bad sig");
        allowance[owner][spender] = value;
      } }"""

    def test_spender_not_bound_flags(self):
        src = self.TEMPLATE % "owner, value, nonces[owner]++, deadline"
        self.assertIn("deep-permit-spender-not-bound", severities(src))

    def test_spender_bound_clean(self):
        src = self.TEMPLATE % ("DOMAIN_SEPARATOR, owner, spender, value, "
                               "nonces[owner]++, deadline")
        self.assertNotIn("deep-permit-spender-not-bound", severities(src))


class NoiseDiet(unittest.TestCase):
    def test_caret_08_pragma_is_info(self):
        src = "pragma solidity ^0.8.20;\ncontract X { uint256 public x; }"
        self.assertEqual(severities(src).get("floating-pragma"), "info")

    def test_wide_float_pragma_still_low(self):
        src = "pragma solidity >=0.6.0;\ncontract X { uint256 public x; }"
        self.assertEqual(severities(src).get("floating-pragma"), "low")

    def test_mint_to_param_no_zero_check_noise(self):
        src = HEAD + """contract T { address public owner;
          uint256 public totalSupply;
          modifier onlyOwner() { require(msg.sender == owner); _; }
          function mint(address to, uint256 amt) external onlyOwner {
            totalSupply += amt;
          } }"""
        self.assertNotIn("missing-zero-check", severities(src))

    def test_uncapped_mint_is_low(self):
        src = HEAD + """contract T { address public owner;
          uint256 public totalSupply;
          modifier onlyOwner() { require(msg.sender == owner); _; }
          function mint(address to, uint256 amt) external onlyOwner {
            totalSupply += amt;
          } }"""
        for fid, sev in severities(src).items():
            if "uncapped" in fid:
                self.assertEqual(sev, "low", fid)


class BenchmarkSeed(unittest.TestCase):
    def test_seed_set_clean(self):
        out = benchmark.run()
        self.assertEqual(out["total"]["FN"], 0, out["samples"])
        self.assertEqual(out["total"]["FP"], 0, out["samples"])


if __name__ == "__main__":
    unittest.main()
