import unittest
import app
import cli


def ids(r):
    return {(f["severity"], f["id"]) for f in r["findings"]}


class Audit5(unittest.TestCase):
    def test_internal_mint_not_critical(self):
        r = app.scan_solidity(
            "contract T{function mint(address to,uint a) internal"
            "{_mint(to,a);}}")
        self.assertNotIn(("critical", "unguarded-mint"), ids(r))

    def test_empty_mint_not_critical(self):
        r = app.scan_solidity(
            "contract T{function mint(address to,uint a) external "
            "override {}}")
        self.assertFalse([f for f in r["findings"]
                          if f["severity"] == "critical"])

    def test_early_return_guard(self):
        r = app.scan_solidity(
            "contract T{address owner;function mint(address to,uint a) "
            "external{if(msg.sender!=owner) return;_mint(to,a);}}")
        self.assertFalse([f for f in r["findings"]
                          if f["severity"] == "critical"])

    def test_free_mint_still_critical(self):
        r = app.scan_solidity(
            "contract T{function mint(address to,uint a) external"
            "{_mint(to,a);}}")
        self.assertTrue([f for f in r["findings"]
                         if f["severity"] == "critical"])

    def test_arbitrary_execute_critical(self):
        r = app.scan_solidity(
            "contract T{function execute(address t,bytes calldata d) "
            "external{(bool ok,)=t.call(d);require(ok);}}")
        self.assertIn(("critical", "deep-arbitrary-call"), ids(r))

    def test_guarded_execute_not_critical(self):
        r = app.scan_solidity(
            "contract T{function execute(address t,bytes calldata d) "
            "external onlyOwner{(bool ok,)=t.call(d);require(ok);}}")
        self.assertNotIn(("critical", "deep-arbitrary-call"), ids(r))

    def test_ton_unguarded_drain_critical(self):
        r = app.scan_ton_source(
            "() recv_internal(int my_balance,int msg_value,cell "
            "in_msg_full,slice in_msg_body) impure "
            "{ send_raw_message(in_msg_full,128); }")
        self.assertIn(("critical", "ton-source-drain-mode"), ids(r))

    def test_ton_guarded_drain_medium(self):
        r = app.scan_ton_source(
            "() recv_internal(int my_balance,int msg_value,cell "
            "in_msg_full,slice in_msg_body) impure { slice sender="
            "parse_std_addr(in_msg_full); throw_unless(401,"
            "equal_slices(sender,admin)); if(flags & 1){return ();} "
            "raw_reserve(100,0); send_raw_message(in_msg_full,128); }")
        self.assertNotIn(("critical", "ton-source-drain-mode"), ids(r))

    def test_cli_escape_sanitized(self):
        out = cli.format_human({
            "kind": "solidity", "score": 50, "grade": "D",
            "meta": {}, "disclaimer": "x",
            "findings": [{"severity": "high", "title": "t\x1b[31m",
                          "evidence": "e\x1b]8;;http://x\x07",
                          "why": "w", "fix": "f", "line": 1,
                          "confidence": "high"}]})
        self.assertNotIn("\x1b", out)


if __name__ == "__main__":
    unittest.main()
