import os, sys, time, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import app, deep_audit

P = "pragma solidity 0.8.24;\n"


def ids(r):
    return {f["id"] for f in r["findings"]}


class DeepAudit(unittest.TestCase):
    def test_unguarded_vs_guarded_mint(self):
        vuln = P + """contract T { uint256 public totalSupply;
          function mint(uint256 a) external { totalSupply += a; } }"""
        self.assertIn("deep-unguarded-mint", ids(app.scan_solidity(vuln)))
        safe = P + """contract T { address public owner;
          uint256 public totalSupply; uint256 public constant MAX_SUPPLY = 100;
          modifier onlyOwner() { require(msg.sender == owner); _; }
          function mint(uint256 a) external onlyOwner {
            require(totalSupply + a <= MAX_SUPPLY, "cap");
            totalSupply += a; } }"""
        got = ids(app.scan_solidity(safe))
        self.assertNotIn("deep-unguarded-mint", got)
        self.assertNotIn("deep-uncapped-mint", got)

    def test_custom_modifier_guard_recognised(self):
        src = P + """contract T { address public admin; uint256 public fee;
          modifier onlyAdmin() { if (msg.sender != admin) revert(); _; }
          function setFee(uint256 f) external onlyAdmin { fee = f; } }"""
        self.assertNotIn("deep-unguarded-sensitive-write",
                         ids(app.scan_solidity(src)))

    def test_paired_setter_asymmetry(self):
        src = P + """contract T { address public owner; uint256 public fee;
          modifier onlyOwner() { require(msg.sender == owner); _; }
          function setFee(uint256 f) external onlyOwner { fee = f; }
          function setFeeFast(uint256 f) external { fee = f; } }"""
        self.assertIn("deep-paired-setter-unguarded",
                      ids(app.scan_solidity(src)))

    def test_cei_vs_effects_first_and_guard(self):
        vuln = P + """contract T { mapping(address=>uint256) public balances;
          function withdraw() external {
            (bool ok,) = msg.sender.call{value: balances[msg.sender]}("");
            require(ok); balances[msg.sender] = 0; } }"""
        self.assertIn("deep-reentrancy-cei", ids(app.scan_solidity(vuln)))
        safe = P + """contract T { mapping(address=>uint256) public balances;
          function withdraw() external nonReentrant {
            uint256 a = balances[msg.sender]; balances[msg.sender] = 0;
            (bool ok,) = msg.sender.call{value: a}(""); require(ok); } }"""
        self.assertNotIn("deep-reentrancy-cei", ids(app.scan_solidity(safe)))

    def test_initialize_recallable_vs_initializer(self):
        vuln = P + """contract T { address public owner;
          function initialize(address o) external { owner = o; } }"""
        self.assertIn("deep-unprotected-initialize",
                      ids(app.scan_solidity(vuln)))
        safe = P + """contract T { address public owner;
          function initialize(address o) external initializer { owner = o; } }"""
        self.assertNotIn("deep-unprotected-initialize",
                         ids(app.scan_solidity(safe)))

    def test_oracle_and_signature_per_function(self):
        src = P + """contract T {
          function price() external returns (int256) {
            (, int256 p,,,) = feed.latestRoundData(); return p; }
          function claim(bytes memory sig) external {
            address s = ecrecover(hash, 27, r, s2); } }"""
        got = ids(app.scan_solidity(src))
        self.assertIn("deep-oracle-staleness", got)
        self.assertIn("deep-signature-replay", got)

    def test_unguarded_withdraw_and_upgrade(self):
        src = P + """contract T {
          function sweep(address to) external {
            (bool ok,) = to.call{value: address(this).balance}("");
            require(ok); }
          function _authorizeUpgrade(address) internal override {} }"""
        got = ids(app.scan_solidity(src))
        self.assertIn("deep-unguarded-withdraw", got)
        self.assertIn("deep-unguarded-upgrade", got)

    def test_meta_and_dedupe(self):
        src = P + """contract T { uint256 public totalSupply;
          function mint(uint256 a) external { totalSupply += a; } }"""
        r = app.scan_solidity(src)
        self.assertEqual(r["meta"]["deep_audit"]["functions_analyzed"], 1)
        # one bug, counted once: regex unguarded-mint deduped away
        self.assertNotIn("unguarded-mint", ids(r))
        self.assertEqual(
            sum(1 for f in r["findings"]
                if f["id"] == "deep-unguarded-mint"), 1)
        for f in r["findings"]:
            self.assertNotIn("_end", f)

    def test_parser_ignores_comments_and_strings(self):
        src = P + """contract T {
          // function mint() external { totalSupply = 1; }
          string public note;
          function f() external { note = "function initialize() {}"; } }"""
        got = ids(app.scan_solidity(src))
        self.assertNotIn("deep-unguarded-mint", got)
        self.assertNotIn("deep-unprotected-initialize", got)

    def test_weth_style_backed_mint_not_flagged(self):
        src = P + """contract WETH {
          function deposit() public payable { _mint(msg.sender, msg.value); }
          function withdrawTo(address account, uint256 amount) public {
            _burn(msg.sender, amount);
            (bool ok,) = account.call{value: amount}(""); require(ok); }
          function initialize(address g) external { _initialize(g); }
          function _initialize(address g) internal {
            require(!_initialized, "done"); _initialized = true; }
          bool private _initialized; }"""
        got = ids(app.scan_solidity(src))
        self.assertNotIn("deep-unguarded-mint", got)
        self.assertNotIn("deep-unguarded-withdraw", got)
        self.assertNotIn("deep-unprotected-initialize", got)

    def test_guarded_function_suppresses_regex_setter(self):
        src = P + """contract T { address public owner;
          modifier onlyOwner() { require(msg.sender == owner); _; }
          function configureMinter(address m, uint256 a)
              external onlyOwner { } }"""
        self.assertNotIn("unguarded-setter", ids(app.scan_solidity(src)))

    def test_qualified_base_initialize_guard(self):
        src = P + """contract Base { address public gateway;
            function _initialize(address g) internal {
              require(gateway == address(0), "ALREADY_INIT");
              gateway = g; } }
          contract Token is Base {
            function initialize(address g) external {
              Base._initialize(g); } }"""
        self.assertNotIn("deep-unprotected-initialize",
                         ids(app.scan_solidity(src)))

    def test_large_source_performance(self):
        src = P + "contract T { uint256 public fee;\n" + \
            "function f() external { fee = 1; }\n" * 8000 + "}\n"
        t0 = time.process_time()  # CPU time: wall clock flakes under CI load
        findings, meta = deep_audit.deep_audit(src)
        self.assertLess(time.process_time() - t0, 10)
        self.assertEqual(meta["functions_analyzed"], 8000)


if __name__ == "__main__":
    unittest.main()
