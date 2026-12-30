"""Hermes-style agent logic in the cockroach + proven FP fixes.

Embedded logic only (persistent attack memory, multi-step chain
planning, fallback entrypoints) -- Hermes itself is not installed
and must never be claimed as used. Local simulation only.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import app  # noqa: E402
import cockroach_agent as cr  # noqa: E402
import deep_audit  # noqa: E402

S = ("pragma solidity 0.8.24;\ncontract C{address public owner;"
     "uint public total;mapping(address=>uint) public bal;\n")
GUARD = 'modifier onlyOwner(){require(msg.sender==owner);_;} '


def probe(src, findings=True):
    r = app.scan_solidity(src)
    return r, cr.probe_source(src, r["findings"] if findings else [])


class ChainPlanning(unittest.TestCase):
    def test_initialize_then_guarded_mint_chain(self):
        src = (S + GUARD +
               'function initialize(address o) external {owner=o;} '
               'function mint(address to,uint a) external onlyOwner '
               '{total+=a;bal[to]+=a;} }')
        _r, out = probe(src)
        chains = [x for x in out["results"] if x.get("chain")]
        self.assertEqual(len(chains), 1)
        self.assertEqual(chains[0]["verdict"], "confirmed")
        self.assertEqual(chains[0]["chain"],
                         ["acquire owner", "mint()"])
        self.assertIn("owner",
                      out["memory"]["capabilities_acquirable"])
        self.assertTrue(out["memory"]["guards_seen"])
        self.assertFalse(out["live_attack"])

    def test_flag_guarded_initialize_no_chain(self):
        src = (S + GUARD +
               'bool init; function initialize(address o) external '
               '{require(!init);init=true;owner=o;} '
               'function mint(address to,uint a) external onlyOwner '
               '{total+=a;} }')
        _r, out = probe(src)
        self.assertEqual(out["summary"]["confirmed"], 0)
        self.assertEqual(out["memory"]["chains"], [])
        self.assertEqual(out["memory"]["capabilities_acquirable"],
                         {})

    def test_role_grant_then_minter_mint_chain(self):
        src = (S + 'mapping(address=>bool) public minters; '
               'modifier onlyMinters(){require(minters[msg.sender]);_;} '
               'function grantMinter(address u) external '
               '{minters[u]=true;} '
               'function mint(address to,uint a) external onlyMinters '
               '{total+=a;} }')
        _r, out = probe(src)
        self.assertIn("acquire role -> mint()",
                      out["memory"]["chains"])

    def test_free_mint_then_own_balance_withdraw_chain(self):
        src = (S + 'function mint(address to,uint a) external '
               '{total+=a;bal[to]+=a;} '
               'function withdraw() external {uint a=bal[msg.sender];'
               'bal[msg.sender]=0;'
               'payable(msg.sender).transfer(a);} }')
        _r, out = probe(src)
        self.assertIn("free mint -> withdraw()",
                      out["memory"]["chains"])
        chain = [x for x in out["results"] if x.get("chain")][0]
        self.assertEqual(chain["verdict"], "confirmed")
        self.assertGreaterEqual(len(chain["steps"]), 3)


class FallbackPaths(unittest.TestCase):
    def test_blocked_mint_falls_back_to_open_mint_to(self):
        src = (S + GUARD +
               'function mint(address to,uint a) external onlyOwner '
               '{total+=a;} '
               'function mintTo(address to,uint a) external '
               '{total+=a;bal[to]+=a;} }')
        _r, out = probe(src, findings=False)
        fb = [x for x in out["results"] if x.get("fallback_of")]
        self.assertEqual(len(fb), 1)
        self.assertEqual(fb[0]["target_function"], "mintTo")
        self.assertEqual(fb[0]["verdict"], "confirmed")
        self.assertTrue(out["memory"]["fallbacks_tried"])

    def test_blocked_alternate_recorded_not_emitted(self):
        src = (S + GUARD +
               'function mint(address to,uint a) external onlyOwner '
               '{total+=a;} '
               'function mintTo(address to,uint a) external onlyOwner '
               '{total+=a;} }')
        _r, out = probe(src, findings=False)
        self.assertEqual([x for x in out["results"]
                          if x.get("fallback_of")], [])
        self.assertEqual(out["summary"]["confirmed"], 0)
        self.assertTrue(any("blocked" in t for t in
                            out["memory"]["fallbacks_tried"]))


class ProvenFalsePositives(unittest.TestCase):
    def test_contains_guard_no_timelock_bypass(self):
        # Example 0xD11c... implementation shape: onlyMinters via
        # EnumerableSet.contains + a timelock elsewhere.
        src = ("pragma solidity 0.8.24;\ncontract C{"
               "uint public totalSupply; address public timelock; "
               "EnumerableSet.AddressSet private _minters; "
               "modifier onlyMinters(){"
               "if(!_minters.contains(msg.sender)) revert NotMinter();"
               "_;} "
               "modifier onlyOwner(){require(msg.sender==timelock);_;} "
               "function setTimelock(address t) external onlyOwner "
               "{timelock=t;} "
               "function mintTo(address to,uint a) external "
               "onlyMinters {totalSupply+=a;} "
               "function burn(uint a) external onlyMinters "
               "{totalSupply-=a;} }")
        r, out = probe(src)
        ids = {f["id"] for f in r["findings"]}
        self.assertNotIn("deep-timelock-bypass", ids)
        self.assertEqual(out["summary"]["confirmed"], 0)

    def test_contains_on_caller_supplied_set_binds_nobody(self):
        self.assertFalse(deep_audit._sender_check(
            "if(!allowed.contains(msg.sender)) revert();",
            params=("allowed",), state_vars={"owner"}))
        self.assertTrue(deep_audit._sender_check(
            "if(!_minters.contains(msg.sender)) revert();",
            params=(), state_vars={"_minters"}))

    def test_permit_signer_inequality_revert_bound(self):
        src = (S + 'function permit(address owner,address spender,'
               'uint256 value,uint256 deadline,uint8 v,bytes32 r,'
               'bytes32 s) public {'
               'if(block.timestamp>deadline) revert Expired();'
               'bytes32 h=keccak256(abi.encode(owner,spender,value,'
               '_useNonce(owner),deadline));'
               'address signer=ECDSA.recover(h,v,r,s);'
               'if(signer!=owner) revert InvalidSigner(signer,owner);'
               'bal[spender]+=value;} }')
        r, _out = probe(src)
        self.assertNotIn("deep-signature-signer-bypass",
                         {f["id"] for f in r["findings"]})

    def test_signer_only_nonzero_still_flagged(self):
        src = (S + 'function claim(bytes32 h,uint8 v,bytes32 r,'
               'bytes32 s) external {'
               'address signer=ECDSA.recover(h,v,r,s);'
               'if(signer!=address(0)) bal[msg.sender]+=1;} }')
        r, _out = probe(src)
        self.assertIn("deep-signature-signer-bypass",
                      {f["id"] for f in r["findings"]})

    def test_internal_send_value_helper_not_high(self):
        src = ("pragma solidity 0.8.24;\nlibrary Address{"
               "function sendValue(address payable recipient,"
               "uint256 amount) internal {"
               "if(address(this).balance<amount) revert Low();"
               "(bool success,)=recipient.call{value:amount}(\"\");"
               "if(!success) revert Failed();}}")
        r = app.scan_solidity(src)
        sev = {f["id"]: f["severity"] for f in r["findings"]}
        self.assertNotEqual(sev.get("reentrancy-risk"), "high")

    def test_public_write_after_call_still_high(self):
        src = (S + 'function withdraw() external {'
               'uint a=bal[msg.sender];'
               '(bool ok,)=msg.sender.call{value:a}("");'
               'require(ok);bal[msg.sender]=0;} }')
        r = app.scan_solidity(src)
        sev = {f["id"]: f["severity"] for f in r["findings"]}
        self.assertTrue(sev.get("reentrancy-risk") == "high"
                        or sev.get("deep-reentrancy-cei") == "high",
                        sev)


class ExampleRegressions(unittest.TestCase):
    """Remaining confirmed verdicts on the 0xD11c... example were
    each verified against its source and proven false."""

    def test_constructor_is_not_acquirable_owner(self):
        src = (S + GUARD +
               'constructor(address o){owner=o;} '
               'function setTimelock(address t) external onlyOwner '
               '{total=1;} }')
        _r, out = probe(src)
        self.assertEqual(out["memory"]["chains"], [])
        self.assertNotIn("owner",
                         out["memory"]["capabilities_acquirable"])

    def test_spend_allowance_spender_alias_blocked(self):
        src = (S + 'mapping(address=>mapping(address=>uint)) '
               'public allowance; '
               'function transferFrom(address from,address to,'
               'uint256 value) public returns(bool){'
               'address spender=_msgSender();'
               '_spendAllowance(from,spender,value);'
               'bal[from]-=value;bal[to]+=value;return true;} '
               'function _spendAllowance(address owner,address spender,'
               'uint256 value) internal {'
               'uint256 cur=allowance[owner][spender];'
               'require(cur>=value);'
               'allowance[owner][spender]=cur-value;} }')
        _r, out = probe(src)
        tf = [x for x in out["results"]
              if x["family"] == "allowance"]
        self.assertTrue(tf)
        self.assertTrue(all(x["verdict"] == "blocked" for x in tf),
                        tf)

    def test_send_value_helper_reentrancy_blocked(self):
        src = ("pragma solidity 0.8.24;\nlibrary Address{\n"
               "function sendValue(address payable recipient,"
               "uint256 amount) internal {\n"
               "if(address(this).balance<amount) revert Low();\n"
               "(bool success,)=recipient.call{value:amount}(\"\");\n"
               "if(!success) revert Failed();}}")
        _r, out = probe(src)
        re_ = [x for x in out["results"]
               if x["family"] == "reentrancy"]
        self.assertTrue(re_)
        self.assertTrue(all(x["verdict"] != "confirmed" for x in re_),
                        re_)


class LookAlikeSafePatterns(unittest.TestCase):
    """Strong validation: look-alike safe patterns must not produce
    critical/high findings or a cockroach "confirmed" verdict.
    Only proven bugs may be claimed."""

    SAFE = {
        "guarded mint": S + GUARD +
            'function mint(address to,uint a) external onlyOwner '
            '{total+=a;bal[to]+=a;} }',
        "cei withdraw": S +
            'function withdraw() external {uint a=bal[msg.sender];'
            'bal[msg.sender]=0;'
            '(bool ok,)=msg.sender.call{value:a}("");require(ok);} }',
        "nonreentrant withdraw": S +
            'function withdraw() external nonReentrant {'
            'uint a=bal[msg.sender];'
            '(bool ok,)=msg.sender.call{value:a}("");require(ok);'
            'bal[msg.sender]=0;} }',
        "correct allowance": S +
            'mapping(address=>mapping(address=>uint)) public allowance;'
            'function transferFrom(address from,address to,uint a) '
            'external returns(bool){'
            'require(allowance[from][msg.sender]>=a);'
            'allowance[from][msg.sender]-=a;'
            'bal[from]-=a;bal[to]+=a;return true;} }',
        "flag initialize": S + GUARD +
            'bool init; function initialize(address o) external '
            '{require(!init);init=true;owner=o;} }',
        "own burn": S +
            'function burn(uint a) external {bal[msg.sender]-=a;'
            'total-=a;} }',
        "bare call forwarder": S +
            'function poke(address t) external {'
            '(bool ok,)=t.call("");require(ok);} }',
    }

    def test_no_critical_high_on_look_alikes(self):
        for name, src in self.SAFE.items():
            with self.subTest(name=name):
                r, out = probe(src)
                bad = [(f["severity"], f["id"]) for f in r["findings"]
                       if f["severity"] in ("critical", "high")]
                self.assertEqual(bad, [], name)
                self.assertEqual(out["summary"]["confirmed"], 0, name)

    def test_unproven_finding_downgraded(self):
        f = app.finding("x", "t", "critical", "high", "", "", None)
        out = app.summarize("solidity", [f], {})
        got = out["findings"][0]
        self.assertEqual(got["severity"], "medium")
        self.assertEqual(got["confidence"], "low")
        self.assertIn("Unproven (inconclusive)", got["why"])

    def test_confirmed_without_step_proof_downgraded(self):
        r = {"verdict": "confirmed", "steps": [], "evidence": ""}
        packed = cr._pack([r])
        self.assertEqual(packed["results"][0]["verdict"],
                         "inconclusive")
        self.assertEqual(packed["summary"]["confirmed"], 0)


if __name__ == "__main__":
    unittest.main()
