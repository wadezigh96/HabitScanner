"""Cockroach agent: simulated defense testing, corpus-verified.

Vulnerable source must come back "confirmed", safe source "blocked",
and anything the model cannot locate "inconclusive" — never invented.
No network, no chain, no transaction: local simulation only.
"""
import os
import sys
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import cockroach_agent  # noqa: E402
import deep_audit  # noqa: E402

S = ("pragma solidity 0.8.24;\ncontract C{address public owner;"
     "uint256 public fee;uint256 public total;"
     "mapping(address=>uint256) public bal;\n")
GUARD = 'modifier onlyOwner(){require(msg.sender==owner);_;} '

VULN = [
    ("unguarded mint", "mint",
     S + 'function mint(address to,uint256 a) external '
         '{total+=a;bal[to]+=a;} }'),
    ("empty onlyOwner mint", "mint",
     S + 'modifier onlyOwner(){_;} function mint(address to,uint256 a) '
         'external onlyOwner{total+=a;} }'),
    ("drain withdraw", "withdraw",
     S + 'function drain(address to) external '
         '{payable(to).transfer(address(this).balance);} }'),
    ("reentrancy CEI", "reentrancy",
     S + 'function withdraw() external {uint256 a=bal[msg.sender];'
         'payable(msg.sender).transfer(a); bal[msg.sender]=0;} }'),
    ("transferFrom no allowance", "allowance",
     S + 'function transferFrom(address from,address to,uint256 a) '
         'external returns(bool){bal[from]-=a; bal[to]+=a; return true;} }'),
    ("allowance never spent", "allowance",
     S + 'mapping(address=>mapping(address=>uint256)) public allowance; '
         'function transferFrom(address from,address to,uint256 a) '
         'external returns(bool){require(allowance[from][msg.sender]>=a);'
         'bal[from]-=a;bal[to]+=a;return true;} }'),
    ("pause bypass", "pause",
     S + 'bool public paused; modifier whenNotPaused(){require(!paused);_;} '
         + GUARD +
         'function pause() external onlyOwner{paused=true;} '
         'function withdraw() external whenNotPaused'
         '{uint256 a=bal[msg.sender];bal[msg.sender]=0;'
         'payable(msg.sender).transfer(a);} '
         'function claim() external {uint256 a=bal[msg.sender];'
         'bal[msg.sender]=0;payable(msg.sender).transfer(a);} }'),
    ("blacklist bypass", "blacklist",
     S + 'mapping(address=>bool) public blacklist; '
         'mapping(address=>mapping(address=>uint256)) public allowance; '
         'function transfer(address to,uint256 a) external returns(bool)'
         '{require(!blacklist[msg.sender]);bal[msg.sender]-=a;'
         'bal[to]+=a;return true;} '
         'function transferFrom(address from,address to,uint256 a) '
         'external returns(bool){require(allowance[from][msg.sender]>=a);'
         'allowance[from][msg.sender]-=a;bal[from]-=a;bal[to]+=a;'
         'return true;} }'),
    ("fee bypass", "fee",
     S + 'function transfer(address to,uint256 a) external returns(bool)'
         '{uint256 f=a*fee/100;bal[msg.sender]-=a;bal[to]+=a-f;'
         'return true;} '
         'function gift(address to,uint256 a) external '
         '{bal[msg.sender]-=a;bal[to]+=a;} }'),
    ("initialize again", "initialize",
     S + 'function initialize(address o) external {owner=o;} }'),
    ("oracle stale", "oracle",
     S + 'interface F{function latestRoundData() external view returns'
         '(uint80,int256,uint256,uint256,uint80);} F feed; '
         'function price() external view returns(int256)'
         '{(,int256 p,,uint256 updatedAt,)=feed.latestRoundData();'
         'return p;} }'),
    ("signature unbound", "signature",
     S + 'mapping(address=>uint256) public nonces; '
         'function claim(uint256 a,uint8 v,bytes32 r,bytes32 s) external '
         '{address signer=ecrecover(keccak256(abi.encode(a,'
         'nonces[msg.sender]++)),v,r,s); bal[msg.sender]+=a; total+=a;} }'),
    ("claim ownership", "auth",
     S + 'function claimOwnership() external {owner=msg.sender;} }'),
]

SAFE = [
    ("guarded capped mint", "mint",
     S + 'uint256 public constant MAX_SUPPLY=1000; ' + GUARD +
     'function mint(address to,uint256 a) external onlyOwner'
     '{require(total+a<=MAX_SUPPLY); total+=a; bal[to]+=a;} }'),
    ("CEI nonReentrant withdraw", "withdraw",
     S + 'bool locked; modifier nonReentrant(){require(!locked);'
         'locked=true;_;locked=false;} '
         'function withdraw() external nonReentrant '
         '{uint256 a=bal[msg.sender]; bal[msg.sender]=0;'
         '(bool ok,)=msg.sender.call{value:a}(""); require(ok);} }'),
    ("allowance checked and spent", "allowance",
     S + 'mapping(address=>mapping(address=>uint256)) public allowance; '
         'function transferFrom(address from,address to,uint256 a) '
         'external returns(bool){uint256 al=allowance[from][msg.sender];'
         'require(al>=a); allowance[from][msg.sender]=al-a;'
         'bal[from]-=a; bal[to]+=a; return true;} }'),
    ("pause on both paths", "pause",
     S + 'bool public paused; modifier whenNotPaused(){require(!paused);_;} '
         + GUARD +
         'function pause() external onlyOwner{paused=true;} '
         'function withdraw() external whenNotPaused'
         '{uint256 a=bal[msg.sender];bal[msg.sender]=0;'
         'payable(msg.sender).transfer(a);} '
         'function claim() external whenNotPaused'
         '{uint256 a=bal[msg.sender];bal[msg.sender]=0;'
         'payable(msg.sender).transfer(a);} }'),
    ("oracle checked", "oracle",
     S + 'interface F{function latestRoundData() external view returns'
         '(uint80,int256,uint256,uint256,uint80);} F feed; '
         'function price() external view returns(int256)'
         '{(uint80 r,int256 p,,uint256 updatedAt,uint80 air)='
         'feed.latestRoundData(); require(p>0 && air>=r && '
         'updatedAt<=block.timestamp && '
         'block.timestamp-updatedAt<=3600,"stale"); return p;} }'),
    ("signature bound with nonce", "signature",
     S + 'mapping(address=>uint256) public nonces; '
         'function claim(uint256 a,uint8 v,bytes32 r,bytes32 s) external '
         '{address signer=ecrecover(keccak256(abi.encode(a,'
         'nonces[msg.sender]++)),v,r,s); '
         'require(signer!=address(0)&&signer==owner);'
         'bal[msg.sender]+=a;} }'),
    ("initialize guarded", "initialize",
     S + 'bool public initialized; '
         'function initialize(address o) external '
         '{require(!initialized); initialized=true; owner=o;} }'),
]


def _probe(src):
    findings, _meta = deep_audit.deep_audit(src)
    return cockroach_agent.probe_source(src, findings)


class Cockroach(unittest.TestCase):
    def test_vulnerable_confirmed(self):
        for name, family, src in VULN:
            with self.subTest(name=name):
                out = _probe(src)
                hits = [r for r in out["results"]
                        if r["family"] == family
                        and r["verdict"] == "confirmed"]
                self.assertTrue(hits, f"{name}: {out['summary']} "
                                f"{[(r['family'], r['verdict']) for r in out['results']]}")
                r = hits[0]
                self.assertTrue(r["plan"] and r["steps"])
                self.assertTrue(r["preconditions"])
                self.assertEqual(r["mode"], "local-simulation")

    def test_safe_blocked_not_confirmed(self):
        for name, family, src in SAFE:
            with self.subTest(name=name):
                out = _probe(src)
                confirmed = [r for r in out["results"]
                             if r["verdict"] == "confirmed"]
                self.assertEqual(confirmed, [],
                                 f"{name}: {confirmed}")
                blocked = [r for r in out["results"]
                           if r["verdict"] == "blocked"]
                self.assertTrue(blocked, f"{name}: no blocked probe "
                                f"{out['summary']}")

    def test_unknown_finding_inconclusive(self):
        out = cockroach_agent.probe_source(
            S + 'function f() external view returns(address)'
                '{return owner;} }',
            [{"id": "deep-unguarded-mint", "title": "mint somewhere",
              "line": 999, "evidence": "", "fix": "guard it"}])
        verdicts = {r["verdict"] for r in out["results"]}
        self.assertNotIn("confirmed", verdicts)

    def test_non_solidity_never_invents_verdict(self):
        out = cockroach_agent.probe_source(
            "module a::m {}", [{"id": "deep-move-unguarded-mint",
                                 "evidence": "mint", "fix": "cap"}],
            language="move")
        self.assertTrue(out["results"])
        self.assertTrue(all(r["verdict"] == "inconclusive"
                            for r in out["results"]))

    def test_never_live_attack_and_bounded(self):
        src = S + "".join(
            f"function mint{i}(uint256 a) external {{total+=a;}} "
            for i in range(300)) + "}"
        t0 = time.process_time()
        out = _probe(src)
        self.assertLess(time.process_time() - t0, 10)
        self.assertFalse(out["live_attack"])
        self.assertLessEqual(len(out["results"]),
                             cockroach_agent.MAX_PROBES)
        self.assertIn("No transaction was sent", out["note"])

    def test_remediation_carried_from_finding(self):
        src = VULN[0][2]
        findings, _ = deep_audit.deep_audit(src)
        out = cockroach_agent.probe_source(src, findings)
        with_fix = [r for r in out["results"] if r["remediation"]]
        self.assertTrue(with_fix)


if __name__ == "__main__":
    unittest.main()
