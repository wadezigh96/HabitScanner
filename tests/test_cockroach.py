"""Cockroach agent: simulated defense testing, corpus-verified.

Vulnerable source must come back "confirmed", safe source "blocked",
and anything the model cannot locate "inconclusive" — never invented.
No network, no chain, no transaction: local simulation only.
"""
import os
import sys
import time
import unittest
import urllib.error
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import app  # noqa: E402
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


class ProxyCockroach(unittest.TestCase):
    """v1.6.3: proxy results must carry the cockroach verdicts over
    the implementation source, labelled as such — live gap was
    meta.cockroach = null on a Base minimal proxy whose
    implementation had been probed. Unverified implementation (or
    unscanned diamond facets) = explicit inconclusive, never null.
    """

    def _minimal_proxy_scan(self, impl_src):
        impl = "5d" * 20
        clone = "0x363d3d373d3d3d363d73" + impl + \
            "5af43d82803e903d91602b57fd5bf3"

        def fake(url, payload=None, timeout=15, **k):
            if "sourcify" in url:
                if impl in url and impl_src:
                    return {"sources": [{"name": "I.sol",
                                         "content": impl_src}]}
                raise urllib.error.HTTPError(url, 404, "nf", None, None)
            if "blockscout" in url:
                raise urllib.error.HTTPError(url, 404, "nf", None, None)
            if payload.get("method") == "eth_getCode":
                return {"result": clone}
            return {"result": "0x" + "0" * 64}
        with mock.patch.object(app, "http_json", fake):
            return app.scan_evm_address("base", "0x" + "4" * 40), \
                "0x" + impl

    def test_minimal_proxy_vuln_impl_confirmed_labelled(self):
        r, impl = self._minimal_proxy_scan(VULN[0][2])
        cr = r["meta"]["cockroach"]
        self.assertIsNotNone(cr)
        self.assertFalse(cr["live_attack"])
        self.assertEqual(cr["target"], "implementation")
        self.assertEqual(cr["target_address"], impl)
        self.assertIn("implementation source", cr["scope_note"])
        self.assertIn("not the proxy shell", cr["scope_note"])
        self.assertGreaterEqual(cr["summary"]["confirmed"], 1)
        self.assertTrue(all(x["target"] == "implementation"
                            for x in cr["results"]))

    def test_minimal_proxy_safe_impl_blocked_not_confirmed(self):
        r, impl = self._minimal_proxy_scan(SAFE[0][2])
        cr = r["meta"]["cockroach"]
        self.assertEqual(cr["target"], "implementation")
        self.assertEqual(cr["summary"]["confirmed"], 0)
        self.assertGreaterEqual(cr["summary"]["blocked"], 1)

    def test_unverified_impl_inconclusive_not_null(self):
        r, impl = self._minimal_proxy_scan(None)
        cr = r["meta"]["cockroach"]
        self.assertIsNotNone(cr)
        self.assertEqual(cr["target"], "implementation")
        self.assertEqual(cr["target_address"], impl)
        self.assertEqual(cr["summary"],
                         {"confirmed": 0, "blocked": 0,
                          "inconclusive": 1})
        self.assertIn("not verified", cr["results"][0]["evidence"])

    def test_eip1967_shell_and_impl_both_labelled(self):
        impl = "0x" + "2" * 40

        def fake(url, payload=None, timeout=15, **k):
            if payload and payload.get("method") == "eth_getStorageAt":
                return {"result": "0x" + "0" * 24 + "2" * 40}
            raise Exception("no")
        with mock.patch.object(app, "http_json", fake), \
             mock.patch.object(
                 app, "fetch_evm_source_status",
                 side_effect=[(SAFE[0][2], "Sourcify", []),
                              (VULN[0][2], "Sourcify", [])]):
            r = app.scan_evm_address("ethereum", "0x" + "1" * 40)
        cr = r["meta"]["cockroach"]
        self.assertEqual(cr["target"], "proxy shell + implementation")
        targets = {x["target"] for x in cr["results"]}
        self.assertEqual(targets, {"proxy shell", "implementation"})
        impl_hits = [x for x in cr["results"]
                     if x["target"] == "implementation"
                     and x["verdict"] == "confirmed"]
        self.assertTrue(impl_hits)

    def test_beacon_impl_cockroach_carried(self):
        beacon = "0x" + "b" * 40
        impl = "0x" + "c" * 40
        result = app.summarize("evm", [], {"chain": "ethereum"})

        def rpc(chain, method, params):
            if method == "eth_getStorageAt":
                slot = params[1]
                if slot == app._BEACON_SLOT:
                    return {"result": "0x" + "0" * 24 + "b" * 40}
                return {"result": "0x" + "0" * 64}
            if method == "eth_call" and params[0].get("to") == beacon:
                return {"result": "0x" + "0" * 24 + "c" * 40}
            return {"result": "0x"}
        with mock.patch.object(app, "_evm_rpc", rpc), \
             mock.patch.object(app, "fetch_evm_source_status",
                               return_value=(VULN[0][2], "Sourcify", [])):
            app._scan_proxy_implementation(
                "ethereum", "0x" + "1" * 40, result,
                prefetched_code="0x6000")
        cr = result["meta"]["cockroach"]
        self.assertEqual(cr["target"], "implementation")
        self.assertEqual(cr["target_address"], impl)
        self.assertGreaterEqual(cr["summary"]["confirmed"], 1)

    def test_diamond_facets_inconclusive_labelled(self):
        result = app.summarize("evm", [], {"chain": "ethereum"})
        # facets(): offset word + length word (2) + facet words
        facets = "0x" + "0" * 62 + "20" + "0" * 63 + "2" + "0" * 128

        def rpc(chain, method, params):
            if method == "eth_call":
                return {"result": facets}
            return {"result": "0x" + "0" * 64}
        with mock.patch.object(app, "_evm_rpc", rpc):
            app._scan_proxy_implementation(
                "ethereum", "0x" + "1" * 40, result,
                prefetched_code="0x6000")
        cr = result["meta"]["cockroach"]
        self.assertEqual(cr["summary"]["inconclusive"], 1)
        self.assertEqual(cr["results"][0]["target"], "diamond facets")
        self.assertIn("not probed", cr["results"][0]["evidence"])


if __name__ == "__main__":
    unittest.main()
