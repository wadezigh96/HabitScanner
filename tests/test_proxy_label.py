"""Diamond facet + legacy proxy labelling (mocked RPC/source only).

Diamond facets() must be parsed, each facet's verified source
scanned and labelled per facet, unverified facets explicit
inconclusive. A legacy (non-EIP-1967) proxy naming its logic via
implementation() must be labelled implementation — but a plain
contract exposing implementation() without delegatecall/proxy
evidence must not be mislabelled.
"""
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import app  # noqa: E402

VULN = ("pragma solidity 0.8.24;\ncontract C{address public owner;"
        "uint256 public total;mapping(address=>uint256) public bal;\n"
        "function mint(address to,uint256 a) external "
        "{total+=a;bal[to]+=a;} }")
SHELL = "0x" + "1" * 40
ZERO_WORD = "0x" + "0" * 64


def _word(n):
    return "%064x" % n


def _addr_word(addr):
    return "0" * 24 + addr[2:]


def _facets_return(facets):
    """ABI-encode Facet[]: (address, bytes4[])[] with one selector
    per facet."""
    tuples = []
    for addr in facets:
        tuples.append(_addr_word(addr) + _word(64) + _word(1)
                      + "12345678" + "0" * 56)
    head_size = 32 * len(facets)
    offsets, pos = [], head_size
    for t in tuples:
        offsets.append(_word(pos))
        pos += len(t) // 2
    return ("0x" + _word(32) + _word(len(facets))
            + "".join(offsets) + "".join(tuples))


def _rpc(facets="0x", impl=None):
    def rpc(chain, method, params):
        if method == "eth_getStorageAt":
            return {"result": ZERO_WORD}
        if method == "eth_call":
            data = params[0].get("data")
            if data == "0x7a0ed627":  # facets()
                return {"result": facets}
            if data == "0x5c60da1b":  # implementation()
                return {"result": "0x" + _addr_word(impl)} if impl \
                    else {"result": "0x"}
            return {"result": "0x"}
        if method == "eth_getCode":
            return {"result": "0x6000"}
        return {"result": "0x"}
    return rpc


class DiamondFacets(unittest.TestCase):
    def test_two_facets_verified_confirmed_unverified_inconclusive(self):
        facet_ok = "0x" + "a" * 40
        facet_bad = "0x" + "b" * 40
        result = app.summarize("evm", [], {"chain": "ethereum"})
        sources = {facet_ok: (VULN, "Sourcify (verified source)", []),
                   facet_bad: (None, None, [])}
        with mock.patch.object(
                app, "_evm_rpc",
                _rpc(facets=_facets_return([facet_ok, facet_bad]),
                     impl="0x" + "c" * 40)), \
             mock.patch.object(
                 app, "fetch_evm_source_status",
                 side_effect=lambda chain, a: sources[a]) as fetch:
            app._scan_proxy_implementation(
                "ethereum", SHELL, result, prefetched_code="0x6000")
        # Both facets fetched; legacy implementation() not probed
        # as a substitute (impl candidate above must be ignored).
        self.assertEqual({c.args[1] for c in fetch.call_args_list},
                         {facet_ok, facet_bad})
        self.assertEqual(result["meta"]["diamond_facets"], 2)
        self.assertEqual(result["meta"]["diamond_facet_addresses"],
                         [facet_ok, facet_bad])
        self.assertEqual(result["meta"]["diamond_facets_scanned"], 1)
        self.assertEqual(result["meta"]["diamond_facets_unverified"],
                         [facet_bad])
        self.assertNotIn("proxy_implementation", result["meta"])
        self.assertTrue(result["meta"]["coverage"].startswith("partial"))
        titles = [f["title"] for f in result["findings"]]
        self.assertTrue(any(t.startswith(f"[diamond facet {facet_ok}]")
                            for t in titles), titles)
        ids = [f["id"] for f in result["findings"]]
        self.assertIn("diamond-proxy", ids)
        self.assertIn("diamond-facet-unverified", ids)
        cr = result["meta"]["cockroach"]
        self.assertEqual(cr["target"], "diamond facet")
        self.assertFalse(cr["live_attack"])
        ok_hits = [r for r in cr["results"]
                   if r["target"] == "diamond facet"
                   and r["target_address"] == facet_ok
                   and r["verdict"] == "confirmed"]
        self.assertTrue(ok_hits, cr["results"])
        bad_hits = [r for r in cr["results"]
                    if r["target"] == "diamond facet"
                    and r["target_address"] == facet_bad
                    and r["verdict"] == "inconclusive"]
        self.assertEqual(len(bad_hits), 1)
        self.assertIn("not verified", bad_hits[0]["evidence"])
        self.assertGreaterEqual(cr["summary"]["confirmed"], 1)
        self.assertGreaterEqual(cr["summary"]["inconclusive"], 1)

    def test_facet_scan_capped_at_ten_and_truncation_labelled(self):
        facets = ["0x%040x" % (i + 1) for i in range(11)]
        result = app.summarize("evm", [], {"chain": "ethereum"})
        with mock.patch.object(
                app, "_evm_rpc",
                _rpc(facets=_facets_return(facets))), \
             mock.patch.object(
                 app, "fetch_evm_source_status",
                 return_value=(None, None, [])) as fetch:
            app._scan_proxy_implementation(
                "ethereum", SHELL, result, prefetched_code="0x6000")
        self.assertEqual(fetch.call_count, 10)
        self.assertEqual(result["meta"]["diamond_facets"], 11)
        self.assertEqual(len(result["meta"]["diamond_facet_addresses"]),
                         10)
        self.assertTrue(result["meta"]["diamond_facets_truncated"])
        self.assertTrue(result["meta"]["coverage"].startswith("partial"))
        self.assertIn("coverage-unverified",
                      [f["id"] for f in result["findings"]])
        cr = result["meta"]["cockroach"]
        trunc = [r for r in cr["results"]
                  if r["target"] == "diamond facets"
                  and r["verdict"] == "inconclusive"]
        self.assertEqual(len(trunc), 1)
        self.assertIn("not", trunc[0]["evidence"])

    def test_parse_rejects_garbage_and_bounds(self):
        self.assertIsNone(app._parse_diamond_facets("0x"))
        self.assertIsNone(app._parse_diamond_facets("0x1234"))
        # Offset word is not 0x20: not a facets() return.
        self.assertIsNone(app._parse_diamond_facets(
            "0x" + _word(64) + _word(1) + _word(0)))
        n, addrs, valid = app._parse_diamond_facets(
            _facets_return(["0x" + "a" * 40]))
        self.assertEqual((n, addrs, valid),
                         (1, ["0x" + "a" * 40], 1))


class LegacyProxy(unittest.TestCase):
    def test_legacy_proxy_implementation_labelled(self):
        # USDC FiatTokenProxy-like: EIP-1967/beacon slots empty,
        # shell delegatecalls, implementation() names the logic.
        impl = "0x" + "d" * 40
        shell_finding = app.finding(
            "delegatecall", "delegatecall", "medium", "medium",
            "impl.delegatecall(msg.data)", "proxy pattern", "// fix")
        result = app.summarize("evm", [shell_finding],
                               {"chain": "ethereum"})
        with mock.patch.object(app, "_evm_rpc", _rpc(impl=impl)), \
             mock.patch.object(
                 app, "fetch_evm_source_status",
                 return_value=(VULN, "Sourcify (verified source)", [])
             ) as fetch:
            app._scan_proxy_implementation(
                "ethereum", SHELL, result,
                prefetched_code="0x6000f400")  # PUSH1 0, DELEGATECALL
        fetch.assert_called_once_with("ethereum", impl)
        self.assertEqual(result["meta"]["proxy_implementation"], impl)
        self.assertEqual(result["meta"]["proxy_implementation_via"],
                         "legacy implementation()")
        ids = [f["id"] for f in result["findings"]]
        self.assertIn("legacy-proxy", ids)
        titles = [f["title"] for f in result["findings"]]
        self.assertTrue(any(t.startswith("[implementation]")
                            for t in titles), titles)
        cr = result["meta"]["cockroach"]
        self.assertEqual(cr["target"], "implementation")
        self.assertEqual(cr["target_address"], impl)
        self.assertIn("legacy implementation()", cr["scope_note"])
        self.assertGreaterEqual(cr["summary"]["confirmed"], 1)
        self.assertTrue(all(r["target"] == "implementation"
                            for r in cr["results"]))

    def test_legacy_proxy_unverified_impl_inconclusive_labelled(self):
        impl = "0x" + "d" * 40
        result = app.summarize("evm", [], {"chain": "ethereum"})
        with mock.patch.object(app, "_evm_rpc", _rpc(impl=impl)), \
             mock.patch.object(app, "fetch_evm_source_status",
                               return_value=(None, None, [])):
            app._scan_proxy_implementation(
                "ethereum", SHELL, result,
                prefetched_code="0x6000f400")
        self.assertEqual(result["meta"]["proxy_implementation"], impl)
        self.assertIn("proxy-impl-unverified",
                      [f["id"] for f in result["findings"]])
        cr = result["meta"]["cockroach"]
        self.assertEqual(cr["target"], "implementation")
        self.assertEqual(cr["summary"]["inconclusive"], 1)
        self.assertIn("legacy implementation()", cr["scope_note"])

    def test_non_proxy_implementation_getter_not_labelled(self):
        # Plain contract whose implementation() returns some other
        # address, but no delegatecall opcode/finding and no proxy
        # admin: must not be labelled a proxy implementation.
        other = "0x" + "e" * 40
        result = app.summarize("evm", [], {"chain": "ethereum"})
        with mock.patch.object(app, "_evm_rpc", _rpc(impl=other)), \
             mock.patch.object(app, "fetch_evm_source_status") as fetch:
            app._scan_proxy_implementation(
                "ethereum", SHELL, result, prefetched_code="0x6000")
        fetch.assert_not_called()
        self.assertNotIn("proxy_implementation", result["meta"])
        self.assertNotIn("proxy_implementation_via", result["meta"])
        self.assertNotIn("legacy-proxy",
                         [f["id"] for f in result["findings"]])
        self.assertFalse(any(f["title"].startswith("[implementation]")
                             for f in result["findings"]))
        self.assertNotIn("cockroach", result["meta"])

    def test_legacy_admin_upgradeability_slot0_labelled(self):
        # Real USDC FiatTokenProxy shape: implementation()/admin()
        # are ifAdmin, so public eth_call reverts (empty result);
        # implementation is storage slot 0, admin slot 1, and the
        # shell bytecode carries both selectors + DELEGATECALL.
        impl = "0x" + "d" * 40
        admin = "0x" + "a" * 40
        slots = {"0x0": "0x" + _addr_word(impl),
                 "0x1": "0x" + _addr_word(admin)}

        def rpc(chain, method, params):
            if method == "eth_getStorageAt":
                return {"result": slots.get(params[1], ZERO_WORD)}
            return {"result": "0x"}
        code = "0x635c60da1b63f851a4406000f400"
        result = app.summarize("evm", [], {"chain": "ethereum"})
        with mock.patch.object(app, "_evm_rpc", rpc), \
             mock.patch.object(
                 app, "fetch_evm_source_status",
                 return_value=(VULN, "Sourcify (verified source)", [])):
            app._scan_proxy_implementation(
                "ethereum", SHELL, result, prefetched_code=code)
        self.assertEqual(result["meta"]["proxy_implementation"], impl)
        self.assertEqual(result["meta"]["proxy_admin"], admin)
        self.assertIn("storage slot 0",
                      result["meta"]["proxy_implementation_via"])
        cr = result["meta"]["cockroach"]
        self.assertEqual(cr["target"], "implementation")
        self.assertEqual(cr["target_address"], impl)
        self.assertIn("storage slot 0", cr["scope_note"])

    def test_slot0_without_shell_fingerprint_not_labelled(self):
        # Slot 0 holding an address is ordinary state; without the
        # selector+delegatecall fingerprint it is not a proxy.
        impl = "0x" + "d" * 40
        slots = {"0x0": "0x" + _addr_word(impl),
                 "0x1": "0x" + _addr_word("0x" + "a" * 40)}

        def rpc(chain, method, params):
            if method == "eth_getStorageAt":
                return {"result": slots.get(params[1], ZERO_WORD)}
            return {"result": "0x"}
        result = app.summarize("evm", [], {"chain": "ethereum"})
        with mock.patch.object(app, "_evm_rpc", rpc), \
             mock.patch.object(app, "fetch_evm_source_status") as fetch:
            app._scan_proxy_implementation(
                "ethereum", SHELL, result, prefetched_code="0x6000")
        fetch.assert_not_called()
        self.assertNotIn("proxy_implementation", result["meta"])


if __name__ == "__main__":
    unittest.main()
