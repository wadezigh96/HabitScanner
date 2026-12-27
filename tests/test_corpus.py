"""Corpus benchmark: vulnerable vs safe pairs per language.

Built 28 Dec 2026 after a probe corpus found real false negatives
(empty onlyOwner modifier, oracle updatedAt destructured-but-unchecked,
public free-credit claim, transferFrom without allowance, payable
ignoring msg.value, Tact receive("mint")) and false positives
(own-balance CEI withdraw flagged critical, Anchor unchecked-arithmetic
high). Helper-model critique (DeepSeek Flash + Qwen Coder) was verified
case by case against these tests; unverified suggestions were dropped.

Expectation shape: vuln cases must produce at least one finding whose id
contains one of the expected substrings; safe cases must produce no
high/critical finding.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import app  # noqa: E402

S = ("pragma solidity 0.8.24;\ncontract C{address public owner;"
     "uint256 public fee;uint256 public total;"
     "mapping(address=>uint256) public bal;\n")
R = ('use anchor_lang::prelude::*; '
     'declare_id!("11111111111111111111111111111111"); '
     '#[program] pub mod p{use super::*;')

VULN = [
    ("sol empty onlyOwner modifier", "solidity",
     S + 'modifier onlyOwner(){_;} function mint(address to,uint256 a) '
         'external onlyOwner{total+=a;} }', ("unguarded-mint",)),
    ("sol empty nonReentrant modifier", "solidity",
     S + 'modifier nonReentrant(){_;} function withdraw() external '
         'nonReentrant {uint256 a=bal[msg.sender];'
         'payable(msg.sender).transfer(a); bal[msg.sender]=0;} }',
     ("reentrancy",)),
    ("sol claimOwnership", "solidity",
     S + 'function claimOwnership() external {owner=msg.sender;} }',
     ("sensitive-write",)),
    ("sol public free credit", "solidity",
     S + 'function claim(uint256 a) external {total+=a;'
         'bal[msg.sender]+=a;} }', ("unguarded-credit",)),
    ("sol drain arbitrary", "solidity",
     S + 'function drain(address to) external '
         '{payable(to).transfer(address(this).balance);} }',
     ("unguarded-withdraw",)),
    ("sol oracle updatedAt unchecked", "solidity",
     S + 'interface F{function latestRoundData() external view returns'
         '(uint80,int256,uint256,uint256,uint80);} F feed; '
         'function price() external view returns(int256)'
         '{(,int256 p,,uint256 updatedAt,)=feed.latestRoundData();'
         'return p;} }', ("oracle-staleness", "chainlink-staleness")),
    ("sol fee no bound", "solidity",
     S + 'modifier onlyOwner(){require(msg.sender==owner);_;} '
         'function setFee(uint256 f) external onlyOwner{fee=f;} }',
     ("unbounded-fee",)),
    ("sol unchecked param arithmetic", "solidity",
     S + 'function add(uint256 a) external {unchecked{total+=a;}} }',
     ("unchecked-arithmetic",)),
    ("sol transferFrom no allowance", "solidity",
     S + 'function transferFrom(address from,address to,uint256 a) '
         'external returns(bool){bal[from]-=a; bal[to]+=a; return true;} }',
     ("transferfrom-no-allowance",)),
    ("sol payable ignores value", "solidity",
     S + 'uint256 public price; function buy(uint256 a) external payable '
         '{bal[msg.sender]+=a; total+=a;} }',
     ("payable-ignores-value", "unguarded-credit")),
    ("sol reentrancy CEI", "solidity",
     S + 'function withdraw() external {uint256 a=bal[msg.sender];'
         'payable(msg.sender).transfer(a); bal[msg.sender]=0;} }',
     ("reentrancy",)),
    ("sol guard after external call", "solidity",
     S + 'function poke(address t) external '
         '{(bool ok,)=t.call(""); require(ok);'
         'require(msg.sender==owner);} }', ("guard-after-call",)),
    ("rust any signer mint", "rust",
     R + " pub fn mint(ctx:Context<Mint>,a:u64)->Result<()>"
         "{ctx.accounts.state.total+=a; Ok(())}} "
         "#[derive(Accounts)] pub struct Mint<'info>"
         "{#[account(mut)] pub state:Account<'info,State>, "
         "pub user:Signer<'info>} #[account] pub struct State"
         "{pub total:u64,pub authority:Pubkey}",
     ("unguarded-mint",)),
    ("move public mint no cap", "move",
     'module a::m { public struct State has key {id:UID,total:u64} '
     'public entry fun mint(s:&mut State,a:u64){s.total+=a;} }',
     ("unguarded-mint",)),
    ("ton tact mint no sender check", "ton_source",
     'contract C { total:Int as uint64; '
     'receive("mint"){self.total+=100;} }', ("ton-unguarded",)),
]

SAFE = [
    ("sol guarded capped mint", "solidity",
     S + 'uint256 public constant MAX_SUPPLY=1000; '
         'modifier onlyOwner(){require(msg.sender==owner);_;} '
         'function mint(address to,uint256 a) external onlyOwner'
         '{require(total+a<=MAX_SUPPLY); total+=a; bal[to]+=a;} }'),
    ("sol CEI nonReentrant own withdraw", "solidity",
     S + 'modifier nonReentrant(){require(!locked);locked=true;_;'
         'locked=false;} bool locked; '
         'function withdraw() external nonReentrant '
         '{uint256 a=bal[msg.sender]; bal[msg.sender]=0;'
         '(bool ok,)=msg.sender.call{value:a}(""); require(ok);} }'),
    ("sol guard after write reverts atomically", "solidity",
     S + 'function setFee(uint256 f) external '
         '{require(f<=1000); fee=f; require(msg.sender==owner);} }'),
    ("sol tx.origin in comment", "solidity",
     S + '// never use tx.origin here\n'
         'function f() external view returns(address){return owner;} }'),
    ("sol oracle checked", "solidity",
     S + 'interface F{function latestRoundData() external view returns'
         '(uint80,int256,uint256,uint256,uint80);} F feed; '
         'function price() external view returns(int256)'
         '{(uint80 r,int256 p,,uint256 updatedAt,uint80 air)='
         'feed.latestRoundData(); require(p>0 && air>=r && '
         'updatedAt<=block.timestamp && '
         'block.timestamp-updatedAt<=3600,"stale"); return p;} }'),
    ("sol payable buy checks value", "solidity",
     S + 'uint256 public price; function buy(uint256 a) external payable '
         '{require(msg.value>=price*a); bal[msg.sender]+=a; total+=a;} }'),
    ("sol transferFrom with allowance", "solidity",
     S + 'mapping(address=>mapping(address=>uint256)) public allowance; '
         'function transferFrom(address from,address to,uint256 a) '
         'external returns(bool){uint256 al=allowance[from][msg.sender];'
         'require(al>=a); allowance[from][msg.sender]=al-a;'
         'bal[from]-=a; bal[to]+=a; return true;} }'),
    ("rust has_one authority", "rust",
     R + " pub fn mint(ctx:Context<Mint>,a:u64)->Result<()>"
         "{ctx.accounts.state.total+=a; Ok(())}} "
         "#[derive(Accounts)] pub struct Mint<'info>"
         "{#[account(mut,has_one=authority)] "
         "pub state:Account<'info,State>, pub authority:Signer<'info>} "
         "#[account] pub struct State{pub total:u64,pub authority:Pubkey}"),
    ("move cap mint", "move",
     'module a::m { public struct AdminCap has key {id:UID} '
     'public struct State has key {id:UID,total:u64} '
     'public entry fun mint(_:&AdminCap,s:&mut State,a:u64)'
     '{s.total+=a;} }'),
    ("ton tact sender check", "ton_source",
     'contract C { owner:Address; total:Int as uint64; '
     'receive("mint"){require(sender()==self.owner,"no");'
     'self.total+=100;} }'),
]


class Corpus(unittest.TestCase):
    def test_vulnerable_detected(self):
        for name, kind, src, wants in VULN:
            with self.subTest(name=name):
                r = app.handle_scan({"kind": kind, "source": src})
                ids = [f["id"] for f in r["findings"]]
                self.assertTrue(
                    any(w in i for i in ids for w in wants),
                    f"{name}: expected one of {wants}, got {ids}")

    def test_safe_no_high_or_critical(self):
        for name, kind, src in SAFE:
            with self.subTest(name=name):
                r = app.handle_scan({"kind": kind, "source": src})
                bad = [(f["id"], f["severity"]) for f in r["findings"]
                       if f["severity"] in ("high", "critical")]
                self.assertEqual(bad, [], f"{name}: {bad}")

    def test_every_finding_has_specific_fix(self):
        # Remediation invariant: no empty fix, and the old generic
        # setFee example must never answer a different function.
        for name, kind, src, _w in VULN:
            r = app.handle_scan({"kind": kind, "source": src})
            for f in r["findings"]:
                self.assertTrue(f["fix"].strip(), (name, f["id"]))
                self.assertTrue(f["why"].strip(), (name, f["id"]))
        r = app.scan_solidity(
            S + 'function pause() external {fee=1;} }')
        for f in r["findings"]:
            if f["id"] == "unguarded-setter":
                self.assertIn("pause", f["fix"])


if __name__ == "__main__":
    unittest.main()
