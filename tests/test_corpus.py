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
    # --- bypass patterns (28 Dec 2026, user: "Bypass juga") ---
    ("sol self-call guard bypass", "solidity",
     S + 'function admin() external {require(msg.sender==address(this));'
         'fee=99;} function poke() external {this.admin();} }',
     ("auth-bypass-self-call",)),
    ("sol param guard bypass", "solidity",
     S + 'modifier onlyOwner(address user){require(user==owner);_;} '
         'function setFee(uint256 f) external onlyOwner(owner)'
         '{require(f<=1000);fee=f;} }', ("auth-bypass-param-guard",)),
    ("sol tautology guard bypass", "solidity",
     S + 'modifier onlyOwner(){require(msg.sender!=address(0));_;} '
         'function mint(uint256 a) external onlyOwner'
         '{total+=a;bal[msg.sender]+=a;} }',
     ("auth-bypass-weak-guard",)),
    ("sol signature signer unchecked", "solidity",
     S + 'mapping(address=>uint256) public nonces; '
         'function claim(uint256 a,uint8 v,bytes32 r,bytes32 s) external '
         '{address signer=ecrecover(keccak256(abi.encode(a,'
         'nonces[msg.sender]++)),v,r,s); bal[msg.sender]+=a; total+=a;} }',
     ("signature-signer-bypass",)),
    ("sol allowance only gt zero", "solidity",
     S + 'mapping(address=>mapping(address=>uint256)) public allowance; '
         'function transferFrom(address from,address to,uint256 a) '
         'external returns(bool){require(allowance[from][msg.sender]>0);'
         'bal[from]-=a;bal[to]+=a;return true;} }',
     ("allowance-bypass",)),
    ("sol allowance never spent", "solidity",
     S + 'mapping(address=>mapping(address=>uint256)) public allowance; '
         'function transferFrom(address from,address to,uint256 a) '
         'external returns(bool){require(allowance[from][msg.sender]>=a);'
         'bal[from]-=a;bal[to]+=a;return true;} }',
     ("allowance-bypass",)),
    ("sol pause bypass alt path", "solidity",
     S + 'bool public paused; modifier whenNotPaused(){require(!paused);_;} '
         'modifier onlyOwner(){require(msg.sender==owner);_;} '
         'function pause() external onlyOwner{paused=true;} '
         'function withdraw() external whenNotPaused'
         '{uint256 a=bal[msg.sender];bal[msg.sender]=0;'
         'payable(msg.sender).transfer(a);} '
         'function claim() external {uint256 a=bal[msg.sender];'
         'bal[msg.sender]=0;payable(msg.sender).transfer(a);} }',
     ("pause-bypass",)),
    ("sol blacklist bypass transferFrom", "solidity",
     S + 'mapping(address=>bool) public blacklist; '
         'mapping(address=>mapping(address=>uint256)) public allowance; '
         'function transfer(address to,uint256 a) external returns(bool)'
         '{require(!blacklist[msg.sender]);bal[msg.sender]-=a;'
         'bal[to]+=a;return true;} '
         'function transferFrom(address from,address to,uint256 a) '
         'external returns(bool){require(allowance[from][msg.sender]>=a);'
         'allowance[from][msg.sender]-=a;bal[from]-=a;bal[to]+=a;'
         'return true;} }', ("blacklist-bypass",)),
    ("sol fee bypass gift path", "solidity",
     S + 'function transfer(address to,uint256 a) external returns(bool)'
         '{uint256 f=a*fee/100;bal[msg.sender]-=a;bal[to]+=a-f;'
         'return true;} '
         'function gift(address to,uint256 a) external '
         '{bal[msg.sender]-=a;bal[to]+=a;} }', ("fee-bypass",)),
    ("sol cross-function reentrancy guard bypass", "solidity",
     S + 'bool locked; modifier nonReentrant(){require(!locked);'
         'locked=true;_;locked=false;} '
         'function withdraw() external nonReentrant'
         '{uint256 a=bal[msg.sender];bal[msg.sender]=0;'
         '(bool ok,)=msg.sender.call{value:a}("");require(ok);} '
         'function claim() external {uint256 a=bal[msg.sender];'
         'bal[msg.sender]=0;(bool ok,)=msg.sender.call{value:a}("");'
         'require(ok);} }', ("reentrancy-guard-bypass",)),
    ("sol oracle constant fallback", "solidity",
     S + 'interface F{function latestRoundData() external view returns'
         '(uint80,int256,uint256,uint256,uint80);} F feed; '
         'function price() external view returns(int256)'
         '{try feed.latestRoundData() returns(uint80,int256 p,uint256,'
         'uint256 updatedAt,uint80){require(block.timestamp-updatedAt'
         '<=3600);return p;}catch{return 1;}} }',
     ("oracle-fallback-bypass",)),
    ("sol role grant bypass", "solidity",
     S + 'mapping(address=>bool) public admins; '
         'modifier onlyOwner(){require(msg.sender==owner);_;} '
         'function grantAdmin(address u) external onlyOwner'
         '{admins[u]=true;} '
         'function addAdmin(address u) external {admins[u]=true;} }',
     ("role-bypass",)),
    ("sol timelock direct setter bypass", "solidity",
     S + 'uint256 public delay; mapping(bytes32=>uint256) public eta; '
         'modifier onlyOwner(){require(msg.sender==owner);_;} '
         'function queue() external onlyOwner'
         '{eta[bytes32(0)]=block.timestamp+delay;} '
         'function setFee(uint256 f) external {require(f<=1000);fee=f;} }',
     ("timelock-bypass",)),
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
    ("sol param guard passes sender", "solidity",
     S + 'modifier onlyOwner(address user){require(user==owner);_;} '
         'function setFee(uint256 f) external onlyOwner(msg.sender)'
         '{require(f<=1000);fee=f;} }'),
    ("sol self-call via guarded entry", "solidity",
     S + 'modifier onlyOwner(){require(msg.sender==owner);_;} '
         'function admin() external {require(msg.sender==address(this));'
         'fee=99;} function poke() external onlyOwner{this.admin();} }'),
    ("sol signature signer bound", "solidity",
     S + 'mapping(address=>uint256) public nonces; '
         'function claim(uint256 a,uint8 v,bytes32 r,bytes32 s) external '
         '{address signer=ecrecover(keccak256(abi.encode(a,'
         'nonces[msg.sender]++)),v,r,s); '
         'require(signer!=address(0)&&signer==owner);'
         'bal[msg.sender]+=a;} }'),
    ("sol pause on both paths", "solidity",
     S + 'bool public paused; bool locked; '
         'modifier whenNotPaused(){require(!paused);_;} '
         'modifier nonReentrant(){require(!locked);locked=true;_;'
         'locked=false;} '
         'modifier onlyOwner(){require(msg.sender==owner);_;} '
         'function pause() external onlyOwner{paused=true;} '
         'function withdraw() external whenNotPaused nonReentrant'
         '{uint256 a=bal[msg.sender];bal[msg.sender]=0;'
         '(bool ok,)=msg.sender.call{value:a}("");require(ok);} '
         'function claim() external whenNotPaused nonReentrant'
         '{uint256 a=bal[msg.sender];bal[msg.sender]=0;'
         '(bool ok,)=msg.sender.call{value:a}("");require(ok);} }'),
    ("sol blacklist on both paths", "solidity",
     S + 'mapping(address=>bool) public blacklist; '
         'mapping(address=>mapping(address=>uint256)) public allowance; '
         'function transfer(address to,uint256 a) external returns(bool)'
         '{require(!blacklist[msg.sender]);bal[msg.sender]-=a;'
         'bal[to]+=a;return true;} '
         'function transferFrom(address from,address to,uint256 a) '
         'external returns(bool){require(!blacklist[from]);'
         'require(allowance[from][msg.sender]>=a);'
         'allowance[from][msg.sender]-=a;bal[from]-=a;bal[to]+=a;'
         'return true;} }'),
    ("sol fee on both paths", "solidity",
     S + 'function transfer(address to,uint256 a) external returns(bool)'
         '{uint256 f=a*fee/100;bal[msg.sender]-=a;bal[to]+=a-f;'
         'return true;} '
         'function gift(address to,uint256 a) external '
         '{uint256 f=a*fee/100;bal[msg.sender]-=a;bal[to]+=a-f;} }'),
    ("sol role grant guarded", "solidity",
     S + 'mapping(address=>bool) public admins; '
         'modifier onlyOwner(){require(msg.sender==owner);_;} '
         'function grantAdmin(address u) external onlyOwner'
         '{require(u!=address(0));admins[u]=true;} }'),
    ("sol timelock only setter", "solidity",
     S + 'uint256 public delay; mapping(bytes32=>uint256) public eta; '
         'modifier onlyOwner(){require(msg.sender==owner);_;} '
         'function queue() external onlyOwner'
         '{eta[bytes32(0)]=block.timestamp+delay;} '
         'function setFee(uint256 f) external onlyTimelock'
         '{require(f<=1000);fee=f;} }'),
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
