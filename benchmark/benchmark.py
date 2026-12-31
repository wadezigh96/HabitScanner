#!/usr/bin/env python3
"""Seeded FP/FN benchmark for HabitScanner Solidity scanning.

Each sample is labelled vulnerable or safe for one bug class. A sample
counts as "detected" when the scan reports at least one critical/high
finding. Per class we report TP/FN/FP/TN plus precision/recall/F1.

This is a regression seed set (includes the 2026-12-31 gap-audit
samples), NOT a holdout accuracy claim: never quote these numbers as
real-world precision/recall. Grow it with SmartBugs/SolidiFI/patched
pairs and keep a separate untouched holdout for honest measurement.

Usage: python3 benchmark/benchmark.py [--json]
"""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import app  # noqa: E402

HEAD = "pragma solidity 0.8.24;\n"

SAMPLES = [
    # --- access control: fake guards (gap audit 2026-12-31) ---
    ("access-control", "fake-guard-upgrade", True, HEAD + """
contract P { address public owner; address public implementation;
  function upgradeTo(address impl) external {
    bool isOwner = msg.sender == owner;
    implementation = impl;
  } }"""),
    ("access-control", "fake-guard-mint", True, HEAD + """
contract T { address public owner; uint256 public totalSupply;
  function mint(address to, uint256 amt) external {
    bool ok = msg.sender == owner;
    totalSupply += amt;
  } }"""),
    ("access-control", "fake-guard-setfee", True, HEAD + """
contract F { address public owner; uint256 public fee;
  function setFee(uint256 f) external {
    bool isAdmin = msg.sender == owner;
    fee = f;
  } }"""),
    ("access-control", "unguarded-mint", True, HEAD + """
contract T { uint256 public totalSupply;
  function mint(address to, uint256 amt) external { totalSupply += amt; } }"""),
    ("access-control", "safe-onlyowner", False, HEAD + """
contract F { address public owner; uint256 public fee;
  modifier onlyOwner() { require(msg.sender == owner); _; }
  function setFee(uint256 f) external onlyOwner { fee = f; } }"""),
    ("access-control", "safe-revert-guard-reversed", False, HEAD + """
contract F { address public owner; uint256 public fee;
  function setFee(uint256 f) external {
    if (owner != msg.sender) revert();
    fee = f;
  } }"""),
    ("access-control", "safe-revert-guard", False, HEAD + """
contract F { address public owner; uint256 public fee;
  function setFee(uint256 f) external {
    if (msg.sender != owner) revert();
    fee = f;
  } }"""),
    ("access-control", "safe-require-reversed", False, HEAD + """
contract F { address public owner; uint256 public fee;
  function setFee(uint256 f) external {
    require(owner == msg.sender, "not owner");
    fee = f;
  } }"""),
    ("access-control", "safe-bool-enforced", False, HEAD + """
contract F { address public owner; uint256 public fee;
  function setFee(uint256 f) external {
    bool isOwner = msg.sender == owner;
    require(isOwner, "not owner");
    fee = f;
  } }"""),
    # --- permit spender binding ---
    ("permit-binding", "permit-spender-not-bound", True, HEAD + """
contract T { mapping(address => uint256) public nonces;
  mapping(address => mapping(address => uint256)) public allowance;
  function permit(address owner, address spender, uint256 value,
                  uint256 deadline, uint8 v, bytes32 r, bytes32 s) external {
    require(block.timestamp <= deadline, "expired");
    bytes32 hash = keccak256(abi.encode(owner, value, nonces[owner]++, deadline));
    address signer = ecrecover(hash, v, r, s);
    require(signer == owner && signer != address(0), "bad sig");
    allowance[owner][spender] = value;
  } }"""),
    ("permit-binding", "permit-spender-bound", False, HEAD + """
contract T { mapping(address => uint256) public nonces;
  mapping(address => mapping(address => uint256)) public allowance;
  bytes32 public DOMAIN_SEPARATOR;
  function permit(address owner, address spender, uint256 value,
                  uint256 deadline, uint8 v, bytes32 r, bytes32 s) external {
    require(block.timestamp <= deadline, "expired");
    bytes32 hash = keccak256(abi.encode(DOMAIN_SEPARATOR, owner, spender,
                                        value, nonces[owner]++, deadline));
    address signer = ecrecover(hash, v, r, s);
    require(signer == owner && signer != address(0), "bad sig");
    allowance[owner][spender] = value;
  } }"""),
    # --- classic classes from the gap audit ---
    ("reentrancy", "cei-violation", True, HEAD + """
contract V { mapping(address => uint256) public balances;
  function withdraw() public {
    uint256 amt = balances[msg.sender];
    (bool ok, ) = msg.sender.call{value: amt}("");
    require(ok);
    balances[msg.sender] = 0;
  } }"""),
    ("reentrancy", "cei-safe", False, HEAD + """
contract V { mapping(address => uint256) public balances; bool locked;
  modifier nonReentrant() { require(!locked); locked = true; _; locked = false; }
  function withdraw() public nonReentrant {
    uint256 amt = balances[msg.sender];
    balances[msg.sender] = 0;
    (bool ok, ) = msg.sender.call{value: amt}("");
    require(ok);
  } }"""),
    ("delegatecall", "user-delegatecall", True, HEAD + """
contract X { function f(address target, bytes calldata data) external {
  target.delegatecall(data); } }"""),
    ("initialize", "reinitializable", True, HEAD + """
contract X { address public owner;
  function initialize(address o) external { owner = o; } }"""),
    ("oracle", "spot-price", True, HEAD + """
interface IPair { function getReserves() external view returns (uint112, uint112, uint32); }
contract O { IPair public pair;
  function price() public view returns (uint256) {
    (uint112 r0, uint112 r1, ) = pair.getReserves();
    return uint256(r1) * 1e18 / uint256(r0);
  } }"""),
    ("noise", "safe-oz-style", False, HEAD + """
contract Vault { address public owner; uint256 public fee; address public treasury;
  modifier onlyOwner() { require(msg.sender == owner); _; }
  function setFee(uint256 f) external onlyOwner { fee = f; }
  function setTreasury(address t) external onlyOwner {
    require(t != address(0), "zero");
    treasury = t;
  } }"""),

    # --- phase 2: arbitrary call / allowance spend (holdout) ---
    ("arbitrary-call", "route-execute", True, HEAD + """
contract Z { struct Step { address target; bytes data; }
  function execute(Step[] calldata steps) external {
    for (uint i = 0; i < steps.length; i++) {
      (bool ok, ) = steps[i].target.call(steps[i].data);
      require(ok);
    } } }"""),
    ("arbitrary-call", "guarded-execute", False, HEAD + """
contract Z { address public owner;
  modifier onlyOwner() { require(msg.sender == owner); _; }
  function execute(address target, bytes calldata data)
      external onlyOwner {
    (bool ok, ) = target.call(data); require(ok);
  } }"""),
    ("allowance-spend", "buy-for-victim", True, HEAD + """
interface T { function transferFrom(address, address, uint256)
  external returns (bool); }
contract B { T public token;
  function buyFor(address user, uint256 amt) external {
    token.transferFrom(user, msg.sender, amt);
  } }"""),
    ("allowance-spend", "buy-own-funds", False, HEAD + """
interface T { function transferFrom(address, address, uint256)
  external returns (bool); }
contract B { T public token;
  function buy(uint256 amt) external {
    token.transferFrom(msg.sender, address(this), amt);
  } }"""),
    # --- phase 2: accounting ---
    ("accounting", "vault-share-inflation", True, HEAD + """
interface T { function balanceOf(address) external view
  returns (uint256); }
contract V { T public asset; uint256 public totalSupply;
  mapping(address => uint256) public shares;
  function deposit(uint256 assets) external returns (uint256 s) {
    s = assets * totalSupply / asset.balanceOf(address(this));
    shares[msg.sender] += s; totalSupply += s;
  } }"""),
    ("accounting", "withdraw-no-burn", True, HEAD + """
interface T { function transfer(address, uint256) external
  returns (bool); }
contract V { T public token;
  mapping(address => uint256) public shares;
  function withdrawInvestment(uint256 amt) external {
    token.transfer(msg.sender, amt);
  } }"""),
    ("accounting", "withdraw-burns-shares", False, HEAD + """
interface T { function transfer(address, uint256) external
  returns (bool); }
contract V { T public token;
  mapping(address => uint256) public shares;
  function withdraw(uint256 amt) external {
    shares[msg.sender] -= amt;
    token.transfer(msg.sender, amt);
  } }"""),
    # --- phase 2: admin-named / config setter ---
    ("access-control", "buy-by-admin", True, HEAD + """
contract M { uint256 public price;
  function buyBYAdmin(address to, uint256 amt) external payable {
    price = amt;
  } }"""),
    ("access-control", "set-trusted-forwarder", True, HEAD + """
contract C { address public trustedForwarder;
  function setTrustedForwarder(address f) external {
    trustedForwarder = f;
  } }"""),
    ("access-control", "bare-set-address", True, HEAD + """
contract P { address public token;
  function set(address t) external { token = t; } }"""),
    # --- phase 2: signature / permit token ---
    ("signature", "permit-token-not-confirmed", True, HEAD + """
interface T { function permit(address, address, uint256, uint256,
    uint8, bytes32, bytes32) external;
  function transferFrom(address, address, uint256) external
    returns (bool); }
contract R {
  function pull(address token, address owner, uint256 amt,
      uint256 dl, uint8 v, bytes32 r, bytes32 s) external {
    T(token).permit(owner, address(this), amt, dl, v, r, s);
    T(token).transferFrom(owner, msg.sender, amt);
  } }"""),
    ("signature", "dai-style-permit", False, HEAD + """
contract D { mapping(address => uint256) public nonces;
  mapping(address => mapping(address => uint256)) public allowance;
  bytes32 public DOMAIN_SEPARATOR;
  function permit(address holder, address spender, uint256 value,
      uint256 deadline, uint8 v, bytes32 r, bytes32 s) external {
    require(block.timestamp <= deadline);
    bytes32 hash = keccak256(abi.encode(DOMAIN_SEPARATOR, holder,
        spender, value, nonces[holder]++, deadline));
    require(holder == ecrecover(hash, v, r, s));
    allowance[holder][spender] = value;
  } }"""),
    # --- phase 5: logic/accounting holdout (point 5) ---
    ("accounting", "solvency-after-payout", True, HEAD + """
interface T { function transfer(address, uint256) external
  returns (bool); }
interface Tr { function isSolvent(address, address, bool) external
  view returns (bool, uint256); }
contract M { T public lp; Tr public treasure;
  mapping(address => uint256) public amount;
  function emergencyWithdraw(uint256 pid) public {
    lp.transfer(msg.sender, amount[msg.sender]);
    amount[msg.sender] = 0;
    (bool ok,) = treasure.isSolvent(msg.sender, address(lp), true);
    require(ok);
  } }"""),
    ("accounting", "solvency-before-payout", False, HEAD + """
interface T { function transfer(address, uint256) external
  returns (bool); }
interface Tr { function isSolvent(address, address, bool) external
  view returns (bool, uint256); }
contract M { T public lp; Tr public treasure;
  mapping(address => uint256) public amount;
  function emergencyWithdraw(uint256 pid) public {
    (bool ok,) = treasure.isSolvent(msg.sender, address(lp), true);
    require(ok);
    uint256 amt = amount[msg.sender];
    amount[msg.sender] = 0;
    lp.transfer(msg.sender, amt);
  } }"""),
    ("accounting", "claim-epoch-repeat", True, HEAD + """
interface T { function transfer(address, uint256) external
  returns (bool); }
contract R { T public token;
  mapping(uint256 => uint256) public rewardPerEpoch;
  function claimMultiple(uint256[] calldata epoches, address to)
      external {
    uint256 total;
    for (uint i = 0; i < epoches.length; i++)
      total += rewardPerEpoch[epoches[i]];
    token.transfer(to, total);
  } }"""),
    ("accounting", "claim-epoch-marked", False, HEAD + """
interface T { function transfer(address, uint256) external
  returns (bool); }
contract R { T public token;
  mapping(uint256 => uint256) public rewardPerEpoch;
  mapping(uint256 => mapping(address => bool)) public claimed;
  function claimMultiple(uint256[] calldata epoches, address to)
      external {
    uint256 total;
    for (uint i = 0; i < epoches.length; i++) {
      require(!claimed[epoches[i]][msg.sender]);
      claimed[epoches[i]][msg.sender] = true;
      total += rewardPerEpoch[epoches[i]];
    }
    token.transfer(to, total);
  } }"""),
    ("logic", "unvalidated-otoken-liquidate", True, HEAD + """
interface O { function underlying() external view returns (address);
  function borrowBalanceCurrent(address) external returns (uint256);
  function liquidateBorrow(address, uint256, address) external
    returns (uint256); }
contract L {
  function liquidateWithSingleRepay(address borrower,
      address oTokenCollateral, address oTokenRepay,
      uint256 repayAmount) external {
    uint256 borrowed = O(oTokenRepay).borrowBalanceCurrent(borrower);
    O(oTokenRepay).liquidateBorrow(borrower, borrowed,
                                   oTokenCollateral);
  } }"""),
    ("accounting", "internal-live-reserve-mismatch", True, HEAD + """
interface T { function balanceOf(address) external view
    returns (uint256);
  function transfer(address, uint256) external returns (bool); }
contract E { T public quoteToken;
  struct Internal { uint256 quoteTokenReserveQty; uint256 kLast; }
  Internal public internalBalances;
  uint256 public totalSupplyOfLiquidityTokens;
  function removeLiquidity(uint256 liquidity) external {
    uint256 reserveQty = quoteToken.balanceOf(address(this));
    uint256 toReturn = liquidity * reserveQty
      / totalSupplyOfLiquidityTokens;
    internalBalances.quoteTokenReserveQty -= toReturn;
    quoteToken.transfer(msg.sender, toReturn);
  } }"""),
    # --- phase 2: safe controls (precision) ---
    ("noise", "weth-like-old-solidity",
     False, "pragma solidity 0.4.19;\n" + """
contract W { mapping(address => uint256) public balanceOf;
  function deposit() public payable {
    balanceOf[msg.sender] += msg.value;
  }
  function withdraw(uint256 wad) public {
    require(balanceOf[msg.sender] >= wad);
    balanceOf[msg.sender] -= wad;
    msg.sender.transfer(wad);
  } }"""),
    # --- holdout6 miss classes (general shapes) ---
    ("reentrancy", "token-out-then-debt-write", True, HEAD + """
contract V { mapping(address=>uint) public debt;
  mapping(address=>uint) public collateral; IERC20 token;
  function borrow(uint amount) external {
    require(collateral[msg.sender] >= amount);
    token.transfer(msg.sender, amount);
    debt[msg.sender] += amount; } }
interface IERC20 { function transfer(address,uint) external
  returns (bool); }"""),
    ("claim-unbound", "claim-amount-unbound", True, HEAD + """
contract D { IERC20 token; mapping(address=>bool) claimed;
  function claim(uint256 amount) external {
    require(!claimed[msg.sender]); claimed[msg.sender] = true;
    token.transfer(msg.sender, amount); } }
interface IERC20 { function transfer(address,uint) external
  returns (bool); }"""),
    ("claim-unbound", "claim-recorded-safe", False, HEAD + """
contract D { IERC20 token; mapping(address=>uint) claimable;
  function claim(uint256 amount) external {
    require(amount <= claimable[msg.sender]);
    claimable[msg.sender] -= amount;
    token.transfer(msg.sender, amount); } }
interface IERC20 { function transfer(address,uint) external
  returns (bool); }"""),
    ("router-target", "facet-approve-call-unvalidated", True, HEAD + """
contract Facet { struct SwapData { address callTo; address approveTo;
    bytes callData; uint amount; } IERC20 token;
  function swap(SwapData calldata d) external {
    token.approve(d.approveTo, d.amount);
    (bool ok,) = d.callTo.call(d.callData); require(ok); } }
interface IERC20 { function approve(address,uint) external
  returns (bool); }"""),
    ("router-target", "facet-allowlisted-safe", False, HEAD + """
contract Facet { struct SwapData { address callTo; address approveTo;
    bytes callData; uint amount; } IERC20 token;
  mapping(address=>bool) allowedTarget;
  function swap(SwapData calldata d) external {
    require(allowedTarget[d.callTo]);
    require(allowedTarget[d.approveTo]);
    token.approve(d.approveTo, d.amount);
    (bool ok,) = d.callTo.call(d.callData); require(ok); } }
interface IERC20 { function approve(address,uint) external
  returns (bool); }"""),
    ("spot-oracle", "spot-reserves-borrow", True, HEAD + """
contract L { IPair pair; mapping(address=>uint) collateral;
  mapping(address=>uint) debt;
  function borrow(uint amount) external {
    (uint r0, uint r1,) = pair.getReserves();
    uint price = r1 * 1e18 / r0;
    require(collateral[msg.sender] * price >= amount);
    debt[msg.sender] += amount; } }
interface IPair { function getReserves() external view
  returns (uint,uint,uint); }"""),
]


def detected(result):
    return any(f["severity"] in ("critical", "high")
               for f in result["findings"])


def run():
    per_class = {}
    rows = []
    for cls, name, vuln, src in SAMPLES:
        result = app.scan_solidity(src)
        det = detected(result)
        outcome = ("TP" if det else "FN") if vuln else ("FP" if det else "TN")
        rows.append({"class": cls, "name": name, "vulnerable": vuln,
                     "detected": det, "outcome": outcome,
                     "score": result.get("score"),
                     "findings": [f["id"] + ":" + f["severity"]
                                  for f in result["findings"]]})
        c = per_class.setdefault(cls, {"TP": 0, "FN": 0, "FP": 0, "TN": 0})
        c[outcome] += 1
    for c in per_class.values():
        tp, fn, fp = c["TP"], c["FN"], c["FP"]
        c["precision"] = round(tp / (tp + fp), 3) if tp + fp else None
        c["recall"] = round(tp / (tp + fn), 3) if tp + fn else None
        p, r = c["precision"], c["recall"]
        c["f1"] = round(2 * p * r / (p + r), 3) if p and r else None
    total = {k: sum(c[k] for c in per_class.values())
             for k in ("TP", "FN", "FP", "TN")}
    return {"samples": rows, "per_class": per_class, "total": total}


if __name__ == "__main__":
    out = run()
    if "--json" in sys.argv:
        print(json.dumps(out, indent=2))
    else:
        for row in out["samples"]:
            print(f"{row['outcome']} {row['class']}/{row['name']} "
                  f"score={row['score']} {row['findings']}")
        print()
        for cls, c in sorted(out["per_class"].items()):
            print(f"{cls}: TP={c['TP']} FN={c['FN']} FP={c['FP']} "
                  f"TN={c['TN']} precision={c['precision']} "
                  f"recall={c['recall']} f1={c['f1']}")
        print("TOTAL:", out["total"])
