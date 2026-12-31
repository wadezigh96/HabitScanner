#!/usr/bin/env python3
"""Seeded vulnerable/safe pairs Tron (phase 14). Seed, not holdout."""
import json, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import app, quantum_tron  # noqa

HDR = ('pragma solidity 0.8.24;\ncontract Vault {\n'
       ' address public owner;\n'
       ' modifier onlyOwner() { require(msg.sender == owner); _; }\n')

def ids(src):
    return {f["id"] for f in app.scan_tron_source(src)["findings"]}

PAIRS = [
 ("tx-origin", "deep-tron-tx-origin-auth",
  HDR + ' function withdraw() public { require(tx.origin == owner); payable(msg.sender).transfer(1); } }\n',
  HDR + ' function withdraw() public onlyOwner { payable(msg.sender).transfer(1); } }\n'),
 ("ecrecover-domain", "deep-tron-ecrecover-no-domain",
  HDR + ' function claim(bytes32 h, uint8 v, bytes32 r, bytes32 s) public { require(ecrecover(h, v, r, s) == owner); payable(msg.sender).transfer(1); } }\n',
  HDR + ' mapping(address => uint256) nonce; function claim(bytes32 h, uint8 v, bytes32 r, bytes32 s) public { bytes32 d = keccak256(abi.encode(block.chainid, address(this), nonce[msg.sender])); require(ecrecover(d, v, r, s) == owner); payable(msg.sender).transfer(1); } }\n'),
 ("issuer-control", "deep-tron-unguarded-issuer-control",
  HDR + ' mapping(address => bool) black; function addBlackList(address u) public { black[u] = true; } }\n',
  HDR + ' mapping(address => bool) black; function addBlackList(address u) public onlyOwner { black[u] = true; } }\n'),
 ("freeze-vote", "deep-tron-unguarded-freeze-vote",
  HDR + ' function stake(uint256 a) public { freezebalancev2(a, 1); } }\n',
  HDR + ' function stake(uint256 a) public onlyOwner { freezebalancev2(a, 1); } }\n'),
 ("trc10", "deep-tron-trc10-transfer-unguarded",
  HDR + ' function sweep(address payable to, uint256 amt, trcToken id) public { to.transferToken(amt, id); } }\n',
  HDR + ' function sweep(address payable to, uint256 amt) public onlyOwner { to.transferToken(amt, 1000001); } }\n'),
 ("trc10-tokenid", "deep-tron-trc10-tokenid-unchecked",
  HDR + ' mapping(address => uint256) credit; function buy() public payable { credit[msg.sender] += msg.tokenvalue; } }\n',
  HDR + ' mapping(address => uint256) credit; function buy() public payable { require(msg.tokenid == 1000001); credit[msg.sender] += msg.tokenvalue; } }\n'),
 ("block-random", "deep-tron-block-randomness",
  HDR + ' function draw() public { uint256 w = uint256(keccak256(abi.encode(blockhash(block.number - 1), block.timestamp))) % 10; if (w == 1) payable(msg.sender).transfer(1); } }\n',
  HDR + ' function draw(uint256 w) public onlyOwner { if (w == 1) payable(msg.sender).transfer(1); } }\n'),
 ("selfdestruct", "deep-tron-unguarded-selfdestruct",
  HDR + ' function kill(address payable to) public { selfdestruct(to); } }\n',
  HDR + ' function kill(address payable to) public onlyOwner { selfdestruct(to); } }\n'),
 ("infinite-approve", "deep-tron-infinite-approve-param",
  HDR + ' function go(address token, address spender) public { ITrc20(token).approve(spender, type(uint256).max); } }\ninterface ITrc20 { function approve(address, uint256) external returns (bool); }\n',
  HDR + ' function go(address token) public onlyOwner { ITrc20(token).approve(owner, 100); } }\ninterface ITrc20 { function approve(address, uint256) external returns (bool); }\n'),
]

QPAIRS = [
 ("quantum-tron-tx-origin-auth",
  HDR + ' function withdraw() public { require(tx.origin == owner); } }\n'),
 ("quantum-tron-unguarded-issuer",
  'pragma solidity 0.8.24;\ncontract T { function mint(address to, uint256 a) public {} }\n'),
 ("quantum-tron-owner-single-key",
  HDR + ' function withdraw() public onlyOwner {} }\n'),
 ("quantum-tron-issuer-controls",
  HDR + ' function mint(address to, uint256 a) public onlyOwner {} }\n'),
]

def run():
    rows, tp, fn, fp, tn = [], 0, 0, 0, 0
    for name, fid, vuln, safe in PAIRS:
        hit, clean = fid in ids(vuln), fid not in ids(safe)
        tp += hit; fn += not hit; fp += not clean; tn += clean
        rows.append({"class": name, "id": fid, "hit": hit, "safe_clean": clean})
    for fid, src in QPAIRS:
        hit = fid in {f["id"] for f in
                      quantum_tron.scan_quantum_tron(src)["findings"]}
        tp += hit; fn += not hit
        rows.append({"class": fid, "id": fid, "hit": hit, "safe_clean": None})
    return {"TP": tp, "FN": fn, "FP": fp, "TN": tn, "rows": rows}

if __name__ == "__main__":
    r = run(); print(json.dumps(r, indent=2) if "--json" in sys.argv else
          f"TP{r['TP']}/FN{r['FN']}/FP{r['FP']}/TN{r['TN']}")
