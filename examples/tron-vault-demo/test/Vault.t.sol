// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
import "../src/Vault.sol";
interface Vm { function prank(address) external; function prank(address, address) external; function deal(address, uint256) external; }
contract VaultTest {
    Vm constant vm = Vm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);
    address owner = address(0xA11CE);
    function test_attacker_drains() public {
        vm.deal(owner, 10 ether);
        vm.prank(owner);
        Vault v = new Vault{value: 4 ether}();
        Relay r = new Relay();
        // Owner tricked into calling Relay: tx.origin == owner.
        vm.prank(owner, owner);
        r.attack(address(v));
        require(address(r).balance == 4 ether, "not drained");
        require(address(v).balance == 0, "vault not empty");
    }
    function test_nonowner_origin_rejected() public {
        vm.deal(owner, 10 ether);
        vm.prank(owner);
        Vault v = new Vault{value: 4 ether}();
        Relay r = new Relay();
        address attacker = address(0xBAD);
        vm.prank(attacker, attacker);
        try r.attack(address(v)) { revert("nonowner drained"); }
        catch { require(address(v).balance == 4 ether, "lost"); }
    }
    function test_guarded_rejects_relay() public {
        vm.deal(owner, 10 ether);
        vm.prank(owner);
        GuardedVault v = new GuardedVault{value: 4 ether}();
        Relay r = new Relay();
        vm.prank(owner, owner);
        try r.attack(address(v)) { revert("guarded drained"); }
        catch { require(address(v).balance == 4 ether, "guarded lost"); }
    }
    function test_owner_withdraws_guarded() public {
        vm.deal(owner, 10 ether);
        vm.prank(owner);
        GuardedVault v = new GuardedVault{value: 4 ether}();
        uint256 before = owner.balance;
        vm.prank(owner);
        v.withdraw();
        require(owner.balance == before + 4 ether, "owner not paid");
    }
}
