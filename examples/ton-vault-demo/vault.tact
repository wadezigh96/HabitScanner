message Withdraw { }
contract Vault {
    owner: Address;
    init(owner: Address) { self.owner = owner; }
    receive(msg: Withdraw) {
        // GUARD
        send(SendParameters{to: sender(), value: 0, mode: SendRemainingBalance + SendDestroyIfZero, bounce: false});
    }
    get fun owner(): Address { return self.owner; }
}
