// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract CalldataResponseHandler {
    address public immutable guardian;
    event TrapTriggered(string reason, bytes4 selector, uint32 length, uint64 blockNo, address caller, address target, bytes32 dataHash);

    constructor(address _guardian) { guardian = _guardian; }

    function handle(bytes calldata payload) external {
        require(msg.sender == guardian, "unauthorized");
        (string memory reason, bytes4 sel, uint32 len, uint64 blk, address caller, address target, bytes32 h) =
            abi.decode(payload, (string, bytes4, uint32, uint64, address, address, bytes32));
        emit TrapTriggered(reason, sel, len, blk, caller, target, h);
    }
}
