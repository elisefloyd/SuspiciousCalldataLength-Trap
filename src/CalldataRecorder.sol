// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract CalldataRecorder {
    struct Entry {
        bytes4 selector;
        uint32 length;
        bytes32 dataHash;
        uint64 blockNo;
        address caller;
        address target;
    }

    uint8 public constant SIZE = 8;
    Entry[SIZE] public ring;
    uint8 public head;

    event Recorded(bytes4 selector, uint32 length, bytes32 dataHash, uint64 blockNo, address caller, address target);

    function record(address target, bytes calldata data) external {
        bytes4 sel = data.length >= 4 ? bytes4(data[:4]) : bytes4(0);
        Entry memory e = Entry({
            selector: sel,
            length: uint32(data.length),
            dataHash: keccak256(data),
            blockNo: uint64(block.number),
            caller: msg.sender,
            target: target
        });
        ring[head] = e;
        head = (head + 1) % SIZE;
        emit Recorded(sel, e.length, e.dataHash, e.blockNo, e.caller, target);
    }

    function getAll() external view returns (Entry[SIZE] memory entries, uint8 nextIndex) {
        return (ring, head);
    }
}
