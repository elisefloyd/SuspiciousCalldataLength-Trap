// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface ITrap {
    function collect() external view returns (bytes memory);
    function shouldRespond(bytes[] calldata data) external pure returns (bool, bytes memory);
}

interface IRecorder {
    struct Entry { bytes4 selector; uint32 length; bytes32 dataHash; uint64 blockNo; address caller; address target; }
    function SIZE() external view returns (uint8);
    function getAll() external view returns (IRecorder.Entry[8] memory entries, uint8 head);
}

contract SuspiciousCalldataLengthTrap is ITrap {
    address public immutable RECORDER;

    constructor(address recorder) { RECORDER = recorder; }

    function collect() external view override returns (bytes memory) {
        (IRecorder.Entry[8] memory entries, uint8 head) = IRecorder(RECORDER).getAll();
        uint8 size = IRecorder(RECORDER).SIZE();
        uint8 idx = (head + size - 1) % size;
        IRecorder.Entry memory e = entries[idx];
        return abi.encode(e.selector, e.length, e.dataHash, e.blockNo, e.caller, e.target);
    }

    function shouldRespond(bytes[] calldata data)
        external
        pure
        override
        returns (bool, bytes memory)
    {
        if (data.length == 0) return (false, bytes("no_data"));
        (bytes4 sel, uint32 len, bytes32 h, uint64 blk, address caller, address target) =
            abi.decode(data[0], (bytes4, uint32, bytes32, uint64, address, address));

        if (len < 4) {
            return (true, abi.encode("CALLDATA_TOO_SHORT", sel, len, blk, caller, target, h));
        }

        if (sel == 0xa9059cbb) {
            if (len != 4 + 32*2) return (true, abi.encode("INVALID_TRANSFER_LENGTH", sel, len, blk, caller, target, h));
            return (false, bytes(""));
        }
        if (sel == 0x095ea7b3) {
            if (len != 4 + 32*2) return (true, abi.encode("INVALID_APPROVE_LENGTH", sel, len, blk, caller, target, h));
            return (false, bytes(""));
        }
        if (sel == 0x23b872dd) {
            if (len != 4 + 32*3) return (true, abi.encode("INVALID_TRANSFERFROM_LENGTH", sel, len, blk, caller, target, h));
            return (false, bytes(""));
        }
        if (sel == 0x70a08231) {
            if (len != 4 + 32*1) return (true, abi.encode("INVALID_BALANCEOF_LENGTH", sel, len, blk, caller, target, h));
            return (false, bytes(""));
        }

        if ((len - 4) % 32 != 0) {
            return (true, abi.encode("INVALID_PARAMETER_LENGTH", sel, len, blk, caller, target, h));
        }

        return (false, bytes(""));
    }
}
