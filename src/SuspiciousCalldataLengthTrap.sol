// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {ITrap} from "drosera-contracts/interfaces/ITrap.sol";

contract SuspiciousCalldataLengthTrap is ITrap {
    
    constructor() {}
    
    function collect() external view returns (bytes memory) {
        return msg.data;
    }
    
    function shouldRespond(bytes[] calldata data) external pure returns (bool, bytes memory) {
        for (uint256 i = 0; i < data.length; i++) {
            bytes calldata currentData = data[i];
            uint256 length = currentData.length;
            
            if (length < 4) {
                return (true, abi.encode("CALLDATA_TOO_SHORT"));
            }
            
            bytes4 selector = bytes4(currentData[:4]);
            
            if (selector == 0xa9059cbb) {
                if (length != 68) {
                    return (true, abi.encode("INVALID_TRANSFER_LENGTH"));
                }
            }
            else if (selector == 0x095ea7b3) {
                if (length != 68) {
                    return (true, abi.encode("INVALID_APPROVE_LENGTH"));
                }
            }
            else if (selector == 0x23b872dd) {
                if (length != 100) {
                    return (true, abi.encode("INVALID_TRANSFERFROM_LENGTH"));
                }
            }
            else if (selector == 0x70a08231) {
                if (length != 36) {
                    return (true, abi.encode("INVALID_BALANCEOF_LENGTH"));
                }
            }
            else {
                if ((length - 4) % 32 != 0) {
                    return (true, abi.encode("INVALID_PARAMETER_LENGTH"));
                }
            }
        }
        
        return (false, abi.encode("ALL_CALLDATA_VALID"));
    }
}