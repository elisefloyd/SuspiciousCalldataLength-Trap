// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract CalldataResponseHandler {
    
    address public owner;
    
    event TrapTriggered(bool shouldRespond, bytes response);
    
    constructor() {
        owner = msg.sender;
    }
    
    modifier onlyOwner() {
        require(msg.sender == owner);
        _;
    }
    
    function processDetection(bool shouldRespond, bytes memory response) external onlyOwner {
        if (shouldRespond) {
            emit TrapTriggered(true, response);
            
        } else {
            emit TrapTriggered(false, response);
        }
    }
}