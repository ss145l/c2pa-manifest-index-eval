// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Script, console} from "forge-std/Script.sol";
import {ManifestCommit} from "../src/ManifestCommit.sol";
import {ManifestRegistry} from "../src/ManifestRegistry.sol";

/// forge script script/Deploy.s.sol --rpc-url $SEPOLIA_RPC_URL --private-key $PRIVATE_KEY --broadcast
/// Deploys both proposed contracts and makes one sample commit, so that gas and inclusion time on
/// the real network can be read from the broadcast receipts (broadcast/Deploy.s.sol/<chainid>/).
contract Deploy is Script {
    function run() external {
        vm.startBroadcast();
        ManifestCommit mc = new ManifestCommit();
        ManifestRegistry mr = new ManifestRegistry();
        bytes32 salt = keccak256(abi.encode(block.timestamp, msg.sender));
        bytes32 key = mc.commit(salt, bytes('{"urls":["https://storage-a.example.org/m/sample.c2pa"],"version":1}'));
        vm.stopBroadcast();
        console.log("ManifestCommit  ", address(mc));
        console.log("ManifestRegistry", address(mr));
        console.logBytes32(key);
    }
}
