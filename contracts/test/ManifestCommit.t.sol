// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {ManifestCommit} from "../src/ManifestCommit.sol";

contract ManifestCommitTest is Test {
    ManifestCommit mc;
    address owner = address(0xA11CE);
    address attacker = address(0xBAD);
    bytes32 salt = keccak256("photo-2026-12-11-0001");
    bytes body1 = bytes('{"urls":["https://storage-a.example.org/m/1.c2pa"],"version":1}');
    bytes body2 = bytes('{"urls":["https://storage-b.example.net/m/1.c2pa"],"version":2}');
    bytes evil = bytes('{"urls":["https://evil.example/m/1.c2pa"],"version":99}');

    function setUp() public {
        mc = new ManifestCommit();
    }

    function test_OwnerRegistersAndUpdates() public {
        vm.startPrank(owner);
        bytes32 k = mc.commit(salt, body1);
        assertEq(k, mc.keyOf(owner, salt));
        assertEq(mc.commitmentOf(k), keccak256(body1));
        mc.commit(salt, body2);
        assertEq(mc.commitmentOf(k), keccak256(body2));
        vm.stopPrank();
    }

    /// The identifier is fixed before registration (it is derived from owner and salt and can be
    /// embedded in the image). An attacker who reads it and registers first still cannot touch it.
    function test_SquattingIsImpossible() public {
        bytes32 victimKey = mc.keyOf(owner, salt);
        vm.prank(attacker);
        bytes32 attackerKey = mc.commit(salt, evil); // same salt, even before the owner
        assertTrue(attackerKey != victimKey);
        assertEq(mc.commitmentOf(victimKey), bytes32(0));
        vm.prank(owner);
        mc.commit(salt, body1);
        assertEq(mc.commitmentOf(victimKey), keccak256(body1));
    }

    /// Front-running: the attacker copies the owner's pending transaction and gets mined first.
    function test_FrontRunningGivesAttackerADifferentKey() public {
        vm.prank(attacker);
        mc.commit(salt, body1); // exact copy of the owner's calldata
        vm.prank(owner);
        mc.commit(salt, body1);
        assertEq(mc.commitmentOf(mc.keyOf(owner, salt)), keccak256(body1));
        assertTrue(mc.keyOf(attacker, salt) != mc.keyOf(owner, salt));
    }

    function test_CommitHashVariant() public {
        vm.prank(owner);
        bytes32 k = mc.commitHash(salt, keccak256(body1));
        assertEq(mc.commitmentOf(k), keccak256(body1));
    }
}
