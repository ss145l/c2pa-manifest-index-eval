// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {ManifestRegistry} from "../src/ManifestRegistry.sol";

/// Stolen registration key: the attacker holds the owner's key, not the guardians' keys.
contract ManifestRegistryTest is Test {
    ManifestRegistry reg;
    address owner = address(0xA11CE);
    address thief = owner; // the thief signs with the stolen owner key
    address newKey = address(0x0E3);
    address g1 = address(0x61);
    address g2 = address(0x62);
    address g3 = address(0x63);
    address[3] gs;
    bytes32 salt = keccak256(abi.encode(keccak256("c2pa-signer-fingerprint"), uint256(7)));
    bytes good = bytes('{"urls":["https://storage-b.example.net/m/1.c2pa"],"version":2}');
    bytes evil1 = bytes('{"urls":["https://evil.example/1"],"version":90}');
    bytes evil2 = bytes('{"urls":["https://evil.example/2"],"version":91}');
    bytes evil3 = bytes('{"urls":["https://evil.example/3"],"version":92}');
    bytes fixedBody = bytes('{"urls":["https://storage-b.example.net/m/1.c2pa"],"version":100}');

    function setUp() public {
        reg = new ManifestRegistry();
        gs = [g1, g2, g3];
    }

    function _register(uint64 delay, bool batch) internal returns (bytes12 id) {
        vm.prank(owner);
        id = reg.register(salt, good, gs, delay, batch);
    }

    function _recover(bytes12 id) internal {
        vm.prank(g1);
        reg.approveRecover(id, newKey, fixedBody, gs);
        vm.prank(g3);
        reg.approveRecover(id, newKey, fixedBody, gs);
    }

    function test_IdentifierIs96BitsAndBoundToOwner() public {
        bytes12 id = _register(0, true);
        assertEq(id, bytes12(keccak256(abi.encode(owner, salt))));
        vm.prank(address(0xBAD));
        bytes12 other = reg.register(salt, evil1, gs, 0, true); // same salt, different key
        assertTrue(other != id);
    }

    function test_Immediate_StolenKeyRedirectsAtOnce_RecoveryRestores() public {
        bytes12 id = _register(0, true);
        vm.prank(thief);
        reg.propose(id, evil1);
        assertEq(reg.commitmentOf(id), keccak256(evil1)); // effective at once
        _recover(id);
        assertEq(reg.commitmentOf(id), keccak256(fixedBody));
        assertEq(reg.controllerOf(id), newKey);
        vm.prank(thief);
        vm.expectRevert(abi.encodeWithSelector(ManifestRegistry.NotController.selector, id));
        reg.propose(id, evil2);
    }

    function test_Delayed_LegitUpdateWaitsW() public {
        bytes12 id = _register(1 days, true);
        vm.prank(owner);
        uint256 pid = reg.propose(id, fixedBody);
        vm.expectRevert(abi.encodeWithSelector(ManifestRegistry.TooEarly.selector, id, pid));
        reg.execute(id, pid);
        vm.warp(block.timestamp + 1 days);
        reg.execute(id, pid);
        assertEq(reg.commitmentOf(id), keccak256(fixedBody));
    }

    /// Individual rejection: recovery replaces the key but the thief's pending changes stay alive.
    /// One that the guardians did not reject in time goes through after the recovery.
    function test_Individual_UnrejectedPendingSurvivesRecovery() public {
        bytes12 id = _register(1 days, false);
        vm.startPrank(thief);
        uint256 p1 = reg.propose(id, evil1);
        uint256 p2 = reg.propose(id, evil2);
        uint256 p3 = reg.propose(id, evil3);
        vm.stopPrank();
        _recover(id);
        vm.prank(g1);
        reg.approveReject(id, p1, gs);
        vm.prank(g2);
        reg.approveReject(id, p1, gs);
        vm.prank(g1);
        reg.approveReject(id, p2, gs);
        vm.prank(g2);
        reg.approveReject(id, p2, gs);
        vm.warp(block.timestamp + 1 days);
        reg.execute(id, p3); // not rejected: the thief's change wins after the recovery
        assertEq(reg.commitmentOf(id), keccak256(evil3));
    }

    /// Batch invalidation: one recovery (two approvals) voids every pending change of the old key.
    function test_Batch_RecoveryVoidsAllPending() public {
        bytes12 id = _register(1 days, true);
        vm.startPrank(thief);
        uint256 p1 = reg.propose(id, evil1);
        uint256 p2 = reg.propose(id, evil2);
        uint256 p3 = reg.propose(id, evil3);
        vm.stopPrank();
        _recover(id);
        vm.warp(block.timestamp + 1 days);
        vm.expectRevert(abi.encodeWithSelector(ManifestRegistry.Invalidated.selector, id, p1));
        reg.execute(id, p1);
        vm.expectRevert(abi.encodeWithSelector(ManifestRegistry.Invalidated.selector, id, p2));
        reg.execute(id, p2);
        vm.expectRevert(abi.encodeWithSelector(ManifestRegistry.Invalidated.selector, id, p3));
        reg.execute(id, p3);
        assertEq(reg.commitmentOf(id), keccak256(fixedBody));
    }

    function test_OneApprovalIsNotEnough() public {
        bytes12 id = _register(0, true);
        vm.prank(g1);
        reg.approveRecover(id, newKey, fixedBody, gs);
        vm.prank(g1); // the same guardian twice still counts once
        reg.approveRecover(id, newKey, fixedBody, gs);
        assertEq(reg.controllerOf(id), owner);
    }

    function test_ThiefCannotActAsGuardian() public {
        bytes12 id = _register(0, true);
        vm.prank(thief);
        vm.expectRevert(abi.encodeWithSelector(ManifestRegistry.NotGuardian.selector, id));
        reg.approveRecover(id, thief, evil1, gs);
        address[3] memory fake = [thief, address(0xBAD), address(0xBAD2)];
        vm.prank(thief);
        vm.expectRevert(abi.encodeWithSelector(ManifestRegistry.BadGuardians.selector, id));
        reg.approveRecover(id, thief, evil1, fake);
    }
}
