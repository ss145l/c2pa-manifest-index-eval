// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {ManifestIndex, ManifestIndexLog} from "../src/ManifestIndex.sol";

contract ManifestIndexTest is Test {
    ManifestIndex idx;
    address owner = address(0xA11CE);
    address attacker = address(0xBAD);
    bytes32 key = keccak256("urn:c2pa:0b6e2a0c-1f7e-4c55-9d3a-6f1e2b7c9a10");
    bytes32 h1 = keccak256("manifest-bytes");
    string url1 = "https://storage-a.example.org/manifests/0b6e2a0c-1f7e-4c55-9d3a-6f1e2b7c9a10.c2pa";
    string url2 = "https://storage-b.example.net/m/0b6e2a0c-1f7e-4c55-9d3a-6f1e2b7c9a10.c2pa";

    function setUp() public {
        idx = new ManifestIndex();
    }

    function test_RegisterThenGet() public {
        vm.prank(owner);
        idx.register(key, h1, url1);
        (bytes32 mh, address reg, uint64 ver,, string memory urls) = idx.get(key);
        assertEq(mh, h1);
        assertEq(reg, owner);
        assertEq(ver, 1);
        assertEq(urls, url1);
    }

    function test_UpdateByRegistrant() public {
        vm.startPrank(owner);
        idx.register(key, h1, url1);
        idx.update(key, h1, url2, 2);
        vm.stopPrank();
        (,, uint64 ver,, string memory urls) = idx.get(key);
        assertEq(ver, 2);
        assertEq(urls, url2);
    }

    function test_RevertWhen_OtherAccountUpdates() public {
        vm.prank(owner);
        idx.register(key, h1, url1);
        vm.prank(attacker);
        vm.expectRevert(abi.encodeWithSelector(ManifestIndex.NotRegistrant.selector, key));
        idx.update(key, keccak256("evil"), "https://evil.example/x.c2pa", 2);
    }

    function test_RevertWhen_VersionDoesNotIncrease() public {
        vm.startPrank(owner);
        idx.register(key, h1, url1);
        idx.update(key, h1, url2, 5);
        vm.expectRevert(abi.encodeWithSelector(ManifestIndex.StaleVersion.selector, uint64(5), uint64(5)));
        idx.update(key, h1, url1, 5);
        vm.stopPrank();
    }

    /// H2-5: the ledger fixes the order of registration, but the first registrant is not
    /// necessarily the legitimate one. An attacker who sees the identifier (from the
    /// watermark, or from the pending transaction in the mempool) can register first.
    function test_SquattingByFirstRegistration() public {
        vm.prank(attacker);
        idx.register(key, keccak256("attacker-manifest"), "https://evil.example/x.c2pa");
        vm.prank(owner);
        vm.expectRevert(abi.encodeWithSelector(ManifestIndex.AlreadyRegistered.selector, key));
        idx.register(key, h1, url1);
        (, address reg,,,) = idx.get(key);
        assertEq(reg, attacker);
    }

    function test_LogVariantStoresOnlyHash() public {
        ManifestIndexLog lg = new ManifestIndexLog();
        vm.prank(owner);
        lg.register(key, h1, url1);
        (bytes32 mh,, uint64 ver, bytes32 uh) = lg.head(key);
        assertEq(mh, h1);
        assertEq(ver, 1);
        assertEq(uh, keccak256(bytes(url1)));
    }
}
