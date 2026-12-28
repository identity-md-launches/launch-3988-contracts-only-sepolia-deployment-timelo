// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Test} from "forge-std/Test.sol";
import {TimeLockMerkleDropH16} from "../src/TimeLockMerkleDropH16.sol";

/// @notice Exercises the compiled claim code with real multi-leaf Merkle proofs.
///
/// @dev The tree behind the production MERKLE_ROOT is not in this repository, so no real proof against it
/// can be built here. These tests take the runtime bytecode exactly as compiled, replace the 32-byte root
/// constant with the root of a tree built in the test, and place the result at a fresh address with
/// `vm.etch`. Every other byte is the production code, so the proof walk, the bitmap, the records and the
/// time lock that run here are the ones that will be deployed.
///
/// The leaf encoding used below, keccak256(bytes.concat(keccak256(abi.encode(index, account)))), is an
/// illustration only: the contract takes the leaf as an opaque bytes32 and the real encoding is whatever
/// the publisher of the tree used.
contract TimeLockMerkleDropH16ProofsTest is Test {
    uint256 internal constant UNLOCK_AT = 1_798_707_600;
    uint256 internal constant EXPIRES_AT = 1_798_794_000;
    bytes32 internal constant ROOT = 0x05eb6cadd39c90a55c030f3a1026ed500c93b7bf2146f0ed56d5f678427ce825;

    uint256 internal constant LEAVES = 5;

    TimeLockMerkleDropH16 internal drop;
    bytes32 internal treeRoot;
    address[] internal accounts;
    bytes32[] internal leaves;

    function setUp() public {
        for (uint256 i; i < LEAVES; ++i) {
            accounts.push(makeAddr(string.concat("account ", vm.toString(i))));
            leaves.push(_leaf(i, accounts[i]));
        }
        (treeRoot,) = _tree(leaves, 0);
        drop = _dropWithRoot(treeRoot);
    }

    // ---------------------------------------------------------------------------------------------
    // Helpers
    // ---------------------------------------------------------------------------------------------

    function _leaf(uint256 index, address account) internal pure returns (bytes32) {
        return keccak256(bytes.concat(keccak256(abi.encode(index, account))));
    }

    function _hashPair(bytes32 a, bytes32 b) internal pure returns (bytes32) {
        return a < b ? keccak256(abi.encode(a, b)) : keccak256(abi.encode(b, a));
    }

    /// @dev Sorted-pair keccak256 tree; an unpaired node is carried up unchanged. Returns the root and the
    /// proof for `nodes[target]`.
    function _tree(bytes32[] memory nodes, uint256 target)
        internal
        pure
        returns (bytes32 root, bytes32[] memory proof)
    {
        bytes32[] memory level = nodes;
        bytes32[] memory siblings = new bytes32[](64);
        uint256 count;
        uint256 position = target;
        while (level.length > 1) {
            uint256 n = level.length;
            bytes32[] memory up = new bytes32[]((n + 1) / 2);
            for (uint256 i; i < n; i += 2) {
                up[i / 2] = i + 1 < n ? _hashPair(level[i], level[i + 1]) : level[i];
            }
            uint256 sibling = position ^ 1;
            if (sibling < n) siblings[count++] = level[sibling];
            position /= 2;
            level = up;
        }
        root = level[0];
        proof = new bytes32[](count);
        for (uint256 i; i < count; ++i) {
            proof[i] = siblings[i];
        }
    }

    /// @dev The production runtime with only its MERKLE_ROOT constant replaced.
    function _dropWithRoot(bytes32 newRoot) internal returns (TimeLockMerkleDropH16 patched) {
        bytes memory code = address(new TimeLockMerkleDropH16()).code;
        uint256 replaced;
        for (uint256 i; i + 32 <= code.length; ++i) {
            bytes32 word;
            assembly ("memory-safe") {
                word := mload(add(add(code, 32), i))
            }
            if (word != ROOT) continue;
            assembly ("memory-safe") {
                mstore(add(add(code, 32), i), newRoot)
            }
            ++replaced;
            i += 31;
        }
        assertGt(replaced, 0, "root constant not found in runtime");

        address at = address(uint160(uint256(keccak256(abi.encode("patched drop", newRoot)))));
        vm.etch(at, code);
        patched = TimeLockMerkleDropH16(payable(at));
        assertEq(patched.MERKLE_ROOT(), newRoot);
        assertEq(patched.UNLOCK_AT(), UNLOCK_AT);
        assertEq(patched.EXPIRES_AT(), EXPIRES_AT);
    }

    function _proof(uint256 i) internal view returns (bytes32[] memory proof) {
        (, proof) = _tree(leaves, i);
    }

    // ---------------------------------------------------------------------------------------------
    // Real proofs
    // ---------------------------------------------------------------------------------------------

    function test_everyLeafVerifiesAndClaimsAcrossTheWindow() public {
        uint256[5] memory times = [UNLOCK_AT, UNLOCK_AT + 1, UNLOCK_AT + 12 hours, EXPIRES_AT - 2, EXPIRES_AT - 1];
        for (uint256 i; i < LEAVES; ++i) {
            bytes32[] memory proof = _proof(i);
            assertGt(proof.length, 0);
            assertTrue(drop.verifyLeaf(leaves[i], proof));

            vm.warp(times[i]);
            vm.expectEmit(true, true, true, true, address(drop));
            emit TimeLockMerkleDropH16.DropClaimed(16, i, accounts[i], leaves[i], uint64(times[i]));
            vm.prank(accounts[i]);
            drop.claim(i, leaves[i], proof);

            assertTrue(drop.isClaimed(i));
            (address claimant, bytes32 leaf, uint64 claimedAt) = drop.claimRecord(i);
            assertEq(claimant, accounts[i]);
            assertEq(leaf, leaves[i]);
            assertEq(claimedAt, times[i]);
        }
    }

    function test_realProofIsStillTimeLocked() public {
        bytes32[] memory proof = _proof(2);

        vm.warp(UNLOCK_AT - 1);
        vm.expectRevert(TimeLockMerkleDropH16.NotYetUnlocked.selector);
        vm.prank(accounts[2]);
        drop.claim(2, leaves[2], proof);

        vm.warp(EXPIRES_AT);
        vm.expectRevert(TimeLockMerkleDropH16.DropExpired.selector);
        vm.prank(accounts[2]);
        drop.claim(2, leaves[2], proof);
        assertFalse(drop.isClaimed(2));
    }

    function test_realProofCannotClaimTheSameIndexTwice() public {
        bytes32[] memory proof = _proof(1);
        vm.warp(UNLOCK_AT);
        vm.prank(accounts[1]);
        drop.claim(1, leaves[1], proof);

        vm.expectRevert(TimeLockMerkleDropH16.AlreadyClaimed.selector);
        vm.prank(accounts[1]);
        drop.claim(1, leaves[1], proof);
    }

    function test_proofOfAnotherLeafIsRejected() public {
        vm.warp(UNLOCK_AT);
        vm.expectRevert(TimeLockMerkleDropH16.InvalidProof.selector);
        drop.claim(0, leaves[0], _proof(3));
        assertFalse(drop.verifyLeaf(leaves[0], _proof(3)));
    }

    function test_leafOutsideTheTreeIsRejected() public {
        vm.warp(UNLOCK_AT);
        bytes32 outsider = _leaf(0, makeAddr("outsider"));
        vm.expectRevert(TimeLockMerkleDropH16.InvalidProof.selector);
        drop.claim(0, outsider, _proof(0));
    }

    function test_truncatedAndExtendedProofsAreRejected() public {
        vm.warp(UNLOCK_AT);
        bytes32[] memory proof = _proof(0);

        bytes32[] memory shorter = new bytes32[](proof.length - 1);
        bytes32[] memory longer = new bytes32[](proof.length + 1);
        for (uint256 i; i < proof.length; ++i) {
            if (i < shorter.length) shorter[i] = proof[i];
            longer[i] = proof[i];
        }
        longer[proof.length] = keccak256("extra sibling");

        vm.expectRevert(TimeLockMerkleDropH16.InvalidProof.selector);
        drop.claim(0, leaves[0], shorter);
        vm.expectRevert(TimeLockMerkleDropH16.InvalidProof.selector);
        drop.claim(0, leaves[0], longer);
        vm.expectRevert(TimeLockMerkleDropH16.InvalidProof.selector);
        drop.claim(0, leaves[0], new bytes32[](0));
    }

    /// @dev The production root means nothing to a contract carrying another root, and the reverse.
    function test_proofsDoNotCarryOverBetweenRoots() public {
        vm.warp(UNLOCK_AT);
        vm.expectRevert(TimeLockMerkleDropH16.InvalidProof.selector);
        drop.claim(0, ROOT, new bytes32[](0));

        TimeLockMerkleDropH16 production = new TimeLockMerkleDropH16();
        assertFalse(production.verifyLeaf(leaves[0], _proof(0)));
        vm.expectRevert(TimeLockMerkleDropH16.InvalidProof.selector);
        production.claim(0, leaves[0], _proof(0));
    }

    function testFuzz_anyLeafOfAnyTreeClaims(uint256 seed, uint256 size, uint256 pick, uint256 timestamp) public {
        size = bound(size, 1, 40);
        pick = bound(pick, 0, size - 1);
        timestamp = bound(timestamp, UNLOCK_AT, EXPIRES_AT - 1);

        bytes32[] memory nodes = new bytes32[](size);
        for (uint256 i; i < size; ++i) {
            nodes[i] = keccak256(abi.encode(seed, i));
        }
        (bytes32 root, bytes32[] memory proof) = _tree(nodes, pick);
        TimeLockMerkleDropH16 patched = _dropWithRoot(root);

        vm.warp(timestamp);
        address claimant = makeAddr("claimant");
        vm.prank(claimant);
        patched.claim(pick, nodes[pick], proof);

        assertTrue(patched.isClaimed(pick));
        (address recorded, bytes32 leaf, uint64 claimedAt) = patched.claimRecord(pick);
        assertEq(recorded, claimant);
        assertEq(leaf, nodes[pick]);
        assertEq(claimedAt, timestamp);
    }

    function testFuzz_tamperedProofIsRejected(uint256 pick, uint256 position, uint8 bit) public {
        pick = bound(pick, 0, LEAVES - 1);
        bytes32[] memory proof = _proof(pick);
        position = bound(position, 0, proof.length - 1);
        proof[position] ^= bytes32(uint256(1) << bit);

        vm.warp(UNLOCK_AT);
        assertFalse(drop.verifyLeaf(leaves[pick], proof));
        vm.expectRevert(TimeLockMerkleDropH16.InvalidProof.selector);
        vm.prank(accounts[pick]);
        drop.claim(pick, leaves[pick], proof);
    }

    function testFuzz_tamperedLeafIsRejected(uint256 pick, uint8 bit) public {
        pick = bound(pick, 0, LEAVES - 1);
        bytes32 leaf = leaves[pick] ^ bytes32(uint256(1) << bit);

        vm.warp(UNLOCK_AT);
        vm.expectRevert(TimeLockMerkleDropH16.InvalidProof.selector);
        drop.claim(pick, leaf, _proof(pick));
    }

    // ---------------------------------------------------------------------------------------------
    // Known properties of the specified interface (README "Known properties")
    // ---------------------------------------------------------------------------------------------

    /// @dev The contract is given a ready-made leaf, so it cannot tie it to the index or to the caller.
    /// Whoever holds a valid (leaf, proof) can record it under any free index, from any address.
    function test_knownProperty_leafIsNotBoundToIndexOrCaller() public {
        vm.warp(UNLOCK_AT);
        address stranger = makeAddr("stranger");
        bytes32[] memory proof = _proof(0);

        vm.prank(stranger);
        drop.claim(77, leaves[0], proof);
        (address claimant, bytes32 leaf,) = drop.claimRecord(77);
        assertEq(claimant, stranger);
        assertEq(leaf, leaves[0]);

        // The same leaf can be recorded again under another index, including its own.
        vm.prank(accounts[0]);
        drop.claim(0, leaves[0], proof);
        assertTrue(drop.isClaimed(0) && drop.isClaimed(77));
    }

    /// @dev OpenZeppelin's verify accepts any node of the tree as the "leaf", the root included.
    function test_knownProperty_innerNodesAndTheRootVerify() public {
        vm.warp(UNLOCK_AT);
        bytes32 inner = _hashPair(leaves[0], leaves[1]);
        bytes32[] memory proof = _proof(0);
        bytes32[] memory innerProof = new bytes32[](proof.length - 1);
        for (uint256 i; i < innerProof.length; ++i) {
            innerProof[i] = proof[i + 1];
        }
        assertTrue(drop.verifyLeaf(inner, innerProof));
        assertTrue(drop.verifyLeaf(treeRoot, new bytes32[](0)));

        drop.claim(1000, inner, innerProof);
        drop.claim(1001, treeRoot, new bytes32[](0));
        assertTrue(drop.isClaimed(1000) && drop.isClaimed(1001));
    }
}
