// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {TimeLockMerkleDropH16} from "../src/TimeLockMerkleDropH16.sol";
import {MerkleFixture} from "./utils/MerkleFixture.sol";

/// @notice Exercises the compiled claim code with real multi-leaf Merkle proofs.
///
/// @dev The tree behind the production MERKLE_ROOT is not in this repository, so no real proof against it
/// can be built here. These tests deploy the contract, replace only the 32-byte root constant of its
/// runtime with the root of a tree built in the test (MerkleFixture), and claim against that. Every other
/// byte is the production code, so the leaf binding, the proof walk, the bitmap, the records and the time
/// lock that run here are the ones that will be deployed.
///
/// Leaves are built with the contract's default formula,
/// keccak256(bytes.concat(keccak256(abi.encode(index, account)))), written out independently in the
/// fixture. The other formulas are covered in TimeLockMerkleDropH16.encoding.t.sol.
contract TimeLockMerkleDropH16ProofsTest is MerkleFixture {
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
        drop = _deployWithRoot(treeRoot);
    }

    // ---------------------------------------------------------------------------------------------
    // Helpers
    // ---------------------------------------------------------------------------------------------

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
        vm.prank(accounts[0]);
        drop.claim(0, leaves[0], _proof(3));
        assertFalse(drop.verifyLeaf(leaves[0], _proof(3)));
    }

    function test_leafOutsideTheTreeIsRejected() public {
        vm.warp(UNLOCK_AT);
        address outsider = makeAddr("outsider");
        // Its own, correctly formed leaf for index 0 is simply not in the tree.
        vm.expectRevert(TimeLockMerkleDropH16.InvalidProof.selector);
        vm.prank(outsider);
        drop.claim(0, _leaf(0, outsider), _proof(0));
        // And a leaf that is in the tree is not the outsider's.
        vm.expectRevert(TimeLockMerkleDropH16.InvalidProof.selector);
        vm.prank(outsider);
        drop.claim(0, leaves[0], _proof(0));
        assertFalse(drop.isClaimed(0));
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

        vm.startPrank(accounts[0]);
        vm.expectRevert(TimeLockMerkleDropH16.InvalidProof.selector);
        drop.claim(0, leaves[0], shorter);
        vm.expectRevert(TimeLockMerkleDropH16.InvalidProof.selector);
        drop.claim(0, leaves[0], longer);
        vm.expectRevert(TimeLockMerkleDropH16.InvalidProof.selector);
        drop.claim(0, leaves[0], new bytes32[](0));
        // The untouched proof still claims.
        drop.claim(0, leaves[0], proof);
        vm.stopPrank();
        assertTrue(drop.isClaimed(0));
    }

    /// @dev The production root means nothing to a contract carrying another root, and the reverse.
    function test_proofsDoNotCarryOverBetweenRoots() public {
        vm.warp(UNLOCK_AT);
        vm.expectRevert(TimeLockMerkleDropH16.InvalidProof.selector);
        drop.claim(0, ROOT, new bytes32[](0));

        TimeLockMerkleDropH16 production = new TimeLockMerkleDropH16();
        assertFalse(production.verifyLeaf(leaves[0], _proof(0)));
        vm.expectRevert(TimeLockMerkleDropH16.InvalidProof.selector);
        vm.prank(accounts[0]);
        production.claim(0, leaves[0], _proof(0));
    }

    function testFuzz_anyLeafOfAnyTreeClaims(uint256 seed, uint256 size, uint256 pick, uint256 timestamp) public {
        size = bound(size, 1, 40);
        pick = bound(pick, 0, size - 1);
        timestamp = bound(timestamp, UNLOCK_AT, EXPIRES_AT - 1);

        // Sparse, arbitrary indices and holders: entry i is (index_i, holder_i).
        bytes32[] memory nodes = new bytes32[](size);
        uint256 index;
        address holder;
        for (uint256 i; i < size; ++i) {
            uint256 entryIndex = uint256(keccak256(abi.encode(seed, i, "index")));
            address entryHolder = address(uint160(uint256(keccak256(abi.encode(seed, i, "holder")))));
            nodes[i] = _leaf(entryIndex, entryHolder);
            if (i == pick) (index, holder) = (entryIndex, entryHolder);
        }
        (bytes32 root, bytes32[] memory proof) = _tree(nodes, pick);
        TimeLockMerkleDropH16 patched = _deployWithRoot(root);

        vm.warp(timestamp);
        vm.prank(holder);
        patched.claim(index, nodes[pick], proof);

        assertTrue(patched.isClaimed(index));
        (address recorded, bytes32 leaf, uint64 claimedAt) = patched.claimRecord(index);
        assertEq(recorded, holder);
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
        vm.prank(accounts[pick]);
        drop.claim(pick, leaf, _proof(pick));
    }

    // ---------------------------------------------------------------------------------------------
    // A proof belongs to one index and one caller
    // ---------------------------------------------------------------------------------------------

    /// @dev Whoever copies a valid (leaf, proof) from a pending transaction or a published proof file can
    /// do nothing with it: not at the holder's index, not at a free index, not at another holder's index.
    function test_copiedProofClaimsNothingForAStranger() public {
        vm.warp(UNLOCK_AT);
        address stranger = makeAddr("stranger");
        bytes32[] memory proof = _proof(0);

        uint256[3] memory targets = [uint256(0), 77, 1];
        for (uint256 i; i < targets.length; ++i) {
            vm.expectRevert(TimeLockMerkleDropH16.InvalidProof.selector);
            vm.prank(stranger);
            drop.claim(targets[i], leaves[0], proof);
            assertFalse(drop.isClaimed(targets[i]));
        }

        // The holder of the leaf is not locked out, and neither is anybody else.
        vm.prank(accounts[0]);
        drop.claim(0, leaves[0], proof);
        vm.prank(accounts[1]);
        drop.claim(1, leaves[1], _proof(1));
        (address claimant0,,) = drop.claimRecord(0);
        (address claimant1,,) = drop.claimRecord(1);
        assertEq(claimant0, accounts[0]);
        assertEq(claimant1, accounts[1]);
    }

    /// @dev A holder cannot spend its leaf under any index but its own, nor take another holder's index.
    function test_holderCannotClaimAnotherIndex() public {
        vm.warp(UNLOCK_AT);
        bytes32[] memory proof = _proof(0);

        vm.startPrank(accounts[0]);
        for (uint256 other = 1; other < LEAVES + 3; ++other) {
            vm.expectRevert(TimeLockMerkleDropH16.InvalidProof.selector);
            drop.claim(other, leaves[0], proof);
        }
        // Presenting the other holder's real leaf and proof does not help either.
        vm.expectRevert(TimeLockMerkleDropH16.InvalidProof.selector);
        drop.claim(1, leaves[1], _proof(1));
        drop.claim(0, leaves[0], proof);
        vm.stopPrank();

        for (uint256 other = 1; other < LEAVES + 3; ++other) {
            assertFalse(drop.isClaimed(other));
        }
    }

    function testFuzz_onlyTheHolderOfALeafClaimsIt(uint256 pick, uint256 index, address caller) public {
        pick = bound(pick, 0, LEAVES - 1);
        vm.assume(caller != accounts[pick] || index != pick);
        vm.warp(UNLOCK_AT);

        vm.expectRevert(TimeLockMerkleDropH16.InvalidProof.selector);
        vm.prank(caller);
        drop.claim(index, leaves[pick], _proof(pick));
        assertFalse(drop.isClaimed(index));
    }

    /// @dev OpenZeppelin's verify accepts any node of the tree, the root included, and `verifyLeaf` is that
    /// bare check. `claim` accepts none of them: a node is not the leaf of any (index, caller).
    function test_innerNodesAndTheRootDoNotClaim() public {
        vm.warp(UNLOCK_AT);
        bytes32 inner = _hashPair(leaves[0], leaves[1]);
        bytes32[] memory proof = _proof(0);
        bytes32[] memory innerProof = new bytes32[](proof.length - 1);
        for (uint256 i; i < innerProof.length; ++i) {
            innerProof[i] = proof[i + 1];
        }
        assertTrue(drop.verifyLeaf(inner, innerProof));
        assertTrue(drop.verifyLeaf(treeRoot, new bytes32[](0)));

        address[3] memory callers = [makeAddr("stranger"), accounts[0], accounts[1]];
        for (uint256 i; i < callers.length; ++i) {
            for (uint256 index; index < 4; ++index) {
                vm.startPrank(callers[i]);
                vm.expectRevert(TimeLockMerkleDropH16.InvalidProof.selector);
                drop.claim(index, inner, innerProof);
                vm.expectRevert(TimeLockMerkleDropH16.InvalidProof.selector);
                drop.claim(index, treeRoot, new bytes32[](0));
                vm.stopPrank();
                assertFalse(drop.isClaimed(index));
            }
        }
        assertFalse(drop.leafEncodingFrozen());
    }

    /// @dev One account squatting a whole range of indices, as in the review's reproduction.
    function test_nobodySquatsARangeOfIndices() public {
        vm.warp(UNLOCK_AT);
        address squatter = makeAddr("squatter");
        bytes32[] memory proof = _proof(0);
        uint256 taken;
        vm.startPrank(squatter);
        for (uint256 index; index < 256; ++index) {
            try drop.claim(index, treeRoot, new bytes32[](0)) {
                ++taken;
            } catch {}
            try drop.claim(index, leaves[0], proof) {
                ++taken;
            } catch {}
        }
        vm.stopPrank();
        assertEq(taken, 0);
    }
}
