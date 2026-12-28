// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {TimeLockMerkleDropH16} from "../src/TimeLockMerkleDropH16.sol";
import {MerkleFixture} from "./utils/MerkleFixture.sol";

/// @notice The sample entry of `setLeafEncoding` must be unambiguous. The two field orders of a formula hash
/// the same bytes when the fields are swapped, so without the bounds on the sample a genuine entry of the
/// tree, presented the other way round, would select and freeze a formula the tree was not built with and
/// lock every holder out. These tests present every such re-reading and require that it is refused, that
/// nothing is frozen, and that the holders still claim.
contract TimeLockMerkleDropH16SampleTest is MerkleFixture {
    uint256 internal constant UNLOCK_AT = 1_798_707_600;
    address internal constant OWNER = 0x293a101C65A367263141E0F354f1c6fCD190CEf3;
    uint256 internal constant BOUNDARY = type(uint96).max;
    uint256 internal constant ENCODINGS = 4;

    TimeLockMerkleDropH16.LeafEncoding internal constant STD_IA =
    TimeLockMerkleDropH16.LeafEncoding.StandardIndexAccount;
    TimeLockMerkleDropH16.LeafEncoding internal constant STD_AI =
    TimeLockMerkleDropH16.LeafEncoding.StandardAccountIndex;
    TimeLockMerkleDropH16.LeafEncoding internal constant PACKED_IA =
    TimeLockMerkleDropH16.LeafEncoding.PackedIndexAccount;
    TimeLockMerkleDropH16.LeafEncoding internal constant PACKED_AI =
    TimeLockMerkleDropH16.LeafEncoding.PackedAccountIndex;

    struct Entry {
        uint256 index;
        address account;
    }

    /// @dev A two-entry tree built with `built`, on the compiled contract.
    function _drop(TimeLockMerkleDropH16.LeafEncoding built, Entry memory a, Entry memory b)
        internal
        returns (TimeLockMerkleDropH16 drop, bytes32[] memory leaves)
    {
        leaves = new bytes32[](2);
        leaves[0] = _leafWith(built, a.index, a.account);
        leaves[1] = _leafWith(built, b.index, b.account);
        (bytes32 root,) = _tree(leaves, 0);
        drop = _deployWithRoot(root);
    }

    function _proof(bytes32[] memory leaves, uint256 i) internal pure returns (bytes32[] memory proof) {
        (, proof) = _tree(leaves, i);
    }

    /// @dev The same preimage as the leaf of (index, account) under `built`, read in the other field order.
    /// `ok` is false where no such reading exists (the bytes do not fit the other order's types).
    function _swapped(TimeLockMerkleDropH16.LeafEncoding built, uint256 index, address account)
        internal
        pure
        returns (bool ok, TimeLockMerkleDropH16.LeafEncoding other, uint256 otherIndex, address otherAccount)
    {
        if (built == STD_IA || built == STD_AI) {
            // abi.encode(index, account) == abi.encode(address(uint160(index)), uint256(uint160(account)))
            other = built == STD_IA ? STD_AI : STD_IA;
            ok = index <= type(uint160).max;
            otherIndex = uint256(uint160(account));
            // casting to 'uint160' is safe: `ok` is false when the index does not fit.
            // forge-lint: disable-next-line(unsafe-typecast)
            otherAccount = address(uint160(index));
        } else if (built == PACKED_IA) {
            // bytes32(index) ++ bytes20(account) == bytes20(account') ++ bytes32(index')
            other = PACKED_AI;
            ok = true;
            otherAccount = address(uint160(index >> 96));
            otherIndex = (index << 160) | uint256(uint160(account));
        } else {
            // bytes20(account) ++ bytes32(index) == bytes32(index') ++ bytes20(account')
            other = PACKED_IA;
            ok = true;
            otherIndex = (uint256(uint160(account)) << 96) | (index >> 160);
            // casting to 'uint160' keeps the low 20 bytes, which is the intended split of the preimage.
            // forge-lint: disable-next-line(unsafe-typecast)
            otherAccount = address(uint160(index));
        }
    }

    function _assertUntouched(TimeLockMerkleDropH16 drop) internal view {
        assertEq(uint8(drop.leafEncoding()), uint8(STD_IA));
        assertFalse(drop.leafEncodingFrozen());
    }

    // ---------------------------------------------------------------------------------------------
    // The re-reading is real: same leaf, other formula
    // ---------------------------------------------------------------------------------------------

    /// @dev Shows the hazard itself: the swapped reading produces the very same leaf, so only the bounds on
    /// the sample stand between it and the Merkle check.
    function testFuzz_swappedReadingIsTheSameLeaf(uint8 built, uint256 index, address account) public {
        TimeLockMerkleDropH16 drop = new TimeLockMerkleDropH16();
        TimeLockMerkleDropH16.LeafEncoding b = TimeLockMerkleDropH16.LeafEncoding(bound(built, 0, ENCODINGS - 1));
        (bool ok, TimeLockMerkleDropH16.LeafEncoding other, uint256 otherIndex, address otherAccount) =
            _swapped(b, index, account);
        vm.assume(ok);
        assertEq(drop.leafFor(other, otherIndex, otherAccount), drop.leafFor(b, index, account));
    }

    /// @dev A sample inside the bounds, read the other way, is always outside them. This is why at most one
    /// reading of an entry can ever be accepted.
    function testFuzz_swappedReadingOfAnAcceptableSampleIsNeverAcceptable(uint8 built, uint96 index, address account)
        public
        pure
    {
        vm.assume(uint160(account) > BOUNDARY);
        TimeLockMerkleDropH16.LeafEncoding b = TimeLockMerkleDropH16.LeafEncoding(bound(built, 0, ENCODINGS - 1));
        (,, uint256 otherIndex, address otherAccount) = _swapped(b, index, account);
        assertTrue(otherIndex > BOUNDARY || uint160(otherAccount) <= BOUNDARY);
    }

    /// @dev Stronger: whatever the account of a tree entry is, if its index is at most 2**96 - 1 its swapped
    /// reading is outside the bounds. So a tree with ordinary indices has no entry that selects another
    /// formula.
    function testFuzz_swappedReadingOfAnyEntryWithAnOrdinaryIndexIsNeverAcceptable(
        uint8 built,
        uint96 index,
        address account
    ) public pure {
        TimeLockMerkleDropH16.LeafEncoding b = TimeLockMerkleDropH16.LeafEncoding(bound(built, 0, ENCODINGS - 1));
        (,, uint256 otherIndex, address otherAccount) = _swapped(b, index, account);
        assertTrue(otherIndex > BOUNDARY || uint160(otherAccount) <= BOUNDARY);
    }

    // ---------------------------------------------------------------------------------------------
    // The reported case
    // ---------------------------------------------------------------------------------------------

    /// @dev Review finding 72cab78b: a default-formula tree of (100, 0xA11CE) and (101, 0xB0B); the owner
    /// presents (100, alice) as index = uint160(alice), account = address(100) under the account-first
    /// formula. It must be refused, and both holders must still claim.
    function test_reportedSwappedStandardSampleIsRefused() public {
        address alice = address(0xA11CE);
        address bob = address(0xB0B);
        (TimeLockMerkleDropH16 drop, bytes32[] memory leaves) = _drop(STD_IA, Entry(100, alice), Entry(101, bob));

        vm.expectRevert(TimeLockMerkleDropH16.AmbiguousSample.selector);
        vm.prank(OWNER);
        drop.setLeafEncoding(STD_AI, uint256(uint160(alice)), address(100), _proof(leaves, 0));
        _assertUntouched(drop);

        vm.warp(UNLOCK_AT);
        vm.prank(alice);
        drop.claim(100, leaves[0], _proof(leaves, 0));
        vm.prank(bob);
        drop.claim(101, leaves[1], _proof(leaves, 1));
        assertTrue(drop.isClaimed(100) && drop.isClaimed(101));
        assertEq(uint8(drop.leafEncoding()), uint8(STD_IA));
    }

    /// @dev The packed variant of the same finding: a PackedIndexAccount tree, presented as
    /// PackedAccountIndex with index = (100 << 160) | alice and account = address(0).
    function test_reportedSwappedPackedSampleIsRefused() public {
        address alice = makeAddr("alice");
        address bob = makeAddr("bob");
        (TimeLockMerkleDropH16 drop, bytes32[] memory leaves) = _drop(PACKED_IA, Entry(100, alice), Entry(101, bob));

        vm.expectRevert(TimeLockMerkleDropH16.AmbiguousSample.selector);
        vm.prank(OWNER);
        drop.setLeafEncoding(PACKED_AI, (uint256(100) << 160) | uint256(uint160(alice)), address(0), _proof(leaves, 0));
        _assertUntouched(drop);

        // The owner can still select the formula the tree was built with, and then the holders claim.
        vm.prank(OWNER);
        drop.setLeafEncoding(PACKED_IA, 100, alice, _proof(leaves, 0));
        vm.warp(UNLOCK_AT);
        vm.prank(alice);
        drop.claim(100, leaves[0], _proof(leaves, 0));
        vm.prank(bob);
        drop.claim(101, leaves[1], _proof(leaves, 1));
    }

    // ---------------------------------------------------------------------------------------------
    // Every formula, every entry
    // ---------------------------------------------------------------------------------------------

    /// @dev For a tree built with any formula from entries with ordinary indices, the swapped reading of
    /// each entry is refused under the other order (and under every other formula), nothing freezes, the
    /// right formula can still be selected and the holders claim.
    function testFuzz_noSwappedSampleSelectsAnotherFormula(
        uint8 built,
        uint96 indexA,
        uint96 indexB,
        address accountA,
        address accountB
    ) public {
        vm.assume(indexA != indexB);
        vm.assume(uint160(accountA) > BOUNDARY && uint160(accountB) > BOUNDARY);
        TimeLockMerkleDropH16.LeafEncoding b = TimeLockMerkleDropH16.LeafEncoding(bound(built, 0, ENCODINGS - 1));
        Entry[2] memory entries = [Entry(indexA, accountA), Entry(indexB, accountB)];
        (TimeLockMerkleDropH16 drop, bytes32[] memory leaves) = _drop(b, entries[0], entries[1]);

        vm.startPrank(OWNER);
        for (uint256 i; i < 2; ++i) {
            bytes32[] memory proof = _proof(leaves, i);
            (bool ok, TimeLockMerkleDropH16.LeafEncoding other, uint256 otherIndex, address otherAccount) =
                _swapped(b, entries[i].index, entries[i].account);
            assertTrue(ok);
            // The swapped reading does verify against the root: it is the bounds that refuse it.
            assertTrue(drop.verifyLeaf(drop.leafFor(other, otherIndex, otherAccount), proof));
            vm.expectRevert(TimeLockMerkleDropH16.AmbiguousSample.selector);
            drop.setLeafEncoding(other, otherIndex, otherAccount, proof);

            for (uint256 e; e < ENCODINGS; ++e) {
                if (e == uint256(b)) continue;
                TimeLockMerkleDropH16.LeafEncoding wrong = TimeLockMerkleDropH16.LeafEncoding(e);
                vm.expectRevert(TimeLockMerkleDropH16.InvalidProof.selector);
                drop.setLeafEncoding(wrong, entries[i].index, entries[i].account, proof);
                vm.expectRevert(TimeLockMerkleDropH16.AmbiguousSample.selector);
                drop.setLeafEncoding(wrong, otherIndex, otherAccount, proof);
            }
        }
        _assertUntouched(drop);

        drop.setLeafEncoding(b, entries[1].index, entries[1].account, _proof(leaves, 1));
        vm.stopPrank();
        assertEq(uint8(drop.leafEncoding()), uint8(b));

        vm.warp(UNLOCK_AT);
        for (uint256 i; i < 2; ++i) {
            vm.prank(entries[i].account);
            drop.claim(entries[i].index, leaves[i], _proof(leaves, i));
            assertTrue(drop.isClaimed(entries[i].index));
        }
    }

    // ---------------------------------------------------------------------------------------------
    // The bounds themselves
    // ---------------------------------------------------------------------------------------------

    function test_boundaryIsTwoToThe96MinusOne() public {
        assertEq(new TimeLockMerkleDropH16().SAMPLE_FIELD_BOUNDARY(), 2 ** 96 - 1);
    }

    /// @dev Exact edges: index 2**96 - 1 and account 2**96 are the last and first accepted values.
    function test_sampleBoundsAtTheirEdges() public {
        address lowest = address(uint160(BOUNDARY + 1));
        address other = makeAddr("other");
        for (uint256 e; e < ENCODINGS; ++e) {
            TimeLockMerkleDropH16.LeafEncoding encoding = TimeLockMerkleDropH16.LeafEncoding(e);

            // Accepted: the largest index with the smallest account.
            (TimeLockMerkleDropH16 drop, bytes32[] memory leaves) =
                _drop(encoding, Entry(BOUNDARY, lowest), Entry(7, other));
            vm.prank(OWNER);
            drop.setLeafEncoding(encoding, BOUNDARY, lowest, _proof(leaves, 0));
            assertEq(uint8(drop.leafEncoding()), e);
            assertTrue(drop.leafEncodingFrozen());

            // Refused: an index one above, though it is a real entry with a valid proof.
            (drop, leaves) = _drop(encoding, Entry(BOUNDARY + 1, lowest), Entry(7, other));
            vm.expectRevert(TimeLockMerkleDropH16.AmbiguousSample.selector);
            vm.prank(OWNER);
            drop.setLeafEncoding(encoding, BOUNDARY + 1, lowest, _proof(leaves, 0));
            _assertUntouched(drop);

            // Refused: an account one below, though it is a real entry with a valid proof.
            (drop, leaves) = _drop(encoding, Entry(BOUNDARY, address(uint160(BOUNDARY))), Entry(7, other));
            vm.expectRevert(TimeLockMerkleDropH16.AmbiguousSample.selector);
            vm.prank(OWNER);
            drop.setLeafEncoding(encoding, BOUNDARY, address(uint160(BOUNDARY)), _proof(leaves, 0));
            _assertUntouched(drop);

            // A refused sample costs nothing: another entry of the same tree still selects the formula.
            vm.prank(OWNER);
            drop.setLeafEncoding(encoding, 7, other, _proof(leaves, 1));
            assertEq(uint8(drop.leafEncoding()), e);
        }
    }

    function testFuzz_sampleOutsideTheBoundsIsRefused(uint8 encoding, uint256 index, address account, bool highIndex)
        public
    {
        TimeLockMerkleDropH16.LeafEncoding e = TimeLockMerkleDropH16.LeafEncoding(bound(encoding, 0, ENCODINGS - 1));
        if (highIndex) {
            index = bound(index, BOUNDARY + 1, type(uint256).max);
        } else {
            account = address(uint160(bound(uint160(account), 0, BOUNDARY)));
        }
        // Make it a real entry of the tree, so that only the bounds can be the reason for the refusal.
        (TimeLockMerkleDropH16 drop, bytes32[] memory leaves) =
            _drop(e, Entry(index, account), Entry(1, makeAddr("other")));
        assertTrue(drop.verifyLeaf(drop.leafFor(e, index, account), _proof(leaves, 0)));
        vm.expectRevert(TimeLockMerkleDropH16.AmbiguousSample.selector);
        vm.prank(OWNER);
        drop.setLeafEncoding(e, index, account, _proof(leaves, 0));
        _assertUntouched(drop);
    }

    /// @dev The bounds are on the owner's sample only. Claims are not restricted: an entry with a huge
    /// index or a low-numbered account claims as before under the default formula.
    function test_boundsDoNotRestrictClaims() public {
        address low = address(0xB0B);
        address high = makeAddr("high");
        uint256 hugeIndex = type(uint256).max;
        (TimeLockMerkleDropH16 drop, bytes32[] memory leaves) = _drop(STD_IA, Entry(3, low), Entry(hugeIndex, high));
        vm.warp(UNLOCK_AT);
        vm.prank(low);
        drop.claim(3, leaves[0], _proof(leaves, 0));
        vm.prank(high);
        drop.claim(hugeIndex, leaves[1], _proof(leaves, 1));
        assertTrue(drop.isClaimed(3) && drop.isClaimed(hugeIndex));
    }

    /// @dev The frozen check still comes first: after a claim or a selection, even an ambiguous sample
    /// reports the formula as frozen.
    function test_frozenIsReportedBeforeAmbiguity() public {
        address alice = makeAddr("alice");
        (TimeLockMerkleDropH16 drop, bytes32[] memory leaves) =
            _drop(STD_IA, Entry(1, alice), Entry(2, makeAddr("bob")));
        vm.warp(UNLOCK_AT);
        vm.prank(alice);
        drop.claim(1, leaves[0], _proof(leaves, 0));
        vm.expectRevert(TimeLockMerkleDropH16.LeafEncodingAlreadyFrozen.selector);
        vm.prank(OWNER);
        drop.setLeafEncoding(STD_AI, uint256(uint160(alice)), address(1), _proof(leaves, 0));
    }
}
