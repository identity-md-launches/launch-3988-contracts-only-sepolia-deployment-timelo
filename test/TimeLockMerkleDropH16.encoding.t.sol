// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
import {TimeLockMerkleDropH16} from "../src/TimeLockMerkleDropH16.sol";
import {MerkleFixture} from "./utils/MerkleFixture.sol";

/// @notice The leaf formula: its default, the four formulas themselves, and the owner's one-time,
/// proof-checked choice between them (`setLeafEncoding`).
contract TimeLockMerkleDropH16EncodingTest is MerkleFixture {
    uint256 internal constant UNLOCK_AT = 1_798_707_600;
    uint256 internal constant EXPIRES_AT = 1_798_794_000;
    address internal constant OWNER = 0x293a101C65A367263141E0F354f1c6fCD190CEf3;
    uint256 internal constant LEAVES = 6;
    uint256 internal constant ENCODINGS = 4;

    address[] internal accounts;
    address internal stranger = makeAddr("stranger");

    function setUp() public {
        for (uint256 i; i < LEAVES; ++i) {
            accounts.push(makeAddr(string.concat("holder ", vm.toString(i))));
        }
    }

    function _encoding(uint256 i) internal pure returns (TimeLockMerkleDropH16.LeafEncoding) {
        return TimeLockMerkleDropH16.LeafEncoding(i);
    }

    /// @dev Entry i of the tree is (index 100 + i, accounts[i]).
    function _index(uint256 i) internal pure returns (uint256) {
        return 100 + i;
    }

    function _leaves(TimeLockMerkleDropH16.LeafEncoding encoding) internal view returns (bytes32[] memory out) {
        out = new bytes32[](LEAVES);
        for (uint256 i; i < LEAVES; ++i) {
            out[i] = _leafWith(encoding, _index(i), accounts[i]);
        }
    }

    function _dropFor(TimeLockMerkleDropH16.LeafEncoding encoding)
        internal
        returns (TimeLockMerkleDropH16 drop, bytes32[] memory leaves)
    {
        leaves = _leaves(encoding);
        (bytes32 root,) = _tree(leaves, 0);
        drop = _deployWithRoot(root);
    }

    function _proof(bytes32[] memory leaves, uint256 i) internal pure returns (bytes32[] memory proof) {
        (, proof) = _tree(leaves, i);
    }

    function _assertState(TimeLockMerkleDropH16 drop, TimeLockMerkleDropH16.LeafEncoding encoding, bool frozen)
        internal
        view
    {
        assertEq(uint8(drop.leafEncoding()), uint8(encoding));
        assertEq(drop.leafEncodingFrozen(), frozen);
    }

    // ---------------------------------------------------------------------------------------------
    // The formulas
    // ---------------------------------------------------------------------------------------------

    function test_defaultIsTheStandardTreeFormulaAndNotFrozen() public {
        TimeLockMerkleDropH16 drop = new TimeLockMerkleDropH16();
        _assertState(drop, TimeLockMerkleDropH16.LeafEncoding.StandardIndexAccount, false);
        assertEq(drop.leafOf(5, accounts[0]), keccak256(bytes.concat(keccak256(abi.encode(5, accounts[0])))));
    }

    /// @dev Fixed vectors computed outside Solidity (`cast abi-encode`, `cast keccak`) for index 5 and
    /// account 0x1111111111111111111111111111111111111111.
    function test_leafForKnownVectors() public {
        TimeLockMerkleDropH16 drop = new TimeLockMerkleDropH16();
        address account = 0x1111111111111111111111111111111111111111;
        assertEq(
            drop.leafFor(TimeLockMerkleDropH16.LeafEncoding.StandardIndexAccount, 5, account),
            0x1b20ae6019b7db374e923908f80557d97beca86236e0e1d17e818bfe831d2b58
        );
        assertEq(
            drop.leafFor(TimeLockMerkleDropH16.LeafEncoding.StandardAccountIndex, 5, account),
            0xdc984b7043e0c8ae8e70bc0e6568af0135198234df994ba88ca915bbf0734048
        );
        assertEq(
            drop.leafFor(TimeLockMerkleDropH16.LeafEncoding.PackedIndexAccount, 5, account),
            0x3a405db465c8078f5c5e241840679906d780ee3c5787a5771ecce05e049fe72e
        );
        assertEq(
            drop.leafFor(TimeLockMerkleDropH16.LeafEncoding.PackedAccountIndex, 5, account),
            0x6fb9615f32bbdba460ac59c7db4aee8fae27d2d594928a4a6b27ac5ce61460b1
        );
        assertEq(drop.leafOf(5, account), 0x1b20ae6019b7db374e923908f80557d97beca86236e0e1d17e818bfe831d2b58);
    }

    function testFuzz_leafForMatchesTheDocumentedFormulas(uint256 index, address account) public {
        TimeLockMerkleDropH16 drop = new TimeLockMerkleDropH16();
        assertEq(
            drop.leafFor(TimeLockMerkleDropH16.LeafEncoding.StandardIndexAccount, index, account),
            keccak256(bytes.concat(keccak256(abi.encode(index, account))))
        );
        assertEq(
            drop.leafFor(TimeLockMerkleDropH16.LeafEncoding.StandardAccountIndex, index, account),
            keccak256(bytes.concat(keccak256(abi.encode(account, index))))
        );
        assertEq(
            drop.leafFor(TimeLockMerkleDropH16.LeafEncoding.PackedIndexAccount, index, account),
            keccak256(abi.encodePacked(index, account))
        );
        assertEq(
            drop.leafFor(TimeLockMerkleDropH16.LeafEncoding.PackedAccountIndex, index, account),
            keccak256(abi.encodePacked(account, index))
        );
        assertEq(drop.leafOf(index, account), _leaf(index, account));
    }

    /// @dev Under every formula a leaf changes with the index and with the account. Two formulas give the
    /// same (index, account) different leaves, except where their preimages are the same bytes: the two
    /// orders of one family coincide for the few values that read the same both ways (for the standard
    /// pair exactly when index == uint160(account), e.g. index 1 and address(1)). Then the formulas agree on
    /// that entry, which is harmless; what matters is the swapped reading of an entry, covered in
    /// TimeLockMerkleDropH16.sample.t.sol.
    function testFuzz_everyFormulaBindsIndexAndAccount(uint256 index, uint256 otherIndex, address a, address b) public {
        vm.assume(index != otherIndex && a != b);
        TimeLockMerkleDropH16 drop = new TimeLockMerkleDropH16();
        bytes[4] memory preimages =
            [abi.encode(index, a), abi.encode(a, index), abi.encodePacked(index, a), abi.encodePacked(a, index)];
        assertEq(preimages[0].length, 64);
        assertEq(preimages[2].length, 52);
        assertEq(keccak256(preimages[0]) == keccak256(preimages[1]), index == uint256(uint160(a)));
        for (uint256 e; e < ENCODINGS; ++e) {
            bytes32 leaf = drop.leafFor(_encoding(e), index, a);
            assertTrue(leaf != drop.leafFor(_encoding(e), otherIndex, a));
            assertTrue(leaf != drop.leafFor(_encoding(e), index, b));
            for (uint256 other = e + 1; other < ENCODINGS; ++other) {
                bool samePreimage = keccak256(preimages[e]) == keccak256(preimages[other]);
                assertEq(leaf == drop.leafFor(_encoding(other), index, a), samePreimage);
            }
        }
    }

    /// @dev The case the fuzzer may or may not draw, pinned: where an entry reads the same in both orders,
    /// the two orders give the same leaf; the standard and the packed family never do.
    function test_formulasCoincideOnlyOnEntriesThatReadTheSameBothWays() public {
        TimeLockMerkleDropH16 drop = new TimeLockMerkleDropH16();
        assertEq(drop.leafFor(_encoding(0), 1, address(1)), drop.leafFor(_encoding(1), 1, address(1)));
        assertEq(drop.leafFor(_encoding(2), 0, address(0)), drop.leafFor(_encoding(3), 0, address(0)));
        assertTrue(drop.leafFor(_encoding(2), 1, address(1)) != drop.leafFor(_encoding(3), 1, address(1)));
        assertTrue(drop.leafFor(_encoding(0), 2, address(1)) != drop.leafFor(_encoding(1), 2, address(1)));
        assertTrue(drop.leafFor(_encoding(0), 1, address(1)) != drop.leafFor(_encoding(2), 1, address(1)));
        assertTrue(drop.leafFor(_encoding(1), 0, address(0)) != drop.leafFor(_encoding(3), 0, address(0)));
    }

    function test_unknownEncodingIsRejected() public {
        TimeLockMerkleDropH16 drop = new TimeLockMerkleDropH16();
        (bool ok,) = address(drop).staticcall(abi.encodeWithSelector(drop.leafFor.selector, ENCODINGS, 0, stranger));
        assertFalse(ok);
        vm.prank(OWNER);
        (ok,) = address(drop)
            .call(abi.encodeWithSelector(drop.setLeafEncoding.selector, ENCODINGS, 0, stranger, new bytes32[](0)));
        assertFalse(ok);
        _assertState(drop, TimeLockMerkleDropH16.LeafEncoding.StandardIndexAccount, false);
    }

    // ---------------------------------------------------------------------------------------------
    // Default formula: nothing to set
    // ---------------------------------------------------------------------------------------------

    function test_defaultFormulaClaimsWithoutAnyOwnerAction() public {
        (TimeLockMerkleDropH16 drop, bytes32[] memory leaves) =
            _dropFor(TimeLockMerkleDropH16.LeafEncoding.StandardIndexAccount);
        vm.warp(UNLOCK_AT);
        for (uint256 i; i < LEAVES; ++i) {
            vm.prank(accounts[i]);
            drop.claim(_index(i), leaves[i], _proof(leaves, i));
            assertTrue(drop.isClaimed(_index(i)));
        }
        _assertState(drop, TimeLockMerkleDropH16.LeafEncoding.StandardIndexAccount, true);
    }

    // ---------------------------------------------------------------------------------------------
    // setLeafEncoding
    // ---------------------------------------------------------------------------------------------

    /// @dev For each formula: a tree built with it claims once the owner has selected it with one real
    /// entry of that tree, and (unless it is the default) not before.
    function test_ownerSelectsEachFormulaWithARealEntry() public {
        for (uint256 e; e < ENCODINGS; ++e) {
            TimeLockMerkleDropH16.LeafEncoding encoding = _encoding(e);
            (TimeLockMerkleDropH16 drop, bytes32[] memory leaves) = _dropFor(encoding);
            vm.warp(UNLOCK_AT);

            if (e != 0) {
                vm.expectRevert(TimeLockMerkleDropH16.InvalidProof.selector);
                vm.prank(accounts[0]);
                drop.claim(_index(0), leaves[0], _proof(leaves, 0));
            }

            vm.expectEmit(true, true, true, true, address(drop));
            emit TimeLockMerkleDropH16.LeafEncodingSet(encoding);
            vm.prank(OWNER);
            drop.setLeafEncoding(encoding, _index(2), accounts[2], _proof(leaves, 2));
            _assertState(drop, encoding, true);

            for (uint256 i; i < LEAVES; ++i) {
                assertEq(drop.leafOf(_index(i), accounts[i]), leaves[i]);
                vm.expectEmit(true, true, true, true, address(drop));
                emit TimeLockMerkleDropH16.DropClaimed(16, _index(i), accounts[i], leaves[i], uint64(UNLOCK_AT));
                vm.prank(accounts[i]);
                drop.claim(_index(i), leaves[i], _proof(leaves, i));
                (address claimant, bytes32 leaf,) = drop.claimRecord(_index(i));
                assertEq(claimant, accounts[i]);
                assertEq(leaf, leaves[i]);
            }
        }
    }

    /// @dev The binding holds under every formula: no copied proof, no other index, no root, no inner node.
    function test_everyFormulaBindsTheClaimToItsIndexAndCaller() public {
        for (uint256 e; e < ENCODINGS; ++e) {
            (TimeLockMerkleDropH16 drop, bytes32[] memory leaves) = _dropFor(_encoding(e));
            vm.prank(OWNER);
            drop.setLeafEncoding(_encoding(e), _index(0), accounts[0], _proof(leaves, 0));
            vm.warp(UNLOCK_AT + e);

            bytes32[] memory proof = _proof(leaves, 0);
            bytes32[] memory innerProof = new bytes32[](proof.length - 1);
            for (uint256 i; i < innerProof.length; ++i) {
                innerProof[i] = proof[i + 1];
            }
            bytes32 inner = _hashPair(leaves[0], leaves[1]);
            bytes32 root = drop.MERKLE_ROOT();
            assertTrue(drop.verifyLeaf(inner, innerProof));

            address[2] memory callers = [stranger, accounts[1]];
            for (uint256 c; c < callers.length; ++c) {
                vm.startPrank(callers[c]);
                vm.expectRevert(TimeLockMerkleDropH16.InvalidProof.selector);
                drop.claim(_index(0), leaves[0], proof);
                vm.expectRevert(TimeLockMerkleDropH16.InvalidProof.selector);
                drop.claim(_index(1), leaves[0], proof);
                vm.expectRevert(TimeLockMerkleDropH16.InvalidProof.selector);
                drop.claim(_index(0), inner, innerProof);
                vm.expectRevert(TimeLockMerkleDropH16.InvalidProof.selector);
                drop.claim(_index(0), root, new bytes32[](0));
                vm.stopPrank();
            }
            vm.expectRevert(TimeLockMerkleDropH16.InvalidProof.selector);
            vm.prank(accounts[0]);
            drop.claim(_index(1), leaves[0], proof);
            assertFalse(drop.isClaimed(_index(0)) || drop.isClaimed(_index(1)));

            vm.prank(accounts[0]);
            drop.claim(_index(0), leaves[0], proof);
            vm.prank(accounts[1]);
            drop.claim(_index(1), leaves[1], _proof(leaves, 1));
        }
    }

    /// @dev The owner cannot select a formula the committed tree was not built with: the sample entry has
    /// to verify against MERKLE_ROOT under the formula being selected.
    function test_ownerCannotSelectAFormulaTheTreeWasNotBuiltWith() public {
        for (uint256 built; built < ENCODINGS; ++built) {
            (TimeLockMerkleDropH16 drop, bytes32[] memory leaves) = _dropFor(_encoding(built));
            for (uint256 e; e < ENCODINGS; ++e) {
                if (e == built) continue;
                for (uint256 i; i < LEAVES; ++i) {
                    vm.expectRevert(TimeLockMerkleDropH16.InvalidProof.selector);
                    vm.prank(OWNER);
                    drop.setLeafEncoding(_encoding(e), _index(i), accounts[i], _proof(leaves, i));
                }
            }
            _assertState(drop, TimeLockMerkleDropH16.LeafEncoding.StandardIndexAccount, false);

            // The refusals cost nothing: the right formula can still be selected.
            vm.prank(OWNER);
            drop.setLeafEncoding(_encoding(built), _index(0), accounts[0], _proof(leaves, 0));
            _assertState(drop, _encoding(built), true);
        }
    }

    /// @dev Against the production root nothing can be selected here, because no real entry is known.
    function testFuzz_productionRootAcceptsNoMadeUpSample(
        uint8 encoding,
        uint256 index,
        address account,
        bytes32[] memory proof
    ) public {
        TimeLockMerkleDropH16 drop = new TimeLockMerkleDropH16();
        encoding = uint8(bound(encoding, 0, ENCODINGS - 1));
        vm.assume(!drop.verifyLeaf(drop.leafFor(_encoding(encoding), index, account), proof));
        // A sample outside the unambiguous range is refused before the proof is even looked at.
        bool ambiguous = index > type(uint96).max || uint160(account) <= type(uint96).max;
        vm.expectRevert(
            ambiguous ? TimeLockMerkleDropH16.AmbiguousSample.selector : TimeLockMerkleDropH16.InvalidProof.selector
        );
        vm.prank(OWNER);
        drop.setLeafEncoding(_encoding(encoding), index, account, proof);
        _assertState(drop, TimeLockMerkleDropH16.LeafEncoding.StandardIndexAccount, false);
    }

    /// @dev Same, with the sample kept inside the unambiguous range so that the proof check is what refuses.
    function testFuzz_productionRootAcceptsNoMadeUpUnambiguousSample(
        uint8 encoding,
        uint96 index,
        address account,
        bytes32[] memory proof
    ) public {
        TimeLockMerkleDropH16 drop = new TimeLockMerkleDropH16();
        encoding = uint8(bound(encoding, 0, ENCODINGS - 1));
        account = address(uint160(bound(uint160(account), uint256(type(uint96).max) + 1, type(uint160).max)));
        vm.assume(!drop.verifyLeaf(drop.leafFor(_encoding(encoding), index, account), proof));
        vm.expectRevert(TimeLockMerkleDropH16.InvalidProof.selector);
        vm.prank(OWNER);
        drop.setLeafEncoding(_encoding(encoding), index, account, proof);
        _assertState(drop, TimeLockMerkleDropH16.LeafEncoding.StandardIndexAccount, false);
    }

    function test_setLeafEncodingIsOwnerOnly() public {
        (TimeLockMerkleDropH16 drop, bytes32[] memory leaves) =
            _dropFor(TimeLockMerkleDropH16.LeafEncoding.PackedIndexAccount);
        bytes32[] memory proof = _proof(leaves, 0);

        address[3] memory callers = [stranger, accounts[0], address(this)];
        for (uint256 i; i < callers.length; ++i) {
            vm.expectRevert(abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, callers[i]));
            vm.prank(callers[i]);
            drop.setLeafEncoding(TimeLockMerkleDropH16.LeafEncoding.PackedIndexAccount, _index(0), accounts[0], proof);
        }
        _assertState(drop, TimeLockMerkleDropH16.LeafEncoding.StandardIndexAccount, false);
    }

    function testFuzz_setLeafEncodingIsOwnerOnly(address caller, uint8 encoding) public {
        vm.assume(caller != OWNER);
        encoding = uint8(bound(encoding, 0, ENCODINGS - 1));
        (TimeLockMerkleDropH16 drop, bytes32[] memory leaves) = _dropFor(_encoding(encoding));
        bytes32[] memory proof = _proof(leaves, 0);
        vm.expectRevert(abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, caller));
        vm.prank(caller);
        drop.setLeafEncoding(_encoding(encoding), _index(0), accounts[0], proof);
    }

    function test_setLeafEncodingWorksOnlyOnce() public {
        (TimeLockMerkleDropH16 drop, bytes32[] memory leaves) =
            _dropFor(TimeLockMerkleDropH16.LeafEncoding.PackedAccountIndex);
        bytes32[] memory proof = _proof(leaves, 3);

        vm.startPrank(OWNER);
        drop.setLeafEncoding(TimeLockMerkleDropH16.LeafEncoding.PackedAccountIndex, _index(3), accounts[3], proof);
        for (uint256 e; e < ENCODINGS; ++e) {
            vm.expectRevert(TimeLockMerkleDropH16.LeafEncodingAlreadyFrozen.selector);
            drop.setLeafEncoding(_encoding(e), _index(3), accounts[3], proof);
        }
        vm.stopPrank();
        _assertState(drop, TimeLockMerkleDropH16.LeafEncoding.PackedAccountIndex, true);
    }

    /// @dev Confirming the default is allowed and freezes it.
    function test_ownerMayConfirmTheDefault() public {
        (TimeLockMerkleDropH16 drop, bytes32[] memory leaves) =
            _dropFor(TimeLockMerkleDropH16.LeafEncoding.StandardIndexAccount);
        vm.prank(OWNER);
        drop.setLeafEncoding(
            TimeLockMerkleDropH16.LeafEncoding.StandardIndexAccount, _index(1), accounts[1], _proof(leaves, 1)
        );
        _assertState(drop, TimeLockMerkleDropH16.LeafEncoding.StandardIndexAccount, true);
    }

    /// @dev Once anybody has claimed, the formula is settled for good, whatever sample the owner brings.
    function test_setLeafEncodingRevertsAfterTheFirstClaim() public {
        (TimeLockMerkleDropH16 drop, bytes32[] memory leaves) =
            _dropFor(TimeLockMerkleDropH16.LeafEncoding.StandardIndexAccount);
        vm.warp(UNLOCK_AT);
        vm.prank(accounts[4]);
        drop.claim(_index(4), leaves[4], _proof(leaves, 4));

        vm.startPrank(OWNER);
        for (uint256 e; e < ENCODINGS; ++e) {
            vm.expectRevert(TimeLockMerkleDropH16.LeafEncodingAlreadyFrozen.selector);
            drop.setLeafEncoding(_encoding(e), _index(0), accounts[0], _proof(leaves, 0));
        }
        vm.stopPrank();
        _assertState(drop, TimeLockMerkleDropH16.LeafEncoding.StandardIndexAccount, true);

        // Claims go on unaffected.
        vm.prank(accounts[0]);
        drop.claim(_index(0), leaves[0], _proof(leaves, 0));
    }

    /// @dev A refused claim does not freeze anything.
    function test_failedClaimsDoNotFreezeTheFormula() public {
        (TimeLockMerkleDropH16 drop, bytes32[] memory leaves) =
            _dropFor(TimeLockMerkleDropH16.LeafEncoding.PackedIndexAccount);
        vm.warp(UNLOCK_AT);
        vm.expectRevert(TimeLockMerkleDropH16.InvalidProof.selector);
        vm.prank(accounts[0]);
        drop.claim(_index(0), leaves[0], _proof(leaves, 0));
        _assertState(drop, TimeLockMerkleDropH16.LeafEncoding.StandardIndexAccount, false);
    }

    /// @dev The choice is not tied to the clock: a contract deployed late can still be set up, as long as
    /// nobody has claimed.
    function testFuzz_setLeafEncodingAtAnyTimeBeforeTheFirstClaim(uint256 timestamp, uint8 encoding) public {
        encoding = uint8(bound(encoding, 0, ENCODINGS - 1));
        (TimeLockMerkleDropH16 drop, bytes32[] memory leaves) = _dropFor(_encoding(encoding));
        vm.warp(bound(timestamp, 0, type(uint64).max));
        vm.prank(OWNER);
        drop.setLeafEncoding(_encoding(encoding), _index(5), accounts[5], _proof(leaves, 5));
        _assertState(drop, _encoding(encoding), true);
    }

    /// @dev Selecting a formula gives the owner no claim of its own and no way around the time lock.
    function test_selectingAFormulaGrantsTheOwnerNothingElse() public {
        (TimeLockMerkleDropH16 drop, bytes32[] memory leaves) =
            _dropFor(TimeLockMerkleDropH16.LeafEncoding.StandardAccountIndex);
        bytes32[] memory proof = _proof(leaves, 0);
        vm.startPrank(OWNER);
        drop.setLeafEncoding(TimeLockMerkleDropH16.LeafEncoding.StandardAccountIndex, _index(0), accounts[0], proof);

        vm.warp(UNLOCK_AT - 1);
        vm.expectRevert(TimeLockMerkleDropH16.NotYetUnlocked.selector);
        drop.claim(_index(0), leaves[0], proof);
        vm.warp(UNLOCK_AT);
        vm.expectRevert(TimeLockMerkleDropH16.InvalidProof.selector);
        drop.claim(_index(0), leaves[0], proof);
        vm.stopPrank();
        assertFalse(drop.isClaimed(_index(0)));
        assertEq(drop.MERKLE_ROOT(), drop.MERKLE_ROOT());
        assertEq(drop.owner(), OWNER);
    }
}
