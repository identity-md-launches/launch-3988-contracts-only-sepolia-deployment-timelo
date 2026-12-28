// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Test} from "forge-std/Test.sol";
import {TimeLockMerkleDropH16} from "../src/TimeLockMerkleDropH16.sol";
import {MerkleFixture} from "./utils/MerkleFixture.sol";

/// @dev Drives the vault with random claims, funding, sweeps and time steps, and keeps its own books.
/// Every call is wrapped so the handler itself never reverts; what the vault did is checked instead.
///
/// The handler builds a tree of TREE_SIZE entries, entry i being (index i, actors[i % 3]), and installs
/// its root in the deployed runtime (MerkleFixture). Claims are made with real proofs of that tree.
contract DropHandler is MerkleFixture {
    uint256 internal constant UNLOCK_AT = 1_798_707_600;
    uint256 internal constant EXPIRES_AT = 1_798_794_000;
    address internal constant OWNER = 0x293a101C65A367263141E0F354f1c6fCD190CEf3;

    TimeLockMerkleDropH16 public immutable drop;

    uint256 public currentTime;
    uint256 public funded;
    uint256 public swept;
    uint256 public sweepsBeforeExpiry;
    uint256 public claimsOutsideWindow;
    uint256 public duplicateClaimsAccepted;
    uint256 public strangerSweeps;
    uint256 public claimsByNonHolders;
    uint256 public forgedClaims;

    uint256 internal constant TREE_SIZE = 64;
    bytes32[] internal leaves;
    bytes32 public treeRoot;

    uint256[] public claimedIndices;
    mapping(uint256 index => address claimant) public ghostClaimant;
    mapping(uint256 index => uint256 claimedAt) public ghostClaimedAt;
    mapping(uint256 index => bool claimed) public ghostClaimed;

    address[3] internal actors;
    address payable[2] internal recipients;

    constructor(TimeLockMerkleDropH16 drop_) {
        drop = drop_;
        currentTime = UNLOCK_AT - 3 hours;
        actors = [makeAddr("actor 0"), makeAddr("actor 1"), makeAddr("actor 2")];
        recipients = [payable(makeAddr("recipient 0")), payable(makeAddr("recipient 1"))];

        for (uint256 i; i < TREE_SIZE; ++i) {
            leaves.push(_leaf(i, actors[i % actors.length]));
        }
        (treeRoot,) = _tree(leaves, 0);
        _setRoot(drop_, treeRoot);
    }

    function holderOf(uint256 index) public view returns (address) {
        return actors[index % actors.length];
    }

    function leafAt(uint256 index) external view returns (bytes32) {
        return leaves[index];
    }

    modifier atCurrentTime() {
        vm.warp(currentTime);
        _;
    }

    function claimedCount() external view returns (uint256) {
        return claimedIndices.length;
    }

    function recipientsBalance() external view returns (uint256) {
        return recipients[0].balance + recipients[1].balance;
    }

    function advanceTime(uint256 step) external {
        currentTime += bound(step, 0, 6 hours);
        vm.warp(currentTime);
    }

    /// @dev One time in three, lands exactly on the next boundary second, so runs cross the whole
    /// lifecycle and act on the edges themselves: UNLOCK_AT - 1, UNLOCK_AT, EXPIRES_AT - 1, EXPIRES_AT.
    function jumpToNextBoundary(uint256 seed) external {
        if (seed % 3 == 0) {
            uint256[4] memory boundaries = [UNLOCK_AT - 1, UNLOCK_AT, EXPIRES_AT - 1, EXPIRES_AT];
            for (uint256 i; i < boundaries.length; ++i) {
                if (currentTime < boundaries[i]) {
                    currentTime = boundaries[i];
                    break;
                }
            }
        }
        vm.warp(currentTime);
    }

    /// @dev Any actor presents the real leaf and proof of `index`. Only its holder may succeed.
    function claim(uint256 index, uint256 actorSeed) external atCurrentTime {
        index = bound(index, 0, TREE_SIZE - 1);
        address actor = actors[actorSeed % actors.length];
        bool inWindow = currentTime >= UNLOCK_AT && currentTime < EXPIRES_AT;
        (, bytes32[] memory proof) = _tree(leaves, index);

        vm.prank(actor);
        try drop.claim(index, leaves[index], proof) {
            if (!inWindow) ++claimsOutsideWindow;
            if (ghostClaimed[index]) ++duplicateClaimsAccepted;
            if (actor != holderOf(index)) ++claimsByNonHolders;
            ghostClaimed[index] = true;
            ghostClaimant[index] = actor;
            ghostClaimedAt[index] = currentTime;
            claimedIndices.push(index);
        } catch {
            // A refusal is only legitimate outside the window, for a taken index, or for a non-holder.
            assertTrue(!inWindow || ghostClaimed[index] || actor != holderOf(index), "valid claim refused");
        }
    }

    /// @dev The holder of `from` presents its real leaf and proof under another index.
    function claimUnderAnotherIndex(uint256 from, uint256 to) external atCurrentTime {
        from = bound(from, 0, TREE_SIZE - 1);
        to = bound(to, 0, 600);
        if (to == from) return;
        (, bytes32[] memory proof) = _tree(leaves, from);
        vm.prank(holderOf(from));
        try drop.claim(to, leaves[from], proof) {
            ++forgedClaims;
        } catch {}
    }

    /// @dev The root with an empty proof, or an inner node with the rest of its path.
    function claimWithRootOrInnerNode(uint256 index, uint256 pair, uint256 actorSeed, bool useRoot)
        external
        atCurrentTime
    {
        index = bound(index, 0, 600);
        bytes32 node = treeRoot;
        bytes32[] memory proof = new bytes32[](0);
        if (!useRoot) {
            pair = bound(pair, 0, TREE_SIZE / 2 - 1);
            node = _hashPair(leaves[2 * pair], leaves[2 * pair + 1]);
            (, bytes32[] memory leafProof) = _tree(leaves, 2 * pair);
            proof = new bytes32[](leafProof.length - 1);
            for (uint256 i; i < proof.length; ++i) {
                proof[i] = leafProof[i + 1];
            }
            assertTrue(drop.verifyLeaf(node, proof), "inner node should pass the bare Merkle check");
        }
        vm.prank(actors[actorSeed % actors.length]);
        try drop.claim(index, node, proof) {
            ++forgedClaims;
        } catch {}
    }

    function claimWithBadLeaf(uint256 index, bytes32 leaf) external atCurrentTime {
        index = bound(index, 0, 600);
        vm.prank(actors[0]);
        try drop.claim(index, leaf, new bytes32[](0)) {
            ++forgedClaims;
        } catch {}
    }

    function fund(uint256 amount) external atCurrentTime {
        amount = bound(amount, 0, 10 ether);
        vm.deal(address(this), amount);
        (bool ok,) = address(drop).call{value: amount}("");
        assertTrue(ok, "funding refused");
        funded += amount;
    }

    function sweepAsOwner(uint256 recipientSeed) external atCurrentTime {
        address payable to = recipients[recipientSeed % recipients.length];
        uint256 balance = address(drop).balance;
        vm.prank(OWNER);
        try drop.sweepAfterExpiry(to) {
            if (currentTime < EXPIRES_AT) ++sweepsBeforeExpiry;
            swept += balance;
        } catch {
            assertLt(currentTime, EXPIRES_AT, "sweep refused after expiry");
        }
    }

    function sweepAsStranger(uint256 actorSeed) external atCurrentTime {
        address actor = actors[actorSeed % actors.length];
        vm.prank(actor);
        try drop.sweepAfterExpiry(payable(actor)) {
            ++strangerSweeps;
        } catch {}
    }
}

contract TimeLockMerkleDropH16InvariantTest is Test {
    uint256 internal constant EXPIRES_AT = 1_798_794_000;
    address internal constant OWNER = 0x293a101C65A367263141E0F354f1c6fCD190CEf3;

    TimeLockMerkleDropH16 internal drop;
    DropHandler internal handler;

    function setUp() public {
        drop = new TimeLockMerkleDropH16();
        handler = new DropHandler(drop);
        targetContract(address(handler));
    }

    /// @dev The handler's claims are real ones: walked by hand through the lifecycle, holders claim with
    /// their proofs inside the window, and nobody else does. Without this the invariants could hold vacuously.
    function test_handlerClaimsSucceedForHoldersOnly() public {
        handler.jumpToNextBoundary(0); // UNLOCK_AT - 1
        handler.claim(0, 0);
        assertEq(handler.claimedCount(), 0);
        assertFalse(drop.leafEncodingFrozen());

        handler.jumpToNextBoundary(0); // UNLOCK_AT
        for (uint256 i; i < 9; ++i) {
            handler.claim(i, i + 1); // not the holder of entry i
            handler.claimUnderAnotherIndex(i, i + 20);
            handler.claimWithRootOrInnerNode(i, i, i, i % 2 == 0);
        }
        assertEq(handler.claimedCount(), 0);
        for (uint256 i; i < 9; ++i) {
            handler.claim(i, i); // the holder of entry i
            handler.claim(i, i); // and once only
        }
        assertEq(handler.claimedCount(), 9);

        handler.jumpToNextBoundary(0); // EXPIRES_AT - 1
        handler.claim(9, 9);
        assertEq(handler.claimedCount(), 10);
        handler.jumpToNextBoundary(0); // EXPIRES_AT
        handler.claim(10, 10);
        assertEq(handler.claimedCount(), 10);

        for (uint256 i; i < 10; ++i) {
            assertTrue(drop.isClaimed(i));
            (address claimant,,) = drop.claimRecord(i);
            assertEq(claimant, handler.holderOf(i));
        }
        assertFalse(drop.isClaimed(10));
        invariant_claimsOnlyInsideWindowAndOnlyOnce();
        invariant_onlyHoldersClaimAndOnlyTheirOwnIndex();
        invariant_leafEncodingIsStableAndFreezesWithTheFirstClaim();
        invariant_claimRecordsArePermanent();
    }

    /// @dev ETH is conserved: what was sent in is either still in the vault or was swept to a recipient.
    function invariant_ethIsConserved() public view {
        assertEq(address(drop).balance, handler.funded() - handler.swept());
        assertEq(handler.recipientsBalance(), handler.swept());
    }

    /// @dev Nothing leaves before expiry, and nobody but the owner ever sweeps.
    function invariant_noEthLeavesBeforeExpiryOrToStrangers() public view {
        assertEq(handler.sweepsBeforeExpiry(), 0);
        assertEq(handler.strangerSweeps(), 0);
        if (handler.currentTime() < EXPIRES_AT) {
            assertEq(handler.swept(), 0);
            assertEq(address(drop).balance, handler.funded());
        }
    }

    /// @dev Claims only happen inside the window, once per index, and only with a valid proof.
    function invariant_claimsOnlyInsideWindowAndOnlyOnce() public view {
        assertEq(handler.claimsOutsideWindow(), 0);
        assertEq(handler.duplicateClaimsAccepted(), 0);
    }

    /// @dev Nobody claims with a leaf that is not its own leaf for that index: no copied proof, no leaf
    /// moved to another index, no root, no inner node, no made-up leaf.
    function invariant_onlyHoldersClaimAndOnlyTheirOwnIndex() public view {
        assertEq(handler.claimsByNonHolders(), 0);
        assertEq(handler.forgedClaims(), 0);
    }

    /// @dev The leaf formula never changes, and is frozen from the first claim on.
    function invariant_leafEncodingIsStableAndFreezesWithTheFirstClaim() public view {
        assertEq(uint8(drop.leafEncoding()), uint8(TimeLockMerkleDropH16.LeafEncoding.StandardIndexAccount));
        assertEq(drop.leafEncodingFrozen(), handler.claimedCount() > 0);
    }

    /// @dev A claim, once recorded, never changes.
    function invariant_claimRecordsArePermanent() public view {
        uint256 count = handler.claimedCount();
        for (uint256 i; i < count; ++i) {
            uint256 index = handler.claimedIndices(i);
            assertTrue(drop.isClaimed(index));
            (address claimant, bytes32 leaf, uint64 claimedAt) = drop.claimRecord(index);
            assertEq(claimant, handler.ghostClaimant(index));
            assertEq(claimant, handler.holderOf(index));
            assertEq(leaf, handler.leafAt(index));
            assertEq(leaf, drop.leafOf(index, claimant));
            assertEq(claimedAt, handler.ghostClaimedAt(index));
        }
    }

    /// @dev No token, no change of owner without the owner.
    function invariant_noSupplyAndOwnerUnchanged() public view {
        assertEq(drop.totalSupply(), 0);
        assertEq(drop.owner(), OWNER);
    }
}
