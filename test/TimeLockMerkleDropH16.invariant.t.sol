// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Test} from "forge-std/Test.sol";
import {TimeLockMerkleDropH16} from "../src/TimeLockMerkleDropH16.sol";

/// @dev Drives the vault with random claims, funding, sweeps and time steps, and keeps its own books.
/// Every call is wrapped so the handler itself never reverts; what the vault did is checked instead.
contract DropHandler is Test {
    uint256 internal constant UNLOCK_AT = 1_798_707_600;
    uint256 internal constant EXPIRES_AT = 1_798_794_000;
    bytes32 internal constant ROOT = 0x05eb6cadd39c90a55c030f3a1026ed500c93b7bf2146f0ed56d5f678427ce825;
    address internal constant OWNER = 0x293a101C65A367263141E0F354f1c6fCD190CEf3;

    TimeLockMerkleDropH16 public immutable drop;

    uint256 public currentTime;
    uint256 public funded;
    uint256 public swept;
    uint256 public sweepsBeforeExpiry;
    uint256 public claimsOutsideWindow;
    uint256 public duplicateClaimsAccepted;
    uint256 public strangerSweeps;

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

    function claim(uint256 index, uint256 actorSeed) external atCurrentTime {
        index = bound(index, 0, 600);
        address actor = actors[actorSeed % actors.length];
        bool inWindow = currentTime >= UNLOCK_AT && currentTime < EXPIRES_AT;

        vm.prank(actor);
        try drop.claim(index, ROOT, new bytes32[](0)) {
            if (!inWindow) ++claimsOutsideWindow;
            if (ghostClaimed[index]) ++duplicateClaimsAccepted;
            ghostClaimed[index] = true;
            ghostClaimant[index] = actor;
            ghostClaimedAt[index] = currentTime;
            claimedIndices.push(index);
        } catch {
            // A refusal is only legitimate outside the window or for a taken index.
            assertTrue(!inWindow || ghostClaimed[index], "valid claim refused");
        }
    }

    function claimWithBadLeaf(uint256 index, bytes32 leaf) external atCurrentTime {
        if (leaf == ROOT) return;
        index = bound(index, 0, 600);
        vm.prank(actors[0]);
        try drop.claim(index, leaf, new bytes32[](0)) {
            // Counted as an out-of-window claim so the invariant fails loudly.
            ++claimsOutsideWindow;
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

    /// @dev A claim, once recorded, never changes.
    function invariant_claimRecordsArePermanent() public view {
        uint256 count = handler.claimedCount();
        for (uint256 i; i < count; ++i) {
            uint256 index = handler.claimedIndices(i);
            assertTrue(drop.isClaimed(index));
            (address claimant, bytes32 leaf, uint64 claimedAt) = drop.claimRecord(index);
            assertEq(claimant, handler.ghostClaimant(index));
            assertEq(leaf, drop.MERKLE_ROOT());
            assertEq(claimedAt, handler.ghostClaimedAt(index));
        }
    }

    /// @dev No token, no change of owner without the owner.
    function invariant_noSupplyAndOwnerUnchanged() public view {
        assertEq(drop.totalSupply(), 0);
        assertEq(drop.owner(), OWNER);
    }
}
