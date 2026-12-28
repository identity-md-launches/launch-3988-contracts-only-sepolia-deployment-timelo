// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Test} from "forge-std/Test.sol";
import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {MerkleProof} from "@openzeppelin/contracts/utils/cryptography/MerkleProof.sol";
import {TimeLockMerkleDropH16} from "../src/TimeLockMerkleDropH16.sol";

/// @dev Has no receive or fallback: every ETH transfer to it fails.
contract EthRejecter {}

/// @dev An owner that tries to sweep a second time from inside the first sweep's ETH transfer.
contract ReentrantOwner {
    TimeLockMerkleDropH16 public immutable drop;
    bool public reentered;
    bool public reentrySucceeded;
    bytes public reentryRevertData;

    constructor(TimeLockMerkleDropH16 drop_) {
        drop = drop_;
    }

    function acceptOwnership() external {
        drop.acceptOwnership();
    }

    function sweep() external {
        drop.sweepAfterExpiry(payable(address(this)));
    }

    receive() external payable {
        if (reentered) return;
        reentered = true;
        try drop.sweepAfterExpiry(payable(address(this))) {
            reentrySucceeded = true;
        } catch (bytes memory data) {
            reentryRevertData = data;
        }
    }
}

/// @dev The tree behind MERKLE_ROOT is not part of this repository, so no real leaf or sibling is known
/// here. OpenZeppelin's `MerkleProof.verify` accepts the root itself with an empty proof (a proof of
/// length zero "recomputes" the root as the leaf), and that is the one proof these tests can present to
/// the production constant. Every success path below uses it; see README "Known properties".
abstract contract DropFixture is Test {
    uint256 internal constant UNLOCK_AT = 1_798_707_600;
    uint256 internal constant EXPIRES_AT = 1_798_794_000;
    bytes32 internal constant ROOT = 0x05eb6cadd39c90a55c030f3a1026ed500c93b7bf2146f0ed56d5f678427ce825;
    address internal constant OWNER = 0x293a101C65A367263141E0F354f1c6fCD190CEf3;

    TimeLockMerkleDropH16 internal drop;
    address internal alice = makeAddr("alice");
    address internal bob = makeAddr("bob");
    address payable internal treasury = payable(makeAddr("treasury"));

    function setUp() public virtual {
        drop = new TimeLockMerkleDropH16();
    }

    function _noProof() internal pure returns (bytes32[] memory) {
        return new bytes32[](0);
    }

    function _claimAs(address who, uint256 index) internal {
        vm.prank(who);
        drop.claim(index, ROOT, _noProof());
    }

    function _fund(uint256 amount) internal {
        address funder = makeAddr("funder");
        vm.deal(funder, amount);
        vm.prank(funder);
        (bool ok,) = address(drop).call{value: amount}("");
        assertTrue(ok, "funding failed");
    }
}

contract TimeLockMerkleDropH16Test is DropFixture {
    // ---------------------------------------------------------------------------------------------
    // Constants and views
    // ---------------------------------------------------------------------------------------------

    function test_constantsMatchTheBrief() public view {
        assertEq(drop.DROP_HOUR(), 16);
        assertEq(drop.UNLOCK_AT(), 1_798_707_600);
        assertEq(drop.EXPIRES_AT(), 1_798_794_000);
        assertEq(drop.EXPIRES_AT() - drop.UNLOCK_AT(), 86_400);
        assertEq(drop.EXPIRES_AT() - drop.UNLOCK_AT(), 24 hours);
        assertEq(drop.MERKLE_ROOT(), 0x05eb6cadd39c90a55c030f3a1026ed500c93b7bf2146f0ed56d5f678427ce825);
        assertEq(drop.symbol(), "TLMD16");
        assertEq(drop.totalSupply(), 0);
    }

    function test_ownerIsTheLaunchOwnerNotTheDeployer() public view {
        assertEq(drop.owner(), OWNER);
        assertEq(drop.LAUNCH_OWNER(), OWNER);
        assertTrue(drop.owner() != address(this));
        assertEq(drop.pendingOwner(), address(0));
    }

    function test_constructorSucceedsBeforeDuringAndAfterTheWindow() public {
        uint256[6] memory times = [uint256(0), 1, UNLOCK_AT - 1, UNLOCK_AT, EXPIRES_AT, type(uint64).max];
        for (uint256 i; i < times.length; ++i) {
            vm.warp(times[i]);
            TimeLockMerkleDropH16 fresh = new TimeLockMerkleDropH16();
            assertEq(fresh.owner(), OWNER);
            assertEq(fresh.totalSupply(), 0);
        }
    }

    function testFuzz_constructorNeverRevertsOnTimestamp(uint256 timestamp) public {
        vm.warp(bound(timestamp, 0, type(uint64).max));
        TimeLockMerkleDropH16 fresh = new TimeLockMerkleDropH16();
        assertEq(fresh.owner(), OWNER);
        assertEq(fresh.symbol(), "TLMD16");
    }

    function test_isWindowOpenBoundaries() public {
        vm.warp(UNLOCK_AT - 1);
        assertFalse(drop.isWindowOpen());
        vm.warp(UNLOCK_AT);
        assertTrue(drop.isWindowOpen());
        vm.warp(EXPIRES_AT - 1);
        assertTrue(drop.isWindowOpen());
        vm.warp(EXPIRES_AT);
        assertFalse(drop.isWindowOpen());
    }

    function testFuzz_isWindowOpenMatchesDefinition(uint256 timestamp) public {
        timestamp = bound(timestamp, 0, type(uint64).max);
        vm.warp(timestamp);
        assertEq(drop.isWindowOpen(), timestamp >= UNLOCK_AT && timestamp < EXPIRES_AT);
    }

    function test_totalSupplyStaysZeroAfterClaims() public {
        vm.warp(UNLOCK_AT);
        _claimAs(alice, 0);
        _claimAs(bob, 1);
        assertEq(drop.totalSupply(), 0);
    }

    // ---------------------------------------------------------------------------------------------
    // verifyLeaf
    // ---------------------------------------------------------------------------------------------

    function test_verifyLeaf() public view {
        assertTrue(drop.verifyLeaf(ROOT, _noProof()));
        assertFalse(drop.verifyLeaf(bytes32(0), _noProof()));
        assertFalse(drop.verifyLeaf(keccak256("not a leaf"), _noProof()));

        bytes32[] memory proof = new bytes32[](1);
        proof[0] = keccak256("sibling");
        assertFalse(drop.verifyLeaf(ROOT, proof));
        assertFalse(drop.verifyLeaf(keccak256("not a leaf"), proof));
    }

    function test_verifyLeafDoesNotDependOnTime() public {
        vm.warp(UNLOCK_AT - 1);
        assertTrue(drop.verifyLeaf(ROOT, _noProof()));
        vm.warp(EXPIRES_AT);
        assertTrue(drop.verifyLeaf(ROOT, _noProof()));
    }

    function testFuzz_verifyLeafAgreesWithOpenZeppelin(bytes32 leaf, bytes32[] memory proof) public view {
        assertEq(drop.verifyLeaf(leaf, proof), MerkleProof.verify(proof, ROOT, leaf));
        assertEq(drop.verifyLeaf(leaf, proof), MerkleProof.processProof(proof, leaf) == ROOT);
    }

    // ---------------------------------------------------------------------------------------------
    // claim: time lock
    // ---------------------------------------------------------------------------------------------

    function test_claimRevertsOneSecondBeforeUnlock() public {
        vm.warp(UNLOCK_AT - 1);
        vm.expectRevert(TimeLockMerkleDropH16.NotYetUnlocked.selector);
        vm.prank(alice);
        drop.claim(0, ROOT, _noProof());
        assertFalse(drop.isClaimed(0));
    }

    function test_claimSucceedsExactlyAtUnlock() public {
        vm.warp(UNLOCK_AT);

        vm.expectEmit(true, true, true, true, address(drop));
        emit TimeLockMerkleDropH16.DropClaimed(16, 7, alice, ROOT, uint64(UNLOCK_AT));
        _claimAs(alice, 7);

        assertTrue(drop.isClaimed(7));
        (address claimant, bytes32 leaf, uint64 claimedAt) = drop.claimRecord(7);
        assertEq(claimant, alice);
        assertEq(leaf, ROOT);
        assertEq(claimedAt, UNLOCK_AT);
    }

    function test_claimSucceedsOneSecondBeforeExpiry() public {
        vm.warp(EXPIRES_AT - 1);

        vm.expectEmit(true, true, true, true, address(drop));
        emit TimeLockMerkleDropH16.DropClaimed(16, 42, bob, ROOT, uint64(EXPIRES_AT - 1));
        _claimAs(bob, 42);

        assertTrue(drop.isClaimed(42));
        (address claimant, bytes32 leaf, uint64 claimedAt) = drop.claimRecord(42);
        assertEq(claimant, bob);
        assertEq(leaf, ROOT);
        assertEq(claimedAt, EXPIRES_AT - 1);
    }

    function test_claimRevertsExactlyAtExpiry() public {
        vm.warp(EXPIRES_AT);
        vm.expectRevert(TimeLockMerkleDropH16.DropExpired.selector);
        vm.prank(alice);
        drop.claim(0, ROOT, _noProof());
        assertFalse(drop.isClaimed(0));
    }

    function test_claimRevertsLongAfterExpiry() public {
        vm.warp(EXPIRES_AT + 365 days);
        vm.expectRevert(TimeLockMerkleDropH16.DropExpired.selector);
        drop.claim(0, ROOT, _noProof());
    }

    function testFuzz_claimBeforeUnlockAlwaysReverts(uint256 timestamp, uint256 index, address claimant) public {
        vm.warp(bound(timestamp, 0, UNLOCK_AT - 1));
        vm.expectRevert(TimeLockMerkleDropH16.NotYetUnlocked.selector);
        vm.prank(claimant);
        drop.claim(index, ROOT, _noProof());
        assertFalse(drop.isClaimed(index));
    }

    function testFuzz_claimInsideWindowSucceeds(uint256 timestamp, uint256 index, address claimant) public {
        timestamp = bound(timestamp, UNLOCK_AT, EXPIRES_AT - 1);
        vm.warp(timestamp);

        vm.expectEmit(true, true, true, true, address(drop));
        emit TimeLockMerkleDropH16.DropClaimed(16, index, claimant, ROOT, uint64(timestamp));
        _claimAs(claimant, index);

        assertTrue(drop.isClaimed(index));
        (address recorded, bytes32 leaf, uint64 claimedAt) = drop.claimRecord(index);
        assertEq(recorded, claimant);
        assertEq(leaf, ROOT);
        assertEq(claimedAt, timestamp);
    }

    function testFuzz_claimAtOrAfterExpiryAlwaysReverts(uint256 timestamp, uint256 index, address claimant) public {
        vm.warp(bound(timestamp, EXPIRES_AT, type(uint64).max));
        vm.expectRevert(TimeLockMerkleDropH16.DropExpired.selector);
        vm.prank(claimant);
        drop.claim(index, ROOT, _noProof());
        assertFalse(drop.isClaimed(index));
    }

    // ---------------------------------------------------------------------------------------------
    // claim: duplicates and the bitmap
    // ---------------------------------------------------------------------------------------------

    function test_duplicateClaimReverts() public {
        vm.warp(UNLOCK_AT);
        _claimAs(alice, 3);

        vm.expectRevert(TimeLockMerkleDropH16.AlreadyClaimed.selector);
        vm.prank(alice);
        drop.claim(3, ROOT, _noProof());

        // A different caller, later in the window, cannot take the index either.
        vm.warp(EXPIRES_AT - 1);
        vm.expectRevert(TimeLockMerkleDropH16.AlreadyClaimed.selector);
        vm.prank(bob);
        drop.claim(3, ROOT, _noProof());

        (address claimant,, uint64 claimedAt) = drop.claimRecord(3);
        assertEq(claimant, alice);
        assertEq(claimedAt, UNLOCK_AT);
    }

    function testFuzz_duplicateClaimReverts(uint256 index, address first, address second, uint256 t1, uint256 t2)
        public
    {
        t1 = bound(t1, UNLOCK_AT, EXPIRES_AT - 1);
        t2 = bound(t2, t1, EXPIRES_AT - 1);
        vm.warp(t1);
        _claimAs(first, index);

        vm.warp(t2);
        vm.expectRevert(TimeLockMerkleDropH16.AlreadyClaimed.selector);
        vm.prank(second);
        drop.claim(index, ROOT, _noProof());

        (address claimant,, uint64 claimedAt) = drop.claimRecord(index);
        assertEq(claimant, first);
        assertEq(claimedAt, t1);
    }

    function test_unclaimedRecordIsEmpty() public view {
        assertFalse(drop.isClaimed(0));
        (address claimant, bytes32 leaf, uint64 claimedAt) = drop.claimRecord(0);
        assertEq(claimant, address(0));
        assertEq(leaf, bytes32(0));
        assertEq(claimedAt, 0);
    }

    /// @dev Storage layout: 0 Ownable._owner, 1 Ownable2Step._pendingOwner, 2 ReentrancyGuard._status,
    /// 3 the claim bitmap mapping. 256 indices share one storage word.
    function test_claimsArePackedInABitmap() public {
        uint256 bitmapSlot = 3;
        bytes32 word0 = keccak256(abi.encode(uint256(0), bitmapSlot));
        bytes32 word1 = keccak256(abi.encode(uint256(1), bitmapSlot));
        vm.warp(UNLOCK_AT);

        _claimAs(alice, 0);
        assertEq(uint256(vm.load(address(drop), word0)), 1);
        _claimAs(alice, 1);
        assertEq(uint256(vm.load(address(drop), word0)), 3);
        _claimAs(bob, 255);
        assertEq(uint256(vm.load(address(drop), word0)), 3 | (uint256(1) << 255));
        assertEq(uint256(vm.load(address(drop), word1)), 0);

        _claimAs(bob, 256);
        _claimAs(bob, 258);
        assertEq(uint256(vm.load(address(drop), word0)), 3 | (uint256(1) << 255));
        assertEq(uint256(vm.load(address(drop), word1)), 5);

        assertTrue(drop.isClaimed(0) && drop.isClaimed(1) && drop.isClaimed(255));
        assertTrue(drop.isClaimed(256) && drop.isClaimed(258));
        assertFalse(drop.isClaimed(2) || drop.isClaimed(254) || drop.isClaimed(257) || drop.isClaimed(511));
    }

    function test_extremeIndicesAreIndependent() public {
        vm.warp(UNLOCK_AT);
        _claimAs(alice, type(uint256).max);
        assertTrue(drop.isClaimed(type(uint256).max));
        assertFalse(drop.isClaimed(type(uint256).max - 1));
        assertFalse(drop.isClaimed(0));
        assertFalse(drop.isClaimed(255));

        _claimAs(bob, type(uint256).max - 1);
        _claimAs(bob, 0);
        (address claimant,,) = drop.claimRecord(type(uint256).max);
        assertEq(claimant, alice);
    }

    function testFuzz_claimingOneIndexLeavesOthersUnclaimed(uint256 a, uint256 b) public {
        vm.assume(a != b);
        vm.warp(UNLOCK_AT);
        _claimAs(alice, a);
        assertTrue(drop.isClaimed(a));
        assertFalse(drop.isClaimed(b));

        _claimAs(bob, b);
        assertTrue(drop.isClaimed(a));
        assertTrue(drop.isClaimed(b));
        (address claimantA,,) = drop.claimRecord(a);
        (address claimantB,,) = drop.claimRecord(b);
        assertEq(claimantA, alice);
        assertEq(claimantB, bob);
    }

    // ---------------------------------------------------------------------------------------------
    // claim: proofs
    // ---------------------------------------------------------------------------------------------

    function test_claimRevertsOnWrongLeaf() public {
        vm.warp(UNLOCK_AT);
        vm.expectRevert(TimeLockMerkleDropH16.InvalidProof.selector);
        drop.claim(0, keccak256("not a leaf"), _noProof());

        vm.expectRevert(TimeLockMerkleDropH16.InvalidProof.selector);
        drop.claim(0, bytes32(0), _noProof());
        assertFalse(drop.isClaimed(0));
    }

    function test_claimRevertsOnWrongProof() public {
        vm.warp(UNLOCK_AT);
        bytes32[] memory proof = new bytes32[](2);
        proof[0] = keccak256("sibling 0");
        proof[1] = keccak256("sibling 1");

        vm.expectRevert(TimeLockMerkleDropH16.InvalidProof.selector);
        drop.claim(0, keccak256("leaf"), proof);

        // The root stops verifying as soon as any sibling is appended to its proof.
        vm.expectRevert(TimeLockMerkleDropH16.InvalidProof.selector);
        drop.claim(0, ROOT, proof);
        assertFalse(drop.isClaimed(0));
    }

    function test_failedProofDoesNotConsumeTheIndex() public {
        vm.warp(UNLOCK_AT);
        vm.expectRevert(TimeLockMerkleDropH16.InvalidProof.selector);
        vm.prank(bob);
        drop.claim(9, keccak256("not a leaf"), _noProof());

        _claimAs(alice, 9);
        (address claimant,,) = drop.claimRecord(9);
        assertEq(claimant, alice);
    }

    function testFuzz_invalidProofReverts(uint256 index, bytes32 leaf, bytes32[] memory proof, uint256 timestamp)
        public
    {
        vm.assume(MerkleProof.processProof(proof, leaf) != ROOT);
        vm.warp(bound(timestamp, UNLOCK_AT, EXPIRES_AT - 1));
        vm.expectRevert(TimeLockMerkleDropH16.InvalidProof.selector);
        drop.claim(index, leaf, proof);
        assertFalse(drop.isClaimed(index));
    }

    // ---------------------------------------------------------------------------------------------
    // claim: order of the checks
    // ---------------------------------------------------------------------------------------------

    function test_timeLockIsCheckedBeforeTheProof() public {
        vm.warp(UNLOCK_AT - 1);
        vm.expectRevert(TimeLockMerkleDropH16.NotYetUnlocked.selector);
        drop.claim(0, keccak256("not a leaf"), _noProof());

        vm.warp(EXPIRES_AT);
        vm.expectRevert(TimeLockMerkleDropH16.DropExpired.selector);
        drop.claim(0, keccak256("not a leaf"), _noProof());
    }

    function test_expiryIsCheckedBeforeAlreadyClaimed() public {
        vm.warp(EXPIRES_AT - 1);
        _claimAs(alice, 5);
        vm.warp(EXPIRES_AT);
        vm.expectRevert(TimeLockMerkleDropH16.DropExpired.selector);
        drop.claim(5, ROOT, _noProof());
        // The record outlives the window.
        assertTrue(drop.isClaimed(5));
    }

    function test_alreadyClaimedIsCheckedBeforeTheProof() public {
        vm.warp(UNLOCK_AT);
        _claimAs(alice, 5);
        vm.expectRevert(TimeLockMerkleDropH16.AlreadyClaimed.selector);
        drop.claim(5, keccak256("not a leaf"), _noProof());
    }

    function test_claimIsNotPayable() public {
        vm.warp(UNLOCK_AT);
        vm.deal(alice, 1 ether);
        vm.prank(alice);
        (bool ok,) =
            address(drop).call{value: 1 wei}(abi.encodeCall(TimeLockMerkleDropH16.claim, (0, ROOT, _noProof())));
        assertFalse(ok);
        assertFalse(drop.isClaimed(0));
        assertEq(address(drop).balance, 0);
    }

    // ---------------------------------------------------------------------------------------------
    // ETH in, sweepAfterExpiry out
    // ---------------------------------------------------------------------------------------------

    function test_receiveAcceptsEthAndEmits() public {
        vm.deal(alice, 2 ether);
        vm.expectEmit(true, true, true, true, address(drop));
        emit TimeLockMerkleDropH16.EthReceived(alice, 2 ether);
        vm.prank(alice);
        (bool ok,) = address(drop).call{value: 2 ether}("");
        assertTrue(ok);
        assertEq(address(drop).balance, 2 ether);
    }

    function test_unknownSelectorIsRejected() public {
        vm.deal(alice, 1 ether);
        vm.prank(alice);
        (bool ok,) = address(drop).call{value: 1 ether}(hex"deadbeef");
        assertFalse(ok);
        (ok,) = address(drop).call(hex"deadbeef");
        assertFalse(ok);
    }

    function test_sweepRevertsBeforeUnlockDuringWindowAndOneSecondBeforeExpiry() public {
        _fund(1 ether);
        uint256[4] memory times = [uint256(1), UNLOCK_AT - 1, UNLOCK_AT, EXPIRES_AT - 1];
        for (uint256 i; i < times.length; ++i) {
            vm.warp(times[i]);
            vm.expectRevert(TimeLockMerkleDropH16.NotYetExpired.selector);
            vm.prank(OWNER);
            drop.sweepAfterExpiry(treasury);
        }
        assertEq(address(drop).balance, 1 ether);
        assertEq(treasury.balance, 0);
    }

    function test_sweepSucceedsExactlyAtExpiry() public {
        _fund(3 ether);
        vm.warp(EXPIRES_AT);

        vm.expectEmit(true, true, true, true, address(drop));
        emit TimeLockMerkleDropH16.SweptAfterExpiry(treasury, 3 ether);
        vm.prank(OWNER);
        drop.sweepAfterExpiry(treasury);

        assertEq(address(drop).balance, 0);
        assertEq(treasury.balance, 3 ether);
    }

    function test_sweepIsOwnerOnlyBeforeAndAfterExpiry() public {
        _fund(1 ether);
        vm.warp(EXPIRES_AT - 1);
        vm.expectRevert(abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, alice));
        vm.prank(alice);
        drop.sweepAfterExpiry(payable(alice));

        vm.warp(EXPIRES_AT + 1);
        vm.expectRevert(abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, alice));
        vm.prank(alice);
        drop.sweepAfterExpiry(payable(alice));

        // The contract that deployed it has no power either.
        vm.expectRevert(abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, address(this)));
        drop.sweepAfterExpiry(treasury);
        assertEq(address(drop).balance, 1 ether);
    }

    function testFuzz_sweepIsOwnerOnly(address caller, uint256 timestamp) public {
        vm.assume(caller != OWNER);
        _fund(1 ether);
        vm.warp(bound(timestamp, 0, type(uint64).max));
        vm.expectRevert(abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, caller));
        vm.prank(caller);
        drop.sweepAfterExpiry(treasury);
        assertEq(address(drop).balance, 1 ether);
    }

    function testFuzz_sweepGating(uint256 timestamp, uint96 amount) public {
        timestamp = bound(timestamp, 0, type(uint64).max);
        _fund(amount);
        vm.warp(timestamp);

        vm.prank(OWNER);
        if (timestamp < EXPIRES_AT) {
            vm.expectRevert(TimeLockMerkleDropH16.NotYetExpired.selector);
            drop.sweepAfterExpiry(treasury);
            assertEq(address(drop).balance, amount);
            assertEq(treasury.balance, 0);
        } else {
            drop.sweepAfterExpiry(treasury);
            assertEq(address(drop).balance, 0);
            assertEq(treasury.balance, amount);
        }
    }

    function test_sweepRejectsZeroAddress() public {
        _fund(1 ether);
        vm.warp(EXPIRES_AT);
        vm.expectRevert(TimeLockMerkleDropH16.ZeroAddress.selector);
        vm.prank(OWNER);
        drop.sweepAfterExpiry(payable(address(0)));
        assertEq(address(drop).balance, 1 ether);
    }

    function test_sweepRevertsWhenRecipientRefusesEth() public {
        _fund(1 ether);
        vm.warp(EXPIRES_AT);
        address payable rejecter = payable(address(new EthRejecter()));

        vm.expectRevert(TimeLockMerkleDropH16.SweepFailed.selector);
        vm.prank(OWNER);
        drop.sweepAfterExpiry(rejecter);
        assertEq(address(drop).balance, 1 ether);

        // The funds are not stuck: the owner picks another recipient.
        vm.prank(OWNER);
        drop.sweepAfterExpiry(treasury);
        assertEq(treasury.balance, 1 ether);
    }

    function test_sweepWithEmptyBalanceAndRepeatedSweeps() public {
        vm.warp(EXPIRES_AT);
        vm.prank(OWNER);
        drop.sweepAfterExpiry(treasury);
        assertEq(treasury.balance, 0);

        // ETH that arrives after expiry can be swept too.
        _fund(5 ether);
        vm.prank(OWNER);
        drop.sweepAfterExpiry(treasury);
        _fund(1 ether);
        vm.prank(OWNER);
        drop.sweepAfterExpiry(treasury);
        assertEq(treasury.balance, 6 ether);
        assertEq(address(drop).balance, 0);
    }

    function test_sweepIsGuardedAgainstReentrancy() public {
        ReentrantOwner attacker = new ReentrantOwner(drop);
        vm.prank(OWNER);
        drop.transferOwnership(address(attacker));
        attacker.acceptOwnership();
        assertEq(drop.owner(), address(attacker));

        _fund(4 ether);
        vm.warp(EXPIRES_AT);
        attacker.sweep();

        assertTrue(attacker.reentered());
        assertFalse(attacker.reentrySucceeded());
        assertEq(
            attacker.reentryRevertData(), abi.encodeWithSelector(ReentrancyGuard.ReentrancyGuardReentrantCall.selector)
        );
        assertEq(address(attacker).balance, 4 ether);
        assertEq(address(drop).balance, 0);
    }

    function test_claimsDoNotMoveEth() public {
        _fund(2 ether);
        vm.warp(UNLOCK_AT);
        uint256 before = alice.balance;
        _claimAs(alice, 0);
        _claimAs(alice, 1);
        assertEq(address(drop).balance, 2 ether);
        assertEq(alice.balance, before);
    }

    // ---------------------------------------------------------------------------------------------
    // Ownership
    // ---------------------------------------------------------------------------------------------

    function test_ownershipHandoverIsTwoStep() public {
        vm.prank(OWNER);
        drop.transferOwnership(alice);
        assertEq(drop.owner(), OWNER);
        assertEq(drop.pendingOwner(), alice);

        vm.expectRevert(abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, bob));
        vm.prank(bob);
        drop.acceptOwnership();

        vm.prank(alice);
        drop.acceptOwnership();
        assertEq(drop.owner(), alice);

        // The former owner can no longer sweep; the new one can.
        _fund(1 ether);
        vm.warp(EXPIRES_AT);
        vm.expectRevert(abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, OWNER));
        vm.prank(OWNER);
        drop.sweepAfterExpiry(treasury);
        vm.prank(alice);
        drop.sweepAfterExpiry(treasury);
        assertEq(treasury.balance, 1 ether);
    }

    function test_onlyOwnerStartsAHandover() public {
        vm.expectRevert(abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, alice));
        vm.prank(alice);
        drop.transferOwnership(alice);
    }

    function test_renounceOwnershipIsDisabled() public {
        vm.expectRevert(TimeLockMerkleDropH16.RenounceDisabled.selector);
        vm.prank(OWNER);
        drop.renounceOwnership();
        assertEq(drop.owner(), OWNER);

        vm.expectRevert(abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, alice));
        vm.prank(alice);
        drop.renounceOwnership();
    }
}
