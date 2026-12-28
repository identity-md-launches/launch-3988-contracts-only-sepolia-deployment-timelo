// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Vm} from "forge-std/Vm.sol";
import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {TimeLockMerkleDropH16} from "../../src/TimeLockMerkleDropH16.sol";
import {
    BookkeepingRecipient,
    BouncingRecipient,
    ForcedEth,
    H16Harness,
    HungryRecipient,
    RefusingRecipient
} from "./H16Harness.sol";
import {WalletGas} from "./WalletGas.sol";

/// @dev The interface exactly as the brief words it, so a drifted signature or return type fails here.
interface IBrief {
    function symbol() external view returns (string memory);
    function totalSupply() external view returns (uint256);
    function isWindowOpen() external view returns (bool);
    function isClaimed(uint256 index) external view returns (bool);
    function claimRecord(uint256 index) external view returns (address claimant, bytes32 leaf, uint64 claimedAt);
    function verifyLeaf(bytes32 leaf, bytes32[] calldata proof) external view returns (bool);
    function claim(uint256 index, bytes32 leaf, bytes32[] calldata proof) external;
    function sweepAfterExpiry(address payable to) external;
    function DROP_HOUR() external view returns (uint8);
    function UNLOCK_AT() external view returns (uint256);
    function EXPIRES_AT() external view returns (uint256);
    function MERKLE_ROOT() external view returns (bytes32);
}

/// @dev A claimant that is a contract, and a relay that calls on behalf of whoever asks.
contract Relay {
    function forward(address target, bytes calldata data) external returns (bool ok, bytes memory returned) {
        return target.call(data);
    }
}

/// @dev While it is being paid, tries every other door of the vault and keeps what each one answered.
contract ProbingRecipient {
    TimeLockMerkleDropH16 private immutable drop;
    bytes4[3] public answers;
    uint256 public payments;

    constructor(TimeLockMerkleDropH16 drop_) {
        drop = drop_;
    }

    receive() external payable {
        ++payments;
        answers[0] = _try(abi.encodeCall(drop.sweepAfterExpiry, (payable(address(this)))));
        answers[1] = _try(abi.encodeCall(drop.claim, (0, bytes32(0), new bytes32[](0))));
        answers[2] = _try(abi.encodeCall(drop.transferOwnership, (address(this))));
    }

    function _try(bytes memory data) private returns (bytes4) {
        (bool ok, bytes memory returned) = address(drop).call(data);
        return ok ? bytes4(0) : bytes4(returned);
    }
}

contract H16BehaviourTest is H16Harness, WalletGas {
    TimeLockMerkleDropH16 internal drop;
    Relay internal relay;

    address internal alice = makeAddr("alice");
    address internal bob = makeAddr("bob");
    address internal stranger = makeAddr("stranger");
    address payable internal treasury = payable(makeAddr("treasury"));

    Entry[] internal entries;
    bytes32[] internal leaves;

    function setUp() public {
        drop = new TimeLockMerkleDropH16();
        relay = new Relay();
        entries.push(Entry(0, alice));
        entries.push(Entry(1, bob));
        entries.push(Entry(255, alice));
        entries.push(Entry(256, bob));
        entries.push(Entry(9, alice)); // index 9 is listed twice, for two accounts
        entries.push(Entry(9, bob));
        entries.push(Entry(type(uint256).max, alice));
        entries.push(Entry(12, address(relay)));
        entries.push(Entry(13, OWNER));
        for (uint256 i; i < entries.length; ++i) {
            leaves.push(_leafHash(0, entries[i].index, entries[i].account));
        }
        _installRoot(drop, _rootOf(leaves));
    }

    function _claimData(uint256 position) internal view returns (bytes memory) {
        return abi.encodeCall(drop.claim, (entries[position].index, leaves[position], _proofOf(leaves, position)));
    }

    function _claim(uint256 position) internal {
        bytes memory data = _claimData(position);
        vm.prank(entries[position].account);
        (bool ok,) = address(drop).call(data);
        assertTrue(ok, "a holder's claim was refused");
    }

    /// @dev Sends `data` as `from` and requires exactly the bare custom error `wanted`.
    function _refused(address from, bytes memory data, string memory wanted) internal {
        vm.prank(from);
        (bool ok, bytes memory returned) = address(drop).call(data);
        assertFalse(ok, string.concat("expected ", wanted));
        assertEq(returned, abi.encodeWithSignature(wanted), wanted);
    }

    function _assertUnclaimed(uint256 index) internal view {
        assertFalse(drop.isClaimed(index));
        (address claimant, bytes32 leaf, uint64 claimedAt) = drop.claimRecord(index);
        assertEq(claimant, address(0));
        assertEq(leaf, bytes32(0));
        assertEq(claimedAt, 0);
    }

    function _assertClaimed(uint256 position, uint256 at) internal view {
        uint256 index = entries[position].index;
        assertTrue(drop.isClaimed(index));
        (address claimant, bytes32 leaf, uint64 claimedAt) = drop.claimRecord(index);
        assertEq(claimant, entries[position].account);
        assertEq(leaf, leaves[position]);
        assertEq(claimedAt, at);
    }

    function _sweepData(address to) internal view returns (bytes memory) {
        return abi.encodeCall(drop.sweepAfterExpiry, (payable(to)));
    }

    // --------------------------------------------------------------------------------- the brief's ABI

    function test_interfaceAndConstantsAreTheBriefs() public {
        IBrief vault = IBrief(address(new TimeLockMerkleDropH16()));
        assertEq(vault.symbol(), "TLMD16");
        assertEq(vault.totalSupply(), 0);
        assertEq(vault.DROP_HOUR(), 16);
        assertEq(vault.UNLOCK_AT(), 1_798_707_600);
        assertEq(vault.EXPIRES_AT(), 1_798_794_000);
        assertEq(vault.EXPIRES_AT() - vault.UNLOCK_AT(), 86_400);
        assertEq(vault.MERKLE_ROOT(), PRODUCTION_ROOT);
        assertTrue(vault.verifyLeaf(PRODUCTION_ROOT, new bytes32[](0)));
        assertFalse(vault.verifyLeaf(bytes32(0), new bytes32[](0)));

        vm.warp(UNLOCK_AT - 1);
        assertFalse(vault.isWindowOpen());
        vm.warp(UNLOCK_AT);
        assertTrue(vault.isWindowOpen());
        vm.warp(EXPIRES_AT - 1);
        assertTrue(vault.isWindowOpen());
        vm.warp(EXPIRES_AT);
        assertFalse(vault.isWindowOpen());
    }

    /// @dev Indexers read raw logs: the topics, their order and the data are checked without the ABI.
    function test_dropClaimedLogLayout() public {
        vm.warp(UNLOCK_AT + 77);
        vm.recordLogs();
        _claim(3);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(logs.length, 1);
        assertEq(logs[0].emitter, address(drop));
        assertEq(logs[0].topics.length, 4);
        assertEq(logs[0].topics[0], keccak256("DropClaimed(uint8,uint256,address,bytes32,uint64)"));
        assertEq(logs[0].topics[1], bytes32(uint256(16)));
        assertEq(logs[0].topics[2], bytes32(uint256(256)));
        assertEq(logs[0].topics[3], bytes32(uint256(uint160(bob))));
        assertEq(logs[0].data, abi.encode(leaves[3], UNLOCK_AT + 77));
    }

    function test_noAdminTokenOrUpgradeEntryPoints() public {
        string[14] memory absent = [
            "pause()",
            "unpause()",
            "mint(address,uint256)",
            "transfer(address,uint256)",
            "approve(address,uint256)",
            "upgradeTo(address)",
            "upgradeToAndCall(address,bytes)",
            "initialize()",
            "setMerkleRoot(bytes32)",
            "setUnlockAt(uint256)",
            "setExpiresAt(uint256)",
            "withdraw()",
            "sweep(address)",
            "execute(address,uint256,bytes)"
        ];
        vm.warp(EXPIRES_AT);
        for (uint256 i; i < absent.length; ++i) {
            vm.prank(OWNER);
            (bool ok,) = address(drop).call(abi.encodeWithSignature(absent[i], OWNER, uint256(1), uint256(0)));
            assertFalse(ok, absent[i]);
        }
    }

    // --------------------------------------------------------------------------------- the time lock

    /// @dev One call, byte for byte the same, sent at each edge of the window.
    function test_sameCalldataAtEveryEdgeOfTheWindow() public {
        bytes memory data = _claimData(0);
        vm.warp(UNLOCK_AT - 1);
        _refused(alice, data, "NotYetUnlocked()");
        _assertUnclaimed(0);

        uint256 beforeUnlock = vm.snapshotState();
        vm.warp(UNLOCK_AT);
        _claim(0);
        _assertClaimed(0, UNLOCK_AT);
        _refused(alice, data, "AlreadyClaimed()");

        vm.revertToState(beforeUnlock);
        vm.warp(EXPIRES_AT - 1);
        _claim(0);
        _assertClaimed(0, EXPIRES_AT - 1);
        _refused(alice, data, "AlreadyClaimed()");

        vm.revertToState(beforeUnlock);
        vm.warp(EXPIRES_AT);
        _refused(alice, data, "DropExpired()");
        _assertUnclaimed(0);
    }

    /// @dev At any second, for a holder who retries: exactly one outcome, given by the clock alone.
    /// forge-config: default.fuzz.runs = 1000
    function testFuzz_outcomeOfARetriedClaim(uint256 first, uint256 wait, uint256 position) public {
        first = bound(first, UNLOCK_AT - 2 days, EXPIRES_AT + 2 days);
        uint256 second = first + bound(wait, 0, 3 days);
        position = bound(position, 0, entries.length - 1);
        address holder = entries[position].account;
        bytes memory data = _claimData(position);

        vm.warp(first);
        bool claimed = first >= UNLOCK_AT && first < EXPIRES_AT;
        if (claimed) _claim(position);
        else _refused(holder, data, first < UNLOCK_AT ? "NotYetUnlocked()" : "DropExpired()");

        vm.warp(second);
        if (second < UNLOCK_AT) {
            _refused(holder, data, "NotYetUnlocked()");
        } else if (second >= EXPIRES_AT) {
            _refused(holder, data, "DropExpired()");
        } else if (claimed) {
            _refused(holder, data, "AlreadyClaimed()");
        } else {
            _claim(position);
            _assertClaimed(position, second);
            return;
        }
        if (claimed) _assertClaimed(position, first);
        else _assertUnclaimed(entries[position].index);
    }

    // --------------------------------------------------------------------------------- who may claim

    function test_indexListedForTwoAccountsGoesToTheFirstOnly() public {
        vm.warp(UNLOCK_AT);
        _claim(5); // bob
        _refused(alice, _claimData(4), "AlreadyClaimed()");
        _assertClaimed(5, UNLOCK_AT);
    }

    function test_oneAccountClaimsEachOfItsIndicesAndNoNeighbour() public {
        vm.warp(UNLOCK_AT);
        _claim(0);
        _claim(2);
        _claim(6);
        _assertClaimed(0, UNLOCK_AT);
        _assertClaimed(2, UNLOCK_AT);
        _assertClaimed(6, UNLOCK_AT);
        uint256[8] memory neighbours =
            [uint256(1), 127, 128, 254, 256, 511, type(uint256).max - 1, type(uint256).max - 128];
        for (uint256 i; i < neighbours.length; ++i) {
            _assertUnclaimed(neighbours[i]);
        }
    }

    /// @dev The caller is msg.sender, never tx.origin: a contract claims its own entry and nobody else's.
    function test_claimsAreBoundToTheImmediateCaller() public {
        vm.warp(UNLOCK_AT);
        vm.prank(alice, alice);
        (bool ok, bytes memory returned) = relay.forward(address(drop), _claimData(0));
        assertFalse(ok);
        assertEq(_selector(returned), TimeLockMerkleDropH16.InvalidProof.selector);
        _assertUnclaimed(0);

        (ok,) = relay.forward(address(drop), _claimData(7));
        assertTrue(ok);
        _assertClaimed(7, UNLOCK_AT);
    }

    function test_ownerHasNoPrivilegeOverClaims() public {
        vm.warp(UNLOCK_AT);
        _refused(OWNER, _claimData(0), "InvalidProof()");
        _refused(OWNER, abi.encodeCall(drop.claim, (0, bytes32(0), new bytes32[](0))), "InvalidProof()");
        _claim(8); // its own entry, like anybody
        _assertClaimed(8, UNLOCK_AT);
    }

    /// @dev Calldata cut anywhere never records a claim.
    /// forge-config: default.fuzz.runs = 1000
    function testFuzz_truncatedCalldataNeverClaims(uint256 length) public {
        bytes memory data = _claimData(0);
        length = bound(length, 0, data.length - 1);
        assembly ("memory-safe") {
            mstore(data, length)
        }
        vm.warp(UNLOCK_AT);
        vm.prank(alice);
        (bool ok,) = address(drop).call(data);
        // Empty calldata is a plain transfer of nothing, which receive() accepts.
        assertEq(ok, length == 0);
        _assertUnclaimed(0);
    }

    // --------------------------------------------------------------------------------- the sweep

    function test_sweepGatingFollowsTheClockAndTheOwner() public {
        vm.deal(address(drop), 3 ether);
        uint256[4] memory early = [uint256(1), UNLOCK_AT - 1, UNLOCK_AT, EXPIRES_AT - 1];
        for (uint256 i; i < early.length; ++i) {
            vm.warp(early[i]);
            _refused(OWNER, _sweepData(treasury), "NotYetExpired()");
        }
        vm.warp(EXPIRES_AT);
        vm.expectRevert(abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, stranger));
        vm.prank(stranger);
        drop.sweepAfterExpiry(payable(stranger));
        _refused(OWNER, _sweepData(address(0)), "ZeroAddress()");
        _refused(OWNER, _sweepData(address(drop)), "SweepToSelf()");
        _refused(OWNER, _sweepData(address(new RefusingRecipient())), "SweepFailed()");
        assertEq(address(drop).balance, 3 ether);

        vm.prank(OWNER);
        drop.sweepAfterExpiry(treasury);
        assertEq(treasury.balance, 3 ether);
        assertEq(address(drop).balance, 0);
    }

    /// @dev During a handover the old owner sweeps until the new one accepts; after it, only the new one.
    function test_sweepRightMovesOnlyWhenTheHandoverIsAccepted() public {
        vm.deal(address(drop), 1 ether);
        vm.warp(EXPIRES_AT);
        vm.prank(OWNER);
        drop.transferOwnership(bob);

        vm.expectRevert(abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, bob));
        vm.prank(bob);
        drop.sweepAfterExpiry(treasury);
        vm.prank(OWNER);
        drop.sweepAfterExpiry(treasury);
        assertEq(treasury.balance, 1 ether);

        vm.prank(bob);
        drop.acceptOwnership();
        vm.deal(address(drop), 2 ether);
        vm.expectRevert(abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, OWNER));
        vm.prank(OWNER);
        drop.sweepAfterExpiry(treasury);
        vm.prank(bob);
        drop.sweepAfterExpiry(treasury);
        assertEq(treasury.balance, 3 ether);
    }

    /// @dev ETH that arrived without a call, even before the contract existed, is swept like any other.
    function test_forcedAndPrefundedEthIsSwept() public {
        bytes32 salt = bytes32(uint256(16));
        address predicted =
            vm.computeCreate2Address(salt, keccak256(type(TimeLockMerkleDropH16).creationCode), address(this));
        vm.deal(predicted, 1 ether);
        TimeLockMerkleDropH16 funded = new TimeLockMerkleDropH16{salt: salt}();
        assertEq(address(funded), predicted);
        vm.deal(address(this), 2 ether);
        new ForcedEth{value: 2 ether}(payable(address(funded)));
        assertEq(address(funded).balance, 3 ether);

        vm.warp(EXPIRES_AT);
        vm.prank(OWNER);
        funded.sweepAfterExpiry(treasury);
        assertEq(treasury.balance, 3 ether);
        assertEq(address(funded).balance, 0);
    }

    function test_ethReturnedDuringTheSweepStaysSweepable() public {
        vm.deal(address(drop), 4 ether);
        vm.warp(EXPIRES_AT);
        address payable bouncer = payable(address(new BouncingRecipient()));
        vm.prank(OWNER);
        drop.sweepAfterExpiry(bouncer);
        assertEq(bouncer.balance, 2 ether);
        assertEq(address(drop).balance, 2 ether);
        vm.prank(OWNER);
        drop.sweepAfterExpiry(treasury);
        assertEq(treasury.balance, 2 ether);
    }

    function test_recipientGetsNothingElseWhileBeingPaid() public {
        ProbingRecipient probe = new ProbingRecipient(drop);
        vm.deal(address(drop), 1 ether);
        vm.warp(EXPIRES_AT);
        vm.prank(OWNER);
        drop.sweepAfterExpiry(payable(address(probe)));
        assertEq(probe.payments(), 1);
        assertEq(probe.answers(0), ReentrancyGuard.ReentrancyGuardReentrantCall.selector);
        assertEq(probe.answers(1), TimeLockMerkleDropH16.DropExpired.selector);
        assertEq(probe.answers(2), Ownable.OwnableUnauthorizedAccount.selector);
        assertEq(address(probe).balance, 1 ether);
        assertEq(drop.pendingOwner(), address(0));
    }

    // --------------------------------------------------------------------------------- a wallet's gas

    /// @dev sweepAfterExpiry is the one function that catches a failed call.
    function test_walletGas_sweep() public {
        vm.deal(address(drop), 5 ether);
        vm.warp(EXPIRES_AT);
        assertSameAtWalletGas(OWNER, address(drop), _sweepData(treasury));
        assertSameAtWalletGas(OWNER, address(drop), _sweepData(address(new BookkeepingRecipient())));
        assertSameAtWalletGas(OWNER, address(drop), _sweepData(address(new BouncingRecipient())));
        assertSameAtWalletGas(OWNER, address(drop), _sweepData(address(new HungryRecipient())));
        assertEq(address(drop).balance, 5 ether, "the check leaves nothing changed");
        vm.deal(address(drop), 0);
        assertSameAtWalletGas(OWNER, address(drop), _sweepData(treasury));
    }

    function test_walletGas_claimFundAndFormula() public {
        vm.deal(alice, 1 ether);
        assertSameAtWalletGas(alice, address(drop), 1 ether, "");
        assertSameAtWalletGas(
            OWNER,
            address(drop),
            abi.encodeCall(
                drop.setLeafEncoding,
                (TimeLockMerkleDropH16.LeafEncoding.StandardIndexAccount, 0, alice, _proofOf(leaves, 0))
            )
        );
        vm.warp(UNLOCK_AT);
        assertSameAtWalletGas(alice, address(drop), _claimData(0)); // the first claim, which freezes
        _claim(1);
        assertSameAtWalletGas(alice, address(drop), _claimData(0)); // and a later one
    }

    /// @dev With any amount of gas a sweep pays everything and lets the recipient finish, or does nothing.
    /// forge-config: default.fuzz.runs = 2000
    function testFuzz_sweepIsAllOrNothingAtAnyGas(uint256 gasLimit) public {
        gasLimit = bound(gasLimit, 20_000, 200_000);
        BookkeepingRecipient books = new BookkeepingRecipient();
        vm.deal(address(drop), 5 ether);
        vm.warp(EXPIRES_AT);
        bytes memory data = _sweepData(address(books));
        vm.prank(OWNER);
        (bool ok,) = address(drop).call{gas: gasLimit}(data);
        assertEq(address(books).balance, ok ? 5 ether : 0);
        assertEq(address(drop).balance, ok ? 0 : 5 ether);
        assertEq(books.total(), ok ? 5 ether : 0);
        if (gasLimit == 200_000) assertTrue(ok);
    }

    /// forge-config: default.fuzz.runs = 2000
    function testFuzz_sweepToAHungryRecipientIsAllOrNothing(uint256 gasLimit) public {
        gasLimit = bound(gasLimit, 600_000, 1_400_000);
        HungryRecipient hungry = new HungryRecipient();
        vm.deal(address(drop), 5 ether);
        vm.warp(EXPIRES_AT);
        bytes memory data = _sweepData(address(hungry));
        vm.prank(OWNER);
        (bool ok,) = address(drop).call{gas: gasLimit}(data);
        assertEq(address(hungry).balance, ok ? 5 ether : 0);
        assertEq(address(drop).balance, ok ? 0 : 5 ether);
        assertEq(hungry.slots(44), ok ? 5 ether + 45 : 0);
        if (gasLimit == 1_400_000) assertTrue(ok);
    }

    /// forge-config: default.fuzz.runs = 2000
    function testFuzz_claimIsAllOrNothingAtAnyGas(uint256 gasLimit) public {
        gasLimit = bound(gasLimit, 5_000, 200_000);
        vm.warp(UNLOCK_AT);
        bytes memory data = _claimData(0);
        vm.prank(alice);
        (bool ok,) = address(drop).call{gas: gasLimit}(data);
        if (ok) _assertClaimed(0, UNLOCK_AT);
        else _assertUnclaimed(0);
        assertEq(drop.leafEncodingFrozen(), ok);
        if (gasLimit == 200_000) assertTrue(ok);
    }
}
