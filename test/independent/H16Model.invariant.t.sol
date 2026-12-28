// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Vm} from "forge-std/Vm.sol";
import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
import {TimeLockMerkleDropH16} from "../../src/TimeLockMerkleDropH16.sol";
import {BookkeepingRecipient, BouncingRecipient, ForcedEth, H16Harness, RefusingRecipient} from "./H16Harness.sol";

/// @notice Drives every state-changing function of the vault with random callers, inputs and times, next to
/// a small model written from the brief and the README. Before each call the model says what must happen
/// (success, or which error); any difference is counted in `surprises`, never swallowed.
contract H16ModelHandler is H16Harness {
    TimeLockMerkleDropH16 public immutable drop;
    /// @dev The formula this run's tree was built with. Only 0 works without the owner's help.
    uint8 public immutable treeFormula;

    Entry[] internal entries;
    bytes32[] internal leaves;
    bytes32[][] internal proofs;
    address[] internal people;
    address payable[] internal recipients;

    // The model.
    uint256 public time = UNLOCK_AT - 2 hours;
    address public owner = OWNER;
    address public pending;
    uint8 public formula;
    bool public frozen;
    uint256 public claims;
    uint256 public ethIn;
    uint256 public ethOut;
    uint256 public ethFromOutside; // as ethIn, without what the bouncer returned
    mapping(uint256 index => uint256 positionPlusOne) public claimedBy;
    mapping(uint256 index => uint256 at) public claimedAt;

    // What went wrong, if anything did.
    uint256 public surprises;
    string public firstSurprise;

    constructor(TimeLockMerkleDropH16 drop_, uint8 treeFormula_) {
        drop = drop_;
        treeFormula = treeFormula_;
        people = [makeAddr("ann"), makeAddr("ben"), makeAddr("cat"), OWNER];
        recipients = [
            payable(makeAddr("treasury")),
            payable(address(new BookkeepingRecipient())),
            payable(address(new BouncingRecipient())),
            payable(address(new RefusingRecipient())),
            payable(address(0)),
            payable(address(drop_))
        ];

        // Both sides of a bitmap word and its middle, the largest index a sample may have, and index 7 listed twice.
        uint256[12] memory indices = [uint256(0), 1, 128, 7, 7, 254, 255, 256, 257, 511, 1 << 64, type(uint96).max];
        for (uint256 i; i < indices.length; ++i) {
            entries.push(Entry(indices[i], people[i % people.length]));
            leaves.push(_leafHash(treeFormula_, indices[i], people[i % people.length]));
        }
        for (uint256 i; i < indices.length; ++i) {
            proofs.push(_proofOf(leaves, i));
        }
        _installRoot(drop_, _rootOf(leaves));
    }

    // ----------------------------------------------------------------------------- actions

    /// @dev Half of the steps land on the next edge of the window, the others move at most three hours.
    function passTime(uint256 seed) external {
        uint256[4] memory edges = [UNLOCK_AT - 1, UNLOCK_AT, EXPIRES_AT - 1, EXPIRES_AT];
        uint256 next = time + (seed >> 1) % 3 hours;
        if (seed & 1 == 0) {
            for (uint256 i = edges.length; i > 0; --i) {
                if (edges[i - 1] > time) next = edges[i - 1];
            }
        }
        time = next;
        vm.warp(next);
    }

    /// @dev The holder of a random entry claims it, properly.
    function claimOwn(uint256 position) external {
        position %= entries.length;
        _claim(entries[position].account, entries[position].index, position, leaves[position], proofs[position]);
    }

    /// @dev Any mix of caller, index, leaf and proof taken from the tree.
    function claimMixed(uint256 caller, uint256 index, uint256 leafAt, uint256 proofAt) external {
        leafAt %= entries.length;
        proofAt %= entries.length;
        _claim(
            people[caller % people.length],
            entries[index % entries.length].index,
            proofAt == leafAt ? leafAt : type(uint256).max,
            leaves[leafAt],
            proofs[proofAt]
        );
    }

    /// @dev The root itself, or a leaf the caller computes for an index the tree does not give it.
    function claimForged(uint256 caller, uint256 index, bool useRoot) external {
        address who = people[caller % people.length];
        index = 600 + index % 1000;
        bytes32 leaf = useRoot ? _rootOf(leaves) : _leafHash(formula, index, who);
        _claim(who, index, type(uint256).max, leaf, new bytes32[](0));
    }

    /// @dev A sample for the leaf formula: a real entry, straight or with its two fields swapped.
    function chooseFormula(uint256 caller, uint8 encoding, uint256 position, bool swapped) external {
        address who = _mostlyOwner(caller);
        encoding %= 4;
        position %= entries.length;
        (uint256 index, address account) = (entries[position].index, entries[position].account);
        if (swapped) (index, account) = _swap(encoding, index, account);

        bytes4 wanted;
        if (who != owner) {
            wanted = Ownable.OwnableUnauthorizedAccount.selector;
        } else if (frozen) {
            wanted = TimeLockMerkleDropH16.LeafEncodingAlreadyFrozen.selector;
        } else if (index > type(uint96).max || uint160(account) <= type(uint96).max) {
            wanted = TimeLockMerkleDropH16.AmbiguousSample.selector;
        } else if (_leafHash(encoding, index, account) != leaves[position]) {
            wanted = TimeLockMerkleDropH16.InvalidProof.selector;
        }
        if (_send(
                who,
                0,
                abi.encodeCall(
                    drop.setLeafEncoding,
                    (TimeLockMerkleDropH16.LeafEncoding(encoding), index, account, proofs[position])
                ),
                wanted,
                "setLeafEncoding"
            )) {
            formula = encoding;
            frozen = true;
        }
    }

    function fund(uint256 amount, bool forced) external {
        amount = bound(amount, 0, 10 ether);
        ethIn += amount;
        ethFromOutside += amount;
        if (forced) {
            vm.deal(address(this), amount);
            new ForcedEth{value: amount}(payable(address(drop)));
        } else {
            vm.deal(people[0], amount);
            _send(people[0], amount, "", 0, "funding");
        }
    }

    function sweep(uint256 caller, uint256 recipient) external {
        address who = _mostlyOwner(caller);
        address payable to = recipients[recipient % recipients.length];
        uint256 held = address(drop).balance;

        bytes4 wanted;
        if (who != owner) wanted = Ownable.OwnableUnauthorizedAccount.selector;
        else if (time < EXPIRES_AT) wanted = TimeLockMerkleDropH16.NotYetExpired.selector;
        else if (to == address(0)) wanted = TimeLockMerkleDropH16.ZeroAddress.selector;
        else if (to == address(drop)) wanted = TimeLockMerkleDropH16.SweepToSelf.selector;
        else if (to == recipients[3]) wanted = TimeLockMerkleDropH16.SweepFailed.selector;

        if (_send(who, 0, abi.encodeCall(drop.sweepAfterExpiry, (to)), wanted, "sweepAfterExpiry")) {
            ethOut += held;
            if (to == recipients[2]) ethIn += held / 2; // the bouncer sent half back
        }
    }

    function handOver(uint256 caller, uint256 to) external {
        address who = _mostlyOwner(caller);
        // One in five clears the nomination, as OpenZeppelin's Ownable2Step allows.
        address nominee = to % 5 == 4 ? address(0) : people[to % 5];
        bytes4 wanted = who == owner ? bytes4(0) : Ownable.OwnableUnauthorizedAccount.selector;
        if (_send(who, 0, abi.encodeCall(drop.transferOwnership, (nominee)), wanted, "transferOwnership")) {
            pending = nominee;
        }
    }

    function acceptOwnership(uint256 caller) external {
        address who = people[caller % people.length];
        bytes4 wanted = who == pending ? bytes4(0) : Ownable.OwnableUnauthorizedAccount.selector;
        if (_send(who, 0, abi.encodeCall(drop.acceptOwnership, ()), wanted, "acceptOwnership")) {
            owner = who;
            pending = address(0);
        }
    }

    function renounce(uint256 caller) external {
        address who = _mostlyOwner(caller);
        bytes4 wanted = who == owner
            ? TimeLockMerkleDropH16.RenounceDisabled.selector
            : Ownable.OwnableUnauthorizedAccount.selector;
        _send(who, 0, abi.encodeCall(drop.renounceOwnership, ()), wanted, "renounceOwnership");
    }

    // ----------------------------------------------------------------------------- the model's rules

    /// @param position The entry whose leaf and proof are presented together, or max if they do not match.
    function _claim(address who, uint256 index, uint256 position, bytes32 leaf, bytes32[] memory proof) private {
        bytes4 wanted;
        if (time < UNLOCK_AT) wanted = TimeLockMerkleDropH16.NotYetUnlocked.selector;
        else if (time >= EXPIRES_AT) wanted = TimeLockMerkleDropH16.DropExpired.selector;
        else if (claimedBy[index] != 0) wanted = TimeLockMerkleDropH16.AlreadyClaimed.selector;
        else if (!_isEntitled(who, index, position)) wanted = TimeLockMerkleDropH16.InvalidProof.selector;

        vm.recordLogs();
        bool ok = _send(who, 0, abi.encodeCall(drop.claim, (index, leaf, proof)), wanted, "claim");
        Vm.Log[] memory logs = vm.getRecordedLogs();
        if (!ok) return;
        if (logs.length != 1 || logs[0].topics[2] != bytes32(index)) _surprise("claim: wrong events");
        claimedBy[index] = position + 1;
        claimedAt[index] = time;
        ++claims;
        frozen = true;
    }

    /// @dev Entitled: the tree lists (index, who), its own leaf and path are shown, and the formula in
    /// force is the one the tree was built with.
    function _isEntitled(address who, uint256 index, uint256 position) private view returns (bool) {
        if (position == type(uint256).max || formula != treeFormula) return false;
        return entries[position].index == index && entries[position].account == who;
    }

    /// @dev The other reading of the same bytes: what (index, account) becomes when handed to `encoding`
    /// although the leaf was built with its fields in the opposite order.
    function _swap(uint8 encoding, uint256 index, address account) private pure returns (uint256, address) {
        if (encoding < 2) return (uint256(uint160(account)), address(uint160(index)));
        if (encoding == 2) return ((uint256(uint160(account)) << 96) | (index >> 160), address(uint160(index)));
        return ((index << 160) | uint160(account), address(uint160(index >> 96)));
    }

    /// @dev Three times in four the present owner, otherwise anyone.
    function _mostlyOwner(uint256 seed) private view returns (address) {
        return seed & 3 != 0 ? owner : people[(seed >> 2) % people.length];
    }

    function _send(address who, uint256 value, bytes memory data, bytes4 wanted, string memory what)
        private
        returns (bool ok)
    {
        vm.warp(time);
        bytes memory returned;
        vm.prank(who);
        (ok, returned) = address(drop).call{value: value}(data);
        if (ok != (wanted == 0) || (!ok && _selector(returned) != wanted)) _surprise(what);
    }

    function _surprise(string memory what) private {
        if (surprises++ == 0) firstSurprise = what;
    }

    // ----------------------------------------------------------------------------- for the invariants

    function entryCount() external view returns (uint256) {
        return entries.length;
    }

    function entry(uint256 position) external view returns (uint256 index, address account, bytes32 leaf) {
        return (entries[position].index, entries[position].account, leaves[position]);
    }

    function recipientsHold() external view returns (uint256) {
        return recipients[0].balance + recipients[1].balance + recipients[2].balance;
    }

    function refuserHolds() external view returns (uint256) {
        return recipients[3].balance;
    }
}

abstract contract H16ModelInvariants is H16Harness {
    TimeLockMerkleDropH16 internal drop;
    H16ModelHandler internal handler;

    function _formula() internal pure virtual returns (uint8);

    function setUp() public {
        drop = new TimeLockMerkleDropH16();
        handler = new H16ModelHandler(drop, _formula());

        bytes4[] memory selectors = new bytes4[](11);
        selectors[0] = handler.passTime.selector;
        selectors[1] = handler.claimOwn.selector;
        selectors[2] = handler.claimMixed.selector;
        selectors[3] = handler.claimForged.selector;
        selectors[4] = handler.chooseFormula.selector;
        selectors[5] = handler.fund.selector;
        selectors[6] = handler.sweep.selector;
        selectors[7] = handler.handOver.selector;
        selectors[8] = handler.acceptOwnership.selector;
        selectors[9] = handler.renounce.selector;
        selectors[10] = handler.claimOwn.selector; // twice as often: it is the call that matters
        targetContract(address(handler));
        targetSelector(FuzzSelector({addr: address(handler), selectors: selectors}));
    }

    /// @dev Every call did what the model said, down to the error.
    function _checkModel() internal view {
        assertEq(handler.surprises(), 0, handler.firstSurprise());
    }

    /// @dev ETH is conserved, and none of it has left before the window closed.
    function _checkEth() internal view {
        assertEq(address(drop).balance + handler.ethOut(), handler.ethIn(), "ETH not conserved");
        if (handler.time() < EXPIRES_AT) assertEq(handler.ethOut(), 0, "ETH left early");
        assertEq(handler.refuserHolds(), 0);
        assertEq(address(drop).balance + handler.recipientsHold(), handler.ethFromOutside(), "ETH went elsewhere");
    }

    /// @dev Each index: claimed exactly when the model says, by a listed holder, inside the window, for good.
    function _checkRecords() internal view {
        uint256 seen;
        uint256 last = type(uint256).max;
        for (uint256 i; i < handler.entryCount(); ++i) {
            (uint256 index,,) = handler.entry(i);
            if (index == last) continue; // the index listed twice counts once
            last = index;
            (address claimant, bytes32 leaf, uint64 at) = drop.claimRecord(index);
            uint256 position = handler.claimedBy(index);
            assertEq(drop.isClaimed(index), position != 0, "bitmap");
            if (position == 0) {
                assertTrue(claimant == address(0) && leaf == 0 && at == 0, "record without a claim");
                continue;
            }
            ++seen;
            (, address holder, bytes32 holderLeaf) = handler.entry(position - 1);
            assertEq(claimant, holder, "claimant");
            assertEq(leaf, holderLeaf, "leaf");
            assertEq(at, handler.claimedAt(index), "claimedAt");
            assertTrue(at >= UNLOCK_AT && at < EXPIRES_AT, "claimed outside the window");
        }
        assertEq(seen, handler.claims(), "claims outside the listed indices");
        assertFalse(
            drop.isClaimed(3) || drop.isClaimed(127) || drop.isClaimed(258) || drop.isClaimed(512),
            "an unlisted index is claimed"
        );
    }

    /// @dev The formula moves at most once, only to the tree's own, and never after a claim.
    function _checkFormula() internal view {
        uint8 current = uint8(drop.leafEncoding());
        assertEq(current, handler.formula(), "formula");
        assertTrue(current == 0 || current == _formula(), "a formula the tree was not built with");
        assertEq(drop.leafEncodingFrozen(), handler.frozen(), "frozen");
        if (handler.claims() != 0) assertTrue(drop.leafEncodingFrozen() && current == _formula());
    }

    function _checkIdentity() internal {
        assertEq(drop.owner(), handler.owner(), "owner");
        assertEq(drop.pendingOwner(), handler.pending(), "pending owner");
        assertTrue(drop.owner() != address(0), "ownerless");
        assertEq(drop.totalSupply(), 0);
        vm.warp(handler.time());
        assertEq(drop.isWindowOpen(), handler.time() >= UNLOCK_AT && handler.time() < EXPIRES_AT, "window");
    }

    function _checkEverything() internal {
        _checkModel();
        _checkEth();
        _checkRecords();
        _checkFormula();
        _checkIdentity();
    }

    /// @dev Not vacuous: the same handler, walked by hand, claims every index, sweeps and hands over.
    function test_handlerReachesEveryOutcome() public {
        handler.fund(5 ether, false);
        handler.fund(1 ether, true);
        handler.sweep(1, 0);
        handler.claimOwn(0);
        for (uint8 encoding; encoding < 4; ++encoding) {
            handler.chooseFormula(1, encoding, 1, true);
            handler.chooseFormula(0, encoding, 1, false);
        }
        assertFalse(handler.frozen());

        handler.passTime(0); // UNLOCK_AT - 1
        handler.claimOwn(0);
        assertEq(handler.claims(), 0);
        handler.passTime(0); // UNLOCK_AT
        handler.claimOwn(0);
        assertEq(handler.claims(), _formula() == 0 ? 1 : 0, "claims need the tree's formula");
        for (uint8 encoding; encoding < 4; ++encoding) {
            handler.chooseFormula(1, encoding, 1, false);
        }
        assertTrue(handler.frozen());
        assertEq(handler.formula(), _formula());
        for (uint256 i; i < 6; ++i) {
            handler.claimMixed(i, i + 1, i, i);
            handler.claimMixed(i, i, i, i + 1);
            handler.claimForged(i, i, i % 2 == 0);
        }
        for (uint256 i; i < handler.entryCount() - 1; ++i) {
            handler.claimOwn(i);
        }
        handler.passTime(0); // EXPIRES_AT - 1
        handler.claimOwn(handler.entryCount() - 1);
        assertEq(handler.claims(), handler.entryCount() - 1, "every distinct index");
        _checkEverything();

        handler.handOver(1, 0);
        handler.acceptOwnership(1);
        handler.acceptOwnership(0);
        assertTrue(handler.owner() != OWNER);
        handler.sweep(1, 0);
        assertEq(handler.ethOut(), 0);
        handler.passTime(0); // EXPIRES_AT
        for (uint256 i = 6; i > 0; --i) {
            handler.sweep(1, i - 1);
        }
        handler.sweep(12, 0); // the former owner
        handler.renounce(1);
        assertEq(address(drop).balance, 0);
        assertEq(handler.recipientsHold(), 6 ether);
        _checkEverything();
    }
}

contract H16ModelDefaultTreeTest is H16ModelInvariants {
    /// forge-config: default.invariant.runs = 256
    /// forge-config: default.invariant.depth = 128
    function invariant_vaultMatchesTheModel() public {
        _checkEverything();
    }

    function _formula() internal pure override returns (uint8) {
        return 0;
    }
}

contract H16ModelSwappedTreeTest is H16ModelInvariants {
    /// forge-config: default.invariant.runs = 256
    /// forge-config: default.invariant.depth = 128
    function invariant_vaultMatchesTheModel() public {
        _checkEverything();
    }

    function _formula() internal pure override returns (uint8) {
        return 1;
    }
}

contract H16ModelPackedTreeTest is H16ModelInvariants {
    /// forge-config: default.invariant.runs = 256
    /// forge-config: default.invariant.depth = 128
    function invariant_vaultMatchesTheModel() public {
        _checkEverything();
    }

    function _formula() internal pure override returns (uint8) {
        return 3;
    }
}
