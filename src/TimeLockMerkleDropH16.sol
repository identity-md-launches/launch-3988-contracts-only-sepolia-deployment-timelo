// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
import {Ownable2Step} from "@openzeppelin/contracts/access/Ownable2Step.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {MerkleProof} from "@openzeppelin/contracts/utils/cryptography/MerkleProof.sol";

/// @title TimeLockMerkleDropH16
/// @notice Hour 16 of 24 of the Secret Santa (#simsanta) hourly Time-Lock Merkle Drop for cee.wtf:
/// "Hour 16 - Second Gasket Flip: (-6, 11, 14, 15) Satisfies Descartes".
///
/// A non-token, time-locked Merkle claim vault. A claim is an on-chain attestation that the caller
/// presented its own leaf of the committed tree, the leaf of (`index`, caller), with a valid proof, inside
/// the 24-hour window. Claiming moves no value: the contract mints nothing, charges nothing and pays
/// nothing out.
///
/// @dev The root, the times and the owner are compile-time constants; the constructor takes no arguments,
/// reads no chain state and therefore cannot revert on `block.timestamp`. The contract is not pausable and
/// not upgradeable, uses no proxy and no delegatecall. The owner can do two things: `sweepAfterExpiry`,
/// which collects any native ETH that was sent here, strictly once the window has closed; and
/// `setLeafEncoding`, once and only before the first claim, to select which of a fixed list of leaf
/// formulas the committed tree was built with, and only a formula it proves against `MERKLE_ROOT` with an
/// entry that cannot be read in the other field order.
contract TimeLockMerkleDropH16 is Ownable2Step, ReentrancyGuard {
    // ---------------------------------------------------------------------------------------------
    // Constants
    // ---------------------------------------------------------------------------------------------

    /// @notice Which of the 24 hourly drops this contract is.
    uint8 public constant DROP_HOUR = 16;

    /// @notice First second at which `claim` succeeds: 2026-12-31T09:00:00Z.
    uint256 public constant UNLOCK_AT = 1_798_707_600;

    /// @notice First second at which `claim` no longer succeeds: 2027-01-01T09:00:00Z (UNLOCK_AT + 86400).
    uint256 public constant EXPIRES_AT = 1_798_794_000;

    /// @notice Root of the Merkle tree every claim is proven against.
    bytes32 public constant MERKLE_ROOT = 0x05eb6cadd39c90a55c030f3a1026ed500c93b7bf2146f0ed56d5f678427ce825;

    /// @notice Owner installed at deployment: the owner of this launch. It is a constant because the
    /// contract is created by a factory, so neither `msg.sender` nor `tx.origin` is the right owner.
    address public constant LAUNCH_OWNER = 0x293a101C65A367263141E0F354f1c6fCD190CEf3;

    string private constant SYMBOL = "TLMD16";

    /// @notice Largest index `setLeafEncoding` accepts in its sample entry, and the value the sample's
    /// account must exceed (as a number). See `setLeafEncoding`.
    uint256 public constant SAMPLE_FIELD_BOUNDARY = type(uint96).max;

    /// @notice How the leaf of a claim is computed from its index and its claimant. Every formula binds
    /// both, and none hashes a 64-byte preimage in a single round, so a leaf can never be the root or an
    /// inner node of the tree (those are single keccak256 hashes of exactly 64 bytes).
    enum LeafEncoding {
        // keccak256(bytes.concat(keccak256(abi.encode(index, account)))): OpenZeppelin StandardMerkleTree
        // with types ["uint256", "address"]. The default.
        StandardIndexAccount,
        // keccak256(bytes.concat(keccak256(abi.encode(account, index)))): OpenZeppelin StandardMerkleTree
        // with types ["address", "uint256"].
        StandardAccountIndex,
        // keccak256(abi.encodePacked(index, account)): a 52-byte preimage.
        PackedIndexAccount,
        // keccak256(abi.encodePacked(account, index)): a 52-byte preimage.
        PackedAccountIndex
    }

    // ---------------------------------------------------------------------------------------------
    // Storage
    // ---------------------------------------------------------------------------------------------

    struct ClaimRecord {
        address claimant; // 20 bytes, packed with claimedAt in one slot
        uint64 claimedAt;
        bytes32 leaf;
    }

    /// @dev Packed claim bitmap: bit (index & 0xff) of word (index >> 8).
    mapping(uint256 wordIndex => uint256 word) private _claimedBitmap;

    mapping(uint256 index => ClaimRecord record) private _claimRecords;

    /// @notice The leaf formula `claim` enforces. `StandardIndexAccount` unless the owner selected another.
    LeafEncoding public leafEncoding;

    /// @notice True once `leafEncoding` can no longer change: after the owner's one `setLeafEncoding`, or
    /// after the first recorded claim, whichever comes first.
    bool public leafEncodingFrozen;

    // ---------------------------------------------------------------------------------------------
    // Events and errors
    // ---------------------------------------------------------------------------------------------

    /// @notice Emitted once per index, when it is claimed.
    event DropClaimed(
        uint8 indexed dropHour, uint256 indexed index, address indexed claimant, bytes32 leaf, uint64 claimedAt
    );

    /// @notice Emitted when native ETH is sent to the vault.
    event EthReceived(address indexed from, uint256 amount);

    /// @notice Emitted when the owner sweeps the vault's native ETH balance after expiry.
    event SweptAfterExpiry(address indexed to, uint256 amount);

    /// @notice Emitted when the owner selects the leaf formula. At most once.
    event LeafEncodingSet(LeafEncoding encoding);

    /// @notice `claim` was called before `UNLOCK_AT`.
    error NotYetUnlocked();
    /// @notice `claim` was called at or after `EXPIRES_AT`.
    error DropExpired();
    /// @notice The index has already been claimed.
    error AlreadyClaimed();
    /// @notice The leaf is not the caller's leaf for the index, or the proof does not connect it to
    /// `MERKLE_ROOT`.
    error InvalidProof();
    /// @notice `sweepAfterExpiry` was called before `EXPIRES_AT`.
    error NotYetExpired();
    /// @notice The sweep recipient is the zero address.
    error ZeroAddress();
    /// @notice The sweep recipient is the vault itself, which would move nothing.
    error SweepToSelf();
    /// @notice The sweep recipient refused the ETH.
    error SweepFailed();
    /// @notice The sample entry given to `setLeafEncoding` could be read with its two fields swapped:
    /// its index is above `SAMPLE_FIELD_BOUNDARY`, or its account is not above it.
    error AmbiguousSample();
    /// @notice The leaf formula was already selected by the owner, or a claim has already been recorded.
    error LeafEncodingAlreadyFrozen();
    /// @notice Ownership cannot be renounced: it would strand any ETH held for the post-expiry sweep.
    error RenounceDisabled();

    // ---------------------------------------------------------------------------------------------
    // Construction
    // ---------------------------------------------------------------------------------------------

    /// @dev No arguments, nonpayable, no external calls and no time checks.
    constructor() Ownable(LAUNCH_OWNER) {}

    /// @notice Accepts optional native ETH. It can only leave through `sweepAfterExpiry`.
    receive() external payable {
        emit EthReceived(msg.sender, msg.value);
    }

    // ---------------------------------------------------------------------------------------------
    // Views
    // ---------------------------------------------------------------------------------------------

    /// @notice Short identifier of this drop. This is not an ERC-20: there is no balance and no transfer.
    function symbol() external pure returns (string memory) {
        return SYMBOL;
    }

    /// @notice Always zero: this vault has no token.
    function totalSupply() external pure returns (uint256) {
        return 0;
    }

    /// @notice True from `UNLOCK_AT` (inclusive) to `EXPIRES_AT` (exclusive).
    function isWindowOpen() public view returns (bool) {
        return block.timestamp >= UNLOCK_AT && block.timestamp < EXPIRES_AT;
    }

    /// @notice Whether `index` has been claimed.
    function isClaimed(uint256 index) public view returns (bool) {
        return _claimedBitmap[index >> 8] & (uint256(1) << (index & 0xff)) != 0;
    }

    /// @notice Who claimed `index`, with which leaf, and when. All zero while the index is unclaimed.
    function claimRecord(uint256 index) external view returns (address claimant, bytes32 leaf, uint64 claimedAt) {
        ClaimRecord storage record = _claimRecords[index];
        return (record.claimant, record.leaf, record.claimedAt);
    }

    /// @notice Whether `proof` connects `leaf` to `MERKLE_ROOT` (OpenZeppelin sorted-pair keccak256 proof).
    /// @dev This is the bare Merkle check: it is also true for the root with an empty proof and for an inner
    /// node with the rest of its path. `claim` additionally requires `leaf == leafOf(index, msg.sender)`.
    function verifyLeaf(bytes32 leaf, bytes32[] calldata proof) public pure returns (bool) {
        return MerkleProof.verify(proof, MERKLE_ROOT, leaf);
    }

    /// @notice The leaf of (`index`, `account`) under `encoding`.
    function leafFor(LeafEncoding encoding, uint256 index, address account) public pure returns (bytes32) {
        if (encoding == LeafEncoding.StandardIndexAccount) {
            return keccak256(bytes.concat(keccak256(abi.encode(index, account))));
        }
        if (encoding == LeafEncoding.StandardAccountIndex) {
            return keccak256(bytes.concat(keccak256(abi.encode(account, index))));
        }
        // The two packed forms, written with bytes.concat: the same 52 bytes abi.encodePacked produces.
        if (encoding == LeafEncoding.PackedIndexAccount) {
            return keccak256(bytes.concat(bytes32(index), bytes20(account)));
        }
        return keccak256(bytes.concat(bytes20(account), bytes32(index)));
    }

    /// @notice The only leaf `claim(index, ...)` accepts from `account`, under the current `leafEncoding`.
    function leafOf(uint256 index, address account) public view returns (bytes32) {
        return leafFor(leafEncoding, index, account);
    }

    // ---------------------------------------------------------------------------------------------
    // Claim
    // ---------------------------------------------------------------------------------------------

    /// @notice Records the claim of `index` by the caller, inside the window, given the caller's own leaf
    /// for that index and a valid proof for it.
    /// @dev Checks run in this order: NotYetUnlocked, DropExpired, AlreadyClaimed, InvalidProof.
    /// `leaf` must equal `leafOf(index, msg.sender)`. That binds a proof to one index and one caller: a
    /// copied (leaf, proof) is useless to any other address and under any other index, and neither the root
    /// nor an inner node of the tree can stand in for a leaf.
    /// The function makes no external call and moves no value.
    function claim(uint256 index, bytes32 leaf, bytes32[] calldata proof) external {
        if (block.timestamp < UNLOCK_AT) revert NotYetUnlocked();
        if (block.timestamp >= EXPIRES_AT) revert DropExpired();

        uint256 wordIndex = index >> 8;
        uint256 mask = uint256(1) << (index & 0xff);
        uint256 word = _claimedBitmap[wordIndex];
        if (word & mask != 0) revert AlreadyClaimed();

        if (leaf != leafOf(index, msg.sender)) revert InvalidProof();
        if (!verifyLeaf(leaf, proof)) revert InvalidProof();

        // casting to 'uint64' is safe because block.timestamp < EXPIRES_AT here, far below 2**64.
        // forge-lint: disable-next-line(unsafe-typecast)
        uint64 claimedAt = uint64(block.timestamp);
        _claimedBitmap[wordIndex] = word | mask;
        _claimRecords[index] = ClaimRecord({claimant: msg.sender, claimedAt: claimedAt, leaf: leaf});
        // The first recorded claim shows the formula matches the tree: it can never change afterwards.
        if (!leafEncodingFrozen) leafEncodingFrozen = true;

        emit DropClaimed(DROP_HOUR, index, msg.sender, leaf, claimedAt);
    }

    // ---------------------------------------------------------------------------------------------
    // Owner: one-time choice of the leaf formula
    // ---------------------------------------------------------------------------------------------

    /// @notice Selects the formula the committed tree's leaves were built with. Owner only, at most once,
    /// and only while no claim has been recorded. Not needed if the tree uses the default formula.
    /// @dev The brief fixes `MERKLE_ROOT` but not how a leaf is computed, so the formula is the one value
    /// left to the owner. The owner cannot pick freely: (`index`, `account`, `proof`) must be a real entry
    /// of the tree, proven here against `MERKLE_ROOT` under `encoding`.
    ///
    /// The sample must also be unambiguous: `index <= SAMPLE_FIELD_BOUNDARY` (2**96 - 1) and
    /// `uint160(account) > SAMPLE_FIELD_BOUNDARY`, else `AmbiguousSample`. Without that, one entry could
    /// be presented in the other field order, because the two orders of a formula hash the same bytes when
    /// the fields are swapped: abi.encode(index, account) == abi.encode(address(uint160(index)),
    /// uint256(uint160(account))), and the 52 packed bytes bytes32(index) ++ bytes20(account) can be split
    /// again as bytes20(account') ++ bytes32(index'). A sample inside the bounds, read in the other order,
    /// always falls outside them, so only one reading of an entry is ever accepted.
    ///
    /// Consequence: for a tree whose indices are all at most 2**96 - 1, a formula the tree was not built
    /// with cannot be selected, so this cannot be used to disable or redirect claims. (A tree holding an
    /// entry with a larger index is outside that guarantee: such an entry is itself a valid entry of
    /// another formula.) The bounds restrict the sample only; `claim` accepts any index and any caller.
    function setLeafEncoding(LeafEncoding encoding, uint256 index, address account, bytes32[] calldata proof)
        external
        onlyOwner
    {
        if (leafEncodingFrozen) revert LeafEncodingAlreadyFrozen();
        if (index > SAMPLE_FIELD_BOUNDARY || uint160(account) <= SAMPLE_FIELD_BOUNDARY) revert AmbiguousSample();
        if (!verifyLeaf(leafFor(encoding, index, account), proof)) revert InvalidProof();

        leafEncoding = encoding;
        leafEncodingFrozen = true;
        emit LeafEncodingSet(encoding);
    }

    // ---------------------------------------------------------------------------------------------
    // Owner: post-expiry sweep
    // ---------------------------------------------------------------------------------------------

    /// @notice Sends the vault's whole native ETH balance to `to`. Owner only, and only once
    /// `block.timestamp >= EXPIRES_AT`. May be called again if ETH arrives later.
    function sweepAfterExpiry(address payable to) external nonReentrant onlyOwner {
        if (block.timestamp < EXPIRES_AT) revert NotYetExpired();
        if (to == address(0)) revert ZeroAddress();
        if (to == address(this)) revert SweepToSelf();

        uint256 amount = address(this).balance;
        emit SweptAfterExpiry(to, amount);

        (bool ok,) = to.call{value: amount}("");
        if (!ok) revert SweepFailed();
    }

    /// @notice Disabled. With no owner, ETH held by the vault could never be swept.
    function renounceOwnership() public view override onlyOwner {
        revert RenounceDisabled();
    }
}
