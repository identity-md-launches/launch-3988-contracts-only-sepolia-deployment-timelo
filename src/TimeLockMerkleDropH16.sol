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
/// A non-token, time-locked Merkle claim vault. A claim is an on-chain attestation that a leaf of the
/// committed tree was presented, with a valid proof, inside the 24-hour window. Claiming moves no value:
/// the contract mints nothing, charges nothing and pays nothing out.
///
/// @dev Everything about the drop is a compile-time constant; the constructor takes no arguments, reads no
/// chain state and therefore cannot revert on `block.timestamp`. The contract is not pausable and not
/// upgradeable, uses no proxy and no delegatecall. The only privileged action is `sweepAfterExpiry`, which
/// lets the owner collect any native ETH that was sent here, strictly once the window has closed.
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

    /// @notice `claim` was called before `UNLOCK_AT`.
    error NotYetUnlocked();
    /// @notice `claim` was called at or after `EXPIRES_AT`.
    error DropExpired();
    /// @notice The index has already been claimed.
    error AlreadyClaimed();
    /// @notice The proof does not connect the leaf to `MERKLE_ROOT`.
    error InvalidProof();
    /// @notice `sweepAfterExpiry` was called before `EXPIRES_AT`.
    error NotYetExpired();
    /// @notice The sweep recipient is the zero address.
    error ZeroAddress();
    /// @notice The sweep recipient refused the ETH.
    error SweepFailed();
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
    function verifyLeaf(bytes32 leaf, bytes32[] calldata proof) public pure returns (bool) {
        return MerkleProof.verify(proof, MERKLE_ROOT, leaf);
    }

    // ---------------------------------------------------------------------------------------------
    // Claim
    // ---------------------------------------------------------------------------------------------

    /// @notice Records the claim of `index` by the caller, inside the window, given a valid proof for `leaf`.
    /// @dev Checks run in this order: NotYetUnlocked, DropExpired, AlreadyClaimed, InvalidProof.
    /// The function makes no external call and moves no value.
    function claim(uint256 index, bytes32 leaf, bytes32[] calldata proof) external {
        if (block.timestamp < UNLOCK_AT) revert NotYetUnlocked();
        if (block.timestamp >= EXPIRES_AT) revert DropExpired();

        uint256 wordIndex = index >> 8;
        uint256 mask = uint256(1) << (index & 0xff);
        uint256 word = _claimedBitmap[wordIndex];
        if (word & mask != 0) revert AlreadyClaimed();

        if (!verifyLeaf(leaf, proof)) revert InvalidProof();

        // casting to 'uint64' is safe because block.timestamp < EXPIRES_AT here, far below 2**64.
        // forge-lint: disable-next-line(unsafe-typecast)
        uint64 claimedAt = uint64(block.timestamp);
        _claimedBitmap[wordIndex] = word | mask;
        _claimRecords[index] = ClaimRecord({claimant: msg.sender, claimedAt: claimedAt, leaf: leaf});

        emit DropClaimed(DROP_HOUR, index, msg.sender, leaf, claimedAt);
    }

    // ---------------------------------------------------------------------------------------------
    // Owner: post-expiry sweep
    // ---------------------------------------------------------------------------------------------

    /// @notice Sends the vault's whole native ETH balance to `to`. Owner only, and only once
    /// `block.timestamp >= EXPIRES_AT`. May be called again if ETH arrives later.
    function sweepAfterExpiry(address payable to) external nonReentrant onlyOwner {
        if (block.timestamp < EXPIRES_AT) revert NotYetExpired();
        if (to == address(0)) revert ZeroAddress();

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
