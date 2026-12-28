# TimeLockMerkleDropH16

Hour 16 of 24 of the Secret Santa (#simsanta) hourly Time-Lock Merkle Drop for cee.wtf:
**"Hour 16 — Second Gasket Flip: (-6, 11, 14, 15) Satisfies Descartes"**.

One standalone Solidity 0.8.24 contract, `src/TimeLockMerkleDropH16.sol`, for a contracts-only launch on
Sepolia (chain id 11155111). It is a non-token, time-locked Merkle claim vault: during one fixed 24-hour
window, anyone who presents a leaf of the committed Merkle tree with a valid proof records a claim for an
index. A claim is an on-chain attestation and an event. It moves no value.

| Property | Value |
| --- | --- |
| Contract name | `TimeLockMerkleDropH16` |
| `symbol()` | `"TLMD16"` |
| `totalSupply()` | `0`, always |
| Token | none (no balances, no transfers, no minting) |
| Fees | none |
| Pausable / upgradeable / proxy | no / no / no |
| Constructor arguments | none |

## Deployment parameters

Everything is a compile-time constant. Nothing is configured at or after deployment.

| Constant | Value | Meaning |
| --- | --- | --- |
| `DROP_HOUR` | `16` | which hourly drop this is; first topic of `DropClaimed` |
| `UNLOCK_AT` | `1798707600` | 2026-12-31T09:00:00Z, first second a claim succeeds |
| `EXPIRES_AT` | `1798794000` | 2027-01-01T09:00:00Z, first second a claim fails; `UNLOCK_AT + 86400` |
| `MERKLE_ROOT` | `0x05eb6cadd39c90a55c030f3a1026ed500c93b7bf2146f0ed56d5f678427ce825` | root every claim is proven against |
| `LAUNCH_OWNER` | `0x293a101C65A367263141E0F354f1c6fCD190CEf3` | owner installed by the constructor |

The constructor takes no arguments, is not payable, makes no external call and never reads
`block.timestamp`, so it cannot revert because of when it runs. It can be deployed before, during or after
the window.

**Owner.** The brief asks for zero constructor arguments and an owner-only sweep. The launch factory is
`msg.sender` at deployment, so the owner cannot be `msg.sender` or `tx.origin`; it is the launch owner
`0x293a…CEf3`, written into the bytecode as `LAUNCH_OWNER`. Whoever deploys the bytecode, that address owns
the contract.

**Build settings** (`foundry.toml`): solc `0.8.24` (the version the brief names), EVM version `cancun`,
optimizer on with 200 runs, `bytecode_hash = "none"`. No `ffi`, no filesystem permissions, no linked
libraries (every library function used is `internal`).

## Behaviour

### `claim(uint256 index, bytes32 leaf, bytes32[] proof)`

Checks, in this order:

1. `block.timestamp < UNLOCK_AT` reverts `NotYetUnlocked()`
2. `block.timestamp >= EXPIRES_AT` reverts `DropExpired()`
3. `index` already claimed reverts `AlreadyClaimed()`
4. `MerkleProof.verify(proof, MERKLE_ROOT, leaf)` false reverts `InvalidProof()`

Then it sets the index's bit in a packed bitmap (256 indices per storage word), stores the caller, the
leaf and `uint64(block.timestamp)`, and emits

```solidity
event DropClaimed(uint8 indexed dropHour, uint256 indexed index, address indexed claimant, bytes32 leaf, uint64 claimedAt);
```

`claim` is not payable, makes no external call and transfers nothing.

### Views

| Function | Returns |
| --- | --- |
| `symbol()` | `"TLMD16"` |
| `totalSupply()` | `0` |
| `isWindowOpen()` | `block.timestamp >= UNLOCK_AT && block.timestamp < EXPIRES_AT` |
| `isClaimed(uint256 index)` | whether the index's bit is set |
| `claimRecord(uint256 index)` | `(address claimant, bytes32 leaf, uint64 claimedAt)`; all zero if unclaimed |
| `verifyLeaf(bytes32 leaf, bytes32[] proof)` | `MerkleProof.verify(proof, MERKLE_ROOT, leaf)`; independent of time |
| `owner()`, `pendingOwner()` | OpenZeppelin `Ownable2Step` |

### Native ETH

The contract accepts plain ETH transfers (`receive()`, emits `EthReceived`). Funding is optional and has
no effect on claims. ETH can leave in exactly one way:

`sweepAfterExpiry(address payable to)`: owner only, `nonReentrant`, reverts `NotYetExpired()` while
`block.timestamp < EXPIRES_AT`, reverts `ZeroAddress()` for `to == address(0)`, sends the whole balance to
`to`, reverts `SweepFailed()` if `to` refuses it, emits `SweptAfterExpiry(to, amount)`. It can be called
again if more ETH arrives later.

## Administrative powers and trust assumptions

- The owner can do one thing with the vault: sweep its ETH once the window has closed. The owner cannot
  pause, cannot change the root or the times, cannot claim on anyone's behalf, cannot undo or alter a
  claim, and cannot move ETH before `EXPIRES_AT`.
- Ownership can be handed over in two steps (`transferOwnership` then `acceptOwnership` by the new owner),
  so a mistyped address cannot take it. `renounceOwnership()` is disabled (`RenounceDisabled()`): without
  an owner, ETH in the vault could never be swept. These two points are choices made here, not requests of
  the brief; they add no power over claims.
- Anyone who sends ETH to the contract trusts the owner to return or forward it after expiry. Nothing on
  chain earmarks it for claimants.
- There is no recovery function for ERC-20, ERC-721 or other tokens. Tokens sent to this address are lost.
- A block proposer can shift `block.timestamp` by a few seconds. That only matters for a claim made in the
  first or last seconds of the window.

## Known properties of the specified interface

These follow from the interface the brief fixes (`claim` takes a ready-made `bytes32 leaf` and checks it
with OpenZeppelin's `MerkleProof.verify`). They are implemented as specified, shown in tests, and matter to
whoever consumes the claims. Because a claim moves no value, none of them puts funds at risk.

1. **A leaf is not bound to an index or to a caller.** The contract cannot see what a leaf commits to.
   Whoever holds a valid `(leaf, proof)` pair can record it under any unclaimed index, from any address,
   and the same leaf can be recorded under several indices. Someone watching the mempool can copy a pending
   claim's leaf and proof and take that index first. If a claim must belong to a particular index or
   account, the tree's leaves have to encode that (for example
   `keccak256(bytes.concat(keccak256(abi.encode(index, account))))`) and the consumer of `DropClaimed`
   has to recompute the leaf and compare it with the event's `index` and `claimant`.
   (`test_knownProperty_leafIsNotBoundToIndexOrCaller`)
2. **Inner nodes and the root itself verify.** `MerkleProof.verify` accepts any node of the tree with the
   remaining path as its proof; the root verifies with an empty proof. So
   `claim(i, MERKLE_ROOT, [])` succeeds for any free index during the window, and `MERKLE_ROOT` is public.
   A consumer must accept only events whose `leaf` is one of the published leaves, and should build leaves
   by double hashing so that a 64-byte inner preimage can never be a leaf preimage.
   (`test_knownProperty_innerNodesAndTheRootVerify`)
3. **Index space is the full `uint256`.** The contract does not know how many leaves exist, so indices
   outside the published range can be claimed with any valid leaf. They occupy storage paid for by the
   caller and affect no other index.

If any of these is unwanted on chain, the interface has to change (pass the leaf's fields instead of the
leaf, and hash them in the contract); that is a decision for the requester, not something this build
changes silently.

## Tests

`forge test` runs 66 tests in four suites:

- `test/TimeLockMerkleDropH16.t.sol`: unit, fuzz and `vm.warp` tests against the production bytecode.
  Constants; constructor at any timestamp; `claim` reverting at `UNLOCK_AT - 1`, succeeding at `UNLOCK_AT`
  and at `EXPIRES_AT - 1`, reverting at `EXPIRES_AT`; duplicate claims; invalid leaves and proofs; order of
  the checks; bitmap packing read straight from storage; `sweepAfterExpiry` refused before unlock, during
  the window and at `EXPIRES_AT - 1`, allowed at `EXPIRES_AT`, owner only, zero address, refusing
  recipient, reentrancy attempt by a contract owner; ownership handover.
- `test/TimeLockMerkleDropH16.proofs.t.sol`: real multi-leaf proofs. See the limit below.
- `test/TimeLockMerkleDropH16.invariant.t.sol`: a stateful handler (claims, bad claims, funding, owner and
  stranger sweeps, time steps that land on each boundary second) with invariants for ETH conservation, no
  ETH out before expiry or to non-owners, claims only inside the window and once per index, permanent
  claim records, zero supply and unchanged owner.
- `test/TimeLockMerkleDropH16.launch.t.sol`: deployment as the launch does it, by CREATE2 from the creation
  code alone, with a factory and a transaction origin that must end up with no power; nonpayable
  constructor; init code and runtime size limits; no reachable `DELEGATECALL`, `CALLCODE` or
  `SELFDESTRUCT`.

Tests read no environment variable, use no fork and no `ffi`, and do not depend on order.

**Limit of what is tested.** The tree behind `MERKLE_ROOT` (its leaves and proofs) was not supplied, so no
test presents a real leaf of the production tree. Against the production constant, the success paths use
the one proof that can be known without the tree: the root with an empty proof (property 2 above). To
exercise real proofs, the proofs suite takes the compiled runtime, replaces only the 32-byte root constant
with the root of a tree built in the test, and installs it with `vm.etch`; every other byte is the code
that will be deployed. Before the window opens, whoever holds the tree should confirm off chain that
`verifyLeaf(leaf, proof)` returns `true` on the deployed contract for a sample of real leaves. It is a
pure view and works before `UNLOCK_AT`.

```sh
forge build
FOUNDRY_FUZZ_SEED=0x6abb4592f52530b52837f1512d01b1a1b3d1f24f798e34faf971f4613da01b52 forge test
forge fmt --check
```

Passing tests are not a security audit. No Slither or other external analyser was run here. `forge lint`
reports `reentrancy-eth` on the sweep's ETH transfer and `reentrancy-events` on `claim`'s event; both were
reviewed: the sweep is `nonReentrant`, owner-only and sends the full balance after emitting its event, and
`claim` makes no external call at all (the Merkle library call is internal).

## Launch and operations

The launch deploys `TimeLockMerkleDropH16` from its bytecode as built, with an empty constructor argument
list and no ETH. `script/DeployTimeLockMerkleDropH16.s.sol` is a reference for review and local rehearsal
only; it is not used by the launch, reads no environment and holds no key. This repository contains no
`launch.json`; the manifest step writes it.

### After launch

There is nothing to configure: no setter exists. Responsibilities, by party:

| Who | What | When |
| --- | --- | --- |
| Tree publisher | Publish the leaves, the leaf encoding and each claimant's `(index, leaf, proof)`; check a sample with `verifyLeaf` on the deployed contract | before 2026-12-31T09:00:00Z |
| Claimants | Call `claim(index, leaf, proof)` | from 2026-12-31T09:00:00Z up to and including 2027-01-01T08:59:59Z |
| Indexer / consumer of claims | Read `DropClaimed` (topic 1 = 16); accept only events whose `leaf` is a published leaf and matches the event's `index` and `claimant` under the published encoding | during and after the window |
| Owner `0x293a…CEf3` | If ETH was sent to the vault, call `sweepAfterExpiry(to)` with a recipient that accepts ETH | any time from 2027-01-01T09:00:00Z |
| Owner | Keep the owner key available until any ETH is swept; to move ownership, `transferOwnership(newOwner)` and have `newOwner` call `acceptOwnership()` | as needed |
| Deployer | Verify the source on the Sepolia explorer with the settings in `foundry.toml` | after deployment |

Unclaimed indices simply stay unclaimed after expiry; there is nothing to reclaim, because the vault
distributes nothing.

## Dependencies

Vendored as ordinary files under `lib/`, no submodules:

- OpenZeppelin Contracts v5.4.0 (`c64a1edb`), only the six files the contract compiles against:
  `Ownable`, `Ownable2Step`, `Context`, `ReentrancyGuard`, `MerkleProof`, `Hashes`. Unmodified.
- forge-std v1.11.0 (`8e40513d`), `src/` only, for tests and the reference script.
