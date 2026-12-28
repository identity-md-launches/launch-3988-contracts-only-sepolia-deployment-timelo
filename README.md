# TimeLockMerkleDropH16

Hour 16 of 24 of the Secret Santa (#simsanta) hourly Time-Lock Merkle Drop for cee.wtf:
**"Hour 16 — Second Gasket Flip: (-6, 11, 14, 15) Satisfies Descartes"**.

One standalone Solidity 0.8.24 contract, `src/TimeLockMerkleDropH16.sol`, for a contracts-only launch on
Sepolia (chain id 11155111). It is a non-token, time-locked Merkle claim vault: during one fixed 24-hour
window, the account that holds entry `(index, account)` of the committed Merkle tree records a claim for
that index by presenting its leaf with a valid proof. A claim is an on-chain attestation and an event. It
moves no value.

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

The root, the times and the owner are compile-time constants. Nothing is configured at deployment, and
one thing may be set after it, once: the leaf formula (see "Leaf formula" below). If the tree uses the
default formula there is nothing to set.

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
`msg.sender` at deployment, so the owner cannot be `msg.sender` or `tx.origin`, and with no constructor
argument the launch manifest cannot pass `$owner` either. The owner is therefore written into the bytecode
as `LAUNCH_OWNER`: `0x293a101C65A367263141E0F354f1c6fCD190CEf3`, the owner the launch terms of this job
state for this launch ("Owner: 0x293a…cef3", the address `$owner` resolves to). It does not appear in the
brief's own text; it comes from the launch. Whoever deploys the bytecode, that address owns the contract.
If the launch's owner were ever a different wallet, this one constant is what would have to change before
deployment; after deployment the owner can hand over with `transferOwnership` / `acceptOwnership`.

**Build settings** (`foundry.toml`): solc `0.8.24` (the version the brief names), EVM version `cancun`,
optimizer on with 200 runs, `bytecode_hash = "none"`. No `ffi`, no filesystem permissions, no linked
libraries (every library function used is `internal`).

## Behaviour

### `claim(uint256 index, bytes32 leaf, bytes32[] proof)`

Checks, in this order:

1. `block.timestamp < UNLOCK_AT` reverts `NotYetUnlocked()`
2. `block.timestamp >= EXPIRES_AT` reverts `DropExpired()`
3. `index` already claimed reverts `AlreadyClaimed()`
4. `leaf != leafOf(index, msg.sender)` reverts `InvalidProof()`
5. `MerkleProof.verify(proof, MERKLE_ROOT, leaf)` false reverts `InvalidProof()`

Then it sets the index's bit in a packed bitmap (256 indices per storage word), stores the caller, the
leaf and `uint64(block.timestamp)`, and emits

```solidity
event DropClaimed(uint8 indexed dropHour, uint256 indexed index, address indexed claimant, bytes32 leaf, uint64 claimedAt);
```

`claim` is not payable, makes no external call and transfers nothing.

Check 4 is what makes a proof belong to one index and one caller. The ABI is the brief's: the caller still
passes `leaf`, but the only value accepted is the leaf the contract computes itself for
`(index, msg.sender)`. Consequences, each covered by tests:

- A `(leaf, proof)` copied from a pending transaction, an earlier claim or a published proof file is
  useless to any other address: it cannot take the holder's index, and it cannot be replayed under any
  other index. Nobody can lock a claimant out.
- The holder of an entry cannot record it under another index either.
- `MERKLE_ROOT` with an empty proof, or an inner node with the rest of its path, is refused: neither is
  the leaf of any `(index, caller)`. (`verifyLeaf`, the bare Merkle check the brief specifies as a view,
  still returns `true` for them; `claim` does not rely on it alone.)

### Leaf formula

The brief fixes `MERKLE_ROOT` but does not say how a leaf of that tree is computed, and the tree itself
was not supplied. `claim` has to recompute the leaf to bind it, so it needs the formula. This is handled
as follows.

**Default.** `leafEncoding` starts as `StandardIndexAccount`:

```solidity
leaf = keccak256(bytes.concat(keccak256(abi.encode(uint256 index, address account))));
```

This is what OpenZeppelin's `@openzeppelin/merkle-tree` `StandardMerkleTree.of(values, ["uint256", "address"])`
produces for a row `[index, account]`, the companion of the `MerkleProof.verify` the brief names. If the
tree was built that way, the contract works as deployed and the owner does nothing.

**One-time choice.** If the tree was built differently, the owner calls, once:

```solidity
setLeafEncoding(LeafEncoding encoding, uint256 index, address account, bytes32[] proof)
```

| `encoding` | Value | Leaf of `(index, account)` |
| --- | --- | --- |
| `StandardIndexAccount` | `0` | `keccak256(bytes.concat(keccak256(abi.encode(index, account))))` (default) |
| `StandardAccountIndex` | `1` | `keccak256(bytes.concat(keccak256(abi.encode(account, index))))` |
| `PackedIndexAccount` | `2` | `keccak256(abi.encodePacked(index, account))` (52-byte preimage) |
| `PackedAccountIndex` | `3` | `keccak256(abi.encodePacked(account, index))` (52-byte preimage) |

`index` is a `uint256` and `account` an `address` in all four. The call is restricted in five ways:

- owner only (`OwnableUnauthorizedAccount`);
- at most once, and never after the first recorded claim (`LeafEncodingAlreadyFrozen()`): a successful
  claim shows the current formula matches the tree, and from then on it cannot change;
- `(index, account, proof)` must be a real entry of the tree: the contract checks
  `MerkleProof.verify(proof, MERKLE_ROOT, leafFor(encoding, index, account))` and reverts `InvalidProof()`
  otherwise. A refused call changes nothing and may be retried;
- the sample must be unambiguous: `index <= SAMPLE_FIELD_BOUNDARY` (`2**96 - 1`) and
  `uint160(account) > SAMPLE_FIELD_BOUNDARY`, else `AmbiguousSample()`, checked before the proof. See
  "Why the sample is bounded" below. Any ordinary entry qualifies (a small index, a normal 20-byte
  address); if the entry at hand does not, use another entry of the tree. The bounds apply to this sample
  only: `claim` accepts any index and any caller;
- it changes only the formula. The root, the window, the records and the claim rules stay as they are.

It emits `LeafEncodingSet(encoding)`. It is not tied to the clock, so a contract deployed late can still
be set up while nobody has claimed.

Every formula binds both the index and the account, and none hashes a 64-byte preimage in a single round,
so a leaf can never coincide with the root or an inner node (single keccak256 hashes of exactly 64 bytes).
Formulas that do not have both properties (a leaf of the account alone, a single hash of
`abi.encode(index, account)`, an opaque leaf) are deliberately not offered: they would reopen the defects
this revision closes.

**Why the sample is bounded.** The two field orders of a formula hash the same bytes when the fields are
swapped: `abi.encode(index, account)` equals `abi.encode(address(uint160(index)), uint256(uint160(account)))`,
and the 52 packed bytes `bytes32(index) ++ bytes20(account)` can be split again as
`bytes20(account') ++ bytes32(index')`. A real entry of the tree, with its real proof, therefore also
verifies under the *other* order if it is passed the other way round. Before this revision such a call
selected and froze a formula the tree was not built with, and every holder then got `InvalidProof()` for
the whole window (review finding `72cab78b…`). With the bounds, a sample that is accepted, read in the
other order, always falls outside them, so only one reading of an entry can be accepted. What follows:

- For a tree whose indices are all at most `2**96 - 1`, the owner cannot select a formula the tree was not
  built with, by mistake or on purpose, so the call cannot be used to switch claims off or to point them at
  other accounts. This holds whatever the accounts are.
- A tree that contains an entry with an index above `2**96 - 1` is outside that guarantee: the bytes of
  such an entry can be a well-formed entry of another formula too, and nothing on chain can tell which was
  meant. No realistic index list reaches that size; if the tree uses the default formula the owner should
  simply not call `setLeafEncoding` at all.

**If the tree fits none of the four.** Then no claim can succeed on this contract, for anyone, and nothing
can be forged either. The contract is immutable, so the remedy is to rebuild the tree with one of the
formulas above and deploy a contract with the new root. Check before the window opens: see "After launch".

### Views

| Function | Returns |
| --- | --- |
| `symbol()` | `"TLMD16"` |
| `totalSupply()` | `0` |
| `isWindowOpen()` | `block.timestamp >= UNLOCK_AT && block.timestamp < EXPIRES_AT` |
| `isClaimed(uint256 index)` | whether the index's bit is set |
| `claimRecord(uint256 index)` | `(address claimant, bytes32 leaf, uint64 claimedAt)`; all zero if unclaimed |
| `verifyLeaf(bytes32 leaf, bytes32[] proof)` | `MerkleProof.verify(proof, MERKLE_ROOT, leaf)`; independent of time. The bare Merkle check: also true for the root with an empty proof and for inner nodes |
| `leafOf(uint256 index, address account)` | the only leaf `claim(index, …)` accepts from `account`, under the current formula |
| `leafFor(LeafEncoding encoding, uint256 index, address account)` | the leaf under a given formula; pure |
| `leafEncoding()` | the formula in force (`0` to `3`, see "Leaf formula") |
| `leafEncodingFrozen()` | `true` once the formula can no longer change |
| `owner()`, `pendingOwner()` | OpenZeppelin `Ownable2Step` |

### Native ETH

The contract accepts plain ETH transfers (`receive()`, emits `EthReceived`). Funding is optional and has
no effect on claims. ETH can leave in exactly one way:

`sweepAfterExpiry(address payable to)`: owner only, `nonReentrant`, reverts `NotYetExpired()` while
`block.timestamp < EXPIRES_AT`, reverts `ZeroAddress()` for `to == address(0)`, reverts `SweepToSelf()` for
`to == address(this)` (which would move nothing and still log a sweep), sends the whole balance to `to`,
reverts `SweepFailed()` if `to` refuses it, emits `SweptAfterExpiry(to, amount)`. It can be called again
if more ETH arrives later.

## Administrative powers and trust assumptions

- The owner can do two things. (1) Sweep the vault's ETH once the window has closed. (2) Select the leaf
  formula, once, before any claim, and only a formula proven against `MERKLE_ROOT` with a real,
  unambiguous entry of the tree (index at most `2**96 - 1`, account above it). The owner cannot pause, cannot change the root or the times, cannot claim on anyone's behalf,
  cannot undo or alter a claim, cannot move ETH before `EXPIRES_AT`, and cannot change the formula after a
  claim has been recorded or after having set it.
- Power (2) is not in the brief, which asks for no admin beyond the sweep. It exists because the leaf
  formula is a value only the requester has and the question could not be answered before this build; see
  "Decisions made in this revision". It is the narrowest form found: unused if the default fits, single
  use, self-checking, and dead after the first claim. For a tree with indices up to `2**96 - 1` it cannot
  select a formula the tree was not built with; see "Why the sample is bounded" for the one case outside
  that.
- Whoever built the tree decides who can claim: the contract trusts `MERKLE_ROOT`. A tree that contains
  the same index twice lets only the first of those holders claim it.
- Ownership can be handed over in two steps (`transferOwnership` then `acceptOwnership` by the new owner),
  so a mistyped address cannot take it. `renounceOwnership()` is disabled (`RenounceDisabled()`): without
  an owner, ETH in the vault could never be swept. These two points are choices made here, not requests of
  the brief; they add no power over claims.
- Anyone who sends ETH to the contract trusts the owner to return or forward it after expiry. Nothing on
  chain earmarks it for claimants.
- There is no recovery function for ERC-20, ERC-721 or other tokens. Tokens sent to this address are lost.
- A block proposer can shift `block.timestamp` by a few seconds. That only matters for a claim made in the
  first or last seconds of the window.
- A claim is tied to `msg.sender`. An entry whose account is a contract can only be claimed by a call from
  that contract; there is no claim-on-behalf and no signature path.

## Decisions made in this revision

An independent review reopened the accepted build with two high findings. Both reproduced and both are
fixed. Fixing them needed a value the brief does not give, the question went unanswered, and so it was
decided here.

| Open point | Decision | Why |
| --- | --- | --- |
| `claim` accepted `MERKLE_ROOT` (or an inner node) as the leaf with an empty or shortened proof, so anyone could consume every index | `claim` now requires `leaf == leafOf(index, msg.sender)` before the Merkle check | The root and inner nodes are not the leaf of any `(index, caller)`; with the default and every selectable formula they cannot collide with one |
| A real `(leaf, proof)` was bound to neither index nor caller, so it could be copied ahead of the claimant or replayed under other indices | Same check | The leaf is recomputed from the index and the caller, so a proof is worth something to exactly one address at exactly one index |
| The leaf formula behind `MERKLE_ROOT` is not in the brief and the tree was not supplied | Default to the OpenZeppelin `StandardMerkleTree` formula for `[uint256 index, address account]`; let the owner select one of three other index-and-account formulas once, before any claim, proven with a real entry | The default is the formula that goes with the `MerkleProof.verify` the brief names, and the one the review proposed and its proofs use. Hard-coding a guess in an immutable contract with a 24-hour window would make a wrong guess unrecoverable; requiring an owner call before any claim works would make a missed call fatal. A default plus a self-checking one-time choice avoids both |
| The brief says "no global admin beyond post-expiry `sweepAfterExpiry`" | `setLeafEncoding` is added anyway, as narrowly as possible | A value only the requester holds is the owner's to set once after launch; that rule of the network takes precedence over the brief where they conflict. The setter cannot disable, redirect or reopen claims |
| `setLeafEncoding` accepted a real entry with its two fields swapped, so the owner's one call could select and freeze a formula the tree was not built with and lock every holder out (review `72cab78b…`, medium; reproduced) | The sample must have `index <= 2**96 - 1` and `uint160(account) > 2**96 - 1`, else `AmbiguousSample()`, before the Merkle check | Of the two readings of one preimage at most one is inside those bounds, so the swapped reading is always refused. The setter is kept rather than removed because the formula behind the root is still not known; the review offered this fix as the one that keeps the design. `claim` is unchanged |
| `sweepAfterExpiry(address(this))` logged a sweep that moved nothing (review, low) | Reverts `SweepToSelf()` | An indexer would have read the vault as emptied |
| `LAUNCH_OWNER` is not in the brief's text (review, low) | Unchanged; provenance documented under "Deployment parameters" | It is the owner the launch terms state for this launch, and zero constructor arguments leave no other way to install it |

Remaining properties of the interface, unchanged:

1. **`verifyLeaf` is the bare Merkle check**, exactly as the brief specifies it. It returns `true` for the
   root with an empty proof and for inner nodes. Off-chain code should use `leafOf(index, account)` together
   with `verifyLeaf` to predict whether a claim will succeed, not `verifyLeaf` alone.
2. **Index space is the full `uint256`.** The contract does not know how many entries exist; an index is
   claimable exactly when the tree contains a leaf for `(index, caller)`.
3. **Claims are first come, first served per index only if the tree lists an index for more than one
   account.** In a tree with unique indices there is no race: nobody but the holder can claim an index.

## Tests

`forge test` runs 97 tests in five suites (the seven invariants are reported as one test):

- `test/TimeLockMerkleDropH16.t.sol`: unit, fuzz and `vm.warp` tests. Constants; constructor at any
  timestamp; a valid claim reverting at `UNLOCK_AT - 1`, succeeding at `UNLOCK_AT` and at `EXPIRES_AT - 1`,
  reverting at `EXPIRES_AT`; duplicate claims; invalid leaves and proofs; the root with an empty proof
  refused for any index, caller and time; a copied `(leaf, proof)` refused for another caller and under
  another index; order of the checks; bitmap packing read straight from storage; `sweepAfterExpiry`
  refused before unlock, during the window and at `EXPIRES_AT - 1`, allowed at `EXPIRES_AT`, owner only,
  zero address, the vault itself, refusing recipient, reentrancy attempt by a contract owner; ownership
  handover.
- `test/TimeLockMerkleDropH16.proofs.t.sol`: real multi-leaf proofs; every holder claims; strangers,
  holders at the wrong index, inner nodes, the root, truncated, extended and bit-flipped proofs do not.
- `test/TimeLockMerkleDropH16.encoding.t.sol`: the four leaf formulas against fixed vectors computed
  outside Solidity and against independent re-implementations; the default claiming with no owner action;
  `setLeafEncoding` for each formula, owner only, once only, refused after the first claim, refused for
  every formula the tree was not built with, at any time; the binding under each formula.
- `test/TimeLockMerkleDropH16.sample.t.sol`: the bounds on the `setLeafEncoding` sample. The swapped
  reading of an entry is the same leaf under the other order (fuzz, all four formulas) and is always
  outside the bounds; the two reported cases (standard and packed) are refused and the holders still
  claim; for fuzzed two-entry trees of every formula no swapped or mismatched sample selects anything,
  the right formula still can be selected and both holders claim; the exact edges `2**96 - 1` and `2**96`;
  real entries outside the bounds are refused and another entry still works; claims are not bounded.
- `test/TimeLockMerkleDropH16.invariant.t.sol`: a stateful handler over a 64-entry tree (claims by holders
  and by non-holders with real proofs, leaves moved to other indices, the root and inner nodes, made-up
  leaves, funding, owner and stranger sweeps, time steps that land on each boundary second) with
  invariants for ETH conservation, no ETH out before expiry or to non-owners, claims only inside the
  window and once per index, only holders claiming and only their own index, permanent claim records, a
  stable leaf formula frozen by the first claim, zero supply and unchanged owner. A deterministic test
  walks the handler through the lifecycle to show its claims do succeed.
- `test/TimeLockMerkleDropH16.launch.t.sol`: deployment as the launch does it, by CREATE2 from the creation
  code alone, with a factory and a transaction origin that must end up with no power; nonpayable
  constructor; init code and runtime size limits; no reachable `DELEGATECALL`, `CALLCODE` or
  `SELFDESTRUCT`.

Tests read no environment variable, use no fork and no `ffi`, and do not depend on order.

**Limit of what is tested.** The tree behind `MERKLE_ROOT` (its entries and proofs) was not supplied, and
`claim` accepts nothing but a caller's own leaf with a proof, so no test can make a claim succeed against
the production constant. Against the production constant the tests show refusals: the time lock, the root
as a leaf, made-up leaves, made-up samples for `setLeafEncoding`. For every success path the tests deploy
the contract, replace only the 32-byte root constant in its runtime with the root of a tree built in the
test, and put the code back at the same address with `vm.etch` (`test/utils/MerkleFixture.sol`); storage
and every other byte are the code that will be deployed. Whether the production tree uses the default
formula is therefore not something this repository can show: the owner has to check it, as described under
"After launch".

```sh
forge build
FOUNDRY_FUZZ_SEED=0x6abb4592f52530b52837f1512d01b1a1b3d1f24f798e34faf971f4613da01b52 forge test
forge fmt --check
```

Passing tests are not a security audit. No Slither or other external analyser was run here. `forge lint`
reports `reentrancy-eth` on the sweep's ETH transfer and `reentrancy-events` on the events of `claim` and
`setLeafEncoding`; all were reviewed: the sweep is `nonReentrant`, owner-only and sends the full balance
after emitting its event, and `claim` and `setLeafEncoding` make no external call at all (the Merkle
library call is internal).

## Launch and operations

The launch deploys `TimeLockMerkleDropH16` from its bytecode as built, with an empty constructor argument
list and no ETH. `script/DeployTimeLockMerkleDropH16.s.sol` is a reference for review and local rehearsal
only; it is not used by the launch, reads no environment and holds no key. This repository contains no
`launch.json`; the manifest step writes it.

### After launch

One setting exists, and it is needed only if the tree was not built with the default leaf formula.

| Setting | Setter | Set it to | Where the owner gets it |
| --- | --- | --- | --- |
| Leaf formula | `setLeafEncoding(encoding, index, account, proof)`, owner only, once, before any claim; emits `LeafEncodingSet` | The row of the table under "Leaf formula" that matches how the tree behind `MERKLE_ROOT` was built, plus any one real entry of that tree as the sample | From the script that built the tree. Leave it unset if that script was `StandardMerkleTree.of(rows, ["uint256", "address"])` with rows `[index, account]` |

**How to check, before 2026-12-31T09:00:00Z.** Take any real entry `(index, account, proof)` of the tree
and call these views on the deployed contract (they work at any time):

1. `leafOf(index, account)` must equal the entry's leaf in the tree, and `verifyLeaf(thatLeaf, proof)` must
   return `true`. If both hold, the default fits and there is nothing to do.
2. Otherwise, try `leafFor(1, index, account)`, `leafFor(2, …)`, `leafFor(3, …)`. If one equals the entry's
   leaf, call `setLeafEncoding` with that number and the entry, with `index` and `account` in the argument
   positions of the function whatever order the formula hashes them in. The call itself re-checks the
   proof, and refuses with `AmbiguousSample()` an entry whose index is above `2**96 - 1` or whose account
   is not (which is also what the two arguments passed the wrong way round look like), so a wrong choice
   reverts and changes nothing.
3. If none matches, this contract cannot serve that tree: see "If the tree fits none of the four".

Responsibilities, by party:

| Who | What | When |
| --- | --- | --- |
| Owner `0x293a…CEf3` | Run the check above; call `setLeafEncoding` only if step 2 says so | before 2026-12-31T09:00:00Z (possible later, but only until the first claim) |
| Tree publisher | Publish each claimant's `(index, leaf, proof)`. Publishing them is safe: a proof is only usable by the entry's own account at its own index | before 2026-12-31T09:00:00Z |
| Claimants | Call `claim(index, leaf, proof)` from the entry's account, with `leaf = leafOf(index, account)` | from 2026-12-31T09:00:00Z up to and including 2027-01-01T08:59:59Z |
| Indexer / consumer of claims | Read `DropClaimed` (topic 1 = 16). Every event is a claim by the entry's own account at its own index; no off-chain filtering of forged records is needed | during and after the window |
| Owner `0x293a…CEf3` | If ETH was sent to the vault, call `sweepAfterExpiry(to)` with a recipient that accepts ETH (not the vault itself) | any time from 2027-01-01T09:00:00Z |
| Owner | Keep the owner key available until any ETH is swept; to move ownership, `transferOwnership(newOwner)` and have `newOwner` call `acceptOwnership()` | as needed |
| Deployer | Verify the source on the Sepolia explorer with the settings in `foundry.toml` | after deployment |

Unclaimed indices simply stay unclaimed after expiry; there is nothing to reclaim, because the vault
distributes nothing.

## Dependencies

Vendored as ordinary files under `lib/`, no submodules:

- OpenZeppelin Contracts v5.4.0 (`c64a1edb`), only the six files the contract compiles against:
  `Ownable`, `Ownable2Step`, `Context`, `ReentrancyGuard`, `MerkleProof`, `Hashes`. Five are byte-for-byte
  the tag's files; `MerkleProof.sol` differs in whitespace only (`forge fmt` re-wrapped the multiproof
  function headers; identical once whitespace is removed). See `lib/openzeppelin-contracts/VENDORED.md`.
- forge-std v1.11.0 (`8e40513d`), `src/` only, for tests and the reference script.
