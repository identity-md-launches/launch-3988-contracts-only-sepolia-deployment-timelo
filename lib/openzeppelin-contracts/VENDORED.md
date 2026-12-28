# Vendored subset of OpenZeppelin Contracts

Source: https://github.com/OpenZeppelin/openzeppelin-contracts
Tag: v5.4.0 (commit c64a1edb67b6e3f4a15cca8909c9482ad33a02b0), MIT licence (see LICENSE).

Only the files `TimeLockMerkleDropH16` compiles against are kept:

- contracts/access/Ownable.sol
- contracts/access/Ownable2Step.sol
- contracts/utils/Context.sol
- contracts/utils/ReentrancyGuard.sol
- contracts/utils/cryptography/Hashes.sol
- contracts/utils/cryptography/MerkleProof.sol

The first five are byte-for-byte identical to the tag. `MerkleProof.sol` differs from the tag in whitespace
only: `forge fmt` re-wrapped the headers of the multiproof functions (first difference at line 178). With
whitespace removed the file is identical to the tag; no token was added, removed or changed. Checked on
2026-12-28 against `https://raw.githubusercontent.com/OpenZeppelin/openzeppelin-contracts/v5.4.0/contracts/`
with `cmp` for each file, and for `MerkleProof.sol` with `diff <(tr -d ' \n\t' < upstream) <(tr -d ' \n\t' < vendored)`.
