// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Test} from "forge-std/Test.sol";
import {TimeLockMerkleDropH16} from "../../src/TimeLockMerkleDropH16.sol";

/// @notice Builds Merkle trees in tests and runs the compiled contract against them.
///
/// @dev The tree behind the production MERKLE_ROOT is not in this repository, and `claim` only accepts the
/// caller's own leaf with a proof, so no claim can succeed against the production constant here. To
/// exercise the success paths, these helpers take the runtime bytecode exactly as compiled and deployed by
/// the constructor, replace only the 32-byte root constant with the root of a tree built in the test, and
/// put it back at the same address with `vm.etch`. Storage (owner, bitmap, records, leaf formula) is left
/// as it is, and every other byte is the production code.
///
/// The leaf formulas below are written out here on purpose, independently of the contract's `leafFor`.
abstract contract MerkleFixture is Test {
    /// @dev The contract's default: OpenZeppelin StandardMerkleTree with types ["uint256", "address"].
    function _leaf(uint256 index, address account) internal pure returns (bytes32) {
        return keccak256(bytes.concat(keccak256(abi.encode(index, account))));
    }

    function _leafWith(TimeLockMerkleDropH16.LeafEncoding encoding, uint256 index, address account)
        internal
        pure
        returns (bytes32)
    {
        if (encoding == TimeLockMerkleDropH16.LeafEncoding.StandardIndexAccount) {
            return keccak256(bytes.concat(keccak256(abi.encode(index, account))));
        }
        if (encoding == TimeLockMerkleDropH16.LeafEncoding.StandardAccountIndex) {
            return keccak256(bytes.concat(keccak256(abi.encode(account, index))));
        }
        if (encoding == TimeLockMerkleDropH16.LeafEncoding.PackedIndexAccount) {
            return keccak256(abi.encodePacked(index, account));
        }
        return keccak256(abi.encodePacked(account, index));
    }

    function _hashPair(bytes32 a, bytes32 b) internal pure returns (bytes32) {
        return a < b ? keccak256(abi.encode(a, b)) : keccak256(abi.encode(b, a));
    }

    /// @dev Sorted-pair keccak256 tree; an unpaired node is carried up unchanged. Returns the root and the
    /// proof for `nodes[target]`.
    function _tree(bytes32[] memory nodes, uint256 target)
        internal
        pure
        returns (bytes32 root, bytes32[] memory proof)
    {
        bytes32[] memory level = nodes;
        bytes32[] memory siblings = new bytes32[](64);
        uint256 count;
        uint256 position = target;
        while (level.length > 1) {
            uint256 n = level.length;
            bytes32[] memory up = new bytes32[]((n + 1) / 2);
            for (uint256 i; i < n; i += 2) {
                up[i / 2] = i + 1 < n ? _hashPair(level[i], level[i + 1]) : level[i];
            }
            uint256 sibling = position ^ 1;
            if (sibling < n) siblings[count++] = level[sibling];
            position /= 2;
            level = up;
        }
        root = level[0];
        proof = new bytes32[](count);
        for (uint256 i; i < count; ++i) {
            proof[i] = siblings[i];
        }
    }

    /// @dev Replaces the root constant in the runtime of `target`, in place. Storage is untouched.
    function _setRoot(TimeLockMerkleDropH16 target, bytes32 newRoot) internal {
        bytes32 oldRoot = target.MERKLE_ROOT();
        if (oldRoot == newRoot) return;

        bytes memory code = address(target).code;
        uint256 replaced;
        for (uint256 i; i + 32 <= code.length; ++i) {
            bytes32 word;
            assembly ("memory-safe") {
                word := mload(add(add(code, 32), i))
            }
            if (word != oldRoot) continue;
            assembly ("memory-safe") {
                mstore(add(add(code, 32), i), newRoot)
            }
            ++replaced;
            i += 31;
        }
        assertGt(replaced, 0, "root constant not found in runtime");
        vm.etch(address(target), code);
        assertEq(target.MERKLE_ROOT(), newRoot);
    }

    /// @dev A contract deployed by its own constructor, then given `newRoot`.
    function _deployWithRoot(bytes32 newRoot) internal returns (TimeLockMerkleDropH16 patched) {
        patched = new TimeLockMerkleDropH16();
        _setRoot(patched, newRoot);
    }
}
