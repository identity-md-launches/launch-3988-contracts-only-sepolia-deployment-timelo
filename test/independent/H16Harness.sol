// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Test} from "forge-std/Test.sol";
import {TimeLockMerkleDropH16} from "../../src/TimeLockMerkleDropH16.sol";

/// @notice Shared support for the independent suite. It depends on nothing but the contract under test.
///
/// @dev The entries behind the production MERKLE_ROOT were not supplied, so no claim can succeed against
/// it here. `_installRoot` swaps that one 32-byte constant in the deployed runtime for the root of a tree
/// built in the test. Storage and every other byte stay as the constructor left them.
abstract contract H16Harness is Test {
    uint256 internal constant UNLOCK_AT = 1_798_707_600;
    uint256 internal constant EXPIRES_AT = 1_798_794_000;
    bytes32 internal constant PRODUCTION_ROOT = 0x05eb6cadd39c90a55c030f3a1026ed500c93b7bf2146f0ed56d5f678427ce825;
    address internal constant OWNER = 0x293a101C65A367263141E0F354f1c6fCD190CEf3;

    struct Entry {
        uint256 index;
        address account;
    }

    /// @dev The four documented leaf formulas, written from the README and not by calling the contract.
    function _leafHash(uint8 formula, uint256 index, address account) internal pure returns (bytes32) {
        if (formula == 0) return keccak256(abi.encodePacked(keccak256(abi.encode(index, account))));
        if (formula == 1) return keccak256(abi.encodePacked(keccak256(abi.encode(account, index))));
        if (formula == 2) return keccak256(abi.encodePacked(index, account));
        if (formula == 3) return keccak256(abi.encodePacked(account, index));
        revert("no such formula");
    }

    function _parent(bytes32 a, bytes32 b) internal pure returns (bytes32) {
        return uint256(a) < uint256(b) ? keccak256(abi.encodePacked(a, b)) : keccak256(abi.encodePacked(b, a));
    }

    /// @dev Root of the subtree over nodes[from, to), split at the largest power of two below its size.
    function _rootOf(bytes32[] memory nodes, uint256 from, uint256 to) internal pure returns (bytes32) {
        if (to - from == 1) return nodes[from];
        uint256 mid = from + _split(to - from);
        return _parent(_rootOf(nodes, from, mid), _rootOf(nodes, mid, to));
    }

    function _rootOf(bytes32[] memory nodes) internal pure returns (bytes32) {
        return _rootOf(nodes, 0, nodes.length);
    }

    /// @dev The path of nodes[position], from the leaf up.
    function _proofOf(bytes32[] memory nodes, uint256 position) internal pure returns (bytes32[] memory proof) {
        bytes32[] memory path = new bytes32[](32);
        uint256 depth;
        uint256 from;
        uint256 to = nodes.length;
        while (to - from > 1) {
            uint256 mid = from + _split(to - from);
            if (position < mid) {
                path[depth++] = _rootOf(nodes, mid, to);
                to = mid;
            } else {
                path[depth++] = _rootOf(nodes, from, mid);
                from = mid;
            }
        }
        proof = new bytes32[](depth);
        for (uint256 i; i < depth; ++i) {
            proof[i] = path[depth - 1 - i];
        }
    }

    function _split(uint256 size) private pure returns (uint256 half) {
        half = 1;
        while (half * 2 < size) half *= 2;
    }

    function _installRoot(TimeLockMerkleDropH16 target, bytes32 newRoot) internal {
        bytes32 current = target.MERKLE_ROOT();
        bytes memory code = address(target).code;
        uint256 found;
        for (uint256 i = 32; i <= code.length; ++i) {
            bytes32 word;
            assembly ("memory-safe") {
                word := mload(add(code, i))
            }
            if (word == current) {
                assembly ("memory-safe") {
                    mstore(add(code, i), newRoot)
                }
                ++found;
            }
        }
        require(found != 0, "root constant not found in the runtime");
        vm.etch(address(target), code);
        require(target.MERKLE_ROOT() == newRoot, "root not installed");
    }

    function _selector(bytes memory revertData) internal pure returns (bytes4) {
        return revertData.length < 4 ? bytes4(0) : bytes4(revertData);
    }
}

/// @dev Accepts ETH and does real work with it, so a sweep to it costs far more than one to a plain account.
contract BookkeepingRecipient {
    event Booked(uint256 amount);

    uint256[] public received;
    uint256 public total;

    receive() external payable {
        received.push(msg.value);
        total += msg.value;
        emit Booked(msg.value);
    }
}

/// @dev Needs about a million gas to accept ETH. If it runs short, the 1/64 its caller keeps is still enough
/// for the caller to finish, so a sweep that ignored the failure would look like a success.
contract HungryRecipient {
    uint256[45] public slots;

    receive() external payable {
        for (uint256 i; i < slots.length; ++i) {
            slots[i] = msg.value + i + 1;
        }
    }
}

/// @dev Refuses every transfer.
contract RefusingRecipient {
    error Refused();

    receive() external payable {
        revert Refused();
    }
}

/// @dev Sends half of what it receives straight back, from inside the sweep.
contract BouncingRecipient {
    receive() external payable {
        (bool ok,) = msg.sender.call{value: msg.value / 2}("");
        require(ok, "bounce refused");
    }
}

/// @dev Pushes ETH into an address that never gets to run code for it.
contract ForcedEth {
    constructor(address payable target) payable {
        selfdestruct(target);
    }
}
