// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Test} from "forge-std/Test.sol";
import {TimeLockMerkleDropH16} from "../src/TimeLockMerkleDropH16.sol";
import {DeployTimeLockMerkleDropH16} from "../script/DeployTimeLockMerkleDropH16.s.sol";

/// @dev Stands in for the launch factory: creates the contract with CREATE2 from its creation code alone.
contract Create2Factory {
    function deploy(bytes memory code, bytes32 salt, uint256 value) external payable returns (address created) {
        assembly ("memory-safe") {
            created := create2(value, add(code, 32), mload(code), salt)
        }
    }
}

/// @notice Rehearses how the launch deploys the contract: from its bytecode as built, with no constructor
/// arguments and no ETH, by a factory that must end up with no power over it.
contract TimeLockMerkleDropH16LaunchTest is Test {
    address internal constant OWNER = 0x293a101C65A367263141E0F354f1c6fCD190CEf3;

    Create2Factory internal factory;

    function setUp() public {
        factory = new Create2Factory();
    }

    function _launch(bytes32 salt) internal returns (TimeLockMerkleDropH16) {
        address created = factory.deploy(type(TimeLockMerkleDropH16).creationCode, salt, 0);
        assertTrue(created != address(0), "constructor failed");
        return TimeLockMerkleDropH16(payable(created));
    }

    function test_factoryDeploymentLeavesTheLaunchOwnerInCharge() public {
        address launchWallet = makeAddr("launch wallet");
        vm.prank(launchWallet, launchWallet);
        TimeLockMerkleDropH16 drop = _launch(bytes32(uint256(16)));

        assertEq(drop.owner(), OWNER);
        assertTrue(drop.owner() != address(factory));
        assertTrue(drop.owner() != launchWallet);
        assertTrue(drop.owner() != address(this));
        assertEq(drop.pendingOwner(), address(0));
        assertEq(drop.symbol(), "TLMD16");
        assertEq(drop.totalSupply(), 0);
        assertEq(address(drop).balance, 0);
    }

    function testFuzz_factoryDeploymentAtAnyTimeAndSalt(bytes32 salt, uint256 timestamp, uint256 chainId) public {
        vm.warp(bound(timestamp, 0, type(uint64).max));
        vm.chainId(bound(chainId, 1, type(uint64).max));
        TimeLockMerkleDropH16 drop = _launch(salt);
        assertEq(drop.owner(), OWNER);
        assertEq(drop.MERKLE_ROOT(), 0x05eb6cadd39c90a55c030f3a1026ed500c93b7bf2146f0ed56d5f678427ce825);
    }

    function test_constructorIsNotPayable() public {
        vm.deal(address(this), 1 ether);
        address created = factory.deploy{value: 1 wei}(type(TimeLockMerkleDropH16).creationCode, bytes32(0), 1 wei);
        assertEq(created, address(0));
    }

    function test_creationCodeIsWithinTheLaunchLimit() public pure {
        bytes memory code = type(TimeLockMerkleDropH16).creationCode;
        assertGt(code.length, 0);
        assertLe(code.length, 49_152);
    }

    /// @dev The same walk the launch floor does: no DELEGATECALL, CALLCODE or SELFDESTRUCT in reachable
    /// code, and a runtime within EIP-170.
    function test_runtimeIsBoundedAndHasNoEscapeOpcodes() public {
        bytes memory code = address(_launch(bytes32(0))).code;
        assertGt(code.length, 0, "missing runtime");
        assertLe(code.length, 24_576, "runtime exceeds EIP-170");
        bool reachable = true;
        for (uint256 j; j < code.length; ++j) {
            uint8 op = uint8(code[j]);
            if (op == 0x5b) reachable = true;
            if (op >= 0x60 && op <= 0x7f) {
                j += op - 0x5f;
                continue;
            }
            if (reachable) assertTrue(op != 0xf4 && op != 0xf2 && op != 0xff, "forbidden opcode");
            if (op == 0x00 || op == 0x56 || op == 0xf3 || op == 0xfd || op == 0xfe || op == 0xff) reachable = false;
        }
    }

    function test_referenceScriptDeploysTheSameContract() public {
        DeployTimeLockMerkleDropH16 script = new DeployTimeLockMerkleDropH16();
        TimeLockMerkleDropH16 drop = script.deploy();

        assertEq(drop.owner(), OWNER);
        assertTrue(drop.owner() != address(script));
        assertEq(address(drop).code, address(_launch(bytes32(uint256(1)))).code);
    }
}
