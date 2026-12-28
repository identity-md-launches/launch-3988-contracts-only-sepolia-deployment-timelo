// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Script} from "forge-std/Script.sol";
import {TimeLockMerkleDropH16} from "../src/TimeLockMerkleDropH16.sol";

/// @notice Reference deployment for review and local rehearsal. The production launch deploys the same
/// creation code through the launch factory; this script is not part of it. It reads no environment
/// variable and does not depend on who runs it: the contract has no constructor arguments and its owner
/// is the `LAUNCH_OWNER` constant, never the broadcaster.
contract DeployTimeLockMerkleDropH16 is Script {
    function run() external returns (TimeLockMerkleDropH16 drop) {
        vm.startBroadcast();
        drop = deploy();
        vm.stopBroadcast();
    }

    /// @notice The whole deployment: one contract, zero arguments, zero ETH.
    function deploy() public returns (TimeLockMerkleDropH16 drop) {
        drop = new TimeLockMerkleDropH16();
    }
}
