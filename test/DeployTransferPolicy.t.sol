// SPDX-License-Identifier: MIT
pragma solidity ^0.8.4;

import {Test} from "forge-std/Test.sol";
import {DeployTransferPolicy} from "../deploy/DeployTransferPolicy.s.sol";
import {TransferPolicy} from "../src/TransferPolicy.sol";
import {GasliteDrop} from "./vendor/GasliteDrop.sol";

/// @dev The airdropper checks in the constructor and in the deploy script. The script itself is
/// never run here.
contract DeployTransferPolicyTest is Test {
    DeployTransferPolicy script;
    address drop;
    // An address with no code, as a wrong or not yet deployed airdropper would be.
    address constant GHOST = 0x09350F89e2D7B6e96bA730783c2d76137B045FEF;

    function setUp() public {
        script = new DeployTransferPolicy();
        drop = address(new GasliteDrop());
    }

    function testGoodArgsPass() public view {
        script.checkArgs(drop, drop.codehash);
    }

    /// @dev Audit round 2 (A5 lane, `testA5CodelessAirdropperSwallowsEth`): an ETH drop to an
    /// airdropper with no code would park the ETH there, so no policy is made for one.
    function testAirdropperWithoutCodeRefused() public {
        assertEq(GHOST.code.length, 0);
        vm.expectRevert(TransferPolicy.AirdropNotPinned.selector);
        new TransferPolicy(GHOST, GHOST.codehash);
        vm.expectRevert("transfer_drop has no code");
        script.checkArgs(GHOST, GHOST.codehash);
        // Funded, the empty account's code hash is the empty hash, still no code.
        vm.deal(GHOST, 1);
        vm.expectRevert(TransferPolicy.AirdropNotPinned.selector);
        new TransferPolicy(GHOST, keccak256(""));
        vm.expectRevert("transfer_drop has no code");
        script.checkArgs(GHOST, keccak256(""));
    }

    function testCodeHashMismatchRefused() public {
        vm.expectRevert("transfer_drop code hash mismatch");
        script.checkArgs(drop, keccak256("other"));
    }
}
