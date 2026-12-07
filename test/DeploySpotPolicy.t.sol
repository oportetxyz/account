// SPDX-License-Identifier: MIT
pragma solidity ^0.8.4;

import {Test} from "forge-std/Test.sol";
import {DeploySpotPolicy} from "../deploy/DeploySpotPolicy.s.sol";
import {SpotPolicy} from "../src/SpotPolicy.sol";
import {MockPaymentToken} from "./utils/mocks/MockPaymentToken.sol";
import {MockRouter} from "./utils/mocks/MockSpotTokens.sol";

/// @dev A six-decimal token, as USDC is.
contract SixDecimals is MockPaymentToken {
    function decimals() public pure override returns (uint8) {
        return 6;
    }
}

/// @dev The checks the deploy script makes on the chain before it broadcasts. The script itself
/// is never run here.
contract DeploySpotPolicyTest is Test {
    DeploySpotPolicy script;
    address usdc;
    address router;
    address constant ATTESTER = address(0xa77e);
    address constant REVOKER = address(0xc01d);

    function setUp() public {
        script = new DeploySpotPolicy();
        usdc = address(new SixDecimals());
        router = address(new MockRouter());
    }

    function testGoodArgsPass() public view {
        script.checkArgs(usdc, router, ATTESTER, REVOKER);
    }

    function testUsdcWithoutCodeRefused() public {
        vm.expectRevert("spot_usdc has no code");
        script.checkArgs(address(0x1234), router, ATTESTER, REVOKER);
    }

    function testRouterWithoutCodeRefused() public {
        vm.expectRevert("spot_router has no code");
        script.checkArgs(usdc, address(0x1234), ATTESTER, REVOKER);
    }

    function testUsdcNotSixDecimalsRefused() public {
        address eighteen = address(new MockPaymentToken());
        vm.expectRevert("spot_usdc decimals is not 6");
        script.checkArgs(eighteen, router, ATTESTER, REVOKER);
        // A contract with no `decimals` at all.
        vm.expectRevert("spot_usdc decimals is not 6");
        script.checkArgs(router, router, ATTESTER, REVOKER);
    }

    function testAttesterAndRevokerRequiredAndDistinct() public {
        vm.expectRevert("spot_attester is zero");
        script.checkArgs(usdc, router, address(0), REVOKER);
        vm.expectRevert("spot_revoker is zero");
        script.checkArgs(usdc, router, ATTESTER, address(0));
        vm.expectRevert("spot_attester and spot_revoker are the same key");
        script.checkArgs(usdc, router, ATTESTER, ATTESTER);
    }

    /// @dev The script's four arguments land in the right immutables: a swapped attester and
    /// revoker, or USDC and router, would deploy a policy that checks the wrong key or token.
    function testArgsMapToTheRightImmutables() public {
        bytes memory code = abi.encodePacked(
            type(SpotPolicy).creationCode, script.constructorArgs(usdc, router, ATTESTER, REVOKER)
        );
        SpotPolicy p;
        assembly ("memory-safe") {
            p := create(0, add(code, 0x20), mload(code))
        }
        assertEq(p.USDC(), usdc);
        assertEq(p.ROUTER(), router);
        assertEq(p.ATTESTER(), ATTESTER);
        assertEq(p.REVOKER(), REVOKER);
    }
}
