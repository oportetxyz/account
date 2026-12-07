// SPDX-License-Identifier: MIT
pragma solidity ^0.8.23;

import {Script, console} from "forge-std/Script.sol";
import {Config} from "forge-std/Config.sol";
import {SafeSingletonDeployer} from "./SafeSingletonDeployer.sol";
import {SpotPolicy} from "../src/SpotPolicy.sol";

/**
 * @title DeploySpotPolicy
 * @notice Deploys one SpotPolicy on a chain through the Safe Singleton Factory.
 *
 * @dev why: a SpotPolicy has no owner and nothing in it can change, so a new router, attester or
 *      revoker is a new deployment that users opt into with their passkey. The four constructor
 *      args are read from the chain's section of config.toml; nothing here has defaults:
 *
 *        spot_usdc       the chain's USDC, the policy's unit of account
 *        spot_router     the one router a swap may go through
 *        spot_attester   the key that signs each swap's minimum out
 *        spot_revoker    a cold key whose only power is to stop this deployment for good
 *
 *      The address follows from those args and `salt`, so it is printed before anything is
 *      sent. Without --broadcast every call runs against a fork of the chain: the dry run.
 *
 * Environment:
 *   RPC_<chainId>   the chain's RPC
 *
 * Usage:
 *   forge script deploy/DeploySpotPolicy.s.sol:DeploySpotPolicy --sig "run(uint256)" <id>
 *   forge script deploy/DeploySpotPolicy.s.sol:DeploySpotPolicy --sig "run(uint256)" <id> \
 *     --broadcast --private-key $PRIVATE_KEY
 */
contract DeploySpotPolicy is Script, Config, SafeSingletonDeployer {
    string internal configPath = "/deploy/config.toml";

    function run(uint256 chainId) external returns (address policy) {
        _placeholderOtherRpcs(chainId);
        _loadConfig(string.concat(vm.projectRoot(), configPath), false);
        bytes memory args = abi.encode(
            config.get(chainId, "spot_usdc").toAddress(),
            config.get(chainId, "spot_router").toAddress(),
            config.get(chainId, "spot_attester").toAddress(),
            config.get(chainId, "spot_revoker").toAddress()
        );
        bytes32 salt = config.get(chainId, "salt").toBytes32();
        policy = computeAddress(type(SpotPolicy).creationCode, args, salt);
        console.log("SpotPolicy address:", policy);

        vm.createSelectFork(vm.envString(string.concat("RPC_", vm.toString(chainId))));
        require(block.chainid == chainId, "chain id mismatch");
        if (policy.code.length > 0) {
            console.log("SpotPolicy already deployed");
            return policy;
        }
        require(
            broadcastDeploy(type(SpotPolicy).creationCode, args, salt) == policy,
            "SpotPolicy deployed at an unexpected address"
        );
        console.log("SpotPolicy deployed");
    }

    /// @dev The config loader resolves every chain's ${RPC_<id>}, but only the target chain is
    ///      forked, so the others get a placeholder instead of each needing a live endpoint.
    function _placeholderOtherRpcs(uint256 chainId) internal {
        string[] memory ids =
            vm.parseTomlKeys(vm.readFile(string.concat(vm.projectRoot(), configPath)), "$");
        for (uint256 i = 0; i < ids.length; i++) {
            string memory name = string.concat("RPC_", ids[i]);
            if (vm.envExists(name) || vm.parseUint(ids[i]) == chainId) continue;
            vm.setEnv(name, "http://unused");
        }
    }
}
