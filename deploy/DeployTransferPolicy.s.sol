// SPDX-License-Identifier: MIT
pragma solidity ^0.8.23;

import {Script, console} from "forge-std/Script.sol";
import {Config} from "forge-std/Config.sol";
import {SafeSingletonDeployer} from "./SafeSingletonDeployer.sol";
import {TransferPolicy} from "../src/TransferPolicy.sol";

/**
 * @title DeployTransferPolicy
 * @notice Deploys one TransferPolicy on a chain through the Safe Singleton Factory.
 *
 * @dev why: a TransferPolicy has no owner and nothing in it can change, so another airdropper
 *      is a new deployment that users opt into with their passkey. The two constructor args are
 *      read from the chain's section of config.toml; nothing here has defaults:
 *
 *        transfer_drop           the chain's GasliteDrop, the one airdropper a drop may use
 *        transfer_drop_codehash  its runtime code hash, checked on every drop
 *
 *      The address follows from those args and `salt`, so it is printed before anything is
 *      sent. `checkArgs` refuses an airdropper with no code or another code hash on the forked
 *      chain before deploying, so a wrong address or chain fails in the dry run. Without --broadcast every call runs against a
 *      fork of the chain: the dry run.
 *
 * Environment:
 *   RPC_<chainId>   the chain's RPC
 *
 * Usage:
 *   forge script deploy/DeployTransferPolicy.s.sol:DeployTransferPolicy --sig "run(uint256)" <id>
 *   forge script deploy/DeployTransferPolicy.s.sol:DeployTransferPolicy --sig "run(uint256)" <id> \
 *     --broadcast --private-key $PRIVATE_KEY
 */
contract DeployTransferPolicy is Script, Config, SafeSingletonDeployer {
    string internal configPath = "/deploy/config.toml";

    function run(uint256 chainId) external returns (address policy) {
        _placeholderOtherRpcs(chainId);
        _loadConfig(string.concat(vm.projectRoot(), configPath), false);
        address drop = config.get(chainId, "transfer_drop").toAddress();
        bytes32 codehash = config.get(chainId, "transfer_drop_codehash").toBytes32();
        bytes memory args = abi.encode(drop, codehash);
        bytes32 salt = config.get(chainId, "salt").toBytes32();
        policy = computeAddress(type(TransferPolicy).creationCode, args, salt);
        console.log("TransferPolicy address:", policy);

        vm.createSelectFork(vm.envString(string.concat("RPC_", vm.toString(chainId))));
        require(block.chainid == chainId, "chain id mismatch");
        checkArgs(drop, codehash);
        if (policy.code.length > 0) {
            console.log("TransferPolicy already deployed");
            return policy;
        }
        require(
            broadcastDeploy(type(TransferPolicy).creationCode, args, salt) == policy,
            "TransferPolicy deployed at an unexpected address"
        );
        console.log("TransferPolicy deployed");
    }

    /// @dev The airdropper must be a contract with the configured code: an ETH drop to an
    ///      address with no code would leave the ETH there.
    function checkArgs(address drop, bytes32 codehash) public view {
        require(drop.code.length != 0, "transfer_drop has no code");
        require(drop.codehash == codehash, "transfer_drop code hash mismatch");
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
