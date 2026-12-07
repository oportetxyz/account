// SPDX-License-Identifier: MIT
pragma solidity ^0.8.23;

import {ERC7821} from "solady/accounts/ERC7821.sol";

/// @title IPolicyHook
/// @notice A per-key hook in the shape of ERC-7579's `IERC7579Hook`, called by the account around
/// each batch the key signs. Two differences from ERC-7579: the `keyHash` is passed, since hooks
/// are set per key, and the decoded `calls` replace `msgData`, since a batch of batches runs several
/// keys' batches under one `msg.data`. It can only revert.
interface IPolicyHook {
    /// @dev Called by the account inside `setPolicy`. Replaces all state for
    /// (msg.sender, keyHash) and reverts unless the account's context key is an admin.
    function onInstall(bytes32 keyHash, bytes calldata initData) external;

    /// @dev Called by the account when the policy is removed or replaced, with capped gas;
    /// the account ignores a revert.
    function onUninstall(bytes32 keyHash) external;

    /// @dev Called by the account before a batch signed by `keyHash`, with capped gas.
    /// `msgSender` and `value` are the account's own `msg.sender` and `msg.value`.
    /// Reverts to refuse the batch. Returns at most 512 bytes, handed back to `postCheck`.
    /// After the batch the account resets every non-zero `approve(spender, amount)` in it with
    /// `approve(spender, 0)`. On an ERC-721 that call approves token id 0 to the spender, so a
    /// policy that lets an `approve` through must refuse it when the target is an ERC-721.
    function preCheck(
        bytes32 keyHash,
        address msgSender,
        uint256 value,
        ERC7821.Call[] calldata calls
    ) external returns (bytes memory hookData);

    /// @dev Called by the account after the batch, with capped gas and the `hookData` that
    /// `preCheck` returned. Reverts to undo the whole batch.
    function postCheck(bytes32 keyHash, bytes calldata hookData) external;

    /// @dev Called by the account inside `pay` when the key pays an intent fee, with capped
    /// gas. Reverts to refuse; the key's spend entry for the token still bounds the amount.
    function checkPay(bytes32 keyHash, address token, uint256 amount, address recipient) external;
}
