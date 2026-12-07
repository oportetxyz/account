// SPDX-License-Identifier: MIT
pragma solidity ^0.8.23;

import {ERC7821} from "solady/accounts/ERC7821.sol";
import {LibBit} from "solady/utils/LibBit.sol";
import {LibBytes} from "solady/utils/LibBytes.sol";
import {SafeTransferLib} from "solady/utils/SafeTransferLib.sol";
import {IPolicyHook} from "./interfaces/IPolicyHook.sol";

/// @dev Transient lock held from before `preCheck` to after `postCheck`, and around install.
uint256 constant _POLICY_LOCK_SLOT = uint256(keccak256("ithaca.policy.lock"));

/// @dev The account's views this helper reads back from itself while running delegated.
interface IAccountCheckers {
    /// @dev ABI-equal to `IthacaAccount.Key`; `keyType` is an enum there.
    struct Key {
        uint40 expiry;
        uint8 keyType;
        bool isSuperAdmin;
        bytes publicKey;
    }

    function approvedSignatureCheckers(bytes32 keyHash) external view returns (address[] memory);

    function getContextKeyHash() external view returns (bytes32);

    function getKey(bytes32 keyHash) external view returns (Key memory);
}

/// @title PolicyHooks
/// @notice The account's calls to a key's policy, kept out of the account's runtime code so it
/// stays under the EIP-170 size limit. Deployed by the account's constructor and reached only by
/// `delegatecall`, only for a key that has a policy. It reads and writes no persistent storage;
/// called directly it acts on its own empty state.
contract PolicyHooks {
    /// @dev Same selectors as the account's errors.
    error Unauthorized();
    error PolicyForbidden();
    error ZeroApproval();

    /// @dev Same as the account's event; emitted from the account, since this runs delegated.
    event PolicySet(bytes32 keyHash, address policy);

    /// @dev Permit2, as in `GuardedExecutor`.
    address internal constant _PERMIT2 = 0x000000000022D473030F116dDEE9F6B43aC78BA3;

    /// @dev Bounds a hook's return and revert data, so a policy cannot make the account copy
    /// an unbounded amount into memory: 512 bytes of `hookData` plus its ABI offset and length.
    uint256 internal constant _POLICY_RETURN_CAP = 576;

    /// @dev Gas ceilings per hook call. SpotPolicy's hooks measure about 64k and 49k with every
    /// account cold; a hook out of gas reverts the batch, so it can only fail, never skip a check.
    uint256 internal constant _POLICY_PRECHECK_GAS = 150_000;
    uint256 internal constant _POLICY_POSTCHECK_GAS = 100_000;

    /// @dev Transient home of `preCheck`'s return until `postCheck`: length, then the words.
    uint256 internal constant _HOOK_DATA_SLOT = uint256(keccak256("ithaca.policy.hookData"));

    /// @dev Gas ceiling for `onUninstall`.
    uint256 internal constant _POLICY_UNINSTALL_GAS = 100_000;

    /// @dev Uninstalls the old policy and installs `policy` for `keyHash`. The account forwards
    /// its own `setPolicy` calldata with the old policy appended as the last word. The old
    /// policy's `onUninstall` is called with capped gas and may fail, so a broken policy can
    /// always be replaced. Refused for a key with an approved signature checker: the checker
    /// validates the key's signatures in `isValidSignature`, which no policy sees. Only the EOA
    /// root or a super admin may set a policy, whatever the new policy's `onInstall` checks: a
    /// key scoped to `setPolicy` must not swap another key's policy for one that allows all.
    /// Read from the account itself, so called directly, not delegated, this reverts.
    function install(bytes32 keyHash, address policy, bytes calldata initData) external payable {
        IAccountCheckers a = IAccountCheckers(address(this));
        bytes32 ctx = a.getContextKeyHash();
        if (ctx != bytes32(0) && !a.getKey(ctx).isSuperAdmin) revert Unauthorized();
        if (a.approvedSignatureCheckers(keyHash).length != 0) revert PolicyForbidden();
        address old =
            address(uint160(uint256(LibBytes.loadCalldata(msg.data, msg.data.length - 0x20))));
        _setPolicyLock(true);
        if (old != address(0)) {
            bytes memory data = abi.encodeCall(IPolicyHook.onUninstall, (keyHash));
            // Assembly so a revert or any return data from a broken policy is ignored.
            // Equivalent Solidity: `old.call{gas: _POLICY_UNINSTALL_GAS}(data);`, result unused.
            assembly ("memory-safe") {
                pop(call(_POLICY_UNINSTALL_GAS, old, 0, add(data, 0x20), mload(data), 0x00, 0x00))
            }
        }
        if (policy != address(0)) IPolicyHook(policy).onInstall(keyHash, initData);
        _setPolicyLock(false);
        emit PolicySet(keyHash, policy);
    }

    /// @dev Runs `preCheck` and keeps its `hookData` for `afterBatch`.
    function beforeBatch(bytes32 keyHash, address policy, ERC7821.Call[] calldata calls)
        external
        payable
    {
        _setPolicyLock(true);
        bytes memory hookData = abi.decode(
            _callHook(
                policy,
                _POLICY_PRECHECK_GAS,
                abi.encodeCall(IPolicyHook.preCheck, (keyHash, msg.sender, msg.value, calls))
            ),
            (bytes)
        );
        uint256 slot = _HOOK_DATA_SLOT;
        // Assembly for transient storage. Equivalent Solidity: `transient bytes kept = hookData;`
        assembly ("memory-safe") {
            let n := mload(hookData)
            tstore(slot, n)
            for { let i := 0 } lt(i, n) { i := add(i, 0x20) } {
                tstore(add(slot, add(1, shr(5, i))), mload(add(hookData, add(0x20, i))))
            }
        }
    }

    /// @dev Revokes every approval the batch made, then runs `postCheck` with the kept `hookData`.
    /// Non-zero ERC20 and Permit2 approvals are revoked as for any other key; a zero `approve`
    /// is refused, since on an ERC-721 it approves token id 0.
    function afterBatch(bytes32 keyHash, address policy, ERC7821.Call[] calldata calls)
        external
        payable
    {
        // Calldata cannot change during the batch, so its approvals are read once, after it.
        for (uint256 i; i < calls.length; ++i) {
            address target = calls[i].to;
            bytes calldata cd = calls[i].data;
            if (cd.length < 4) continue;
            uint32 fnSel = uint32(bytes4(LibBytes.loadCalldata(cd, 0x00)));
            // `approve(address,uint256)`.
            if (fnSel == 0x095ea7b3) {
                // A short call would have `amount` read past its end, from unsigned bytes.
                if (cd.length < 0x44 || LibBytes.loadCalldata(cd, 0x24) == 0) {
                    revert ZeroApproval(); // `amount == 0`.
                }
                SafeTransferLib.safeApprove(target, _address(cd, 0x04), 0); // `spender`.
            }
            // Permit2 `approve(address,address,uint160,uint48)`.
            if (LibBit.and(fnSel == 0x87517c45, target == _PERMIT2)) {
                SafeTransferLib.permit2Lockdown(_address(cd, 0x04), _address(cd, 0x24));
            }
        }
        bytes memory hookData;
        uint256 slot = _HOOK_DATA_SLOT;
        // Assembly for transient storage. Equivalent Solidity: `hookData = kept; delete kept;`
        assembly ("memory-safe") {
            hookData := mload(0x40)
            let n := tload(slot)
            mstore(hookData, n)
            for { let i := 0 } lt(i, n) { i := add(i, 0x20) } {
                let s := add(slot, add(1, shr(5, i)))
                mstore(add(hookData, add(0x20, i)), tload(s))
                tstore(s, 0)
            }
            tstore(slot, 0)
            mstore(0x40, add(add(hookData, 0x20), and(add(n, 0x1f), not(0x1f))))
        }
        _callHook(
            policy,
            _POLICY_POSTCHECK_GAS,
            abi.encodeCall(IPolicyHook.postCheck, (keyHash, hookData))
        );
        _setPolicyLock(false);
    }

    /// @dev Runs `checkPay` when a hooked key pays an intent fee, under the policy lock like the
    /// other hooks, so the policy cannot run a batch or a second `pay` from inside it.
    function beforePay(
        bytes32 keyHash,
        address policy,
        address token,
        uint256 amount,
        address recipient
    ) external payable {
        _setPolicyLock(true);
        _callHook(
            policy,
            _POLICY_POSTCHECK_GAS,
            abi.encodeCall(IPolicyHook.checkPay, (keyHash, token, amount, recipient))
        );
        _setPolicyLock(false);
    }

    /// @dev Sets the transient policy lock.
    function _setPolicyLock(bool locked) internal {
        uint256 slot = _POLICY_LOCK_SLOT;
        // Assembly for transient storage. Equivalent Solidity: `transient bool lock = locked;`
        assembly ("memory-safe") {
            tstore(slot, locked)
        }
    }

    /// @dev The address in the low 20 bytes of the word at `o`.
    function _address(bytes calldata cd, uint256 o) internal pure returns (address) {
        return address(uint160(uint256(LibBytes.loadCalldata(cd, o))));
    }

    /// @dev Calls a hook; bubbles its revert (cut to the cap) and refuses an oversized return.
    /// Refuses a policy with no code, which would otherwise pass every hook on an empty success.
    function _callHook(address policy, uint256 gasCap, bytes memory data)
        internal
        returns (bytes memory ret)
    {
        // Assembly so the account copies at most `_POLICY_RETURN_CAP` bytes of what the policy
        // returns or reverts with. Equivalent Solidity:
        // `(bool ok, bytes memory r) = policy.call{gas: gasCap}(data);`
        // `if (!ok) revert(r[:min(r.length, cap)]);`
        // `if (r.length > cap) revert PolicyForbidden();` `ret = r;`
        // Preceded by `if (policy.code.length == 0) revert PolicyForbidden();`.
        assembly ("memory-safe") {
            if iszero(extcodesize(policy)) {
                mstore(0x00, 0xa157d1cf) // `PolicyForbidden()`.
                revert(0x1c, 0x04)
            }
            let ok := call(gasCap, policy, 0, add(data, 0x20), mload(data), 0x00, 0x00)
            let n := returndatasize()
            if iszero(ok) {
                if gt(n, _POLICY_RETURN_CAP) { n := _POLICY_RETURN_CAP }
                returndatacopy(mload(0x40), 0x00, n)
                revert(mload(0x40), n)
            }
            if gt(n, _POLICY_RETURN_CAP) {
                mstore(0x00, 0xa157d1cf) // `PolicyForbidden()`.
                revert(0x1c, 0x04)
            }
            ret := mload(0x40)
            mstore(ret, n)
            returndatacopy(add(ret, 0x20), 0x00, n)
            mstore(0x40, and(add(add(ret, 0x3f), n), not(0x1f)))
        }
    }
}
