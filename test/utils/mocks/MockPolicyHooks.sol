// SPDX-License-Identifier: MIT
pragma solidity ^0.8.4;

import {ERC7821} from "solady/accounts/ERC7821.sol";
import {IPolicyHook} from "../../../src/interfaces/IPolicyHook.sol";

/// @dev WARNING! These mocks are strictly intended for testing purposes only.
/// Do NOT copy anything here into production code unless you really know what you are doing.

/// @dev Lets every batch through, so the account's own rules are what is tested.
contract AllowAllPolicy is IPolicyHook {
    function onInstall(bytes32, bytes calldata) external {}

    function onUninstall(bytes32) external {}

    function preCheck(bytes32, address, uint256, ERC7821.Call[] calldata)
        external
        pure
        returns (bytes memory)
    {
        return "";
    }

    function postCheck(bytes32, bytes calldata) external pure {}

    function checkPay(bytes32, address, uint256, address) external pure {}
}

/// @dev Records what the account passes to each hook, and refuses any of them on demand.
contract RecordingPolicy is IPolicyHook {
    error Refused();

    bytes32 public installedKey;
    bytes public installedData;
    uint256 public uninstalls;

    /// @dev Hashes, not copies: each hook runs under the account's gas cap.
    bytes32 public preHash;
    bytes32 public postHash;
    uint256 public postLength;
    bytes32 public payHash;

    bool public refusePre;
    bool public refusePost;
    bool public refusePay;
    /// @dev When nonzero, `preCheck` returns this many zero bytes.
    uint256 public returnSize;

    function refuse(bool pre, bool post, bool pay) external {
        refusePre = pre;
        refusePost = post;
        refusePay = pay;
    }

    function setReturnSize(uint256 n) external {
        returnSize = n;
    }

    function onInstall(bytes32 keyHash, bytes calldata initData) external {
        installedKey = keyHash;
        installedData = initData;
    }

    function onUninstall(bytes32) external {
        ++uninstalls;
    }

    function preCheck(
        bytes32 keyHash,
        address msgSender,
        uint256 value,
        ERC7821.Call[] calldata calls
    ) external returns (bytes memory) {
        if (refusePre) revert Refused();
        preHash = keccak256(abi.encode(keyHash, msgSender, value, calls));
        if (returnSize != 0) return new bytes(returnSize);
        return abi.encode(keyHash, calls.length);
    }

    function postCheck(bytes32, bytes calldata hookData) external {
        if (refusePost) revert Refused();
        postHash = keccak256(hookData);
        postLength = hookData.length;
    }

    function checkPay(bytes32 keyHash, address token, uint256 amount, address recipient) external {
        if (refusePay) revert Refused();
        payHash = keccak256(abi.encode(keyHash, token, amount, recipient));
    }
}

/// @dev Tries to run a signed batch while its own `preCheck` or `checkPay` is running.
contract ReenterPolicy is IPolicyHook {
    address public account;
    bytes public executionData;

    function onInstall(bytes32, bytes calldata) external {}

    function onUninstall(bytes32) external {}

    function arm(address a, bytes calldata data) external {
        account = a;
        executionData = data;
    }

    function preCheck(bytes32, address, uint256, ERC7821.Call[] calldata)
        external
        returns (bytes memory)
    {
        _reenter();
        return "";
    }

    function postCheck(bytes32, bytes calldata) external pure {}

    function checkPay(bytes32, address, uint256, address) external {
        _reenter();
    }

    function _reenter() internal {
        if (executionData.length == 0) return;
        bytes memory data = executionData;
        delete executionData;
        ERC7821(payable(account))
            .execute(0x0100000000007821000100000000000000000000000000000000000000000000, data);
    }
}

/// @dev A broken policy: a 4 KB return from `preCheck` (over the cap, inside the gas ceiling),
/// or all gas burned in every hook.
contract GriefPolicy is IPolicyHook {
    bool public burn;

    constructor(bool burn_) {
        burn = burn_;
    }

    function onInstall(bytes32, bytes calldata) external {}

    function onUninstall(bytes32) external view {
        if (burn) _burn();
    }

    function preCheck(bytes32, address, uint256, ERC7821.Call[] calldata)
        external
        view
        returns (bytes memory)
    {
        if (burn) _burn();
        return new bytes(4096);
    }

    function postCheck(bytes32, bytes calldata) external pure {}

    function checkPay(bytes32, address, uint256, address) external pure {}

    function _burn() internal view {
        while (gasleft() > 0) {}
    }
}

/// @dev A call target that submits a call it was armed with, such as a second signed batch.
contract RouteTarget {
    address public to;
    bytes public data;

    function arm(address to_, bytes calldata data_) external {
        to = to_;
        data = data_;
    }

    function onRoute() external {
        (bool ok, bytes memory ret) = to.call(data);
        if (!ok) {
            assembly ("memory-safe") {
                revert(add(ret, 0x20), mload(ret))
            }
        }
    }
}

/// @dev On uninstall, tries to reenter the account with a signed batch and to call `setPolicy`
/// on it directly, then records how each attempt ended. It never reverts, since the account
/// ignores an uninstall's result and a revert would hide what the account did.
contract UninstallReenterPolicy is IPolicyHook {
    address public account;
    bytes public executionData;
    bytes32 public keyHash;
    address public replacement;

    /// @dev One slot: the uninstall runs under the account's 100,000 gas cap.
    bool public ran;
    bool public executeOk;
    bytes4 public executeError;
    bool public setPolicyOk;
    bytes4 public setPolicyError;

    function arm(address a, bytes calldata data, bytes32 k, address p) external {
        account = a;
        executionData = data;
        keyHash = k;
        replacement = p;
    }

    function onInstall(bytes32, bytes calldata) external {}

    function onUninstall(bytes32) external {
        bytes memory data = executionData;
        (bool ok, bytes memory why) = account.call(
            abi.encodeCall(
                ERC7821.execute,
                (0x0100000000007821000100000000000000000000000000000000000000000000, data)
            )
        );
        (bool ok2, bytes memory why2) = account.call(
            abi.encodeWithSignature("setPolicy(bytes32,address,bytes)", keyHash, replacement, "")
        );
        ran = true;
        executeOk = ok;
        executeError = bytes4(why);
        setPolicyOk = ok2;
        setPolicyError = bytes4(why2);
    }

    function preCheck(bytes32, address, uint256, ERC7821.Call[] calldata)
        external
        pure
        returns (bytes memory)
    {
        return "";
    }

    function postCheck(bytes32, bytes calldata) external pure {}

    function checkPay(bytes32, address, uint256, address) external pure {}
}

/// @dev An old-style token whose `approve` reads its arguments without a length check, so a
/// 36-byte call approves amount 0, which on an ERC-721 is token id 0.
contract LenientApproveToken {
    mapping(address => mapping(address => uint256)) public allowance;
    uint256 public approvals;

    fallback() external {
        if (msg.sig != 0x095ea7b3) revert();
        address spender;
        uint256 amount;
        // Assembly to read past the end of calldata as such tokens do, where the EVM pads with
        // zeros. Equivalent Solidity: none, the ABI decoder refuses short calldata.
        assembly {
            spender := calldataload(4)
            amount := calldataload(36)
        }
        allowance[msg.sender][spender] = amount;
        ++approvals;
    }
}

/// @dev Logs every call it receives, in order, into a shared list, and keeps ERC-20 style
/// allowances for `approve(spender, amount)`.
contract RecordingTarget {
    RecordingTarget public immutable ledger;
    bytes[] public entries;
    mapping(address => mapping(address => uint256)) public allowance;

    constructor(RecordingTarget l) {
        ledger = address(l) == address(0) ? this : l;
    }

    function record(address to, uint256 value, bytes calldata data) external {
        entries.push(abi.encode(to, value, data));
    }

    function count() external view returns (uint256) {
        return entries.length;
    }

    fallback() external payable {
        if (msg.sig == 0x095ea7b3 && msg.data.length >= 0x44) {
            (address spender, uint256 amount) = abi.decode(msg.data[4:], (address, uint256));
            allowance[msg.sender][spender] = amount;
            // The account's own reset after the batch is not one of the batch's calls.
            if (amount == 0) return;
        }
        ledger.record(address(this), msg.value, msg.data);
    }
}
