// SPDX-License-Identifier: MIT
pragma solidity ^0.8.23;

import {ERC7821} from "solady/accounts/ERC7821.sol";
import {DateTimeLib} from "solady/utils/DateTimeLib.sol";
import {SafeTransferLib} from "solady/utils/SafeTransferLib.sol";
import {FixedPointMathLib} from "solady/utils/FixedPointMathLib.sol";
import {MerkleProofLib} from "solady/utils/MerkleProofLib.sol";
import {IPolicyHook} from "./interfaces/IPolicyHook.sol";
import {IthacaAccount} from "./IthacaAccount.sol";

/// @title TransferPolicy
/// @notice A session key's plain sends: ERC-20 `transfer` and native sends to contacts the
/// passkey committed to, or a drop list the passkey approved, sent through one pinned
/// GasliteDrop. Everything counts against one USDC cap per day or month, at per-token rates the
/// passkey signed at grant. The root and drop approvals are keyed by the install epoch; contacts
/// and rates are remembered per root, written only by a proof against it. The root, like drop
/// approvals, is written only from an admin context. Immutable, no owner.
/// @dev Every batch is `[declare(claims), ...sends]` or `[declare(claims), ...drop]`. `preCheck`
/// only reads the batch's shape and leaves the recipients and tokens in transient storage;
/// `declare`, the batch's first call, proves the claims and checks every recipient, rate and
/// per-send cap under the batch's own gas instead of the hook's 150,000 ceiling; `postCheck`
/// counts the cap and refuses a batch whose `declare` did not run.
/// @dev A drop is exact or refused: the amounts sum to the total, the approve is for exactly the
/// total to the pinned GasliteDrop (the ETH form sends the sum as value), the balance drops by
/// exactly the total, and no allowance to GasliteDrop is left after the account's reset.
/// @dev Rates are signed once, at grant, so a grant ends at the key's expiry as installed, which
/// must be set and at most `MAX_GRANT` out. Extending the key later does not extend the grant.
/// @dev No signer sits in this policy's path, so the rule that a user can go without an Onramp
/// signer holds by construction.
/// @dev A token that is both an ERC-20 and an ERC-721 (ERC-404 style) answers like an ERC-20 and
/// is not detected; keeping it out is the passkey's rating. The account's reset after its drop
/// approves its id 0 to GasliteDrop, which stays inert: GasliteDrop pulls only from its caller,
/// and the zero total drop that would pull id 0 is refused by the account.
contract TransferPolicy is IPolicyHook {
    enum Period {
        Day,
        Month
    }

    /// @dev One slot. USDC amounts in base units (6 decimals).
    struct State {
        uint64 cap;
        Period period;
        bool installed;
        uint32 epoch;
        uint40 periodStart;
        uint64 spent;
        /// @dev Largest single send in USDC at the grant's rates; zero means none.
        uint40 maxPerTransfer;
    }

    /// @dev A leaf of the grant's root, `keccak256(bytes.concat(keccak256(abi.encode(addr,
    /// rate))))`. Rate zero makes `addr` a recipient; a non-zero rate makes `addr` a sendable
    /// token (`NATIVE` for the chain's coin) worth `rate` USDC base units per 1e18 base units.
    struct Claim {
        address addr;
        uint128 rate;
        bytes32[] proof;
    }

    /// @dev Per grant: the one address a fee may go to (our relay's fee receiver, zero refuses
    /// every fee) and the key's expiry at grant, after which nothing passes.
    struct Grant {
        address feeReceiver;
        uint40 ends;
    }

    /// @dev One token a batch moves, carried from `preCheck` to `postCheck`.
    struct Entry {
        address token;
        uint256 declared;
        uint256 before;
    }

    error NotConfigured();
    error NotAdmin();
    error BadShape();
    error TokenNotAllowed(address token);
    error RecipientNotAllowed(address recipient);
    error BadClaim(address addr);
    error AlreadyClaimed(address token);
    error OverCap();
    error OverPerTransfer();
    error TooManyTokens();
    error BadTotal();
    error DropNotApproved();
    error AirdropNotPinned();
    error BalanceMismatch(address token);
    error FeeReceiverNotPinned();
    error NotDeclared();
    /// @dev The key has no expiry, or one further out than `MAX_GRANT`.
    error KeyExpiry();
    /// @dev The grant reached the key's expiry it was installed with.
    error GrantEnded();
    /// @dev The token does not answer `allowance` like an ERC-20.
    error NotERC20(address token);
    /// @dev The airdropper still holds an allowance of the token after the account's reset.
    error AllowanceLeft(address token);
    /// @dev `preCheck` called outside the account's hooked batch for the key.
    error NotHooked();
    /// @dev The token's `balanceOf` failed or returned fewer than 32 bytes.
    error BalanceUnread(address token);

    address public constant NATIVE = address(0);
    /// @dev Four entries keep `hookData` at 480 bytes, under the account's 512-byte cap.
    uint256 internal constant _MAX_TOKENS = 4;
    /// @dev The longest a grant may live: rates are signed once, at grant.
    uint256 public constant MAX_GRANT = 30 days;

    bytes4 internal constant _TRANSFER = 0xa9059cbb;
    bytes4 internal constant _APPROVE = 0x095ea7b3;
    bytes4 internal constant _DROP_ERC20 =
        bytes4(keccak256("airdropERC20(address,address[],uint256[],uint256)"));
    bytes4 internal constant _DROP_ETH = bytes4(keccak256("airdropETH(address[],uint256[])"));

    /// @dev Transient layout per account, from `keccak256(account, _BATCH_SEED)`: +0 the key
    /// whose batch is open (cleared by `declare`), +1 the key whose `declare` ran (cleared by
    /// `postCheck`), +2 recipient count, +3 token count, +4.. recipients, +2^32.. token and
    /// largest single send per token.
    uint256 internal constant _BATCH_SEED = uint256(keccak256("TransferPolicy.batch"));
    uint256 internal constant _TOKENS_AT = 1 << 32;

    /// @dev GasliteDrop, pinned by address and by code, so another chain's different code at the
    /// same address is refused.
    address public immutable DROP;
    bytes32 public immutable DROP_CODEHASH;

    mapping(address account => mapping(bytes32 keyHash => State)) public states;
    mapping(address account => mapping(bytes32 keyHash => mapping(uint256 epoch => bytes32))) public
        roots;
    /// @dev Contacts and rates are remembered per root, not per epoch: each was proven against
    /// exactly that root, so it holds again whenever that root is the key's current one, and
    /// nothing remembered under any other root counts.
    mapping(
        address account
            => mapping(bytes32 keyHash => mapping(bytes32 root => mapping(address => bool)))
    ) public recipients;
    mapping(
        address account
            => mapping(bytes32 keyHash => mapping(bytes32 root => mapping(address => uint256)))
    ) public rates;
    /// @dev Uses left of each drop list the passkey approved, by `dropHash`: one per approval,
    /// one spent per drop.
    mapping(
        address account
            => mapping(bytes32 keyHash => mapping(uint256 epoch => mapping(bytes32 => uint256)))
    ) public drops;
    mapping(address account => mapping(bytes32 keyHash => Grant)) public grants;

    /// @dev An airdropper with no code would keep an ETH drop's value, so none is accepted.
    constructor(address drop, bytes32 dropCodehash) {
        if (drop.code.length == 0) revert AirdropNotPinned();
        DROP = drop;
        DROP_CODEHASH = dropCodehash;
    }

    /// @dev `initData` is `abi.encode(Period, uint64 cap, uint40 maxPerTransfer,
    /// address feeReceiver, bytes32 root, bytes32[] dropHashes)`. A zero root proves nothing, so
    /// the key has no contacts and no rates: no send passes, and neither does a drop, which needs
    /// its token's rate. Only a fee to the pinned receiver can move.
    function onInstall(bytes32 keyHash, bytes calldata initData) external {
        _requireAdminContext();
        (
            Period period,
            uint64 cap,
            uint40 maxPerTransfer,
            address receiver,
            bytes32 root,
            bytes32[] memory hashes
        ) = abi.decode(initData, (Period, uint64, uint40, address, bytes32, bytes32[]));
        // The account updates a key's expiry in place, so the expiry is pinned here and checked
        // in `declare` against the clock, not read back from the key.
        uint40 ends = IthacaAccount(payable(msg.sender)).getKey(keyHash).expiry;
        if (ends == 0 || ends > block.timestamp + MAX_GRANT) revert KeyExpiry();
        grants[msg.sender][keyHash] = Grant(receiver, ends);
        uint32 e = states[msg.sender][keyHash].epoch + 1;
        states[msg.sender][keyHash] = State(cap, period, true, e, 0, 0, maxPerTransfer);
        if (root != bytes32(0)) roots[msg.sender][keyHash][e] = root;
        _approve(keyHash, e, hashes);
    }

    /// @dev A later passkey bundle approving more drop lists, without a re-grant that would
    /// start the period count again.
    function approveDrops(bytes32 keyHash, bytes32[] calldata hashes) external {
        _requireAdminContext();
        State memory st = states[msg.sender][keyHash];
        if (!st.installed) revert NotConfigured();
        _approve(keyHash, st.epoch, hashes);
    }

    /// @dev Replaces the key's root of contacts and rates in place, from a passkey bundle, and
    /// keeps everything else: the cap, the period and what it counted, the per-send cap, the fee
    /// receiver, the grant's end, the epoch and every approved drop list. From the next batch
    /// only the new root counts: a contact or rate it lacks is refused even if remembered under
    /// the old one, and a token it rates again carries its new rate. A zero root means what it
    /// means at install: no contacts and no rates.
    function setRoot(bytes32 keyHash, bytes32 root) external {
        _requireAdminContext();
        State memory st = states[msg.sender][keyHash];
        if (!st.installed) revert NotConfigured();
        roots[msg.sender][keyHash][st.epoch] = root;
    }

    /// @dev Bumps the epoch, so the root and every approved drop die, and with the root every
    /// remembered contact and stored rate; clears the grant's fee receiver and end.
    function onUninstall(bytes32 keyHash) external {
        _requireAdminContext();
        State storage st = states[msg.sender][keyHash];
        st.installed = false;
        ++st.epoch;
        delete grants[msg.sender][keyHash];
    }

    /// @dev The amount is bounded by the account's spend entry for the token, not here.
    function checkPay(bytes32 keyHash, address, uint256, address recipient) external view {
        Grant memory g = grants[msg.sender][keyHash];
        if (block.timestamp > g.ends) revert GrantEnded();
        if (g.feeReceiver == address(0) || recipient != g.feeReceiver) {
            revert FeeReceiverNotPinned();
        }
    }

    /// @dev What the passkey approves for a drop: the token (`NATIVE` for the chain's coin) and
    /// the exact recipients and amounts, in order, as 32-byte words.
    function dropHash(address token, address[] memory to, uint256[] memory amounts)
        public
        pure
        returns (bytes32)
    {
        return keccak256(abi.encodePacked(uint256(uint160(token)), to, amounts));
    }

    /// @dev The first call of every batch. Proves each claim against the running key's root and
    /// remembers it, so later batches carry no proof; then checks what `preCheck` left: every
    /// recipient is a contact, every token has a rate, no single send is over the per-send cap.
    function declare(Claim[] calldata claims) external {
        bytes32 keyHash = IthacaAccount(payable(msg.sender)).getContextKeyHash();
        uint256 base = _base();
        // Only inside the batch `preCheck` opened for this key, and once.
        if (keyHash == bytes32(0) || _tload(base) != uint256(keyHash)) revert NotDeclared();
        _tstore(base, 0);
        _tstore(base + 1, uint256(keyHash));

        if (block.timestamp > grants[msg.sender][keyHash].ends) revert GrantEnded();
        State memory st = states[msg.sender][keyHash];
        bytes32 root = roots[msg.sender][keyHash][st.epoch];
        _claim(keyHash, root, claims);

        mapping(address => bool) storage known = recipients[msg.sender][keyHash][root];
        uint256 n = _tload(base + 2);
        for (uint256 i; i < n; ++i) {
            address to = address(uint160(_tload(base + 4 + i)));
            if (!known[to]) revert RecipientNotAllowed(to);
        }
        mapping(address => uint256) storage r = rates[msg.sender][keyHash][root];
        uint256 m = _tload(base + 3);
        for (uint256 j; j < m; ++j) {
            address token = address(uint160(_tload(base + _TOKENS_AT + 2 * j)));
            uint256 rate = r[token];
            if (rate == 0) revert TokenNotAllowed(token);
            uint256 largest = _tload(base + _TOKENS_AT + 2 * j + 1);
            if (st.maxPerTransfer != 0 && _value(largest, rate) > st.maxPerTransfer) {
                revert OverPerTransfer();
            }
        }
    }

    /// @dev Reads the batch's shape only, under the account's 150,000 gas, about 2.6k per USDC
    /// send. Clients keep a batch to 45 sends and a drop to 200 rows: 48 sends and about 211 rows
    /// were measured for USDC behind its proxy, the dearest token to read.
    function preCheck(bytes32 keyHash, address, uint256, ERC7821.Call[] calldata calls)
        external
        returns (bytes memory)
    {
        _requireHooked(keyHash);
        State memory st = states[msg.sender][keyHash];
        if (!st.installed) revert NotConfigured();
        if (calls.length < 2) revert BadShape();
        ERC7821.Call calldata first = calls[0];
        if (first.to != address(this) || first.value != 0) revert BadShape();
        if (bytes4(first.data) != this.declare.selector) revert BadShape();

        uint256 base = _base();
        _tstore(base, uint256(keyHash));
        _tstore(base + 1, 0);

        bool isDrop = calls[calls.length - 1].to == DROP;
        Entry[] memory entries = isDrop ? _preDrop(keyHash, st, calls, base) : _preSend(calls, base);
        return abi.encode(entries, isDrop);
    }

    /// @dev Counts what left the account against the cap, after the account's approval reset.
    function postCheck(bytes32 keyHash, bytes calldata hookData) external {
        uint256 base = _base();
        if (_tload(base + 1) != uint256(keyHash)) revert NotDeclared();
        _tstore(base + 1, 0);

        (Entry[] memory entries, bool exact) = abi.decode(hookData, (Entry[], bool));
        State storage st = states[msg.sender][keyHash];
        // The root cannot change inside the key's own batch: `setRoot` needs an admin context.
        mapping(address => uint256) storage r =
            rates[msg.sender][keyHash][roots[msg.sender][keyHash][st.epoch]];
        uint256 usdc;
        for (uint256 j; j < entries.length; ++j) {
            Entry memory en = entries[j];
            uint256 afterBal = _balance(en.token);
            uint256 left = en.before > afterBal ? en.before - afterBal : 0;
            // The pinned drop must take exactly its total, or a leftover stays behind for anyone.
            if (exact && left != en.declared) revert BalanceMismatch(en.token);
            // Runs after the account's approval reset, so it checks the reset's result: a token
            // that ignores a zero approve, or an ERC-721 where the reset approves id 0.
            if (exact && en.token != NATIVE) {
                (bool ok, uint256 still) = _dropAllowance(en.token);
                if (!ok) revert NotERC20(en.token);
                if (still != 0) revert AllowanceLeft(en.token);
            }
            // A fee-on-transfer or rebasing token counts the larger of what was asked and what
            // left the account.
            usdc += _value(FixedPointMathLib.max(en.declared, left), r[en.token]);
        }
        _count(st, usdc);
    }

    /// @dev USDC base units counted in the current or last period.
    function spentOf(address account, bytes32 keyHash) external view returns (uint256) {
        return states[account][keyHash].spent;
    }

    /// @dev Start of the UTC day or calendar month holding `timestamp`.
    function periodStart(Period period, uint256 timestamp) public pure returns (uint256) {
        if (period == Period.Day) return timestamp - (timestamp % 1 days);
        (uint256 year, uint256 month,) = DateTimeLib.timestampToDate(timestamp);
        return DateTimeLib.dateToTimestamp(year, month, 1);
    }

    function _claim(bytes32 keyHash, bytes32 root, Claim[] calldata claims) internal {
        for (uint256 i; i < claims.length; ++i) {
            Claim calldata c = claims[i];
            bytes32 leaf = keccak256(bytes.concat(keccak256(abi.encode(c.addr, c.rate))));
            if (!MerkleProofLib.verifyCalldata(c.proof, root, leaf)) revert BadClaim(c.addr);
            if (c.rate == 0) {
                recipients[msg.sender][keyHash][root][c.addr] = true;
                continue;
            }
            // The same leaf again changes nothing, so it passes; another rate for a token
            // already rated would let the agent pick the cheaper one.
            uint256 stored = rates[msg.sender][keyHash][root][c.addr];
            if (stored == c.rate) continue;
            if (stored != 0) revert AlreadyClaimed(c.addr);
            // An ERC-721 without ERC-165 would pass `transfer` and `approve` shapes; one that
            // does not answer `allowance` never gets a rate.
            if (c.addr != NATIVE) {
                (bool ok,) = _dropAllowance(c.addr);
                if (!ok) revert NotERC20(c.addr);
            }
            rates[msg.sender][keyHash][root][c.addr] = c.rate;
        }
    }

    /// @dev Plain sends after the `declare`: each call is `token.transfer(to, amount)` or a
    /// native send with no data. Leaves recipients and per-token largest sends for `declare`.
    function _preSend(ERC7821.Call[] calldata calls, uint256 base)
        internal
        returns (Entry[] memory entries)
    {
        entries = new Entry[](_MAX_TOKENS);
        uint256[] memory largest = new uint256[](_MAX_TOKENS);
        uint256 n;
        for (uint256 i = 1; i < calls.length; ++i) {
            (address token, address to, uint256 amount) = _parseSend(calls[i]);
            _tstore(base + 3 + i, uint160(to));
            uint256 j;
            while (j < n && entries[j].token != token) ++j;
            if (j == n) {
                if (n == _MAX_TOKENS) revert TooManyTokens();
                entries[n++].token = token;
            }
            entries[j].declared += amount;
            largest[j] = FixedPointMathLib.max(largest[j], amount);
        }
        _tstore(base + 2, calls.length - 1);
        _tstore(base + 3, n);
        assembly ("memory-safe") {
            mstore(entries, n)
        }
        for (uint256 j; j < n; ++j) {
            _tstore(base + _TOKENS_AT + 2 * j, uint160(entries[j].token));
            _tstore(base + _TOKENS_AT + 2 * j + 1, largest[j]);
            entries[j].before = _balance(entries[j].token);
        }
    }

    /// @dev Exactly `token.transfer(to, amount)` or a native send with no data: no approve,
    /// transferFrom, NFT call or call with data to a recipient.
    function _parseSend(ERC7821.Call calldata c)
        internal
        pure
        returns (address token, address to, uint256 amount)
    {
        if (c.data.length == 0) {
            if (c.value == 0) revert BadShape();
            return (NATIVE, c.to, c.value);
        }
        if (c.value != 0 || c.data.length != 68 || bytes4(c.data) != _TRANSFER) revert BadShape();
        (to, amount) = abi.decode(c.data[4:], (address, uint256));
        token = c.to;
    }

    /// @dev `[declare, token.approve(DROP, total), DROP.airdropERC20(token, to, amounts,
    /// total)]`, or `[declare, DROP.airdropETH{value: total}(to, amounts)]`, for a list the
    /// passkey approved and that has a use left. Recipients are not checked one by one: the
    /// passkey approved the list itself.
    function _preDrop(bytes32 keyHash, State memory st, ERC7821.Call[] calldata calls, uint256 base)
        internal
        returns (Entry[] memory entries)
    {
        if (DROP.codehash != DROP_CODEHASH) revert AirdropNotPinned();
        (address token, bytes calldata to, bytes calldata amounts, uint256 total) =
            _decodeDrop(calls);
        (uint256 sum, uint256 largest) = _sum(amounts);
        // GasliteDrop checks neither, and what it does not send stays for the next caller.
        if (sum != total) revert BadTotal();
        _useDrop(
            keyHash, st.epoch, keccak256(abi.encodePacked(uint256(uint160(token)), to, amounts))
        );

        _tstore(base + 2, 0);
        _tstore(base + 3, 1);
        _tstore(base + _TOKENS_AT, uint160(token));
        _tstore(base + _TOKENS_AT + 1, largest);
        entries = new Entry[](1);
        entries[0] = Entry(token, total, _balance(token));
    }

    function _useDrop(bytes32 keyHash, uint256 epoch, bytes32 h) internal {
        mapping(bytes32 => uint256) storage left = drops[msg.sender][keyHash][epoch];
        if (left[h] == 0) revert DropNotApproved();
        --left[h];
    }

    /// @dev Reads the lists in place: `abi.decode` copies them to memory at about 700 gas a
    /// recipient, which put 200 recipients over the hook's gas ceiling.
    function _decodeDrop(ERC7821.Call[] calldata calls)
        internal
        view
        returns (address token, bytes calldata to, bytes calldata amounts, uint256 total)
    {
        ERC7821.Call calldata last = calls[calls.length - 1];
        if (last.data.length < 4) revert BadShape();
        bytes calldata args = last.data[4:];
        if (bytes4(last.data) == _DROP_ETH) {
            if (calls.length != 2) revert BadShape();
            to = _array(args, 0);
            amounts = _array(args, 32);
            total = last.value;
        } else {
            if (calls.length != 3 || last.value != 0 || bytes4(last.data) != _DROP_ERC20) {
                revert BadShape();
            }
            token = abi.decode(args[:32], (address));
            to = _array(args, 32);
            amounts = _array(args, 64);
            total = uint256(bytes32(args[96:128]));
            ERC7821.Call calldata a = calls[1];
            if (a.to != token || a.value != 0 || a.data.length != 68 || bytes4(a.data) != _APPROVE)
            {
                revert BadShape();
            }
            (address spender, uint256 approved) = abi.decode(a.data[4:], (address, uint256));
            if (spender != DROP || approved != total) revert BadShape();
        }
        // GasliteDrop runs its loop once before checking the end, so an empty list misbehaves.
        if (to.length == 0 || to.length != amounts.length) revert BadShape();
    }

    /// @dev The words of the ABI array whose offset sits at `head` in `args`, found the way
    /// Solidity's calldata decoder finds them; every slice is bounds-checked.
    function _array(bytes calldata args, uint256 head) internal pure returns (bytes calldata) {
        uint256 start = uint256(bytes32(args[head:head + 32])) + 32;
        uint256 n = uint256(bytes32(args[start - 32:start]));
        return args[start:start + n * 32];
    }

    function _sum(bytes calldata words) internal pure returns (uint256 sum, uint256 largest) {
        for (uint256 k; k < words.length; k += 32) {
            uint256 a = uint256(bytes32(words[k:k + 32]));
            sum += a;
            if (a > largest) largest = a;
        }
    }

    /// @dev USDC base units for `amount` at `rate`, rounded up so dust never counts as nothing.
    function _value(uint256 amount, uint256 rate) internal pure returns (uint256) {
        return FixedPointMathLib.fullMulDivUp(amount, rate, 1e18);
    }

    /// @dev `token.allowance(account, DROP)`; `ok` only if the call returns exactly 32 bytes.
    function _dropAllowance(address token) internal view returns (bool ok, uint256 amount) {
        bytes memory r;
        (ok, r) = token.staticcall(abi.encodeWithSelector(0xdd62ed3e, msg.sender, DROP));
        ok = ok && r.length == 32;
        if (ok) amount = abi.decode(r, (uint256));
    }

    /// @dev Refused when a token's `balanceOf` fails or returns short, so a broken or starved
    /// read never counts as zero.
    function _balance(address token) internal view returns (uint256 amount) {
        if (token == NATIVE) return msg.sender.balance;
        bool ok;
        (ok, amount) = SafeTransferLib.checkBalanceOf(token, msg.sender);
        if (!ok) revert BalanceUnread(token);
    }

    function _approve(bytes32 keyHash, uint256 epoch, bytes32[] memory hashes) internal {
        for (uint256 k; k < hashes.length; ++k) {
            ++drops[msg.sender][keyHash][epoch][hashes[k]];
        }
    }

    /// @dev The account must be running `keyHash`'s own batch with this policy as its hook, so a
    /// direct call from another key, the EOA, or the same key after a revoke or a replacement
    /// cannot use up an approved drop. The key's own batch cannot call `preCheck`: it fixes the
    /// batch's shape.
    function _requireHooked(bytes32 keyHash) internal view {
        IthacaAccount a = IthacaAccount(payable(msg.sender));
        if (a.getContextKeyHash() != keyHash || a.policyOf(keyHash) != address(this)) {
            revert NotHooked();
        }
    }

    /// @dev The EOA's own key (zero) or a super admin key must be the one running the batch.
    function _requireAdminContext() internal view {
        bytes32 k = IthacaAccount(payable(msg.sender)).getContextKeyHash();
        if (k == bytes32(0)) return;
        if (!IthacaAccount(payable(msg.sender)).getKey(k).isSuperAdmin) revert NotAdmin();
    }

    function _count(State storage st, uint256 usdc) internal {
        uint256 start = periodStart(st.period, block.timestamp);
        uint256 total = (st.periodStart < start ? 0 : st.spent) + usdc;
        if (total > st.cap) revert OverCap();
        // Both fit: start is a timestamp, and total is at most the 64-bit cap.
        st.periodStart = uint40(start);
        st.spent = uint64(total);
    }

    function _base() internal view returns (uint256) {
        return uint256(keccak256(abi.encode(msg.sender, _BATCH_SEED)));
    }

    function _tstore(uint256 slot, uint256 v) internal {
        assembly ("memory-safe") {
            tstore(slot, v)
        }
    }

    function _tload(uint256 slot) internal view returns (uint256 v) {
        assembly ("memory-safe") {
            v := tload(slot)
        }
    }
}
