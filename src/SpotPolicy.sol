// SPDX-License-Identifier: MIT
pragma solidity ^0.8.23;

import {ERC7821} from "solady/accounts/ERC7821.sol";
import {ECDSA} from "solady/utils/ECDSA.sol";
import {DateTimeLib} from "solady/utils/DateTimeLib.sol";
import {SafeTransferLib} from "solady/utils/SafeTransferLib.sol";
import {SafeCastLib} from "solady/utils/SafeCastLib.sol";
import {FixedPointMathLib} from "solady/utils/FixedPointMathLib.sol";
import {LibBytes} from "solady/utils/LibBytes.sol";
import {MerkleProofLib} from "solady/utils/MerkleProofLib.sol";
import {IPolicyHook} from "./interfaces/IPolicyHook.sol";
import {IthacaAccount} from "./IthacaAccount.sol";

/// @title SpotPolicy
/// @notice A session key's swaps: one token in, one out, USDC on exactly one side, through one
/// pinned router, at no worse than an attested minimum out, inside a USDC limit per day or month.
/// A buy counts the USDC it pays; a sell counts only its loss against the book cost, and the
/// book cost of what it sells counts toward a per-period sell cap of `limit * sellMultiple`.
/// USDC, the router and the attester are fixed per deployment. Each (account, key) has one packed
/// slot; list rows are keyed by the install epoch, so a re-grant starts from empty rows. Rows are
/// written only by `onInstall`, which needs an admin key in the account's context.
/// Immutable, no owner.
/// @dev A token that is both an ERC-20 and an ERC-721 (ERC-404 style) answers like an ERC-20 and
/// is not detected here; keeping it out is a listing matter (the blacklist and the attester).
/// A token that refuses a non-zero approve over a non-zero allowance (USDT's rule) cannot be sold
/// while the user holds a standing allowance to the router from outside the grant: the batch has
/// one approve and a hooked key's zero approve is refused. The user clears it with a root call.
/// A token that refuses `approve(spender, 0)` buys but never sells: the account's reset reverts.
/// The period limit measures the token sold and USDC only; any other token is outside it. The
/// route's calldata is not decoded, so what protects other tokens is the attester plus the
/// account holding no standing allowance the router, or a contract a route can make pull for
/// the account, can spend.
/// A sell's loss is measured at book cost: with the attester and the agent key both hostile, a
/// holding worth more than its book cost sells at cost and counts no loss. The sell cap bounds
/// that: the worst case per period is the limit plus the gain above book cost on at most
/// `limit * sellMultiple` of cost basis. The cap binds an honest agent too: it sells at most that
/// much cost basis per period, so a larger book takes more than one period to exit.
contract SpotPolicy is IPolicyHook {
    enum Period {
        Day,
        Month
    }

    /// @dev One slot. The limit and what it counts fit 48 bits (2.8e8 USDC at 6 decimals); `sold`
    /// fits 56, as it never passes 255 times the limit.
    struct State {
        uint48 limit;
        Period period;
        /// @dev True: only listed tokens. False: any token except listed ones (a blacklist).
        bool listIsAllow;
        bool installed;
        /// @dev Signed into every attestation and only ever grows, so a quote dies with the
        /// install it was signed for.
        uint32 epoch;
        uint40 periodStart;
        uint48 spent;
        /// @dev The sell cap is `limit * sellMultiple` of book cost per period; 1 to 255.
        uint8 sellMultiple;
        /// @dev Book cost of the units sold in the period of the last swap.
        uint56 sold;
    }

    /// @dev A holding the user hands the agent at grant, signed by the passkey with the grant.
    /// The grant commits to them as a Merkle root over
    /// `keccak256(bytes.concat(keccak256(abi.encode(token, units, cost))))`, sorted pairs.
    struct Holding {
        address token;
        uint128 units;
        uint64 cost;
    }

    /// @dev One slot per token. `units` and `cost` are the book: what the agent may sell and
    /// what it cost in USDC. `seen` keeps the slot non-zero once a row has held units, so a
    /// later write is never a fresh one. `claimed` is set once the handed-over leaf for the
    /// token entered the row, apart from `seen` so a buy before the claim does not block it.
    struct Row {
        bool listed;
        bool seen;
        bool claimed;
        uint128 units;
        uint64 cost;
    }

    struct Swap {
        address tokenIn;
        uint256 amountIn;
        address tokenOut;
        uint256 minOut;
        uint256 expiry;
        uint256 quoteId;
        bytes signature;
        /// @dev `abi.encode(uint128 units, uint64 cost, bytes32[] proof)` for the token in, on
        /// the first sell of a handed-over token; empty otherwise.
        bytes claim;
    }

    error NotConfigured();
    error NotAdmin();
    error BadShape();
    error TokenNotAllowed(address token);
    error NotOneSideUsdc();
    error BadAttestation();
    error AttestationExpired();
    /// @dev The quote's id was used already under this install.
    error QuoteUsed();
    /// @dev The attestation's expiry is more than `MAX_QUOTE_LIFE` past the block.
    error QuoteTooLong();
    error SpentTooMuch();
    error BelowMinOut();
    error OverLimit();
    /// @dev The sells of the period would move more than `limit * sellMultiple` of book cost.
    error OverSellCap();
    /// @dev A grant with a sell multiple of zero could never sell.
    error ZeroSellMultiple();
    /// @dev The limit does not fit the 48 bits it is kept in.
    error LimitTooLarge();
    error FeeReceiverNotPinned();
    error PolicyRevoked();
    error NotInBook(address token);
    error BadBookRow(address token);
    error BadClaim(address token);
    error AlreadyClaimed(address token);
    error NotRevoker();
    /// @dev The token does not answer `allowance` like an ERC-20.
    error NotERC20(address token);
    /// @dev The router still holds an allowance of the token sold after the account's reset.
    error AllowanceLeft(address token);
    /// @dev A hook called outside the account's hooked batch for the key.
    error NotHooked();
    /// @dev The token's `balanceOf` failed or returned fewer than 32 bytes.
    error BalanceUnread(address token);

    /// @dev Emitted when the revoker stops this deployment.
    event Revoked();

    bytes4 internal constant _APPROVE = 0x095ea7b3;
    bytes4 internal constant _EXEC =
        bytes4(keccak256("exec(address,address,uint256,address,bytes)"));

    bytes4 internal constant _ERC721_INTERFACE = 0x80ac58cd;

    /// @dev The longest a quote may live, so a leaked or hoarded one cannot wait for its moment.
    uint256 public constant MAX_QUOTE_LIFE = 10 minutes;

    /// @dev Transient marker from `preCheck` to `postCheck`, per account and key.
    uint256 internal constant _HOOK_SEED = uint256(keccak256("SpotPolicy.hook"));

    address public immutable USDC;
    address public immutable ROUTER;
    address public immutable ATTESTER;
    /// @dev A cold key whose only power is to stop this deployment for good.
    address public immutable REVOKER;

    bool public revoked;

    mapping(address account => mapping(bytes32 keyHash => State)) public states;
    mapping(
        address account
            => mapping(bytes32 keyHash => mapping(uint256 epoch => mapping(address token => Row)))
    ) public rows;
    /// @dev The grant's commitment to the holdings handed to the agent; zero hands over none.
    mapping(address account => mapping(bytes32 keyHash => mapping(uint256 epoch => bytes32))) public
        roots;
    /// @dev Quote ids used per install, 256 to a word, so ids a server hands out in order share
    /// slots.
    mapping(
        address account
            => mapping(
            bytes32 keyHash => mapping(uint256 epoch => mapping(uint256 word => uint256))
        )
    ) public usedQuotes;
    /// @dev The one address a fee may go to (our relay's fee receiver); zero refuses every fee.
    mapping(address account => mapping(bytes32 keyHash => address)) public feeReceiver;

    constructor(address usdc, address router, address attester, address revoker) {
        USDC = usdc;
        ROUTER = router;
        ATTESTER = attester;
        REVOKER = revoker;
    }

    /// @dev One way: no function clears the flag. A leaked attester is stopped here; a
    /// replacement is a new deployment the passkey opts into.
    function revoke() external {
        if (msg.sender != REVOKER) revert NotRevoker();
        revoked = true;
        emit Revoked();
    }

    /// @dev `initData` is `abi.encode(Period, uint64 limit, bool listIsAllow,
    /// address feeReceiver, address[] listed, bytes32 holdingsRoot, uint8 sellMultiple)`. The root
    /// commits to what the agent may sell of the user's holdings (all, some or none, the user's
    /// choice); each leaf enters the book on the first sell of its token. The limit must fit 48
    /// bits and the multiple be at least 1.
    function onInstall(bytes32 keyHash, bytes calldata initData) external {
        if (revoked) revert PolicyRevoked();
        _requireAdminContext();
        (
            Period period,
            uint64 limit,
            bool listIsAllow,
            address receiver,
            address[] memory tokens,
            bytes32 root,
            uint8 sellMultiple
        ) = abi.decode(initData, (Period, uint64, bool, address, address[], bytes32, uint8));
        if (limit > type(uint48).max) revert LimitTooLarge();
        if (sellMultiple == 0) revert ZeroSellMultiple();
        feeReceiver[msg.sender][keyHash] = receiver;
        State storage st = states[msg.sender][keyHash];
        uint32 e = st.epoch + 1;
        states[msg.sender][keyHash] =
            State(SafeCastLib.toUint48(limit), period, listIsAllow, true, e, 0, 0, sellMultiple, 0);
        mapping(address => Row) storage r = rows[msg.sender][keyHash][e];
        for (uint256 i; i < tokens.length; ++i) {
            r[tokens[i]].listed = true;
        }
        if (root != bytes32(0)) roots[msg.sender][keyHash][e] = root;
    }

    /// @dev Returns what the agent of `keyHash` may sell of `token` and what it cost in USDC,
    /// under the current grant. A handed-over holding counts once its leaf is claimed.
    function bookOf(address account, bytes32 keyHash, address token)
        external
        view
        returns (uint128 units, uint64 cost)
    {
        Row memory r = rows[account][keyHash][states[account][keyHash].epoch][token];
        return (r.units, r.cost);
    }

    /// @dev The amount is bounded by the account's spend entry for the token, not here.
    function checkPay(bytes32 keyHash, address, uint256, address recipient) external view {
        // A revoked deployment's refused batches must not keep paying fees either.
        if (revoked) revert PolicyRevoked();
        address pinned = feeReceiver[msg.sender][keyHash];
        if (pinned == address(0) || recipient != pinned) revert FeeReceiverNotPinned();
    }

    /// @dev Called by the account when the policy is removed or replaced. Ends the grant: the
    /// next install starts from empty rows and a new root.
    function onUninstall(bytes32 keyHash) external {
        _requireAdminContext();
        State storage st = states[msg.sender][keyHash];
        st.installed = false;
        ++st.epoch;
    }

    /// @dev Returns the USDC counted against the limit in the period of the last swap.
    function spentOf(address account, bytes32 keyHash) external view returns (uint256) {
        return states[account][keyHash].spent;
    }

    /// @dev Whether `quoteId` was used under the key's current install.
    function quoteUsed(address account, bytes32 keyHash, uint256 quoteId)
        external
        view
        returns (bool)
    {
        uint256 bits = usedQuotes[account][keyHash][states[account][keyHash].epoch][quoteId >> 8];
        return bits >> (quoteId & 0xff) & 1 == 1;
    }

    /// @dev The first call of every batch. It does nothing when run; `preCheck` reads its
    /// arguments as the batch's declaration (token out, minimum out, expiry, quote id,
    /// attestation). The token in and the amount are the approve call's own target and amount.
    function declare(address, uint256, uint256, uint256, bytes calldata) external pure {}

    /// @dev Returns the digest the attester signs, as an Ethereum signed message, for one swap.
    /// `route` is `keccak256` of the router call's data (the batch's third call), so the
    /// attestation holds only for the exact route the attester quoted: tokens owed to the
    /// account and paid in by another route cannot pass as the swap's output. `epoch` is the
    /// key's install (`states(account, keyHash).epoch`); `quoteId` is any id not used under it.
    function attestationDigest(
        address account,
        bytes32 keyHash,
        address tokenIn,
        uint256 amountIn,
        address tokenOut,
        uint256 minOut,
        uint256 expiry,
        uint256 epoch,
        uint256 quoteId,
        bytes32 route
    ) public view returns (bytes32) {
        return keccak256(
            abi.encode(
                block.chainid,
                address(this),
                account,
                keyHash,
                tokenIn,
                amountIn,
                tokenOut,
                minOut,
                expiry,
                epoch,
                quoteId,
                route
            )
        );
    }

    /// @dev Refuses any batch but `declare`, `approve(ROUTER, amountIn)` and `ROUTER.exec`
    /// over the same token and amount, with USDC on one side, a token the grant allows and a
    /// valid attestation. Claims a handed-over leaf if one rides on the attestation. Returns the
    /// swap and both balances for `postCheck`.
    function preCheck(bytes32 keyHash, address, uint256, ERC7821.Call[] calldata calls)
        external
        returns (bytes memory)
    {
        if (revoked) revert PolicyRevoked();
        _requireHooked(keyHash);
        State memory st = states[msg.sender][keyHash];
        if (!st.installed) revert NotConfigured();
        if (calls.length != 3) revert BadShape();

        Swap memory s = _declared(calls[0]);
        (s.tokenIn, s.amountIn) = _approved(calls[1]);
        _checkExec(calls[2], s);
        _checkTokens(keyHash, st, s);
        _checkAttestation(keyHash, st.epoch, s, keccak256(calls[2].data));
        _useQuote(keyHash, st.epoch, s.quoteId);
        if (s.claim.length != 0) _claim(keyHash, st.epoch, s);
        _tstore(_hookSlot(keyHash), 1);

        return abi.encode(
            s.tokenIn,
            s.amountIn,
            s.tokenOut,
            s.minOut,
            _balanceOf(s.tokenIn),
            _balanceOf(s.tokenOut)
        );
    }

    /// @dev Measures the swap on the account's balances: at most `amountIn` paid, at least
    /// `minOut` received by the account itself. Moves the book and counts the limit.
    function postCheck(bytes32 keyHash, bytes calldata context) external {
        // Only after this key's `preCheck` in the same batch, so no other caller forges a context.
        uint256 slot = _hookSlot(keyHash);
        if (_tload(slot) == 0) revert NotHooked();
        _tstore(slot, 0);
        (
            address tokenIn,
            uint256 amountIn,
            address tokenOut,
            uint256 minOut,
            uint256 inBefore,
            uint256 outBefore
        ) = abi.decode(context, (address, uint256, address, uint256, uint256, uint256));

        uint256 inAfter = _balanceOf(tokenIn);
        uint256 outAfter = _balanceOf(tokenOut);
        uint256 paid = inBefore > inAfter ? inBefore - inAfter : 0;
        if (paid > amountIn) revert SpentTooMuch();
        // The destination lock: the account itself must hold the output.
        if (outAfter < outBefore + minOut) revert BelowMinOut();

        if (tokenIn == USDC) {
            _settle(keyHash, tokenOut, true, outAfter - outBefore, paid);
            return;
        }
        // Runs after the account's approval reset, so it checks the reset's result: on an
        // ERC-721 that reset approves token id 0 to the router.
        (bool ok, uint256 left) = _routerAllowance(tokenIn);
        if (!ok) revert NotERC20(tokenIn);
        if (left != 0) revert AllowanceLeft(tokenIn);
        _settle(keyHash, tokenIn, false, paid, outAfter - outBefore);
    }

    function _settle(bytes32 keyHash, address token, bool isBuy, uint256 units, uint256 usdc)
        internal
    {
        State storage st = states[msg.sender][keyHash];
        (uint256 counted, uint256 share) =
            _moveBook(rows[msg.sender][keyHash][st.epoch], token, isBuy, units, usdc);
        _count(st, counted, share);
    }

    /// @dev Moves the token's row by measured amounts and returns what the limit counts and the
    /// book cost share sold. The limit counts the USDC paid on a buy; on a sell only its loss,
    /// the book cost of the units sold less the USDC received, floored at zero. So a dumped
    /// price counts what the units cost, while a flat or profitable sell counts nothing and a key
    /// that bought to its limit can still exit. The share counts toward the sell cap whatever
    /// the price, so a sell at cost of units worth more still moves only a slice per period. A
    /// sell that measures zero units moved nothing out of the account's token in, so it counts
    /// nothing toward either.
    function _moveBook(
        mapping(address => Row) storage book,
        address token,
        bool isBuy,
        uint256 units,
        uint256 usdc
    ) internal returns (uint256 counted, uint256 share) {
        Row memory r = book[token];
        if (isBuy) {
            book[token] = Row(
                r.listed,
                true,
                r.claimed,
                SafeCastLib.toUint128(r.units + units),
                SafeCastLib.toUint64(r.cost + usdc)
            );
            return (usdc, 0);
        }
        if (units > r.units) revert NotInBook(token);
        if (units == 0) return (0, 0);
        // Rounded up, so dust sells never count less than one sell of their sum.
        share = FixedPointMathLib.fullMulDivUp(r.cost, units, r.units);
        book[token] = Row(
            r.listed,
            true,
            r.claimed,
            SafeCastLib.toUint128(r.units - units),
            SafeCastLib.toUint64(r.cost - share)
        );
        counted = share > usdc ? share - usdc : 0;
    }

    /// @dev Returns the start of the day (UTC) or calendar month holding `timestamp`.
    function periodStart(Period period, uint256 timestamp) public pure returns (uint256) {
        if (period == Period.Day) return timestamp - (timestamp % 1 days);
        (uint256 year, uint256 month,) = DateTimeLib.timestampToDate(timestamp);
        return DateTimeLib.dateToTimestamp(year, month, 1);
    }

    function _declared(ERC7821.Call calldata c) internal view returns (Swap memory s) {
        if (c.to != address(this) || c.value != 0 || bytes4(c.data) != this.declare.selector) {
            revert BadShape();
        }
        (s.tokenOut, s.minOut, s.expiry, s.quoteId, s.signature) =
            abi.decode(c.data[4:], (address, uint256, uint256, uint256, bytes));
        // A claim rides after the 65-byte attestation, so a swap without one pays no bytes.
        if (s.signature.length > 65) {
            s.claim = LibBytes.slice(s.signature, 65);
            s.signature = LibBytes.truncate(s.signature, 65);
        }
    }

    /// @dev Moves a handed-over leaf into the token's row, once. It adds to what a buy may
    /// already have put there, so bought and handed-over units both count, never twice.
    function _claim(bytes32 keyHash, uint32 epoch, Swap memory s) internal {
        (uint128 units, uint64 cost, bytes32[] memory proof) =
            abi.decode(s.claim, (uint128, uint64, bytes32[]));
        address token = s.tokenIn;
        // Units at no cost would sell uncounted; USDC is the unit of account, not a holding.
        if (token == USDC || (units != 0 && cost == 0)) revert BadBookRow(token);
        Row memory r = rows[msg.sender][keyHash][epoch][token];
        if (r.claimed) revert AlreadyClaimed(token);
        bytes32 leaf = keccak256(bytes.concat(keccak256(abi.encode(token, units, cost))));
        // The root is per account, key and epoch, so another grant's leaf never verifies here.
        if (!MerkleProofLib.verify(proof, roots[msg.sender][keyHash][epoch], leaf)) {
            revert BadClaim(token);
        }
        rows[msg.sender][keyHash][epoch][token] = Row(
            r.listed,
            true,
            true,
            SafeCastLib.toUint128(uint256(r.units) + units),
            SafeCastLib.toUint64(uint256(r.cost) + cost)
        );
    }

    /// @dev `approve(router, amount)`: its target is the token in, its amount the amount in.
    function _approved(ERC7821.Call calldata c)
        internal
        view
        returns (address token, uint256 amount)
    {
        if (c.value != 0 || bytes4(c.data) != _APPROVE) revert BadShape();
        address spender;
        (spender, amount) = abi.decode(c.data[4:], (address, uint256));
        if (spender != ROUTER) revert BadShape();
        token = c.to;
    }

    /// @dev The pinned router's `exec`, pulling `amountIn` of the token in and nothing else.
    function _checkExec(ERC7821.Call calldata c, Swap memory s) internal view {
        if (c.to != ROUTER || c.value != 0 || bytes4(c.data) != _EXEC) revert BadShape();
        (, address token, uint256 amount,,) =
            abi.decode(c.data[4:], (address, address, uint256, address, bytes));
        if (token != s.tokenIn || amount != s.amountIn) revert BadShape();
    }

    function _checkTokens(bytes32 keyHash, State memory st, Swap memory s) internal view {
        if ((s.tokenIn == USDC) == (s.tokenOut == USDC)) revert NotOneSideUsdc();
        address other = s.tokenIn == USDC ? s.tokenOut : s.tokenIn;
        if (rows[msg.sender][keyHash][st.epoch][other].listed != st.listIsAllow) {
            revert TokenNotAllowed(other);
        }
        // An ERC-721 shares `approve` and `transferFrom` with ERC-20, so it fits the swap shape.
        if (_isERC721(other)) revert TokenNotAllowed(other);
        // A buy must not put an ERC-721 without ERC-165 in the book. Probed here, where the
        // ERC-165 call above has already warmed the token.
        if (s.tokenIn == USDC) {
            (bool ok,) = _routerAllowance(other);
            if (!ok) revert NotERC20(other);
        }
    }

    /// @dev `token.balanceOf(account)`, refused when the call fails or returns short, so a broken
    /// or starved read never counts as zero.
    function _balanceOf(address token) internal view returns (uint256 amount) {
        bool ok;
        (ok, amount) = SafeTransferLib.checkBalanceOf(token, msg.sender);
        if (!ok) revert BalanceUnread(token);
    }

    /// @dev `token.allowance(account, ROUTER)`; `ok` only if the call returns exactly 32 bytes.
    function _routerAllowance(address token) internal view returns (bool ok, uint256 amount) {
        bytes memory r;
        (ok, r) = token.staticcall(abi.encodeWithSelector(0xdd62ed3e, msg.sender, ROUTER));
        ok = ok && r.length == 32;
        if (ok) amount = abi.decode(r, (uint256));
    }

    /// @dev ERC-165 probe for ERC-721 with 30,000 gas. A probe the caller's gas starved (it got
    /// less than that, so at most 1/64 of it is left after) refuses instead of answering no. A
    /// token whose probe reverts with the full 30,000, as an ERC-20 without ERC-165 does, is
    /// not an ERC-721.
    function _isERC721(address token) internal view returns (bool) {
        (bool ok, bytes memory r) =
            token.staticcall{gas: 30_000}(abi.encodeWithSelector(0x01ffc9a7, _ERC721_INTERFACE));
        if (!ok && gasleft() * 63 <= 30_000) revert TokenNotAllowed(token);
        return ok && r.length >= 32 && abi.decode(r, (uint256)) == 1;
    }

    /// @dev The account must be running `keyHash`'s own batch with this policy as its hook. Another
    /// key's batch, the EOA's, or the same key after a revoke or a replacement is refused. The
    /// key's own batch cannot call this policy directly: `preCheck` fixes its shape.
    function _requireHooked(bytes32 keyHash) internal view {
        IthacaAccount a = IthacaAccount(payable(msg.sender));
        if (a.getContextKeyHash() != keyHash || a.policyOf(keyHash) != address(this)) {
            revert NotHooked();
        }
    }

    function _hookSlot(bytes32 keyHash) internal view returns (uint256) {
        return uint256(keccak256(abi.encode(msg.sender, keyHash, _HOOK_SEED)));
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

    /// @dev The EOA's own key (zero) or a super admin key must be the one running the batch.
    function _requireAdminContext() internal view {
        bytes32 k = IthacaAccount(payable(msg.sender)).getContextKeyHash();
        if (k == bytes32(0)) return;
        if (!IthacaAccount(payable(msg.sender)).getKey(k).isSuperAdmin) revert NotAdmin();
    }

    function _useQuote(bytes32 keyHash, uint256 epoch, uint256 quoteId) internal {
        mapping(uint256 => uint256) storage used = usedQuotes[msg.sender][keyHash][epoch];
        uint256 bit = 1 << (quoteId & 0xff);
        uint256 bits = used[quoteId >> 8];
        if (bits & bit != 0) revert QuoteUsed();
        used[quoteId >> 8] = bits | bit;
    }

    function _checkAttestation(bytes32 keyHash, uint256 epoch, Swap memory s, bytes32 route)
        internal
        view
    {
        if (block.timestamp > s.expiry) revert AttestationExpired();
        if (s.expiry > block.timestamp + MAX_QUOTE_LIFE) revert QuoteTooLong();
        bytes32 digest = attestationDigest(
            msg.sender,
            keyHash,
            s.tokenIn,
            s.amountIn,
            s.tokenOut,
            s.minOut,
            s.expiry,
            epoch,
            s.quoteId,
            route
        );
        address signer = ECDSA.tryRecover(ECDSA.toEthSignedMessageHash(digest), s.signature);
        if (signer == address(0) || signer != ATTESTER) revert BadAttestation();
    }

    /// @dev `usdc` counts against the limit and `share` against the sell cap. The first swap of
    /// a new period, buy or sell, resets both counters. Both live in the key's one slot.
    function _count(State storage st, uint256 usdc, uint256 share) internal {
        State memory s = st;
        uint256 start = periodStart(s.period, block.timestamp);
        bool fresh = s.periodStart < start;
        uint256 total = (fresh ? 0 : s.spent) + usdc;
        if (total > s.limit) revert OverLimit();
        uint256 sold = (fresh ? 0 : s.sold) + share;
        if (sold > uint256(s.limit) * s.sellMultiple) revert OverSellCap();
        st.periodStart = SafeCastLib.toUint40(start);
        st.spent = SafeCastLib.toUint48(total);
        st.sold = SafeCastLib.toUint56(sold);
    }
}
