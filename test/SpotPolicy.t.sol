// SPDX-License-Identifier: MIT
pragma solidity ^0.8.4;

import "./Base.t.sol";
import {console2} from "forge-std/console2.sol";
import {ECDSA} from "solady/utils/ECDSA.sol";
import {SafeCastLib} from "solady/utils/SafeCastLib.sol";
import {SpotPolicy} from "../src/SpotPolicy.sol";
import {UpstreamIthacaAccount} from "./upstream/UpstreamIthacaAccount.sol";
import {AllowAllPolicy, GriefPolicy, RouteTarget} from "./utils/mocks/MockPolicyHooks.sol";
import {
    MockRouter,
    FeeToken,
    RebasingToken,
    MockNFT,
    LiarToken,
    MockVault,
    MockNFTNo165,
    MockHybrid404,
    StickyAllowanceToken
} from "./utils/mocks/MockSpotTokens.sol";

/// @dev An ERC-20 whose `balanceOf` reverts (mode 1) or returns 16 bytes (mode 2).
contract BrokenReadToken is MockPaymentToken {
    uint8 public mode;

    function setMode(uint8 m) external {
        mode = m;
    }

    function balanceOf(address a) public view override returns (uint256) {
        if (mode == 1) revert();
        if (mode == 2) {
            // Assembly to return fewer bytes than the ABI says. Equivalent Solidity: none.
            assembly {
                return(0x00, 0x10)
            }
        }
        return super.balanceOf(a);
    }
}

/// @dev Holds tokens owed to an account; anyone may trigger the payout (an airdrop, rewards).
contract ClaimFor {
    MockPaymentToken public token;
    mapping(address => uint256) public owed;

    constructor(MockPaymentToken t) {
        token = t;
    }

    function setOwed(address a, uint256 n) external {
        owed[a] = n;
    }

    function claimFor(address a) external {
        uint256 n = owed[a];
        owed[a] = 0;
        token.transfer(a, n);
    }
}

/// @dev Pretends to be an account running the victim key's hooked batch under the policy.
contract FakeAccount {
    bytes32 public k;
    address public p;

    constructor(bytes32 k_, address p_) {
        k = k_;
        p = p_;
    }

    function getContextKeyHash() external view returns (bytes32) {
        return k;
    }

    function policyOf(bytes32) external view returns (address) {
        return p;
    }

    function call(bytes calldata data) external returns (bool ok, bytes memory ret) {
        (ok, ret) = p.call(data);
    }
}

/// @dev USDT's approve rule: a non-zero approve over a non-zero allowance reverts.
contract ApproveFromZeroToken is MockPaymentToken {
    error NonZeroAllowance();

    function approve(address spender, uint256 amount) public override returns (bool) {
        if (amount != 0 && allowance(msg.sender, spender) != 0) revert NonZeroAllowance();
        return super.approve(spender, amount);
    }
}

/// @dev Refuses a zero approval, as some older tokens do.
contract NoZeroApprove is MockPaymentToken {
    function approve(address spender, uint256 amount) public override returns (bool) {
        require(amount != 0, "zero");
        return super.approve(spender, amount);
    }
}

/// @dev An ERC-721 whose ERC-165 answer costs about 20,000 gas, as a proxied one reading
/// cold slots might.
contract HeavyProbeNFT is MockNFT {
    function supportsInterface(bytes4 id) public view override returns (bool) {
        uint256 g = gasleft();
        while (g - gasleft() < 20_000) {}
        return super.supportsInterface(id);
    }
}

/// @dev Exposes the ERC-721 probe.
contract SpotPolicyProbe is SpotPolicy {
    constructor() SpotPolicy(address(1), address(2), address(3), address(4)) {}

    function isERC721(address token) external view returns (bool) {
        return _isERC721(token);
    }
}

/// @dev The spot swap policy on the account: fair swaps, refusals, the holdings book, lazy
/// seeding, revoke and the fee path. Each attack test was first shown working against the
/// unguarded design; here it stays as a refusal test.
contract SpotPolicyTest is BaseTest {
    MockPaymentToken usdc;
    MockPaymentToken weth;
    MockPaymentToken pepe;
    MockRouter router;
    SpotPolicy policy;
    address attester;
    uint256 attesterKey;
    address constant ATTACKER = address(0xbad);
    address constant REVOKER = address(0xc01d);

    DelegatedEOA d;
    PassKey k;

    // 2026-01-01T00:00:00Z
    uint256 constant T0 = 1_767_225_600;

    function setUp() public override {
        super.setUp();
        vm.warp(T0 + 12 hours);
        usdc = new MockPaymentToken();
        weth = new MockPaymentToken();
        pepe = new MockPaymentToken();
        router = new MockRouter();
        (attester, attesterKey) = _randomSigner();
        policy = new SpotPolicy(address(usdc), address(router), attester, REVOKER);
        d = _randomEIP7702DelegatedEOA();
        k = _randomSecp256k1PassKey();
        usdc.mint(d.eoa, 10_000e6);
        weth.mint(d.eoa, 10e18);
        pepe.mint(d.eoa, 1_000e18);
        // The user hands over all their WETH, at the mock's price of about 3,333 USDC.
        seeds.push(SpotPolicy.Holding(address(weth), 10e18, 33_333e6));
        _runRoot(d, _grantCalls(SpotPolicy.Period.Day, 250e6, address(policy)));
    }

    // ─── Helpers ────────────────────────────────────────────────────────

    function _grantCalls(SpotPolicy.Period period, uint256 limit, address hook)
        internal
        view
        returns (ERC7821.Call[] memory c)
    {
        c = new ERC7821.Call[](5);
        c[0].data = abi.encodeWithSelector(IthacaAccount.authorize.selector, k.k);
        c[1].data = abi.encodeWithSelector(
            GuardedExecutor.setCanExecute.selector,
            k.keyHash,
            address(policy),
            SpotPolicy.declare.selector,
            true
        );
        c[2].data = abi.encodeWithSelector(
            GuardedExecutor.setCanExecute.selector, k.keyHash, _ANY_TARGET, bytes4(0x095ea7b3), true
        );
        c[3].data = abi.encodeWithSelector(
            GuardedExecutor.setCanExecute.selector,
            k.keyHash,
            address(router),
            MockRouter.exec.selector,
            true
        );
        // No fee entry by default: on the main path our relay sponsors the gas.
        c[4] = _install(hook, _init(period, limit, false, address(pepe)));
    }

    uint256 constant FEE_CAP = 5e6;
    /// @dev Stands in for the relay's `fee_recipient` (one address in its config).
    address constant RELAY_FEE = address(0xFEE);
    /// @dev The fee receiver `_init` pins; zero (the default) refuses every fee.
    address pin;
    /// @dev The holdings `_init` hands the agent at grant.
    SpotPolicy.Holding[] seeds;
    /// @dev The sell multiple `_init` grants. 1, the tightest cap, unless a test sets it.
    uint8 mult = 1;

    /// @dev The optional paid fallback, for when our relay does not sponsor: a USDC fee entry,
    /// and the policy re-installed with the relay's fee receiver pinned.
    function _grantPaidFallback() internal {
        pin = RELAY_FEE;
        ERC7821.Call[] memory c = new ERC7821.Call[](2);
        c[0].data = abi.encodeWithSelector(
            GuardedExecutor.setSpendLimit.selector,
            k.keyHash,
            address(usdc),
            GuardedExecutor.SpendPeriod.Day,
            FEE_CAP
        );
        c[1] = _install(address(policy), _init(SpotPolicy.Period.Day, 250e6, false, address(pepe)));
        _runRoot(d, c);
    }

    function _init(SpotPolicy.Period period, uint256 limit, bool listIsAllow, address token)
        internal
        view
        returns (bytes memory)
    {
        address[] memory list = new address[](1);
        list[0] = token;
        return abi.encode(period, limit, listIsAllow, pin, list, _root(_leaves()), mult);
    }

    function _install(address hook, bytes memory initData)
        internal
        view
        returns (ERC7821.Call memory c)
    {
        c.data = abi.encodeCall(GuardedExecutor.setPolicy, (k.keyHash, hook, initData));
    }

    function _one(ERC7821.Call memory c) internal pure returns (ERC7821.Call[] memory a) {
        a = new ERC7821.Call[](1);
        a[0] = c;
    }

    function _runRoot(DelegatedEOA memory a, ERC7821.Call[] memory calls) internal {
        uint256 nonce = a.d.getNonce(0);
        bytes memory sig = _sig(a, a.d.computeDigest(calls, nonce));
        a.d.execute(_ERC7821_BATCH_EXECUTION_MODE, abi.encode(calls, abi.encodePacked(nonce, sig)));
    }

    function _signedByAgent(ERC7821.Call[] memory calls, uint256 nonce)
        internal
        view
        returns (bytes memory)
    {
        bytes memory sig = _sig(k, d.d.computeDigest(calls, nonce));
        return abi.encode(calls, abi.encodePacked(nonce, sig));
    }

    function _runAgent(ERC7821.Call[] memory calls) internal {
        d.d.execute(_ERC7821_BATCH_EXECUTION_MODE, _signedByAgent(calls, d.d.getNonce(0)));
    }

    struct SwapArgs {
        address tokenIn;
        uint256 amountIn;
        address tokenOut;
        uint256 declaredMin;
        uint256 attestedMin;
        uint256 expiry;
        uint256 quoteId;
        uint256 signerKey;
        address payTo;
        uint256 payOut;
        address payTo2;
        uint256 payOut2;
        address target;
        /// @dev Sent after the attestation as is when set; otherwise the helper attaches the
        /// granted leaf for the token in, if it has one and it is not claimed yet.
        bytes claim;
        bool noAutoClaim;
    }

    uint256 attestations;

    // ─── Holdings tree (sorted pairs, as Solady's MerkleProofLib checks) ──

    function _leaf(SpotPolicy.Holding memory h) internal pure returns (bytes32) {
        return keccak256(bytes.concat(keccak256(abi.encode(h.token, h.units, h.cost))));
    }

    function _leaves() internal view returns (bytes32[] memory l) {
        l = new bytes32[](seeds.length);
        for (uint256 i; i < l.length; ++i) {
            l[i] = _leaf(seeds[i]);
        }
    }

    function _up(bytes32[] memory l) internal pure returns (bytes32[] memory u) {
        u = new bytes32[]((l.length + 1) / 2);
        for (uint256 i; i < u.length; ++i) {
            if (2 * i + 1 == l.length) {
                u[i] = l[2 * i];
                continue;
            }
            (bytes32 a, bytes32 b) =
                l[2 * i] < l[2 * i + 1] ? (l[2 * i], l[2 * i + 1]) : (l[2 * i + 1], l[2 * i]);
            u[i] = keccak256(abi.encodePacked(a, b));
        }
    }

    function _root(bytes32[] memory l) internal pure returns (bytes32) {
        if (l.length == 0) return bytes32(0);
        while (l.length > 1) l = _up(l);
        return l[0];
    }

    function _proof(bytes32[] memory l, uint256 idx) internal pure returns (bytes32[] memory p) {
        p = new bytes32[](32);
        uint256 n;
        while (l.length > 1) {
            uint256 sib = idx ^ 1;
            if (sib < l.length) p[n++] = l[sib];
            idx /= 2;
            l = _up(l);
        }
        assembly ("memory-safe") {
            mstore(p, n)
        }
    }

    /// @dev The claim for `seeds[i]`, as the agent would attach it.
    function _claimFor(uint256 i) internal view returns (bytes memory) {
        SpotPolicy.Holding memory h = seeds[i];
        return abi.encode(h.units, h.cost, _proof(_leaves(), i));
    }

    function _claimed(address token) internal view returns (bool c) {
        (,, c,,) = policy.rows(d.eoa, k.keyHash, _epoch(), token);
    }

    function _autoClaim(SwapArgs memory a) internal view returns (bytes memory) {
        if (a.claim.length != 0 || a.noAutoClaim || _claimed(a.tokenIn)) return a.claim;
        for (uint256 i; i < seeds.length; ++i) {
            if (seeds[i].token == a.tokenIn) return _claimFor(i);
        }
        return "";
    }

    function _fair(address tokenIn, uint256 amountIn, address tokenOut, uint256 out)
        internal
        returns (SwapArgs memory a)
    {
        a.tokenIn = tokenIn;
        a.amountIn = amountIn;
        a.tokenOut = tokenOut;
        a.declaredMin = out * 99 / 100;
        a.attestedMin = a.declaredMin;
        a.expiry = block.timestamp + 5 minutes;
        a.quoteId = ++attestations;
        a.signerKey = attesterKey;
        a.payTo = d.eoa;
        a.payOut = out;
        a.target = address(0x2);
    }

    function _swapCalls(SwapArgs memory a) internal view returns (ERC7821.Call[] memory c) {
        return _swapCallsAttesting(a, _route(a));
    }

    /// @dev The router call `a` makes, as the third call of the batch.
    function _route(SwapArgs memory a) internal view returns (bytes memory) {
        return abi.encodeCall(
            MockRouter.exec,
            (
                address(0x1),
                a.tokenIn,
                a.amountIn,
                a.target,
                abi.encode(a.tokenOut, a.payTo, a.payOut, a.payTo2, a.payOut2)
            )
        );
    }

    /// @dev The batch for `a`, with an attestation over `attestedRoute` as the router call.
    function _swapCallsAttesting(SwapArgs memory a, bytes memory attestedRoute)
        internal
        view
        returns (ERC7821.Call[] memory c)
    {
        bytes32 digest = policy.attestationDigest(
            d.eoa,
            k.keyHash,
            a.tokenIn,
            a.amountIn,
            a.tokenOut,
            a.attestedMin,
            a.expiry,
            _epoch(),
            a.quoteId,
            keccak256(attestedRoute)
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(a.signerKey, ECDSA.toEthSignedMessageHash(digest));
        c = new ERC7821.Call[](3);
        c[0].to = address(policy);
        c[0].data = abi.encodeCall(
            SpotPolicy.declare,
            (
                a.tokenOut,
                a.declaredMin,
                a.expiry,
                a.quoteId,
                abi.encodePacked(r, s, v, _autoClaim(a))
            )
        );
        c[1].to = a.tokenIn;
        c[1].data = abi.encodeWithSelector(0x095ea7b3, address(router), a.amountIn);
        c[2].to = address(router);
        c[2].data = _route(a);
    }

    function _swap(SwapArgs memory a) internal {
        _runAgent(_swapCalls(a));
    }

    /// @dev Builds and signs first: expectRevert binds to the next call, and building reads views.
    function _agentReverts(ERC7821.Call[] memory calls, bytes memory err) internal {
        bytes memory data = _signedByAgent(calls, d.d.getNonce(0));
        vm.expectRevert(err);
        d.d.execute(_ERC7821_BATCH_EXECUTION_MODE, data);
    }

    function _swapReverts(SwapArgs memory a, bytes memory err) internal {
        _agentReverts(_swapCalls(a), err);
    }

    function _sel(bytes4 selector) internal pure returns (bytes memory) {
        return abi.encodePacked(selector);
    }

    function _spent() internal view returns (uint256 amount) {
        amount = policy.spentOf(d.eoa, k.keyHash);
    }

    // ─── Fair swaps ─────────────────────────────────────────────────────

    function testFairBuy() public {
        uint256 usdcBefore = usdc.balanceOf(d.eoa);
        uint256 wethBefore = weth.balanceOf(d.eoa);

        _swap(_fair(address(usdc), 100e6, address(weth), 0.03e18));

        assertEq(usdcBefore - usdc.balanceOf(d.eoa), 100e6);
        assertEq(weth.balanceOf(d.eoa) - wethBefore, 0.03e18);
        assertEq(usdc.allowance(d.eoa, address(router)), 0);
        assertEq(_spent(), 100e6);
        assertEq(GuardedExecutor(payable(d.eoa)).policyOf(k.keyHash), address(policy));
    }

    function testFairSell() public {
        uint256 usdcBefore = usdc.balanceOf(d.eoa);

        _swap(_fair(address(weth), 0.03e18, address(usdc), 100e6));

        assertEq(usdc.balanceOf(d.eoa) - usdcBefore, 100e6);
        assertEq(weth.allowance(d.eoa, address(router)), 0);
        // 100 received for units that cost 99.999 in the book: no loss, nothing counted.
        assertEq(_spent(), 0);
    }

    // ─── Destination lock and price floor ───────────────────────────────

    function testOutputToAnotherAddressReverts() public {
        SwapArgs memory a = _fair(address(usdc), 100e6, address(weth), 0.03e18);
        a.payTo = ATTACKER;
        _swapReverts(a, _sel(SpotPolicy.BelowMinOut.selector));
    }

    function testDustToAccountRestElsewhereReverts() public {
        SwapArgs memory a = _fair(address(weth), 1e18, address(usdc), 3_000e6);
        a.payOut = 1;
        a.payTo2 = ATTACKER;
        a.payOut2 = 3_000e6 - 1;
        _swapReverts(a, _sel(SpotPolicy.BelowMinOut.selector));
    }

    function testDeclaredMinBelowAttestedReverts() public {
        SwapArgs memory a = _fair(address(weth), 1e18, address(usdc), 3_000e6);
        a.declaredMin = 1;
        _swapReverts(a, _sel(SpotPolicy.BadAttestation.selector));
    }

    function testExpiredAttestationReverts() public {
        SwapArgs memory a = _fair(address(usdc), 100e6, address(weth), 0.03e18);
        a.expiry = block.timestamp - 1;
        _swapReverts(a, _sel(SpotPolicy.AttestationExpired.selector));
    }

    function testWrongSignerReverts() public {
        SwapArgs memory a = _fair(address(usdc), 100e6, address(weth), 0.03e18);
        (, a.signerKey) = _randomSigner();
        _swapReverts(a, _sel(SpotPolicy.BadAttestation.selector));
    }

    function testAttestationReplayReverts() public {
        ERC7821.Call[] memory c = _swapCalls(_fair(address(usdc), 100e6, address(weth), 0.03e18));
        _runAgent(c);
        _agentReverts(c, _sel(SpotPolicy.QuoteUsed.selector));
    }

    // ─── Tokens ─────────────────────────────────────────────────────────

    function testBlacklistedBuyReverts() public {
        _swapReverts(
            _fair(address(usdc), 100e6, address(pepe), 1e18),
            abi.encodeWithSelector(SpotPolicy.TokenNotAllowed.selector, address(pepe))
        );
    }

    function testBlacklistedSellReverts() public {
        _swapReverts(
            _fair(address(pepe), 1e18, address(usdc), 100e6),
            abi.encodeWithSelector(SpotPolicy.TokenNotAllowed.selector, address(pepe))
        );
    }

    function testTokenToTokenWithoutUsdcReverts() public {
        _swapReverts(
            _fair(address(weth), 1e18, address(pepe), 1e18),
            _sel(SpotPolicy.NotOneSideUsdc.selector)
        );
    }

    function testTokenBoughtAfterGrantCanBeSold() public {
        MockPaymentToken fresh = new MockPaymentToken();

        _swap(_fair(address(usdc), 100e6, address(fresh), 500e18));
        assertEq(fresh.balanceOf(d.eoa), 500e18);

        _swap(_fair(address(fresh), 500e18, address(usdc), 99e6));
        assertEq(fresh.balanceOf(d.eoa), 0);
        // The sell returned 99 for units that cost 100: the buy and the loss of 1 count.
        assertEq(_spent(), 101e6);
    }

    function testRouterPullingMoreThanDeclaredReverts() public {
        ERC7821.Call[] memory c = _swapCalls(_fair(address(usdc), 100e6, address(weth), 0.03e18));
        c[2].data = abi.encodeCall(
            MockRouter.exec,
            (
                address(0x1),
                address(usdc),
                uint256(101e6),
                address(0x2),
                abi.encode(address(weth), d.eoa, uint256(0.03e18), address(0), uint256(0))
            )
        );
        _agentReverts(c, _sel(SpotPolicy.BadShape.selector));
    }

    /// @dev Each call of the three is pinned: its target, its value and its selector, and the
    /// approval's spender. Any other shape is refused before anything runs.
    function testMalformedBatchesRefused() public {
        bytes memory bad = _sel(SpotPolicy.BadShape.selector);
        ERC7821.Call[] memory c;

        c = _swapCalls(_fair(address(usdc), 100e6, address(weth), 0.03e18));
        c[0].to = address(router);
        _agentReverts(c, bad);

        c = _swapCalls(_fair(address(usdc), 100e6, address(weth), 0.03e18));
        c[1].data = abi.encodeWithSelector(0x095ea7b3, ATTACKER, 100e6);
        _agentReverts(c, bad);

        c = _swapCalls(_fair(address(usdc), 100e6, address(weth), 0.03e18));
        c[1].data = abi.encodeWithSelector(0xa9059cbb, address(router), 100e6);
        _agentReverts(c, bad);

        c = _swapCalls(_fair(address(usdc), 100e6, address(weth), 0.03e18));
        c[2].to = address(weth);
        _agentReverts(c, bad);

        ERC7821.Call[] memory four = new ERC7821.Call[](4);
        c = _swapCalls(_fair(address(usdc), 100e6, address(weth), 0.03e18));
        for (uint256 i; i < 3; ++i) {
            four[i] = c[i];
        }
        four[3] = c[1];
        _agentReverts(four, bad);
        assertEq(_spent(), 0);
    }

    /// @dev A standing allowance the account gave elsewhere cannot be drained inside a swap:
    /// whatever leaves the account beyond the amount in reverts the batch.
    function testStandingAllowanceDrainRefused() public {
        RouteTarget drain = new RouteTarget();
        _runRoot(
            d,
            _one(
                ERC7821.Call(
                    address(usdc), 0, abi.encodeWithSelector(0x095ea7b3, address(drain), 1_000e6)
                )
            )
        );
        drain.arm(
            address(usdc), abi.encodeWithSelector(0x23b872dd, d.eoa, ATTACKER, uint256(1_000e6))
        );
        SwapArgs memory a = _fair(address(usdc), 100e6, address(weth), 0.03e18);
        a.target = address(drain);
        _swapReverts(a, _sel(SpotPolicy.SpentTooMuch.selector));
        assertEq(usdc.balanceOf(ATTACKER), 0);
    }

    /// @dev The account's root may end the grant by calling the policy directly; the key's
    /// hook then refuses every batch until the policy is installed again.
    function testUninstalledGrantRefused() public {
        _runRoot(
            d,
            _one(
                ERC7821.Call(
                    address(policy), 0, abi.encodeCall(SpotPolicy.onUninstall, (k.keyHash))
                )
            )
        );
        _swapReverts(
            _fair(address(usdc), 100e6, address(weth), 0.03e18),
            _sel(SpotPolicy.NotConfigured.selector)
        );
    }

    // ─── Limit per period ───────────────────────────────────────────────

    /// @dev Buys count what they paid; a fair sell between them gives no room back. The day
    /// (UTC) ends the count.
    function testDailyLimitHoldsAndResets() public {
        _swap(_fair(address(usdc), 100e6, address(weth), 0.03e18));
        _swap(_fair(address(weth), 0.03e18, address(usdc), 100e6));
        _swap(_fair(address(usdc), 100e6, address(weth), 0.03e18));
        assertEq(_spent(), 200e6);

        SwapArgs memory third = _fair(address(usdc), 100e6, address(weth), 0.03e18);
        _swapReverts(third, _sel(SpotPolicy.OverLimit.selector));
        // A loss past the room left is refused the same way: 0.03 WETH cost about 100.
        _swapReverts(
            _fair(address(weth), 0.03e18, address(usdc), 40e6), _sel(SpotPolicy.OverLimit.selector)
        );
        assertEq(_spent(), 200e6);

        vm.warp(T0 + 1 days);
        _swap(_fair(address(usdc), 100e6, address(weth), 0.03e18));
        assertEq(_spent(), 100e6);
    }

    function testMonthlyLimitHoldsAndResets() public {
        _runRoot(d, _reconfigure(SpotPolicy.Period.Month, 150e6));

        _swap(_fair(address(usdc), 100e6, address(weth), 0.03e18));
        vm.warp(T0 + 20 days);
        SwapArgs memory over = _fair(address(usdc), 100e6, address(weth), 0.03e18);
        _swapReverts(over, _sel(SpotPolicy.OverLimit.selector));

        vm.warp(T0 + 31 days); // 2026-02-01
        _swap(_fair(address(usdc), 100e6, address(weth), 0.03e18));
        assertEq(_spent(), 100e6);
    }

    // ─── A sell counts only its loss ────────────────────────────────────

    /// @dev A key that bought to its whole limit can still sell flat or at a profit.
    function testSellAfterFullLimitCountsNothing() public {
        MockPaymentToken link = new MockPaymentToken();
        _swap(_fair(address(usdc), 250e6, address(link), 25e18));
        assertEq(_spent(), 250e6);
        _swapReverts(
            _fair(address(usdc), 1e6, address(link), 0.1e18), _sel(SpotPolicy.OverLimit.selector)
        );

        _swap(_fair(address(link), 10e18, address(usdc), 100e6));
        assertEq(_spent(), 250e6);
        _swap(_fair(address(link), 15e18, address(usdc), 200e6));
        assertEq(_spent(), 250e6);
        (, uint128 units, uint64 cost) = _row(address(link));
        assertEq(units, 0);
        assertEq(cost, 0);
    }

    /// @dev 5 of 10 units that cost 100 sold for 30: the loss of 20 is what counts.
    function testLosingSellWithRoomCountsTheLoss() public {
        MockPaymentToken link = new MockPaymentToken();
        _swap(_fair(address(usdc), 100e6, address(link), 10e18));
        _swap(_fair(address(link), 5e18, address(usdc), 30e6));
        assertEq(_spent(), 120e6);
        (, uint128 units, uint64 cost) = _row(address(link));
        assertEq(units, 5e18);
        assertEq(cost, 50e6);
    }

    /// @dev With the limit used up, a sell that loses even 1 is refused and moves nothing.
    function testLosingSellWithoutRoomReverts() public {
        MockPaymentToken link = new MockPaymentToken();
        _swap(_fair(address(usdc), 250e6, address(link), 25e18));
        _swapReverts(
            _fair(address(link), 1e18, address(usdc), 9_999_999),
            _sel(SpotPolicy.OverLimit.selector)
        );
        assertEq(_spent(), 250e6);
        assertEq(link.balanceOf(d.eoa), 25e18);
        _swap(_fair(address(link), 1e18, address(usdc), 10e6));
        assertEq(_spent(), 250e6);
    }

    /// @dev A sell that measures zero units counts nothing, and nothing leaves: the token in
    /// did not fall (that is what zero units means), and the USDC out must rise by the floor.
    function testZeroUnitSellMovesNothingOut() public {
        router.setShort(1e18);
        uint256 usdcBefore = usdc.balanceOf(d.eoa);
        _swap(_fair(address(weth), 1e18, address(usdc), 5e6));
        assertEq(_spent(), 0);
        assertEq(weth.balanceOf(d.eoa), 10e18);
        assertEq(usdc.balanceOf(d.eoa), usdcBefore + 5e6);
        assertEq(weth.allowance(d.eoa, address(router)), 0);
        (, uint128 units, uint64 cost) = _row(address(weth));
        assertEq(units, 10e18);
        assertEq(cost, 33_333e6);
    }

    /// @dev A route that pulls nothing of the token in but drains USDC through a standing
    /// allowance is refused by the floor; one that drains the token in is no longer a zero-unit
    /// sell and counts its loss.
    function testZeroUnitSellCannotHideADrain() public {
        RouteTarget drain = new RouteTarget();
        ERC7821.Call[] memory c = new ERC7821.Call[](2);
        c[0] = ERC7821.Call(
            address(usdc), 0, abi.encodeWithSelector(0x095ea7b3, address(drain), 1_000e6)
        );
        c[1] = ERC7821.Call(
            address(weth), 0, abi.encodeWithSelector(0x095ea7b3, address(drain), 1e18)
        );
        _runRoot(d, c);
        router.setShort(1e18);

        drain.arm(
            address(usdc), abi.encodeWithSelector(0x23b872dd, d.eoa, ATTACKER, uint256(1_000e6))
        );
        SwapArgs memory a = _fair(address(weth), 1e18, address(usdc), 5e6);
        a.target = address(drain);
        _swapReverts(a, _sel(SpotPolicy.BelowMinOut.selector));

        drain.arm(address(weth), abi.encodeWithSelector(0x23b872dd, d.eoa, ATTACKER, uint256(1e18)));
        a = _fair(address(weth), 1e18, address(usdc), 5e6);
        a.target = address(drain);
        _swapReverts(a, _sel(SpotPolicy.OverLimit.selector));

        assertEq(usdc.balanceOf(ATTACKER), 0);
        assertEq(weth.balanceOf(ATTACKER), 0);
        assertEq(_spent(), 0);
    }

    /// @dev Random buys and sells at any price inside one day: what is counted is always the
    /// USDC paid on buys plus the losses sells realised, and never past the limit.
    function testFuzzSpentIsBuysPlusLosses(uint256 seed) public {
        uint256 limit = 1_000e6;
        _regrant(limit, address(0), 0, 0);
        MockPaymentToken link = new MockPaymentToken();
        uint256 u;
        uint256 c;
        uint256 model;
        for (uint256 i; i < 10; ++i) {
            uint256 r = uint256(keccak256(abi.encode(seed, i)));
            uint256 r1 = uint128(r >> 8);
            uint256 r2 = r >> 136;
            SwapArgs memory a;
            uint256 counted;
            if (u == 0 || r & 1 == 0) {
                uint256 pay = bound(r1, 1, 600e6);
                usdc.mint(d.eoa, pay);
                a = _fair(address(usdc), pay, address(link), 0);
                a.payOut = bound(r2, 1, 1e24);
                counted = pay;
            } else {
                uint256 x = bound(r1, 1, u);
                uint256 share = (c * x + u - 1) / u;
                uint256 got = bound(r2, 0, 2 * share + 1);
                a = _fair(address(link), x, address(usdc), 0);
                a.payOut = got;
                counted = share > got ? share - got : 0;
            }
            if (model + counted > limit) {
                _swapReverts(a, _sel(SpotPolicy.OverLimit.selector));
            } else {
                _swap(a);
                model += counted;
                if (a.tokenIn == address(usdc)) {
                    u += a.payOut;
                    c += a.amountIn;
                } else {
                    c -= (c * a.amountIn + u - 1) / u;
                    u -= a.amountIn;
                }
            }
            assertEq(_spent(), model);
            assertLe(_spent(), limit);
        }
    }

    function _reconfigure(SpotPolicy.Period period, uint256 limit)
        internal
        view
        returns (ERC7821.Call[] memory)
    {
        return _one(_install(address(policy), _init(period, limit, false, address(pepe))));
    }

    // ─── What a hooked key and its hook cannot do ───────────────────────

    function testAgentCannotRewriteItsPolicyRows() public {
        ERC7821.Call memory c;
        c.to = address(policy);
        c.data = abi.encodeCall(
            SpotPolicy.onInstall,
            (k.keyHash, _init(SpotPolicy.Period.Day, type(uint256).max, false, address(pepe)))
        );
        _agentReverts(_one(c), _sel(SpotPolicy.BadShape.selector));
    }

    // ─── Hostile agent and attester ─────────────────────────────────────

    /// @dev Agent and attester both hostile, selling for nothing. Seeded 10 WETH at 30,000
    /// cost, limit 500. A sell counts its loss at book cost, so a period loses at most 500 of
    /// book cost: the cost leaving the row per day is the bound, not the units' market value.
    function testBothHostileSellEverything() public {
        _regrant(500e6, address(weth), 10e18, 30_000e6);
        MockPaymentToken link = new MockPaymentToken();
        link.mint(d.eoa, 1_000e18);

        _swapReverts(
            _fair(address(weth), 10e18, address(usdc), 0), _sel(SpotPolicy.OverLimit.selector)
        );
        // A deposit after the grant is not in the book.
        _swapReverts(
            _fair(address(link), 1_000e18, address(usdc), 0),
            abi.encodeWithSelector(SpotPolicy.NotInBook.selector, address(link))
        );

        // The largest sell for nothing moves exactly one limit of book cost, then nothing more.
        uint256 x = uint256(10e18) * 500 / 30_000;
        _swapReverts(
            _fair(address(weth), x + 1, address(usdc), 0), _sel(SpotPolicy.OverLimit.selector)
        );
        _swap(_fair(address(weth), x, address(usdc), 0));
        (, uint128 units, uint64 cost) = _row(address(weth));
        assertEq(30_000e6 - uint256(cost), 500e6);
        assertEq(_spent(), 500e6);
        // Not even dust, and not a sell at a 1 wei loss.
        _swapReverts(
            _fair(address(weth), 1e15, address(usdc), 0), _sel(SpotPolicy.OverLimit.selector)
        );
        _swapReverts(
            _fair(address(weth), 1e15, address(usdc), 2_999_999),
            _sel(SpotPolicy.OverLimit.selector)
        );

        vm.warp(block.timestamp + 1 days);
        _swap(_fair(address(weth), x, address(usdc), 0));
        (, uint128 units2, uint64 cost2) = _row(address(weth));
        assertLe(uint256(cost) - cost2, 500e6);
        assertEq(units - units2, x);
        assertEq(_spent(), uint256(cost) - cost2);
        assertEq(weth.balanceOf(d.eoa), 10e18 - 2 * x);
        assertEq(link.balanceOf(d.eoa), 1_000e18);
    }

    /// @dev The loss is at book cost, and the sell cap bounds what that leaves open. Both
    /// hostile: 10 WETH worth about 33,333 handed over at a book cost of 1,000, limit 250, sold
    /// at cost. Each sell counts no loss, but only 250 of cost basis (2.5 WETH) leaves per day;
    /// the rest waits for the next period.
    function testLossIsMeasuredAtBookCost() public {
        _regrant(250e6, address(weth), 10e18, 1_000e6);
        _swapReverts(
            _fair(address(weth), 10e18, address(usdc), 1_000e6),
            _sel(SpotPolicy.OverSellCap.selector)
        );
        _swapReverts(
            _fair(address(weth), 2.5e18 + 1, address(usdc), 250e6),
            _sel(SpotPolicy.OverSellCap.selector)
        );
        _swap(_fair(address(weth), 2.5e18, address(usdc), 250e6));
        assertEq(_spent(), 0);
        assertEq(_sold(), 250e6);
        // Not one more base unit of the book today, at any price.
        _swapReverts(
            _fair(address(weth), 1, address(usdc), 1_000e6), _sel(SpotPolicy.OverSellCap.selector)
        );
        assertEq(weth.balanceOf(d.eoa), 7.5e18);

        for (uint256 day = 1; day <= 3; ++day) {
            vm.warp(T0 + day * 1 days);
            _swap(_fair(address(weth), 2.5e18, address(usdc), 250e6));
            assertEq(_sold(), 250e6);
            assertEq(weth.balanceOf(d.eoa), 10e18 - (day + 1) * 2.5e18);
        }
        assertEq(_spent(), 0);
    }

    // ─── The sell cap per period ────────────────────────────────────────

    function _sold() internal view returns (uint256 amount) {
        (,,,,,,,, uint56 sold) = policy.states(d.eoa, k.keyHash);
        amount = sold;
    }

    /// @dev Sells at book cost pass up to exactly `limit * sellMultiple` of cost basis, and the
    /// next base unit is refused. Flat sells count nothing toward the limit.
    function testSellsAtCostPassUpToTheCap() public {
        mult = 3;
        _regrant(100e6, address(weth), 10e18, 1_000e6);
        for (uint256 i; i < 3; ++i) {
            _swap(_fair(address(weth), 1e18, address(usdc), 100e6));
        }
        assertEq(_sold(), 300e6);
        assertEq(_spent(), 0);
        // One unit of a 7e18-unit, 700-cost row is a share of 1 once rounded up.
        _swapReverts(
            _fair(address(weth), 1, address(usdc), 1e6), _sel(SpotPolicy.OverSellCap.selector)
        );
        (, uint128 units, uint64 cost) = _row(address(weth));
        assertEq(units, 7e18);
        assertEq(cost, 700e6);
    }

    /// @dev A flat and a profitable sell each add their cost share to `sold` and nothing to
    /// `spent`; a losing sell adds its loss to `spent` and its share to `sold`.
    function testSellsCountTheirShareAndOnlyLossesCountTowardTheLimit() public {
        mult = 10;
        _regrant(250e6, address(weth), 10e18, 1_000e6);
        _swap(_fair(address(weth), 1e18, address(usdc), 100e6));
        assertEq(_sold(), 100e6);
        assertEq(_spent(), 0);
        _swap(_fair(address(weth), 1e18, address(usdc), 500e6));
        assertEq(_sold(), 200e6);
        assertEq(_spent(), 0);
        _swap(_fair(address(weth), 1e18, address(usdc), 60e6));
        assertEq(_sold(), 300e6);
        assertEq(_spent(), 40e6);
    }

    /// @dev On a losing sell either counter can refuse. Here the limit refuses while the cap
    /// has room: 100 bought fills the limit, and a sell losing 1 is refused for the loss alone.
    function testLosingSellRefusedByTheLimitWithCapRoom() public {
        mult = 3;
        _regrant(100e6, address(0), 0, 0);
        MockPaymentToken link = new MockPaymentToken();
        _swap(_fair(address(usdc), 100e6, address(link), 10e18));
        _swapReverts(
            _fair(address(link), 1e18, address(usdc), 9_999_999),
            _sel(SpotPolicy.OverLimit.selector)
        );
        assertEq(_sold(), 0);
        // The same sell at cost fits: the cap had the room.
        _swap(_fair(address(link), 1e18, address(usdc), 10e6));
        assertEq(_sold(), 10e6);
        assertEq(_spent(), 100e6);
    }

    /// @dev Here the cap refuses while the limit has room: 100 of cost sold flat fills a cap of
    /// 100, and a sell losing its whole share of 1 is refused though the limit has all its room.
    function testLosingSellRefusedByTheCapWithLimitRoom() public {
        _regrant(100e6, address(weth), 10e18, 1_000e6);
        _swap(_fair(address(weth), 1e18, address(usdc), 100e6));
        assertEq(_sold(), 100e6);
        // 0.01 WETH has a share of 1 USDC; sold for nothing it loses 1, which the limit takes.
        _swapReverts(
            _fair(address(weth), 0.01e18, address(usdc), 0), _sel(SpotPolicy.OverSellCap.selector)
        );
        assertEq(_spent(), 0);
        vm.warp(T0 + 1 days);
        _swap(_fair(address(weth), 0.01e18, address(usdc), 0));
        assertEq(_spent(), 1e6);
        assertEq(_sold(), 1e6);
    }

    /// @dev Buys never touch `sold`, however much they pay.
    function testBuysLeaveSoldAlone() public {
        _swap(_fair(address(weth), 0.03e18, address(usdc), 100e6));
        uint256 sold = _sold();
        assertGt(sold, 0);
        _swap(_fair(address(usdc), 100e6, address(weth), 0.03e18));
        _swap(_fair(address(usdc), 150e6, address(weth), 0.045e18));
        assertEq(_spent(), 250e6);
        assertEq(_sold(), sold);
    }

    /// @dev A buy that opens a new period resets `sold` with `spent`: the whole cap is back.
    function testBuyInNewPeriodResetsSold() public {
        _regrant(100e6, address(weth), 10e18, 1_000e6);
        _swap(_fair(address(weth), 1e18, address(usdc), 100e6));
        _swapReverts(
            _fair(address(weth), 1, address(usdc), 1e6), _sel(SpotPolicy.OverSellCap.selector)
        );
        vm.warp(T0 + 1 days);
        _swap(_fair(address(usdc), 1e6, address(weth), 0.0003e18));
        assertEq(_sold(), 0);
        assertEq(_spent(), 1e6);
        (, uint128 units, uint64 cost) = _row(address(weth));
        // A whole cap of cost basis, at the row's new average cost.
        uint256 x = uint256(units) * 100e6 / cost;
        _swap(_fair(address(weth), x, address(usdc), 100e6));
        assertLe(_sold(), 100e6);
        assertGe(_sold(), 100e6 - 1);
    }

    /// @dev A sell that opens a new period resets `spent` with `sold`: the whole limit is back.
    function testSellInNewPeriodResetsSpent() public {
        _swap(_fair(address(usdc), 250e6, address(weth), 0.075e18));
        _swapReverts(
            _fair(address(usdc), 1e6, address(weth), 0.0003e18), _sel(SpotPolicy.OverLimit.selector)
        );
        vm.warp(T0 + 1 days);
        _swap(_fair(address(weth), 0.03e18, address(usdc), 100e6));
        assertEq(_spent(), 0);
        assertGt(_sold(), 0);
        _swap(_fair(address(usdc), 250e6, address(weth), 0.075e18));
        assertEq(_spent(), 250e6);
    }

    /// @dev A multiple of zero would make a grant that never sells; a limit past 48 bits would
    /// not fit its field. Both are refused at install; the largest limit that fits installs.
    function testInstallRefusesZeroMultipleAndOversizedLimit() public {
        mult = 0;
        bytes memory zero = _init(SpotPolicy.Period.Day, 250e6, false, address(pepe));
        vm.prank(d.eoa);
        vm.expectRevert(SpotPolicy.ZeroSellMultiple.selector);
        policy.onInstall(k.keyHash, zero);

        mult = 1;
        bytes memory big =
            _init(SpotPolicy.Period.Day, uint256(type(uint48).max) + 1, false, address(pepe));
        vm.prank(d.eoa);
        vm.expectRevert(SpotPolicy.LimitTooLarge.selector);
        policy.onInstall(k.keyHash, big);

        mult = 255;
        _regrant(type(uint48).max, address(0), 0, 0);
        (uint48 limit,,,,,,, uint8 m,) = policy.states(d.eoa, k.keyHash);
        assertEq(limit, type(uint48).max);
        assertEq(m, 255);
    }

    /// @dev The largest cap, 255 times the largest limit, is counted without overflow.
    function testLargestCapCounts() public {
        mult = 255;
        uint64 cost = uint64(uint256(type(uint48).max) * 255);
        _regrant(type(uint48).max, address(weth), 10e18, cost);
        _swap(_fair(address(weth), 10e18, address(usdc), cost));
        assertEq(_sold(), cost);
        assertEq(_spent(), 0);
    }

    /// @dev A re-install starts `sold` from zero, as it does `spent`.
    function testRegrantResetsSold() public {
        _regrant(100e6, address(weth), 10e18, 1_000e6);
        _swap(_fair(address(weth), 1e18, address(usdc), 100e6));
        assertEq(_sold(), 100e6);
        _regrant(100e6, address(weth), 9e18, 900e6);
        assertEq(_sold(), 0);
        _swap(_fair(address(weth), 1e18, address(usdc), 100e6));
        assertEq(_sold(), 100e6);
    }

    /// @dev Random buys and sells at any price inside one day, with any multiple: the cost
    /// shares sold never pass `limit * sellMultiple`, buys plus losses never pass the limit, and
    /// each swap is refused exactly when a plain model says one of the two would pass.
    function testFuzzSoldAndSpentAgainstModel(uint256 seed, uint8 m) public {
        mult = uint8(bound(m, 1, 4));
        uint256 limit = 300e6;
        _regrant(limit, address(weth), 10e18, 2_000e6);
        uint256 cap = limit * mult;
        uint256 u = 10e18;
        uint256 c = 2_000e6;
        uint256 spent;
        uint256 sold;
        for (uint256 i; i < 12; ++i) {
            uint256 r = uint256(keccak256(abi.encode(seed, i)));
            uint256 r1 = uint128(r >> 8);
            uint256 r2 = r >> 136;
            SwapArgs memory a;
            uint256 counted;
            uint256 share;
            if (u == 0 || r & 3 == 0) {
                uint256 pay = bound(r1, 1, 200e6);
                usdc.mint(d.eoa, pay);
                a = _fair(address(usdc), pay, address(weth), 0);
                a.payOut = bound(r2, 1, 1e18);
                counted = pay;
            } else {
                uint256 x = bound(r1, 1, u);
                share = (c * x + u - 1) / u;
                uint256 got = bound(r2, 0, 2 * share + 1);
                a = _fair(address(weth), x, address(usdc), 0);
                a.payOut = got;
                counted = share > got ? share - got : 0;
            }
            if (spent + counted > limit) {
                _swapReverts(a, _sel(SpotPolicy.OverLimit.selector));
            } else if (sold + share > cap) {
                _swapReverts(a, _sel(SpotPolicy.OverSellCap.selector));
            } else {
                _swap(a);
                spent += counted;
                sold += share;
                if (a.tokenIn == address(usdc)) {
                    u += a.payOut;
                    c += a.amountIn;
                } else {
                    u -= a.amountIn;
                    c -= share;
                }
            }
            assertEq(_spent(), spent);
            assertEq(_sold(), sold);
            assertLe(_sold(), cap);
            assertLe(_spent(), limit);
        }
    }

    /// @dev A leaked attester key used to keep working with no stop. Now the
    /// cold revoker stops the deployment.
    function testLeakedAttesterCannotBeStopped() public {
        vm.prank(REVOKER);
        policy.revoke();
        _swapReverts(
            _fair(address(usdc), 100e6, address(weth), 0.03e18),
            _sel(SpotPolicy.PolicyRevoked.selector)
        );
        assertEq(_spent(), 0);
    }

    // ─── The holdings book ──────────────────────────────────────────────

    /// @dev Replaces the grant with one seeded holding (none when `units` is 0).
    function _regrant(uint256 limit, address token, uint128 units, uint64 cost) internal {
        delete seeds;
        if (units != 0) seeds.push(SpotPolicy.Holding(token, units, cost));
        _runRoot(
            d,
            _one(
                _install(address(policy), _init(SpotPolicy.Period.Day, limit, false, address(pepe)))
            )
        );
    }

    function _row(address token) internal view returns (bool seen, uint128 units, uint64 cost) {
        (uint256 epoch) = _epoch();
        (, seen,, units, cost) = policy.rows(d.eoa, k.keyHash, epoch, token);
    }

    function _epoch() internal view returns (uint256 e) {
        (,,,, uint32 epoch,,,,) = policy.states(d.eoa, k.keyHash);
        e = epoch;
    }

    /// @dev Buy then sell at a fair price; the row ends at zero with the marker kept.
    function testBookBuyThenSell() public {
        MockPaymentToken link = new MockPaymentToken();
        _swap(_fair(address(usdc), 100e6, address(link), 10e18));
        (bool seen, uint128 units, uint64 cost) = _row(address(link));
        assertTrue(seen);
        assertEq(units, 10e18);
        assertEq(cost, 100e6);

        _swap(_fair(address(link), 10e18, address(usdc), 101e6));
        (seen, units, cost) = _row(address(link));
        assertTrue(seen);
        assertEq(units, 0);
        assertEq(cost, 0);
        // The sell made 1 over cost, so only the buy counts.
        assertEq(_spent(), 100e6);
    }

    /// @dev A token with no row, and a sell above the row's units.
    function testSellOutsideBookRefused() public {
        weth.mint(d.eoa, 1e18);
        _swapReverts(
            _fair(address(weth), 10e18 + 1, address(usdc), 100e6),
            abi.encodeWithSelector(SpotPolicy.NotInBook.selector, address(weth))
        );
        MockPaymentToken link = new MockPaymentToken();
        link.mint(d.eoa, 1e18);
        _swapReverts(
            _fair(address(link), 1e18, address(usdc), 1e6),
            abi.encodeWithSelector(SpotPolicy.NotInBook.selector, address(link))
        );
    }

    /// @dev A buy whose route delivers D extra units for 1 USDC dilutes the cost; then
    /// the user's 10 units are dumped. Value taken per dollar counted never beats the plain case.
    function testFuzzDilutionNeverPays(uint256 dExtra) public {
        dExtra = bound(dExtra, 0, 20e18);
        uint64 c = 30_000e6;
        _regrant(type(uint48).max, address(weth), 10e18, c);
        SwapArgs memory buy = _fair(address(usdc), 1e6, address(weth), 0);
        buy.payOut = dExtra;
        _swap(buy);
        uint256 before = _spent();
        _swap(_fair(address(weth), 10e18, address(usdc), 1));
        uint256 counted = _spent() - before;
        uint256 taken = 10e18 - (dExtra < 10e18 ? dExtra : 10e18);
        // taken / counted <= 10e18 / c
        assertLe(taken * c, 10e18 * counted);
    }

    /// @dev 1,000 sells of 1 unit each count at least 1 and sum to one sell of 1,000.
    function testDustSellsRoundUp() public {
        MockPaymentToken dust = new MockPaymentToken();
        dust.mint(d.eoa, 1000);
        _regrant(1e12, address(dust), 1000, 1500);
        uint256 last;
        for (uint256 i; i < 1000; ++i) {
            _swap(_fair(address(dust), 1, address(usdc), 0));
            uint256 now_ = _spent();
            assertGe(now_ - last, 1);
            last = now_;
        }
        assertEq(last, 1500);
    }

    /// @dev A sell above cost counts nothing and still moves the row by the cost share.
    function testSellAboveCostCountsNothing() public {
        _regrant(250e6, address(weth), 10e18, 1_000e6);
        _swap(_fair(address(weth), 0.03e18, address(usdc), 100e6));
        assertEq(_spent(), 0);
        (, uint128 units, uint64 cost) = _row(address(weth));
        assertEq(units, 10e18 - 0.03e18);
        assertEq(cost, 1_000e6 - 3e6);
    }

    /// @dev A partial pull moves the row by what left the account.
    function testPartialPullMovesRowByPaid() public {
        router.setShort(0.02e18);
        _swap(_fair(address(weth), 0.05e18, address(usdc), 100e6));
        (, uint128 units, uint64 cost) = _row(address(weth));
        assertEq(units, 10e18 - 0.03e18);
        // ceil(33,333e6 * 0.03 / 10)
        assertEq(cost, 33_333e6 - 99_999_000);
        assertEq(weth.balanceOf(d.eoa), 10e18 - 0.03e18);
    }

    /// @dev A re-grant drops old rows and holds the new seeds; bad seeds revert.
    function testRegrantBook() public {
        MockPaymentToken link = new MockPaymentToken();
        _swap(_fair(address(usdc), 100e6, address(link), 10e18));
        _regrant(250e6, address(weth), 5e18, 15_000e6);
        (, uint128 units,) = _row(address(link));
        assertEq(units, 0);
        // Nothing is written at grant: the leaf enters the row on the first sell.
        (bool seen, uint128 wUnits,) = _row(address(weth));
        assertFalse(seen);
        assertEq(wUnits, 0);
        _swap(_fair(address(weth), 0.01e18, address(usdc), 33e6));
        (, wUnits,) = _row(address(weth));
        assertEq(wUnits, 5e18 - 0.01e18);
        assertTrue(_claimed(address(weth)));
    }

    // ─── Lazy seeding: attacks on the claim ─────────────────────────────

    /// @dev A leaf the passkey never signed: 10 WETH at a cost of 1, then dumped.
    function testForgedLeafRefused() public {
        _regrant(type(uint48).max, address(weth), 10e18, 33_333e6);
        SwapArgs memory a = _fair(address(weth), 10e18, address(usdc), 1);
        a.claim = abi.encode(uint128(10e18), uint64(1), new bytes32[](0));
        _swapReverts(a, abi.encodeWithSelector(SpotPolicy.BadClaim.selector, address(weth)));
    }

    /// @dev The same leaf claimed twice would double the book, and a later deposit would then
    /// be sellable.
    function testReplayedLeafRefused() public {
        _regrant(type(uint48).max, address(weth), 10e18, 33_333e6);
        bytes memory claim = _claimFor(0);
        _swap(_fair(address(weth), 1e18, address(usdc), 1));
        SwapArgs memory a = _fair(address(weth), 1e18, address(usdc), 1);
        a.claim = claim;
        _swapReverts(a, abi.encodeWithSelector(SpotPolicy.AlreadyClaimed.selector, address(weth)));
    }

    /// @dev A leaf from the previous grant, after a re-grant that hands over nothing.
    function testOldGrantLeafRefused() public {
        _regrant(type(uint48).max, address(weth), 10e18, 33_333e6);
        bytes memory claim = _claimFor(0);
        _regrant(type(uint48).max, address(0), 0, 0);
        SwapArgs memory a = _fair(address(weth), 1e18, address(usdc), 1);
        a.claim = claim;
        _swapReverts(a, abi.encodeWithSelector(SpotPolicy.BadClaim.selector, address(weth)));
    }

    /// @dev A valid leaf and proof from another key's grant on the same account, and from
    /// another account's tree.
    function testOtherKeyOrAccountLeafRefused() public {
        _regrant(type(uint48).max, address(0), 0, 0);
        PassKey memory k1 = k;
        k = _randomSecp256k1PassKey();
        delete seeds;
        seeds.push(SpotPolicy.Holding(address(weth), 10e18, 1e6));
        _runRoot(d, _grantCalls(SpotPolicy.Period.Day, type(uint48).max, address(policy)));
        bytes memory otherKey = _claimFor(0);
        k = k1;
        delete seeds;

        SwapArgs memory a = _fair(address(weth), 1e18, address(usdc), 1);
        a.claim = otherKey;
        _swapReverts(a, abi.encodeWithSelector(SpotPolicy.BadClaim.selector, address(weth)));

        // Another account's tree: same token, its own root.
        seeds.push(SpotPolicy.Holding(address(weth), 10e18, 2e6));
        seeds.push(SpotPolicy.Holding(address(pepe), 1e18, 1e6));
        bytes memory otherAccount = _claimFor(0);
        delete seeds;
        a = _fair(address(weth), 1e18, address(usdc), 1);
        a.claim = otherAccount;
        _swapReverts(a, abi.encodeWithSelector(SpotPolicy.BadClaim.selector, address(weth)));
    }

    // ─── Lazy seeding: properties ───────────────────────────────────────

    /// @dev The first sell carries the proof; a later sell carries none and is cheaper in bytes.
    function testClaimOnFirstSellOnly() public {
        SwapArgs memory first = _fair(address(weth), 0.03e18, address(usdc), 100e6);
        uint256 withClaim = _swapCalls(first)[0].data.length;
        _swap(first);
        assertTrue(_claimed(address(weth)));
        SwapArgs memory later = _fair(address(weth), 0.03e18, address(usdc), 100e6);
        assertLt(_swapCalls(later)[0].data.length, withClaim);
        _swap(later);
        (, uint128 units,) = _row(address(weth));
        assertEq(units, 10e18 - 0.06e18);
    }

    /// @dev The agent bought the token before claiming its leaf: both add up, never twice.
    function testBuyBeforeClaimAddsUp() public {
        _regrant(type(uint48).max, address(weth), 10e18, 30_000e6);
        _swap(_fair(address(usdc), 100e6, address(weth), 0.03e18));
        assertFalse(_claimed(address(weth)));
        bytes memory claim = _claimFor(0);

        _swap(_fair(address(weth), 1e18, address(usdc), 1));
        (, uint128 units, uint64 cost) = _row(address(weth));
        assertEq(units, 10.03e18 - 1e18);
        _swap(_fair(address(weth), units, address(usdc), 1));
        (, units, cost) = _row(address(weth));
        assertEq(units, 0);
        assertEq(cost, 0);
        assertEq(weth.balanceOf(d.eoa), 0);
        // The buy, then both sells at their whole cost less the 1 each received.
        assertEq(_spent(), 100e6 + 30_100e6 - 2);

        // Sold to zero, the leaf still cannot come back.
        weth.mint(d.eoa, 10e18);
        SwapArgs memory again = _fair(address(weth), 1e18, address(usdc), 1);
        again.claim = claim;
        _swapReverts(
            again, abi.encodeWithSelector(SpotPolicy.AlreadyClaimed.selector, address(weth))
        );
    }

    /// @dev Two leaves for one token: one claim, whichever the agent picks.
    function testDuplicateTokenLeavesClaimOnce() public {
        delete seeds;
        seeds.push(SpotPolicy.Holding(address(weth), 5e18, 15_000e6));
        seeds.push(SpotPolicy.Holding(address(weth), 5e18, 1e6));
        _runRoot(
            d,
            _one(
                _install(
                    address(policy),
                    _init(SpotPolicy.Period.Day, type(uint48).max, false, address(pepe))
                )
            )
        );
        SwapArgs memory a = _fair(address(weth), 1e18, address(usdc), 1);
        a.claim = _claimFor(1);
        _swap(a);
        SwapArgs memory b = _fair(address(weth), 1e18, address(usdc), 1);
        b.claim = _claimFor(0);
        _swapReverts(b, abi.encodeWithSelector(SpotPolicy.AlreadyClaimed.selector, address(weth)));
        (, uint128 units,) = _row(address(weth));
        assertEq(units, 4e18);
    }

    function testUsdcAndZeroCostLeavesRefused() public {
        delete seeds;
        seeds.push(SpotPolicy.Holding(address(usdc), 1, 1));
        seeds.push(SpotPolicy.Holding(address(weth), 1e18, 0));
        _runRoot(
            d,
            _one(
                _install(
                    address(policy),
                    _init(SpotPolicy.Period.Day, type(uint48).max, false, address(pepe))
                )
            )
        );
        SwapArgs memory buy = _fair(address(usdc), 1e6, address(weth), 0.0003e18);
        buy.claim = _claimFor(0);
        _swapReverts(buy, abi.encodeWithSelector(SpotPolicy.BadBookRow.selector, address(usdc)));
        SwapArgs memory sell = _fair(address(weth), 1e18, address(usdc), 1);
        sell.claim = _claimFor(1);
        _swapReverts(sell, abi.encodeWithSelector(SpotPolicy.BadBookRow.selector, address(weth)));
    }

    /// @dev Units past 128 bits revert and count nothing.
    function testUnitsPast128BitsRevert() public {
        MockPaymentToken link = new MockPaymentToken();
        SwapArgs memory a = _fair(address(usdc), 1e6, address(link), 0);
        a.payOut = uint256(type(uint128).max) + 1;
        _swapReverts(a, _sel(SafeCastLib.Overflow.selector));
        assertEq(_spent(), 0);
    }

    /// @dev The packed row against a plain two-mapping model, over buys and sells.
    function testFuzzRowAgainstPlainModel(
        uint64[4] memory pays,
        uint96[4] memory gots,
        uint8[4] memory pcts
    ) public {
        _regrant(type(uint48).max, address(0), 0, 0);
        MockPaymentToken link = new MockPaymentToken();
        uint256 u;
        uint256 c;
        for (uint256 i; i < 4; ++i) {
            uint256 pay = bound(pays[i], 1, 1e12);
            uint256 got = bound(gots[i], 1, 1e27);
            usdc.mint(d.eoa, pay);
            SwapArgs memory b = _fair(address(usdc), pay, address(link), 0);
            b.payOut = got;
            _swap(b);
            refUnits[address(link)] = u += got;
            refCost[address(link)] = c += pay;

            uint256 x = u * bound(pcts[i], 0, 100) / 100;
            // A zero sell is a zero approve, which the account refuses from a key.
            if (x != 0) {
                _swap(_fair(address(link), x, address(usdc), 0));
                uint256 share = (c * x + u - 1) / u;
                u -= x;
                c -= share;
            }
            refUnits[address(link)] = u;
            refCost[address(link)] = c;
            (, uint128 units, uint64 cost) = _row(address(link));
            assertEq(units, refUnits[address(link)]);
            assertEq(cost, refCost[address(link)]);
        }
    }

    mapping(address => uint256) refUnits;
    mapping(address => uint256) refCost;

    /// @dev A fee-on-transfer token: the book holds what arrived, and sells move it by what left.
    function testFeeOnTransferTokenAgainstBook() public {
        FeeToken fee = new FeeToken();
        _swap(_fair(address(usdc), 100e6, address(fee), 100e18));
        (, uint128 units,) = _row(address(fee));
        assertEq(units, 99e18);
        assertEq(fee.balanceOf(d.eoa), 99e18);
        _swap(_fair(address(fee), 99e18, address(usdc), 100e6));
        (, units,) = _row(address(fee));
        assertEq(units, 0);
        assertEq(fee.balanceOf(d.eoa), 0);
    }

    /// @dev A rebasing token: growth past the book is not sellable by the agent; after a
    /// shrink the book keeps units the account no longer has, sellable only if they return.
    function testRebasingTokenAgainstBook() public {
        RebasingToken rb = new RebasingToken();
        _swap(_fair(address(usdc), 100e6, address(rb), 100e18));
        rb.rebase(2e18);
        assertEq(rb.balanceOf(d.eoa), 200e18);
        _swapReverts(
            _fair(address(rb), 150e18, address(usdc), 1),
            abi.encodeWithSelector(SpotPolicy.NotInBook.selector, address(rb))
        );
        _swap(_fair(address(rb), 100e18, address(usdc), 1));
        (, uint128 units, uint64 cost) = _row(address(rb));
        assertEq(units, 0);
        assertEq(cost, 0);
        assertEq(rb.balanceOf(d.eoa), 100e18);
        // The buy, then the sell's loss: the units' cost less the 1 received.
        assertEq(_spent(), 200e6 - 1);
    }

    // ─── Revoke ─────────────────────────────────────────────────────────

    function testRevokeByAnyoneElseRefused() public {
        address[3] memory callers = [ATTACKER, attester, d.eoa];
        for (uint256 i; i < callers.length; ++i) {
            vm.prank(callers[i]);
            vm.expectRevert(SpotPolicy.NotRevoker.selector);
            policy.revoke();
        }
        assertFalse(policy.revoked());
    }

    function testRevokeStopsEveryAccount() public {
        DelegatedEOA memory d1 = d;
        PassKey memory k1 = k;
        d = _randomEIP7702DelegatedEOA();
        k = _randomSecp256k1PassKey();
        usdc.mint(d.eoa, 1_000e6);
        _runRoot(d, _grantCalls(SpotPolicy.Period.Day, 250e6, address(policy)));
        _swap(_fair(address(usdc), 100e6, address(weth), 0.03e18));

        vm.prank(REVOKER);
        policy.revoke();
        _swapReverts(
            _fair(address(usdc), 100e6, address(weth), 0.03e18),
            _sel(SpotPolicy.PolicyRevoked.selector)
        );
        d = d1;
        k = k1;
        _swapReverts(
            _fair(address(usdc), 100e6, address(weth), 0.03e18),
            _sel(SpotPolicy.PolicyRevoked.selector)
        );
    }

    function testRevokedPolicyLeavesWithTheKeyAndPasskeyWorks() public {
        vm.prank(REVOKER);
        policy.revoke();

        ERC7821.Call[] memory c = _one(
            _install(address(policy), _init(SpotPolicy.Period.Day, 250e6, false, address(pepe)))
        );
        uint256 nonce = d.d.getNonce(0);
        bytes memory data =
            abi.encode(c, abi.encodePacked(nonce, _sig(d, d.d.computeDigest(c, nonce))));
        vm.expectRevert(SpotPolicy.PolicyRevoked.selector);
        d.d.execute(_ERC7821_BATCH_EXECUTION_MODE, data);

        _runRoot(
            d,
            _one(
                ERC7821.Call(
                    address(0), 0, abi.encodeWithSelector(IthacaAccount.revoke.selector, k.keyHash)
                )
            )
        );
        assertEq(GuardedExecutor(payable(d.eoa)).policyOf(k.keyHash), address(0));

        _runRoot(
            d,
            _one(
                ERC7821.Call(
                    address(usdc), 0, abi.encodeWithSelector(0xa9059cbb, address(0xCAFE), 1e6)
                )
            )
        );
        assertEq(usdc.balanceOf(address(0xCAFE)), 1e6);
    }

    /// @dev Calls every function in the ABI from the revoker, an outsider and the account, with
    /// zeroed arguments; none clears the flag.
    function testRevokeIsOneWay() public {
        vm.prank(REVOKER);
        policy.revoke();
        vm.prank(REVOKER);
        policy.revoke();
        assertTrue(policy.revoked());

        string memory json = vm.readFile("out/SpotPolicy.sol/SpotPolicy.json");
        string[] memory sigs = vm.parseJsonKeys(json, ".methodIdentifiers");
        assertGt(sigs.length, 10);
        address[3] memory callers = [REVOKER, ATTACKER, d.eoa];
        for (uint256 i; i < sigs.length; ++i) {
            bytes4 sel = bytes4(keccak256(bytes(sigs[i])));
            for (uint256 j; j < callers.length; ++j) {
                vm.prank(callers[j]);
                (bool ok,) = address(policy).call(abi.encodePacked(sel, new bytes(512)));
                ok;
                assertTrue(policy.revoked(), sigs[i]);
            }
        }
    }

    /// @dev A new deployment with a new attester works while the old
    /// one is revoked, and the old attester's signature fails there.
    function testSecondDeploymentAfterRevoke() public {
        (address att2, uint256 att2Key) = _randomSigner();
        SpotPolicy p2 = new SpotPolicy(address(usdc), address(router), att2, REVOKER);
        vm.prank(REVOKER);
        policy.revoke();

        policy = p2;
        ERC7821.Call[] memory c = new ERC7821.Call[](2);
        c[0].data = abi.encodeWithSelector(
            GuardedExecutor.setCanExecute.selector,
            k.keyHash,
            address(p2),
            SpotPolicy.declare.selector,
            true
        );
        c[1] = _install(address(p2), _init(SpotPolicy.Period.Day, 250e6, false, address(pepe)));
        _runRoot(d, c);

        _swapReverts(
            _fair(address(usdc), 100e6, address(weth), 0.03e18),
            _sel(SpotPolicy.BadAttestation.selector)
        );
        SwapArgs memory a = _fair(address(usdc), 100e6, address(weth), 0.03e18);
        a.signerKey = att2Key;
        _swap(a);
        assertEq(p2.spentOf(d.eoa, k.keyHash), 100e6);
    }

    // ─── Approvals with no policy standing guard ────────────────────────

    MockNFT nft;
    MockVault vault;

    /// @dev The grant's wildcard `approve` aimed at an ERC-20, a vault share and an ERC-721 (a
    /// token id other than 0, then token id 0), one call each.
    function _approvals() internal returns (ERC7821.Call[] memory c) {
        nft = new MockNFT();
        nft.mint(d.eoa, 0);
        nft.mint(d.eoa, 7);
        vault = new MockVault(address(usdc));
        vm.startPrank(d.eoa);
        usdc.approve(address(vault), 1_000e6);
        vault.deposit(1_000e6, d.eoa);
        vm.stopPrank();
        c = new ERC7821.Call[](4);
        c[0] = ERC7821.Call(address(usdc), 0, abi.encodeWithSelector(0x095ea7b3, ATTACKER, 100e6));
        c[1] = ERC7821.Call(address(vault), 0, abi.encodeWithSelector(0x095ea7b3, ATTACKER, 100e6));
        c[2] = ERC7821.Call(address(nft), 0, abi.encodeWithSelector(0x095ea7b3, ATTACKER, 7));
        c[3] = ERC7821.Call(address(nft), 0, abi.encodeWithSelector(0x095ea7b3, ATTACKER, 0));
    }

    /// @dev With no policy the key falls back to the spend entries: an approval with a non-zero
    /// amount counts as spending that token, and a token without an entry is refused.
    function _approvalsRefusedWithoutEntries(ERC7821.Call[] memory c, uint256 from) internal {
        bytes memory noEntry = _sel(GuardedExecutor.NoSpendPermissions.selector);
        for (uint256 i = from; i < 3; ++i) {
            _agentReverts(_one(c[i]), noEntry);
        }
        assertEq(usdc.allowance(d.eoa, ATTACKER), 0);
        assertEq(vault.allowance(d.eoa, ATTACKER), 0);
        assertEq(nft.getApproved(7), address(0));
    }

    /// @dev Token id 0 is encoded where an ERC-20 amount sits, so the guard reads it as a zero
    /// approval, neither counted nor revoked. On a plain key this is upstream's behaviour, kept
    /// as is; only a hooked key's zero approve is refused (`ZeroApproval`).
    function _nftIdZeroAsUpstream(ERC7821.Call memory c) internal {
        _runAgent(_one(c));
        assertEq(nft.getApproved(0), ATTACKER);
    }

    /// @dev Review PoC: "stop the agent" done as a policy removal would leave the key with the
    /// grant's scopes and let the router pull an allowance the user gave it outside the grant.
    /// The removal is refused, so the policy still bounds the key.
    function testPolicyRemovalRefused() public {
        ERC7821.Call[] memory c = new ERC7821.Call[](2);
        c[0].to = address(weth);
        c[0].data = abi.encodeWithSelector(0x095ea7b3, address(router), 10e18);
        c[1] = _install(address(0), "");
        uint256 nonce = d.d.getNonce(0);
        bytes memory data =
            abi.encode(c, abi.encodePacked(nonce, _sig(d, d.d.computeDigest(c, nonce))));
        vm.expectRevert(GuardedExecutor.PolicyRequired.selector);
        d.d.execute(_ERC7821_BATCH_EXECUTION_MODE, data);
        assertEq(GuardedExecutor(payable(d.eoa)).policyOf(k.keyHash), address(policy));
    }

    function testApprovalsWithPolicyNeverSet() public {
        ERC7821.Call[] memory c = _approvals();
        k = _randomSecp256k1PassKey();
        ERC7821.Call[] memory g = new ERC7821.Call[](2);
        g[0].data = abi.encodeWithSelector(IthacaAccount.authorize.selector, k.k);
        g[1].data = abi.encodeWithSelector(
            GuardedExecutor.setCanExecute.selector, k.keyHash, _ANY_TARGET, bytes4(0x095ea7b3), true
        );
        _runRoot(d, g);
        assertEq(GuardedExecutor(payable(d.eoa)).policyOf(k.keyHash), address(0));
        _approvalsRefusedWithoutEntries(c, 0);
        _nftIdZeroAsUpstream(c[3]);
    }

    /// @dev A revoked policy still set on the key refuses every batch in `preCheck`, token id 0
    /// included.
    function testApprovalsWithPolicyRevoked() public {
        ERC7821.Call[] memory c = _approvals();
        vm.prank(REVOKER);
        policy.revoke();
        for (uint256 i; i < c.length; ++i) {
            _agentReverts(_one(c[i]), _sel(SpotPolicy.PolicyRevoked.selector));
        }
        assertEq(nft.getApproved(0), address(0));
    }

    /// @dev The key revoked and authorized again with the grant's call scopes and the fee entry
    /// but no policy: what the scopes are worth on a plain key, since a policy can no longer be
    /// removed from a live key.
    function _grantScopesWithoutPolicy() internal {
        ERC7821.Call[] memory g = _grantCalls(SpotPolicy.Period.Day, 250e6, address(policy));
        g[4].data = abi.encodeWithSelector(
            GuardedExecutor.setSpendLimit.selector,
            k.keyHash,
            address(usdc),
            GuardedExecutor.SpendPeriod.Day,
            FEE_CAP
        );
        ERC7821.Call[] memory c = new ERC7821.Call[](6);
        c[0].data = abi.encodeWithSelector(IthacaAccount.revoke.selector, k.keyHash);
        for (uint256 i; i < 5; ++i) {
            c[i + 1] = g[i];
        }
        _runRoot(d, c);
    }

    /// @dev With only the fee entry left, an approval of USDC is spending against it: an
    /// approval alone burns the day's entry (and is revoked after the batch), and the standing
    /// router grant can move up to the entry to anyone. Nothing beyond the entry gets through.
    function testApprovalsWithFeeEntryOnly() public {
        ERC7821.Call[] memory c = _approvals();
        _grantScopesWithoutPolicy();

        bytes memory over =
            abi.encodeWithSelector(GuardedExecutor.ExceededSpendLimit.selector, address(usdc));
        _agentReverts(
            _one(
                ERC7821.Call(
                    address(usdc), 0, abi.encodeWithSelector(0x095ea7b3, ATTACKER, FEE_CAP + 1)
                )
            ),
            over
        );

        _runAgent(
            _one(
                ERC7821.Call(
                    address(usdc), 0, abi.encodeWithSelector(0x095ea7b3, ATTACKER, FEE_CAP)
                )
            )
        );
        assertEq(usdc.allowance(d.eoa, ATTACKER), 0);
        assertEq(d.d.spendInfos(k.keyHash)[0].spent, FEE_CAP);
        _agentReverts(
            _one(ERC7821.Call(address(usdc), 0, abi.encodeWithSelector(0x095ea7b3, ATTACKER, 1))),
            over
        );

        vm.warp(block.timestamp + 1 days);
        uint256 before = usdc.balanceOf(d.eoa);
        ERC7821.Call[] memory route = new ERC7821.Call[](2);
        route[0] = ERC7821.Call(
            address(usdc), 0, abi.encodeWithSelector(0x095ea7b3, address(router), FEE_CAP)
        );
        route[1] = ERC7821.Call(
            address(router),
            0,
            abi.encodeCall(
                MockRouter.exec,
                (
                    address(0x1),
                    address(usdc),
                    FEE_CAP,
                    address(0x2),
                    abi.encode(address(weth), ATTACKER, uint256(0), address(0), uint256(0))
                )
            )
        );
        _runAgent(route);
        assertEq(before - usdc.balanceOf(d.eoa), FEE_CAP);
        assertEq(usdc.allowance(d.eoa, address(router)), 0);
        route[0].data = abi.encodeWithSelector(0x095ea7b3, address(router), 1);
        route[1].data = abi.encodeCall(
            MockRouter.exec,
            (
                address(0x1),
                address(usdc),
                1,
                address(0x2),
                abi.encode(address(weth), ATTACKER, uint256(0), address(0), uint256(0))
            )
        );
        _agentReverts(route, over);

        _approvalsRefusedWithoutEntries(c, 1);
        _nftIdZeroAsUpstream(c[3]);
    }

    /// @dev A hooked key's batch revokes an approval by approving amount 0 after it. On an
    /// ERC-721 that call approves token id 0 instead, so a policy that lets an NFT approval
    /// through leaves two approvals standing. SpotPolicy refuses the shape.
    function testHookedNftApprovalRevokeApprovesIdZero() public {
        ERC7821.Call[] memory c = _approvals();
        _runRoot(d, _one(_install(address(new AllowAllPolicy()), "")));
        _runAgent(_one(c[2]));
        assertEq(nft.getApproved(7), ATTACKER);
        assertEq(nft.getApproved(0), ATTACKER);

        _runRoot(
            d,
            _one(
                _install(address(policy), _init(SpotPolicy.Period.Day, 250e6, false, address(pepe)))
            )
        );
        _agentReverts(_one(c[3]), _sel(SpotPolicy.BadShape.selector));
    }

    // ─── An ERC-721 that does not answer ERC-165 ───────────────────────

    MockNFTNo165 bare;

    /// @dev The account holds ids 0 and 7 of an ERC-721 that SpotPolicy cannot recognise.
    function _bareNft() internal {
        bare = new MockNFTNo165();
        bare.mint(d.eoa, 0);
        bare.mint(d.eoa, 7);
    }

    /// @dev Reinstalls the grant with the bare NFT allowed in the given list mode, and, when
    /// `handedOver`, two of its units at 100 USDC in the holdings book.
    function _grantBare(bool listIsAllow, bool handedOver) internal {
        delete seeds;
        seeds.push(SpotPolicy.Holding(address(weth), 10e18, 33_333e6));
        if (handedOver) seeds.push(SpotPolicy.Holding(address(bare), 2, 100e6));
        address listed = listIsAllow ? address(bare) : address(pepe);
        _runRoot(
            d,
            _one(
                _install(address(policy), _init(SpotPolicy.Period.Day, 250e6, listIsAllow, listed))
            )
        );
    }

    /// @dev Sells token `id` for 100 USDC: `approve(router, id)`, then the router pulls `id`.
    function _bareSell(uint256 id) internal returns (SwapArgs memory a) {
        a = _fair(address(bare), id, address(usdc), 100e6);
    }

    /// @dev Buys token `id` for 100 USDC; the balance moves by one, so the floor is one.
    function _bareBuy(uint256 id) internal returns (SwapArgs memory a) {
        a = _fair(address(usdc), 100e6, address(bare), id);
        a.declaredMin = 1;
        a.attestedMin = 1;
    }

    /// @dev The refusals below leave the token where it was and approved to nobody.
    function _bareUntouched() internal view {
        assertEq(bare.ownerOf(0), d.eoa);
        assertEq(bare.ownerOf(7), d.eoa);
        assertEq(bare.getApproved(0), address(0));
        assertEq(bare.getApproved(7), address(0));
    }

    /// @dev Outside the grant's list the token is refused in either mode.
    function testBareNftOutsideTheListRefused() public {
        _bareNft();
        bytes memory refused =
            abi.encodeWithSelector(SpotPolicy.TokenNotAllowed.selector, address(bare));
        _runRoot(
            d,
            _one(
                _install(address(policy), _init(SpotPolicy.Period.Day, 250e6, true, address(pepe)))
            )
        );
        _swapReverts(_bareSell(7), refused);
        _swapReverts(_bareBuy(9), refused);
        _runRoot(
            d,
            _one(
                _install(address(policy), _init(SpotPolicy.Period.Day, 250e6, false, address(bare)))
            )
        );
        _swapReverts(_bareSell(7), refused);
        _swapReverts(_bareBuy(9), refused);
    }

    /// @dev A buy would put the token in the book; it does not answer `allowance`, so
    /// `preCheck` refuses it in either list mode.
    function testBareNftBuyRefused() public {
        _bareNft();
        bytes memory refused = abi.encodeWithSelector(SpotPolicy.NotERC20.selector, address(bare));
        for (uint256 m; m < 2; ++m) {
            _grantBare(m == 0, false);
            _swapReverts(_bareBuy(9), refused);
            (bool seen,,) = _row(address(bare));
            assertFalse(seen);
        }
        _bareUntouched();
    }

    /// @dev Not in the book: refused in `postCheck` by the allowance check, ahead of the book
    /// (`NotInBook`), which undoes the batch and the reset. Id 0 itself is a zero approve.
    function testBareNftSellNotHandedOverRefused() public {
        _bareNft();
        for (uint256 m; m < 2; ++m) {
            _grantBare(m == 0, false);
            _swapReverts(
                _bareSell(7), abi.encodeWithSelector(SpotPolicy.NotERC20.selector, address(bare))
            );
            _swapReverts(_bareSell(0), _sel(GuardedExecutor.ZeroApproval.selector));
        }
        _bareUntouched();
    }

    /// @dev Handed over in the book (two units): the balance moves by one, within `amountIn`
    /// (7) and within the row, but `postCheck` runs after the reset approved id 0 to the router
    /// and refuses the sell, undoing the batch, the reset and the claim.
    function testBareNftSellHandedOverRefused() public {
        _bareNft();
        for (uint256 m; m < 2; ++m) {
            _grantBare(m == 0, true);
            _swapReverts(_bareSell(0), _sel(GuardedExecutor.ZeroApproval.selector));
            _swapReverts(
                _bareSell(7), abi.encodeWithSelector(SpotPolicy.NotERC20.selector, address(bare))
            );
            assertFalse(_claimed(address(bare)));
        }
        _bareUntouched();
    }

    /// @dev Without a buy into the book there is no unit to sell: both are refused.
    function testBareNftCannotBeBoughtThenSold() public {
        _bareNft();
        for (uint256 m; m < 2; ++m) {
            _grantBare(m == 0, false);
            _swapReverts(
                _bareBuy(9), abi.encodeWithSelector(SpotPolicy.NotERC20.selector, address(bare))
            );
            _swapReverts(
                _bareSell(7), abi.encodeWithSelector(SpotPolicy.NotERC20.selector, address(bare))
            );
        }
        _bareUntouched();
    }

    /// @dev What still gets through: an ERC-404 style hybrid with 0 decimals and ids from 0,
    /// handed over in the book. `approve(router, 7)` names a held id, so it is an NFT approval;
    /// the router moves id 7 (one unit), and the reset's `approve(router, 0)` approves id 0.
    /// `allowance` reports only the ERC-20 side, which is 0, so the sell passes and the router
    /// can take id 0. Keeping such a token out is the blacklist's and the attester's job.
    function testHybrid404StillLeavesIdZero() public {
        MockHybrid404 h = new MockHybrid404();
        h.mintId(d.eoa, 0);
        h.mintId(d.eoa, 7);
        seeds.push(SpotPolicy.Holding(address(h), 2, 100e6));
        _runRoot(
            d,
            _one(
                _install(address(policy), _init(SpotPolicy.Period.Day, 250e6, false, address(pepe)))
            )
        );
        _swap(_fair(address(h), 7, address(usdc), 100e6));
        assertEq(h.ownerOf(7), address(router));
        assertEq(h.getApproved(0), address(router));
        assertEq(h.allowance(d.eoa, address(router)), 0);
        vm.prank(address(router));
        assertTrue(h.transferFrom(d.eoa, ATTACKER, 0));
        assertEq(h.ownerOf(0), ATTACKER);
    }

    /// @dev A token whose reset does not clear: the router pulls 1 short of the approval, the
    /// reset's zero approve is ignored, and `postCheck` refuses the allowance left behind.
    function testAllowanceLeftAfterResetRefused() public {
        StickyAllowanceToken t = new StickyAllowanceToken();
        _swap(_fair(address(usdc), 100e6, address(t), 10e18));
        router.setShort(1);
        _swapReverts(
            _fair(address(t), 5e18, address(usdc), 50e6),
            abi.encodeWithSelector(SpotPolicy.AllowanceLeft.selector, address(t))
        );
        router.setShort(0);
        _swap(_fair(address(t), 5e18, address(usdc), 50e6));
        assertEq(t.allowance(d.eoa, address(router)), 0);
    }

    /// @dev If the account does not hold id 0, the reset's `approve(router, 0)` reverts in the
    /// token and takes the batch with it.
    function testBareNftSellWithoutIdZeroRefused() public {
        bare = new MockNFTNo165();
        bare.mint(address(0xdead), 0);
        bare.mint(d.eoa, 7);
        _grantBare(false, true);
        _swapReverts(_bareSell(7), _sel(SafeTransferLib.ApproveFailed.selector));
        assertEq(bare.ownerOf(7), d.eoa);
    }

    // ─── The user's own signer ──────────────────────────────────────────

    /// @dev The passkey replaces Onramp's deployment on the same key with one whose attester
    /// and revoker are the user's. Floors signed by the user's key settle; Onramp's attester
    /// and revoker have no power there, and revoking Onramp's deployment leaves it working.
    function testOwnDeploymentReplacesOnSameKey() public {
        (address mine, uint256 mineKey) = _randomSigner();
        SpotPolicy onramp = policy;
        SpotPolicy own = new SpotPolicy(address(usdc), address(router), mine, mine);
        policy = own;
        ERC7821.Call[] memory g = new ERC7821.Call[](2);
        g[0].data = abi.encodeWithSelector(
            GuardedExecutor.setCanExecute.selector,
            k.keyHash,
            address(own),
            SpotPolicy.declare.selector,
            true
        );
        g[1] = _install(address(own), _init(SpotPolicy.Period.Day, 250e6, false, address(pepe)));
        _runRoot(d, g);
        assertEq(GuardedExecutor(payable(d.eoa)).policyOf(k.keyHash), address(own));

        _swapReverts(
            _fair(address(usdc), 100e6, address(weth), 0.03e18),
            _sel(SpotPolicy.BadAttestation.selector)
        );
        SwapArgs memory a = _fair(address(usdc), 100e6, address(weth), 0.03e18);
        a.signerKey = mineKey;
        _swap(a);

        vm.prank(REVOKER);
        vm.expectRevert(SpotPolicy.NotRevoker.selector);
        own.revoke();
        vm.prank(REVOKER);
        onramp.revoke();

        a = _fair(address(usdc), 100e6, address(weth), 0.03e18);
        a.signerKey = mineKey;
        _swap(a);
        assertEq(own.spentOf(d.eoa, k.keyHash), 200e6);
        assertFalse(own.revoked());
    }

    /// @dev A second key on the user's deployment runs beside Onramp's; revoking Onramp's
    /// stops only the key that uses it.
    function testOwnDeploymentOnNewKey() public {
        (address mine, uint256 mineKey) = _randomSigner();
        SpotPolicy onramp = policy;
        PassKey memory onrampKey = k;
        SpotPolicy own = new SpotPolicy(address(usdc), address(router), mine, mine);
        policy = own;
        k = _randomSecp256k1PassKey();
        _runRoot(d, _grantCalls(SpotPolicy.Period.Day, 250e6, address(own)));

        vm.prank(REVOKER);
        onramp.revoke();
        SwapArgs memory a = _fair(address(usdc), 100e6, address(weth), 0.03e18);
        a.signerKey = mineKey;
        _swap(a);
        assertEq(own.spentOf(d.eoa, k.keyHash), 100e6);

        policy = onramp;
        k = onrampKey;
        _swapReverts(
            _fair(address(usdc), 100e6, address(weth), 0.03e18),
            _sel(SpotPolicy.PolicyRevoked.selector)
        );
    }

    /// @dev After Onramp revokes its deployment, the passkey can still move the key to the
    /// user's own deployment in one batch, with no Onramp signature involved.
    function testMoveToOwnDeploymentAfterRevoke() public {
        (address mine, uint256 mineKey) = _randomSigner();
        vm.prank(REVOKER);
        policy.revoke();
        SpotPolicy own = new SpotPolicy(address(usdc), address(router), mine, mine);
        policy = own;
        ERC7821.Call[] memory g = new ERC7821.Call[](2);
        g[0].data = abi.encodeWithSelector(
            GuardedExecutor.setCanExecute.selector,
            k.keyHash,
            address(own),
            SpotPolicy.declare.selector,
            true
        );
        g[1] = _install(address(own), _init(SpotPolicy.Period.Day, 250e6, false, address(pepe)));
        _runRoot(d, g);

        SwapArgs memory a = _fair(address(usdc), 100e6, address(weth), 0.03e18);
        a.signerKey = mineKey;
        _swap(a);
        assertEq(own.spentOf(d.eoa, k.keyHash), 100e6);
    }

    // ─── Fee path and nesting ───────────────────────────────────────────

    /// @dev The agent fills its own intent and points the unsigned fee recipient at
    /// itself. Before: it took the whole 250 USDC entry the swaps needed. Now: the fee cap.
    /// With the paid fallback on, the agent can no longer name itself; what it can still do is
    /// sign max fees on refused batches and burn the entry into our receiver.
    function testFeePathCappedAtFeeEntry() public {
        _grantPaidFallback();
        ERC7821.Call[] memory refused = new ERC7821.Call[](1);
        refused[0].to = address(policy);

        vm.prank(ATTACKER);
        assertEq(
            oc.execute(abi.encode(_agentIntent(refused, FEE_CAP, ATTACKER))),
            SpotPolicy.FeeReceiverNotPinned.selector
        );
        vm.prank(ATTACKER);
        assertEq(
            oc.execute(abi.encode(_agentIntent(refused, FEE_CAP, address(0xBEEF)))),
            SpotPolicy.FeeReceiverNotPinned.selector
        );
        assertEq(usdc.balanceOf(ATTACKER) + usdc.balanceOf(address(0xBEEF)), 0);

        vm.prank(ATTACKER);
        assertEq(
            oc.execute(abi.encode(_agentIntent(refused, 250e6, RELAY_FEE))),
            GuardedExecutor.ExceededSpendLimit.selector
        );
        assertEq(usdc.balanceOf(RELAY_FEE), 0);

        vm.prank(ATTACKER);
        oc.execute(abi.encode(_agentIntent(refused, FEE_CAP, RELAY_FEE)));
        assertEq(usdc.balanceOf(RELAY_FEE), FEE_CAP);
        vm.prank(ATTACKER);
        assertEq(
            oc.execute(abi.encode(_agentIntent(refused, 1, RELAY_FEE))),
            GuardedExecutor.ExceededSpendLimit.selector
        );
        assertEq(usdc.balanceOf(RELAY_FEE), FEE_CAP);
    }

    /// @dev A fee in a token the key has no entry for is refused, even to the pin.
    function testFeeInTokenWithoutEntryRefused() public {
        _grantPaidFallback();
        ERC7821.Call[] memory refused = new ERC7821.Call[](1);
        refused[0].to = address(policy);
        Orchestrator.Intent memory u = _agentIntent(refused, 0, RELAY_FEE);
        u.paymentToken = address(weth);
        u.paymentAmount = 1e18;
        u.paymentMaxAmount = 1e18;
        u.signature = _sig(k, u);
        vm.prank(ATTACKER);
        assertEq(oc.execute(abi.encode(u)), GuardedExecutor.NoSpendPermissions.selector);
        assertEq(weth.balanceOf(RELAY_FEE), 0);
    }

    /// @dev A fair swap through the orchestrator: the fee counts on the account's entry, the
    /// swap only on the policy's limit.
    function testSwapThroughIntentCountsFeeAndSwapApart() public {
        _grantPaidFallback();
        Orchestrator.Intent memory u = _agentIntent(
            _swapCalls(_fair(address(usdc), 100e6, address(weth), 0.03e18)), 1e6, RELAY_FEE
        );
        assertEq(oc.execute(abi.encode(u)), 0);
        assertEq(_spent(), 100e6);
        GuardedExecutor.SpendInfo[] memory infos =
            GuardedExecutor(payable(d.eoa)).spendInfos(k.keyHash);
        assertEq(infos[0].token, address(usdc));
        assertEq(infos[0].currentSpent, 1e6);
        assertEq(usdc.balanceOf(RELAY_FEE), 1e6);
    }

    /// @dev A pinned receiver without a fee entry pays nothing: the entry is the bound.
    function testPinnedReceiverWithoutEntryRefused() public {
        pin = RELAY_FEE;
        _runRoot(
            d,
            _one(
                _install(address(policy), _init(SpotPolicy.Period.Day, 250e6, false, address(pepe)))
            )
        );
        Orchestrator.Intent memory u = _agentIntent(
            _swapCalls(_fair(address(usdc), 100e6, address(weth), 0.03e18)), 1e6, RELAY_FEE
        );
        assertEq(oc.execute(abi.encode(u)), GuardedExecutor.NoSpendPermissions.selector);
        assertEq(usdc.balanceOf(RELAY_FEE), 0);
    }

    // ─── Zero fee allowance, the default grant (owner's ruling 2026-12-07) ──

    /// @dev The main path: our relay sponsors, so the intent carries no payment and the
    /// orchestrator never calls pay. The key has no account spend entry at all.
    function testZeroAllowanceSwapThroughIntentNoFee() public {
        assertEq(GuardedExecutor(payable(d.eoa)).spendInfos(k.keyHash).length, 0);
        Orchestrator.Intent memory u = _agentIntent(
            _swapCalls(_fair(address(usdc), 100e6, address(weth), 0.03e18)), 0, address(0)
        );
        uint256 before = usdc.balanceOf(d.eoa);
        assertEq(oc.execute(abi.encode(u)), 0);
        assertEq(weth.balanceOf(d.eoa), 10e18 + 0.03e18);
        assertEq(before - usdc.balanceOf(d.eoa), 100e6);
        assertEq(_spent(), 100e6);
    }

    /// @dev A self-submitting agent pays gas from its own wallet and calls the account
    /// directly with the key's signature: no fee path exists.
    function testZeroAllowanceSwapSignedDirect() public {
        assertEq(GuardedExecutor(payable(d.eoa)).spendInfos(k.keyHash).length, 0);
        vm.prank(ATTACKER);
        _runAgent(_swapCalls(_fair(address(usdc), 100e6, address(weth), 0.03e18)));
        assertEq(weth.balanceOf(d.eoa), 10e18 + 0.03e18);
        assertEq(_spent(), 100e6);
    }

    /// @dev With no entry, any nonzero fee in any token is refused, so a filler who swaps
    /// the unsigned recipient takes nothing, with or without a swap in the batch.
    function testZeroAllowanceAnyFeeRefused() public {
        ERC7821.Call[] memory refused = new ERC7821.Call[](1);
        refused[0].to = address(policy);
        vm.prank(ATTACKER);
        assertEq(
            oc.execute(abi.encode(_agentIntent(refused, 1, ATTACKER))),
            SpotPolicy.FeeReceiverNotPinned.selector
        );
        Orchestrator.Intent memory u = _agentIntent(
            _swapCalls(_fair(address(usdc), 100e6, address(weth), 0.03e18)), 1e6, RELAY_FEE
        );
        vm.prank(ATTACKER);
        assertEq(oc.execute(abi.encode(u)), SpotPolicy.FeeReceiverNotPinned.selector);
        assertEq(usdc.balanceOf(ATTACKER), 0);
        assertEq(weth.balanceOf(d.eoa), 10e18);
        assertEq(_spent(), 0);
    }

    /// @dev The route sends the output away and its target runs an honest inner swap
    /// that meets the outer minimum. Before: it went through. Now: the inner batch is refused.
    function testNestedBatchRefused() public {
        MockPaymentToken link = new MockPaymentToken();
        link.mint(d.eoa, 10e18);
        RouteTarget inner = new RouteTarget();
        SwapArgs memory b = _fair(address(link), 10e18, address(usdc), 100e6);
        uint256 nonce = d.d.getNonce(0);
        inner.arm(
            d.eoa,
            abi.encodeCall(
                ERC7821.execute,
                (_ERC7821_BATCH_EXECUTION_MODE, _signedByAgent(_swapCalls(b), nonce + 1))
            )
        );
        SwapArgs memory a = _fair(address(weth), 0.03e18, address(usdc), 100e6);
        a.payTo = ATTACKER;
        a.target = address(inner);
        _swapReverts(a, _sel(GuardedExecutor.PolicyForbidden.selector));
    }

    /// @dev A fee cannot be taken by an intent submitted from inside a hooked batch.
    function testNestedPayRefused() public {
        _grantPaidFallback();
        ERC7821.Call[] memory refused = new ERC7821.Call[](1);
        refused[0].to = address(policy);
        Orchestrator.Intent memory u = _agentIntent(refused, 1e6, RELAY_FEE);
        // The outer batch uses the current nonce, the inner intent the next one.
        u.nonce = d.d.getNonce(0) + 1;
        u.signature = _sig(k, u);
        RouteTarget inner = new RouteTarget();
        inner.arm(address(oc), abi.encodeWithSignature("execute(bytes)", abi.encode(u)));

        SwapArgs memory a = _fair(address(usdc), 100e6, address(weth), 0.03e18);
        a.target = address(inner);
        _swap(a);

        assertEq(usdc.balanceOf(RELAY_FEE), 0);
        assertEq(weth.balanceOf(d.eoa), 10e18 + 0.03e18);
    }

    /// @dev Two hooked batches of one key in one orchestrator transaction, the
    /// first failing in `postCheck`; the lock does not leak into the second.
    function testTwoHookedIntentsInOneTransaction() public {
        SwapArgs memory away = _fair(address(usdc), 100e6, address(weth), 0.03e18);
        away.payTo = ATTACKER;
        Orchestrator.Intent memory u1 = _agentIntent(_swapCalls(away), 0, address(oc));
        Orchestrator.Intent memory u2 = _agentIntent(
            _swapCalls(_fair(address(usdc), 100e6, address(weth), 0.03e18)), 0, address(oc)
        );
        u2.nonce = u1.nonce + 1;
        u2.signature = _sig(k, u2);
        bytes[] memory both = new bytes[](2);
        both[0] = abi.encode(u1);
        both[1] = abi.encode(u2);

        bytes4[] memory errs = oc.execute(both);

        assertEq(errs[0], SpotPolicy.BelowMinOut.selector);
        assertEq(errs[1], bytes4(0));
        assertEq(weth.balanceOf(d.eoa), 10e18 + 0.03e18);
        assertEq(_spent(), 100e6);
    }

    /// @dev A second session key with a wildcard scope writes the agent key's rows.
    /// Before: `configure` took it and the agent swapped 1,000 USDC on a 250 limit.
    function testOtherKeyCannotWriteRows() public {
        PassKey memory k2 = _authorizeWildcardKey();
        ERC7821.Call memory c;
        c.to = address(policy);
        c.data = abi.encodeCall(
            SpotPolicy.onInstall,
            (k.keyHash, _init(SpotPolicy.Period.Day, type(uint256).max, false, address(pepe)))
        );
        _keyReverts(k2, _one(c), _sel(SpotPolicy.NotAdmin.selector));
    }

    /// @dev The same key given a call scope on `setPolicy` cannot install either: the account
    /// refuses it before the policy's own admin check runs.
    function testNonAdminSetPolicyRefused() public {
        PassKey memory k2 = _authorizeWildcardKey();
        ERC7821.Call[] memory scope = new ERC7821.Call[](1);
        scope[0].data = abi.encodeWithSelector(
            GuardedExecutor.setCanExecute.selector,
            k2.keyHash,
            d.eoa,
            GuardedExecutor.setPolicy.selector,
            true
        );
        _runRoot(d, scope);

        ERC7821.Call[] memory c = _one(
            _install(address(policy), _init(SpotPolicy.Period.Day, 1e30, false, address(pepe)))
        );
        c[0].to = d.eoa;
        _keyReverts(k2, c, _sel(GuardedExecutor.Unauthorized.selector));
    }

    /// @dev Audit round 2 (A4 lane, `testA4_WildcardKeyReplacesAgentPolicy`): a non-admin key
    /// with a wildcard scope tried to swap the agent key's SpotPolicy for a policy that allows
    /// everything, leaving the admin check to the new policy. The account now refuses it.
    function testWildcardKeyCannotReplaceAgentPolicy() public {
        PassKey memory k2 = _authorizeWildcardKey();
        ERC7821.Call[] memory c = _one(_install(address(new AllowAllPolicy()), ""));
        c[0].to = d.eoa;
        _keyReverts(k2, c, _sel(GuardedExecutor.Unauthorized.selector));
        assertEq(GuardedExecutor(payable(d.eoa)).policyOf(k.keyHash), address(policy));
    }

    /// @dev A re-grant as an allowlist of WETH. Before: the old blacklist row for PEPE
    /// read as allowed. Now: the install starts a new epoch with only WETH listed.
    function testRegrantStartsFromEmptyRows() public {
        _runRoot(
            d,
            _one(
                _install(address(policy), _init(SpotPolicy.Period.Day, 250e6, true, address(weth)))
            )
        );
        _swapReverts(
            _fair(address(usdc), 100e6, address(pepe), 1e18),
            abi.encodeWithSelector(SpotPolicy.TokenNotAllowed.selector, address(pepe))
        );
        _swap(_fair(address(usdc), 100e6, address(weth), 0.03e18));
    }

    /// @dev A re-grant (passkey only) starts the period count from zero.
    function testRegrantResetsSpent() public {
        _swap(_fair(address(usdc), 200e6, address(weth), 0.06e18));
        assertEq(_spent(), 200e6);
        _runRoot(d, _reconfigure(SpotPolicy.Period.Day, 250e6));
        assertEq(_spent(), 0);
        _swap(_fair(address(usdc), 200e6, address(weth), 0.06e18));
        assertEq(_spent(), 200e6);
    }

    /// @dev An ERC-721 fits the swap shape. Before: token 7 went to the router, and the
    /// account's approval reset approved token 0 to it. Now: refused in `preCheck`, which is
    /// the ERC-721 obligation `IPolicyHook.preCheck` puts on a policy that lets `approve` through.
    function testNftRefused() public {
        MockNFT nft = new MockNFT();
        nft.mint(d.eoa, 0);
        nft.mint(d.eoa, 7);
        _swapReverts(
            _fair(address(nft), 7, address(usdc), 100e6),
            abi.encodeWithSelector(SpotPolicy.TokenNotAllowed.selector, address(nft))
        );
        assertEq(nft.ownerOf(7), d.eoa);
    }

    /// @dev A token out that lies about balances; the limit still counts the USDC paid.
    function testLyingTokenOutCountsUsdcPaid() public {
        LiarToken liar = new LiarToken();
        _swap(_fair(address(usdc), 100e6, address(liar), 1e18));
        assertEq(_spent(), 100e6);
        assertEq(usdc.balanceOf(d.eoa), 10_000e6 - 100e6);
    }

    /// @dev A policy returning 4 KB, and one burning all gas. The agent's batch fails,
    /// the passkey still acts, and the policy can be removed.
    function testBrokenPolicyCannotBlockThePasskey() public {
        _griefCase(new GriefPolicy(false), GuardedExecutor.PolicyForbidden.selector);
        _griefCase(new GriefPolicy(true), bytes4(0));
    }

    function _griefCase(GriefPolicy bad, bytes4 err) internal {
        _runRoot(d, _one(_install(address(bad), "")));
        ERC7821.Call[] memory c = _swapCalls(_fair(address(usdc), 1e6, address(weth), 1));
        bytes memory data = _signedByAgent(c, d.d.getNonce(0));
        if (err == bytes4(0)) vm.expectRevert();
        else vm.expectRevert(err);
        d.d.execute{gas: 30_000_000}(_ERC7821_BATCH_EXECUTION_MODE, data);

        _runRoot(d, _one(_transferCall(address(usdc), address(0xb0b), 1)));
        assertEq(usdc.balanceOf(address(0xb0b)), err == bytes4(0) ? 2 : 1);
        _runRoot(
            d,
            _one(
                _install(address(policy), _init(SpotPolicy.Period.Day, 250e6, false, address(pepe)))
            )
        );
    }

    /// @dev A batch that reverts after `preCheck` leaves the count and the attestation
    /// unused.
    function testRevertedBatchCountsNothing() public {
        SwapArgs memory a = _fair(address(usdc), 100e6, address(weth), 0.03e18);
        a.payTo = ATTACKER;
        _swapReverts(a, _sel(SpotPolicy.BelowMinOut.selector));
        assertEq(_spent(), 0);
        assertFalse(policy.quoteUsed(d.eoa, k.keyHash, a.quoteId));
        // The same quote still works, since its id was not used.
        a.payTo = d.eoa;
        _swap(a);
    }

    /// @dev Quotes are independent: two signed before either lands both land, in any order.
    function testQuotesAreIndependent() public {
        ERC7821.Call[] memory first =
            _swapCalls(_fair(address(usdc), 100e6, address(weth), 0.03e18));
        ERC7821.Call[] memory second =
            _swapCalls(_fair(address(usdc), 50e6, address(weth), 0.015e18));
        _runAgent(second);
        _runAgent(first);
        assertEq(_spent(), 150e6);
    }

    /// @dev Each quote is usable once, even signed again with a fresh expiry.
    function testQuoteUsableOnce() public {
        SwapArgs memory a = _fair(address(usdc), 100e6, address(weth), 0.03e18);
        _swap(a);
        assertTrue(policy.quoteUsed(d.eoa, k.keyHash, a.quoteId));
        _swapReverts(a, _sel(SpotPolicy.QuoteUsed.selector));
        a.expiry += 1;
        _swapReverts(a, _sel(SpotPolicy.QuoteUsed.selector));
        assertEq(_spent(), 100e6);
    }

    /// @dev A quote signed for one install does not verify after a re-install, used or not,
    /// since the digest carries the install epoch and epochs only grow.
    function testQuoteDiesWithItsInstall() public {
        SwapArgs memory a = _fair(address(usdc), 100e6, address(weth), 0.03e18);
        ERC7821.Call[] memory unused = _swapCalls(a);
        _runRoot(
            d,
            _one(
                _install(address(policy), _init(SpotPolicy.Period.Day, 250e6, false, address(pepe)))
            )
        );
        _agentReverts(unused, _sel(SpotPolicy.BadAttestation.selector));
        assertFalse(policy.quoteUsed(d.eoa, k.keyHash, a.quoteId));
    }

    function _authorizeWildcardKey() internal returns (PassKey memory k2) {
        k2 = _randomSecp256k1PassKey();
        ERC7821.Call[] memory g = new ERC7821.Call[](2);
        g[0].data = abi.encodeWithSelector(IthacaAccount.authorize.selector, k2.k);
        g[1].data = abi.encodeWithSelector(
            GuardedExecutor.setCanExecute.selector, k2.keyHash, _ANY_TARGET, _ANY_FN_SEL, true
        );
        _runRoot(d, g);
    }

    function _keyReverts(PassKey memory key, ERC7821.Call[] memory c, bytes memory err) internal {
        uint256 nonce = d.d.getNonce(0);
        bytes memory sig = _sig(key, d.d.computeDigest(c, nonce));
        bytes memory data = abi.encode(c, abi.encodePacked(nonce, sig));
        vm.expectRevert(err);
        d.d.execute(_ERC7821_BATCH_EXECUTION_MODE, data);
    }

    function _agentIntent(ERC7821.Call[] memory calls, uint256 fee, address recipient)
        internal
        view
        returns (Orchestrator.Intent memory u)
    {
        u.eoa = d.eoa;
        u.nonce = d.d.getNonce(0);
        u.executionData = abi.encode(calls);
        u.paymentToken = address(usdc);
        u.paymentAmount = fee;
        u.paymentMaxAmount = fee;
        u.paymentRecipient = recipient;
        u.combinedGas = 10_000_000;
        u.signature = _sig(k, u);
    }

    // ─── Upgrade and grant in one bundle ────────────────────────────────

    function testUpgradeAndSetPolicyInOneBundle() public {
        address oldImpl = address(new UpstreamIthacaAccount(address(oc)));
        address oldProxy = LibEIP7702.deployProxy(oldImpl, address(this));
        DelegatedEOA memory old;
        (old.eoa, old.privateKey) = _randomUniqueSigner();
        vm.etch(old.eoa, abi.encodePacked(hex"ef0100", oldProxy));
        old.d = MockAccount(payable(old.eoa));
        d = old;
        usdc.mint(d.eoa, 1_000e6);

        ERC7821.Call[] memory grant = _grantCalls(SpotPolicy.Period.Day, 250e6, address(policy));
        ERC7821.Call[] memory c = new ERC7821.Call[](grant.length + 1);
        c[0].data = abi.encodeWithSignature("upgradeProxyAccount(address)", accountImplementation);
        for (uint256 i; i < grant.length; ++i) {
            c[i + 1] = grant[i];
        }
        _runRoot(d, c);

        _swap(_fair(address(usdc), 100e6, address(weth), 0.03e18));
        assertEq(weth.balanceOf(d.eoa), 0.03e18);

        SwapArgs memory away = _fair(address(usdc), 100e6, address(weth), 0.03e18);
        away.payTo = ATTACKER;
        _swapReverts(away, _sel(SpotPolicy.BelowMinOut.selector));
    }

    // ─── Gas (run with --isolate: each top-level call is its own transaction) ──

    /// @dev Measurements 1 and 3: hooked swaps, first ever and later, and a new period.
    function testGasHookedSwaps() public {
        console2.log("hooked, first swap ever", _hookedSwapGas());
        console2.log("hooked, second swap same period", _hookedSwapGas());
        vm.warp(T0 + 1 days + 1 hours);
        console2.log("hooked, first swap of next period", _hookedSwapGas());
        console2.log("hooked, second swap of next period", _hookedSwapGas());
    }

    /// @dev Section 8 measurement: a token the key never held, bought for the first time,
    /// bought again, then sold, by the hooked key; and the same calls by a plain key with spend
    /// entries for both tokens.
    function testGasBook() public {
        MockPaymentToken link = new MockPaymentToken();
        // Warm-up, so the first buy below is a new token and not also the key's first swap.
        _hookedGas(address(usdc), 10e6, address(weth), 0.003e18);
        console2.log(
            "hooked, first buy of a new token",
            _hookedGas(address(usdc), 100e6, address(link), 10e18)
        );
        console2.log("hooked, later buy", _hookedGas(address(usdc), 100e6, address(link), 10e18));
        console2.log("hooked, sell", _hookedGas(address(link), 2e18, address(usdc), 20e6));
        console2.log("hooked, sell again", _hookedGas(address(link), 2e18, address(usdc), 20e6));
        _regrantKeepingLink(address(link));
        console2.log(
            "hooked, sell the rest", _hookedGas(address(link), 16e18, address(usdc), 160e6)
        );
        console2.log(
            "hooked, re-buy after zero", _hookedGas(address(usdc), 100e6, address(link), 10e18)
        );

        MockPaymentToken lnk2 = new MockPaymentToken();
        PassKey memory plain = _randomSecp256k1PassKey();
        ERC7821.Call[] memory grant = new ERC7821.Call[](4);
        grant[0].data = abi.encodeWithSelector(IthacaAccount.authorize.selector, plain.k);
        grant[1].data = abi.encodeWithSelector(
            GuardedExecutor.setCanExecute.selector, plain.keyHash, _ANY_TARGET, _ANY_FN_SEL, true
        );
        grant[2].data = abi.encodeWithSelector(
            GuardedExecutor.setSpendLimit.selector,
            plain.keyHash,
            address(usdc),
            GuardedExecutor.SpendPeriod.Day,
            1_000e6
        );
        grant[3].data = abi.encodeWithSelector(
            GuardedExecutor.setSpendLimit.selector,
            plain.keyHash,
            address(lnk2),
            GuardedExecutor.SpendPeriod.Day,
            1_000e18
        );
        _runRoot(d, grant);
        _plainGas(plain, address(usdc), 10e6, address(weth), 0.003e18);
        console2.log(
            "plain, first buy of a new token",
            _plainGas(plain, address(usdc), 100e6, address(lnk2), 10e18)
        );
        console2.log(
            "plain, later buy", _plainGas(plain, address(usdc), 100e6, address(lnk2), 10e18)
        );
        console2.log("plain, sell", _plainGas(plain, address(lnk2), 2e18, address(usdc), 20e6));
        console2.log(
            "plain, sell again", _plainGas(plain, address(lnk2), 2e18, address(usdc), 20e6)
        );
    }

    /// @dev Lifts the limit so the measured sells fit, and re-seeds the link row the key built.
    function _regrantKeepingLink(address link) internal {
        (, uint128 units, uint64 cost) = _row(link);
        _regrant(1e12, link, units, cost);
    }

    /// @dev Grant gas with a holdings root over 0, 5 and 20 leaves: one root write at most.
    function testGasGrantSeeds() public {
        uint256[3] memory ns = [uint256(0), 5, 20];
        for (uint256 j; j < ns.length; ++j) {
            _seedN(ns[j]);
            ERC7821.Call[] memory c = _one(
                _install(
                    address(policy),
                    _init(SpotPolicy.Period.Day, type(uint48).max, false, address(pepe))
                )
            );
            uint256 nonce = d.d.getNonce(0);
            bytes memory data =
                abi.encode(c, abi.encodePacked(nonce, _sig(d, d.d.computeDigest(c, nonce))));
            d.d.execute(_ERC7821_BATCH_EXECUTION_MODE, data);
            console2.log("grant, leaves in root", ns[j], vm.lastCallGas().gasTotalUsed);
        }
    }

    /// @dev `n` holdings with WETH first, the rest fresh tokens.
    function _seedN(uint256 n) internal {
        delete seeds;
        for (uint256 i; i < n; ++i) {
            address t = i == 0 ? address(weth) : address(new MockPaymentToken());
            seeds.push(SpotPolicy.Holding(t, i == 0 ? 10e18 : 1e18, i == 0 ? 33_333e6 : 1e6));
        }
    }

    /// @dev First sell of a handed-over token, with its proof, for trees of 5, 20 and 100
    /// leaves; then a later sell; against a plain key selling the same token.
    function testGasClaimedSell() public {
        // The router already holds WETH, so no case pays its first balance write.
        weth.mint(address(router), 1);
        uint256[3] memory ns = [uint256(5), 20, 100];
        for (uint256 j; j < ns.length; ++j) {
            _seedN(ns[j]);
            _runRoot(
                d,
                _one(
                    _install(
                        address(policy),
                        _init(SpotPolicy.Period.Day, type(uint48).max, false, address(pepe))
                    )
                )
            );
            ERC7821.Call[] memory c =
                _swapCalls(_fair(address(weth), 0.03e18, address(usdc), 100e6));
            console2.log("leaves", ns[j]);
            console2.log("  declare bytes", c[0].data.length, "non-zero", _nonZero(c[0].data));
            bytes memory data = _signedByAgent(c, d.d.getNonce(0));
            d.d.execute(_ERC7821_BATCH_EXECUTION_MODE, data);
            console2.log("  first sell, with claim", vm.lastCallGas().gasTotalUsed);
            ERC7821.Call[] memory l =
                _swapCalls(_fair(address(weth), 0.03e18, address(usdc), 100e6));
            console2.log("  later declare bytes", l[0].data.length, "non-zero", _nonZero(l[0].data));
            data = _signedByAgent(l, d.d.getNonce(0));
            d.d.execute(_ERC7821_BATCH_EXECUTION_MODE, data);
            console2.log("  later sell", vm.lastCallGas().gasTotalUsed);
        }

        PassKey memory plain = _randomSecp256k1PassKey();
        ERC7821.Call[] memory grant = new ERC7821.Call[](4);
        grant[0].data = abi.encodeWithSelector(IthacaAccount.authorize.selector, plain.k);
        grant[1].data = abi.encodeWithSelector(
            GuardedExecutor.setCanExecute.selector, plain.keyHash, _ANY_TARGET, _ANY_FN_SEL, true
        );
        grant[2].data = abi.encodeWithSelector(
            GuardedExecutor.setSpendLimit.selector,
            plain.keyHash,
            address(usdc),
            GuardedExecutor.SpendPeriod.Day,
            1_000e6
        );
        grant[3].data = abi.encodeWithSelector(
            GuardedExecutor.setSpendLimit.selector,
            plain.keyHash,
            address(weth),
            GuardedExecutor.SpendPeriod.Day,
            1e18
        );
        _runRoot(d, grant);
        console2.log(
            "plain, first sell", _plainGas(plain, address(weth), 0.03e18, address(usdc), 100e6)
        );
        console2.log(
            "plain, later sell", _plainGas(plain, address(weth), 0.03e18, address(usdc), 100e6)
        );
    }

    function _hookedGas(address tIn, uint256 aIn, address tOut, uint256 out)
        internal
        returns (uint256)
    {
        bytes memory data = _signedByAgent(_swapCalls(_fair(tIn, aIn, tOut, out)), d.d.getNonce(0));
        d.d.execute(_ERC7821_BATCH_EXECUTION_MODE, data);
        return vm.lastCallGas().gasTotalUsed;
    }

    function _plainGas(PassKey memory key, address tIn, uint256 aIn, address tOut, uint256 out)
        internal
        returns (uint256)
    {
        ERC7821.Call[] memory hooked = _swapCalls(_fair(tIn, aIn, tOut, out));
        ERC7821.Call[] memory c = new ERC7821.Call[](2);
        c[0] = hooked[1];
        c[1] = hooked[2];
        return _keyGas(key, c);
    }

    /// @dev Measurements 1 and 2: the same approve and exec by a key with spend entries and no
    /// policy, and by a super admin key (no accounting at all).
    function testGasPlainAndAdminKeys() public {
        ERC7821.Call[] memory hooked =
            _swapCalls(_fair(address(usdc), 100e6, address(weth), 0.03e18));
        ERC7821.Call[] memory c = new ERC7821.Call[](2);
        c[0] = hooked[1];
        c[1] = hooked[2];

        PassKey memory plain = _randomSecp256k1PassKey();
        ERC7821.Call[] memory grant = new ERC7821.Call[](4);
        grant[0].data = abi.encodeWithSelector(IthacaAccount.authorize.selector, plain.k);
        grant[1].data = abi.encodeWithSelector(
            GuardedExecutor.setCanExecute.selector, plain.keyHash, _ANY_TARGET, _ANY_FN_SEL, true
        );
        grant[2].data = abi.encodeWithSelector(
            GuardedExecutor.setSpendLimit.selector,
            plain.keyHash,
            address(usdc),
            GuardedExecutor.SpendPeriod.Day,
            1_000e6
        );
        grant[3].data = abi.encodeWithSelector(
            GuardedExecutor.setSpendLimit.selector,
            plain.keyHash,
            address(weth),
            GuardedExecutor.SpendPeriod.Day,
            1e18
        );
        _runRoot(d, grant);
        console2.log("plain key with spend entries, first", _keyGas(plain, c));
        console2.log("plain key with spend entries, second", _keyGas(plain, c));

        PassKey memory admin = _randomSecp256k1PassKey();
        admin.k.isSuperAdmin = true;
        _runRoot(
            d,
            _one(
                ERC7821.Call(
                    address(0), 0, abi.encodeWithSelector(IthacaAccount.authorize.selector, admin.k)
                )
            )
        );
        console2.log("super admin key, first", _keyGas(admin, c));
        console2.log("super admin key, second", _keyGas(admin, c));
    }

    /// @dev `preCheck` and `postCheck` alone, as the account calls them, with the
    /// policy and both tokens cold, then warm, then with a proxied USDC (ERC-1967, as on Base).
    /// Each run is one external call, so it is one transaction under `--isolate` as in a batch,
    /// and the account's answers about the running key are mocked, since no batch runs.
    function testGasHookCallsAlone() public {
        this.hookCallsGas("plain USDC");
        this.hookCallsGas("plain USDC, again");

        MockPaymentToken proxied =
            MockPaymentToken(LibClone.deployERC1967(address(new MockPaymentToken())));
        proxied.mint(d.eoa, 10_000e6);
        usdc = proxied;
        policy = new SpotPolicy(address(proxied), address(router), attester, REVOKER);
        vm.prank(d.eoa);
        policy.onInstall(k.keyHash, _init(SpotPolicy.Period.Day, 250e6, false, address(pepe)));
        this.hookCallsGas("proxied USDC");
    }

    function hookCallsGas(string calldata label) external {
        vm.mockCall(
            d.eoa,
            abi.encodeWithSelector(IthacaAccount.getContextKeyHash.selector),
            abi.encode(k.keyHash)
        );
        vm.mockCall(
            d.eoa,
            abi.encodeCall(GuardedExecutor.policyOf, (k.keyHash)),
            abi.encode(address(policy))
        );
        ERC7821.Call[] memory c = _swapCalls(_fair(address(usdc), 100e6, address(weth), 0.03e18));
        address implementation = address(
            uint160(
                uint256(
                    vm.load(
                        address(usdc),
                        0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc
                    )
                )
            )
        );
        vm.cool(address(policy));
        vm.cool(address(usdc));
        vm.cool(address(weth));
        if (implementation != address(0)) vm.cool(implementation);
        vm.prank(d.eoa);
        bytes memory ctx = policy.preCheck(k.keyHash, address(oc), 0, c);
        console2.log(label, "preCheck, cold", vm.lastCallGas().gasTotalUsed);
        console2.log(label, "hookData bytes", ctx.length);

        // The swap itself, then `postCheck` warm (as after a real swap) and cold.
        vm.prank(d.eoa);
        assertTrue(usdc.transfer(address(router), 100e6));
        weth.mint(d.eoa, 0.03e18);
        vm.prank(d.eoa);
        policy.postCheck(k.keyHash, ctx);
        console2.log(label, "postCheck, warm", vm.lastCallGas().gasTotalUsed);

        ERC7821.Call[] memory c2 = _swapCalls(_fair(address(usdc), 1e6, address(weth), 0.0003e18));
        vm.prank(d.eoa);
        bytes memory ctx2 = policy.preCheck(k.keyHash, address(oc), 0, c2);
        console2.log(label, "preCheck, warm", vm.lastCallGas().gasTotalUsed);
        vm.prank(d.eoa);
        assertTrue(usdc.transfer(address(router), 1e6));
        weth.mint(d.eoa, 0.0003e18);
        vm.cool(address(policy));
        vm.cool(address(usdc));
        vm.cool(address(weth));
        if (implementation != address(0)) vm.cool(implementation);
        vm.prank(d.eoa);
        policy.postCheck(k.keyHash, ctx2);
        console2.log(label, "postCheck, cold", vm.lastCallGas().gasTotalUsed);

        // A sell of the handed-over WETH: its claim rides on the first one. Cold both sides.
        ERC7821.Call[] memory c3 = _swapCalls(_fair(address(weth), 0.003e18, address(usdc), 10e6));
        vm.cool(address(policy));
        vm.cool(address(usdc));
        vm.cool(address(weth));
        if (implementation != address(0)) vm.cool(implementation);
        vm.prank(d.eoa);
        bytes memory ctx3 = policy.preCheck(k.keyHash, address(oc), 0, c3);
        console2.log(label, "sell preCheck, cold", vm.lastCallGas().gasTotalUsed);
        vm.prank(d.eoa);
        assertTrue(weth.transfer(address(router), 0.003e18));
        usdc.mint(d.eoa, 10e6);
        vm.cool(address(policy));
        vm.cool(address(usdc));
        vm.cool(address(weth));
        if (implementation != address(0)) vm.cool(implementation);
        vm.prank(d.eoa);
        policy.postCheck(k.keyHash, ctx3);
        console2.log(label, "sell postCheck, cold", vm.lastCallGas().gasTotalUsed);
        vm.clearMockedCalls();
    }

    /// @dev bytes of the signed execution data with and without `declare`.
    function testBytesOfDeclare() public {
        ERC7821.Call[] memory hooked =
            _swapCalls(_fair(address(usdc), 100e6, address(weth), 0.03e18));
        ERC7821.Call[] memory bare = new ERC7821.Call[](2);
        bare[0] = hooked[1];
        bare[1] = hooked[2];
        bytes memory withDeclare = _signedByAgent(hooked, 0);
        bytes memory without = _signedByAgent(bare, 0);
        console2.log("declare call data bytes", hooked[0].data.length);
        console2.log("declare call data non-zero bytes", _nonZero(hooked[0].data));
        console2.log("execution data with declare", withDeclare.length);
        console2.log("execution data without declare", without.length);
        console2.log("non-zero with declare", _nonZero(withDeclare));
        console2.log("non-zero without declare", _nonZero(without));
    }

    /// @dev Measurement for the paid fallback: a hooked swap through the orchestrator, sponsored
    /// (no payment) against charged (1 USDC to the pinned receiver), each twice in one period.
    function testGasChargedAgainstSponsored() public {
        _grantPaidFallback();
        console2.log("intent, sponsored, first", _intentSwapGas(0));
        console2.log("intent, sponsored, second", _intentSwapGas(0));
        console2.log("intent, charged, first fee", _intentSwapGas(1e6));
        console2.log("intent, charged, second fee", _intentSwapGas(1e6));
    }

    /// @dev The policy's share of a charged `pay`, cold, as the account calls it (run without
    /// --isolate so only the call is counted).
    function testGasCheckPayAlone() public {
        _grantPaidFallback();
        vm.cool(address(policy));
        vm.prank(d.eoa);
        policy.checkPay(k.keyHash, address(usdc), 1e6, RELAY_FEE);
        console2.log("checkPay cold", vm.lastCallGas().gasTotalUsed);
    }

    function _intentSwapGas(uint256 fee) internal returns (uint256) {
        Orchestrator.Intent memory u = _agentIntent(
            _swapCalls(_fair(address(usdc), 10e6, address(weth), 0.003e18)),
            fee,
            fee == 0 ? address(0) : RELAY_FEE
        );
        bytes memory data = abi.encode(u);
        assertEq(oc.execute(data), 0);
        return vm.lastCallGas().gasTotalUsed;
    }

    function _hookedSwapGas() internal returns (uint256) {
        bytes memory data = _signedByAgent(
            _swapCalls(_fair(address(usdc), 100e6, address(weth), 0.03e18)), d.d.getNonce(0)
        );
        d.d.execute(_ERC7821_BATCH_EXECUTION_MODE, data);
        return vm.lastCallGas().gasTotalUsed;
    }

    function _keyGas(PassKey memory key, ERC7821.Call[] memory c) internal returns (uint256) {
        uint256 nonce = d.d.getNonce(0);
        bytes memory sig = _sig(key, d.d.computeDigest(c, nonce));
        bytes memory data = abi.encode(c, abi.encodePacked(nonce, sig));
        d.d.execute(_ERC7821_BATCH_EXECUTION_MODE, data);
        return vm.lastCallGas().gasTotalUsed;
    }

    function _nonZero(bytes memory b) internal pure returns (uint256 n) {
        for (uint256 i; i < b.length; ++i) {
            if (b[i] != 0) ++n;
        }
    }

    /// @dev a super admin batch on the upstream implementation and the changed one.
    function testGasAdminKeyOnUpstreamAgainstChanged() public {
        address oldImpl = address(new UpstreamIthacaAccount(address(oc)));
        address oldProxy = LibEIP7702.deployProxy(oldImpl, address(this));
        DelegatedEOA memory old;
        (old.eoa, old.privateKey) = _randomUniqueSigner();
        vm.etch(old.eoa, abi.encodePacked(hex"ef0100", oldProxy));
        old.d = MockAccount(payable(old.eoa));

        console2.log("super admin batch, upstream", _adminBatchGas(old));
        console2.log("super admin batch, changed", _adminBatchGas(_randomEIP7702DelegatedEOA()));
    }

    function _adminBatchGas(DelegatedEOA memory a) internal returns (uint256 used) {
        PassKey memory admin = _randomSecp256k1PassKey();
        admin.k.isSuperAdmin = true;
        usdc.mint(a.eoa, 1_000e6);
        ERC7821.Call[] memory grant = new ERC7821.Call[](1);
        grant[0].data = abi.encodeWithSelector(IthacaAccount.authorize.selector, admin.k);
        _runRoot(a, grant);
        address to = address(uint160(uint256(keccak256(abi.encode(a.eoa, "admin")))));
        ERC7821.Call[] memory c = new ERC7821.Call[](2);
        c[0].to = address(usdc);
        c[0].data = abi.encodeWithSelector(0xa9059cbb, to, uint256(1e6));
        c[1].to = address(usdc);
        c[1].data = abi.encodeWithSelector(0xa9059cbb, to, uint256(2e6));
        uint256 nonce = a.d.getNonce(0);
        bytes memory sig = _sig(admin, a.d.computeDigest(c, nonce));
        bytes memory data = abi.encode(c, abi.encodePacked(nonce, sig));
        a.d.execute(_ERC7821_BATCH_EXECUTION_MODE, data);
        used = vm.lastCallGas().gasTotalUsed;
    }

    function testGasPlainKeyOnUpstreamAgainstChanged() public {
        // The same plain-key batch on the upstream implementation and on the changed one.
        address oldImpl = address(new UpstreamIthacaAccount(address(oc)));
        address oldProxy = LibEIP7702.deployProxy(oldImpl, address(this));
        DelegatedEOA memory old;
        (old.eoa, old.privateKey) = _randomUniqueSigner();
        vm.etch(old.eoa, abi.encodePacked(hex"ef0100", oldProxy));
        old.d = MockAccount(payable(old.eoa));

        uint256 upstreamGas = _plainBatchGas(old);
        uint256 changedGas = _plainBatchGas(_randomEIP7702DelegatedEOA());

        console2.log("plain key batch, upstream", upstreamGas);
        console2.log("plain key batch, changed", changedGas);
    }

    function _plainBatchGas(DelegatedEOA memory a) internal returns (uint256 used) {
        PassKey memory plain = _randomSecp256k1PassKey();
        usdc.mint(a.eoa, 1_000e6);
        ERC7821.Call[] memory grant = new ERC7821.Call[](3);
        grant[0].data = abi.encodeWithSelector(IthacaAccount.authorize.selector, plain.k);
        grant[1].data = abi.encodeWithSelector(
            GuardedExecutor.setCanExecute.selector, plain.keyHash, _ANY_TARGET, _ANY_FN_SEL, true
        );
        grant[2].data = abi.encodeWithSelector(
            GuardedExecutor.setSpendLimit.selector,
            plain.keyHash,
            address(usdc),
            GuardedExecutor.SpendPeriod.Day,
            1_000e6
        );
        _runRoot(a, grant);

        // A fresh recipient per run, so neither run pays for the other's first balance write.
        address to = address(uint160(uint256(keccak256(abi.encode(a.eoa)))));
        ERC7821.Call[] memory c = new ERC7821.Call[](2);
        c[0].to = address(usdc);
        c[0].data = abi.encodeWithSelector(0xa9059cbb, to, uint256(1e6));
        c[1].to = address(usdc);
        c[1].data = abi.encodeWithSelector(0xa9059cbb, to, uint256(2e6));
        uint256 nonce = a.d.getNonce(0);
        bytes memory sig = _sig(plain, a.d.computeDigest(c, nonce));
        bytes memory data = abi.encode(c, abi.encodePacked(nonce, sig));
        a.d.execute(_ERC7821_BATCH_EXECUTION_MODE, data);
        used = vm.lastCallGas().gasTotalUsed;
    }

    // ─── Internal review ────────────────────────────────────────────────

    /// @dev Another key of the account, a plain dapp key whose scope reaches the policy.
    function _otherKey() internal returns (PassKey memory other) {
        other = _randomSecp256k1PassKey();
        ERC7821.Call[] memory g = new ERC7821.Call[](2);
        g[0].data = abi.encodeWithSelector(IthacaAccount.authorize.selector, other.k);
        g[1].data = abi.encodeWithSelector(
            GuardedExecutor.setCanExecute.selector, other.keyHash, _ANY_TARGET, _ANY_FN_SEL, true
        );
        _runRoot(d, g);
    }

    /// @dev Review PoC: another key calls `postCheck` with a forged context that books the
    /// user's own token for the agent, which the agent could then sell.
    function testDirectPostCheckFromOtherKeyRefused() public {
        MockPaymentToken x = new MockPaymentToken();
        x.mint(d.eoa, 500e18);
        ERC7821.Call[] memory c = new ERC7821.Call[](1);
        c[0].to = address(policy);
        c[0].data = abi.encodeCall(
            SpotPolicy.postCheck,
            (
                k.keyHash,
                abi.encode(
                    address(usdc),
                    uint256(0),
                    address(x),
                    uint256(0),
                    usdc.balanceOf(d.eoa),
                    uint256(0)
                )
            )
        );
        _keyReverts(_otherKey(), c, _sel(SpotPolicy.NotHooked.selector));
        (uint128 units,) = policy.bookOf(d.eoa, k.keyHash, address(x));
        assertEq(units, 0);
        _swapReverts(
            _fair(address(x), 500e18, address(usdc), 1e6),
            abi.encodeWithSelector(SpotPolicy.NotInBook.selector, address(x))
        );
    }

    /// @dev Another key, and the EOA itself, calling `preCheck` with a valid swap are refused,
    /// so neither uses the agent's quote nor claims a handed-over leaf.
    function testDirectPreCheckOutsideTheKeysBatchRefused() public {
        ERC7821.Call[] memory swap = _swapCalls(_fair(address(usdc), 1e6, address(weth), 1));
        ERC7821.Call[] memory c = new ERC7821.Call[](1);
        c[0].to = address(policy);
        c[0].data = abi.encodeCall(SpotPolicy.preCheck, (k.keyHash, address(0), 0, swap));
        _keyReverts(_otherKey(), c, _sel(SpotPolicy.NotHooked.selector));

        uint256 nonce = d.d.getNonce(0);
        bytes memory data =
            abi.encode(c, abi.encodePacked(nonce, _sig(d, d.d.computeDigest(c, nonce))));
        vm.expectRevert(SpotPolicy.NotHooked.selector);
        d.d.execute(_ERC7821_BATCH_EXECUTION_MODE, data);

        assertFalse(policy.quoteUsed(d.eoa, k.keyHash, attestations));
        _runAgent(swap);
    }

    /// @dev After a revoke the policy's rows for the key stay (revoke does not call
    /// `onUninstall`). The same key authorized again as a plain key with a broad scope runs its
    /// own batch, but the account no longer names this policy for it, so both hooks refuse.
    function testHooksRefusedForTheSameKeyAfterRevoke() public {
        ERC7821.Call[] memory g = new ERC7821.Call[](3);
        g[0].data = abi.encodeWithSelector(IthacaAccount.revoke.selector, k.keyHash);
        g[1].data = abi.encodeWithSelector(IthacaAccount.authorize.selector, k.k);
        g[2].data = abi.encodeWithSelector(
            GuardedExecutor.setCanExecute.selector, k.keyHash, _ANY_TARGET, _ANY_FN_SEL, true
        );
        _runRoot(d, g);
        assertEq(GuardedExecutor(payable(d.eoa)).policyOf(k.keyHash), address(0));
        (,,, bool installed,,,,,) = policy.states(d.eoa, k.keyHash);
        assertTrue(installed);

        ERC7821.Call[] memory swap = _swapCalls(_fair(address(usdc), 1e6, address(weth), 1));
        ERC7821.Call[] memory c = new ERC7821.Call[](1);
        c[0].to = address(policy);
        c[0].data = abi.encodeCall(SpotPolicy.preCheck, (k.keyHash, address(0), 0, swap));
        _agentReverts(c, _sel(SpotPolicy.NotHooked.selector));
        assertFalse(policy.quoteUsed(d.eoa, k.keyHash, attestations));
    }

    // ─── Balance reads ──────────────────────────────────────────────────

    /// @dev A `balanceOf` that reverts or returns short is refused on either side, never read
    /// as zero. A zero read before a buy would book what the account already held.
    function testBalanceReadFailureRefused() public {
        for (uint8 mode = 1; mode <= 2; ++mode) {
            BrokenReadToken t = new BrokenReadToken();
            t.mint(d.eoa, 1_000e18);
            t.setMode(mode);
            _swapReverts(
                _fair(address(usdc), 1e6, address(t), 1e18),
                abi.encodeWithSelector(SpotPolicy.BalanceUnread.selector, address(t))
            );
        }
    }

    // ─── The attestation binds the route ───────────────────────────────

    // Audit round 2, SpotPolicy (A4 lane). The attestation binds the exact router call the
    // attester quoted, so tokens owed to the user and paid in during the batch cannot pass as the
    // swap's output, nor hide spend from the limit, under a route the attester did not sign.

    function _trigger(ClaimFor dist) internal returns (RouteTarget trigger) {
        trigger = new RouteTarget();
        trigger.arm(address(dist), abi.encodeCall(ClaimFor.claimFor, (d.eoa)));
    }

    /// @dev Was `testA4_ClaimableTokensPassAsSwapOutput`: an honest quote for 100 USDC to at
    /// least 0.0297 WETH, the route then changed to send the output to the agent and trigger a
    /// payout owed to the user. Refused: the attester signed the honest route only.
    function testClaimableTokensCannotPassAsSwapOutput() public {
        ClaimFor dist = new ClaimFor(weth);
        weth.mint(address(dist), 0.03e18);
        dist.setOwed(d.eoa, 0.03e18);

        SwapArgs memory honest = _fair(address(usdc), 100e6, address(weth), 0.03e18);
        SwapArgs memory sent = _fair(address(usdc), 100e6, address(weth), 0.03e18);
        sent.expiry = honest.expiry;
        sent.payTo = ATTACKER;
        sent.target = address(_trigger(dist));
        _agentReverts(
            _swapCallsAttesting(sent, _route(honest)), _sel(SpotPolicy.BadAttestation.selector)
        );
        assertEq(dist.owed(d.eoa), 0.03e18);
        assertEq(weth.balanceOf(ATTACKER), 0);
        assertEq(usdc.balanceOf(d.eoa), 10_000e6);

        // The honest route itself lands.
        _swap(honest);
        assertEq(weth.balanceOf(d.eoa), 10e18 + 0.03e18);
    }

    /// @dev Was `testA4_OwedUsdcHidesSpendFromTheLimit`: 1,000 USDC out on a 250 limit while a
    /// 750 USDC payout owed to the user lands in the same batch. Refused at the attestation.
    function testOwedUsdcCannotHideSpendFromTheLimit() public {
        ClaimFor dist = new ClaimFor(usdc);
        usdc.mint(address(dist), 750e6);
        dist.setOwed(d.eoa, 750e6);

        LiarToken junk = new LiarToken();
        SwapArgs memory honest = _fair(address(usdc), 1_000e6, address(junk), 1e18);
        SwapArgs memory sent = _fair(address(usdc), 1_000e6, address(junk), 1e18);
        sent.expiry = honest.expiry;
        sent.target = address(_trigger(dist));
        _agentReverts(
            _swapCallsAttesting(sent, _route(honest)), _sel(SpotPolicy.BadAttestation.selector)
        );
        assertEq(usdc.balanceOf(address(router)), 0);
        assertEq(_spent(), 0);
        assertEq(dist.owed(d.eoa), 750e6);
    }

    /// @dev Any change to the router call's bytes after the quote is refused.
    function testFuzzRouteChangeRefused(uint256 at, uint8 flip) public {
        SwapArgs memory a = _fair(address(usdc), 100e6, address(weth), 0.03e18);
        bytes memory quoted = _route(a);
        ERC7821.Call[] memory c = _swapCallsAttesting(a, quoted);
        at = _bound(at, 0, c[2].data.length - 1);
        flip = uint8(_bound(flip, 1, 255));
        c[2].data[at] = bytes1(uint8(c[2].data[at]) ^ flip);
        // A change the shape check sees first may fail there; either way the batch is refused.
        bytes memory data = _signedByAgent(c, d.d.getNonce(0));
        vm.expectRevert();
        d.d.execute(_ERC7821_BATCH_EXECUTION_MODE, data);
        assertEq(_spent(), 0);
    }

    /// @dev The digest's fields, in order, as the server's attester must hash them.
    function testAttestationDigestLayout() public view {
        bytes32 route = keccak256("route");
        assertEq(
            policy.attestationDigest(
                d.eoa, k.keyHash, address(usdc), 1, address(weth), 2, 3, 4, 5, route
            ),
            keccak256(
                abi.encode(
                    block.chainid,
                    address(policy),
                    d.eoa,
                    k.keyHash,
                    address(usdc),
                    uint256(1),
                    address(weth),
                    uint256(2),
                    uint256(3),
                    uint256(4),
                    uint256(5),
                    route
                )
            )
        );
    }

    // ─── The ERC-721 probe fails closed ─────────────────────────────────

    /// @dev Called with any gas, the probe never answers "not an ERC-721" for an ERC-721: a
    /// probe starved by the caller's gas reverts instead. An ERC-20 without ERC-165, whose
    /// probe reverts on its own, still answers "not an ERC-721" once the call has the gas it
    /// is given, so no listed ERC-20 is lost.
    function testERC721ProbeFailsClosedWhenStarved() public {
        SpotPolicyProbe p = new SpotPolicyProbe();
        MockNFT n = new HeavyProbeNFT();
        uint256 answeredNo;
        for (uint256 g = 1_000; g < 80_000; g += 97) {
            (bool ok, bytes memory r) = address(p).staticcall{gas: g}(
                abi.encodeCall(SpotPolicyProbe.isERC721, (address(n)))
            );
            if (ok && !abi.decode(r, (bool))) ++answeredNo;
        }
        assertEq(answeredNo, 0);
        assertTrue(p.isERC721(address(n)));
        assertTrue(p.isERC721(address(new MockNFT())));
        assertFalse(p.isERC721(address(usdc)));
        assertFalse(p.isERC721(address(new LiarToken())));
        assertFalse(p.isERC721(address(0x1234)));
    }

    // ─── Audit round 2 checks (A4 lane): hooks outside the hook flow ─────────────────────────

    function testOutsidersAndFakeAccountCannotTouchTheBook() public {
        MockPaymentToken x = new MockPaymentToken();
        x.mint(d.eoa, 500e18);
        bytes memory ctx = abi.encode(
            address(usdc), uint256(0), address(x), uint256(0), usdc.balanceOf(d.eoa), uint256(0)
        );
        // A plain outsider.
        vm.prank(ATTACKER);
        vm.expectRevert(SpotPolicy.NotHooked.selector);
        policy.postCheck(k.keyHash, ctx);
        ERC7821.Call[] memory swap = _swapCalls(_fair(address(usdc), 1e6, address(weth), 1));
        vm.prank(ATTACKER);
        vm.expectRevert();
        policy.preCheck(k.keyHash, address(0), 0, swap);

        // A contract that answers the two account views as the victim would. The attestation is
        // for the victim, so preCheck refuses; and its postCheck has no marker.
        FakeAccount f = new FakeAccount(k.keyHash, address(policy));
        (bool ok,) = f.call(abi.encodeCall(SpotPolicy.preCheck, (k.keyHash, address(0), 0, swap)));
        assertFalse(ok);
        (ok,) = f.call(abi.encodeCall(SpotPolicy.postCheck, (k.keyHash, ctx)));
        assertFalse(ok);
        // It may install for itself, which writes only its own rows.
        (ok,) = f.call(
            abi.encodeCall(
                SpotPolicy.onInstall,
                (k.keyHash, _init(SpotPolicy.Period.Day, type(uint48).max, false, address(pepe)))
            )
        );
        // FakeAccount has no getKey, but context key is non-zero, so the admin check reverts.
        assertFalse(ok);

        (uint128 units,) = policy.bookOf(d.eoa, k.keyHash, address(x));
        assertEq(units, 0);
        assertEq(_spent(), 0);
        assertFalse(policy.quoteUsed(d.eoa, k.keyHash, attestations));
        (uint48 limit,,,,,,,,) = policy.states(d.eoa, k.keyHash);
        assertEq(limit, 250e6);
    }

    /// @dev The agent's signed batch run from inside another key's batch is one ordinary hooked
    /// batch: counted once, marker cleared, and a forged postCheck right after it is refused.
    function testAgentBatchNestedInOtherKeysBatch() public {
        PassKey memory k2 = _authorizeWildcardKey();
        uint256 nonce = d.d.getNonce(0);
        RouteTarget inner = new RouteTarget();
        inner.arm(
            d.eoa,
            abi.encodeCall(
                ERC7821.execute,
                (
                    _ERC7821_BATCH_EXECUTION_MODE,
                    _signedByAgent(
                        _swapCalls(_fair(address(usdc), 100e6, address(weth), 0.03e18)), nonce + 1
                    )
                )
            )
        );
        MockPaymentToken x = new MockPaymentToken();
        x.mint(d.eoa, 500e18);

        ERC7821.Call[] memory c = new ERC7821.Call[](2);
        c[0].to = address(inner);
        c[0].data = abi.encodeCall(RouteTarget.onRoute, ());
        c[1].to = address(policy);
        c[1].data = abi.encodeCall(
            SpotPolicy.postCheck,
            (
                k.keyHash,
                abi.encode(
                    address(usdc),
                    uint256(0),
                    address(x),
                    uint256(0),
                    usdc.balanceOf(d.eoa),
                    uint256(0)
                )
            )
        );
        uint256 snap = vm.snapshotState();
        _keyReverts(k2, c, _sel(SpotPolicy.NotHooked.selector));
        vm.revertToState(snap);

        // Without the forged call the nested batch lands, counted exactly once.
        ERC7821.Call[] memory one = new ERC7821.Call[](1);
        one[0] = c[0];
        bytes memory sig = _sig(k2, d.d.computeDigest(one, nonce));
        d.d.execute(_ERC7821_BATCH_EXECUTION_MODE, abi.encode(one, abi.encodePacked(nonce, sig)));
        assertEq(_spent(), 100e6);
        assertTrue(policy.quoteUsed(d.eoa, k.keyHash, attestations));
        (uint128 units,) = policy.bookOf(d.eoa, k.keyHash, address(weth));
        assertEq(units, 0.03e18);
        (units,) = policy.bookOf(d.eoa, k.keyHash, address(x));
        assertEq(units, 0);
    }

    // ─── Fix check: starved reads never pass a refused batch ────────────

    function _sweepNeverLands(ERC7821.Call[] memory calls) internal returns (uint256 landed) {
        bytes memory data = abi.encodeCall(
            ERC7821.execute, (_ERC7821_BATCH_EXECUTION_MODE, _signedByAgent(calls, d.d.getNonce(0)))
        );
        for (uint256 g = 40_000; g < 700_000; g += 1_499) {
            uint256 snap = vm.snapshotState();
            (bool ok,) = d.eoa.call{gas: g}(data);
            if (ok) ++landed;
            vm.revertToState(snap);
        }
    }

    function testGasSweepRefusedBatchesStayRefused() public {
        // Output sent elsewhere.
        SwapArgs memory a = _fair(address(usdc), 100e6, address(weth), 0.03e18);
        a.payTo = ATTACKER;
        assertEq(_sweepNeverLands(_swapCalls(a)), 0);

        // An ERC-721 bought, then one sold.
        MockNFT nft = new MockNFT();
        nft.mint(d.eoa, 0);
        nft.mint(d.eoa, 7);
        assertEq(_sweepNeverLands(_swapCalls(_fair(address(usdc), 1e6, address(nft), 1))), 0);
        assertEq(_sweepNeverLands(_swapCalls(_fair(address(nft), 7, address(usdc), 100e6))), 0);

        // A token out whose balanceOf reverts.
        BrokenReadToken t = new BrokenReadToken();
        t.mint(d.eoa, 1_000e18);
        t.setMode(1);
        assertEq(_sweepNeverLands(_swapCalls(_fair(address(usdc), 1e6, address(t), 1e18))), 0);
    }

    /// @dev Whenever a fair swap lands, at any gas, the count and the book are the full ones.
    function testGasSweepFairSwapIsAllOrNothing() public {
        bytes memory data = abi.encodeCall(
            ERC7821.execute,
            (
                _ERC7821_BATCH_EXECUTION_MODE,
                _signedByAgent(
                    _swapCalls(_fair(address(usdc), 100e6, address(weth), 0.03e18)), d.d.getNonce(0)
                )
            )
        );
        uint256 landed;
        for (uint256 g = 40_000; g < 700_000; g += 1_499) {
            uint256 snap = vm.snapshotState();
            (bool ok,) = d.eoa.call{gas: g}(data);
            if (ok) {
                ++landed;
                assertEq(_spent(), 100e6);
                (uint128 units, uint64 cost) = policy.bookOf(d.eoa, k.keyHash, address(weth));
                assertEq(units, 0.03e18);
                assertEq(cost, 100e6);
                assertEq(usdc.allowance(d.eoa, address(router)), 0);
            } else {
                assertEq(_spent(), 0);
            }
            vm.revertToState(snap);
        }
        assertGt(landed, 0);
    }

    // ─── A USDT-style token with a standing router allowance ────────────

    /// @dev Listing limit, kept by decision: a token that refuses a non-zero approve over a
    /// non-zero allowance (USDT's rule) cannot be sold while the user holds a standing allowance
    /// to the router, given outside the grant. The batch's shape is fixed at one approve, and a
    /// hooked key's zero approve is refused, so the policy cannot clear it; the user does, with
    /// one root call. Buys are unaffected, and every agent swap leaves the allowance at zero.
    function testUsdtStyleSellBlockedByStandingAllowanceUntilUserClears() public {
        ApproveFromZeroToken t = new ApproveFromZeroToken();
        _swap(_fair(address(usdc), 100e6, address(t), 50e18));
        assertEq(t.allowance(d.eoa, address(router)), 0);

        vm.prank(d.eoa);
        t.approve(address(router), 5);
        _swapReverts(
            _fair(address(t), 10e18, address(usdc), 20e6),
            _sel(ApproveFromZeroToken.NonZeroAllowance.selector)
        );

        _runRoot(
            d,
            _one(
                ERC7821.Call(address(t), 0, abi.encodeWithSelector(0x095ea7b3, address(router), 0))
            )
        );
        _swap(_fair(address(t), 10e18, address(usdc), 20e6));
        (uint128 units,) = policy.bookOf(d.eoa, k.keyHash, address(t));
        assertEq(units, 40e18);
        assertEq(t.allowance(d.eoa, address(router)), 0);
    }

    // ─── A quote lives at most ten minutes ──────────────────────────────

    /// @dev An attestation whose expiry is more than `MAX_QUOTE_LIFE` past the block is refused,
    /// so a leaked or hoarded quote cannot wait for a better moment. At the boundary it passes.
    function testQuoteExpiryCeiling() public {
        assertEq(policy.MAX_QUOTE_LIFE(), 10 minutes);
        SwapArgs memory a = _fair(address(usdc), 100e6, address(weth), 0.03e18);
        a.expiry = block.timestamp + 10 minutes + 1;
        _swapReverts(a, _sel(SpotPolicy.QuoteTooLong.selector));
        a = _fair(address(usdc), 100e6, address(weth), 0.03e18);
        a.expiry = block.timestamp + 10 minutes;
        _swap(a);
        assertEq(_spent(), 100e6);
    }

    // ─── Listing limits (audit round 2, A4 lane) ────────────────────────

    /// @dev `testA4_UsdtStyleStandingAllowanceBlocksAgentSell`: a handed-over USDT-style holding
    /// sells with no standing router allowance and is refused with one; a documented limit.
    function testUsdtStyleStandingAllowanceBlocksAgentSell() public {
        ApproveFromZeroToken usdt = new ApproveFromZeroToken();
        usdt.mint(d.eoa, 1_000e6);
        seeds.push(SpotPolicy.Holding(address(usdt), 1_000e6, 1_000e6));
        _runRoot(
            d,
            _one(
                _install(address(policy), _init(SpotPolicy.Period.Day, 250e6, false, address(pepe)))
            )
        );
        uint256 snap = vm.snapshotState();
        _swap(_fair(address(usdt), 100e6, address(usdc), 100e6));
        vm.revertToState(snap);
        _runRoot(
            d,
            _one(
                ERC7821.Call(
                    address(usdt), 0, abi.encodeWithSelector(0x095ea7b3, address(router), 5e6)
                )
            )
        );
        _swapReverts(
            _fair(address(usdt), 100e6, address(usdc), 100e6),
            _sel(ApproveFromZeroToken.NonZeroAllowance.selector)
        );
    }

    /// @dev `testA4_NoZeroApproveTokenCannotBeSold`: a token that refuses `approve(spender, 0)`
    /// buys, since the buy approves USDC, but never sells: the account's reset after the batch
    /// reverts. A documented limit; the attester should not quote such a token.
    function testNoZeroApproveTokenCannotBeSold() public {
        NoZeroApprove t = new NoZeroApprove();
        _swap(_fair(address(usdc), 100e6, address(t), 1e18));
        ERC7821.Call[] memory c = _swapCalls(_fair(address(t), 1e18, address(usdc), 100e6));
        bytes memory data = _signedByAgent(c, d.d.getNonce(0));
        vm.expectRevert();
        d.d.execute(_ERC7821_BATCH_EXECUTION_MODE, data);
        (uint128 units,) = policy.bookOf(d.eoa, k.keyHash, address(t));
        assertEq(units, 1e18);
    }
}
