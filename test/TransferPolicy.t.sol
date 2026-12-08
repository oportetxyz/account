// SPDX-License-Identifier: MIT
pragma solidity ^0.8.4;

import "./Base.t.sol";
import {console2} from "forge-std/console2.sol";
import {TransferPolicy} from "../src/TransferPolicy.sol";
import {RouteTarget, AllowAllPolicy} from "./utils/mocks/MockPolicyHooks.sol";
import {
    MockNFT,
    MockNFTNo165,
    MockHybrid404,
    StickyAllowanceToken
} from "./utils/mocks/MockSpotTokens.sol";
import {GasliteDrop} from "./vendor/GasliteDrop.sol";

/// @dev A token the passkey rated, whose transfer calls back into whatever it was armed with.
contract HookToken is MockPaymentToken {
    RouteTarget public hook;

    function setHook(RouteTarget h) external {
        hook = h;
    }

    function transfer(address to, uint256 amount) public override returns (bool) {
        super.transfer(to, amount);
        if (address(hook) != address(0)) hook.onRoute();
        return true;
    }
}

/// @dev A contact that is a contract and runs what it was armed with when it receives ETH.
contract ReenterRecipient {
    address public to;
    bytes public data;

    function arm(address to_, bytes calldata data_) external payable {
        to = to_;
        data = data_;
    }

    receive() external payable {
        if (to == address(0)) return;
        (bool ok, bytes memory ret) = to.call(data);
        if (!ok) {
            assembly ("memory-safe") {
                revert(add(ret, 0x20), mload(ret))
            }
        }
    }
}

/// @dev Other code at the airdropper's address, as on a chain where someone else got there.
contract FakeDrop {
    function airdropERC20(address token, address[] calldata, uint256[] calldata, uint256 total)
        external
    {
        ERC20(token).transferFrom(msg.sender, address(0xbad), total);
    }
}

/// @dev Ignores a zero approve and never spends an allowance, so what the batch approved stands
/// after the account's reset.
contract UnspentAllowanceToken is StickyAllowanceToken {
    function transferFrom(address from, address to, uint256 amount) public override returns (bool) {
        _transfer(from, to, amount);
        return true;
    }
}

/// @dev Pulls on an allowance the batch handed it.
contract Puller {
    function pull(address token, address from, address to, uint256 amount) external {
        ERC20(token).transferFrom(from, to, amount);
    }
}

/// @dev A listed drop recipient that, paid, calls the airdropper again for itself.
contract Thief {
    GasliteDrop public drop;
    uint256 public take;

    function arm(GasliteDrop d, uint256 t) external {
        drop = d;
        take = t;
    }

    receive() external payable {
        if (take == 0) return;
        uint256 t = take;
        take = 0;
        address[] memory to = new address[](1);
        uint256[] memory a = new uint256[](1);
        to[0] = address(this);
        a[0] = t;
        drop.airdropETH(to, a);
    }
}

/// @dev Tether's shape: no return values, and a non-zero approve needs a zero allowance first.
contract UsdtLike {
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    function mint(address to, uint256 a) external {
        balanceOf[to] += a;
    }

    function transfer(address to, uint256 a) external {
        balanceOf[msg.sender] -= a;
        balanceOf[to] += a;
    }

    function approve(address s, uint256 a) external {
        require(!(a != 0 && allowance[msg.sender][s] != 0));
        allowance[msg.sender][s] = a;
    }

    function transferFrom(address f, address to, uint256 a) external {
        allowance[f][msg.sender] -= a;
        balanceOf[f] -= a;
        balanceOf[to] += a;
    }
}

/// @dev Refuses ETH.
contract NoEth {}

/// @dev A storage-slot proxy, the shape of USDC's FiatTokenProxy, whose every call costs a
/// delegatecall and a cold slot more than a plain token's.
contract SlotProxy {
    bytes32 constant SLOT = 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;

    constructor(address impl) {
        assembly {
            sstore(SLOT, impl)
        }
    }

    fallback() external payable {
        assembly {
            calldatacopy(0, 0, calldatasize())
            let ok := delegatecall(gas(), sload(SLOT), 0, calldatasize(), 0, 0)
            returndatacopy(0, 0, returndatasize())
            if iszero(ok) { revert(0, returndatasize()) }
            return(0, returndatasize())
        }
    }
}

/// @dev The grant, tree, batch and drop helpers, shared with the invariant tests.
abstract contract TransferPolicyBase is BaseTest {
    struct L {
        address a;
        uint128 r;
    }

    struct S {
        address token;
        address to;
        uint256 amount;
    }

    address constant NATIVE = address(0);
    address constant ALICE = address(0xA11CE);
    address constant BOB = address(0xB0B);
    address constant CAROL = address(0xCA401);
    address constant ATTACKER = address(0xbad);
    address constant SAVINGS = address(0x5A7E);
    address constant RELAY_FEE = address(0xFEE);
    // 2026-01-01T00:00:00Z
    uint256 constant T0 = 1_767_225_600;
    uint64 constant CAP = 500e6;
    uint128 constant ETH_RATE = 3000e6;

    MockPaymentToken usdc;
    MockPaymentToken weth;
    MockPaymentToken pepe;
    MockPaymentToken link;
    HookToken hooky;
    MockNFT nft;
    GasliteDrop drop;
    TransferPolicy policy;
    ReenterRecipient contact;

    DelegatedEOA d;
    PassKey k;
    L[] tree;

    function setUp() public virtual override {
        super.setUp();
        vm.warp(T0 + 12 hours);
        usdc = new MockPaymentToken();
        weth = new MockPaymentToken();
        pepe = new MockPaymentToken();
        link = new MockPaymentToken();
        hooky = new HookToken();
        nft = new MockNFT();
        drop = new GasliteDrop();
        policy = new TransferPolicy(address(drop), address(drop).codehash);
        contact = new ReenterRecipient();
        d = _randomEIP7702DelegatedEOA();
        k = _agentKey();
        usdc.mint(d.eoa, 10_000e6);
        weth.mint(d.eoa, 10e18);
        pepe.mint(d.eoa, 1_000_000e18);
        link.mint(d.eoa, 1_000e18);
        hooky.mint(d.eoa, 1_000e18);
        nft.mint(d.eoa, 1);
        vm.deal(d.eoa, 10 ether);

        tree.push(L(ALICE, 0));
        tree.push(L(BOB, 0));
        tree.push(L(CAROL, 0));
        tree.push(L(address(contact), 0));
        // USDC at face; WETH and ETH at 3,000; PEPE at a millionth of a dollar a token.
        tree.push(L(address(usdc), 1e18));
        tree.push(L(address(weth), ETH_RATE));
        tree.push(L(NATIVE, ETH_RATE));
        tree.push(L(address(pepe), 1));
        tree.push(L(address(hooky), 1e18));
        _runRoot(d, _grantCalls(k, _tree(), CAP, 0, address(0), new bytes32[](0)));
    }

    // ─── Tree (sorted pairs, as Solady's MerkleProofLib checks) ──────────

    function _leaf(address a, uint128 r) internal pure returns (bytes32) {
        return keccak256(bytes.concat(keccak256(abi.encode(a, r))));
    }

    function _tree() internal view returns (L[] memory t) {
        t = new L[](tree.length);
        for (uint256 i; i < t.length; ++i) {
            t[i] = tree[i];
        }
    }

    function _hashes(L[] memory t) internal pure returns (bytes32[] memory h) {
        h = new bytes32[](t.length);
        for (uint256 i; i < t.length; ++i) {
            h[i] = _leaf(t[i].a, t[i].r);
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

    /// @dev Every level of the tree, built once, so a batch of 200 claims does not rebuild it
    /// 200 times (the test runs out of memory otherwise).
    function _levels(bytes32[] memory l) internal pure returns (bytes32[][] memory lv) {
        lv = new bytes32[][](32);
        uint256 n;
        lv[n++] = l;
        while (l.length > 1) {
            l = _up(l);
            lv[n++] = l;
        }
        assembly ("memory-safe") {
            mstore(lv, n)
        }
    }

    function _proofAt(bytes32[][] memory lv, uint256 idx)
        internal
        pure
        returns (bytes32[] memory p)
    {
        p = new bytes32[](lv.length);
        uint256 n;
        for (uint256 i; i + 1 < lv.length; ++i) {
            uint256 sib = idx ^ 1;
            if (sib < lv[i].length) p[n++] = lv[i][sib];
            idx /= 2;
        }
        assembly ("memory-safe") {
            mstore(p, n)
        }
    }

    function _claimAt(L[] memory t, bytes32[][] memory lv, address a, uint128 r)
        internal
        pure
        returns (TransferPolicy.Claim memory)
    {
        for (uint256 i; i < t.length; ++i) {
            if (t[i].a == a && t[i].r == r) return TransferPolicy.Claim(a, r, _proofAt(lv, i));
        }
        revert("no leaf");
    }

    /// @dev The claim for leaf `(a, r)` of `t`; reverts the test if `t` has no such leaf.
    function _claimIn(L[] memory t, address a, uint128 r)
        internal
        pure
        returns (TransferPolicy.Claim memory c)
    {
        for (uint256 i; i < t.length; ++i) {
            if (t[i].a == a && t[i].r == r) {
                return TransferPolicy.Claim(a, r, _proof(_hashes(t), i));
            }
        }
        revert("no leaf");
    }

    function _rateIn(L[] memory t, address token) internal pure returns (uint128) {
        for (uint256 i; i < t.length; ++i) {
            if (t[i].a == token && t[i].r != 0) return t[i].r;
        }
        return 0;
    }

    function _inTree(L[] memory t, address a) internal pure returns (bool) {
        for (uint256 i; i < t.length; ++i) {
            if (t[i].a == a && t[i].r == 0) return true;
        }
        return false;
    }

    // ─── Grant ──────────────────────────────────────────────────────────

    /// @dev A session key that ends within the policy's 30 days, as the phone grants it.
    function _agentKey() internal returns (PassKey memory key) {
        key = _randomSecp256k1PassKey();
        key.k.expiry = uint40(block.timestamp + 30 days);
    }

    function _init(L[] memory t, uint64 cap, uint40 maxPer, address feeTo, bytes32[] memory h)
        internal
        pure
        returns (bytes memory)
    {
        return abi.encode(TransferPolicy.Period.Day, cap, maxPer, feeTo, _root(_hashes(t)), h);
    }

    function _setPolicy(PassKey memory key, bytes memory initData)
        internal
        view
        returns (ERC7821.Call memory c)
    {
        c.data = abi.encodeCall(GuardedExecutor.setPolicy, (key.keyHash, address(policy), initData));
    }

    /// @dev A wildcard scope, so the policy is the only gate the tests meet. The grant the
    /// phone sends should still scope the four selectors (see the planning doc).
    function _grantCalls(
        PassKey memory key,
        L[] memory t,
        uint64 cap,
        uint40 maxPer,
        address feeTo,
        bytes32[] memory h
    ) internal view returns (ERC7821.Call[] memory c) {
        c = new ERC7821.Call[](3);
        c[0].data = abi.encodeWithSelector(IthacaAccount.authorize.selector, key.k);
        c[1].data = abi.encodeWithSelector(
            GuardedExecutor.setCanExecute.selector, key.keyHash, _ANY_TARGET, _ANY_FN_SEL, true
        );
        c[2] = _setPolicy(key, _init(t, cap, maxPer, feeTo, h));
    }

    function _regrant(L[] memory t, uint64 cap, uint40 maxPer, address feeTo, bytes32[] memory h)
        internal
    {
        _runRoot(d, _one(_setPolicy(k, _init(t, cap, maxPer, feeTo, h))));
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

    function _signed(PassKey memory key, ERC7821.Call[] memory calls, uint256 nonce)
        internal
        view
        returns (bytes memory)
    {
        bytes memory sig = _sig(key, d.d.computeDigest(calls, nonce));
        return abi.encode(calls, abi.encodePacked(nonce, sig));
    }

    function _runAgent(ERC7821.Call[] memory calls) internal {
        d.d.execute(_ERC7821_BATCH_EXECUTION_MODE, _signed(k, calls, d.d.getNonce(0)));
    }

    /// @dev Builds and signs first: expectRevert binds to the next call.
    function _keyReverts(PassKey memory key, ERC7821.Call[] memory calls, bytes memory err)
        internal
    {
        bytes memory data = _signed(key, calls, d.d.getNonce(0));
        vm.expectRevert(err);
        d.d.execute(_ERC7821_BATCH_EXECUTION_MODE, data);
    }

    function _agentReverts(ERC7821.Call[] memory calls, bytes memory err) internal {
        _keyReverts(k, calls, err);
    }

    function _sel(bytes4 s) internal pure returns (bytes memory) {
        return abi.encodePacked(s);
    }

    function _epoch() internal view returns (uint256 e) {
        (,,, e,,,) = policy.states(d.eoa, k.keyHash);
    }

    /// @dev The key's current root, which keys its remembered contacts and rates.
    function _rootNow() internal view returns (bytes32) {
        return policy.roots(d.eoa, k.keyHash, _epoch());
    }

    function _spent() internal view returns (uint256) {
        return policy.spentOf(d.eoa, k.keyHash);
    }

    // ─── Batches ────────────────────────────────────────────────────────

    function _sendCall(S memory s) internal pure returns (ERC7821.Call memory c) {
        if (s.token == NATIVE) {
            c.to = s.to;
            c.value = s.amount;
            return c;
        }
        c.to = s.token;
        c.data = abi.encodeWithSelector(0xa9059cbb, s.to, s.amount);
    }

    function _s(address token, address to, uint256 amount) internal pure returns (S[] memory a) {
        a = new S[](1);
        a[0] = S(token, to, amount);
    }

    /// @dev The claims the agent attaches, from the current grant: each send to a contact not
    /// remembered yet, in order, then each token without a stored rate. Leaves the grant has no
    /// leaf for are left out, so the policy meets them unclaimed.
    function _autoClaims(S[] memory s) internal view returns (TransferPolicy.Claim[] memory c) {
        L[] memory t = _tree();
        bytes32[][] memory lv = _levels(_hashes(t));
        bytes32 e = _rootNow();
        c = new TransferPolicy.Claim[](2 * s.length);
        uint256 n;
        for (uint256 i; i < s.length; ++i) {
            if (policy.recipients(d.eoa, k.keyHash, e, s[i].to) || !_inTree(t, s[i].to)) continue;
            c[n++] = _claimAt(t, lv, s[i].to, 0);
        }
        for (uint256 i; i < s.length; ++i) {
            address token = s[i].token;
            uint128 r = _rateIn(t, token);
            if (policy.rates(d.eoa, k.keyHash, e, token) != 0 || r == 0) continue;
            bool seen;
            for (uint256 j; j < n; ++j) {
                if (c[j].rate != 0 && c[j].addr == token) seen = true;
            }
            if (!seen) c[n++] = _claimAt(t, lv, token, r);
        }
        assembly ("memory-safe") {
            mstore(c, n)
        }
    }

    function _declare(TransferPolicy.Claim[] memory c)
        internal
        view
        returns (ERC7821.Call memory call)
    {
        call.to = address(policy);
        call.data = abi.encodeCall(TransferPolicy.declare, (c));
    }

    /// @dev `extra` calls go after the sends, for the slipped-in cases.
    function _batch(S[] memory s, ERC7821.Call[] memory extra)
        internal
        view
        returns (ERC7821.Call[] memory c)
    {
        uint256 lead = 1;
        c = new ERC7821.Call[](lead + s.length + extra.length);
        c[0] = _declare(_autoClaims(s));
        for (uint256 i; i < s.length; ++i) {
            c[lead + i] = _sendCall(s[i]);
        }
        for (uint256 i; i < extra.length; ++i) {
            c[lead + s.length + i] = extra[i];
        }
    }

    function _batch(S[] memory s) internal view returns (ERC7821.Call[] memory) {
        return _batch(s, new ERC7821.Call[](0));
    }

    function _send(S[] memory s) internal {
        _runAgent(_batch(s));
    }

    // ─── Drops ──────────────────────────────────────────────────────────

    function _list(uint256 n, uint256 each)
        internal
        pure
        returns (address[] memory to, uint256[] memory amounts)
    {
        to = new address[](n);
        amounts = new uint256[](n);
        for (uint256 i; i < n; ++i) {
            to[i] = address(uint160(0x100000 + i));
            amounts[i] = each;
        }
    }

    function _approveDrops(bytes32[] memory h) internal {
        ERC7821.Call memory c;
        c.to = address(policy);
        c.data = abi.encodeCall(TransferPolicy.approveDrops, (k.keyHash, h));
        _runRoot(d, _one(c));
    }

    function _approveDrop(address token, address[] memory to, uint256[] memory amounts) internal {
        bytes32[] memory h = new bytes32[](1);
        h[0] = policy.dropHash(token, to, amounts);
        _approveDrops(h);
    }

    /// @dev `[declare?, approve(DROP, approved), DROP.airdropERC20(token, to, amounts, total)]`,
    /// or the ETH form for `NATIVE`, with the token's rate claimed if it is not stored yet.
    function _dropCalls(
        address token,
        address[] memory to,
        uint256[] memory amounts,
        uint256 total,
        uint256 approved
    ) internal view returns (ERC7821.Call[] memory c) {
        TransferPolicy.Claim[] memory claims = _autoClaims(_s(token, ALICE, 0));
        // `_autoClaims` added ALICE when she is not remembered; the drop needs only the rate.
        uint256 n;
        for (uint256 i; i < claims.length; ++i) {
            if (claims[i].rate != 0) claims[n++] = claims[i];
        }
        assembly ("memory-safe") {
            mstore(claims, n)
        }
        uint256 lead = 1;
        c = new ERC7821.Call[](lead + (token == NATIVE ? 1 : 2));
        c[0] = _declare(claims);
        if (token == NATIVE) {
            c[lead].to = address(drop);
            c[lead].value = total;
            c[lead].data = abi.encodeCall(GasliteDrop.airdropETH, (to, amounts));
            return c;
        }
        c[lead].to = token;
        c[lead].data = abi.encodeWithSelector(0x095ea7b3, address(drop), approved);
        c[lead + 1].to = address(drop);
        c[lead + 1].data = abi.encodeCall(GasliteDrop.airdropERC20, (token, to, amounts, total));
    }

    function _dropCalls(address token, address[] memory to, uint256[] memory amounts)
        internal
        view
        returns (ERC7821.Call[] memory)
    {
        uint256 total;
        for (uint256 i; i < amounts.length; ++i) {
            total += amounts[i];
        }
        return _dropCalls(token, to, amounts, total, total);
    }
}

contract TransferPolicyTest is TransferPolicyBase {
    // ─── What works ─────────────────────────────────────────────────────

    function testSendsToContactsCountAtGrantRates() public {
        S[] memory s = new S[](3);
        s[0] = S(address(usdc), ALICE, 100e6);
        s[1] = S(address(weth), BOB, 0.01e18);
        s[2] = S(NATIVE, CAROL, 0.01 ether);
        _send(s);
        assertEq(usdc.balanceOf(ALICE), 100e6);
        assertEq(weth.balanceOf(BOB), 0.01e18);
        assertEq(CAROL.balance, 0.01 ether);
        assertEq(_spent(), 100e6 + 30e6 + 30e6);
        assertTrue(policy.recipients(d.eoa, k.keyHash, _rootNow(), ALICE));
        assertEq(policy.rates(d.eoa, k.keyHash, _rootNow(), address(weth)), ETH_RATE);

        // Remembered: the second batch's declare carries no claims.
        ERC7821.Call[] memory again = _batch(_s(address(usdc), ALICE, 1e6));
        assertEq(
            again[0].data, abi.encodeCall(TransferPolicy.declare, (new TransferPolicy.Claim[](0)))
        );
        _runAgent(again);
        assertEq(_spent(), 161e6);
    }

    function testOneContactAsOneLeafRoot() public {
        delete tree;
        tree.push(L(ALICE, 0));
        tree.push(L(address(usdc), 1e18));
        _regrant(_tree(), CAP, 0, address(0), new bytes32[](0));
        _send(_s(address(usdc), ALICE, 10e6));
        _agentReverts(
            _batch(_s(address(usdc), BOB, 10e6)),
            abi.encodeWithSelector(TransferPolicy.RecipientNotAllowed.selector, BOB)
        );
    }

    function testDropFromApprovedList() public {
        (address[] memory to, uint256[] memory amounts) = _list(10, 5e6);
        _approveDrop(address(usdc), to, amounts);
        _runAgent(_dropCalls(address(usdc), to, amounts));
        assertEq(usdc.balanceOf(to[9]), 5e6);
        assertEq(_spent(), 50e6);
        assertEq(usdc.allowance(d.eoa, address(drop)), 0);
        assertEq(usdc.balanceOf(address(drop)), 0);
        assertEq(
            policy.drops(d.eoa, k.keyHash, _epoch(), policy.dropHash(address(usdc), to, amounts)), 0
        );
    }

    function testDropETHFromApprovedList() public {
        (address[] memory to, uint256[] memory amounts) = _list(10, 0.001 ether);
        _approveDrop(NATIVE, to, amounts);
        _runAgent(_dropCalls(NATIVE, to, amounts));
        assertEq(to[9].balance, 0.001 ether);
        assertEq(_spent(), 30e6);
        assertEq(address(drop).balance, 0);
    }

    function testDropApprovedAtGrant() public {
        (address[] memory to, uint256[] memory amounts) = _list(3, 1e6);
        bytes32[] memory h = new bytes32[](1);
        h[0] = policy.dropHash(address(usdc), to, amounts);
        _regrant(_tree(), CAP, 0, address(0), h);
        _runAgent(_dropCalls(address(usdc), to, amounts));
        assertEq(_spent(), 3e6);
    }

    function testPerTransferCap() public {
        _regrant(_tree(), CAP, 50e6, address(0), new bytes32[](0));
        _send(_s(address(usdc), ALICE, 50e6));
        _agentReverts(
            _batch(_s(address(weth), ALICE, 0.02e18)), _sel(TransferPolicy.OverPerTransfer.selector)
        );
    }

    // ─── Attacks: recipients ────────────────────────────────────────────

    function testTransferOutsideSetRefused() public {
        _agentReverts(
            _batch(_s(address(usdc), ATTACKER, 100e6)),
            abi.encodeWithSelector(TransferPolicy.RecipientNotAllowed.selector, ATTACKER)
        );
    }

    function testForgedRecipientProofRefused() public {
        TransferPolicy.Claim[] memory c = new TransferPolicy.Claim[](2);
        c[0] = _claimIn(_tree(), ALICE, 0);
        c[0].addr = ATTACKER;
        c[1] = _claimIn(_tree(), address(usdc), 1e18);
        ERC7821.Call[] memory b = new ERC7821.Call[](2);
        b[0] = _declare(c);
        b[1] = _sendCall(S(address(usdc), ATTACKER, 100e6));
        _agentReverts(b, abi.encodeWithSelector(TransferPolicy.BadClaim.selector, ATTACKER));
    }

    /// @dev A second, cheaper leaf for a token already claimed is refused: it would let the
    /// agent pick the rate.
    function testReplayedRateClaimRefused() public {
        tree.push(L(address(weth), 1));
        _regrant(_tree(), CAP, 0, address(0), new bytes32[](0));
        _send(_s(address(weth), ALICE, 0.01e18));
        TransferPolicy.Claim[] memory c = new TransferPolicy.Claim[](1);
        c[0] = _claimIn(_tree(), address(weth), 1);
        ERC7821.Call[] memory b = new ERC7821.Call[](2);
        b[0] = _declare(c);
        b[1] = _sendCall(S(address(weth), ALICE, 0.01e18));
        _agentReverts(
            b, abi.encodeWithSelector(TransferPolicy.AlreadyClaimed.selector, address(weth))
        );
    }

    /// @dev The same rate proof attached again, as a client that does not track what is stored
    /// would, passes and changes nothing.
    function testSameRateClaimAgainIsIdempotent() public {
        _send(_s(address(weth), ALICE, 0.01e18));
        TransferPolicy.Claim[] memory c = new TransferPolicy.Claim[](1);
        c[0] = _claimIn(_tree(), address(weth), ETH_RATE);
        ERC7821.Call[] memory b = new ERC7821.Call[](2);
        b[0] = _declare(c);
        b[1] = _sendCall(S(address(weth), ALICE, 0.01e18));
        _runAgent(b);
        assertEq(policy.rates(d.eoa, k.keyHash, _rootNow(), address(weth)), ETH_RATE);
        assertEq(_spent(), 60e6);
        assertEq(weth.balanceOf(ALICE), 0.02e18);
    }

    /// @dev A grant replaced: contacts remembered, rates stored and proofs from the old root
    /// are all dead, so the old grant's ATTACKER-free list cannot be widened back either.
    function testOldGrantProofsAndRatesDead() public {
        L[] memory old = _tree();
        S[] memory s = new S[](2);
        s[0] = S(address(weth), ALICE, 0.01e18);
        s[1] = S(address(pepe), ALICE, 1e18);
        _send(s);

        delete tree;
        tree.push(L(BOB, 0));
        tree.push(L(address(usdc), 1e18));
        _regrant(_tree(), CAP, 0, address(0), new bytes32[](0));

        // ALICE was remembered under the old grant.
        _agentReverts(
            _batch(_s(address(usdc), ALICE, 1e6)),
            abi.encodeWithSelector(TransferPolicy.RecipientNotAllowed.selector, ALICE)
        );
        // WETH's rate was stored under the old grant.
        _agentReverts(
            _batch(_s(address(weth), BOB, 0.01e18)),
            abi.encodeWithSelector(TransferPolicy.TokenNotAllowed.selector, address(weth))
        );
        // The old root's proof for ALICE.
        TransferPolicy.Claim[] memory c = new TransferPolicy.Claim[](2);
        c[0] = _claimIn(old, ALICE, 0);
        c[1] = _claimIn(_tree(), address(usdc), 1e18);
        ERC7821.Call[] memory b = new ERC7821.Call[](2);
        b[0] = _declare(c);
        b[1] = _sendCall(S(address(usdc), ALICE, 1e6));
        _agentReverts(b, abi.encodeWithSelector(TransferPolicy.BadClaim.selector, ALICE));
    }

    /// @dev A proof from another key's grant, whose contacts include ATTACKER.
    function testOtherKeysProofRefused() public {
        PassKey memory k2 = _agentKey();
        L[] memory t2 = new L[](2);
        t2[0] = L(ATTACKER, 0);
        t2[1] = L(address(usdc), 1e18);
        _runRoot(d, _grantCalls(k2, t2, CAP, 0, address(0), new bytes32[](0)));

        TransferPolicy.Claim[] memory c = new TransferPolicy.Claim[](2);
        c[0] = _claimIn(t2, ATTACKER, 0);
        c[1] = _claimIn(_tree(), address(usdc), 1e18);
        ERC7821.Call[] memory b = new ERC7821.Call[](2);
        b[0] = _declare(c);
        b[1] = _sendCall(S(address(usdc), ATTACKER, 100e6));
        _agentReverts(b, abi.encodeWithSelector(TransferPolicy.BadClaim.selector, ATTACKER));
    }

    /// @dev `declare` is the first call of every batch, and checks only the batch its own
    /// `preCheck` opened: a batch without it, or a call outside a hooked batch, is refused.
    function testDeclareOnlyInsideItsBatch() public {
        _agentReverts(
            _one(_sendCall(S(address(usdc), ALICE, 1e6))), _sel(TransferPolicy.BadShape.selector)
        );
        ERC7821.Call[] memory b = new ERC7821.Call[](2);
        b[0] = _sendCall(S(address(usdc), ALICE, 1e6));
        b[1] = _declare(_autoClaims(_s(address(usdc), ALICE, 1e6)));
        _agentReverts(b, _sel(TransferPolicy.BadShape.selector));
        ERC7821.Call memory c = _declare(new TransferPolicy.Claim[](0));
        uint256 nonce = d.d.getNonce(0);
        bytes memory sig = _sig(d, d.d.computeDigest(_one(c), nonce));
        bytes memory data = abi.encode(_one(c), abi.encodePacked(nonce, sig));
        vm.expectRevert(_sel(TransferPolicy.NotDeclared.selector));
        d.d.execute(_ERC7821_BATCH_EXECUTION_MODE, data);
    }

    // ─── Attacks: the cap ───────────────────────────────────────────────

    function testCapAcrossBatches() public {
        _send(_s(address(usdc), ALICE, 300e6));
        _agentReverts(_batch(_s(address(weth), BOB, 0.1e18)), _sel(TransferPolicy.OverCap.selector));
        _send(_s(address(usdc), BOB, 200e6));
        assertEq(_spent(), CAP);
        vm.warp(T0 + 1 days);
        _send(_s(address(weth), BOB, 0.1e18));
        assertEq(_spent(), 300e6);
    }

    function testCapInsideOneBatch() public {
        S[] memory s = new S[](3);
        s[0] = S(address(usdc), ALICE, 200e6);
        s[1] = S(address(usdc), BOB, 200e6);
        s[2] = S(NATIVE, CAROL, 0.04 ether);
        _agentReverts(_batch(s), _sel(TransferPolicy.OverCap.selector));
    }

    /// @dev One base unit at any rate counts at least one USDC base unit, so dust adds up.
    function testDustNeverUndercounts() public {
        _send(_s(address(pepe), ALICE, 1));
        assertEq(_spent(), 1);
        _send(_s(address(weth), ALICE, 1));
        assertEq(_spent(), 2);
        // 1e18 - 1 PEPE base units at one USDC base unit per 1e18 still count one.
        _send(_s(address(pepe), ALICE, 1e18 - 1));
        assertEq(_spent(), 3);
        _send(_s(address(pepe), ALICE, 1e18 + 1));
        assertEq(_spent(), 5);
    }

    function testUnratedTokenRefused() public {
        _agentReverts(
            _batch(_s(address(link), ALICE, 1_000e18)),
            abi.encodeWithSelector(TransferPolicy.TokenNotAllowed.selector, address(link))
        );
    }

    // ─── Attacks: the batch's shape ─────────────────────────────────────

    function testNFTRefused() public {
        ERC7821.Call[] memory b = new ERC7821.Call[](1);
        b[0].to = address(nft);
        b[0].data =
            abi.encodeWithSignature("transferFrom(address,address,uint256)", d.eoa, ALICE, 1);
        _agentReverts(_batch(new S[](0), b), _sel(TransferPolicy.BadShape.selector));
        b[0].data =
            abi.encodeWithSignature("safeTransferFrom(address,address,uint256)", d.eoa, ALICE, 1);
        _agentReverts(_batch(new S[](0), b), _sel(TransferPolicy.BadShape.selector));
        // An NFT with a `transfer(address,uint256)` shape has no rate, as no NFT gets one.
        _agentReverts(
            _batch(_s(address(nft), ALICE, 1)),
            abi.encodeWithSelector(TransferPolicy.TokenNotAllowed.selector, address(nft))
        );
        assertEq(nft.ownerOf(1), d.eoa);
    }

    function testApproveSlippedInRefused() public {
        Puller puller = new Puller();
        ERC7821.Call[] memory b = new ERC7821.Call[](2);
        b[0].to = address(usdc);
        b[0].data = abi.encodeWithSelector(0x095ea7b3, address(puller), 100e6);
        b[1].to = address(puller);
        b[1].data = abi.encodeCall(Puller.pull, (address(usdc), d.eoa, ATTACKER, 100e6));
        _agentReverts(
            _batch(_s(address(usdc), ALICE, 1e6), b), _sel(TransferPolicy.BadShape.selector)
        );
        assertEq(usdc.balanceOf(ATTACKER), 0);
    }

    /// @dev A third party (the user's other wallet) once approved the account.
    function testTransferFromSlippedInRefused() public {
        usdc.mint(SAVINGS, 5_000e6);
        vm.prank(SAVINGS);
        usdc.approve(d.eoa, type(uint256).max);
        ERC7821.Call[] memory b = new ERC7821.Call[](1);
        b[0].to = address(usdc);
        b[0].data = abi.encodeWithSelector(0x23b872dd, SAVINGS, ATTACKER, 5_000e6);
        _agentReverts(
            _batch(_s(address(usdc), ALICE, 1e6), b), _sel(TransferPolicy.BadShape.selector)
        );
        assertEq(usdc.balanceOf(ATTACKER), 0);
    }

    /// @dev Data on a native send would call the contact; a transfer with trailing bytes
    /// would hide a second argument.
    function testCallWithDataToRecipientRefused() public {
        ERC7821.Call[] memory b = new ERC7821.Call[](1);
        b[0].to = address(contact);
        b[0].value = 0.01 ether;
        b[0].data = abi.encodeCall(ReenterRecipient.arm, (ATTACKER, ""));
        _agentReverts(_batch(new S[](0), b), _sel(TransferPolicy.BadShape.selector));
        b[0].to = address(usdc);
        b[0].value = 0;
        b[0].data = abi.encodePacked(abi.encodeWithSelector(0xa9059cbb, ALICE, 1e6), uint256(1));
        _agentReverts(_batch(new S[](0), b), _sel(TransferPolicy.BadShape.selector));
    }

    /// @dev The agent calling the policy's setters from its own batch.
    function testAgentCannotRewriteItsRows() public {
        ERC7821.Call[] memory b = new ERC7821.Call[](1);
        b[0].to = address(policy);
        bytes32[] memory h = new bytes32[](1);
        b[0].data = abi.encodeCall(TransferPolicy.approveDrops, (k.keyHash, h));
        _agentReverts(
            _batch(_s(address(usdc), ALICE, 1e6), b), _sel(TransferPolicy.BadShape.selector)
        );
    }

    /// @dev A second key with a wildcard scope, no hook, rewriting the agent key's rows.
    function testOtherKeyCannotRewriteRows() public {
        PassKey memory k2 = _randomSecp256k1PassKey();
        ERC7821.Call[] memory g = new ERC7821.Call[](2);
        g[0].data = abi.encodeWithSelector(IthacaAccount.authorize.selector, k2.k);
        g[1].data = abi.encodeWithSelector(
            GuardedExecutor.setCanExecute.selector, k2.keyHash, _ANY_TARGET, _ANY_FN_SEL, true
        );
        _runRoot(d, g);

        ERC7821.Call memory c;
        c.to = address(policy);
        c.data = abi.encodeCall(
            TransferPolicy.onInstall,
            (k.keyHash, _init(_tree(), type(uint64).max, 0, address(0), new bytes32[](0)))
        );
        _keyReverts(k2, _one(c), _sel(TransferPolicy.NotAdmin.selector));

        (address[] memory to, uint256[] memory amounts) = _list(1, 400e6);
        to[0] = ATTACKER;
        bytes32[] memory h = new bytes32[](1);
        h[0] = policy.dropHash(address(usdc), to, amounts);
        c.data = abi.encodeCall(TransferPolicy.approveDrops, (k.keyHash, h));
        _keyReverts(k2, _one(c), _sel(TransferPolicy.NotAdmin.selector));
    }

    // ─── Attacks: reentry (account guards, shown refused only) ──────────

    /// @dev A rated token turns hostile: its transfer submits a second signed batch.
    function testNestedBatchThroughTokenHookRefused() public {
        RouteTarget inner = new RouteTarget();
        hooky.setHook(inner);
        uint256 nonce = d.d.getNonce(0);
        inner.arm(
            d.eoa,
            abi.encodeCall(
                ERC7821.execute,
                (
                    _ERC7821_BATCH_EXECUTION_MODE,
                    _signed(k, _batch(_s(address(usdc), ALICE, 100e6)), nonce + 1)
                )
            )
        );
        _agentReverts(
            _batch(_s(address(hooky), ALICE, 1e18)), _sel(GuardedExecutor.PolicyForbidden.selector)
        );
    }

    function testReenteringRecipientRefused() public {
        uint256 nonce = d.d.getNonce(0);
        contact.arm(
            d.eoa,
            abi.encodeCall(
                ERC7821.execute,
                (
                    _ERC7821_BATCH_EXECUTION_MODE,
                    _signed(k, _batch(_s(address(usdc), ALICE, 100e6)), nonce + 1)
                )
            )
        );
        _agentReverts(
            _batch(_s(NATIVE, address(contact), 0.01 ether)),
            _sel(GuardedExecutor.PolicyForbidden.selector)
        );
    }

    /// @dev The reentering contact calls the policy's `postCheck` itself: the hooks key on the
    /// caller, and the contact has no open batch, so the call is refused and the send with it.
    function testReenteringRecipientCannotCallHooks() public {
        contact.arm(
            address(policy),
            abi.encodeCall(
                TransferPolicy.postCheck,
                (k.keyHash, abi.encode(new TransferPolicy.Entry[](0), false))
            )
        );
        _agentReverts(
            _batch(_s(NATIVE, address(contact), 0.01 ether)),
            _sel(TransferPolicy.NotDeclared.selector)
        );
        assertEq(_spent(), 0);
    }

    // ─── Attacks: the fee path ──────────────────────────────────────────

    function _intent(ERC7821.Call[] memory calls, uint256 fee, address recipient)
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

    /// @dev The default grant has no fee entry: the agent filling its own intent and naming
    /// itself as the fee's recipient gets nothing, whichever check refuses first (with the
    /// policy, `FeeReceiverNotPinned`; without it, the account's `NoSpendPermissions`).
    function testFeeWithNoEntryRefused() public {
        ERC7821.Call[] memory refused = _one(_sendCall(S(address(usdc), ATTACKER, 1)));
        vm.prank(ATTACKER);
        assertTrue(oc.execute(abi.encode(_intent(refused, 1, ATTACKER))) != 0);
        assertEq(usdc.balanceOf(ATTACKER), 0);
    }

    /// @dev The paid fallback: a fee entry, and the policy pinned to our relay's receiver.
    function testFeeWithAgentAsFillerRefused() public {
        ERC7821.Call[] memory refused = _one(_sendCall(S(address(usdc), ATTACKER, 1)));
        ERC7821.Call[] memory c = new ERC7821.Call[](2);
        c[0].data = abi.encodeWithSelector(
            GuardedExecutor.setSpendLimit.selector,
            k.keyHash,
            address(usdc),
            GuardedExecutor.SpendPeriod.Day,
            5e6
        );
        c[1] = _setPolicy(k, _init(_tree(), CAP, 0, RELAY_FEE, new bytes32[](0)));
        _runRoot(d, c);
        vm.prank(ATTACKER);
        assertEq(
            oc.execute(abi.encode(_intent(refused, 5e6, ATTACKER))),
            TransferPolicy.FeeReceiverNotPinned.selector
        );
        assertEq(usdc.balanceOf(ATTACKER), 0);

        Orchestrator.Intent memory u =
            _intent(_batch(_s(address(usdc), ALICE, 10e6)), 1e6, RELAY_FEE);
        assertEq(oc.execute(abi.encode(u)), 0);
        assertEq(usdc.balanceOf(RELAY_FEE), 1e6);
        // The fee counts on the account's entry, not on the transfer cap.
        assertEq(_spent(), 10e6);
    }

    // ─── Attacks: the airdropper ────────────────────────────────────────

    function testOtherAirdropperRefused() public {
        GasliteDrop other = new GasliteDrop();
        (address[] memory to, uint256[] memory amounts) = _list(3, 1e6);
        _approveDrop(address(usdc), to, amounts);
        ERC7821.Call[] memory b = _dropCalls(address(usdc), to, amounts);
        b[b.length - 2].data = abi.encodeWithSelector(0x095ea7b3, address(other), 3e6);
        b[b.length - 1].to = address(other);
        _agentReverts(b, _sel(TransferPolicy.BadShape.selector));
    }

    /// @dev Same address, other code, as on a chain where someone else deployed there.
    function testAirdropperCodeMismatchRefused() public {
        (address[] memory to, uint256[] memory amounts) = _list(3, 1e6);
        _approveDrop(address(usdc), to, amounts);
        vm.etch(address(drop), address(new FakeDrop()).code);
        _agentReverts(
            _dropCalls(address(usdc), to, amounts), _sel(TransferPolicy.AirdropNotPinned.selector)
        );
        assertEq(usdc.balanceOf(ATTACKER), 0);
    }

    function testAlteredDropListRefused() public {
        (address[] memory to, uint256[] memory amounts) = _list(3, 1e6);
        _approveDrop(address(usdc), to, amounts);
        to[1] = ATTACKER;
        _agentReverts(
            _dropCalls(address(usdc), to, amounts), _sel(TransferPolicy.DropNotApproved.selector)
        );
        to[1] = address(uint160(0x100001));
        amounts[1] = 2e6;
        _agentReverts(
            _dropCalls(address(usdc), to, amounts), _sel(TransferPolicy.DropNotApproved.selector)
        );
        // The same list in another token.
        amounts[1] = 1e6;
        _agentReverts(
            _dropCalls(address(weth), to, amounts), _sel(TransferPolicy.DropNotApproved.selector)
        );
    }

    function testDropListReplayRefused() public {
        (address[] memory to, uint256[] memory amounts) = _list(3, 1e6);
        _approveDrop(address(usdc), to, amounts);
        _runAgent(_dropCalls(address(usdc), to, amounts));
        _agentReverts(
            _dropCalls(address(usdc), to, amounts), _sel(TransferPolicy.DropNotApproved.selector)
        );
        assertEq(_spent(), 3e6);
    }

    /// @dev Each approval of a list is one use: the same list approved twice runs twice, and
    /// a later approval adds to what is left. (Audit round 2, A5 lane,
    /// `testA5SameListApprovedTwiceRunsOnce`.)
    function testSameListApprovedTwiceRunsTwice() public {
        (address[] memory to, uint256[] memory amounts) = _list(3, 1e6);
        bytes32 h = policy.dropHash(address(usdc), to, amounts);
        bytes32[] memory hs = new bytes32[](2);
        hs[0] = h;
        hs[1] = h;
        _approveDrops(hs);
        assertEq(policy.drops(d.eoa, k.keyHash, _epoch(), h), 2);
        _runAgent(_dropCalls(address(usdc), to, amounts));
        _approveDrop(address(usdc), to, amounts);
        assertEq(policy.drops(d.eoa, k.keyHash, _epoch(), h), 2);
        _runAgent(_dropCalls(address(usdc), to, amounts));
        _runAgent(_dropCalls(address(usdc), to, amounts));
        assertEq(policy.drops(d.eoa, k.keyHash, _epoch(), h), 0);
        _agentReverts(
            _dropCalls(address(usdc), to, amounts), _sel(TransferPolicy.DropNotApproved.selector)
        );
        assertEq(usdc.balanceOf(to[0]), 3e6);
        assertEq(_spent(), 9e6);
    }

    /// @dev A total above the sum leaves tokens in GasliteDrop for its next caller.
    function testDropTotalAboveSumRefused() public {
        (address[] memory to, uint256[] memory amounts) = _list(3, 1e6);
        _approveDrop(address(usdc), to, amounts);
        _agentReverts(
            _dropCalls(address(usdc), to, amounts, 300e6, 300e6),
            _sel(TransferPolicy.BadTotal.selector)
        );
        // What the attacker would collect had it gone through.
        address[] memory me = new address[](1);
        me[0] = ATTACKER;
        uint256[] memory all = new uint256[](1);
        all[0] = usdc.balanceOf(address(drop));
        if (all[0] != 0) {
            vm.prank(ATTACKER);
            drop.airdropERC20(address(usdc), me, all, 0);
        }
        assertEq(usdc.balanceOf(ATTACKER), 0);
    }

    function testDropApproveAboveTotalRefused() public {
        (address[] memory to, uint256[] memory amounts) = _list(3, 1e6);
        _approveDrop(address(usdc), to, amounts);
        _agentReverts(
            _dropCalls(address(usdc), to, amounts, 3e6, type(uint256).max),
            _sel(TransferPolicy.BadShape.selector)
        );
    }

    function testUnapprovedDropWithinCapRefused() public {
        (address[] memory to, uint256[] memory amounts) = _list(1, 400e6);
        to[0] = ATTACKER;
        _agentReverts(
            _dropCalls(address(usdc), to, amounts), _sel(TransferPolicy.DropNotApproved.selector)
        );
        assertEq(usdc.balanceOf(ATTACKER), 0);
    }

    function testDropCountsAtGrantRate() public {
        (address[] memory to, uint256[] memory amounts) = _list(2, 0.05e18);
        _approveDrop(address(weth), to, amounts);
        (address[] memory to2, uint256[] memory amounts2) = _list(3, 0.05e18);
        _approveDrop(address(weth), to2, amounts2);
        _runAgent(_dropCalls(address(weth), to, amounts));
        assertEq(_spent(), 300e6);
        _agentReverts(
            _dropCalls(address(weth), to2, amounts2), _sel(TransferPolicy.OverCap.selector)
        );
    }

    function testDropInUnratedTokenRefused() public {
        (address[] memory to, uint256[] memory amounts) = _list(3, 1e18);
        _approveDrop(address(link), to, amounts);
        _agentReverts(
            _dropCalls(address(link), to, amounts),
            abi.encodeWithSelector(TransferPolicy.TokenNotAllowed.selector, address(link))
        );
    }

    function testDropThroughHostileTokenRefused() public {
        (address[] memory to, uint256[] memory amounts) = _list(2, 1e18);
        _approveDrop(address(hooky), to, amounts);
        RouteTarget inner = new RouteTarget();
        hooky.setHook(inner);
        uint256 nonce = d.d.getNonce(0);
        inner.arm(
            d.eoa,
            abi.encodeCall(
                ERC7821.execute,
                (
                    _ERC7821_BATCH_EXECUTION_MODE,
                    _signed(k, _batch(_s(address(usdc), ALICE, 100e6)), nonce + 1)
                )
            )
        );
        // GasliteDrop drops the revert reason (`revert(0, 0)`); the trace shows PolicyForbidden.
        _agentReverts(_dropCalls(address(hooky), to, amounts), "");
    }

    function testDropETHValueAboveSumRefused() public {
        (address[] memory to, uint256[] memory amounts) = _list(3, 0.001 ether);
        _approveDrop(NATIVE, to, amounts);
        _agentReverts(
            _dropCalls(NATIVE, to, amounts, 0.1 ether, 0), _sel(TransferPolicy.BadTotal.selector)
        );
    }

    // ─── Attacks: tokens that only look like an ERC-20 ─────────────────

    function _rateToo(address token, uint128 r) internal {
        tree.push(L(token, r));
        _regrant(_tree(), CAP, 0, address(0), new bytes32[](0));
    }

    /// @dev An ERC-721 without ERC-165 fits the `transfer` and `approve` shapes. It never gets
    /// a rate, so neither mode moves it, and no drop reset ever approves its id 0.
    function testERC721WithoutERC165Refused() public {
        MockNFTNo165 bare = new MockNFTNo165();
        bare.mint(d.eoa, 0);
        bare.mint(d.eoa, 1);
        _rateToo(address(bare), 1e24);
        bytes memory err = abi.encodeWithSelector(TransferPolicy.NotERC20.selector, address(bare));
        _agentReverts(_batch(_s(address(bare), ALICE, 1)), err);
        (address[] memory to, uint256[] memory amounts) = _list(1, 1);
        _approveDrop(address(bare), to, amounts);
        _agentReverts(_dropCalls(address(bare), to, amounts), err);
        assertEq(bare.ownerOf(0), d.eoa);
        assertEq(bare.ownerOf(1), d.eoa);
        assertEq(bare.getApproved(0), address(0));
    }

    /// @dev An ERC-404 style hybrid answers `allowance` like an ERC-20 and passes in both
    /// modes; keeping it out is the passkey's rating. The drop's reset, `approve(DROP, 0)`,
    /// approves the hybrid's id 0 to GasliteDrop, which stays inert: GasliteDrop pulls only
    /// from its caller, and a drop of total 0 that would pull id 0 is refused by the account.
    function testHybrid404PassesAndIdZeroApprovalStaysInert() public {
        MockHybrid404 hy = new MockHybrid404();
        hy.mint(d.eoa, 100);
        hy.mintId(d.eoa, 0);
        _rateToo(address(hy), 1e24);

        _send(_s(address(hy), ALICE, 5));
        assertEq(hy.balanceOf(ALICE), 5);

        (address[] memory to, uint256[] memory amounts) = _list(2, 3);
        _approveDrop(address(hy), to, amounts);
        _runAgent(_dropCalls(address(hy), to, amounts));
        assertEq(hy.balanceOf(to[1]), 3);
        assertEq(hy.allowance(d.eoa, address(drop)), 0);
        assertEq(hy.getApproved(0), address(drop));

        address[] memory a = new address[](1);
        a[0] = ATTACKER;
        vm.prank(ATTACKER);
        drop.airdropERC20(address(hy), a, new uint256[](1), 0);
        assertEq(hy.ownerOf(0), d.eoa);

        (to, amounts) = _list(1, 0);
        _approveDrop(address(hy), to, amounts);
        _agentReverts(
            _dropCalls(address(hy), to, amounts), _sel(GuardedExecutor.ZeroApproval.selector)
        );
        assertEq(hy.ownerOf(0), d.eoa);
    }

    /// @dev No path needs `approve(x, 0)`: sends carry no approve and a drop approves its
    /// total. A list of zero amounts is the only way to get one, and the account refuses it.
    function testZeroTotalDropRefusedByAccount() public {
        (address[] memory to, uint256[] memory amounts) = _list(2, 0);
        _approveDrop(address(usdc), to, amounts);
        _agentReverts(
            _dropCalls(address(usdc), to, amounts), _sel(GuardedExecutor.ZeroApproval.selector)
        );
    }

    /// @dev A token that ignores the account's zero approve and never spends an allowance
    /// leaves GasliteDrop approved for the whole total.
    function testAllowanceLeftAfterDropRefused() public {
        UnspentAllowanceToken bad = new UnspentAllowanceToken();
        bad.mint(d.eoa, 100e18);
        _rateToo(address(bad), 1e6);
        (address[] memory to, uint256[] memory amounts) = _list(2, 1e18);
        _approveDrop(address(bad), to, amounts);
        _agentReverts(
            _dropCalls(address(bad), to, amounts),
            abi.encodeWithSelector(TransferPolicy.AllowanceLeft.selector, address(bad))
        );
        assertEq(bad.balanceOf(to[0]), 0);
    }

    /// @dev The check is on the result: a token that ignores a zero approve but spends the
    /// allowance in full ends at zero and passes.
    function testStickyTokenSpentInFullPasses() public {
        StickyAllowanceToken sticky = new StickyAllowanceToken();
        sticky.mint(d.eoa, 100e18);
        _rateToo(address(sticky), 1e6);
        (address[] memory to, uint256[] memory amounts) = _list(2, 1e18);
        _approveDrop(address(sticky), to, amounts);
        _runAgent(_dropCalls(address(sticky), to, amounts));
        assertEq(sticky.allowance(d.eoa, address(drop)), 0);
        assertEq(sticky.balanceOf(to[1]), 1e18);
    }

    // ─── Grant lifetime: rates are signed once, so the grant ends with the key ──

    function _rootReverts(ERC7821.Call[] memory calls, bytes memory err) internal {
        uint256 nonce = d.d.getNonce(0);
        bytes memory sig = _sig(d, d.d.computeDigest(calls, nonce));
        bytes memory data = abi.encode(calls, abi.encodePacked(nonce, sig));
        vm.expectRevert(err);
        d.d.execute(_ERC7821_BATCH_EXECUTION_MODE, data);
    }

    function testGrantNeedsKeyExpiryWithin30Days() public {
        PassKey memory k2 = _randomSecp256k1PassKey();
        bytes memory err = _sel(TransferPolicy.KeyExpiry.selector);
        _rootReverts(_grantCalls(k2, _tree(), CAP, 0, address(0), new bytes32[](0)), err);
        k2.k.expiry = uint40(block.timestamp + 30 days + 1);
        _rootReverts(_grantCalls(k2, _tree(), CAP, 0, address(0), new bytes32[](0)), err);
        k2.k.expiry = uint40(block.timestamp + 30 days);
        _runRoot(d, _grantCalls(k2, _tree(), CAP, 0, address(0), new bytes32[](0)));
    }

    /// @dev The account updates a key's expiry in place; the grant still ends at the expiry
    /// it was installed with, fees included.
    function testGrantEndsAtInstalledExpiry() public {
        IthacaAccount.Key memory longer = k.k;
        longer.expiry = uint40(block.timestamp + 365 days);
        ERC7821.Call memory c;
        c.data = abi.encodeWithSelector(IthacaAccount.authorize.selector, longer);
        _runRoot(d, _one(c));
        _send(_s(address(usdc), ALICE, 1e6));

        vm.warp(T0 + 12 hours + 30 days + 1);
        _agentReverts(
            _batch(_s(address(usdc), ALICE, 1e6)), _sel(TransferPolicy.GrantEnded.selector)
        );
        vm.prank(d.eoa);
        vm.expectRevert(TransferPolicy.GrantEnded.selector);
        policy.checkPay(k.keyHash, address(usdc), 1, RELAY_FEE);
    }

    // ─── The grant the phone sends: narrow scopes, the policy behind them ──

    /// @dev Six scopes. The policy is the gate; the scopes keep a policy bug from reaching
    /// anything but these selectors.
    function _phoneGrant(PassKey memory key, bytes memory initData)
        internal
        view
        returns (ERC7821.Call[] memory c)
    {
        c = new ERC7821.Call[](8);
        c[0].data = abi.encodeWithSelector(IthacaAccount.authorize.selector, key.k);
        c[1].data = _scope(key, address(policy), TransferPolicy.declare.selector);
        c[2].data = _scope(key, _ANY_TARGET, bytes4(0xa9059cbb));
        c[3].data = _scope(key, _ANY_TARGET, _EMPTY_CALLDATA_FN_SEL);
        c[4].data = _scope(key, _ANY_TARGET, bytes4(0x095ea7b3));
        c[5].data = _scope(key, address(drop), GasliteDrop.airdropERC20.selector);
        c[6].data = _scope(key, address(drop), GasliteDrop.airdropETH.selector);
        c[7].data =
            abi.encodeCall(GuardedExecutor.setPolicy, (key.keyHash, address(policy), initData));
    }

    function _scope(PassKey memory key, address target, bytes4 sel)
        internal
        pure
        returns (bytes memory)
    {
        return abi.encodeWithSelector(
            GuardedExecutor.setCanExecute.selector, key.keyHash, target, sel, true
        );
    }

    function testPhoneGrantSendsAndDrops() public {
        k = _agentKey();
        (address[] memory to, uint256[] memory amounts) = _list(3, 1e6);
        bytes32[] memory h = new bytes32[](2);
        h[0] = policy.dropHash(address(usdc), to, amounts);
        h[1] = policy.dropHash(NATIVE, to, amounts);
        _runRoot(d, _phoneGrant(k, _init(_tree(), CAP, 0, address(0), h)));
        S[] memory s = new S[](2);
        s[0] = S(address(usdc), ALICE, 10e6);
        s[1] = S(NATIVE, BOB, 0.001 ether);
        _send(s);
        _runAgent(_dropCalls(address(usdc), to, amounts));
        _runAgent(_dropCalls(NATIVE, to, amounts));
        assertEq(_spent(), 10e6 + 3e6 + 3e6 + 1);
        // The policy refuses a selector outside the six before the account's scopes would.
        ERC7821.Call[] memory b = new ERC7821.Call[](1);
        b[0].to = address(usdc);
        b[0].data = abi.encodeWithSelector(0x23b872dd, d.eoa, ATTACKER, 1);
        _agentReverts(_batch(new S[](0), b), _sel(TransferPolicy.BadShape.selector));
    }

    // ─── Gas (run with --isolate: each top-level call is its own transaction) ──

    PassKey plain;

    function _who(uint256 base, uint256 i) internal pure returns (address) {
        return address(uint160(base + i));
    }

    /// @dev 400 contacts, USDC and ETH rated, no cap in the way; and a plain session key with
    /// the same scopes and an account spend entry, the way a key without a policy is limited.
    function _gasSetUp() internal {
        delete tree;
        for (uint256 i; i < 400; ++i) {
            tree.push(L(_who(0x200000, i), 0));
        }
        tree.push(L(address(usdc), 1e18));
        tree.push(L(NATIVE, ETH_RATE));
        _regrant(_tree(), type(uint64).max, 0, address(0), new bytes32[](0));
        usdc.mint(d.eoa, 1e15);
        vm.deal(d.eoa, 1_000 ether);

        plain = _randomSecp256k1PassKey();
        ERC7821.Call[] memory c = new ERC7821.Call[](6);
        c[0].data = abi.encodeWithSelector(IthacaAccount.authorize.selector, plain.k);
        c[1].data = _scope(plain, address(usdc), bytes4(0xa9059cbb));
        c[2].data = _scope(plain, address(usdc), bytes4(0x095ea7b3));
        c[3].data = _scope(plain, address(drop), GasliteDrop.airdropERC20.selector);
        c[4].data = abi.encodeWithSelector(
            GuardedExecutor.setSpendLimit.selector,
            plain.keyHash,
            address(usdc),
            GuardedExecutor.SpendPeriod.Day,
            type(uint192).max
        );
        c[5].data = _scope(plain, _ANY_TARGET, _EMPTY_CALLDATA_FN_SEL);
        _runRoot(d, c);
    }

    function _usdcTo(uint256 base, uint256 from, uint256 n, uint256 amt)
        internal
        pure
        returns (S[] memory s)
    {
        s = new S[](n);
        for (uint256 i; i < n; ++i) {
            s[i] = S(address(0), _who(base, from + i), amt);
        }
    }

    function _withToken(S[] memory s, address token) internal pure returns (S[] memory) {
        for (uint256 i; i < s.length; ++i) {
            s[i].token = token;
        }
        return s;
    }

    function _plainCalls(S[] memory s) internal pure returns (ERC7821.Call[] memory c) {
        c = new ERC7821.Call[](s.length);
        for (uint256 i; i < s.length; ++i) {
            c[i] = _sendCall(s[i]);
        }
    }

    function _gas(PassKey memory key, ERC7821.Call[] memory c) internal returns (uint256) {
        bytes memory data = _signed(key, c, d.d.getNonce(0));
        d.d.execute(_ERC7821_BATCH_EXECUTION_MODE, data);
        return vm.lastCallGas().gasTotalUsed;
    }

    function _bytes(PassKey memory key, ERC7821.Call[] memory c)
        internal
        view
        returns (uint256 len, uint256 nz)
    {
        bytes memory data = _signed(key, c, d.d.getNonce(0));
        len = data.length;
        for (uint256 i; i < len; ++i) {
            if (data[i] != 0) ++nz;
        }
    }

    function _log(string memory label, PassKey memory key, ERC7821.Call[] memory c) internal {
        (uint256 len, uint256 nz) = _bytes(key, c);
        console2.log(label, _gas(key, c), len, nz);
    }

    /// @dev Plain key against hooked key, USDC to N recipients, first (fresh recipients, for
    /// the hook unproved ones) and later (same recipients again). Columns: gas, calldata bytes,
    /// nonzero calldata bytes.
    function testGasNativeBatches() public {
        _gasSetUp();
        // Warm-up: the USDC rate claim, once per grant, kept out of the rows below.
        _log(
            "hooked, first send ever (rate claim + 1 contact)",
            k,
            _batch(_withToken(_usdcTo(0x200000, 0, 1, 1e6), address(usdc)))
        );
        uint256[4] memory ns = [uint256(1), 10, 50, 200];
        uint256[4] memory from = [uint256(1), 2, 12, 200];
        for (uint256 j; j < 4; ++j) {
            // Its own test: the 200-recipient rows run the test itself out of gas here.
            if (ns[j] == 200) continue;
            uint256 n = ns[j];
            S[] memory s = _withToken(_usdcTo(0x200000, from[j], n, 1e6), address(usdc));
            console2.log("N", n);
            _log("  hooked first", k, _batch(s));
            _log("  hooked later", k, _batch(s));
            S[] memory p = _withToken(_usdcTo(0x300000, from[j], n, 1e6), address(usdc));
            _log("  plain first", plain, _plainCalls(p));
            _log("  plain later", plain, _plainCalls(p));
        }
    }

    /// @dev 200 do not fit one hooked batch (45 USDC sends at most), so four batches of 50 of
    /// a plain token.
    function testGasNative200() public {
        _gasSetUp();
        _runAgent(_batch(_withToken(_usdcTo(0x200000, 0, 1, 1e6), address(usdc))));
        console2.log("N", uint256(200));
        // Plain first: test memory only grows, and the hooked rows build 400-leaf proofs.
        // A plain key's batch of 200 same-token transfers fails in the account's own spend
        // tracking, so the plain rows are the sizes that pass, with a capped gas budget.
        uint256[4] memory sizes = [uint256(100), 150, 175, 200];
        for (uint256 i; i < 4; ++i) {
            ERC7821.Call[] memory c =
                _plainCalls(_withToken(_usdcTo(0x300000, 200, sizes[i], 1e6), address(usdc)));
            bytes memory data = _signed(plain, c, d.d.getNonce(0));
            uint256 snap = vm.snapshotState();
            uint256 before = gasleft();
            (bool ok,) = d.eoa.call{gas: 30_000_000}(
                abi.encodeWithSelector(
                    ERC7821.execute.selector, _ERC7821_BATCH_EXECUTION_MODE, data
                )
            );
            console2.log("  plain first, N / ok / gas", sizes[i], ok, before - gasleft());
            vm.revertToState(snap);
        }
        uint256[2] memory g;
        for (uint256 round; round < 2; ++round) {
            for (uint256 q; q < 4; ++q) {
                g[
                    round
                ] += _gas(
                    k, _batch(_withToken(_usdcTo(0x200000, 200 + 50 * q, 50, 1e6), address(usdc)))
                );
            }
        }
        console2.log("  hooked first, 4 batches of 50, summed", g[0]);
        console2.log("  hooked later, 4 batches of 50, summed", g[1]);
    }

    function _tries(ERC7821.Call[] memory c) internal returns (bool ok, bytes memory ret) {
        bytes memory data = _signed(k, c, d.d.getNonce(0));
        uint256 snap = vm.snapshotState();
        (ok, ret) = d.eoa
            .call(
                abi.encodeWithSelector(
                    ERC7821.execute.selector, _ERC7821_BATCH_EXECUTION_MODE, data
                )
            );
        vm.revertToState(snap);
    }

    /// @dev The largest hooked batch under the hook's 150,000 gas ceiling, first and later.
    function testGasNativeMaxN() public {
        _gasSetUp();
        _runAgent(_batch(_withToken(_usdcTo(0x200000, 399, 1, 1e6), address(usdc))));
        uint256 lo = _maxN(1, 399);
        console2.log("max N, first (all unproved)", lo);
        (, bytes memory why) =
            _tries(_batch(_withToken(_usdcTo(0x200000, 0, lo + 1, 1e6), address(usdc))));
        console2.log("  one more reverts with bytes", why.length);

        for (uint256 i; i < 390; i += 10) {
            _runAgent(_batch(_withToken(_usdcTo(0x200000, i, 10, 1e6), address(usdc))));
        }
        lo = _maxN(1, 390);
        console2.log("max N, later (all remembered)", lo);
        if (lo < 390) {
            (, why) = _tries(_batch(_withToken(_usdcTo(0x200000, 0, lo + 1, 1e6), address(usdc))));
            console2.log("  one more reverts with bytes", why.length);
        }
    }

    function _maxN(uint256 lo, uint256 hi) internal returns (uint256) {
        while (lo < hi) {
            uint256 mid = (lo + hi + 1) / 2;
            (bool ok,) = _tries(_batch(_withToken(_usdcTo(0x200000, 0, mid, 1e6), address(usdc))));
            if (ok) lo = mid;
            else hi = mid - 1;
        }
        return lo;
    }

    /// @dev Whether a fresh drop of `n` rows of `token` runs, its rate unclaimed; state is
    /// rolled back.
    function _dropRuns(address token, uint256 n) internal returns (bool ok) {
        address[] memory to = new address[](n);
        uint256[] memory a = new uint256[](n);
        for (uint256 i; i < n; ++i) {
            to[i] = _who(0x700000, i);
            a[i] = token == NATIVE ? 0.0001 ether : 1e6;
        }
        uint256 snap = vm.snapshotState();
        _approveList(to, a, token);
        (ok,) = _tries(_dropCalls(token, to, a));
        vm.revertToState(snap);
    }

    /// @dev The ceilings the natspec states, 45 sends and 200 drop rows in one hooked batch,
    /// hold for USDC behind its proxy, the dearest token to read. (Audit round 2, A5 lane,
    /// `testA5MaxSendsAndRowsBehindProxy`: 48 sends and about 211 rows measured.) Run with
    /// --isolate for the real margin; without it warm slots let more through.
    function testCeilingsHoldBehindAProxiedToken() public {
        usdc = MockPaymentToken(address(new SlotProxy(address(new MockPaymentToken()))));
        _gasSetUp();
        uint256 sends = _maxN(1, 80);
        console2.log("max sends, proxied token", sends);
        assertGe(sends, 45);
        assertTrue(_dropRuns(address(usdc), 200));
        assertTrue(_dropRuns(NATIVE, 200));
    }

    function _approveList(address[] memory to, uint256[] memory amounts, address token) internal {
        bytes32[] memory h = new bytes32[](1);
        h[0] = policy.dropHash(token, to, amounts);
        _approveDrops(h);
    }

    /// @dev Approved list hashes through GasliteDrop, hooked; a plain key doing the same drop.
    function testGasDrops() public {
        _gasSetUp();
        (address[] memory w, uint256[] memory wa) = _list(1, 1e6);
        _approveList(w, wa, address(usdc));
        _log("hooked drop, first ever (rate claim + 1)", k, _dropCalls(address(usdc), w, wa));

        uint256[3] memory ns = [uint256(10), 50, 200];
        for (uint256 j; j < 3; ++j) {
            uint256 n = ns[j];
            address[] memory to = new address[](n);
            uint256[] memory a1 = new uint256[](n);
            uint256[] memory a2 = new uint256[](n);
            for (uint256 i; i < n; ++i) {
                to[i] = _who(0x400000 + j * 0x1000, i);
                a1[i] = 5e6;
                a2[i] = 6e6;
            }
            _approveList(to, a1, address(usdc));
            _approveList(to, a2, address(usdc));
            console2.log("N", n);
            _log("  hooked drop first", k, _dropCalls(address(usdc), to, a1));
            _log("  hooked drop later", k, _dropCalls(address(usdc), to, a2));
            for (uint256 i; i < n; ++i) {
                to[i] = _who(0x500000 + j * 0x1000, i);
            }
            _log("  plain drop first", plain, _plainDrop(to, a1));
            _log("  plain drop later", plain, _plainDrop(to, a2));
            for (uint256 i; i < n; ++i) {
                to[i] = _who(0x600000 + j * 0x1000, i);
                a1[i] = 0.0001 ether;
            }
            _approveList(to, a1, NATIVE);
            _log(
                "  hooked ETH drop first (incl. rate claim at N=10)", k, _dropCalls(NATIVE, to, a1)
            );
        }
    }

    function _plainDrop(address[] memory to, uint256[] memory amounts)
        internal
        view
        returns (ERC7821.Call[] memory c)
    {
        uint256 total;
        for (uint256 i; i < amounts.length; ++i) {
            total += amounts[i];
        }
        c = new ERC7821.Call[](2);
        c[0].to = address(usdc);
        c[0].data = abi.encodeWithSelector(0x095ea7b3, address(drop), total);
        c[1].to = address(drop);
        c[1].data = abi.encodeCall(GasliteDrop.airdropERC20, (address(usdc), to, amounts, total));
    }

    function _rootGas(ERC7821.Call[] memory c) internal returns (uint256) {
        uint256 nonce = d.d.getNonce(0);
        bytes memory sig = _sig(d, d.d.computeDigest(c, nonce));
        d.d.execute(_ERC7821_BATCH_EXECUTION_MODE, abi.encode(c, abi.encodePacked(nonce, sig)));
        return vm.lastCallGas().gasTotalUsed;
    }

    /// @dev The passkey's side: the phone grant, a plain grant, and later drop approvals.
    function testGasGrant() public {
        PassKey memory k4 = _agentKey();
        console2.log(
            "phone grant (8 calls, no drops)",
            _rootGas(_phoneGrant(k4, _init(_tree(), CAP, 0, address(0), new bytes32[](0))))
        );
        PassKey memory k5 = _agentKey();
        bytes32[] memory h10 = new bytes32[](10);
        for (uint256 i; i < 10; ++i) {
            h10[i] = keccak256(abi.encode(i));
        }
        console2.log(
            "phone grant with 10 drop hashes",
            _rootGas(_phoneGrant(k5, _init(_tree(), CAP, 0, address(0), h10)))
        );
        PassKey memory k6 = _randomSecp256k1PassKey();
        ERC7821.Call[] memory c = new ERC7821.Call[](3);
        c[0].data = abi.encodeWithSelector(IthacaAccount.authorize.selector, k6.k);
        c[1].data = _scope(k6, address(usdc), bytes4(0xa9059cbb));
        c[2].data = abi.encodeWithSelector(
            GuardedExecutor.setSpendLimit.selector,
            k6.keyHash,
            address(usdc),
            GuardedExecutor.SpendPeriod.Day,
            CAP
        );
        console2.log("plain grant (USDC transfer scope + spend entry)", _rootGas(c));
        ERC7821.Call memory a;
        a.to = address(policy);
        bytes32[] memory h1 = new bytes32[](1);
        h1[0] = keccak256("one");
        a.data = abi.encodeCall(TransferPolicy.approveDrops, (k.keyHash, h1));
        console2.log("approveDrops, 1 hash", _rootGas(_one(a)));
        for (uint256 i; i < 10; ++i) {
            h10[i] = keccak256(abi.encode(i, "later"));
        }
        a.data = abi.encodeCall(TransferPolicy.approveDrops, (k.keyHash, h10));
        console2.log("approveDrops, 10 hashes", _rootGas(_one(a)));
    }

    // ─── Internal review ────────────────────────────────────────────────

    /// @dev Review note: another key, or the EOA, calling `preCheck` directly with the agent's
    /// approved drop would mark the list used. Both are refused, and the agent's drop still runs.
    function testDirectPreCheckCannotUseAnApprovedDrop() public {
        (address[] memory to, uint256[] memory amounts) = _list(3, 1e6);
        _approveDrop(address(usdc), to, amounts);
        ERC7821.Call[] memory dropBatch = _dropCalls(address(usdc), to, amounts);
        ERC7821.Call memory c;
        c.to = address(policy);
        c.data = abi.encodeCall(TransferPolicy.preCheck, (k.keyHash, address(0), 0, dropBatch));

        PassKey memory k2 = _randomSecp256k1PassKey();
        ERC7821.Call[] memory g = new ERC7821.Call[](2);
        g[0].data = abi.encodeWithSelector(IthacaAccount.authorize.selector, k2.k);
        g[1].data = abi.encodeWithSelector(
            GuardedExecutor.setCanExecute.selector, k2.keyHash, _ANY_TARGET, _ANY_FN_SEL, true
        );
        _runRoot(d, g);
        _keyReverts(k2, _one(c), _sel(TransferPolicy.NotHooked.selector));
        _rootReverts(_one(c), _sel(TransferPolicy.NotHooked.selector));

        assertEq(
            policy.drops(d.eoa, k.keyHash, _epoch(), policy.dropHash(address(usdc), to, amounts)), 1
        );
        _runAgent(dropBatch);
        assertEq(usdc.balanceOf(to[2]), 1e6);
    }

    /// @dev Uninstalling, when the key's policy is replaced, clears the grant: no fee receiver
    /// or end date outlives the policy on the key.
    function testUninstallClearsTheGrant() public {
        _regrant(_tree(), CAP, 0, RELAY_FEE, new bytes32[](0));
        (address fee, uint40 ends) = policy.grants(d.eoa, k.keyHash);
        assertEq(fee, RELAY_FEE);
        assertGt(ends, 0);
        ERC7821.Call memory c;
        TransferPolicy other = new TransferPolicy(address(drop), address(drop).codehash);
        c.data = abi.encodeCall(
            GuardedExecutor.setPolicy,
            (k.keyHash, address(other), _init(_tree(), CAP, 0, address(0), new bytes32[](0)))
        );
        _runRoot(d, _one(c));
        assertEq(d.d.policyOf(k.keyHash), address(other));
        (fee, ends) = policy.grants(d.eoa, k.keyHash);
        assertEq(fee, address(0));
        assertEq(ends, 0);
        (,, bool installed,,,,) = policy.states(d.eoa, k.keyHash);
        assertFalse(installed);
    }

    /// @dev A `balanceOf` that reverts or returns short is refused, never read as zero.
    function testBalanceReadFailureRefused() public {
        bytes memory read = abi.encodeWithSelector(0x70a08231, d.eoa);
        vm.mockCallRevert(address(usdc), read, "");
        _agentReverts(
            _batch(_s(address(usdc), ALICE, 1e6)),
            abi.encodeWithSelector(TransferPolicy.BalanceUnread.selector, address(usdc))
        );
        vm.mockCall(address(usdc), read, abi.encodePacked(bytes16(0)));
        _agentReverts(
            _batch(_s(address(usdc), ALICE, 1e6)),
            abi.encodeWithSelector(TransferPolicy.BalanceUnread.selector, address(usdc))
        );
    }

    // ─── Audit round 2 regressions (A5 lane) ────────────────────────────

    function _pre(bytes32 keyHash, ERC7821.Call[] memory batch)
        internal
        view
        returns (ERC7821.Call memory c)
    {
        c.to = address(policy);
        c.data = abi.encodeCall(TransferPolicy.preCheck, (keyHash, address(0), 0, batch));
    }

    /// @dev A key hooked by another policy cannot reach `preCheck` for itself or for the agent,
    /// and the agent's own batch cannot call it: neither is a send shape.
    function testPreCheckUnreachableFromOtherContexts() public {
        (address[] memory to, uint256[] memory amounts) = _list(3, 1e6);
        _approveDrop(address(usdc), to, amounts);
        ERC7821.Call[] memory dropBatch = _dropCalls(address(usdc), to, amounts);

        PassKey memory k2 = _agentKey();
        ERC7821.Call[] memory g = new ERC7821.Call[](3);
        g[0].data = abi.encodeWithSelector(IthacaAccount.authorize.selector, k2.k);
        g[1].data = abi.encodeWithSelector(
            GuardedExecutor.setCanExecute.selector, k2.keyHash, _ANY_TARGET, _ANY_FN_SEL, true
        );
        g[2].data = abi.encodeCall(
            GuardedExecutor.setPolicy, (k2.keyHash, address(new AllowAllPolicy()), "")
        );
        _runRoot(d, g);
        _keyReverts(k2, _one(_pre(k.keyHash, dropBatch)), _sel(TransferPolicy.NotHooked.selector));
        _keyReverts(k2, _one(_pre(k2.keyHash, dropBatch)), _sel(TransferPolicy.NotHooked.selector));

        ERC7821.Call[] memory own = new ERC7821.Call[](2);
        own[0] = _declare(new TransferPolicy.Claim[](0));
        own[1] = _pre(k.keyHash, dropBatch);
        _agentReverts(own, _sel(TransferPolicy.BadShape.selector));

        _runAgent(dropBatch);
        assertEq(usdc.balanceOf(to[1]), 1e6);
    }

    function testRootCannotCallDeclareOrPostCheck() public {
        _rootReverts(
            _one(_declare(new TransferPolicy.Claim[](0))), _sel(TransferPolicy.NotDeclared.selector)
        );
        ERC7821.Call memory pc;
        pc.to = address(policy);
        pc.data = abi.encodeCall(
            TransferPolicy.postCheck, (k.keyHash, abi.encode(new TransferPolicy.Entry[](0), false))
        );
        _rootReverts(_one(pc), _sel(TransferPolicy.NotDeclared.selector));
    }

    /// @dev A revoke leaves the policy's rows (the account calls no `onUninstall` there); they
    /// stay inert while the key has no policy, and die with the epoch when it is hooked again.
    function testRowsAfterRevokeAreInert() public {
        (address[] memory to, uint256[] memory amounts) = _list(3, 1e6);
        _approveDrop(address(usdc), to, amounts);
        ERC7821.Call[] memory dropBatch = _dropCalls(address(usdc), to, amounts);
        bytes32 h = policy.dropHash(address(usdc), to, amounts);
        uint256 e0 = _epoch();

        ERC7821.Call memory c;
        c.data = abi.encodeWithSelector(IthacaAccount.revoke.selector, k.keyHash);
        _runRoot(d, _one(c));

        ERC7821.Call[] memory g = new ERC7821.Call[](2);
        g[0].data = abi.encodeWithSelector(IthacaAccount.authorize.selector, k.k);
        g[1].data = abi.encodeWithSelector(
            GuardedExecutor.setCanExecute.selector, k.keyHash, _ANY_TARGET, _ANY_FN_SEL, true
        );
        _runRoot(d, g);
        assertEq(d.d.policyOf(k.keyHash), address(0));
        _agentReverts(_one(_pre(k.keyHash, dropBatch)), _sel(TransferPolicy.NotHooked.selector));

        _regrant(_tree(), CAP, 0, address(0), new bytes32[](0));
        assertEq(_epoch(), e0 + 1);
        assertEq(policy.drops(d.eoa, k.keyHash, _epoch(), h), 0);
        _agentReverts(dropBatch, _sel(TransferPolicy.DropNotApproved.selector));
    }

    /// @dev A listed recipient calling the airdropper again from its `receive` takes nothing:
    /// the whole drop reverts.
    function testDropRecipientCannotTakeInFlight() public {
        Thief thief = new Thief();
        address[] memory to = new address[](2);
        uint256[] memory amounts = new uint256[](2);
        to[0] = address(thief);
        to[1] = BOB;
        amounts[0] = 0.001 ether;
        amounts[1] = 0.001 ether;
        _approveDrop(NATIVE, to, amounts);
        thief.arm(drop, 0.001 ether);
        _runAgentFails(_dropCalls(NATIVE, to, amounts));
        assertEq(address(thief).balance, 0);
        assertEq(d.eoa.balance, 10 ether);
    }

    function _runAgentFails(ERC7821.Call[] memory c) internal {
        bytes memory data = _signed(k, c, d.d.getNonce(0));
        (bool ok,) = d.eoa
            .call(
                abi.encodeWithSelector(
                    ERC7821.execute.selector, _ERC7821_BATCH_EXECUTION_MODE, data
                )
            );
        assertFalse(ok);
    }

    function _withUsdt() internal returns (UsdtLike usdt) {
        usdt = new UsdtLike();
        usdt.mint(d.eoa, 1_000e6);
        tree.push(L(address(usdt), 1e18));
        _regrant(_tree(), CAP, 0, address(0), new bytes32[](0));
    }

    /// @dev A token with Tether's shape sends and drops, and every approve is reset.
    function testUsdtLikeSendsAndDrops() public {
        UsdtLike usdt = _withUsdt();
        (address[] memory to, uint256[] memory amounts) = _list(3, 1e6);
        _approveDrop(address(usdt), to, amounts);
        _send(_s(address(usdt), ALICE, 10e6));
        _send(_s(address(usdt), ALICE, 10e6));
        _runAgent(_dropCalls(address(usdt), to, amounts));
        _approveDrop(address(usdt), to, amounts);
        _runAgent(_dropCalls(address(usdt), to, amounts));
        assertEq(usdt.balanceOf(ALICE), 20e6);
        assertEq(usdt.balanceOf(to[2]), 2e6);
        assertEq(usdt.allowance(d.eoa, address(drop)), 0);
        assertEq(_spent(), 26e6);
    }

    /// @dev Listing limit: a standing allowance to the airdropper, given outside the grant,
    /// blocks a Tether-shaped drop until the user clears it with a root call.
    function testUsdtLikeStandingAllowanceBlocksDropUntilCleared() public {
        UsdtLike usdt = _withUsdt();
        (address[] memory to, uint256[] memory amounts) = _list(3, 1e6);
        _approveDrop(address(usdt), to, amounts);
        vm.prank(d.eoa);
        usdt.approve(address(drop), type(uint256).max);
        (bool ok,) = _tries(_dropCalls(address(usdt), to, amounts));
        assertFalse(ok);

        ERC7821.Call memory c;
        c.to = address(usdt);
        c.data = abi.encodeWithSelector(0x095ea7b3, address(drop), 0);
        _runRoot(d, _one(c));
        _runAgent(_dropCalls(address(usdt), to, amounts));
        assertEq(usdt.balanceOf(to[0]), 1e6);
    }

    /// @dev One row that refuses ETH fails the whole drop, which keeps its use.
    function testOneRefusingRowFailsTheWholeDrop() public {
        (address[] memory to, uint256[] memory amounts) = _list(3, 0.001 ether);
        to[1] = address(new NoEth());
        _approveDrop(NATIVE, to, amounts);
        _runAgentFails(_dropCalls(NATIVE, to, amounts));
        assertEq(to[0].balance, 0);
        assertEq(policy.drops(d.eoa, k.keyHash, _epoch(), policy.dropHash(NATIVE, to, amounts)), 1);
    }

    /// @dev One contact that reverts on receipt fails the whole send batch.
    function testOneRefusingContactFailsTheWholeBatch() public {
        contact.arm(address(usdc), abi.encodeWithSelector(0x23b872dd, address(1), address(2), 1));
        S[] memory s = new S[](2);
        s[0] = S(NATIVE, ALICE, 0.001 ether);
        s[1] = S(NATIVE, address(contact), 0.001 ether);
        _runAgentFails(_batch(s));
        assertEq(ALICE.balance, 0);
        assertEq(_spent(), 0);
    }

    // ─── setRoot: contacts and rates change without a re-grant ──────────

    function _setRootCall(bytes32 keyHash, bytes32 root)
        internal
        view
        returns (ERC7821.Call memory c)
    {
        c.to = address(policy);
        c.data = abi.encodeCall(TransferPolicy.setRoot, (keyHash, root));
    }

    /// @dev Points the test's tree at `t` and has the passkey set its root.
    function _setRoot(L[] memory t) internal {
        delete tree;
        for (uint256 i; i < t.length; ++i) {
            tree.push(t[i]);
        }
        _runRoot(d, _one(_setRootCall(k.keyHash, _root(_hashes(t)))));
    }

    /// @dev BOB and a new contact SAVINGS; USDC; WETH at 4,000 instead of 3,000; no ALICE,
    /// no ETH, no PEPE.
    function _treeB() internal view returns (L[] memory t) {
        t = new L[](4);
        t[0] = L(BOB, 0);
        t[1] = L(SAVINGS, 0);
        t[2] = L(address(usdc), 1e18);
        t[3] = L(address(weth), 4000e6);
    }

    /// @dev Only an admin context reaches `setRoot`: the agent neither alone nor inside its own
    /// batch, nor another hooked key, nor a plain session key with a wildcard scope.
    function testSetRootOnlyFromAnAdminContext() public {
        bytes32 attackerRoot = _root(_hashes(_treeB()));
        ERC7821.Call memory c = _setRootCall(k.keyHash, attackerRoot);
        _agentReverts(_one(c), _sel(TransferPolicy.BadShape.selector));
        ERC7821.Call[] memory extra = new ERC7821.Call[](1);
        extra[0] = c;
        _agentReverts(
            _batch(_s(address(usdc), ALICE, 1e6), extra), _sel(TransferPolicy.BadShape.selector)
        );

        PassKey memory k2 = _agentKey();
        _runRoot(d, _grantCalls(k2, _tree(), CAP, 0, address(0), new bytes32[](0)));
        _keyReverts(k2, _one(c), _sel(TransferPolicy.BadShape.selector));

        PassKey memory other = _randomSecp256k1PassKey();
        ERC7821.Call[] memory g = new ERC7821.Call[](2);
        g[0].data = abi.encodeWithSelector(IthacaAccount.authorize.selector, other.k);
        g[1].data = abi.encodeWithSelector(
            GuardedExecutor.setCanExecute.selector, other.keyHash, _ANY_TARGET, _ANY_FN_SEL, true
        );
        _runRoot(d, g);
        _keyReverts(other, _one(c), _sel(TransferPolicy.NotAdmin.selector));

        // Straight from an address that is not an account it reverts; rows are per caller anyway.
        vm.prank(ATTACKER);
        vm.expectRevert();
        policy.setRoot(k.keyHash, attackerRoot);
        assertTrue(_rootNow() != attackerRoot);

        // A super admin session key may, as the passkey may.
        PassKey memory admin = _randomSecp256k1PassKey();
        admin.k.isSuperAdmin = true;
        g = new ERC7821.Call[](1);
        g[0].data = abi.encodeWithSelector(IthacaAccount.authorize.selector, admin.k);
        _runRoot(d, g);
        _runRootKey(admin, _one(c));
        assertEq(_rootNow(), attackerRoot);
    }

    function _runRootKey(PassKey memory key, ERC7821.Call[] memory calls) internal {
        d.d.execute(_ERC7821_BATCH_EXECUTION_MODE, _signed(key, calls, d.d.getNonce(0)));
    }

    /// @dev On a key with no installed grant: never installed, and uninstalled.
    function testSetRootNeedsAnInstalledKey() public {
        bytes32 r = _root(_hashes(_treeB()));
        _rootReverts(
            _one(_setRootCall(bytes32(uint256(1)), r)), _sel(TransferPolicy.NotConfigured.selector)
        );
        ERC7821.Call memory u;
        u.to = address(policy);
        u.data = abi.encodeCall(TransferPolicy.onUninstall, (k.keyHash));
        _runRoot(d, _one(u));
        _rootReverts(_one(_setRootCall(k.keyHash, r)), _sel(TransferPolicy.NotConfigured.selector));
    }

    function _view(bytes memory call) internal view returns (bytes memory ret) {
        bool ok;
        (ok, ret) = address(policy).staticcall(call);
        assertTrue(ok);
    }

    /// @dev Everything but the root survives, and the period count runs on across the update.
    function testSetRootKeepsCountCapsListsAndGrant() public {
        (address[] memory to, uint256[] memory amounts) = _list(3, 1e6);
        bytes32[] memory h = new bytes32[](1);
        h[0] = policy.dropHash(address(usdc), to, amounts);
        _regrant(_tree(), CAP, 150e6, RELAY_FEE, h);
        _send(_s(address(usdc), BOB, 100e6));
        bytes memory st = _view(abi.encodeCall(policy.states, (d.eoa, k.keyHash)));
        bytes memory grant = _view(abi.encodeCall(policy.grants, (d.eoa, k.keyHash)));
        uint256 e = _epoch();

        _setRoot(_treeB());

        // Cap, period, installed, epoch, period start, spent and per-send cap; fee receiver
        // and end.
        assertEq(_view(abi.encodeCall(policy.states, (d.eoa, k.keyHash))), st);
        assertEq(_view(abi.encodeCall(policy.grants, (d.eoa, k.keyHash))), grant);
        assertEq(_spent(), 100e6);
        assertEq(policy.drops(d.eoa, k.keyHash, e, h[0]), 1);

        // The count goes on from 100: the per-send cap holds, the drop approved before runs.
        _agentReverts(
            _batch(_s(address(usdc), BOB, 151e6)), _sel(TransferPolicy.OverPerTransfer.selector)
        );
        _send(_s(address(usdc), BOB, 150e6));
        _runAgent(_dropCalls(address(usdc), to, amounts));
        assertEq(_spent(), 253e6);
        _send(_s(address(usdc), SAVINGS, 150e6));
        _send(_s(address(usdc), SAVINGS, 97e6));
        assertEq(_spent(), CAP);
        _agentReverts(_batch(_s(address(usdc), BOB, 1)), _sel(TransferPolicy.OverCap.selector));
    }

    /// @dev After the update only the new root counts: a remembered contact it lacks is refused
    /// at once, a token it rates again uses the new rate (and its proof attached twice passes),
    /// a token it drops is refused.
    function testSetRootOnlyNewRootCounts() public {
        S[] memory s = new S[](2);
        s[0] = S(address(weth), ALICE, 0.01e18);
        s[1] = S(address(pepe), BOB, 1e18);
        _send(s);
        assertEq(_spent(), 30e6 + 1);

        _setRoot(_treeB());

        _agentReverts(
            _batch(_s(address(usdc), ALICE, 1e6)),
            abi.encodeWithSelector(TransferPolicy.RecipientNotAllowed.selector, ALICE)
        );
        _agentReverts(
            _batch(_s(address(pepe), BOB, 1e18)),
            abi.encodeWithSelector(TransferPolicy.TokenNotAllowed.selector, address(pepe))
        );
        _agentReverts(
            _batch(_s(NATIVE, BOB, 0.01 ether)),
            abi.encodeWithSelector(TransferPolicy.TokenNotAllowed.selector, NATIVE)
        );
        // The old root's proof for ALICE no longer verifies.
        TransferPolicy.Claim[] memory c = new TransferPolicy.Claim[](1);
        ERC7821.Call[] memory b = new ERC7821.Call[](2);
        b[1] = _sendCall(S(address(usdc), ALICE, 1e6));
        c[0] = _claimIn(_treeA(), ALICE, 0);
        b[0] = _declare(c);
        _agentReverts(b, abi.encodeWithSelector(TransferPolicy.BadClaim.selector, ALICE));

        _send(_s(address(weth), BOB, 0.01e18));
        assertEq(policy.rates(d.eoa, k.keyHash, _rootNow(), address(weth)), 4000e6);
        assertEq(_spent(), 30e6 + 1 + 40e6);
        c[0] = _claimIn(_tree(), address(weth), 4000e6);
        b[0] = _declare(c);
        b[1] = _sendCall(S(address(weth), BOB, 0.01e18));
        _runAgent(b);
        assertEq(_spent(), 30e6 + 1 + 80e6);
    }

    function _treeA() internal view returns (L[] memory t) {
        t = new L[](9);
        t[0] = L(ALICE, 0);
        t[1] = L(BOB, 0);
        t[2] = L(CAROL, 0);
        t[3] = L(address(contact), 0);
        t[4] = L(address(usdc), 1e18);
        t[5] = L(address(weth), ETH_RATE);
        t[6] = L(NATIVE, ETH_RATE);
        t[7] = L(address(pepe), 1);
        t[8] = L(address(hooky), 1e18);
    }

    /// @dev A to B and back to A: what was proven under A holds again with no proof, at A's
    /// rates, and B's additions are gone.
    function testSetRootAToBAndBack() public {
        assertEq(_rootNow(), _root(_hashes(_treeA())));
        _send(_s(address(weth), ALICE, 0.01e18));
        _setRoot(_treeB());
        _send(_s(address(weth), SAVINGS, 0.01e18));
        _agentReverts(
            _batch(_s(address(usdc), ALICE, 1e6)),
            abi.encodeWithSelector(TransferPolicy.RecipientNotAllowed.selector, ALICE)
        );

        _setRoot(_treeA());
        ERC7821.Call[] memory again = _batch(_s(address(weth), ALICE, 0.01e18));
        assertEq(
            again[0].data, abi.encodeCall(TransferPolicy.declare, (new TransferPolicy.Claim[](0)))
        );
        _runAgent(again);
        assertEq(_spent(), 30e6 + 40e6 + 30e6);
        _agentReverts(
            _batch(_s(address(usdc), SAVINGS, 1e6)),
            abi.encodeWithSelector(TransferPolicy.RecipientNotAllowed.selector, SAVINGS)
        );
    }

    /// @dev A zero root, from `setRoot` or at install, proves nothing: no contact, no rate, so
    /// neither a send nor an approved drop passes.
    function testZeroRootSendsAndDropsNothing() public {
        (address[] memory to, uint256[] memory amounts) = _list(3, 1e6);
        _approveDrop(address(usdc), to, amounts);
        _setRoot(new L[](0));
        assertEq(_rootNow(), bytes32(0));
        _agentReverts(
            _batch(_s(address(usdc), ALICE, 1e6)),
            abi.encodeWithSelector(TransferPolicy.RecipientNotAllowed.selector, ALICE)
        );
        _agentReverts(
            _dropCalls(address(usdc), to, amounts),
            abi.encodeWithSelector(TransferPolicy.TokenNotAllowed.selector, address(usdc))
        );

        bytes32[] memory h = new bytes32[](1);
        h[0] = policy.dropHash(address(usdc), to, amounts);
        _regrant(new L[](0), CAP, 0, address(0), h);
        _agentReverts(
            _batch(_s(address(usdc), ALICE, 1e6)),
            abi.encodeWithSelector(TransferPolicy.RecipientNotAllowed.selector, ALICE)
        );
        _agentReverts(
            _dropCalls(address(usdc), to, amounts),
            abi.encodeWithSelector(TransferPolicy.TokenNotAllowed.selector, address(usdc))
        );
        assertEq(_spent(), 0);
    }
}
