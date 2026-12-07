// SPDX-License-Identifier: MIT
pragma solidity ^0.8.4;

import "./Base.t.sol";
import {UpstreamIthacaAccount} from "./upstream/UpstreamIthacaAccount.sol";
import {RecordingPolicy, ReenterPolicy, RecordingTarget} from "./utils/mocks/MockPolicyHooks.sol";
import {PolicyHooks, _POLICY_LOCK_SLOT} from "../src/PolicyHooks.sol";

/// @dev Forwards the fuzzer's calls to the test contract, which holds the signing helpers.
contract InvariantForwarder {
    PlainAccountDifferentialTest immutable t;

    constructor(PlainAccountDifferentialTest t_) {
        t = t_;
    }

    function batch(uint256 seed) external {
        t.handleBatch(seed);
    }

    function pay(uint256 seed) external {
        t.handlePay(seed);
    }

    function admin(uint256 seed) external {
        t.handleAdmin(seed);
    }

    function warp(uint256 seed) external {
        t.handleWarp(seed);
    }
}

/// @dev A key with no policy on the changed account behaves as on the deployed upstream one:
/// the same keys, scopes and spend entries on both, then random batches (by the key or the
/// root), intent fees paid by the key, admin changes by the root and time moving. Every action
/// has the same success or revert data on both, and leaves the same balances, spend entries,
/// scopes and nonces.
contract PlainAccountDifferentialTest is BaseTest {
    MockPaymentToken usdc;
    MockPaymentToken weth;
    RecordingTarget sink;
    DelegatedEOA nw;
    DelegatedEOA up;
    PassKey k;
    address constant TO = address(0xb0b);
    address constant FEE_TO = address(0xFEE);

    /// @dev The first action on which the two accounts differed, for the failure message.
    string mismatch;
    /// @dev Batches and admin calls that landed and that were refused, so a run that only ever
    /// reverts shows in the log.
    uint256 landed;
    uint256 refused;

    function setUp() public override {
        super.setUp();
        usdc = new MockPaymentToken();
        weth = new MockPaymentToken();
        sink = new RecordingTarget(RecordingTarget(payable(address(0))));
        k = _randomSecp256k1PassKey();
        nw = _accountOn(address(new IthacaAccount(address(oc))));
        up = _accountOn(address(new UpstreamIthacaAccount(address(oc))));
        _configure(nw);
        _configure(up);

        InvariantForwarder f = new InvariantForwarder(this);
        targetContract(address(f));
    }

    function _accountOn(address impl) internal returns (DelegatedEOA memory a) {
        address proxy = LibEIP7702.deployProxy(impl, address(this));
        (a.eoa, a.privateKey) = _randomUniqueSigner();
        vm.etch(a.eoa, abi.encodePacked(hex"ef0100", proxy));
        a.d = MockAccount(payable(a.eoa));
    }

    function _configure(DelegatedEOA memory a) internal {
        usdc.mint(a.eoa, 1_000e6);
        weth.mint(a.eoa, 10e18);
        vm.deal(a.eoa, 10 ether);
        ERC7821.Call[] memory c = new ERC7821.Call[](8);
        c[0].data = abi.encodeWithSelector(IthacaAccount.authorize.selector, k.k);
        c[1] = _canExecute(address(usdc), bytes4(keccak256("transfer(address,uint256)")), true);
        c[2] = _canExecute(address(usdc), bytes4(0x095ea7b3), true);
        c[3] = _canExecute(address(weth), _ANY_FN_SEL, true);
        c[4] = _canExecute(address(sink), _ANY_FN_SEL, true);
        c[5] = _spendLimit(address(usdc), GuardedExecutor.SpendPeriod.Day, 100e6);
        c[6] = _spendLimit(address(weth), GuardedExecutor.SpendPeriod.Week, 1e18);
        c[7] = _spendLimit(address(0), GuardedExecutor.SpendPeriod.Day, 1 ether);
        _execute(a, c, true);
    }

    function _canExecute(address target, bytes4 fnSel, bool can)
        internal
        view
        returns (ERC7821.Call memory c)
    {
        c.data = abi.encodeWithSelector(
            GuardedExecutor.setCanExecute.selector, k.keyHash, target, fnSel, can
        );
    }

    function _spendLimit(address token, GuardedExecutor.SpendPeriod period, uint256 limit)
        internal
        view
        returns (ERC7821.Call memory c)
    {
        c.data = abi.encodeWithSelector(
            GuardedExecutor.setSpendLimit.selector, k.keyHash, token, period, limit
        );
    }

    function _execute(DelegatedEOA memory a, ERC7821.Call[] memory c, bool byRoot)
        internal
        returns (bool ok, bytes memory ret)
    {
        uint256 nonce = a.d.getNonce(0);
        bytes32 digest = a.d.computeDigest(c, nonce);
        bytes memory sig = byRoot ? _sig(a, digest) : _sig(k, digest);
        (ok, ret) = a.eoa
            .call(
                abi.encodeCall(
                    ERC7821.execute,
                    (_ERC7821_BATCH_EXECUTION_MODE, abi.encode(c, abi.encodePacked(nonce, sig)))
                )
            );
    }

    function _both(ERC7821.Call[] memory c, bool byRoot, string memory what) internal {
        (bool ok1, bytes memory r1) = _execute(nw, c, byRoot);
        (bool ok2, bytes memory r2) = _execute(up, c, byRoot);
        // A call to `address(0)` runs on the account itself, whose address differs.
        if (ok1) ++landed;
        else ++refused;
        if (ok1 != ok2 || keccak256(_norm(r1, nw.eoa)) != keccak256(_norm(r2, up.eoa))) {
            _mismatch(what);
            emit log_named_bytes("changed", r1);
            emit log_named_bytes("upstream", r2);
        }
    }

    /// @dev `r` with every copy of the account's address zeroed.
    function _norm(bytes memory r, address a) internal pure returns (bytes memory) {
        for (uint256 i; i + 20 <= r.length; ++i) {
            bool hit = true;
            for (uint256 j; j < 20 && hit; ++j) {
                hit = r[i + j] == bytes20(a)[j];
            }
            if (!hit) continue;
            for (uint256 j; j < 20; ++j) {
                r[i + j] = 0;
            }
        }
        return r;
    }

    function _mismatch(string memory what) internal {
        if (bytes(mismatch).length == 0) mismatch = what;
    }

    // ─── Actions ────────────────────────────────────────────────────────

    function handleBatch(uint256) external {
        ERC7821.Call[] memory c = new ERC7821.Call[](_bound(_randomUniform(), 1, 4));
        for (uint256 i; i < c.length; ++i) {
            c[i] = _randomCall();
        }
        _both(c, _randomChance(8), "batch");
    }

    function _randomCall() internal returns (ERC7821.Call memory c) {
        uint256 kind = _randomUniform() % 7;
        address token = _randomChance(2) ? address(usdc) : address(weth);
        uint256 amount = _bound(_randomUniform(), 0, token == address(usdc) ? 150e6 : 1.5e18);
        address spender = address(uint160(_bound(_randomUniform(), 1, 3)));
        c.to = token;
        if (kind == 0) c.data = abi.encodeWithSignature("transfer(address,uint256)", TO, amount);
        if (kind == 1) c.data = abi.encodeWithSelector(0x095ea7b3, spender, amount);
        if (kind == 2) c.data = abi.encodeWithSelector(0x095ea7b3, spender, 0);
        if (kind == 3) {
            // A short approve: 36 bytes, the amount word left out.
            c.data = abi.encodeWithSelector(0x095ea7b3, spender);
        }
        if (kind == 4) {
            c.to = address(sink);
            c.value = _bound(_randomUniform(), 0, 0.6 ether);
        }
        if (kind == 5) {
            c.to = address(sink);
            c.data = abi.encodePacked(bytes4(uint32(_randomUniform())), _randomUniform());
        }
        if (kind == 6) {
            // Out of scope for the key: an account setter.
            c.to = address(0);
            c.data = abi.encodeWithSelector(
                GuardedExecutor.setSpendLimit.selector,
                k.keyHash,
                address(usdc),
                GuardedExecutor.SpendPeriod.Day,
                type(uint192).max
            );
        }
    }

    function handlePay(uint256) external {
        uint256 fee = _bound(_randomUniform(), 0, 120e6);
        address recipient = _randomChance(2) ? FEE_TO : address(0);
        bytes memory payload = abi.encodePacked(_randomUniform());
        bytes4 e1 = oc.execute(abi.encode(_intent(nw, fee, recipient, payload)));
        bytes4 e2 = oc.execute(abi.encode(_intent(up, fee, recipient, payload)));
        if (e1 != e2) _mismatch("pay");
    }

    function _intent(DelegatedEOA memory a, uint256 fee, address recipient, bytes memory payload)
        internal
        view
        returns (Orchestrator.Intent memory u)
    {
        ERC7821.Call[] memory c = new ERC7821.Call[](1);
        c[0].to = address(sink);
        c[0].data = payload;
        u.eoa = a.eoa;
        u.nonce = a.d.getNonce(0);
        u.executionData = abi.encode(c);
        u.paymentToken = address(usdc);
        u.paymentAmount = fee;
        u.paymentMaxAmount = fee;
        u.paymentRecipient = recipient;
        u.combinedGas = 10_000_000;
        u.signature = _sig(k, u);
    }

    function handleAdmin(uint256) external {
        ERC7821.Call[] memory c = new ERC7821.Call[](1);
        address token = [address(usdc), address(weth), address(0)][_randomUniform() % 3];
        GuardedExecutor.SpendPeriod period =
            GuardedExecutor.SpendPeriod(_randomUniform() % 3 == 0 ? 0 : 1);
        uint256 kind = _randomUniform() % 3;
        if (kind == 0) c[0] = _spendLimit(token, period, _bound(_randomUniform(), 0, 200e6));
        if (kind == 1) {
            c[0].data = abi.encodeWithSelector(
                GuardedExecutor.removeSpendLimit.selector, k.keyHash, token, period
            );
        }
        if (kind == 2) c[0] = _canExecute(address(sink), _ANY_FN_SEL, _randomChance(2));
        _both(c, true, "admin");
    }

    function handleWarp(uint256 seed) external {
        vm.warp(block.timestamp + _bound(seed, 0, 3 days));
    }

    // ─── The invariant ──────────────────────────────────────────────────

    function afterInvariant() public {
        emit log_named_uint("landed", landed);
        emit log_named_uint("refused", refused);
    }

    function invariant_PlainAccountMatchesUpstream() public view {
        assertEq(mismatch, "");
        assertEq(usdc.balanceOf(nw.eoa), usdc.balanceOf(up.eoa));
        assertEq(weth.balanceOf(nw.eoa), weth.balanceOf(up.eoa));
        assertEq(nw.eoa.balance, up.eoa.balance);
        assertEq(nw.d.getNonce(0), up.d.getNonce(0));
        assertEq(abi.encode(nw.d.spendInfos(k.keyHash)), abi.encode(up.d.spendInfos(k.keyHash)));
        assertEq(
            abi.encode(nw.d.canExecutePackedInfos(k.keyHash)),
            abi.encode(up.d.canExecutePackedInfos(k.keyHash))
        );
        for (uint160 s = 1; s <= 3; ++s) {
            assertEq(usdc.allowance(nw.eoa, address(s)), usdc.allowance(up.eoa, address(s)));
            assertEq(weth.allowance(nw.eoa, address(s)), weth.allowance(up.eoa, address(s)));
        }
    }
}

/// @dev Forwards the fuzzer's calls to the lock test.
contract LockForwarder {
    LockNeverLeaksTest immutable t;

    constructor(LockNeverLeaksTest t_) {
        t = t_;
    }

    function batch(uint256 seed) external {
        t.handleHookedBatch(seed);
    }

    function pay(uint256 seed) external {
        t.handleHookedPay(seed);
    }

    function replace(uint256 seed) external {
        t.handleReplace(seed);
    }

    function reenter(uint256 seed) external {
        t.handleReenter(seed);
    }
}

/// @dev The policy lock and the kept `hookData` are zero after every top-level call into the
/// account: hooked batches that land or are refused (by the policy, by an oversized return),
/// hooked fees, policy replacements and reentry attempts. Read in the same transaction as the
/// call, since transient storage clears between the fuzzer's transactions anyway.
contract LockNeverLeaksTest is BaseTest {
    /// @dev `tload(calldataload(0))`, returned as one word.
    bytes constant PROBE = hex"5f355c5f5260205ff3";
    uint256 constant HOOK_DATA_SLOT = uint256(keccak256("ithaca.policy.hookData"));

    MockPaymentToken usdc;
    RecordingPolicy rec;
    RecordingPolicy rec2;
    ReenterPolicy bad;
    DelegatedEOA d;
    PassKey k;
    address constant FEE_TO = address(0xFEE);

    string leaked;
    uint256 landed;
    uint256 refused;

    function setUp() public override {
        super.setUp();
        usdc = new MockPaymentToken();
        rec = new RecordingPolicy();
        rec2 = new RecordingPolicy();
        bad = new ReenterPolicy();
        d = _randomEIP7702DelegatedEOA();
        k = _randomSecp256k1PassKey();
        usdc.mint(d.eoa, 1_000_000e6);
        ERC7821.Call[] memory c = new ERC7821.Call[](4);
        c[0].data = abi.encodeWithSelector(IthacaAccount.authorize.selector, k.k);
        c[1].data = abi.encodeWithSelector(
            GuardedExecutor.setCanExecute.selector, k.keyHash, address(usdc), _ANY_FN_SEL, true
        );
        c[2].data = abi.encodeWithSelector(
            GuardedExecutor.setSpendLimit.selector,
            k.keyHash,
            address(usdc),
            GuardedExecutor.SpendPeriod.Day,
            type(uint192).max
        );
        c[3].data = abi.encodeCall(GuardedExecutor.setPolicy, (k.keyHash, address(rec), ""));
        _run(c, true);
        targetContract(address(new LockForwarder(this)));
    }

    function _signed(ERC7821.Call[] memory c, uint256 nonce, bool byRoot)
        internal
        view
        returns (bytes memory)
    {
        bytes32 digest = d.d.computeDigest(c, nonce);
        return abi.encode(c, abi.encodePacked(nonce, byRoot ? _sig(d, digest) : _sig(k, digest)));
    }

    function _run(ERC7821.Call[] memory c, bool byRoot) internal {
        bytes memory data = _signed(c, d.d.getNonce(0), byRoot);
        (bool ok,) =
            d.eoa.call(abi.encodeCall(ERC7821.execute, (_ERC7821_BATCH_EXECUTION_MODE, data)));
        _after(ok);
    }

    function _after(bool ok) internal {
        if (ok) ++landed;
        else ++refused;
        if (_probe(d.eoa, _POLICY_LOCK_SLOT) != 0) _leak("lock");
        for (uint256 i; i <= 17; ++i) {
            if (_probe(d.eoa, HOOK_DATA_SLOT + i) != 0) _leak("hookData");
        }
    }

    function _leak(string memory what) internal {
        if (bytes(leaked).length == 0) leaked = what;
    }

    /// @dev Reads `slot` of `a`'s transient storage: the probe's code stands in for the account's
    /// for one static call, then the account's delegation is put back.
    function _probe(address a, uint256 slot) internal returns (uint256 v) {
        bytes memory code = a.code;
        vm.etch(a, PROBE);
        (bool ok, bytes memory r) = a.staticcall(abi.encode(slot));
        vm.etch(a, code);
        assertTrue(ok);
        v = abi.decode(r, (uint256));
    }

    function _transfer(uint256 amount) internal view returns (ERC7821.Call[] memory c) {
        c = new ERC7821.Call[](1);
        c[0] = _transferCall(address(usdc), FEE_TO, amount);
    }

    function handleHookedBatch(uint256 seed) external {
        rec.refuse(seed % 4 == 1, seed % 4 == 2, false);
        rec2.refuse(seed % 4 == 1, seed % 4 == 2, false);
        uint256 size = (seed >> 8) % 700;
        rec.setReturnSize(size);
        rec2.setReturnSize(size);
        _run(_transfer((seed >> 16) % 10e6), false);
    }

    function handleHookedPay(uint256 seed) external {
        rec.refuse(false, false, seed % 3 == 0);
        rec2.refuse(false, false, seed % 3 == 0);
        Orchestrator.Intent memory u;
        u.eoa = d.eoa;
        u.nonce = d.d.getNonce(0);
        u.executionData = abi.encode(_transfer(1));
        u.paymentToken = address(usdc);
        u.paymentAmount = (seed >> 8) % 5e6;
        u.paymentMaxAmount = u.paymentAmount;
        u.paymentRecipient = FEE_TO;
        u.combinedGas = 10_000_000;
        u.signature = _sig(k, u);
        _after(oc.execute(abi.encode(u)) == bytes4(0));
    }

    function handleReplace(uint256 seed) external {
        address[3] memory p = [address(rec), address(rec2), address(bad)];
        ERC7821.Call[] memory c = new ERC7821.Call[](1);
        c[0].data = abi.encodeCall(GuardedExecutor.setPolicy, (k.keyHash, p[seed % 3], ""));
        _run(c, true);
    }

    /// @dev Arms the reentering policy (when set) with a root batch on the next nonce, then runs
    /// a hooked batch or fee.
    function handleReenter(uint256 seed) external {
        uint256 nonce = d.d.getNonce(0);
        bad.arm(d.eoa, _signed(_transfer(1), nonce + 1, true));
        if (seed % 2 == 0) return this.handleHookedBatch(seed >> 1);
        this.handleHookedPay(seed >> 1);
    }

    function afterInvariant() public {
        emit log_named_uint("landed", landed);
        emit log_named_uint("refused", refused);
    }

    function invariant_LockNeverLeaks() public view {
        assertEq(leaked, "");
    }

    /// @dev The probe sees a held lock: the helper called directly holds its own lock from
    /// `beforeBatch` to `afterBatch`, in this transaction.
    function testProbeSeesTransientStorage() public {
        address h = vm.computeCreateAddress(accountImplementation, 1);
        ERC7821.Call[] memory none;
        PolicyHooks(h).beforeBatch(k.keyHash, address(rec), none);
        assertEq(_probe(h, _POLICY_LOCK_SLOT), 1);
        assertGt(_probe(h, HOOK_DATA_SLOT), 0);
        PolicyHooks(h).afterBatch(k.keyHash, address(rec), none);
        assertEq(_probe(h, _POLICY_LOCK_SLOT), 0);
        assertEq(_probe(h, HOOK_DATA_SLOT), 0);
    }
}
