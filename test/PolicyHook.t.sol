// SPDX-License-Identifier: MIT
pragma solidity ^0.8.4;

import "./Base.t.sol";
import {UpstreamIthacaAccount} from "./upstream/UpstreamIthacaAccount.sol";
import {
    AllowAllPolicy,
    RecordingPolicy,
    ReenterPolicy,
    GriefPolicy,
    RouteTarget,
    UninstallReenterPolicy,
    LenientApproveToken,
    RecordingTarget
} from "./utils/mocks/MockPolicyHooks.sol";
import {PolicyHooks} from "../src/PolicyHooks.sol";
import {EIP712} from "solady/utils/EIP712.sol";
import {MockCallChecker} from "./utils/mocks/MockCallChecker.sol";
import {SafeSingletonDeployer} from "../deploy/SafeSingletonDeployer.sol";

/// @dev The per-key policy hook on the account, with mock policies only.
contract PolicyHookTest is BaseTest, SafeSingletonDeployer {
    MockPaymentToken usdc;
    RecordingPolicy rec;
    AllowAllPolicy open;

    DelegatedEOA d;
    PassKey k;

    address constant FEE_TO = address(0xFEE);
    uint256 constant FEE_CAP = 5e6;

    event PolicySet(bytes32 keyHash, address policy);

    function setUp() public override {
        super.setUp();
        usdc = new MockPaymentToken();
        rec = new RecordingPolicy();
        open = new AllowAllPolicy();
        d = _randomEIP7702DelegatedEOA();
        k = _randomSecp256k1PassKey();
        usdc.mint(d.eoa, 1_000e6);
        _runRoot(d, _grantCalls());
    }

    // ─── Helpers ────────────────────────────────────────────────────────

    /// @dev Authorizes `k` with a call scope on USDC transfers and on `targetFunction`.
    function _grantCalls() internal view returns (ERC7821.Call[] memory c) {
        c = new ERC7821.Call[](3);
        c[0].data = abi.encodeWithSelector(IthacaAccount.authorize.selector, k.k);
        c[1].data = abi.encodeWithSelector(
            GuardedExecutor.setCanExecute.selector,
            k.keyHash,
            address(usdc),
            bytes4(keccak256("transfer(address,uint256)")),
            true
        );
        c[2].data = abi.encodeWithSelector(
            GuardedExecutor.setCanExecute.selector,
            k.keyHash,
            address(this),
            this.targetFunction.selector,
            true
        );
    }

    function _install(address hook, bytes memory initData)
        internal
        view
        returns (ERC7821.Call memory c)
    {
        c.data = abi.encodeCall(GuardedExecutor.setPolicy, (k.keyHash, hook, initData));
    }

    function _scope(address target, bytes4 fnSel) internal view returns (ERC7821.Call memory c) {
        c.data = abi.encodeWithSelector(
            GuardedExecutor.setCanExecute.selector, k.keyHash, target, fnSel, true
        );
    }

    function _feeEntry() internal view returns (ERC7821.Call memory c) {
        c.data = abi.encodeWithSelector(
            GuardedExecutor.setSpendLimit.selector,
            k.keyHash,
            address(usdc),
            GuardedExecutor.SpendPeriod.Day,
            FEE_CAP
        );
    }

    function _one(ERC7821.Call memory c) internal pure returns (ERC7821.Call[] memory a) {
        a = new ERC7821.Call[](1);
        a[0] = c;
    }

    function _two(ERC7821.Call memory c0, ERC7821.Call memory c1)
        internal
        pure
        returns (ERC7821.Call[] memory a)
    {
        a = new ERC7821.Call[](2);
        a[0] = c0;
        a[1] = c1;
    }

    function _target(bytes memory payload) internal view returns (ERC7821.Call memory c) {
        c.to = address(this);
        c.data = abi.encodeWithSelector(this.targetFunction.selector, payload);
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

    function _rootReverts(ERC7821.Call[] memory calls, bytes4 err) internal {
        uint256 nonce = d.d.getNonce(0);
        bytes memory data =
            abi.encode(calls, abi.encodePacked(nonce, _sig(d, d.d.computeDigest(calls, nonce))));
        vm.expectRevert(err);
        d.d.execute(_ERC7821_BATCH_EXECUTION_MODE, data);
    }

    /// @dev Builds and signs first: expectRevert binds to the next call, and building reads views.
    function _agentReverts(ERC7821.Call[] memory calls, bytes memory err) internal {
        bytes memory data = _signedByAgent(calls, d.d.getNonce(0));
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

    function _sel(bytes4 selector) internal pure returns (bytes memory) {
        return abi.encodePacked(selector);
    }

    // ─── Size and the delegated helper ──────────────────────────────────

    /// The deploy scripts build with the default profile, as this test does; EIP-170 is 24,576.
    function testAccountUnderSizeLimit() public {
        uint256 n = address(new IthacaAccount(address(oc))).code.length;
        emit log_named_uint("IthacaAccount runtime bytes", n);
        assertLe(n, 24_576);
    }

    /// @dev The helper is the implementation's first CREATE.
    function _policyHooks() internal view returns (address hooks) {
        hooks = vm.computeCreateAddress(accountImplementation, 1);
        assertGt(hooks.code.length, 0);
    }

    function testPlainKeyNeverReachesPolicyHooks() public {
        vm.expectCall(_policyHooks(), "", 0);
        _runAgent(_one(_target("x")));
    }

    function testHookedKeyReachesPolicyHooksTwice() public {
        _runRoot(d, _one(_install(address(open), "")));
        vm.expectCall(_policyHooks(), "", 2);
        _runAgent(_one(_target("x")));
    }

    // ─── Install, replace, remove ───────────────────────────────────────

    function testSetPolicyInstallsAndEmits() public {
        vm.expectEmit(true, true, true, true, d.eoa);
        emit PolicySet(k.keyHash, address(rec));
        _runRoot(d, _one(_install(address(rec), hex"c0ffee")));

        assertEq(d.d.policyOf(k.keyHash), address(rec));
        assertEq(rec.installedKey(), k.keyHash);
        assertEq(rec.installedData(), hex"c0ffee");
        assertEq(rec.uninstalls(), 0);
    }

    function testReplaceUninstallsTheOldPolicy() public {
        _runRoot(d, _one(_install(address(rec), "")));

        vm.expectEmit(true, true, true, true, d.eoa);
        emit PolicySet(k.keyHash, address(open));
        _runRoot(d, _one(_install(address(open), "")));
        assertEq(rec.uninstalls(), 1);
        assertEq(d.d.policyOf(k.keyHash), address(open));
    }

    /// @dev Removing a policy while its key lives would leave a plain key holding the grant's
    /// scopes. A policy leaves only with its key, through `revoke`; with no policy set, zero is
    /// refused too.
    function testRemovingAPolicyRefused() public {
        _rootReverts(_one(_install(address(0), "")), GuardedExecutor.PolicyRequired.selector);

        _runRoot(d, _one(_install(address(rec), "")));
        _rootReverts(_one(_install(address(0), "")), GuardedExecutor.PolicyRequired.selector);
        assertEq(d.d.policyOf(k.keyHash), address(rec));
        assertEq(rec.uninstalls(), 0);
    }

    /// @dev `revoke` takes the policy with the key without calling `onUninstall`, so no policy
    /// can block it. The key's storage seed moves, so the same key authorized again starts with
    /// no policy, no scopes and no entries, and its batches no longer reach the old policy.
    function testRevokeTakesThePolicyWithTheKey() public {
        _runRoot(d, _one(_install(address(rec), "")));
        rec.refuse(true, true, true);
        _runRoot(
            d,
            _one(
                ERC7821.Call(
                    address(0), 0, abi.encodeWithSelector(IthacaAccount.revoke.selector, k.keyHash)
                )
            )
        );
        assertEq(d.d.policyOf(k.keyHash), address(0));
        assertEq(rec.uninstalls(), 0);

        _runRoot(d, _grantCalls());
        assertEq(d.d.policyOf(k.keyHash), address(0));
        _runAgent(_one(_target("plain")));
        assertEq(rec.preHash(), bytes32(0));
    }

    /// @dev Signs `c` with `key` and runs it on `d`, returning the outcome.
    function _runKey(PassKey memory key, ERC7821.Call[] memory c)
        internal
        returns (bool ok, bytes memory ret)
    {
        uint256 nonce = d.d.getNonce(0);
        bytes memory data =
            abi.encode(c, abi.encodePacked(nonce, _sig(key, d.d.computeDigest(c, nonce))));
        (ok, ret) =
            d.eoa.call(abi.encodeCall(ERC7821.execute, (_ERC7821_BATCH_EXECUTION_MODE, data)));
    }

    function _authorizeKey(bool superAdmin, bytes4 scopeOnAccount)
        internal
        returns (PassKey memory k2)
    {
        k2 = _randomSecp256k1PassKey();
        k2.k.isSuperAdmin = superAdmin;
        ERC7821.Call[] memory g = _one(
            ERC7821.Call(
                address(0), 0, abi.encodeWithSelector(IthacaAccount.authorize.selector, k2.k)
            )
        );
        if (scopeOnAccount != bytes4(0)) {
            ERC7821.Call memory s = _scope(d.eoa, scopeOnAccount);
            s.data = abi.encodeWithSelector(
                GuardedExecutor.setCanExecute.selector, k2.keyHash, d.eoa, scopeOnAccount, true
            );
            g = _two(g[0], s);
        }
        _runRoot(d, g);
    }

    /// @dev Only the EOA root or a super admin sets a policy. A key scoped to `setPolicy`, or to
    /// everything, cannot swap the agent key's policy for one that allows all, even when the new
    /// policy's `onInstall` checks nothing.
    function testSetPolicyNeedsRootOrSuperAdmin() public {
        _runRoot(d, _one(_install(address(rec), "")));
        ERC7821.Call[] memory c = _one(_install(address(open), ""));
        c[0].to = d.eoa;

        PassKey memory scoped = _authorizeKey(false, GuardedExecutor.setPolicy.selector);
        PassKey memory wildcard = _authorizeKey(false, _ANY_FN_SEL);
        for (uint256 i; i < 2; ++i) {
            (bool ok, bytes memory ret) = _runKey(i == 0 ? scoped : wildcard, c);
            assertFalse(ok);
            assertEq(ret, _sel(GuardedExecutor.Unauthorized.selector));
            assertEq(d.d.policyOf(k.keyHash), address(rec));
        }

        PassKey memory admin = _authorizeKey(true, bytes4(0));
        (bool okAdmin,) = _runKey(admin, c);
        assertTrue(okAdmin);
        assertEq(d.d.policyOf(k.keyHash), address(open));
    }

    /// @dev A hooked key is never made a super admin in place, which would skip its policy while
    /// it stays set. The root revokes it first, which takes the policy with it.
    function testHookedKeyNotFlippedToSuperAdmin() public {
        _runRoot(d, _one(_install(address(rec), "")));
        IthacaAccount.Key memory flipped = k.k;
        flipped.isSuperAdmin = true;
        ERC7821.Call memory a = ERC7821.Call(
            address(0), 0, abi.encodeWithSelector(IthacaAccount.authorize.selector, flipped)
        );
        _rootReverts(_one(a), GuardedExecutor.PolicyForbidden.selector);
        assertFalse(d.d.getKey(k.keyHash).isSuperAdmin);
        assertEq(d.d.policyOf(k.keyHash), address(rec));

        // Re-authorized as it is (a new expiry, say), the key keeps its policy.
        _runRoot(
            d,
            _one(
                ERC7821.Call(
                    address(0), 0, abi.encodeWithSelector(IthacaAccount.authorize.selector, k.k)
                )
            )
        );
        assertEq(d.d.policyOf(k.keyHash), address(rec));

        ERC7821.Call memory r = ERC7821.Call(
            address(0), 0, abi.encodeWithSelector(IthacaAccount.revoke.selector, k.keyHash)
        );
        _runRoot(d, _two(r, a));
        assertTrue(d.d.getKey(k.keyHash).isSuperAdmin);
        assertEq(d.d.policyOf(k.keyHash), address(0));
    }

    function testSetPolicyOnlyBySelf() public {
        vm.expectRevert(GuardedExecutor.Unauthorized.selector);
        d.d.setPolicy(k.keyHash, address(open), "");
    }

    function testSetPolicyOnSuperAdminRefused() public {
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

        ERC7821.Call[] memory c = _one(_install(address(open), ""));
        c[0].data = abi.encodeCall(GuardedExecutor.setPolicy, (admin.keyHash, address(open), ""));
        uint256 nonce = d.d.getNonce(0);
        bytes memory data =
            abi.encode(c, abi.encodePacked(nonce, _sig(d, d.d.computeDigest(c, nonce))));
        vm.expectRevert(GuardedExecutor.SuperAdminCanSpendAnything.selector);
        d.d.execute(_ERC7821_BATCH_EXECUTION_MODE, data);
    }

    /// @dev A key with a call scope on `setPolicy` still cannot install: the hooked key never
    /// reaches the account's setters, and an unhooked one installs only what the root allows.
    function testHookedKeyCannotCallAccountSetters() public {
        _runRoot(d, _two(_scope(d.eoa, _ANY_FN_SEL), _install(address(open), "")));

        ERC7821.Call[] memory c = _one(_install(address(0), ""));
        c[0].to = d.eoa;
        _agentReverts(c, _sel(GuardedExecutor.PolicyForbidden.selector));

        // Control: the same key, revoked and authorized again with the call scope and no
        // policy, reaches the setter.
        ERC7821.Call[] memory g = _grantCalls();
        ERC7821.Call[] memory again = new ERC7821.Call[](g.length + 2);
        again[0].data = abi.encodeWithSelector(IthacaAccount.revoke.selector, k.keyHash);
        for (uint256 i; i < g.length; ++i) {
            again[i + 1] = g[i];
        }
        again[g.length + 1] = _scope(d.eoa, _ANY_FN_SEL);
        _runRoot(d, again);
        c[0].data = abi.encodeWithSelector(
            GuardedExecutor.setSpendLimit.selector,
            k.keyHash,
            address(usdc),
            GuardedExecutor.SpendPeriod.Day,
            1
        );
        _runAgent(c);
    }

    // ─── Around each batch ──────────────────────────────────────────────

    function testHooksRunAroundTheBatch() public {
        _runRoot(d, _one(_install(address(rec), "")));
        ERC7821.Call[] memory c = _two(_target("a"), _transferCall(address(usdc), FEE_TO, 1e6));

        bytes memory data = _signedByAgent(c, d.d.getNonce(0));
        vm.prank(address(0xCA11));
        d.d.execute(_ERC7821_BATCH_EXECUTION_MODE, data);

        assertEq(rec.preHash(), keccak256(abi.encode(k.keyHash, address(0xCA11), uint256(0), c)));
        assertEq(rec.postHash(), keccak256(abi.encode(k.keyHash, uint256(2))));
        assertEq(usdc.balanceOf(FEE_TO), 1e6);
    }

    function testPreCheckRevertRefusesTheBatch() public {
        _runRoot(d, _one(_install(address(rec), "")));
        rec.refuse(true, false, false);
        _agentReverts(
            _one(_transferCall(address(usdc), FEE_TO, 1e6)), _sel(RecordingPolicy.Refused.selector)
        );
        assertEq(usdc.balanceOf(FEE_TO), 0);
    }

    function testPostCheckRevertUndoesTheBatch() public {
        _runRoot(d, _one(_install(address(rec), "")));
        rec.refuse(false, true, false);
        _agentReverts(
            _one(_transferCall(address(usdc), FEE_TO, 1e6)), _sel(RecordingPolicy.Refused.selector)
        );
        assertEq(usdc.balanceOf(FEE_TO), 0);
    }

    /// @dev A hooked key's batch is bounded by its policy, not by the account's spend entries.
    function testHookedKeySkipsSpendEntries() public {
        ERC7821.Call[] memory c = _one(_transferCall(address(usdc), FEE_TO, 1e6));
        _agentReverts(c, _sel(GuardedExecutor.NoSpendPermissions.selector));

        _runRoot(d, _one(_install(address(open), "")));
        _runAgent(c);
        assertEq(usdc.balanceOf(FEE_TO), 1e6);

        // An entry set for fees does not count the batch either.
        _runRoot(d, _one(_feeEntry()));
        _runAgent(_one(_transferCall(address(usdc), FEE_TO, 100e6)));
        assertEq(d.d.spendInfos(k.keyHash)[0].currentSpent, 0);
    }

    /// @dev `preCheck` may return up to 512 bytes of `hookData`; more is refused.
    function testFuzzReturnCap(uint256 n) public {
        n = _bound(n, 1, 2048);
        _runRoot(d, _one(_install(address(rec), "")));
        rec.setReturnSize(n);
        ERC7821.Call[] memory c = _one(_target("a"));
        if (n > 512) {
            _agentReverts(c, _sel(GuardedExecutor.PolicyForbidden.selector));
            return;
        }
        _runAgent(c);
        assertEq(rec.postLength(), n);
    }

    function testHookCannotReenterExecute() public {
        ReenterPolicy bad = new ReenterPolicy();
        _runRoot(d, _one(_install(address(bad), "")));

        ERC7821.Call[] memory outer = _one(_target("outer"));
        ERC7821.Call[] memory inner = _one(_target("inner"));
        uint256 nonce = d.d.getNonce(0);
        bad.arm(d.eoa, _signedByAgent(inner, nonce + 1));
        bytes memory outerData = _signedByAgent(outer, nonce);
        vm.expectRevert(GuardedExecutor.PolicyForbidden.selector);
        d.d.execute(_ERC7821_BATCH_EXECUTION_MODE, outerData);
    }

    /// @dev Called directly, the helper acts as itself: its policy calls carry its own address,
    /// its lock and approvals are its own, and `PolicySet` comes from its address, which a
    /// watcher filtering on the account never reads. No account state moves.
    function testDirectHelperCallsTouchNoAccount() public {
        address h = _policyHooks();
        _runRoot(d, _one(_install(address(rec), "")));
        vm.prank(d.eoa);
        usdc.approve(address(0xBEEF), 7);
        ERC7821.Call[] memory c = _one(
            ERC7821.Call(
                address(usdc), 0, abi.encodeWithSelector(ERC20.approve.selector, address(0xBEEF), 7)
            )
        );

        // `install` with the account's current policy appended as `old`: it reads the key's
        // checkers from `address(this)`, which called directly is the helper, so it reverts.
        vm.recordLogs();
        (bool ok,) = h.call(
            abi.encodePacked(
                abi.encodeCall(PolicyHooks.install, (k.keyHash, address(open), "")),
                uint256(uint160(address(rec)))
            )
        );
        assertFalse(ok);
        assertEq(vm.getRecordedLogs().length, 0);
        assertEq(d.d.policyOf(k.keyHash), address(rec));
        assertEq(rec.uninstalls(), 0);

        // The helper's own lock is held from here to `afterBatch`; the account's is not.
        PolicyHooks(h).beforeBatch(k.keyHash, address(rec), c);
        _runAgent(_one(_target("after a direct beforeBatch")));
        assertEq(rec.postHash(), keccak256(abi.encode(k.keyHash, uint256(1))));

        // The revoke runs as the helper, so the account's allowance stands.
        PolicyHooks(h).afterBatch(k.keyHash, address(rec), c);
        assertEq(usdc.allowance(d.eoa, address(0xBEEF)), 7);

        PolicyHooks(h).beforePay(k.keyHash, address(rec), address(usdc), 1, FEE_TO);
        assertEq(d.d.policyOf(k.keyHash), address(rec));
    }

    /// @dev Replacing A with B: B is written before A's uninstall runs, and A's attempts to
    /// reenter, by a valid root-signed batch or by `setPolicy` directly, are both refused.
    function testUninstallReentryRefusedAndNewPolicyStands() public {
        UninstallReenterPolicy a = new UninstallReenterPolicy();
        _runRoot(d, _one(_install(address(a), "")));

        uint256 nonce = d.d.getNonce(0);
        ERC7821.Call[] memory inner = _one(_install(address(open), ""));
        bytes memory innerData = abi.encode(
            inner, abi.encodePacked(nonce + 1, _sig(d, d.d.computeDigest(inner, nonce + 1)))
        );
        a.arm(d.eoa, innerData, k.keyHash, address(open));

        vm.expectEmit(true, true, true, true, d.eoa);
        emit PolicySet(k.keyHash, address(rec));
        _runRoot(d, _one(_install(address(rec), "b")));

        assertTrue(a.ran());
        assertFalse(a.executeOk());
        assertEq(a.executeError(), GuardedExecutor.PolicyForbidden.selector);
        assertFalse(a.setPolicyOk());
        assertEq(a.setPolicyError(), GuardedExecutor.Unauthorized.selector);
        assertEq(d.d.policyOf(k.keyHash), address(rec));
        assertEq(rec.installedKey(), k.keyHash);
        assertEq(rec.installedData(), "b");
        assertEq(d.d.getNonce(0), nonce + 1);

        // The same signed batch goes through outside the uninstall: the lock refused it, not
        // its signature or nonce.
        d.d.execute(_ERC7821_BATCH_EXECUTION_MODE, innerData);
        assertEq(d.d.policyOf(k.keyHash), address(open));
    }

    /// @dev A call inside a hooked batch submits a second batch signed by the same key.
    function testNestedBatchRefused() public {
        RouteTarget route = new RouteTarget();
        _runRoot(
            d,
            _two(_scope(address(route), RouteTarget.onRoute.selector), _install(address(open), ""))
        );

        uint256 nonce = d.d.getNonce(0);
        route.arm(
            d.eoa,
            abi.encodeCall(
                ERC7821.execute,
                (_ERC7821_BATCH_EXECUTION_MODE, _signedByAgent(_one(_target("inner")), nonce + 1))
            )
        );
        ERC7821.Call memory c;
        c.to = address(route);
        c.data = abi.encodeCall(RouteTarget.onRoute, ());
        _agentReverts(_one(c), _sel(GuardedExecutor.PolicyForbidden.selector));
    }

    /// @dev A fee cannot be taken by an intent submitted from inside a hooked batch.
    function testNestedPayRefused() public {
        RouteTarget route = new RouteTarget();
        _runRoot(
            d,
            _two(_scope(address(route), RouteTarget.onRoute.selector), _install(address(open), ""))
        );
        _runRoot(d, _one(_feeEntry()));

        Orchestrator.Intent memory u = _agentIntent(_one(_target("inner")), 1e6, FEE_TO);
        // The outer batch uses the current nonce, the inner intent the next one.
        u.nonce = d.d.getNonce(0) + 1;
        u.signature = _sig(k, u);
        route.arm(address(oc), abi.encodeWithSignature("execute(bytes)", abi.encode(u)));

        ERC7821.Call memory c;
        c.to = address(route);
        c.data = abi.encodeCall(RouteTarget.onRoute, ());
        _runAgent(_one(c));

        assertEq(usdc.balanceOf(FEE_TO), 0);
    }

    /// @dev Two hooked intents of one key in one orchestrator transaction, the first reverting
    /// after `preCheck` took the lock; the lock does not leak into the second.
    function testTwoHookedIntentsInOneTransaction() public {
        _runRoot(d, _one(_install(address(rec), "")));
        Orchestrator.Intent memory u1 =
            _agentIntent(_one(_transferCall(address(usdc), FEE_TO, 2_000e6)), 0, address(0));
        Orchestrator.Intent memory u2 =
            _agentIntent(_one(_transferCall(address(usdc), FEE_TO, 1e6)), 0, address(0));
        u2.nonce = u1.nonce + 1;
        u2.signature = _sig(k, u2);
        bytes[] memory both = new bytes[](2);
        both[0] = abi.encode(u1);
        both[1] = abi.encode(u2);

        bytes4[] memory errs = oc.execute(both);

        assertTrue(errs[0] != bytes4(0));
        assertEq(errs[1], bytes4(0));
        assertEq(usdc.balanceOf(FEE_TO), 1e6);
    }

    /// @dev A policy returning 4 KB, and one burning all gas. The agent's batch fails, the
    /// passkey still acts, and the policy can be removed.
    function testBrokenPolicyCannotBlockThePasskey() public {
        _griefCase(new GriefPolicy(false), GuardedExecutor.PolicyForbidden.selector);
        _griefCase(new GriefPolicy(true), bytes4(0));
    }

    function _griefCase(GriefPolicy bad, bytes4 err) internal {
        _runRoot(d, _one(_install(address(bad), "")));
        bytes memory data = _signedByAgent(_one(_target("a")), d.d.getNonce(0));
        if (err == bytes4(0)) vm.expectRevert();
        else vm.expectRevert(err);
        d.d.execute{gas: 30_000_000}(_ERC7821_BATCH_EXECUTION_MODE, data);

        uint256 before = usdc.balanceOf(address(0xb0b));
        _runRoot(d, _one(_transferCall(address(usdc), address(0xb0b), 1)));
        assertEq(usdc.balanceOf(address(0xb0b)), before + 1);
        _runRoot(d, _one(_install(address(open), "")));
        assertEq(d.d.policyOf(k.keyHash), address(open));
    }

    // ─── One view of the calls ──────────────────────────────────────────

    /// @dev Random well-formed batches over three recording targets: plain calls with random
    /// data and value, and non-zero approves. The policy sees exactly the calls that run, in
    /// order (target, value, data), and every approve a target saw is reset after the batch.
    function testFuzzPolicySeesTheCallsThatRun(uint256) public {
        RecordingTarget ledger = new RecordingTarget(RecordingTarget(payable(address(0))));
        RecordingTarget[3] memory t =
            [ledger, new RecordingTarget(ledger), new RecordingTarget(ledger)];
        _runRoot(d, _two(_scope(_ANY_TARGET, _ANY_FN_SEL), _install(address(rec), "")));
        vm.deal(d.eoa, 1 ether);

        ERC7821.Call[] memory c = new ERC7821.Call[](_bound(_randomUniform(), 1, 5));
        for (uint256 i; i < c.length; ++i) {
            c[i].to = address(t[_randomUniform() % 3]);
            if (_randomChance(2)) c[i].value = _bound(_randomUniform(), 0, 1e15);
            if (_randomChance(3)) {
                c[i].data = abi.encodeWithSelector(
                    0x095ea7b3,
                    address(uint160(_bound(_randomUniform(), 1, 4))),
                    _bound(_randomUniform(), 1, type(uint256).max)
                );
                continue;
            }
            c[i].data = _randomBytes(_bound(_randomUniform(), 0, 100));
        }
        _runAgent(c);

        assertEq(ledger.count(), c.length);
        ERC7821.Call[] memory ran = new ERC7821.Call[](c.length);
        for (uint256 i; i < c.length; ++i) {
            (ran[i].to, ran[i].value, ran[i].data) =
                abi.decode(ledger.entries(i), (address, uint256, bytes));
        }
        assertEq(rec.preHash(), keccak256(abi.encode(k.keyHash, address(this), uint256(0), ran)));
        for (uint256 i; i < 3; ++i) {
            for (uint160 s = 1; s <= 4; ++s) {
                assertEq(t[i].allowance(d.eoa, address(s)), 0);
            }
        }
    }

    function _randomBytes(uint256 n) internal returns (bytes memory b) {
        b = new bytes(n);
        for (uint256 i; i < n; ++i) {
            b[i] = bytes1(uint8(_randomUniform()));
        }
        // Keeps clear of the approve selector, which the fuzz builds on its own.
        if (n >= 4 && bytes4(b) == bytes4(0x095ea7b3)) b[0] = 0x00;
    }

    /// @dev The helper is called with the canonical encoding of the calls the account decoded,
    /// and nothing else: not the raw bytes of the execution data, whatever their layout. Shown
    /// on the canonical layout and on one with a zero word between the array's head and its
    /// element, which decodes to the same calls.
    function testHelperGetsTheCanonicalEncoding() public {
        _runRoot(d, _one(_install(address(rec), "")));
        ERC7821.Call[] memory c = _two(_target("a"), _transferCall(address(usdc), FEE_TO, 1e6));
        address h = _policyHooks();

        uint256 nonce = d.d.getNonce(0);
        bytes memory opData = abi.encodePacked(nonce, _sig(k, d.d.computeDigest(c, nonce)));
        bytes memory canonical = abi.encode(c);
        vm.expectCall(
            h,
            abi.encodePacked(
                bytes4(0x71dd0f0b),
                k.keyHash,
                uint256(uint160(address(rec))),
                uint256(0x60),
                _tail(canonical)
            )
        );
        vm.expectCall(
            h,
            abi.encodePacked(
                bytes4(0x91412a73),
                k.keyHash,
                uint256(uint160(address(rec))),
                uint256(0x60),
                _tail(canonical)
            )
        );
        d.d.execute(_ERC7821_BATCH_EXECUTION_MODE, abi.encode(c, opData));

        ERC7821.Call[] memory one = _one(_transferCall(address(usdc), FEE_TO, 1e6));
        nonce = d.d.getNonce(0);
        opData = abi.encodePacked(nonce, _sig(k, d.d.computeDigest(one, nonce)));
        canonical = abi.encode(one);
        vm.expectCall(
            h,
            abi.encodePacked(
                bytes4(0x71dd0f0b),
                k.keyHash,
                uint256(uint160(address(rec))),
                uint256(0x60),
                _tail(canonical)
            )
        );
        d.d.execute(_ERC7821_BATCH_EXECUTION_MODE, _gapped(one, opData));
        assertEq(usdc.balanceOf(FEE_TO), 2e6);
    }

    /// @dev `abi.encode(calls)` without its leading offset word.
    function _tail(bytes memory enc) internal pure returns (bytes memory) {
        return _slice(enc, 0x20, enc.length - 0x20);
    }

    /// @dev `abi.encode(calls, opData)` for one call, with a zero word inserted before the call's
    /// element and the offsets after it moved by 32 bytes. It decodes to the same values.
    function _gapped(ERC7821.Call[] memory one, bytes memory opData)
        internal
        pure
        returns (bytes memory)
    {
        assertEq(one.length, 1);
        bytes memory e = abi.encode(one, opData);
        // Head: [0x00] calls offset (0x40), [0x20] opData offset; [0x40] n; [0x60] offset of
        // the element relative to 0x60, which is 0x20; the element starts at 0x80.
        uint256 opOff = uint256(bytes32(_slice(e, 0x20, 0x20)));
        return abi.encodePacked(
            uint256(0x40),
            opOff + 0x20,
            uint256(1),
            uint256(0x40),
            uint256(0),
            _slice(e, 0x80, e.length - 0x80)
        );
    }

    // ─── The fee path ───────────────────────────────────────────────────

    function testCheckPaySeesTheFee() public {
        _runRoot(d, _two(_feeEntry(), _install(address(rec), "")));
        Orchestrator.Intent memory u = _agentIntent(_one(_target("a")), 1e6, FEE_TO);

        assertEq(oc.execute(abi.encode(u)), bytes4(0));

        assertEq(
            rec.payHash(), keccak256(abi.encode(k.keyHash, address(usdc), uint256(1e6), FEE_TO))
        );
        assertEq(usdc.balanceOf(FEE_TO), 1e6);
        assertEq(d.d.spendInfos(k.keyHash)[0].currentSpent, 1e6);
    }

    function testCheckPayRevertRefusesTheFee() public {
        _runRoot(d, _two(_feeEntry(), _install(address(rec), "")));
        rec.refuse(false, false, true);
        Orchestrator.Intent memory u = _agentIntent(_one(_target("a")), 1e6, FEE_TO);

        assertEq(oc.execute(abi.encode(u)), RecordingPolicy.Refused.selector);
        assertEq(usdc.balanceOf(FEE_TO), 0);
    }

    /// @dev The policy's consent does not lift the account's bound: no entry, no fee; an entry
    /// caps it.
    function testFeeStillBoundedBySpendEntry() public {
        _runRoot(d, _one(_install(address(open), "")));
        Orchestrator.Intent memory u = _agentIntent(_one(_target("a")), 1e6, FEE_TO);
        assertEq(oc.execute(abi.encode(u)), GuardedExecutor.NoSpendPermissions.selector);

        _runRoot(d, _one(_feeEntry()));
        u = _agentIntent(_one(_target("a")), FEE_CAP + 1, FEE_TO);
        assertEq(oc.execute(abi.encode(u)), GuardedExecutor.ExceededSpendLimit.selector);
        assertEq(usdc.balanceOf(FEE_TO), 0);
    }

    /// @dev `checkPay` runs under the policy lock: a root-signed batch it submits is refused.
    function testCheckPayCannotReenterExecute() public {
        ReenterPolicy bad = new ReenterPolicy();
        _runRoot(d, _two(_feeEntry(), _install(address(bad), "")));
        // A separate nonce sequence, so the intent's own nonce is not what refuses it.
        ERC7821.Call[] memory inner = _one(_transferCall(address(usdc), address(0xb0b), 1));
        uint256 nonce = d.d.getNonce(1);
        bad.arm(
            d.eoa,
            abi.encode(inner, abi.encodePacked(nonce, _sig(d, d.d.computeDigest(inner, nonce))))
        );
        Orchestrator.Intent memory u = _agentIntent(_one(_target("a")), 1e6, FEE_TO);

        assertEq(oc.execute(abi.encode(u)), GuardedExecutor.PolicyForbidden.selector);
        assertEq(usdc.balanceOf(address(0xb0b)), 0);
        assertEq(usdc.balanceOf(FEE_TO), 0);
    }

    /// @dev A policy address that has no code (here its code is cleared after install) refuses
    /// the batch and the fee, instead of passing them on an empty success.
    function testPolicyWithoutCodeFailsClosed() public {
        _runRoot(d, _two(_feeEntry(), _install(address(rec), "")));
        vm.etch(address(rec), "");
        _agentReverts(
            _one(_transferCall(address(usdc), FEE_TO, 1e6)),
            _sel(GuardedExecutor.PolicyForbidden.selector)
        );
        Orchestrator.Intent memory u = _agentIntent(_one(_target("a")), 1e6, FEE_TO);
        assertEq(oc.execute(abi.encode(u)), GuardedExecutor.PolicyForbidden.selector);
        assertEq(usdc.balanceOf(FEE_TO), 0);

        // `postCheck` alone, through the helper called directly: no code, no pass.
        vm.expectRevert(GuardedExecutor.PolicyForbidden.selector);
        PolicyHooks(_policyHooks()).afterBatch(k.keyHash, address(rec), new ERC7821.Call[](0));
    }

    function testNoPolicyFeeUnchanged() public {
        _runRoot(d, _one(_feeEntry()));
        Orchestrator.Intent memory u = _agentIntent(_one(_target("a")), 1e6, FEE_TO);
        assertEq(oc.execute(abi.encode(u)), bytes4(0));
        assertEq(usdc.balanceOf(FEE_TO), 1e6);
    }

    // ─── Upgrade from the deployed implementation ───────────────────────

    /// @dev The upstream copy is the deployed implementation, byte for byte: with the salt and
    /// orchestrator in `deploy/config.toml` it lands at the recorded `ithaca_account_deployed`.
    function testUpstreamCopyIsTheDeployedImplementation() public pure {
        address a = computeAddress(
            type(UpstreamIthacaAccount).creationCode,
            abi.encode(address(0x6A9Aa49c955BF766b44979A9e375Bd83e2a8f485)),
            bytes32(0xdf08a9fa957a9ac004f84f3a8ab7318a7be55d59948f46497bd3717865295b61)
        );
        assertEq(a, 0xa172f2a1d80859aB66c67289b82C7b084dd4fFC8);
    }

    function _oldAccount() internal returns (DelegatedEOA memory old) {
        address oldImpl = address(new UpstreamIthacaAccount(address(oc)));
        address oldProxy = LibEIP7702.deployProxy(oldImpl, address(this));
        (old.eoa, old.privateKey) = _randomUniqueSigner();
        vm.etch(old.eoa, abi.encodePacked(hex"ef0100", oldProxy));
        old.d = MockAccount(payable(old.eoa));
    }

    function _upgradeCall() internal view returns (ERC7821.Call memory c) {
        c.data = abi.encodeWithSignature("upgradeProxyAccount(address)", accountImplementation);
    }

    function testUpgradeAndSetPolicyInOneBundle() public {
        d = _oldAccount();
        usdc.mint(d.eoa, 1_000e6);

        ERC7821.Call[] memory grant = _grantCalls();
        ERC7821.Call[] memory c = new ERC7821.Call[](grant.length + 2);
        c[0] = _upgradeCall();
        for (uint256 i; i < grant.length; ++i) {
            c[i + 1] = grant[i];
        }
        c[grant.length + 1] = _install(address(rec), "");
        _runRoot(d, c);

        _runAgent(_one(_transferCall(address(usdc), FEE_TO, 1e6)));
        assertTrue(rec.preHash() != bytes32(0));
        rec.refuse(false, true, false);
        _agentReverts(
            _one(_transferCall(address(usdc), FEE_TO, 1e6)), _sel(RecordingPolicy.Refused.selector)
        );
    }

    /// @dev The version moved from 0.5.10 to 0.5.11, so the EIP-712 domain did: a batch signed
    /// on the deployed implementation and not yet run is refused once the account upgrades, and
    /// the same batch signed again on the new domain runs.
    function testBatchSignedForOldDomainRefusedAfterUpgrade() public {
        d = _oldAccount();
        usdc.mint(d.eoa, 1_000e6);
        (, string memory version) = _domainVersion(d.eoa);
        assertEq(version, "0.5.10");

        ERC7821.Call[] memory c = _one(_transferCall(address(usdc), FEE_TO, 1e6));
        uint256 nonce = d.d.getNonce(0) + 1;
        bytes memory old =
            abi.encode(c, abi.encodePacked(nonce, _sig(d, d.d.computeDigest(c, nonce))));
        _runRoot(d, _one(_upgradeCall()));
        (, version) = _domainVersion(d.eoa);
        assertEq(version, "0.5.11");

        vm.expectRevert(bytes4(keccak256("Unauthorized()")));
        d.d.execute(_ERC7821_BATCH_EXECUTION_MODE, old);
        assertEq(usdc.balanceOf(FEE_TO), 0);

        _runRoot(d, c);
        assertEq(usdc.balanceOf(FEE_TO), 1e6);
    }

    function _domainVersion(address a)
        internal
        view
        returns (string memory name, string memory version)
    {
        (, name, version,,,,) = EIP712(a).eip712Domain();
    }

    /// @dev The `policy` field is appended to the per-key struct at a hashed root. Every setter
    /// of the deployed implementation runs on an old account, then the upgrade; the slot the new
    /// code writes for `policy` is the struct's sixth word, which the old code never wrote, and
    /// the old entries read back unchanged.
    function testPolicySlotUnusedByDeployedImplementation() public {
        d = _oldAccount();
        usdc.mint(d.eoa, 1_000e6);
        MockCallChecker checker = new MockCallChecker();

        vm.record();
        _runRoot(d, _grantCalls());
        ERC7821.Call[] memory more = new ERC7821.Call[](3);
        more[0] = _feeEntry();
        more[1].data = abi.encodeWithSelector(
            GuardedExecutor.setSpendLimit.selector,
            k.keyHash,
            address(0),
            GuardedExecutor.SpendPeriod.Week,
            1 ether
        );
        more[2].data = abi.encodeWithSelector(
            GuardedExecutor.setCallChecker.selector, k.keyHash, address(0xC0DE), address(checker)
        );
        _runRoot(d, more);
        _runAgent(_one(_transferCall(address(usdc), FEE_TO, 1e6)));
        (, bytes32[] memory oldWrites) = vm.accesses(d.eoa);

        GuardedExecutor.SpendInfo[] memory infosBefore = d.d.spendInfos(k.keyHash);
        _runRoot(d, _one(_upgradeCall()));
        assertEq(d.d.policyOf(k.keyHash), address(0));
        assertEq(abi.encode(d.d.spendInfos(k.keyHash)), abi.encode(infosBefore));
        assertEq(d.d.callCheckerInfos(k.keyHash).length, 1);
        assertTrue(
            d.d
                .canExecute(
                    k.keyHash,
                    address(this),
                    abi.encodeWithSelector(this.targetFunction.selector, "")
                )
        );

        vm.record();
        _runRoot(d, _one(_install(address(open), "")));
        (, bytes32[] memory newWrites) = vm.accesses(d.eoa);

        bytes32 policySlot;
        uint256 found;
        for (uint256 i; i < newWrites.length; ++i) {
            if (vm.load(d.eoa, newWrites[i]) == bytes32(uint256(uint160(address(open))))) {
                if (policySlot != newWrites[i]) ++found;
                policySlot = newWrites[i];
            }
        }
        assertEq(found, 1);
        bytes32 base = bytes32(uint256(policySlot) - 5);
        // Solady set roots: keccak(slot, seed) over 0x24 bytes. The old code wrote the roots of
        // `canExecute` (word 0), `spends.tokens` (word 1) and `callCheckers` keys (word 3).
        assertTrue(_has(oldWrites, _setRoot(base, 0, 0x18fb5864)));
        assertTrue(_has(oldWrites, _setRoot(base, 1, 0x978aab92)));
        assertTrue(_has(oldWrites, _setRoot(base, 3, 0x978aab92)));
        assertFalse(_has(oldWrites, policySlot));
    }

    function _setRoot(bytes32 base, uint256 word, uint32 seed) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(bytes32(uint256(base) + word), seed));
    }

    function _has(bytes32[] memory slots, bytes32 s) internal pure returns (bool) {
        for (uint256 i; i < slots.length; ++i) {
            if (slots[i] == s) return true;
        }
        return false;
    }

    // ─── Short approve ──────────────────────────────────────────────────

    /// @dev Runs, on account `a`, a key's batch with one 36-byte `approve(spender)` and nonzero
    /// bytes after it in the execution data, where an unchecked read of `amount` lands. The
    /// signature covers the call data only, so whoever builds the execution data picks those
    /// bytes.
    function _shortApprove(DelegatedEOA memory a, LenientApproveToken t)
        internal
        returns (bool ok, bytes memory ret)
    {
        ERC7821.Call[] memory c = _one(
            ERC7821.Call(address(t), 0, abi.encodeWithSelector(0x095ea7b3, address(0xBEEF)))
        );
        assertEq(c[0].data.length, 36);
        uint256 nonce = a.d.getNonce(0);
        bytes memory data =
            abi.encode(c, abi.encodePacked(nonce, _sig(k, a.d.computeDigest(c, nonce))));
        // The call data is the only 36-byte run starting with the approve selector.
        bytes memory needle = c[0].data;
        uint256 at = type(uint256).max;
        for (uint256 i; i + 36 <= data.length; ++i) {
            if (keccak256(_slice(data, i, 36)) == keccak256(needle)) at = i;
        }
        assertTrue(at != type(uint256).max);
        for (uint256 j = at + 36; j < at + 64; ++j) {
            data[j] = 0xff;
        }
        (ok, ret) =
            a.eoa.call(abi.encodeCall(ERC7821.execute, (_ERC7821_BATCH_EXECUTION_MODE, data)));
    }

    function _slice(bytes memory b, uint256 start, uint256 n)
        internal
        pure
        returns (bytes memory r)
    {
        r = new bytes(n);
        for (uint256 i; i < n; ++i) {
            r[i] = b[start + i];
        }
    }

    /// @dev A plain key's short approve does exactly what it does on the deployed upstream
    /// implementation: same success or revert, same approvals and allowance left.
    function testShortApprovePlainKeyMatchesUpstream() public {
        LenientApproveToken t = new LenientApproveToken();
        _runRoot(d, _two(_scope(address(t), bytes4(0x095ea7b3)), _feeEntry()));
        DelegatedEOA memory old = _oldAccount();
        _runRoot(old, _grantCalls());
        _runRoot(old, _two(_scope(address(t), bytes4(0x095ea7b3)), _feeEntry()));

        (bool okNew, bytes memory retNew) = _shortApprove(d, t);
        uint256 approvalsNew = t.approvals();
        (bool okOld, bytes memory retOld) = _shortApprove(old, t);
        assertEq(okNew, okOld);
        assertEq(retNew, retOld);
        assertEq(t.approvals() - approvalsNew, approvalsNew);
        assertEq(t.allowance(d.eoa, address(0xBEEF)), t.allowance(old.eoa, address(0xBEEF)));
    }

    function testShortApproveRefusedForHookedKey() public {
        LenientApproveToken t = new LenientApproveToken();
        _runRoot(d, _two(_scope(address(t), bytes4(0x095ea7b3)), _install(address(open), "")));
        (bool ok, bytes memory ret) = _shortApprove(d, t);
        assertFalse(ok);
        assertEq(ret, _sel(GuardedExecutor.ZeroApproval.selector));
        assertEq(t.approvals(), 0);
    }

    // ─── Signature checkers ─────────────────────────────────────────────

    function _checkerApproval(bool approved) internal view returns (ERC7821.Call memory c) {
        c.data = abi.encodeWithSelector(
            IthacaAccount.setSignatureCheckerApproval.selector, k.keyHash, address(0xC4EC), approved
        );
    }

    /// @dev An approved checker validates the hooked key's signatures in `isValidSignature`,
    /// which no policy sees. So a hooked key gets no checker, and a key with one gets no policy.
    function testCheckerApprovalRefusedOnHookedKey() public {
        _runRoot(d, _one(_install(address(open), "")));
        _rootReverts(_one(_checkerApproval(true)), GuardedExecutor.PolicyForbidden.selector);
        assertEq(d.d.approvedSignatureCheckers(k.keyHash).length, 0);
        // Any change is refused: a hooked key never holds one, so none is left to take away.
        _rootReverts(_one(_checkerApproval(false)), GuardedExecutor.PolicyForbidden.selector);
    }

    function testSetPolicyRefusedOnKeyWithChecker() public {
        _runRoot(d, _one(_checkerApproval(true)));
        _rootReverts(_one(_install(address(open), "")), GuardedExecutor.PolicyForbidden.selector);
        assertEq(d.d.policyOf(k.keyHash), address(0));

        _runRoot(d, _two(_checkerApproval(false), _install(address(open), "")));
        assertEq(d.d.policyOf(k.keyHash), address(open));
    }
}
