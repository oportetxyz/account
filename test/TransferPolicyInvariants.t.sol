// SPDX-License-Identifier: MIT
pragma solidity ^0.8.4;

import "./TransferPolicy.t.sol";
import {FixedPointMathLib} from "solady/utils/FixedPointMathLib.sol";

/// @dev Forwards the fuzzer's calls to the test contract, which holds the signing helpers.
contract TransferForwarder {
    TransferPolicyInvariantsTest immutable t;

    constructor(TransferPolicyInvariantsTest t_) {
        t = t_;
    }

    function send(uint256 seed) external {
        t.handleSend(seed);
    }

    function drop(uint256 seed) external {
        t.handleDrop(seed);
    }

    function pay(uint256 seed) external {
        t.handlePay(seed);
    }

    function approve(uint256 seed) external {
        t.handleApprove(seed);
    }

    function warp(uint256 seed) external {
        t.handleWarp(seed);
    }

    function setRoot(uint256 seed) external {
        t.handleSetRoot(seed);
    }
}

/// @dev Two hooked keys on one account, each with its own contacts, rates, fee receiver, drop
/// lists and cap. The fuzzer has either key send to anyone in a shared pool (its own contacts,
/// the other key's, strangers), run its own lists, the other key's or an unapproved one, pay
/// intent fees to either receiver, while the root approves more drops, swaps either key's root
/// between two contact and rate sets with `setRoot`, and time moves. Every
/// landed batch is checked against what that key may do, from balances alone.
contract TransferPolicyInvariantsTest is TransferPolicyBase {
    address constant DAVE = address(0xDA7E);
    address constant EVE = address(0xE7E);
    address constant RELAY_FEE_2 = address(0xFEE2);
    uint64 constant CAP_2 = 200e6;

    PassKey[2] keys;
    uint64[2] caps;
    address[2] feeTo;
    /// @dev Per key: rows of its approved list, then a list no one approved.
    address[][3] rows;
    address[] pool;
    address[3] tokens;

    /// @dev USDC value that reached recipients from each key's landed batches, per period start.
    mapping(uint256 key => mapping(uint256 start => uint256)) counted;
    mapping(uint256 key => mapping(address => bool)) allowed;
    uint256 warped;
    /// @dev Which of its two trees each key's root is set to.
    uint256[2] variant;

    string violation;
    uint256 landed;
    uint256 refused;

    function setUp() public override {
        super.setUp();
        usdc.mint(d.eoa, 1e12);
        weth.mint(d.eoa, 1_000e18);
        vm.deal(d.eoa, 1_000 ether);
        tokens = [address(usdc), address(weth), NATIVE];

        for (uint256 j; j < 3; ++j) {
            rows[j] = new address[](3);
            for (uint256 i; i < 3; ++i) {
                rows[j][i] = address(uint160(0x100000 + 0x10000 * j + i));
            }
        }
        address[9] memory named =
            [ALICE, BOB, DAVE, EVE, ATTACKER, RELAY_FEE, RELAY_FEE_2, CAROL, SAVINGS];
        for (uint256 i; i < named.length; ++i) {
            pool.push(named[i]);
        }
        for (uint256 j; j < 3; ++j) {
            for (uint256 i; i < 3; ++i) {
                pool.push(rows[j][i]);
            }
        }

        // Key 0: ALICE and BOB, USDC, WETH and ETH, RELAY_FEE. Key 1: DAVE and EVE, USDC and
        // ETH at another rate, RELAY_FEE_2, a smaller cap.
        keys[0] = k;
        keys[1] = _agentKey();
        caps = [CAP, CAP_2];
        feeTo = [RELAY_FEE, RELAY_FEE_2];
        _grant(0, _tree0());
        _grant(1, _tree1());
        for (uint256 key; key < 2; ++key) {
            allowed[key][feeTo[key]] = true;
            for (uint256 i; i < 3; ++i) {
                allowed[key][rows[key][i]] = true;
            }
        }
        _allowContacts(0, true);
        _allowContacts(1, true);

        targetContract(address(new TransferForwarder(this)));
    }

    function _tree0() internal view returns (L[] memory t) {
        t = new L[](5);
        t[0] = L(ALICE, 0);
        t[1] = L(BOB, 0);
        t[2] = L(address(usdc), 1e18);
        t[3] = L(address(weth), ETH_RATE);
        t[4] = L(NATIVE, ETH_RATE);
    }

    function _tree1() internal view returns (L[] memory t) {
        t = new L[](4);
        t[0] = L(DAVE, 0);
        t[1] = L(EVE, 0);
        t[2] = L(address(usdc), 1e18);
        t[3] = L(NATIVE, 2000e6);
    }

    /// @dev Key 0's other set: drops ALICE and WETH, adds CAROL, ETH at another rate.
    function _tree0B() internal view returns (L[] memory t) {
        t = new L[](4);
        t[0] = L(BOB, 0);
        t[1] = L(CAROL, 0);
        t[2] = L(address(usdc), 1e18);
        t[3] = L(NATIVE, 2500e6);
    }

    /// @dev Key 1's other set: drops DAVE, adds SAVINGS and WETH, ETH at another rate.
    function _tree1B() internal view returns (L[] memory t) {
        t = new L[](5);
        t[0] = L(EVE, 0);
        t[1] = L(SAVINGS, 0);
        t[2] = L(address(usdc), 1e18);
        t[3] = L(address(weth), 2800e6);
        t[4] = L(NATIVE, 3500e6);
    }

    /// @dev The key's current tree. Every tree leads with its two contacts.
    function _treeOf(uint256 key) internal view returns (L[] memory) {
        if (key == 0) return variant[0] == 0 ? _tree0() : _tree0B();
        return variant[1] == 0 ? _tree1() : _tree1B();
    }

    function _otherTreeOf(uint256 key) internal view returns (L[] memory) {
        if (key == 0) return variant[0] == 0 ? _tree0B() : _tree0();
        return variant[1] == 0 ? _tree1B() : _tree1();
    }

    function _allowContacts(uint256 key, bool on) internal {
        L[] memory t = _treeOf(key);
        allowed[key][t[0].a] = on;
        allowed[key][t[1].a] = on;
    }

    /// @dev The list's amounts: 1 USDC or 0.0001 ETH a row.
    function _amounts(address token) internal pure returns (uint256[] memory a) {
        a = new uint256[](3);
        for (uint256 i; i < 3; ++i) {
            a[i] = token == NATIVE ? 0.0001 ether : 1e6;
        }
    }

    function _listHashes(uint256 j) internal view returns (bytes32[] memory h) {
        h = new bytes32[](2);
        h[0] = policy.dropHash(address(usdc), rows[j], _amounts(address(usdc)));
        h[1] = policy.dropHash(NATIVE, rows[j], _amounts(NATIVE));
    }

    /// @dev Scoped wildcard, the policy with its own tree, fee receiver and lists, and a USDC
    /// spend entry so the key can pay fees.
    function _grant(uint256 key, L[] memory t) internal {
        PassKey memory pk = keys[key];
        ERC7821.Call[] memory c = new ERC7821.Call[](4);
        c[0].data = abi.encodeWithSelector(IthacaAccount.authorize.selector, pk.k);
        c[1].data = abi.encodeWithSelector(
            GuardedExecutor.setCanExecute.selector, pk.keyHash, _ANY_TARGET, _ANY_FN_SEL, true
        );
        c[2].data = abi.encodeWithSelector(
            GuardedExecutor.setSpendLimit.selector,
            pk.keyHash,
            address(usdc),
            GuardedExecutor.SpendPeriod.Day,
            50e6
        );
        c[3].data = abi.encodeCall(
            GuardedExecutor.setPolicy,
            (
                pk.keyHash,
                address(policy),
                abi.encode(
                    TransferPolicy.Period.Day,
                    caps[key],
                    uint40(0),
                    feeTo[key],
                    _root(_hashes(t)),
                    _listHashes(key)
                )
            )
        );
        _runRoot(d, c);
    }

    // ─── Batches for either key ─────────────────────────────────────────

    function _epochOf(uint256 key) internal view returns (uint256 e) {
        (,,, e,,,) = policy.states(d.eoa, keys[key].keyHash);
    }

    /// @dev The claims a client attaches: every recipient in the key's tree, every token rate.
    /// Proofs for leaves already stored pass again; addresses outside the tree go unclaimed.
    function _claims(uint256 key, S[] memory s)
        internal
        view
        returns (TransferPolicy.Claim[] memory c)
    {
        L[] memory t = _treeOf(key);
        bytes32[][] memory lv = _levels(_hashes(t));
        c = new TransferPolicy.Claim[](2 * s.length);
        uint256 n;
        for (uint256 i; i < s.length; ++i) {
            if (s[i].to != address(0) && _inTree(t, s[i].to)) c[n++] = _claimAt(t, lv, s[i].to, 0);
            uint128 r = _rateIn(t, s[i].token);
            if (r != 0) c[n++] = _claimAt(t, lv, s[i].token, r);
        }
        assembly ("memory-safe") {
            mstore(c, n)
        }
    }

    /// @dev 1 to 300 USDC worth at about the grant's rates, so a few batches reach either cap.
    function _amountFor(address token, uint256 seed) internal view returns (uint256) {
        uint256 usd = 1 + seed % 300;
        return token == address(usdc) ? usd * 1e6 : usd * 1e18 / 3000;
    }

    /// @dev Balances of every pool address in every token.
    function _balances() internal view returns (uint256[] memory b) {
        b = new uint256[](pool.length * 3);
        for (uint256 i; i < pool.length; ++i) {
            for (uint256 j; j < 3; ++j) {
                address tok = tokens[j];
                b[i * 3 + j] =
                    tok == NATIVE ? pool[i].balance : MockPaymentToken(tok).balanceOf(pool[i]);
            }
        }
    }

    function _rateOf(uint256 key, address token) internal view returns (uint256) {
        return policy.rates(
            d.eoa, keys[key].keyHash, policy.roots(d.eoa, keys[key].keyHash, _epochOf(key)), token
        );
    }

    /// @dev After a landed batch by `key`: every pool address that gained is one the key may
    /// pay, and what reached anyone but the fee receiver is counted at the key's rates, rounded
    /// up per token as the policy does.
    function _account(uint256 key, uint256[] memory before) internal {
        uint256[] memory afterB = _balances();
        uint256 usd;
        for (uint256 j; j < 3; ++j) {
            uint256 sent;
            for (uint256 i; i < pool.length; ++i) {
                uint256 gained = afterB[i * 3 + j] - before[i * 3 + j];
                if (gained == 0) continue;
                if (!allowed[key][pool[i]] && bytes(violation).length == 0) {
                    violation =
                        string.concat("key ", vm.toString(key), " paid ", vm.toString(pool[i]));
                }
                if (pool[i] != feeTo[key]) sent += gained;
            }
            if (sent != 0) {
                usd += FixedPointMathLib.fullMulDivUp(sent, _rateOf(key, tokens[j]), 1e18);
            }
        }
        if (usd == 0) return;
        uint256 start = policy.periodStart(TransferPolicy.Period.Day, block.timestamp);
        counted[key][start] += usd;
        if (counted[key][start] > caps[key] && bytes(violation).length == 0) {
            violation = string.concat("key ", vm.toString(key), " over its cap");
        }
    }

    function _exec(uint256 key, ERC7821.Call[] memory c) internal {
        bytes memory data = _signed(keys[key], c, d.d.getNonce(0));
        uint256[] memory before = _balances();
        (bool ok,) = d.eoa
            .call(
                abi.encodeWithSelector(
                    ERC7821.execute.selector, _ERC7821_BATCH_EXECUTION_MODE, data
                )
            );
        if (!ok) {
            ++refused;
            return;
        }
        ++landed;
        _account(key, before);
    }

    // ─── Handlers ───────────────────────────────────────────────────────

    function handleSend(uint256 seed) external {
        uint256 key = seed & 1;
        uint256 n = 1 + (seed >> 1) % 3;
        S[] memory s = new S[](n);
        for (uint256 i; i < n; ++i) {
            uint256 r = uint256(keccak256(abi.encode(seed, i)));
            address token = tokens[r % 3];
            // Half the key's current contacts, so sends land; a quarter the contacts of its other
            // tree, remembered under a root no longer current; the rest anyone in the pool.
            uint256 pick = r >> 8 & 3;
            address to;
            if (pick < 2) {
                to = _treeOf(key)[r >> 16 & 1].a;
            } else if (pick == 2) {
                to = _otherTreeOf(key)[r >> 16 & 1].a;
            } else {
                to = pool[(r >> 24) % pool.length];
            }
            s[i] = S(token, to, _amountFor(token, r >> 32));
        }
        ERC7821.Call[] memory c = new ERC7821.Call[](n + 1);
        c[0] = _declare(_claims(key, s));
        for (uint256 i; i < n; ++i) {
            c[i + 1] = _sendCall(s[i]);
        }
        _exec(key, c);
    }

    function handleDrop(uint256 seed) external {
        uint256 key = seed & 1;
        // Its own list, the other key's, or the unapproved one.
        address[] memory to = rows[(seed >> 1) % 3];
        address token = (seed >> 8) & 1 == 0 ? address(usdc) : NATIVE;
        uint256[] memory a = _amounts(token);
        uint256 total = 3 * a[0];
        L[] memory t = _treeOf(key);
        TransferPolicy.Claim[] memory claims = new TransferPolicy.Claim[](1);
        claims[0] = _claimIn(t, token, _rateIn(t, token));
        ERC7821.Call[] memory c = new ERC7821.Call[](token == NATIVE ? 2 : 3);
        c[0] = _declare(claims);
        if (token == NATIVE) {
            c[1].to = address(drop);
            c[1].value = total;
            c[1].data = abi.encodeCall(GasliteDrop.airdropETH, (to, a));
        } else {
            c[1].to = token;
            c[1].data = abi.encodeWithSelector(0x095ea7b3, address(drop), total);
            c[2].to = address(drop);
            c[2].data = abi.encodeCall(GasliteDrop.airdropERC20, (token, to, a, total));
        }
        _exec(key, c);
    }

    /// @dev An intent whose fee goes to either key's receiver, wrapping a send to the key's
    /// first contact.
    function handlePay(uint256 seed) external {
        uint256 key = seed & 1;
        address recipient = feeTo[(seed >> 1) & 1];
        S[] memory s = new S[](1);
        s[0] = S(address(usdc), _treeOf(key)[0].a, 1e6 + (seed >> 8) % 50e6);
        ERC7821.Call[] memory c = new ERC7821.Call[](2);
        c[0] = _declare(_claims(key, s));
        c[1] = _sendCall(s[0]);

        Orchestrator.Intent memory u;
        u.eoa = d.eoa;
        u.nonce = d.d.getNonce(0);
        u.executionData = abi.encode(c);
        u.paymentToken = address(usdc);
        u.paymentAmount = 1e6;
        u.paymentMaxAmount = 1e6;
        u.paymentRecipient = recipient;
        u.combinedGas = 10_000_000;
        u.signature = _sig(keys[key], u);

        uint256[] memory before = _balances();
        uint256 nonce = u.nonce;
        oc.execute(abi.encode(u));
        // The intent's fee may land when its batch does not, so check what moved either way.
        if (d.d.getNonce(0) == nonce) {
            ++refused;
            return;
        }
        ++landed;
        _account(key, before);
    }

    function handleApprove(uint256 seed) external {
        uint256 key = seed & 1;
        ERC7821.Call memory c;
        c.to = address(policy);
        c.data = abi.encodeCall(TransferPolicy.approveDrops, (keys[key].keyHash, _listHashes(key)));
        _runRoot(d, _one(c));
    }

    /// @dev The passkey moves the key's root to its other tree: contacts, rates and tokens
    /// change in place, with the count, cap, fee receiver and lists kept.
    function handleSetRoot(uint256 seed) external {
        uint256 key = seed & 1;
        _allowContacts(key, false);
        variant[key] ^= 1;
        _allowContacts(key, true);
        ERC7821.Call memory c;
        c.to = address(policy);
        c.data = abi.encodeCall(
            TransferPolicy.setRoot, (keys[key].keyHash, _root(_hashes(_treeOf(key))))
        );
        _runRoot(d, _one(c));
    }

    /// @dev Up to half a day at a time, within the grants' 30 days.
    function handleWarp(uint256 seed) external {
        uint256 by = 1 + seed % 12 hours;
        if (warped + by > 25 days) return;
        warped += by;
        vm.warp(block.timestamp + by);
    }

    // ─── Invariants ─────────────────────────────────────────────────────

    function afterInvariant() public view {
        console2.log("landed", landed, "refused", refused);
    }

    /// @dev Within a calendar day, what a key sent never passes its cap.
    function invariant_CapNeverExceededInAPeriod() public view {
        assertEq(violation, "");
    }

    /// @dev Only the key's fee receiver, its current contacts and its approved lists' rows
    /// gained (checked per landed batch in `_account`).
    function invariant_OnlyAllowedRecipientsReceive() public view {
        assertEq(violation, "");
    }

    /// @dev No allowance or balance stays on the airdropper.
    function invariant_NothingLeftOnTheAirdropper() public view {
        assertEq(usdc.allowance(d.eoa, address(drop)), 0);
        assertEq(weth.allowance(d.eoa, address(drop)), 0);
        assertEq(usdc.balanceOf(address(drop)), 0);
        assertEq(address(drop).balance, 0);
    }

    /// @dev Each key's counter holds exactly what its own batches sent this period, so neither
    /// key spends the other's cap, and the recipient check above keeps each to its own contacts
    /// and lists.
    function invariant_KeysDoNotShareCapsContactsOrDrops() public view {
        assertEq(violation, "");
        for (uint256 key; key < 2; ++key) {
            (,,,, uint40 start, uint64 spent,) = policy.states(d.eoa, keys[key].keyHash);
            assertEq(spent, counted[key][start]);
        }
    }
}
