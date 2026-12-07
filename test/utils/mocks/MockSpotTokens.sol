// SPDX-License-Identifier: MIT
pragma solidity ^0.8.4;

import {ERC20} from "solady/tokens/ERC20.sol";
import {ERC721} from "solady/tokens/ERC721.sol";
import {ERC4626} from "solady/tokens/ERC4626.sol";
import {MockPaymentToken} from "./MockPaymentToken.sol";
import {RouteTarget} from "./MockPolicyHooks.sol";

/// @dev WARNING! These mocks are strictly intended for testing purposes only.
/// Do NOT copy anything here into production code unless you really know what you are doing.

/// @dev Pulls `amount` of `token` from the caller, then mints `out` of `tokenOut` to `to`, then
/// calls `target` if it has code, as a real route's arbitrary target call would.
contract MockRouter {
    /// @dev Pulls this much less than asked, for the partial-pull case.
    uint256 public short;

    function setShort(uint256 s) external {
        short = s;
    }

    function exec(address, address token, uint256 amount, address target, bytes calldata data)
        external
        payable
        returns (bytes memory)
    {
        (address tokenOut, address to, uint256 out, address to2, uint256 out2) =
            abi.decode(data, (address, address, uint256, address, uint256));
        // Low level, so an ERC-721 `transferFrom` (no return value) goes through too.
        (bool ok,) = token.call(
            abi.encodeWithSelector(0x23b872dd, msg.sender, address(this), amount - short)
        );
        require(ok, "pull");
        MockPaymentToken(tokenOut).mint(to, out);
        if (out2 != 0) MockPaymentToken(tokenOut).mint(to2, out2);
        if (target.code.length != 0) RouteTarget(target).onRoute();
        return "";
    }
}

/// @dev Takes 1% on every mint and transfer, burnt from what the receiver gets.
contract FeeToken is ERC20 {
    function name() public pure override returns (string memory) {
        return "Fee";
    }

    function symbol() public pure override returns (string memory) {
        return "FEE";
    }

    function mint(address to, uint256 amount) external {
        _mint(to, amount - amount / 100);
    }

    function transferFrom(address from, address to, uint256 amount) public override returns (bool) {
        super.transferFrom(from, to, amount);
        _burn(to, amount / 100);
        return true;
    }
}

/// @dev Balances are shares times an index the test moves, as a rebasing token's are.
/// Allowances are skipped: only the router pulls in these tests.
contract RebasingToken is ERC20 {
    uint256 public index = 1e18;

    function name() public pure override returns (string memory) {
        return "Rebase";
    }

    function symbol() public pure override returns (string memory) {
        return "RB";
    }

    function rebase(uint256 i) external {
        index = i;
    }

    function balanceOf(address a) public view override returns (uint256) {
        return super.balanceOf(a) * index / 1e18;
    }

    function mint(address to, uint256 amount) external {
        _mint(to, amount * 1e18 / index);
    }

    function transferFrom(address from, address to, uint256 amount) public override returns (bool) {
        _transfer(from, to, amount * 1e18 / index);
        return true;
    }
}

contract MockNFT is ERC721 {
    function mint(address to, uint256 id) external {
        _mint(to, id);
    }

    function name() public pure override returns (string memory) {
        return "NFT";
    }

    function symbol() public pure override returns (string memory) {
        return "NFT";
    }

    function tokenURI(uint256) public pure override returns (string memory) {
        return "";
    }
}

/// @dev An ERC-721 that does not answer ERC-165, so an interface probe cannot tell it apart.
contract MockNFTNo165 is MockNFT {
    function supportsInterface(bytes4) public pure override returns (bool) {
        return false;
    }
}

/// @dev Reports a balance that only goes up when the router "mints" to it.
contract LiarToken {
    uint256 public lie;

    function mint(address, uint256 amount) external {
        lie += amount;
    }

    function balanceOf(address) external view returns (uint256) {
        return lie;
    }

    function allowance(address, address) external pure returns (uint256) {
        return 0;
    }
}

/// @dev A vault over one asset, for its shares as an ERC-20 the account holds.
contract MockVault is ERC4626 {
    address internal immutable _asset;

    constructor(address asset_) {
        _asset = asset_;
    }

    function asset() public view override returns (address) {
        return _asset;
    }

    function name() public pure override returns (string memory) {
        return "Vault";
    }

    function symbol() public pure override returns (string memory) {
        return "VLT";
    }
}

/// @dev An ERC-404 style hybrid with 0 decimals: one unit per NFT, ids from 0. `approve` and
/// `transferFrom` take an id when it names a token the owner holds, else an ERC-20 amount.
/// `allowance` reports only the ERC-20 side.
contract MockHybrid404 {
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;
    mapping(uint256 => address) public ownerOf;
    mapping(uint256 => address) public getApproved;

    function mintId(address to, uint256 id) external {
        ownerOf[id] = to;
        balanceOf[to] += 1;
    }

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }

    function approve(address spender, uint256 valueOrId) external returns (bool) {
        if (ownerOf[valueOrId] == msg.sender) getApproved[valueOrId] = spender;
        else allowance[msg.sender][spender] = valueOrId;
        return true;
    }

    function transferFrom(address from, address to, uint256 valueOrId) external returns (bool) {
        if (ownerOf[valueOrId] == from && from != address(0)) {
            require(msg.sender == from || getApproved[valueOrId] == msg.sender, "not approved");
            ownerOf[valueOrId] = to;
            delete getApproved[valueOrId];
            valueOrId = 1;
        } else {
            allowance[from][msg.sender] -= valueOrId;
        }
        balanceOf[from] -= valueOrId;
        balanceOf[to] += valueOrId;
        return true;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }
}

/// @dev Ignores an approval of zero, so the account's reset leaves what the router did not pull.
contract StickyAllowanceToken is ERC20 {
    function name() public pure override returns (string memory) {
        return "Sticky";
    }

    function symbol() public pure override returns (string memory) {
        return "STK";
    }

    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }

    function approve(address spender, uint256 amount) public override returns (bool) {
        if (amount == 0) return true;
        return super.approve(spender, amount);
    }
}
