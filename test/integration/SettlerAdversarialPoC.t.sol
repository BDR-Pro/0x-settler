// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

// Adversarial PoC suite for 0x Settler.
//
// Goal: operationalize the "binary outcome" audit method against the single question a Critical
// hinges on -- can an UNPRIVILEGED attacker drain a victim's standing token approval through Settler?
//
// Each test ATTEMPTS the theft and asserts on real balance deltas:
//   - PASS  => the attack was BLOCKED by a specific guard (documented inline).
//   - A theft that succeeds would make the "BLOCKED" test fail loudly.
//
// The `Utils, Permit2Signature, MainnetDefaultFork` base + MockERC20 + AllowanceHolder/Settler
// deployment mirror the in-repo `UniV3CallbackPoC.t.sol` so this compiles in the existing harness.
// Run: FOUNDRY_PROFILE=integration forge test --match-contract SettlerAdversarialPoC \
//        --fork-url $MAINNET_RPC_URL -vvv

import {AllowanceHolder} from "src/allowanceholder/AllowanceHolderOld.sol";
import {IAllowanceHolder} from "src/allowanceholder/IAllowanceHolder.sol";
import {MainnetSettler as Settler} from "src/chains/Mainnet/TakerSubmitted.sol";
import {ISettlerActions} from "src/ISettlerActions.sol";

import {ISignatureTransfer} from "@permit2/interfaces/ISignatureTransfer.sol";
import {IERC20} from "@forge-std/interfaces/IERC20.sol";

import {Utils} from "../unit/Utils.sol";
import {Permit2Signature} from "../utils/Permit2Signature.sol";
import {ActionDataBuilder} from "../utils/ActionDataBuilder.sol";

import {MockERC20} from "@solmate/test/utils/mocks/MockERC20.sol";

import {MainnetDefaultFork} from "./BaseForkTest.t.sol";

contract Shim {
    // forgefmt: disable-next-line
    function chainId() external returns (uint256) { return block.chainid; }
}

// An ERC-777-style token whose `transfer` hook re-enters `Settler.execute` during the final sweep.
// Demonstrates Vector 2 (reentrancy). It catches the reentrant revert so the outer flow can complete,
// letting us assert BOTH that the reentry was blocked and that a trapped balance is sweepable (Vector 1).
contract ReentrantHookToken is MockERC20 {
    Settler public settler;
    bool public reentryAttempted;
    bool public reentryReverted;

    constructor() MockERC20("EVIL", "EVIL", 18) {}

    function arm(Settler settler_) external {
        settler = settler_;
    }

    function transfer(address to, uint256 amount) public override returns (bool) {
        if (address(settler) != address(0) && !reentryAttempted) {
            reentryAttempted = true;
            // Re-enter with an empty bundle. The `takerSubmitted` modifier's `setPayer` sees the
            // outer payer already set in transient storage and reverts `ReentrantPayer` BEFORE any
            // body runs. We catch it so the outer sweep can finish.
            Settler.AllowedSlippage memory empty;
            bytes[] memory none = new bytes[](0);
            (bool ok,) = address(settler).call(abi.encodeCall(Settler.execute, (empty, none, bytes32(0))));
            reentryReverted = !ok;
        }
        return super.transfer(to, amount);
    }
}

contract SettlerAdversarialPoC is Utils, Permit2Signature, MainnetDefaultFork {
    ISignatureTransfer permit2 = ISignatureTransfer(0x000000000022D473030F116dDEE9F6B43aC78BA3);

    IAllowanceHolder ah;
    Settler settler;

    MockERC20 dai;
    address payable alice; // the victim
    uint256 alicePk;
    address payable bob; // the unprivileged attacker
    uint256 bobPk;

    function setUp() public {
        vm.createSelectFork(_testChainId(), _testBlockNumber());
        vm.setEvmVersion("osaka");

        (address a, uint256 apk) = makeAddrAndKey("Alice");
        (alice, alicePk) = (payable(a), apk);
        (address b, uint256 bpk) = makeAddrAndKey("Bob");
        (bob, bobPk) = (payable(b), bpk);

        dai = new MockERC20("DAI", "DAI", 18);
        vm.label(address(dai), "DAI");

        ah = IAllowanceHolder(0x0000000000001fF3684f28c67538d4D072C22734);
        {
            uint256 forkChainId = (new Shim()).chainId();
            vm.chainId(31337);
            vm.etch(address(ah), address(new AllowanceHolder()).code);
            settler = new Settler(bytes20(0));
            vm.chainId(forkChainId);
        }

        dai.mint(alice, 1_000 ether);
    }

    // A `BASIC` action forwarding an arbitrary `transferFrom(victim, attacker, amount)` to the token.
    // This is the canonical confused-deputy primitive: it makes Settler (msg.sender) the caller of
    // `token.transferFrom`, which succeeds iff Settler holds an allowance from `victim`.
    function _basicDrainActions(address token, address victim, address attacker, uint256 amount)
        internal
        pure
        returns (bytes[] memory actions)
    {
        bytes memory drainCalldata = abi.encodeCall(IERC20.transferFrom, (victim, attacker, amount));
        actions = ActionDataBuilder.build(
            abi.encodeCall(
                ISettlerActions.BASIC,
                (
                    address(0), // sellToken == 0 => no balance-proportional amount patching, no approval
                    0, // bps (unused for sellToken==0)
                    token, // pool == the ERC20 itself (NOT a restricted target, so BASIC allows it)
                    0, // offset
                    drainCalldata
                )
            )
        );
    }

    function _emptySlippage() internal pure returns (Settler.AllowedSlippage memory s) {
        // buyToken==0 && minAmountOut==0 => the final slippage check is a no-op (taker-submitted).
    }

    // ========================================================================================
    // CATEGORY 1/3: Confused deputy vs a victim who used the CORRECT 0x flow (approves Permit2).
    // Expected: BLOCKED. Settler has no direct allowance from Alice, so token.transferFrom reverts.
    // This is the decisive Critical test: draining a standing Permit2 approval is NOT possible.
    // ========================================================================================
    function test_confusedDeputy_permit2Victim_BLOCKED() public {
        // Alice does exactly what 0x tells users to do: approve Permit2 (and AllowanceHolder). NEVER Settler.
        vm.startPrank(alice);
        dai.approve(address(permit2), type(uint256).max);
        dai.approve(address(ah), type(uint256).max);
        vm.stopPrank();

        uint256 bobBefore = dai.balanceOf(bob);
        uint256 aliceBefore = dai.balanceOf(alice);

        bytes[] memory actions = _basicDrainActions(address(dai), alice, bob, 500 ether);

        // Bob is unprivileged: just an EOA calling the public entrypoint.
        vm.startPrank(bob);
        // Reverts inside DAI.transferFrom: Settler's allowance from Alice is 0 (she approved Permit2,
        // not Settler). Settler cannot manufacture a Permit2 pull without Alice's signature.
        vm.expectRevert();
        settler.execute(_emptySlippage(), actions, bytes32(0));
        vm.stopPrank();

        assertEq(dai.balanceOf(bob), bobBefore, "attacker gained nothing");
        assertEq(dai.balanceOf(alice), aliceBefore, "victim lost nothing");
    }

    // Same, but Bob tries to make Settler pull via Permit2 directly (pool = Permit2).
    // Expected: BLOCKED by `_isRestrictedTarget(PERMIT2)` => ConfusedDeputy revert, before any call.
    function test_confusedDeputy_viaPermit2Target_BLOCKED() public {
        vm.prank(alice);
        dai.approve(address(permit2), type(uint256).max);

        // Forge a Permit2.permitTransferFrom that names Alice as owner but carries no signature from her.
        ISignatureTransfer.PermitTransferFrom memory permit = defaultERC20PermitTransfer(address(dai), 500 ether, 0);
        ISignatureTransfer.SignatureTransferDetails memory td =
            ISignatureTransfer.SignatureTransferDetails({to: bob, requestedAmount: 500 ether});
        bytes memory drainCalldata =
            abi.encodeCall(ISignatureTransfer.permitTransferFrom, (permit, td, alice, hex""));

        bytes[] memory actions = ActionDataBuilder.build(
            abi.encodeCall(
                ISettlerActions.BASIC, (address(0), 0, address(permit2), 0, drainCalldata)
            )
        );

        uint256 bobBefore = dai.balanceOf(bob);
        vm.startPrank(bob);
        vm.expectRevert(); // ConfusedDeputy(): Permit2 is a restricted target for BASIC.
        settler.execute(_emptySlippage(), actions, bytes32(0));
        vm.stopPrank();
        assertEq(dai.balanceOf(bob), bobBefore, "attacker gained nothing");
    }

    // ========================================================================================
    // BOUNDARY (known / NOT bounty-eligible): the ONLY way a BASIC drain succeeds is if the victim
    // mistakenly granted a DIRECT allowance to the Settler -- which the 0x design explicitly avoids
    // (users approve Permit2 / AllowanceHolder, never the ephemeral Settler). Documented as
    // Ourovoros F-8 "arbitrary call path" / ToB TOB-0X5-3. Included to pin the exact precondition.
    // ========================================================================================
    function test_confusedDeputy_directSettlerApproval_theftRequiresUserError() public {
        // Misconfiguration: Alice approves the Settler DIRECTLY. (Do not do this.)
        vm.prank(alice);
        dai.approve(address(settler), type(uint256).max);

        uint256 bobBefore = dai.balanceOf(bob);

        bytes[] memory actions = _basicDrainActions(address(dai), alice, bob, 500 ether);
        vm.prank(bob);
        settler.execute(_emptySlippage(), actions, bytes32(0));

        // The drain succeeds ONLY under this user error. This is why 0x's threat model forbids
        // direct Settler approvals; it is not an unprivileged-attacker Critical against a correct user.
        assertEq(dai.balanceOf(bob), bobBefore + 500 ether, "drain requires a pre-existing direct Settler approval");
    }

    // ========================================================================================
    // CATEGORY 2 (reentrancy) + CATEGORY 1 (unintended asset accumulation), combined.
    // Plant a trapped balance of an ERC-777-style token in the Settler (as an improper dust/refund
    // would leave), then let an unprivileged attacker sweep it via an EMPTY-action execute whose
    // signed buyToken is that token. During the sweep the token's transfer hook re-enters execute.
    //   - Vector 2: the re-entry is blocked by the `_PAYER_SLOT` guard (ReentrantPayer).
    //   - Vector 1: the trapped balance is fully swept to the arbitrary caller -- i.e. WHY invariant
    //     #1 ("zero persistent balance") is load-bearing. This is the *mechanism* behind the
    //     invariant, not a bug: I verified no production route leaves such a balance (swap actions
    //     consume the full bps / send to recipient; bridges send selfbalance(); Renegade's refund
    //     goes to options.refundRecipient == the user; the final sweep already grabs buyToken surplus).
    // ========================================================================================
    function test_reentrancyBlocked_and_trappedBalanceIsSweepable() public {
        ReentrantHookToken evil = new ReentrantHookToken();
        evil.arm(settler);
        evil.mint(address(settler), 7 ether); // simulate a leftover residual

        Settler.AllowedSlippage memory slippage;
        slippage.recipient = bob; // arbitrary unprivileged caller
        slippage.buyToken = IERC20(address(evil));
        slippage.minAmountOut = 1;

        bytes[] memory none = new bytes[](0); // no actions: pure sweep of the trapped balance

        uint256 bobBefore = evil.balanceOf(bob);
        vm.prank(bob);
        settler.execute(slippage, none, bytes32(0));

        // Vector 1: any residual is stealable by anyone -> the design must (and does) leave none.
        assertEq(evil.balanceOf(bob), bobBefore + 7 ether, "trapped balance swept to attacker");
        // Vector 2: the re-entry attempt during the transfer hook was blocked.
        assertTrue(evil.reentryAttempted(), "transfer hook fired");
        assertTrue(evil.reentryReverted(), "reentrant execute reverted at ReentrantPayer guard");
    }
}
