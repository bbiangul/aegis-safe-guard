// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "forge-std/Test.sol";
import { Safe } from "safe/Safe.sol";
import { SafeProxyFactory } from "safe/proxies/SafeProxyFactory.sol";
import { MultiSendCallOnly } from "safe/libraries/MultiSendCallOnly.sol";
import { CompatibilityFallbackHandler } from "safe/handler/CompatibilityFallbackHandler.sol";
import { Enum } from "safe/common/Enum.sol";

import { AegisSafeGuard } from "../src/AegisSafeGuard.sol";
import { ThresholdAttester } from "../src/ThresholdAttester.sol";
import { MockToken, SingletonSwapper, Backdoor, DummyModule } from "./mocks/Mocks.sol";

/// @dev Exposes the MultiSend payload parser for direct checks.
contract ParserHarness is AegisSafeGuard {
    function batchIsSensitive(bytes memory data) external pure returns (bool) {
        return _batchIsSensitive(data);
    }
}

contract AegisSafeGuardTest is Test {
    uint32 constant DELAY = 24 hours;
    uint32 constant EXPEDITED = 10 minutes;
    uint32 constant WINDOW = 24 hours;
    uint128 constant ETH_LIMIT = 10 ether;
    uint128 constant TOKEN_LIMIT = 50_000e6;

    Safe singleton;
    SafeProxyFactory factory;
    CompatibilityFallbackHandler handler;
    MultiSendCallOnly multiSend;
    MockToken token;
    AegisSafeGuard guard;
    ThresholdAttester attester;

    Safe safe;

    address[] owners;
    uint256[] ownerKeys;
    address[] attesters;
    uint256[] attesterKeys;

    address recipient = makeAddr("recipient");
    address attacker = makeAddr("attacker");

    function setUp() public {
        vm.warp(1_700_000_000);

        (owners, ownerKeys) = _sortedKeys("owner", 3);
        (attesters, attesterKeys) = _sortedKeys("attester", 3);

        singleton = new Safe();
        factory = new SafeProxyFactory();
        handler = new CompatibilityFallbackHandler();
        multiSend = new MultiSendCallOnly();
        token = new MockToken();
        guard = new AegisSafeGuard();
        attester = new ThresholdAttester(attesters, 2);

        safe = _deploySafe(address(handler), 1);
        _installGuard(safe, false);
    }

    // ---------------------------------------------------------------------------------------------
    // Layer 1: outflow budget
    // ---------------------------------------------------------------------------------------------

    function test_installed() public view {
        assertTrue(guard.isProtected(address(safe)));
        assertEq(guard.trackedAssets(address(safe)).length, 2);
    }

    function test_transferWithinBudget_passesWithoutAnyAttester() public {
        _exec(safe, recipient, 5 ether, "", Enum.Operation.Call);
        assertEq(recipient.balance, 5 ether);
        assertEq(guard.available(address(safe), address(0)), 5 ether);

        _exec(safe, address(token), 0, abi.encodeCall(token.transfer, (recipient, 20_000e6)), Enum.Operation.Call);
        assertEq(token.balanceOf(recipient), 20_000e6);
    }

    function test_ethAboveBudget_reverts() public {
        _execRevert(
            _needsSchedule(recipient, 11 ether, "", Enum.Operation.Call),
            safe,
            recipient,
            11 ether,
            "",
            Enum.Operation.Call
        );
    }

    function test_tokenAboveBudget_reverts() public {
        bytes memory data = abi.encodeCall(token.transfer, (attacker, 1_000_000e6));
        _execRevert(
            _needsSchedule(address(token), 0, data, Enum.Operation.Call),
            safe,
            address(token),
            0,
            data,
            Enum.Operation.Call
        );
        assertEq(token.balanceOf(attacker), 0);
    }

    function test_budgetAccumulatesAndRefills() public {
        _exec(safe, recipient, 6 ether, "", Enum.Operation.Call);
        // 6 spent, 4 left: a second 6 does not fit
        _execRevert(
            _needsSchedule(recipient, 6 ether, "", Enum.Operation.Call),
            safe,
            recipient,
            6 ether,
            "",
            Enum.Operation.Call
        );

        vm.warp(block.timestamp + 12 hours); // half the window refills half the limit
        assertEq(guard.available(address(safe), address(0)), 9 ether);
        _exec(safe, recipient, 6 ether, "", Enum.Operation.Call);
        assertEq(recipient.balance, 12 ether);
    }

    function test_drainInSmallSteps_isCappedByBudget() public {
        // A thief with the keys can take the budget, and only the budget, per window.
        for (uint256 i = 0; i < 10; i++) {
            _exec(safe, attacker, 1 ether, "", Enum.Operation.Call);
        }
        _execRevert(
            _needsSchedule(attacker, 1 ether, "", Enum.Operation.Call), safe, attacker, 1 ether, "", Enum.Operation.Call
        );
        assertEq(attacker.balance, 10 ether);
        assertEq(address(safe).balance, 990 ether);
    }

    // ---------------------------------------------------------------------------------------------
    // Layer 1: Bybit-style singleton swap
    // ---------------------------------------------------------------------------------------------

    function test_bybitReplay_unguardedSafeIsDrained() public {
        Safe victim = _deploySafe(address(handler), 2);
        SingletonSwapper swapper = new SingletonSwapper();
        Backdoor backdoor = new Backdoor();

        // Owners sign what their UI shows as a routine transaction; it is really a delegatecall.
        _exec(
            victim, address(swapper), 0, abi.encodeCall(swapper.swap, (address(backdoor))), Enum.Operation.DelegateCall
        );

        Backdoor(address(victim)).sweep(payable(attacker));
        assertEq(attacker.balance, 1000 ether);
    }

    function test_bybitReplay_guardBlocksSingletonSwap() public {
        SingletonSwapper swapper = new SingletonSwapper();
        Backdoor backdoor = new Backdoor();
        bytes memory data = abi.encodeCall(swapper.swap, (address(backdoor)));

        // Same validly signed transaction. No detection, no network, no ML involved.
        _execRevert(
            _needsSchedule(address(swapper), 0, data, Enum.Operation.DelegateCall),
            safe,
            address(swapper),
            0,
            data,
            Enum.Operation.DelegateCall
        );
        assertEq(address(safe).balance, 1000 ether);
        assertEq(safe.getOwners().length, 3);
    }

    /// @dev A replacement implementation that answers every getter exactly like the real one. The guard stops it
    ///      twice over: any delegatecall outside the registered MultiSend is flagged, and the fingerprint
    ///      includes the singleton pointer, which is the only thing a lookalike cannot fake.
    function test_singletonSwapToLookalike_isCaught() public {
        SingletonSwapper swapper = new SingletonSwapper();
        Safe lookalike = new Safe();
        bytes memory data = abi.encodeCall(swapper.swap, (address(lookalike)));

        assertFalse(_tryExec(safe, address(swapper), 0, data, Enum.Operation.DelegateCall));
        _assertConfigUntouched();

        // On an unguarded Safe the swap goes through and every getter still looks right...
        Safe victim = _deploySafe(address(handler), 6);
        bytes32 before = guard.configFingerprint(address(victim));
        assertTrue(_tryExec(victim, address(swapper), 0, data, Enum.Operation.DelegateCall));
        assertEq(address(uint160(uint256(vm.load(address(victim), 0)))), address(lookalike));
        assertEq(victim.getOwners().length, 3);
        assertEq(victim.getThreshold(), 2);
        // ...but the fingerprint changed.
        assertTrue(guard.configFingerprint(address(victim)) != before);
    }

    function test_configChanges_requireSchedule() public {
        bytes[] memory calls = new bytes[](6);
        calls[0] = abi.encodeCall(safe.addOwnerWithThreshold, (attacker, 1));
        calls[1] = abi.encodeCall(safe.changeThreshold, (1));
        calls[2] = abi.encodeCall(safe.setGuard, (address(0)));
        calls[3] = abi.encodeCall(safe.enableModule, (address(new DummyModule())));
        calls[4] = abi.encodeCall(safe.setFallbackHandler, (address(0)));
        calls[5] = abi.encodeCall(safe.swapOwner, (owners[0], owners[1], attacker));

        for (uint256 i = 0; i < calls.length; i++) {
            _execRevert(
                _needsSchedule(address(safe), 0, calls[i], Enum.Operation.Call),
                safe,
                address(safe),
                0,
                calls[i],
                Enum.Operation.Call
            );
        }
        assertTrue(guard.isProtected(address(safe)));
    }

    function test_looseningPolicy_requiresSchedule() public {
        bytes memory data = _configureCall(false, type(uint128).max, type(uint128).max);
        _execRevert(
            _needsSchedule(address(guard), 0, data, Enum.Operation.Call),
            safe,
            address(guard),
            0,
            data,
            Enum.Operation.Call
        );

        _schedule(address(guard), 0, data, Enum.Operation.Call);
        vm.warp(block.timestamp + DELAY);
        _exec(safe, address(guard), 0, data, Enum.Operation.Call);
        assertEq(guard.available(address(safe), address(0)), type(uint128).max);
    }

    function test_gasRefund_isBlocked() public {
        // Refund parameters would pay `attacker` out of the Safe without appearing in `to`/`value`/`data`.
        bytes32 hash = safe.getTransactionHash(
            recipient, 0, "", Enum.Operation.Call, 100_000, 100_000, 1 gwei, address(0), payable(attacker), safe.nonce()
        );
        bytes memory sigs = _signOwners(hash);
        vm.expectRevert(AegisSafeGuard.RefundNotAllowed.selector);
        safe.execTransaction(
            recipient, 0, "", Enum.Operation.Call, 100_000, 100_000, 1 gwei, address(0), payable(attacker), sigs
        );
    }

    function test_nestedExecution_cannotHideOutflow() public {
        // Batch: [send 500 ETH out, then run a harmless inner Safe transaction]. Without the nesting lock the
        // inner transaction would re-snapshot balances after the transfer and clear the outer context.
        // The inner tx is signed for the nonce it will see once the outer one has started.
        bytes32 innerHash = safe.getTransactionHash(
            recipient, 0, "", Enum.Operation.Call, 0, 0, 0, address(0), payable(0), safe.nonce() + 1
        );
        bytes memory inner = abi.encodeCall(
            safe.execTransaction,
            (recipient, 0, "", Enum.Operation.Call, 0, 0, 0, address(0), payable(0), _signOwners(innerHash))
        );
        bytes memory batch = abi.encodePacked(_packed(attacker, 500 ether, ""), _packed(address(safe), 0, inner));

        _execRevert(
            bytes("GS013"),
            safe,
            address(multiSend),
            0,
            abi.encodeCall(multiSend.multiSend, (batch)),
            Enum.Operation.DelegateCall
        );
        assertEq(attacker.balance, 0);
    }

    // ---------------------------------------------------------------------------------------------
    // Layer 1: approvals and batches
    // ---------------------------------------------------------------------------------------------

    function test_approve_requiresSchedule() public {
        bytes memory data = abi.encodeCall(token.approve, (attacker, type(uint256).max));
        _execRevert(
            _needsSchedule(address(token), 0, data, Enum.Operation.Call),
            safe,
            address(token),
            0,
            data,
            Enum.Operation.Call
        );
        assertEq(token.allowance(address(safe), attacker), 0);
    }

    function test_multiSend_plainBatchWithinBudget_passes() public {
        bytes memory batch = abi.encodePacked(
            _packed(recipient, 3 ether, ""),
            _packed(address(token), 0, abi.encodeCall(token.transfer, (recipient, 10_000e6)))
        );
        _exec(safe, address(multiSend), 0, abi.encodeCall(multiSend.multiSend, (batch)), Enum.Operation.DelegateCall);
        assertEq(recipient.balance, 3 ether);
        assertEq(token.balanceOf(recipient), 10_000e6);
    }

    function test_multiSend_cannotSmuggleSensitiveCalls() public {
        bytes[] memory batches = new bytes[](3);
        // outflow above budget, split in two
        batches[0] = abi.encodePacked(_packed(attacker, 6 ether, ""), _packed(attacker, 6 ether, ""));
        // approval hidden behind a harmless call
        batches[1] = abi.encodePacked(
            _packed(recipient, 1 ether, ""), _packed(address(token), 0, abi.encodeCall(token.approve, (attacker, 1e30)))
        );
        // guard removal hidden behind a harmless call
        batches[2] = abi.encodePacked(
            _packed(recipient, 1 ether, ""), _packed(address(safe), 0, abi.encodeCall(safe.setGuard, (address(0))))
        );

        for (uint256 i = 0; i < batches.length; i++) {
            bytes memory data = abi.encodeCall(multiSend.multiSend, (batches[i]));
            _execRevert(
                _needsSchedule(address(multiSend), 0, data, Enum.Operation.DelegateCall),
                safe,
                address(multiSend),
                0,
                data,
                Enum.Operation.DelegateCall
            );
        }
        assertEq(attacker.balance, 0);
        assertEq(token.allowance(address(safe), attacker), 0);
        assertTrue(guard.isProtected(address(safe)));
    }

    function test_delegatecallToUnknownLibrary_requiresSchedule() public {
        MultiSendCallOnly other = new MultiSendCallOnly();
        bytes memory data = abi.encodeCall(other.multiSend, (_packed(recipient, 1 ether, "")));
        _execRevert(
            _needsSchedule(address(other), 0, data, Enum.Operation.DelegateCall),
            safe,
            address(other),
            0,
            data,
            Enum.Operation.DelegateCall
        );
    }

    // ---------------------------------------------------------------------------------------------
    // Layer 2: delay queue and veto
    // ---------------------------------------------------------------------------------------------

    function test_scheduledAction_runsAfterDelay_once() public {
        bytes32 hash = _schedule(recipient, 100 ether, "", Enum.Operation.Call);
        (, uint64 readyAt,,) = guard.schedules(address(safe), hash);
        assertEq(readyAt, block.timestamp + DELAY);

        vm.warp(block.timestamp + DELAY - 1);
        _execRevert(
            abi.encodeWithSelector(AegisSafeGuard.ActionNotReady.selector, hash, readyAt),
            safe,
            recipient,
            100 ether,
            "",
            Enum.Operation.Call
        );

        vm.warp(block.timestamp + 1);
        _exec(safe, recipient, 100 ether, "", Enum.Operation.Call);
        assertEq(recipient.balance, 100 ether);
        // a scheduled outflow does not eat the routine budget
        assertEq(guard.available(address(safe), address(0)), ETH_LIMIT);

        // single use
        _execRevert(
            _needsSchedule(recipient, 100 ether, "", Enum.Operation.Call),
            safe,
            recipient,
            100 ether,
            "",
            Enum.Operation.Call
        );
    }

    function test_safeStaysUsableWhileActionWaits() public {
        _schedule(recipient, 100 ether, "", Enum.Operation.Call);
        _exec(safe, recipient, 2 ether, "", Enum.Operation.Call);
        _exec(safe, recipient, 2 ether, "", Enum.Operation.Call);
        assertEq(recipient.balance, 4 ether);
    }

    function test_scheduledAction_expires() public {
        bytes32 hash = _schedule(recipient, 100 ether, "", Enum.Operation.Call);
        vm.warp(block.timestamp + DELAY + guard.GRACE_PERIOD() + 1);
        _execRevert(
            abi.encodeWithSelector(AegisSafeGuard.ActionExpired.selector, hash),
            safe,
            recipient,
            100 ether,
            "",
            Enum.Operation.Call
        );
    }

    function test_ownerVeto_cancelsScheduledDrain() public {
        // Thief holds 2 of 3 keys and schedules a drain; the third owner is enough to stop it.
        bytes32 hash = _schedule(attacker, 1000 ether, "", Enum.Operation.Call);

        vm.prank(attacker);
        vm.expectRevert(AegisSafeGuard.NotOwner.selector);
        guard.veto(address(safe), hash);

        vm.prank(owners[2]);
        guard.veto(address(safe), hash);

        vm.warp(block.timestamp + DELAY);
        _execRevert(
            _needsSchedule(attacker, 1000 ether, "", Enum.Operation.Call),
            safe,
            attacker,
            1000 ether,
            "",
            Enum.Operation.Call
        );
        assertEq(attacker.balance, 0);
    }

    function test_guardRemoval_isPossibleThroughTheQueue() public {
        bytes memory data = abi.encodeCall(safe.setGuard, (address(0)));
        _schedule(address(safe), 0, data, Enum.Operation.Call);
        vm.warp(block.timestamp + DELAY);
        _exec(safe, address(safe), 0, data, Enum.Operation.Call);
        assertFalse(guard.isProtected(address(safe)));
    }

    // ---------------------------------------------------------------------------------------------
    // Layer 3: attester can shorten or tighten, nothing else
    // ---------------------------------------------------------------------------------------------

    function test_expedite_shortensDelay_butNotToZero() public {
        bytes32 hash = _schedule(recipient, 100 ether, "", Enum.Operation.Call);
        (uint64 scheduledAt,, uint32 epoch,) = guard.schedules(address(safe), hash);
        uint64 deadline = uint64(block.timestamp + 1 hours);
        bytes32 digest = guard.expediteDigest(address(safe), hash, scheduledAt, epoch, deadline);

        vm.expectRevert(AegisSafeGuard.InvalidAttestation.selector);
        guard.expedite(address(safe), hash, deadline, _attest(digest, 1));

        guard.expedite(address(safe), hash, deadline, _attest(digest, 2));
        (, uint64 readyAt,,) = guard.schedules(address(safe), hash);
        assertEq(readyAt, scheduledAt + EXPEDITED);

        _execRevert(
            abi.encodeWithSelector(AegisSafeGuard.ActionNotReady.selector, hash, readyAt),
            safe,
            recipient,
            100 ether,
            "",
            Enum.Operation.Call
        );
        vm.warp(block.timestamp + EXPEDITED);
        _exec(safe, recipient, 100 ether, "", Enum.Operation.Call);
        assertEq(recipient.balance, 100 ether);
    }

    function test_attesterAlone_cannotMoveFunds() public {
        // A fully compromised attester set can sign anything; without a schedule from the owners it does nothing.
        bytes32 hash = guard.actionHash(address(safe), attacker, 1000 ether, "", AegisSafeGuard.Operation.Call);
        uint64 deadline = uint64(block.timestamp + 1 hours);
        bytes32 digest = guard.expediteDigest(address(safe), hash, uint64(block.timestamp), 1, deadline);

        vm.expectRevert(abi.encodeWithSelector(AegisSafeGuard.NotScheduled.selector, hash));
        guard.expedite(address(safe), hash, deadline, _attest(digest, 3));
    }

    function test_freeze_zeroesBudget_andIsBounded() public {
        uint64 deadline = uint64(block.timestamp + 1 hours);
        bytes memory proof = _attest(guard.freezeDigest(address(safe), 6 hours, 0, deadline), 2);

        vm.expectRevert(AegisSafeGuard.InvalidFreeze.selector);
        guard.freeze(address(safe), 25 hours, deadline, proof);

        guard.freeze(address(safe), 6 hours, deadline, proof);
        assertEq(guard.available(address(safe), address(0)), 0);
        _execRevert(
            _needsSchedule(recipient, 1 ether, "", Enum.Operation.Call),
            safe,
            recipient,
            1 ether,
            "",
            Enum.Operation.Call
        );

        // Bounded harm: it ends on its own...
        vm.warp(block.timestamp + 6 hours);
        _exec(safe, recipient, 1 ether, "", Enum.Operation.Call);

        // ...cannot be re-armed immediately...
        uint64 deadline2 = uint64(block.timestamp + 1 hours);
        bytes memory proof2 = _attest(guard.freezeDigest(address(safe), 6 hours, 1, deadline2), 2);
        vm.expectRevert(
            abi.encodeWithSelector(
                AegisSafeGuard.FreezeCooldown.selector, uint64(block.timestamp) + guard.FREEZE_COOLDOWN()
            )
        );
        guard.freeze(address(safe), 6 hours, deadline2, proof2);

        // ...and an old proof cannot be replayed.
        vm.warp(block.timestamp + guard.FREEZE_COOLDOWN());
        vm.expectRevert(AegisSafeGuard.AttestationExpired.selector);
        guard.freeze(address(safe), 6 hours, deadline, proof);
        vm.expectRevert(AegisSafeGuard.InvalidAttestation.selector);
        guard.freeze(address(safe), 6 hours, uint64(block.timestamp + 1 hours), proof);
    }

    function test_freeze_doesNotBlockMaturedSchedules() public {
        _schedule(recipient, 100 ether, "", Enum.Operation.Call);
        vm.warp(block.timestamp + DELAY);

        uint64 deadline = uint64(block.timestamp + 1 hours);
        guard.freeze(
            address(safe), 24 hours, deadline, _attest(guard.freezeDigest(address(safe), 24 hours, 0, deadline), 2)
        );

        _exec(safe, recipient, 100 ether, "", Enum.Operation.Call);
        assertEq(recipient.balance, 100 ether);
    }

    function test_thresholdAttester_rejectsBadProofs() public view {
        bytes32 digest = keccak256("digest");
        bytes memory s0 = _sig(attesterKeys[0], digest);
        bytes memory s1 = _sig(attesterKeys[1], digest);
        bytes memory outsider = _sig(0xBEEF, digest);

        assertTrue(attester.isValidAttestation(digest, abi.encodePacked(s0, s1)));
        assertFalse(attester.isValidAttestation(digest, s0)); // below threshold
        assertFalse(attester.isValidAttestation(digest, abi.encodePacked(s0, s0))); // duplicate
        assertFalse(attester.isValidAttestation(digest, abi.encodePacked(s1, s0))); // unsorted
        assertFalse(attester.isValidAttestation(digest, abi.encodePacked(s0, outsider))); // not a signer
        assertFalse(attester.isValidAttestation(keccak256("other"), abi.encodePacked(s0, s1))); // wrong digest
    }

    // ---------------------------------------------------------------------------------------------
    // Known gap: ERC-1271 permits never touch the guard
    // ---------------------------------------------------------------------------------------------

    function test_knownGap_erc1271PermitBypassesTheGuard() public {
        // With the default fallback handler, owner signatures validate off-chain messages. A thief holding the
        // keys signs a permit and never sends a Safe transaction, so no guard of any vendor gets called.
        bytes32 digest = token.permitDigest(address(safe), attacker, 1_000_000e6);
        bytes32 safeMessageHash = handler.getMessageHashForSafe(safe, abi.encode(digest));
        bytes memory sigs = _signOwners(safeMessageHash);

        vm.startPrank(attacker);
        token.permit1271(address(safe), attacker, 1_000_000e6, sigs);
        token.transferFrom(address(safe), attacker, 1_000_000e6);
        vm.stopPrank();

        assertEq(token.balanceOf(address(safe)), 0);
    }

    function test_noFallbackHandler_closesThePermitPath() public {
        Safe hardened = _deploySafe(address(0), 3);
        _installGuard(hardened, true);

        bytes32 digest = token.permitDigest(address(hardened), attacker, 1_000_000e6);
        bytes32 safeMessageHash = handler.getMessageHashForSafe(hardened, abi.encode(digest));
        bytes memory sigs = _signOwners(safeMessageHash);

        vm.prank(attacker);
        vm.expectRevert();
        token.permit1271(address(hardened), attacker, 1_000_000e6, sigs);

        // and re-adding a handler is a fingerprint change
        bytes memory data = abi.encodeCall(hardened.setFallbackHandler, (address(handler)));
        _execRevert(
            abi.encodeWithSelector(
                AegisSafeGuard.ActionRequiresSchedule.selector,
                guard.actionHash(address(hardened), address(hardened), 0, data, AegisSafeGuard.Operation.Call)
            ),
            hardened,
            address(hardened),
            0,
            data,
            Enum.Operation.Call
        );
    }

    function test_forbidFallbackHandler_rejectsSafeThatHasOne() public {
        (AegisSafeGuard.PolicyParams memory p, address[] memory assets, uint128[] memory limits) =
            _policy(true, ETH_LIMIT, TOKEN_LIMIT);
        vm.prank(address(safe));
        vm.expectRevert(AegisSafeGuard.FallbackHandlerPresent.selector);
        guard.configure(p, assets, limits);
    }

    // ---------------------------------------------------------------------------------------------
    // Misc
    // ---------------------------------------------------------------------------------------------

    function test_unconfiguredSafe_isPassedThrough_notBricked() public {
        Safe bare = _deploySafe(address(handler), 4);
        _exec(bare, address(bare), 0, abi.encodeCall(bare.setGuard, (address(guard))), Enum.Operation.Call);
        assertFalse(guard.isProtected(address(bare)));
        _exec(bare, recipient, 500 ether, "", Enum.Operation.Call);
        assertEq(recipient.balance, 500 ether);
    }

    function test_invalidPolicy_reverts() public {
        (AegisSafeGuard.PolicyParams memory p, address[] memory assets, uint128[] memory limits) =
            _policy(false, ETH_LIMIT, TOKEN_LIMIT);
        p.delay = 10 minutes;
        vm.expectRevert(AegisSafeGuard.InvalidPolicy.selector);
        guard.configure(p, assets, limits);

        p.delay = DELAY;
        assets[1] = address(0); // duplicate asset
        vm.expectRevert(AegisSafeGuard.InvalidPolicy.selector);
        guard.configure(p, assets, limits);
    }

    // ---------------------------------------------------------------------------------------------
    // Properties (fuzzed)
    // ---------------------------------------------------------------------------------------------

    /// @dev Without a schedule, what leaves the Safe over any period is bounded by the leaky bucket,
    ///      limit + limit * elapsed / window, and a transfer passes exactly when it fits the budget.
    function testFuzz_unscheduledOutflowIsBoundedByBudget(uint96[6] memory amounts, uint32[6] memory gaps) public {
        uint256 start = block.timestamp;
        for (uint256 i = 0; i < 6; i++) {
            vm.warp(block.timestamp + bound(gaps[i], 0, 12 hours));
            uint256 amount = bound(amounts[i], 0, 30 ether);
            bool fits = amount <= guard.available(address(safe), address(0));

            assertEq(_tryExec(safe, attacker, amount, "", Enum.Operation.Call), fits, "passes iff it fits the budget");
            assertLe(
                attacker.balance,
                ETH_LIMIT + (uint256(ETH_LIMIT) * (block.timestamp - start)) / WINDOW,
                "leaky bucket bound"
            );
        }
    }

    /// @dev A MultiSend batch passes exactly when every tracked outflow fits and it carries no approval.
    function testFuzz_batchesRespectBudgetAndNeverApprove(
        uint96 ethAmount,
        uint64 tokenAmount,
        bool withApprove
    )
        public
    {
        uint256 eth = bound(ethAmount, 0, 40 ether);
        uint256 tok = bound(tokenAmount, 0, 200_000e6);
        bytes memory batch = abi.encodePacked(
            _packed(attacker, eth, ""), _packed(address(token), 0, abi.encodeCall(token.transfer, (attacker, tok)))
        );
        if (withApprove) {
            batch = abi.encodePacked(
                batch, _packed(address(token), 0, abi.encodeCall(token.approve, (attacker, type(uint256).max)))
            );
        }

        bool ok = _tryExec(
            safe, address(multiSend), 0, abi.encodeCall(multiSend.multiSend, (batch)), Enum.Operation.DelegateCall
        );

        assertEq(ok, !withApprove && eth <= ETH_LIMIT && tok <= TOKEN_LIMIT, "passes iff inside the envelope");
        assertEq(attacker.balance, ok ? eth : 0);
        assertEq(token.balanceOf(attacker), ok ? tok : 0);
        assertEq(token.allowance(address(safe), attacker), 0);
    }

    /// @dev No unscheduled transaction, whatever its arguments, leaves the Safe with a different configuration.
    ///      The check reads the Safe directly, not the guard's own fingerprint.
    function testFuzz_configNeverChangesWithoutSchedule(uint8 kind, address a, uint8 n) public {
        _trySend(safe, _configChange(kind, a, n));
        _assertConfigUntouched();
    }

    /// @dev Arguments are shaped so that most of these calls would succeed on an unguarded Safe.
    function _configChange(uint8 kind, address a, uint8 n) internal returns (Tx memory t) {
        t = Tx(address(safe), 0, "", Enum.Operation.Call);
        kind = uint8(bound(kind, 0, 7));
        uint256 i = n % 3;
        address prev = i == 0 ? address(0x1) : owners[i - 1];
        if (kind == 0) {
            t.data = abi.encodeCall(safe.addOwnerWithThreshold, (a, bound(n, 0, 4)));
        } else if (kind == 1) {
            t.data = abi.encodeCall(safe.removeOwner, (prev, owners[i], bound(n, 0, 2)));
        } else if (kind == 2) {
            t.data = abi.encodeCall(safe.swapOwner, (prev, owners[i], a));
        } else if (kind == 3) {
            t.data = abi.encodeCall(safe.changeThreshold, (bound(n, 0, 4)));
        } else if (kind == 4) {
            t.data = abi.encodeCall(safe.setGuard, (n % 2 == 0 ? address(0) : a));
        } else if (kind == 5) {
            t.data = abi.encodeCall(safe.enableModule, (a));
        } else if (kind == 6) {
            t.data = abi.encodeCall(safe.setFallbackHandler, (a));
        } else {
            t = Tx(
                address(new SingletonSwapper()),
                0,
                abi.encodeCall(SingletonSwapper.swap, (a)),
                Enum.Operation.DelegateCall
            );
        }
    }

    function _assertConfigUntouched() internal view {
        assertEq(address(uint160(uint256(vm.load(address(safe), 0)))), address(singleton), "singleton");
        address[] memory current = safe.getOwners();
        assertEq(current.length, 3, "owner count");
        for (uint256 i = 0; i < 3; i++) {
            assertEq(current[i], owners[i], "owner");
        }
        assertEq(safe.getThreshold(), 2, "threshold");
        (address[] memory modules,) = safe.getModulesPaginated(address(0x1), 10);
        assertEq(modules.length, 0, "modules");
        assertEq(
            address(
                uint160(
                    uint256(vm.load(address(safe), 0x4a204f620c8c5ccdca3fd54d003badd85ba500436a431f0cbda4f558c93c34c8))
                )
            ),
            address(guard),
            "guard"
        );
        assertEq(
            address(
                uint160(
                    uint256(vm.load(address(safe), 0x6c9a6c4a39284e37ed1cf53d337577d14212a4870fb976a4366c693b939918d5))
                )
            ),
            address(handler),
            "fallback handler"
        );
    }

    /// @dev Exactly the limit passes; one wei more does not.
    function test_budgetBoundary_isExact() public {
        assertFalse(_tryExec(safe, recipient, uint256(ETH_LIMIT) + 1, "", Enum.Operation.Call));
        assertTrue(_tryExec(safe, recipient, ETH_LIMIT, "", Enum.Operation.Call));
        assertFalse(_tryExec(safe, recipient, 1, "", Enum.Operation.Call));

        bytes memory over = abi.encodeCall(token.transfer, (recipient, uint256(TOKEN_LIMIT) + 1));
        bytes memory exact = abi.encodeCall(token.transfer, (recipient, TOKEN_LIMIT));
        assertFalse(_tryExec(safe, address(token), 0, over, Enum.Operation.Call));
        assertTrue(_tryExec(safe, address(token), 0, exact, Enum.Operation.Call));
    }

    // ---------------------------------------------------------------------------------------------
    // Queue, veto and attester edge cases
    // ---------------------------------------------------------------------------------------------

    function test_cancel_byTheSafe() public {
        bytes32 hash = _schedule(recipient, 100 ether, "", Enum.Operation.Call);
        _exec(safe, address(guard), 0, abi.encodeCall(guard.cancel, (hash)), Enum.Operation.Call);

        vm.warp(block.timestamp + DELAY);
        _execRevert(
            _needsSchedule(recipient, 100 ether, "", Enum.Operation.Call),
            safe,
            recipient,
            100 ether,
            "",
            Enum.Operation.Call
        );

        vm.prank(address(safe));
        vm.expectRevert(abi.encodeWithSelector(AegisSafeGuard.NotScheduled.selector, hash));
        guard.cancel(hash);
    }

    function test_schedule_rejectsUnconfiguredCallerAndDuplicates() public {
        vm.prank(attacker);
        vm.expectRevert(AegisSafeGuard.NotConfigured.selector);
        guard.schedule(attacker, 1 ether, "", AegisSafeGuard.Operation.Call);

        bytes32 hash = _schedule(recipient, 100 ether, "", Enum.Operation.Call);
        vm.prank(address(safe));
        vm.expectRevert(abi.encodeWithSelector(AegisSafeGuard.AlreadyScheduled.selector, hash));
        guard.schedule(recipient, 100 ether, "", AegisSafeGuard.Operation.Call);
    }

    function test_veto_needsQuorum_andCountsEachOwnerOnce() public {
        (AegisSafeGuard.PolicyParams memory p, address[] memory assets, uint128[] memory limits) =
            _policy(false, ETH_LIMIT, TOKEN_LIMIT);
        p.vetoQuorum = 2;
        Safe s = _deploySafe(address(handler), 7);
        _exec(s, address(guard), 0, abi.encodeCall(guard.configure, (p, assets, limits)), Enum.Operation.Call);
        _exec(s, address(s), 0, abi.encodeCall(s.setGuard, (address(guard))), Enum.Operation.Call);

        bytes32 hash = guard.actionHash(address(s), attacker, 500 ether, "", AegisSafeGuard.Operation.Call);
        vm.prank(owners[0]);
        vm.expectRevert(abi.encodeWithSelector(AegisSafeGuard.NotScheduled.selector, hash));
        guard.veto(address(s), hash);

        _exec(
            s,
            address(guard),
            0,
            abi.encodeCall(guard.schedule, (attacker, 500 ether, "", AegisSafeGuard.Operation.Call)),
            Enum.Operation.Call
        );

        vm.startPrank(owners[0]);
        guard.veto(address(s), hash);
        vm.expectRevert(AegisSafeGuard.AlreadyVetoed.selector);
        guard.veto(address(s), hash);
        vm.stopPrank();

        // one veto is below quorum: still scheduled
        (uint64 scheduledAt,,,) = guard.schedules(address(s), hash);
        assertGt(scheduledAt, 0);

        vm.prank(owners[1]);
        guard.veto(address(s), hash);
        (scheduledAt,,,) = guard.schedules(address(s), hash);
        assertEq(scheduledAt, 0);
    }

    function test_withoutAttester_layer3IsOff() public {
        (AegisSafeGuard.PolicyParams memory p, address[] memory assets, uint128[] memory limits) =
            _policy(false, ETH_LIMIT, TOKEN_LIMIT);
        p.attester = address(0);
        Safe s = _deploySafe(address(handler), 8);
        _exec(s, address(guard), 0, abi.encodeCall(guard.configure, (p, assets, limits)), Enum.Operation.Call);
        _exec(s, address(s), 0, abi.encodeCall(s.setGuard, (address(guard))), Enum.Operation.Call);

        vm.expectRevert(AegisSafeGuard.NoAttester.selector);
        guard.freeze(address(s), 1 hours, uint64(block.timestamp + 1 hours), "");

        // layers 1 and 2 are unaffected
        assertTrue(_tryExec(s, recipient, 5 ether, "", Enum.Operation.Call));
        assertFalse(_tryExec(s, recipient, 500 ether, "", Enum.Operation.Call));
    }

    function test_replacingTheAssetList_requiresSchedule() public {
        (AegisSafeGuard.PolicyParams memory p,,) = _policy(false, ETH_LIMIT, TOKEN_LIMIT);
        address[] memory assets = new address[](1);
        uint128[] memory limits = new uint128[](1);
        limits[0] = type(uint128).max;
        bytes memory data = abi.encodeCall(guard.configure, (p, assets, limits));

        _execRevert(
            _needsSchedule(address(guard), 0, data, Enum.Operation.Call),
            safe,
            address(guard),
            0,
            data,
            Enum.Operation.Call
        );
        assertEq(guard.trackedAssets(address(safe)).length, 2);
    }

    function test_untrackedAsset_hasNoBudget_andInterfaceIds() public view {
        assertEq(guard.available(address(safe), address(0xdead)), 0);
        assertTrue(guard.supportsInterface(0xe6d7a83a));
        assertTrue(guard.supportsInterface(0x01ffc9a7));
        assertFalse(guard.supportsInterface(0xffffffff));
    }

    function test_batchParser_treatsAnythingMalformedAsSensitive() public {
        ParserHarness h = new ParserHarness();
        bytes memory transfer = abi.encodeCall(token.transfer, (recipient, 1));
        bytes memory good = abi.encodePacked(_packed(recipient, 1 ether, ""), _packed(address(token), 0, transfer));

        assertFalse(h.batchIsSensitive(abi.encodeCall(multiSend.multiSend, (good))));

        // too short, or not multiSend(bytes)
        assertTrue(h.batchIsSensitive(hex"8d80ff0a"));
        assertTrue(h.batchIsSensitive(abi.encodeWithSelector(0xdeadbeef, good)));
        // ABI offset that is not the canonical 32
        assertTrue(h.batchIsSensitive(abi.encodePacked(bytes4(0x8d80ff0a), uint256(64), good.length, good)));
        // declared length longer than the payload
        assertTrue(h.batchIsSensitive(abi.encodePacked(bytes4(0x8d80ff0a), uint256(32), good.length + 1, good)));
        // trailing bytes that are not a whole entry
        assertTrue(h.batchIsSensitive(abi.encodeCall(multiSend.multiSend, (abi.encodePacked(good, hex"00")))));
        // an entry that is a delegatecall
        bytes memory delegate = abi.encodePacked(uint8(1), recipient, uint256(0), uint256(0));
        assertTrue(h.batchIsSensitive(abi.encodeCall(multiSend.multiSend, (delegate))));
        // an entry whose data length runs past the end
        bytes memory overrun = abi.encodePacked(uint8(0), recipient, uint256(0), uint256(100), hex"aabbccdd");
        assertTrue(h.batchIsSensitive(abi.encodeCall(multiSend.multiSend, (overrun))));
        // an approval hidden as the last entry
        bytes memory approve = abi.encodeCall(token.approve, (attacker, 1));
        assertTrue(
            h.batchIsSensitive(
                abi.encodeCall(multiSend.multiSend, (abi.encodePacked(good, _packed(address(token), 0, approve))))
            )
        );
    }

    function test_thresholdAttester_constructorAndMalleability() public {
        address[] memory set = new address[](2);
        set[0] = attesters[0];
        set[1] = attesters[1];

        vm.expectRevert(ThresholdAttester.InvalidSignerSet.selector);
        new ThresholdAttester(set, 0);
        vm.expectRevert(ThresholdAttester.InvalidSignerSet.selector);
        new ThresholdAttester(set, 3);

        set[1] = address(0);
        vm.expectRevert(ThresholdAttester.InvalidSignerSet.selector);
        new ThresholdAttester(set, 1);
        set[1] = attesters[0];
        vm.expectRevert(ThresholdAttester.InvalidSignerSet.selector);
        new ThresholdAttester(set, 1);

        assertEq(attester.signerCount(), 3);

        bytes32 digest = keccak256("digest");
        bytes memory s1 = _sig(attesterKeys[1], digest);
        // not a whole number of signatures
        assertFalse(attester.isValidAttestation(digest, abi.encodePacked(_sig(attesterKeys[0], digest), s1, hex"00")));
        // the malleable twin (n - s, flipped v) of a valid signature recovers the same signer and is refused
        (uint8 v, bytes32 r, bytes32 sLow) = vm.sign(attesterKeys[0], digest);
        bytes32 sHigh = bytes32(0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141 - uint256(sLow));
        assertEq(ecrecover(digest, v == 27 ? 28 : 27, r, sHigh), attesters[0]);
        assertFalse(
            attester.isValidAttestation(digest, abi.encodePacked(r, sHigh, v == 27 ? uint8(28) : uint8(27), s1))
        );
    }

    // ---------------------------------------------------------------------------------------------
    // Cost
    // ---------------------------------------------------------------------------------------------

    /// @dev Meaningful under `forge test --isolate`, where each call below is its own transaction.
    function test_gasOverhead_routineTransfers() public {
        Safe bare = _deploySafe(address(handler), 5);
        bytes memory transfer = abi.encodeCall(token.transfer, (recipient, 1000e6));
        // first use touches fresh storage on both sides; measure the steady state
        _exec(bare, recipient, 1 ether, "", Enum.Operation.Call);
        _exec(safe, recipient, 1 ether, "", Enum.Operation.Call);
        _exec(bare, address(token), 0, transfer, Enum.Operation.Call);
        _exec(safe, address(token), 0, transfer, Enum.Operation.Call);

        _exec(bare, recipient, 1 ether, "", Enum.Operation.Call);
        uint256 bareEth = vm.lastCallGas().gasTotalUsed;
        _exec(safe, recipient, 1 ether, "", Enum.Operation.Call);
        uint256 guardedEth = vm.lastCallGas().gasTotalUsed;
        _exec(bare, address(token), 0, transfer, Enum.Operation.Call);
        uint256 bareToken = vm.lastCallGas().gasTotalUsed;
        _exec(safe, address(token), 0, transfer, Enum.Operation.Call);
        uint256 guardedToken = vm.lastCallGas().gasTotalUsed;

        emit log_named_uint("ETH transfer, no guard", bareEth);
        emit log_named_uint("ETH transfer, guarded ", guardedEth);
        emit log_named_uint("token transfer, no guard", bareToken);
        emit log_named_uint("token transfer, guarded ", guardedToken);
    }

    // ---------------------------------------------------------------------------------------------
    // Helpers
    // ---------------------------------------------------------------------------------------------

    function _deploySafe(address fallbackHandler, uint256 salt) internal returns (Safe s) {
        bytes memory init = abi.encodeCall(
            Safe.setup, (owners, 2, address(0), "", fallbackHandler, address(0), 0, payable(address(0)))
        );
        s = Safe(payable(address(factory.createProxyWithNonce(address(singleton), init, salt))));
        vm.deal(address(s), 1000 ether);
        token.mint(address(s), 1_000_000e6);
    }

    function _installGuard(Safe s, bool forbidHandler) internal {
        _exec(s, address(guard), 0, _configureCall(forbidHandler, ETH_LIMIT, TOKEN_LIMIT), Enum.Operation.Call);
        _exec(s, address(s), 0, abi.encodeCall(s.setGuard, (address(guard))), Enum.Operation.Call);
    }

    function _policy(
        bool forbidHandler,
        uint128 ethLimit,
        uint128 tokenLimit
    )
        internal
        view
        returns (AegisSafeGuard.PolicyParams memory p, address[] memory assets, uint128[] memory limits)
    {
        p = AegisSafeGuard.PolicyParams({
            attester: address(attester),
            multiSend: address(multiSend),
            delay: DELAY,
            expeditedDelay: EXPEDITED,
            window: WINDOW,
            vetoQuorum: 1,
            forbidFallbackHandler: forbidHandler
        });
        assets = new address[](2);
        assets[0] = address(0);
        assets[1] = address(token);
        limits = new uint128[](2);
        limits[0] = ethLimit;
        limits[1] = tokenLimit;
    }

    function _configureCall(
        bool forbidHandler,
        uint128 ethLimit,
        uint128 tokenLimit
    )
        internal
        view
        returns (bytes memory)
    {
        (AegisSafeGuard.PolicyParams memory p, address[] memory assets, uint128[] memory limits) =
            _policy(forbidHandler, ethLimit, tokenLimit);
        return abi.encodeCall(guard.configure, (p, assets, limits));
    }

    function _schedule(address to, uint256 value, bytes memory data, Enum.Operation op) internal returns (bytes32) {
        AegisSafeGuard.Operation gop = AegisSafeGuard.Operation(uint8(op));
        _exec(safe, address(guard), 0, abi.encodeCall(guard.schedule, (to, value, data, gop)), Enum.Operation.Call);
        return guard.actionHash(address(safe), to, value, data, gop);
    }

    function _needsSchedule(
        address to,
        uint256 value,
        bytes memory data,
        Enum.Operation op
    )
        internal
        view
        returns (bytes memory)
    {
        return abi.encodeWithSelector(
            AegisSafeGuard.ActionRequiresSchedule.selector,
            guard.actionHash(address(safe), to, value, data, AegisSafeGuard.Operation(uint8(op)))
        );
    }

    // Safe's 10-argument calls overflow the legacy stack unless the transaction travels as one memory struct.
    struct Tx {
        address to;
        uint256 value;
        bytes data;
        Enum.Operation op;
    }

    function _exec(Safe s, address to, uint256 value, bytes memory data, Enum.Operation op) internal {
        _send(s, Tx(to, value, data, op), "", false);
    }

    function _execRevert(
        bytes memory err,
        Safe s,
        address to,
        uint256 value,
        bytes memory data,
        Enum.Operation op
    )
        internal
    {
        _send(s, Tx(to, value, data, op), err, true);
    }

    function _send(Safe s, Tx memory t, bytes memory err, bool expectRevert) internal {
        bytes memory sigs = _signOwners(_txHash(s, t));
        if (expectRevert) vm.expectRevert(err);
        bool ok = s.execTransaction(t.to, t.value, t.data, t.op, 0, 0, 0, address(0), payable(address(0)), sigs);
        if (!expectRevert) assertTrue(ok);
    }

    function _tryExec(Safe s, address to, uint256 value, bytes memory data, Enum.Operation op) internal returns (bool) {
        return _trySend(s, Tx(to, value, data, op));
    }

    /// @dev Like _send, but reports a revert instead of asserting on it.
    function _trySend(Safe s, Tx memory t) internal returns (bool) {
        bytes memory sigs = _signOwners(_txHash(s, t));
        try s.execTransaction(t.to, t.value, t.data, t.op, 0, 0, 0, address(0), payable(address(0)), sigs) returns (
            bool ok
        ) {
            return ok;
        } catch {
            return false;
        }
    }

    function _txHash(Safe s, Tx memory t) internal view returns (bytes32) {
        uint256 nonce = s.nonce();
        return s.getTransactionHash(t.to, t.value, t.data, t.op, 0, 0, 0, address(0), payable(address(0)), nonce);
    }

    /// @dev Two lowest-address owners, in the ascending order Safe requires.
    function _signOwners(bytes32 hash) internal view returns (bytes memory) {
        return abi.encodePacked(_sig(ownerKeys[0], hash), _sig(ownerKeys[1], hash));
    }

    function _attest(bytes32 digest, uint256 count) internal view returns (bytes memory proof) {
        for (uint256 i = 0; i < count; i++) {
            proof = abi.encodePacked(proof, _sig(attesterKeys[i], digest));
        }
    }

    function _sig(uint256 key, bytes32 hash) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, hash);
        return abi.encodePacked(r, s, v);
    }

    function _packed(address to, uint256 value, bytes memory data) internal pure returns (bytes memory) {
        return abi.encodePacked(uint8(0), to, value, data.length, data);
    }

    function _sortedKeys(
        string memory label,
        uint256 n
    )
        internal
        returns (address[] memory addrs, uint256[] memory keys)
    {
        addrs = new address[](n);
        keys = new uint256[](n);
        for (uint256 i = 0; i < n; i++) {
            (addrs[i], keys[i]) = makeAddrAndKey(string.concat(label, vm.toString(i)));
        }
        for (uint256 i = 0; i < n; i++) {
            for (uint256 j = i + 1; j < n; j++) {
                if (addrs[j] < addrs[i]) {
                    (addrs[i], addrs[j]) = (addrs[j], addrs[i]);
                    (keys[i], keys[j]) = (keys[j], keys[i]);
                }
            }
        }
    }
}
