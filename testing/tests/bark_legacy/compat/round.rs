use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use bitcoin::Amount;
use bitcoin_ext::BlockHeight;
use futures::future::join_all;
use log::{debug, info, trace};
use tokio_stream::StreamExt;

use ark::{VtxoPolicy, VtxoRequest};
use ark::rounds::RoundEvent;
use ark::tree::signed::HashlockVersion;
use ark::vtxo::policy::PubkeyVtxoPolicy;
use bark::persist::models::{StoredRoundState, Unlocked};
use bark::round::{RoundFlowKind, RoundParticipation};
use bark::subsystem::RoundMovement;
use bark::vtxo::{VtxoLockHolder, VtxoState};
use server::database::Db;
use server_log::{
	AttemptingRound, NeedNewRound, NoRoundPayments, ReceivedRoundPayments, RestartMissingVtxoSigs,
	RoundFinished, RoundParticipationRejected, RoundStarted, RoundUserVtxoNotAllowed,
};
use server_rpc::protos;

use ark_testing::{TestContext, btc, is_bark_version, require_bark_version, sat, secs, signed_sat};
use ark_testing::constants::{BOARD_CONFIRMATIONS, ROUND_CONFIRMATIONS};
use ark_testing::daemon::captaind::{self, ArkClient};
use ark_testing::util::{wait_timeout, FutureExt};

#[tokio::test]
async fn large_round() {
	require_bark_version!(> "0.5.0");

	let ctx = TestContext::new("bark/large_round").await;
	#[cfg(not(feature = "slow_test"))]
	const N: usize = 9;
	#[cfg(feature = "slow_test")]
	const N: usize = 74;

	info!("Running multiple_round_test with N set to {}", N);

	let srv = ctx.captaind("server").cfg(|cfg| {
		cfg.round_interval = Duration::from_secs(3600);
		cfg.round_sign_time = Duration::from_millis(1000 * N as u64);
	}).create().await;
	ctx.fund_captaind(&srv, btc(10)).await;

	let barks = join_all((0..N).map(|i| {
		let name = format!("bark{}", i);
		ctx.bark(name, &srv).funded(sat(90_000)).create()
	})).await;
	ctx.generate_blocks(1).await;

	// Fund and board all clients.
	for chunk in barks.chunks(20) {
		join_all(chunk.iter().map(|b| async {
			b.board(sat(80_000)).await;
		})).await;
	}
	ctx.generate_blocks(BOARD_CONFIRMATIONS).await;

	// The first sync after boarding registers the board and schedules its
	// refresh. Syncing up front leaves each refresh below only the round's
	// submission window to meet.
	for chunk in barks.chunks(20) {
		join_all(chunk.iter().map(|b| b.sync())).await;
	}

	let bark_refs = barks.iter().collect::<Vec<_>>();
	ctx.refresh_all(&srv, &bark_refs).await;
}

#[tokio::test]
async fn refresh_all() {
	require_bark_version!(> "0.5.0");

	let ctx = TestContext::new("bark/refresh_all").await;
	let srv = ctx.captaind("server").funded(btc(10)).create().await;
	let bark1 = ctx.bark("bark1", &srv).funded(sat(1_000_000)).create().await;
	let bark2 = ctx.bark("bark2", &srv).funded(sat(1_000_000)).create().await;

	bark1.board(sat(400_000)).await;
	bark2.board(sat(800_000)).await;
	ctx.generate_blocks(BOARD_CONFIRMATIONS).await;
	ctx.refresh_all(&srv, &[&bark1]).await;
	bark1.board_and_confirm_and_register(&ctx, sat(400_000)).await;

	// We want bark2 to have change (split in two on bark > 0.6.1), board
	// and oor vtxos
	let nb_change = if is_bark_version!(> "0.6.1") { 2 } else { 1 };
	let pk1 = bark1.address().await;
	let pk2 = bark2.address().await;
	bark2.send_oor(&pk1, sat(20_000)).await; // generates change
	bark1.send_oor(&pk2, sat(20_000)).await;
	bark2.board(sat(20_000)).await;
	ctx.generate_blocks(BOARD_CONFIRMATIONS).await;

	assert_eq!(2 + nb_change, bark2.vtxos().await.len());
	ctx.refresh_all(&srv, &[&bark2]).await;
	ctx.generate_blocks(ROUND_CONFIRMATIONS).await;
	assert_eq!(1, bark2.vtxos().await.len());
	assert_eq!(bark2.inround_balance().await, sat(0));
}

#[tokio::test]
async fn refresh_counterparty() {
	require_bark_version!(> "0.5.0");

	let ctx = TestContext::new("bark/refresh_counterparty").await;
	let srv = ctx.captaind("server").funded(btc(10)).create().await;
	let bark1 = ctx.bark("bark1", &srv).funded(sat(1_000_000)).create().await;
	let bark2 = ctx.bark("bark2", &srv).funded(sat(1_000_000)).create().await;

	bark2.board(sat(800_000)).await;

	// refresh vtxo
	bark1.board(sat(200_000)).await;
	ctx.generate_blocks(BOARD_CONFIRMATIONS).await;
	ctx.refresh_all(&srv, &[&bark1]).await;
	ctx.generate_blocks(ROUND_CONFIRMATIONS).await;

	// board vtxo
	bark1.board(sat(300_000)).await;
	ctx.generate_blocks(BOARD_CONFIRMATIONS).await;

	// oor vtxo
	bark2.send_oor(&bark1.address().await, sat(330_000)).await;

	let (arkoor_vtxo, others): (Vec<_>, Vec<_>) = bark1.vtxos().await
		.into_iter()
		.partition(|v| v.amount == sat(330_000));

	tokio::join!(
		srv.trigger_round(),
		bark1.refresh_counterparty(),
	);
	ctx.generate_blocks(ROUND_CONFIRMATIONS).await;

	let vtxos = bark1.vtxos().await;
	// there should still be 3 vtxos
	assert_eq!(3, vtxos.len(), "vtxos: {:?}", vtxos);
	// received oor vtxo should be refreshed
	assert!(!vtxos.iter().any(|v| v.id == arkoor_vtxo.first().unwrap().id));
	// others should remain untouched
	assert!(others.iter().all(|o| vtxos.iter().any(|v| v.id == o.id)));
	assert_eq!(bark2.inround_balance().await, sat(0));
}

#[tokio::test]
async fn second_round_attempt() {
	//! test that we can recover from an error in the round

	require_bark_version!(> "0.5.0");

	/// This proxy will drop the very first request to provide_vtxo_signatures.
	#[derive(Clone)]
	struct Proxy;

	#[async_trait::async_trait]
	impl captaind::proxy::ArkRpcProxy for Proxy {
		async fn provide_vtxo_signatures(
			&self, _upstream: &mut ArkClient, _req: protos::VtxoSignaturesRequest,
		) -> Result<protos::Empty, tonic::Status> {
			Ok(protos::Empty {})
		}
	}

	let ctx = TestContext::new("bark/second_round_attempt").await;
	let srv = ctx.captaind("server").cfg(|cfg| {
		cfg.round_interval = Duration::from_secs(3600);
	}).create().await;
	ctx.fund_captaind(&srv, btc(10)).await;

	let bark1 = ctx.bark("bark1".to_string(), &srv).funded(sat(1_000_000)).create().await;
	bark1.board_and_confirm_and_register(&ctx, sat(800_000)).await;

	let bark2 = ctx.bark("bark2".to_string(), &srv).create().await;
	let bark2_addr = bark2.address().await;

	// Send arkoor package to mailbox
	bark1.send_oor(bark2_addr, sat(200_000)).await;
	let bark2_vtxo = bark2.vtxos().await.get(0).expect("should have 1 vtxo").id;

	let proxy = srv.start_proxy_no_mailbox(Proxy).await;
	bark2.set_ark_url(&proxy.address).await;

	let mut log_not_allowed = srv.subscribe_log::<RoundUserVtxoNotAllowed>();

	ctx.generate_blocks(1).await;
	let (res1, _res2, ()) = tokio::join!(
		bark1.try_refresh_all_no_retry(),
		bark2.try_refresh_all_no_retry(),
		async {
			tokio::time::sleep(Duration::from_millis(500)).await;
			let _ = srv.wallet_status().await;
			let mut log_restart_missing_sigs = srv.subscribe_log::<RestartMissingVtxoSigs>();
			srv.trigger_round().await;
			log_restart_missing_sigs.recv().wait(Duration::from_secs(60)).await.unwrap();
		},
	);
	info!("Checking bark1 succeeded...");
	res1.expect("bark1 should have refreshed successfully");
	// check that bark2 was kicked with the correct log message
	assert_eq!(log_not_allowed.recv().ready().await.unwrap().vtxo, bark2_vtxo);

	// and that its vtxo can't stall the next round either
	let db = Db::connect(&srv.config().postgres).await.unwrap();
	let vtxo = db.read(async |t| t.get_user_vtxos_by_id(&[bark2_vtxo]).await).await.unwrap()
		.pop().unwrap();
	let tip = BlockHeight::new(ctx.bitcoind().get_block_count().await as u32);
	vtxo.check_not_banned(tip).expect_err("a vtxo that withheld its signatures must be banned");
}

/// A delegated participation that arrives while an attempt waits for
/// signatures joins the next attempt of the round. The server used to drop it
/// there, as its input wasn't part of the attempt before.
#[tokio::test]
async fn delegated_refresh_joins_a_later_round_attempt() {
	require_bark_version!(> "0.5.0");

	#[derive(Clone)]
	struct DropSignatures;

	#[async_trait::async_trait]
	impl captaind::proxy::ArkRpcProxy for DropSignatures {
		async fn provide_vtxo_signatures(
			&self, _upstream: &mut ArkClient, _req: protos::VtxoSignaturesRequest,
		) -> Result<protos::Empty, tonic::Status> {
			Ok(protos::Empty {})
		}
	}

	let ctx = TestContext::new("bark/delegated_refresh_joins_a_later_round_attempt").await;
	let srv = ctx.captaind("server").cfg(|cfg| {
		cfg.round_interval = Duration::from_secs(3600);
	}).create().await;
	ctx.fund_captaind(&srv, btc(10)).await;

	// bark1 signs, so the round goes on once bark2 withheld its signatures
	let bark1 = ctx.bark("bark1".to_string(), &srv).funded(sat(1_000_000)).create().await;
	bark1.board_and_confirm_and_register(&ctx, sat(800_000)).await;
	let bark3 = ctx.bark("bark3".to_string(), &srv).funded(sat(1_000_000)).create().await;
	bark3.board_and_confirm_and_register(&ctx, sat(500_000)).await;

	let bark2 = ctx.bark("bark2".to_string(), &srv).create().await;
	bark1.send_oor(bark2.address().await, sat(200_000)).await;
	assert_eq!(bark2.vtxos().await.len(), 1);
	let proxy = srv.start_proxy_no_mailbox(DropSignatures).await;
	bark2.set_ark_url(&proxy.address).await;

	let nb_bark1_inputs = bark1.vtxos().await.len();
	let mut log_received = srv.subscribe_log::<ReceivedRoundPayments>();
	let mut log_restart = srv.subscribe_log::<RestartMissingVtxoSigs>();
	let mut log_rejected = srv.subscribe_log::<RoundParticipationRejected>();
	let mut log_finished = srv.subscribe_log::<RoundFinished>();

	ctx.generate_blocks(1).await;
	let (res1, _res2, ()) = tokio::join!(
		bark1.try_refresh_all_no_retry(),
		bark2.try_refresh_all_no_retry(),
		async {
			tokio::time::sleep(Duration::from_millis(500)).await;
			let _ = srv.wallet_status().await;
			srv.trigger_round().await;
			// the first attempt has its participations and waits for signatures
			let received = log_received.recv().wait(wait_timeout()).await.unwrap();
			assert_eq!(received.attempt_seq, 0);
			bark3.refresh_all_delegated_no_sync().await;
			log_restart.recv().wait(Duration::from_secs(60)).await.unwrap();
		},
	);
	res1.expect("bark1 should have refreshed successfully");

	let finished = log_finished.recv().wait(wait_timeout()).await.unwrap();
	assert_eq!(finished.attempt_seq, 1);
	assert_eq!(finished.nb_input_vtxos, nb_bark1_inputs + 1,
		"the delegated participation should be in the second attempt",
	);
	assert!(log_rejected.try_recv().is_err(), "the delegated participation was dropped");
}

/// A round abandoned because nobody signed is followed by a new round right
/// away instead of after the round interval.
#[tokio::test]
async fn abandoned_round_starts_a_new_one() {
	require_bark_version!(> "0.5.0");

	#[derive(Clone)]
	struct DropSignatures;

	#[async_trait::async_trait]
	impl captaind::proxy::ArkRpcProxy for DropSignatures {
		async fn provide_vtxo_signatures(
			&self, _upstream: &mut ArkClient, _req: protos::VtxoSignaturesRequest,
		) -> Result<protos::Empty, tonic::Status> {
			Ok(protos::Empty {})
		}
	}

	let ctx = TestContext::new("bark/abandoned_round_starts_a_new_one").await;
	let srv = ctx.captaind("server").cfg(|cfg| {
		cfg.round_interval = Duration::from_secs(3600);
	}).create().await;
	ctx.fund_captaind(&srv, btc(10)).await;

	let bark = ctx.bark("bark".to_string(), &srv).funded(sat(1_000_000)).create().await;
	bark.board_and_confirm_and_register(&ctx, sat(800_000)).await;
	let proxy = srv.start_proxy_no_mailbox(DropSignatures).await;
	bark.set_ark_url(&proxy.address).await;

	let mut log_need_new_round = srv.subscribe_log::<NeedNewRound>();
	let mut log_round_started = srv.subscribe_log::<RoundStarted>();
	let (res, ()) = tokio::join!(
		bark.try_refresh_all_no_retry(),
		srv.trigger_round(),
	);
	res.expect_err("the round can't finish without the signatures");
	log_need_new_round.recv().wait(wait_timeout()).await.unwrap();

	// the triggered round, then the one replacing it
	log_round_started.recv().wait(wait_timeout()).await.unwrap();
	log_round_started.recv().wait(wait_timeout()).await
		.expect("a new round must start without waiting for the round interval");
}

#[tokio::test]
async fn bark_can_sign_up_to_round_during_signup_phase() {
	//! Test that a bark client can sign up to a round that has already started.
	//!
	//! This simulates a real-world scenario where a phone wakes up (e.g., from a
	//! push notification) after a round has already begun. The client should be
	//! able to join the ongoing round during the signup phase, even though it
	//! wasn't listening when the round started.

	require_bark_version!(> "0.5.0");

	let ctx = TestContext::new("bark/bark_can_sign_up_to_round_during_signup_phase").await;
	let srv = ctx.captaind("server").cfg(|cfg| {
		cfg.round_interval = Duration::from_secs(3600);
	}).create().await;
	ctx.fund_captaind(&srv, btc(10)).await;

	let bark = ctx.bark("bark", &srv).funded(sat(1_000_000)).create().await;
	bark.board_and_confirm_and_register(&ctx, sat(800_000)).await;

	// Subscribe to logs before triggering
	let mut log_round_finished = srv.subscribe_log::<RoundFinished>();
	let mut log_attempting_round = srv.subscribe_log::<AttemptingRound>();

	// Trigger the round BEFORE the bark starts refresh_all
	srv.trigger_round().await;

	// Wait for the round attempt to be broadcast. This ensures the round is actually started.
	log_attempting_round.recv().wait(Duration::from_secs(10)).await.unwrap();

	// Now bark tries to join the already-started round.
	// Use a timeout so the test fails instead of hanging if bark can't join.
	// Use no_retry to test the direct join-in-progress behavior.
	bark.refresh_all_no_retry().wait(Duration::from_secs(60)).await;

	// Verify the round finished successfully with our vtxo
	let finished = log_round_finished.recv().wait(Duration::from_secs(30)).await.unwrap();
	assert_eq!(finished.nb_input_vtxos, 1);
}

#[tokio::test]
async fn delegated_maintenance_refresh() {
	require_bark_version!(> "0.5.0");

	let ctx = TestContext::new("bark/delegated_maintenance_refresh").await;
	let srv = ctx.captaind("server").funded(btc(1)).create().await;
	let bark = ctx.bark("bark", &srv).funded(sat(1_000_000)).create().await;

	// Board funds and confirm
	bark.board_and_confirm_and_register(&ctx, sat(800_000)).await;

	// Let vtxo almost expire so it needs refresh
	ctx.generate_blocks(srv.config().vtxo_lifetime.to_u32()).await;

	// Delegated maintenance returns at once. The VTXO's scheduled refresh is
	// past its height, so maintenance leaves it to the server.
	bark.maintain_delegated().await;

	// Trigger a round so the server can complete the delegated refresh
	srv.trigger_round().await;

	// Sync until the refresh movement succeeds. A scheduled refresh gets its
	// movement only once the server runs it.
	let mut success = false;
	for i in 0..100 {
		// Sync the wallet
		bark.sync().await;

		// Check movement status
		let movements = bark.history().await;
		if let Some(movement) = movements.iter().find(|m| {
			m.subsystem.name == "bark.round" && m.subsystem.kind == "refresh"
		}) {
			info!("Movement status: {:?}", movement.status);
			if movement.status == bark_json::movements::MovementStatus::Successful {
				success = true;
				break;
			}
		}

		// Wait a bit and generate blocks to progress the round
		if i % 5 == 0 {
			ctx.generate_blocks(1).await;
		}
		tokio::time::sleep(Duration::from_millis(200)).await;
	}

	assert!(success, "refresh movement should complete successfully");

	// Verify that the vtxo was refreshed
	let vtxos = bark.vtxos().await;
	assert_eq!(vtxos.len(), 1, "should still have one vtxo after refresh");
	assert_eq!(vtxos[0].amount, sat(800_000));
}

#[tokio::test]
async fn delegated_refresh_from_legacy_hashlock_round() {
	//! Emulates the upgrade from the v0 to the v1 hashlock clauses.
	//!
	//! A delegated refresh is completed in a round conducted with the legacy
	//! v0 clauses, then the server restarts with the current clauses (the
	//! upgrade) and the client must still be able to finish the refresh.
	//! The tree encoding doesn't record the clause version, so the server
	//! has to detect the version of the stored tree to serve correctly
	//! reconstructed VTXOs (rebuilding with the wrong version yields cosign
	//! signatures that don't verify and wrong vtxo ids) and the client has
	//! to accept the still-locked v0 leaves.
	//!
	//! NB 0.6.0 clients only accept v1 leaves when finishing delegated
	//! rounds, so they can't complete this recovery.
	require_bark_version!(> "0.6.0");

	let ctx = TestContext::new("bark/delegated_refresh_from_legacy_hashlock_round").await;
	let srv = ctx.captaind("server")
		.cfg(|cfg| cfg.round_legacy_hashlock_clauses = true)
		.funded(btc(1))
		.create().await;
	let mut bark = ctx.bark("bark", &srv).funded(sat(1_000_000)).create().await;

	// Board funds and confirm
	bark.board_and_confirm_and_register(&ctx, sat(800_000)).await;

	// Let vtxo almost expire so it needs refresh
	ctx.generate_blocks(srv.config().vtxo_lifetime.to_u32()).await;

	// Register the delegated refresh, then let the server run the round
	// without us
	bark.maintain_delegated().await;
	let mut log_round_finished = srv.subscribe_log::<RoundFinished>();
	srv.trigger_round().await;
	log_round_finished.recv().wait(Duration::from_secs(30)).await.unwrap();

	// Make sure the round was actually conducted with the legacy clauses,
	// otherwise this test silently degrades into a regular refresh test
	let db = Db::connect(&srv.config().postgres).await.unwrap();
	let round = db.read(async |t| {
		let id = t.get_last_round_id().await?.expect("no round in db");
		Ok(t.get_round(id).await?.expect("round not in db"))
	}).await.unwrap();
	assert_eq!(round.signed_tree.detect_hashlock_version(), Ok(HashlockVersion::V0));

	// The upgrade: restart the server building rounds with the current clauses
	srv.stop().await.unwrap();
	srv.config_mut().round_legacy_hashlock_clauses = false;
	srv.start().await.unwrap();
	// the server listens on a new port after the restart
	bark.set_server_address(srv.ark_url()).await;

	// The refresh movement is still pending, we never synced
	let movements = bark.history().await;
	let movement_id = movements.iter().find(|m| {
		m.subsystem.name == "bark.round" &&
		m.subsystem.kind == "refresh" &&
		m.status == bark_json::movements::MovementStatus::Pending
	}).expect("should have pending refresh movement").id;

	// Sync until the delegated round progresses: the server serves the
	// v0 round vtxos and we complete the forfeit dance
	let mut success = false;
	for i in 0..100 {
		bark.sync().await;

		let movements = bark.history().await;
		if let Some(movement) = movements.iter().find(|m| m.id == movement_id) {
			if movement.status == bark_json::movements::MovementStatus::Successful {
				success = true;
				break;
			}
		}

		// Generate blocks to let the round funding tx confirm
		if i % 5 == 0 {
			ctx.generate_blocks(1).await;
		}
		tokio::time::sleep(Duration::from_millis(200)).await;
	}
	assert!(success, "refresh movement should complete successfully");

	// Verify that the vtxo was refreshed and the server registered the new
	// vtxo under the same id we hold
	let vtxos = bark.vtxos().await;
	assert_eq!(vtxos.len(), 1, "should still have one vtxo after refresh");
	assert_eq!(vtxos[0].amount, sat(800_000));
	let vtxo_id = vtxos[0].id.to_string();
	let server_knows = db.read(async |t| {
		let row = t.query_one(
			"SELECT COUNT(*) FROM vtxo WHERE vtxo_id = $1", &[&vtxo_id],
		).await?;
		Ok(row.get::<_, i64>(0))
	}).await.unwrap();
	assert_eq!(server_knows, 1, "server should know our refreshed vtxo {}", vtxo_id);
}

#[tokio::test]
async fn delegated_refresh_must_not_leave_server_trace_on_failure() {
	//! A delegated refresh and a lightning send race on the same VTXO, the refresh fails locally,
	//! but it had already submitted its participation to the server, so the
	//! server forfeits the VTXO in a round the wallet no longer tracks. The
	//! VTXO ends up spent in a round and unusable.
	//!
	//! The scenario: the refresh selects its input while it is still Spendable,
	//! then a concurrent lightning send (`start_lightning_send` ->
	//! `request_lightning_send_htlcs`) progresses far enough to *consume* that
	//! input into its HTLC vtxos (it locks the input and then
	//! `mark_vtxos_as_spent`). The refresh then tries to lock the input and
	//! fails because it is no longer lockable.
	//!
	//! The invariant `join_next_round_delegated` must uphold is atomicity with
	//! respect to *server* state: either it fully succeeds, or it fails leaving
	//! nothing on the server. The dangerous behavior is committing the
	//! participation server-side and only then failing the local lock: the
	//! server still has a delegated participation (with the user's attestation)
	//! and will forfeit the VTXO in the next round, with no local round state
	//! tracking it.
	//!
	//! We force the interleaving deterministically rather than relying on
	//! timing: a real concurrent lightning send hits exactly this window.
	//!
	//! We assert the atomicity contract: the refresh either succeeds (the round
	//! forfeits exactly our VTXO as a tracked refresh) or it fails with no
	//! server-side trace (the triggered round sits out with no payments).

	require_bark_version!(> "0.5.0");

	let ctx = TestContext::new("bark/delegated_refresh_must_not_leave_server_trace_on_failure").await;
	let srv = ctx.captaind("server").funded(btc(10)).create().await;
	let bark = ctx.bark("bark", &srv).funded(sat(1_000_000)).create().await;

	bark.board_and_confirm_and_register(&ctx, sat(800_000)).await;

	let wallet = bark.client().await;

	// The delegated refresh selects its input while it is still Spendable.
	let [vtxo] = wallet.spendable_vtxos().await.unwrap()
		.try_into().expect("should have exactly one spendable vtxo");
	let vtxo_id = vtxo.vtxo.id();

	let participation = wallet.build_refresh_participation(vec![vtxo_id]).await
		.unwrap().expect("should build participation");

	// A concurrent lightning send progresses past `Progress::Start`: it locks
	// the input and then consumes it into its HTLC vtxos. After this the input
	// is no longer lockable by the refresh.
	let ln_holder = VtxoLockHolder::Action { id: "ln-pay-test-action".to_string() };
	wallet.lock_vtxos(vec![vtxo_id], Some(ln_holder)).await
		.expect("lightning send lock should succeed on a Spendable vtxo");
	wallet.mark_vtxos_as_spent(vec![vtxo_id]).await
		.expect("lightning send should consume its input into its HTLC vtxos");

	// Subscribe before triggering so we catch whatever the next round does.
	let mut log_round_finished = srv.subscribe_log::<RoundFinished>();
	let mut log_no_payments = srv.subscribe_log::<NoRoundPayments>();

	let res = wallet.join_next_round_delegated(participation, Some(RoundMovement::Refresh)).await;

	// Trigger a round so any server-side participation gets executed.
	srv.trigger_round().await;

	match res {
		Ok(_) => {
			// The refresh committed: the round must forfeit exactly our VTXO,
			// fully tracked as a refresh.
			let finished = log_round_finished.recv().wait(secs(30)).await
				.expect("a successful delegated refresh should produce a round");
			assert_eq!(
				finished.nb_input_vtxos, 1,
				"a successful delegated refresh round should forfeit our vtxo",
			);
		},
		Err(err) => {
			info!("delegated refresh failed as expected: {:#}", err);
			// Atomicity: a failed refresh must leave NO participation on the
			// server. Otherwise the server forfeits the VTXO in a round the
			// wallet no longer tracks (the "spent in round, unusable" loss).
			// With no participation registered, the triggered round sits out.
			log_no_payments.recv().wait(secs(30)).await
				.expect("a failed delegated refresh must leave no server-side trace, \
					so the triggered round sits out with no payments");
		},
	}
}

#[tokio::test]
async fn delegated_round_duplicate_outputs_get_distinct_vtxos() {
	//! A delegated participation with two identical outputs (an equal split)
	//! must yield two distinct VTXOs.
	//!
	//! The server used to bind outputs to tree leaves by value, so identical
	//! outputs aliased to the same leaf: the wallet was served the same VTXO
	//! twice while it forfeited its full input, and the other leaf stranded
	//! until the server swept it after expiry.

	require_bark_version!(> "0.6.2");

	let ctx = TestContext::new("bark/delegated_round_duplicate_outputs_get_distinct_vtxos").await;
	let srv = ctx.captaind("server").funded(btc(10)).create().await;
	let bark = ctx.bark("bark", &srv).funded(sat(1_000_000)).create().await;

	bark.board_and_confirm_and_register(&ctx, sat(800_000)).await;

	{
		let wallet = bark.client().await;
		let [vtxo] = wallet.spendable_vtxos().await.unwrap()
			.try_into().expect("should have exactly one spendable vtxo");

		// Build a regular refresh participation, then split its single
		// output into two identical halves.
		let mut participation = wallet.build_refresh_participation(vec![vtxo.vtxo.id()]).await
			.unwrap().expect("should build participation");
		let [output] = participation.outputs.try_into()
			.expect("refresh participation should have exactly one output");
		let half = output.amount / 2;
		assert_eq!(half * 2, output.amount, "test needs an even output amount");
		let req = VtxoRequest { policy: output.policy, amount: half };
		participation.outputs = vec![req.clone(), req];

		wallet.join_next_round_delegated(participation, Some(RoundMovement::Refresh)).await
			.expect("delegated join should succeed");
	}

	// Let the server run the round without us.
	let mut log_round_finished = srv.subscribe_log::<RoundFinished>();
	srv.trigger_round().await;
	log_round_finished.recv().wait(secs(30)).await.unwrap();

	// Sync until the wallet finishes the forfeit dance and the refresh
	// movement completes. The VTXO's scheduled refresh has a pending
	// movement too, so take the latest one.
	let movements = bark.history().await;
	let movement_id = movements.iter().filter(|m| {
		m.subsystem.name == "bark.round" &&
		m.subsystem.kind == "refresh" &&
		m.status == bark_json::movements::MovementStatus::Pending
	}).max_by_key(|m| m.id).expect("should have pending refresh movement").id;

	let mut success = false;
	for i in 0..100 {
		bark.sync().await;

		let movements = bark.history().await;
		if let Some(movement) = movements.iter().find(|m| m.id == movement_id) {
			if movement.status == bark_json::movements::MovementStatus::Successful {
				success = true;
				break;
			}
		}

		// Generate blocks to let the round funding tx confirm
		if i % 5 == 0 {
			ctx.generate_blocks(1).await;
		}
		tokio::time::sleep(Duration::from_millis(200)).await;
	}
	assert!(success, "refresh movement should complete successfully");

	// Both outputs must have been delivered as distinct VTXOs.
	let vtxos = bark.vtxos().await;
	assert_eq!(vtxos.len(), 2, "should have two vtxos after the split: {:?}", vtxos);
	assert_ne!(vtxos[0].id, vtxos[1].id, "the split vtxos must be distinct");
	assert_eq!(vtxos[0].amount, vtxos[1].amount);
}

#[tokio::test]
async fn delegated_refresh_dropped_when_input_spent_before_round() {
	require_bark_version!(> "0.5.0");

	let ctx = TestContext::new("bark/delegated_refresh_dropped_when_input_spent_before_round").await;
	let srv = ctx.captaind("server").funded(btc(10)).create().await;
	let sender = ctx.bark("sender", &srv).funded(sat(1_000_000)).create().await;
	let receiver = ctx.bark("receiver", &srv).create().await;

	sender.board_and_confirm_and_register(&ctx, sat(800_000)).await;

	// Submit a delegated refresh: the participation now sits pending on the
	// server and (with the new behaviour) the input VTXO is left unlocked.
	sender.refresh_all_delegated_no_sync().await;

	// Without syncing, spend that same VTXO via an OOR send. The server marks the
	// input spent and must drop the pending delegated participation in the same
	// breath.
	sender.send_oor_nosync(receiver.address().await, sat(300_000)).await;

	// The OOR send was honoured: the receiver actually got paid.
	assert_eq!(receiver.spendable_balance().await, sat(300_000));

	// Trigger a round. With the participation dropped, the server has nothing to
	// forfeit and the round sits out with no payments — rather than forfeiting a
	// VTXO the sender already spent.
	let mut log_no_payments = srv.subscribe_log::<NoRoundPayments>();
	srv.trigger_round().await;
	log_no_payments.recv().wait(secs(30)).await
		.expect("round must sit out: the spent input's delegated participation should be dropped");
}

/// A banned input only delays a delegated refresh, its participation stays.
#[tokio::test]
async fn delegated_refresh_waits_out_a_ban() {
	require_bark_version!(> "0.5.0");

	let ctx = TestContext::new("bark/delegated_refresh_waits_out_a_ban").await;
	let srv = ctx.captaind("server").funded(btc(10)).create().await;
	let bark = ctx.bark("bark", &srv).funded(sat(1_000_000)).create().await;
	bark.board_and_confirm_and_register(&ctx, sat(800_000)).await;
	let vtxo = bark.vtxo_ids().await[0];

	bark.refresh_all_delegated_no_sync().await;
	srv.ban_vtxo(vtxo, 100).await;

	let mut log_no_payments = srv.subscribe_log::<NoRoundPayments>();
	srv.trigger_round().await;
	log_no_payments.recv().wait(wait_timeout()).await
		.expect("the round sits out while the input is banned");

	srv.unban_vtxo(vtxo).await;
	let mut log_round_finished = srv.subscribe_log::<RoundFinished>();
	srv.trigger_round().await;
	log_round_finished.recv().wait(wait_timeout()).await
		.expect("the participation is still there once the ban is lifted");
}

#[tokio::test]
async fn delegated_refresh_then_unsynced_spend_is_rejected() {
	require_bark_version!(> "0.5.0");

	let ctx = TestContext::new("bark/delegated_refresh_then_unsynced_spend_is_rejected").await;
	let srv = ctx.captaind("server").funded(btc(10)).create().await;
	let sender = ctx.bark("sender", &srv).funded(sat(1_000_000)).create().await;
	let receiver = ctx.bark("receiver", &srv).create().await;

	sender.board_and_confirm_and_register(&ctx, sat(800_000)).await;

	// Ask the server to refresh our VTXO on our behalf. In delegated mode the
	// participation (with our attestation) is submitted to the server and the
	// input VTXO is left unlocked locally.
	sender.refresh_all_delegated_no_sync().await;

	// The server completes the delegated refresh in a round, forfeiting the input.
	let mut log_round_finished = srv.subscribe_log::<RoundFinished>();
	srv.trigger_round().await;
	let finished = log_round_finished.recv().wait(secs(30)).await
		.expect("server should complete the delegated refresh in a round");
	assert!(finished.nb_input_vtxos >= 1, "the delegated refresh should forfeit our input VTXO");

	// The wallet never synced, so it still thinks the old VTXO is spendable.
	// Spending it must be rejected by the server.
	let res = sender.try_send_oor(receiver.address().await, sat(300_000), false).await;
	assert!(res.is_err(),
		"spending a VTXO the server already forfeited in a delegated refresh must fail, \
			but the send succeeded");
	info!("unsynced OOR send correctly rejected: {:#}", res.unwrap_err());
}

#[tokio::test]
async fn delegated_refresh_sync_cleans_up_after_input_spent_elsewhere() {
	require_bark_version!(> "0.5.0");

	let ctx = TestContext::new("bark/delegated_refresh_sync_cleans_up_after_input_spent_elsewhere").await;
	let srv = ctx.captaind("server").funded(btc(10)).create().await;
	let sender = ctx.bark("sender", &srv).funded(sat(1_000_000)).create().await;
	let receiver = ctx.bark("receiver", &srv).create().await;

	let [spent] = sender.board_and_confirm_and_register(&ctx, sat(800_000)).await
		.try_into().expect("one vtxo per board");

	// Request a delegated refresh: a participation sits pending on the server and
	// a pending delegated round state sits in the wallet; the input is unlocked.
	sender.refresh_all_delegated_no_sync().await;

	// Without syncing, spend that same input via an OOR send. The server drops
	// the pending participation and the wallet marks the input spent locally.
	sender.send_oor_nosync(receiver.address().await, sat(300_000)).await;
	assert_eq!(receiver.spendable_balance().await, sat(300_000));

	// Now the wallet syncs. The server reports the participation gone, so the
	// stale delegated round state must be cleaned up. The change gets its own
	// scheduled refresh, so filter on the spent input.
	sender.sync().await;

	let wallet = sender.client().await;
	let pending = wallet.pending_round_states().await.unwrap();
	let stale = pending.iter()
		.filter(|p| p.state().participation().inputs.iter().any(|v| v.id() == spent))
		.count();
	assert_eq!(
		stale, 0,
		"a delegated refresh whose input was spent elsewhere must be cleaned up on \
			sync, but {} round state(s) over it are still pending",
		stale,
	);
}

async fn print_pending_rounds(wallet: &bark::Wallet) -> Vec<StoredRoundState<Unlocked>> {
	let states = wallet.pending_round_states().await.unwrap();
	info!("Wallet has {} pending round states:", states.len());
	for state in &states {
		info!("  - {}", state.id());
	}
	states
}

#[tokio::test]
async fn stepwise_round() {
	//! this test tests that the bark rust api can be used to participate
	//! in rounds stepwise by manually feeding events into the wallet

	require_bark_version!(> "0.5.0");

	let ctx = TestContext::new("bark/stepwise_round").await;
	let srv = ctx.captaind("server").cfg(|cfg| {
		cfg.round_interval = Duration::from_secs(3600);
	}).create().await;
	ctx.fund_captaind(&srv, btc(1)).await;

	let bark = ctx.bark("bark", &srv).funded(sat(1_000_000)).create().await;
	bark.board_and_confirm_and_register(&ctx, sat(800_000)).await;

	// let vtxo almost expire
	ctx.generate_blocks(srv.config().vtxo_lifetime.to_u32() - BOARD_CONFIRMATIONS).await;

	let bark = bark.client().await; // explicitly override name to avoid cli usage

	// Maintenance leaves the VTXO to its due scheduled refresh, so take it
	// directly. The server takes the interactive sign-up first.
	let inputs = bark.spendable_vtxos().await.unwrap();
	assert_eq!(inputs.len(), 1);
	info!("refreshing {}", inputs[0].vtxo.id());

	// Listings are bare; hydrate to full for the round participation, which
	// still carries `Vec<Vtxo<Full>>` (server-side forfeit and registration
	// need the chain).
	let full_input = bark.get_full_vtxo(inputs[0].vtxo.id()).await.unwrap();
	let participation = RoundParticipation {
		inputs: vec![full_input],
		outputs: vec![VtxoRequest {
			policy: VtxoPolicy::Pubkey(PubkeyVtxoPolicy {
				user_pubkey: bark.derive_store_next_keypair().await.unwrap().0.public_key(),
			}),
			amount: inputs[0].vtxo.amount(),
		}],
		unblinded_mailbox_id: None,
		cosigner_strategy: ark::cosigner::CosignerStrategy::Unrestricted,
	};

	let state_id = bark.join_next_round(participation, Some(RoundMovement::Refresh)).await.unwrap().id();

	info!("Signed up for round, state_id={}", state_id);
	print_pending_rounds(&bark).await;
	// A participation awaiting its round holds no lock yet: the input, which
	// has reached its expiry, only needs a refresh and nothing is pending in
	// round; the requested outputs are what the round will produce.
	let balance = bark.balance().await.unwrap();
	assert_eq!(balance.pending_in_round, Amount::ZERO, "{balance:?}");
	assert_eq!(balance.needs_refresh, sat(800_000), "{balance:?}");
	assert_eq!(balance.spendable, Amount::ZERO, "{balance:?}");
	// The VTXO's scheduled refresh adds its output too.
	assert!(bark.pending_round_balance().await.unwrap() >= sat(800_000));

	let mut rpc = srv.get_public_rpc().await;
	let mut events = rpc.subscribe_rounds(protos::Empty{}).await.unwrap().into_inner();

	// Trigger a round manually so bark cannot be late for an automatic round
	srv.trigger_round().await;

	while let Some(item) = events.next().await {
		let event = RoundEvent::try_from(item.unwrap()).unwrap();
		info!("Received round event of type: {}", event.kind());

		bark.progress_pending_rounds(Some(&event)).await.unwrap();
		// test idempotency
		bark.progress_pending_rounds(Some(&event)).await.unwrap();

		let states = print_pending_rounds(&bark).await;
		if let Some(ours) = states.into_iter().find(|s| s.id() == state_id) {
			let mut ours = bark.lock_wait_round_state(ours.id()).await.unwrap().unwrap();
			if !ours.state().ongoing_participation() {
				info!("Round finished");
				break;
			} else {
				if let RoundEvent::Finished(_) = event {
					let status = ours.sync(&bark).await.unwrap();
					panic!("Our round state says ongoing participation but we just got round \
						finished event. status: {:?}", status,
					);
				}
			}
		} else {
			panic!("our round is gone");
		}

		trace!("waiting for next event...");
	}
	drop(events);

	// The round attempt locked the inputs; they stay pending in round until
	// the round confirms.
	let balance = bark.balance().await.unwrap();
	assert_eq!(balance.pending_in_round, sat(800_000), "{balance:?}");
	assert_eq!(balance.spendable, Amount::ZERO, "{balance:?}");

	info!("Starting to wait for confirmations");

	loop {
		ctx.generate_blocks(1).await;
		trace!("Syncing pending rounds");
		bark.sync_pending_rounds().await.unwrap();

		let states = print_pending_rounds(&bark).await;
		if let Some(ours) = states.into_iter().find(|s| s.id() == state_id) {
			let mut ours = bark.lock_wait_round_state(ours.id()).await.unwrap().unwrap();
			debug!("Result: {:#?}", ours.sync(&bark).await);
		} else {
			info!("Our state is gone!");
			break;
		}

		tokio::time::sleep(Duration::from_millis(500)).await;
	}

	let balance = bark.balance().await.unwrap();
	assert_eq!(balance.pending_in_round, Amount::ZERO, "{balance:?}");
	assert_eq!(balance.spendable, sat(800_000), "{balance:?}");

	//TODO(stevenroose) test new vtxo state and movement
}


#[tokio::test]
async fn interactive_round_redelegates_the_inputs_it_did_not_take() {
	//! An interactive registration leaves a pending delegated participation
	//! alone even when they share inputs: nothing locally decides which of
	//! the two a round will pick. The round settles it, taking the shared
	//! input, and the inputs it did not take are re-delegated.

	// Unlike the other round participation tests, this one drives its
	// refreshes through the CLI, so it exercises the bark binary under test
	// rather than the current bark-wallet crate. It needs a binary that
	// re-delegates a participation that lost inputs instead of failing it
	// wholesale.
	require_bark_version!(> "0.9.0");

	let ctx = TestContext::new("bark/interactive_round_redelegates_the_inputs_it_did_not_take").await;
	let srv = ctx.captaind("server").cfg(|cfg| {
		cfg.round_interval = Duration::from_secs(3600);
	}).funded(btc(10)).create().await;
	let bark = ctx.bark("bark", &srv).funded(sat(1_000_000)).create().await;

	let [a] = bark.board_and_confirm_and_register(&ctx, sat(200_000)).await
		.try_into().expect("one vtxo per board");
	let [b] = bark.board_and_confirm_and_register(&ctx, sat(200_000)).await
		.try_into().expect("one vtxo per board");
	let [c] = bark.board_and_confirm_and_register(&ctx, sat(200_000)).await
		.try_into().expect("one vtxo per board");

	// Delegate a refresh of A and B to the server.
	bark.run([
		"refresh", "--delegated", "--vtxo", &a.to_string(), "--vtxo", &b.to_string(),
	]).await;

	{
		// C keeps its own scheduled refresh. The request puts A and B in a
		// participation for the next round.
		let wallet = bark.client().await;
		let pending = wallet.pending_round_states().await.unwrap();
		let next_round = pending.iter()
			.filter(|p| p.state().flow_kind() == RoundFlowKind::DelegatedPending)
			.filter(|p| p.state().scheduled_height().is_none())
			.collect::<Vec<_>>();
		assert_eq!(next_round.len(), 1, "one delegated participation for the next round");
		let inputs = next_round[0].state().participation().inputs.iter()
			.map(|v| v.id()).collect::<HashSet<_>>();
		assert_eq!(inputs, HashSet::from([a, b]), "the delegated participation holds A and B");
	}

	// Refresh B and C interactively. B is shared with the delegated
	// participation, which must be left untouched until the round settles it.
	let (b_id, c_id) = (b.to_string(), c.to_string());
	tokio::join!(
		async {
			tokio::time::sleep(Duration::from_secs(2)).await;
			srv.trigger_round().await;
		},
		bark.run(["refresh", "--vtxo", &b_id, "--vtxo", &c_id]),
	);

	// The round took B and C. The sync that settles the round drops the
	// delegated participation and schedules A again.
	ctx.generate_blocks(ROUND_CONFIRMATIONS).await;
	bark.sync().await;

	// The round outputs get their own scheduled refreshes, so filter on the
	// three inputs.
	let wallet = bark.client().await;
	let pending = wallet.pending_round_states().await.unwrap();
	let holding = |id| pending.iter()
		.filter(|p| p.state().flow_kind() == RoundFlowKind::DelegatedPending)
		.filter(|p| p.state().participation().inputs.iter().any(|v| v.id() == id))
		.collect::<Vec<_>>();
	assert_eq!(holding(a).len(), 1,
		"exactly one delegated participation should hold A, got {:?}",
		pending.iter().map(|p| p.state().flow_kind()).collect::<Vec<_>>(),
	);
	assert!(holding(a)[0].state().scheduled_height().is_some(),
		"A is rescheduled rather than left for the next round");
	assert!(holding(b).is_empty() && holding(c).is_empty(),
		"B and C were taken by the round (A={}, B={}, C={})", a, b, c,
	);

	// B and C were consumed by the interactive round; A is still untouched.
	let spendable = wallet.spendable_vtxos().await.unwrap().into_iter()
		.map(|v| v.vtxo.id()).collect::<HashSet<_>>();
	assert!(spendable.contains(&a), "A must not have been touched by the round");
	assert!(!spendable.contains(&b), "B must have been refreshed interactively");
	assert!(!spendable.contains(&c), "C must have been refreshed interactively");
}


#[tokio::test]
async fn multiple_round_participations_dont_race() {
	require_bark_version!(> "0.5.0");

	let ctx = TestContext::new("bark/multiple_round_participations_dont_race").await;
	let srv = ctx.captaind("server").funded(btc(10)).create().await;
	let bark = ctx.bark("bark", &srv).funded(sat(1_000_000)).create().await;

	// Board some sats and wait for confirmation
	bark.board_and_confirm_and_register(&ctx, sat(800_000)).await;

	let wallet = bark.client().await;

	// Record the initial vtxo before refresh
	let [old_vtxo] = wallet.spendable_vtxos().await.unwrap()
		.try_into().expect("should have exactly one spendable vtxo");
	let old_vtxo_id = old_vtxo.vtxo.id();

	// Build participation and join the round once.
	let participation = wallet.build_refresh_participation(vec![old_vtxo_id]).await
		.unwrap().expect("should build participation");
	wallet.join_next_round(participation, Some(RoundMovement::Refresh)).await.unwrap();

	// Now fire 100 concurrent participate_ongoing_rounds together with a
	// round trigger. All 100 load the same stored round state and race on
	// processing the same round events, bypassing the vtxo lock.
	let ongoing_futs = (0..100).map(|_| wallet.participate_ongoing_rounds());

	let (_, results) = tokio::join!(
		srv.trigger_round(),
		join_all(ongoing_futs).wait_millis(20_000),
	);

	// Verify all participations completed without error
	for (i, r) in results.iter().enumerate() {
		r.as_ref().unwrap_or_else(|e| panic!("participation {} failed: {:#}", i, e));
	}

	// Confirm the round and sync the wallet
	ctx.generate_blocks(ROUND_CONFIRMATIONS).await;
	wallet.sync().await;

	// Verify old vtxo is spent
	let old_vtxo = wallet.get_vtxo_by_id(old_vtxo_id).await.unwrap();
	assert_eq!(old_vtxo.state, VtxoState::Spent, "old vtxo should be spent");

	// Verify a new vtxo was created and it is different from the old one
	let [new_vtxo] = wallet.spendable_vtxos().await.unwrap()
		.try_into().expect("should have exactly one spendable vtxo after refresh");
	assert_ne!(old_vtxo_id, new_vtxo.vtxo.id(), "old and new vtxo should not be the same");

	// Settle the pool before the offboard, else it can be funded from an
	// unconfirmed pool issuance tx.
	srv.wait_for_vtxopool(&ctx).await;

	// Offboard the new vtxo to prove it is spendable
	let address = ctx.bitcoind().get_new_address();
	wallet.offboard_all(address.clone()).await.unwrap();
	ctx.generate_blocks(1).await;

	let received = ctx.bitcoind().get_received_by_address(&address);
	assert!(received > Amount::ZERO, "should have received sats from offboard");
	info!("Offboarded successfully, received {} on-chain", received);
}

#[tokio::test]
async fn refresh_vtxos_and_participate_ongoing_rounds_dont_race() {
	require_bark_version!(> "0.5.0");

	let ctx = TestContext::new("bark/refresh_vtxos_and_participate_ongoing_rounds_dont_race").await;
	let srv = ctx.captaind("server").funded(btc(10)).create().await;
	let bark = ctx.bark("bark", &srv).funded(sat(1_000_000)).create().await;

	// Board some sats and wait for confirmation
	bark.board_and_confirm_and_register(&ctx, sat(800_000)).await;

	let wallet = bark.client().await;

	// Record the initial vtxo before refresh
	let [old_vtxo] = wallet.spendable_vtxos().await.unwrap()
		.try_into().expect("should have exactly one spendable vtxo");
	let old_vtxo_id = old_vtxo.vtxo.id();

	let refresh_fut = wallet.refresh_vtxos(vec![old_vtxo_id]);

	// Now fire 100 concurrent participate_ongoing_rounds together with a
	// round trigger. All 100 load the same stored round state and race on
	// processing the same round events, bypassing the vtxo lock.
	let ongoing_futs = (0..100).map(|_| wallet.participate_ongoing_rounds());

	let (_, _, results) = tokio::join!(
		srv.trigger_round(),
		refresh_fut,
		join_all(ongoing_futs).wait_millis(20_000),
	);

	// Verify all participations completed without error
	for (i, r) in results.iter().enumerate() {
		r.as_ref().unwrap_or_else(|e| panic!("participation {} failed: {:#}", i, e));
	}

	// Confirm the round and sync the wallet
	ctx.generate_blocks(ROUND_CONFIRMATIONS).await;
	wallet.sync().await;

	// Verify old vtxo is spent
	let old_vtxo = wallet.get_vtxo_by_id(old_vtxo_id).await.unwrap();
	assert_eq!(old_vtxo.state, VtxoState::Spent, "old vtxo should be spent");

	// Verify a new vtxo was created and it is different from the old one
	let [new_vtxo] = wallet.spendable_vtxos().await.unwrap()
		.try_into().expect("should have exactly one spendable vtxo after refresh");
	assert_ne!(old_vtxo_id, new_vtxo.vtxo.id(), "old and new vtxo should not be the same");

	// Settle the pool before the offboard, else it can be funded from an
	// unconfirmed pool issuance tx.
	srv.wait_for_vtxopool(&ctx).await;

	// Offboard the new vtxo to prove it is spendable
	let address = ctx.bitcoind().get_new_address();
	wallet.offboard_all(address.clone()).await.unwrap();
	ctx.generate_blocks(1).await;

	let received = ctx.bitcoind().get_received_by_address(&address);
	assert!(received > Amount::ZERO, "should have received sats from offboard");
	info!("Offboarded successfully, received {} on-chain", received);
}

/// Test that a user-initiated participate_ongoing_rounds and
/// progress_pending_rounds(None) don't race on the same round state
/// (participate_ongoing_rounds locks the round state).
#[tokio::test]
async fn participate_round_and_progress_pending_dont_race() {
	require_bark_version!(> "0.5.0");

	let ctx = TestContext::new("bark/participate_round_and_progress_pending_dont_race").await;
	let srv = ctx.captaind("server").funded(btc(10)).create().await;
	let bark = ctx.bark("bark", &srv).funded(sat(1_000_000)).create().await;

	// Board some sats and wait for confirmation
	bark.board_and_confirm_and_register(&ctx, sat(800_000)).await;

	let wallet = Arc::new(bark.client().await);

	// Record the initial vtxo before refresh
	let [old_vtxo] = wallet.spendable_vtxos().await.unwrap()
		.try_into().expect("should have exactly one spendable vtxo");
	let old_vtxo_id = old_vtxo.vtxo.id();

	// Build participation and join the round once.
	let participation = wallet.build_refresh_participation(vec![old_vtxo_id]).await
		.unwrap().expect("should build participation");
	wallet.join_next_round(participation, Some(RoundMovement::Refresh)).await.unwrap();

	// Race: one participate_ongoing_rounds (user-initiated path) against
	// many progress_pending_rounds(None) poll loops (daemon-style path).
	//
	// Either side may win the round state lock: participate_ongoing_rounds
	// acquires and holds the lock for the full round, while each progress
	// call briefly acquires the lock for one poll iteration.
	//
	// Progress tasks loop until the round state is fully removed from the
	// DB, ensuring the round completes regardless of who drives it.
	let mut progress_handles = Vec::new();
	for _ in 0..100 {
		let w = wallet.clone();
		progress_handles.push(tokio::spawn(async move {
			while w.pending_round_states().await?.iter()
				.any(|s| s.state().ongoing_participation())
			{
				w.progress_pending_rounds(None).await?;
				tokio::time::sleep(Duration::from_millis(100)).await;
			}
			Ok::<_, anyhow::Error>(())
		}));
	}

	let (ongoing_result, _, _) = tokio::join!(
		wallet.participate_ongoing_rounds(),
		srv.trigger_round(),
		join_all(progress_handles),
	);
	ongoing_result.expect("participate_ongoing_rounds should succeed");

	// Confirm the round and sync the wallet
	ctx.generate_blocks(ROUND_CONFIRMATIONS).await;
	wallet.sync().await;

	// Verify old vtxo is spent
	let old_vtxo = wallet.get_vtxo_by_id(old_vtxo_id).await.unwrap();
	assert_eq!(old_vtxo.state, VtxoState::Spent, "old vtxo should be spent");

	// Verify a new vtxo was created and it is different from the old one
	let [new_vtxo] = wallet.spendable_vtxos().await.unwrap()
		.try_into().expect("should have exactly one spendable vtxo after refresh");
	assert_ne!(old_vtxo_id, new_vtxo.vtxo.id(), "old and new vtxo should not be the same");

	// Settle the pool before the offboard, else it can be funded from an
	// unconfirmed pool issuance tx.
	srv.wait_for_vtxopool(&ctx).await;

	// Offboard the new vtxo to prove it is spendable
	let address = ctx.bitcoind().get_new_address();
	wallet.offboard_all(address.clone()).await.unwrap();
	ctx.generate_blocks(1).await;

	let received = ctx.bitcoind().get_received_by_address(&address);
	assert!(received > Amount::ZERO, "should have received sats from offboard");
	info!("Offboarded successfully, received {} on-chain", received);
}

/// Test that a user-initiated participate_ongoing_rounds and daemon-style
/// event stream consumers (subscribe + progress on each event) don't race
/// on the same round state (participate_ongoing_rounds locks the round state).
#[tokio::test]
async fn participate_round_and_event_stream_processing_dont_race() {
	require_bark_version!(> "0.5.0");

	let ctx = TestContext::new("bark/participate_round_and_event_stream_processing_dont_race").await;
	let srv = ctx.captaind("server").funded(btc(10)).create().await;
	let bark = ctx.bark("bark", &srv).funded(sat(1_000_000)).create().await;

	// Board some sats and wait for confirmation
	bark.board_and_confirm_and_register(&ctx, sat(800_000)).await;

	let wallet = Arc::new(bark.client().await);

	// Record the initial vtxo before refresh
	let [old_vtxo] = wallet.spendable_vtxos().await.unwrap()
		.try_into().expect("should have exactly one spendable vtxo");
	let old_vtxo_id = old_vtxo.vtxo.id();

	// Build participation and join the round once.
	let participation = wallet.build_refresh_participation(vec![old_vtxo_id]).await
		.unwrap().expect("should build participation");
	wallet.join_next_round(participation, Some(RoundMovement::Refresh)).await.unwrap();

	// Spawn 100 daemon-style event stream consumers: each subscribes to the
	// round event stream and calls progress_pending_rounds on every received
	// event, exactly like inner_process_pending_rounds in daemon.rs.
	let mut daemon_handles = Vec::new();
	for _ in 0..100 {
		let w = wallet.clone();
		daemon_handles.push(tokio::spawn(async move {
			let mut events = w.subscribe_round_events().await?;
			while let Some(event) = events.next().await {
				let event = event?;
				w.progress_pending_rounds(Some(&event)).await?;
			}
			Ok::<_, anyhow::Error>(())
		}));
	}

	// Also run one user-initiated participate_ongoing_rounds racing with
	// all the daemon consumers.
	let (ongoing_result, _) = tokio::join!(
		wallet.participate_ongoing_rounds(),
		srv.trigger_round(),
	);

	ongoing_result.expect("participate_ongoing_rounds should succeed");

	// Confirm the round and sync the wallet
	ctx.generate_blocks(ROUND_CONFIRMATIONS).await;
	wallet.sync().await;

	// Verify old vtxo is spent
	let old_vtxo = wallet.get_vtxo_by_id(old_vtxo_id).await.unwrap();
	assert_eq!(old_vtxo.state, VtxoState::Spent, "old vtxo should be spent");

	// Verify a new vtxo was created and it is different from the old one
	let [new_vtxo] = wallet.spendable_vtxos().await.unwrap()
		.try_into().expect("should have exactly one spendable vtxo after refresh");
	assert_ne!(old_vtxo_id, new_vtxo.vtxo.id(), "old and new vtxo should not be the same");

	// Settle the pool before the offboard, else it can be funded from an
	// unconfirmed pool issuance tx.
	srv.wait_for_vtxopool(&ctx).await;

	// Offboard the new vtxo to prove it is spendable
	let address = ctx.bitcoind().get_new_address();
	wallet.offboard_all(address.clone()).await.unwrap();
	ctx.generate_blocks(1).await;

	let received = ctx.bitcoind().get_received_by_address(&address);
	assert!(received > Amount::ZERO, "should have received sats from offboard");
	info!("Offboarded successfully, received {} on-chain", received);

	for h in daemon_handles {
		h.abort();
	}
}

#[tokio::test]
async fn refresh_consolidates_vtxos() {
	require_bark_version!(> "0.5.0");

	let ctx = TestContext::new("bark/refresh_consolidates_vtxos").await;

	let srv = ctx.captaind("server").funded(btc(10)).create().await;
	let bark1 = ctx.bark("bark1".to_string(), &srv).funded(sat(1_000_000)).create().await;

	bark1.board(sat(100_000)).await;
	ctx.generate_blocks(1).await;
	bark1.board(sat(200_000)).await;
	ctx.generate_blocks(1).await;
	bark1.board(sat(300_000)).await;
	ctx.generate_blocks(BOARD_CONFIRMATIONS).await;

	ctx.refresh_all(&srv, &[&bark1]).await;
	ctx.generate_blocks(ROUND_CONFIRMATIONS).await;

	// The round output's scheduled refresh has its own movement, so find the
	// one that consolidated.
	let movements = bark1.history().await;
	let refresh_mvt = movements.iter()
		.find(|m| m.subsystem.kind == "refresh" && m.input_vtxos.len() == 3
			&& m.status == bark_json::movements::MovementStatus::Successful)
		.expect("a successful refresh movement over the three boards");
	assert_eq!(refresh_mvt.output_vtxos.len(), 1);
	assert_eq!(refresh_mvt.effective_balance, signed_sat(0));
	assert_eq!(refresh_mvt.offchain_fee, Amount::ZERO);
}
