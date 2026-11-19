//! The delegated refreshes the wallet schedules for every spendable VTXO
//! (see `bark::refresh`).
//!
//! With the harness config, a VTXO that expires at `E` is scheduled at
//! `E - 12`, must be refreshed from `E - 23`, and its scheduled
//! participation is left alone from `E - 14`.

use std::time::Duration;

use bark::movement::MovementStatus;
use bark::persist::models::{StoredRoundState, Unlocked};
use bark::round::RoundFlowKind;
use bark::vtxo::VtxoLockHolder;
use bitcoin_ext::{BlockDelta, BlockHeight};
use server_log::RoundFinished;

use ark_testing::{btc, sat, TestContext};
use ark_testing::constants::ROUND_CONFIRMATIONS;
use ark_testing::util::{FutureExt, poll_interval};

/// The blocks before expiry at which a refresh is scheduled, with the
/// harness config (threshold minus margin).
const SCHEDULE_BEFORE_EXPIRY: BlockDelta = BlockDelta::new(12);

/// The pending delegated participations, scheduled or not.
async fn scheduled_refreshes(wallet: &bark::Wallet) -> Vec<StoredRoundState<Unlocked>> {
	wallet.pending_round_states().await.expect("round states").into_iter()
		.filter(|s| s.state().flow_kind() == RoundFlowKind::DelegatedPending)
		.collect()
}

/// The one element of `states`.
fn only(states: Vec<StoredRoundState<Unlocked>>, what: &str) -> StoredRoundState<Unlocked> {
	assert_eq!(states.len(), 1, "{what}: expected one state, got {}", states.len());
	states.into_iter().next().unwrap()
}

/// Mine up to `height` and let the server see it.
async fn mine_to(ctx: &TestContext, srv: &ark_testing::daemon::captaind::Captaind, height: BlockHeight) {
	let tip = ctx.bitcoind().get_block_count().await as u32;
	assert!(height.to_u32() >= tip, "already past {height} at tip {tip}");
	ctx.generate_blocks(height.to_u32() - tip).await;
	srv.wait_for_sync_height(height).await;
}

/// Sync until the wallet's only spendable VTXO is another one than `old`.
async fn sync_until_replaced(ctx: &TestContext, wallet: &bark::Wallet, old: ark::VtxoId) -> bark::WalletVtxo {
	for _ in 0..60 {
		wallet.chain().invalidate_caches().await;
		wallet.sync().await;
		let vtxos = wallet.spendable_vtxos().await.expect("list vtxos");
		if let [vtxo] = vtxos.as_slice() && vtxo.id() != old {
			return vtxo.clone();
		}
		ctx.generate_blocks(1).await;
		tokio::time::sleep(poll_interval()).await;
	}
	panic!("vtxo {old} was not replaced");
}

/// A new VTXO gets a delegated refresh scheduled before its expiry. The
/// server runs it at that height without the wallet, and the replacement is
/// scheduled in turn.
#[tokio::test]
async fn a_received_vtxo_is_refreshed_without_the_wallet() {
	let ctx = TestContext::new("bark_sdk/a_received_vtxo_is_refreshed_without_the_wallet").await;
	let srv = ctx.captaind("server").cfg(|cfg| {
		cfg.round_interval = Duration::from_secs(3600);
	}).funded(btc(10)).create().await;
	let wallet = ctx.bark_sdk("bark", &srv)
		.cfg(|c| c.daemon_manual_sync = true)
		.boarded(sat(300_000))
		.create().await;

	let [vtxo] = wallet.spendable_vtxos().await.expect("list vtxos")
		.try_into().expect("one boarded vtxo");
	let height = vtxo.expiry_height().saturating_sub(SCHEDULE_BEFORE_EXPIRY);
	let scheduled = only(scheduled_refreshes(&wallet).await, "the boarded vtxo has one scheduled refresh");
	assert_eq!(scheduled.state().scheduled_height(), Some(height),
		"scheduled {SCHEDULE_BEFORE_EXPIRY} blocks before the expiry");
	let inputs = scheduled.state().participation().inputs.iter().map(|v| v.id()).collect::<Vec<_>>();
	assert_eq!(inputs, vec![vtxo.id()]);
	let movement = wallet.history().await.expect("history").into_iter()
		.find(|m| m.subsystem.kind == "refresh")
		.expect("the scheduled refresh has a movement");
	assert_eq!(movement.status, MovementStatus::Pending);

	// The server runs it at the scheduled height, without the wallet.
	mine_to(&ctx, &srv, height).await;
	let mut log_finished = srv.subscribe_log::<RoundFinished>();
	srv.trigger_round().await;
	let finished = log_finished.recv().wait(Duration::from_secs(60)).await
		.expect("the round at the scheduled height must run the refresh");
	assert_eq!(finished.nb_input_vtxos, 1);

	ctx.generate_blocks(ROUND_CONFIRMATIONS).await;
	let replacement = sync_until_replaced(&ctx, &wallet, vtxo.id()).await;
	assert!(replacement.expiry_height() > vtxo.expiry_height(), "a fresh expiry");
	let movement = wallet.history().await.expect("history").into_iter()
		.find(|m| m.id == movement.id).expect("the refresh movement");
	assert_eq!(movement.status, MovementStatus::Successful);

	let scheduled = only(scheduled_refreshes(&wallet).await, "the replacement has one scheduled refresh");
	assert_eq!(
		scheduled.state().scheduled_height(),
		Some(replacement.expiry_height().saturating_sub(SCHEDULE_BEFORE_EXPIRY)),
	);
	let inputs = scheduled.state().participation().inputs.iter().map(|v| v.id()).collect::<Vec<_>>();
	assert_eq!(inputs, vec![replacement.id()]);
}

/// Spending an input of a scheduled refresh drops that participation, with
/// its movement canceled, and the next sync schedules the other inputs
/// again.
#[tokio::test]
async fn spending_an_input_reschedules_the_rest() {
	let ctx = TestContext::new("bark_sdk/spending_an_input_reschedules_the_rest").await;
	let srv = ctx.captaind("server").cfg(|cfg| {
		cfg.round_interval = Duration::from_secs(3600);
	}).funded(btc(10)).create().await;
	let wallet = ctx.bark_sdk("bark", &srv)
		.cfg(|c| {
			c.daemon_manual_sync = true;
			// The boards confirm a few blocks apart; keep them in one participation.
			c.vtxo_refresh_participation_delta = BlockDelta::new(100);
		})
		.boarded(sat(400_000))
		.boarded(sat(300_000))
		.create().await;

	let vtxos = wallet.spendable_vtxos().await.expect("list vtxos");
	let a = vtxos.iter().find(|v| v.amount() == sat(400_000)).unwrap().id();
	let b = vtxos.iter().find(|v| v.amount() == sat(300_000)).unwrap().id();
	let scheduled = only(scheduled_refreshes(&wallet).await, "both vtxos share one scheduled refresh");
	let mut inputs = scheduled.state().participation().inputs.iter().map(|v| v.id()).collect::<Vec<_>>();
	inputs.sort();
	let mut both = vec![a, b];
	both.sort();
	assert_eq!(inputs, both);
	let first_id = scheduled.id();

	// Spend one input like every spend path does: lock, mark spent, sync.
	let holder = VtxoLockHolder::Action { id: "other-op-test-action".to_string() };
	wallet.lock_vtxos(vec![a], Some(holder)).await.unwrap();
	wallet.mark_vtxos_as_spent(vec![a]).await.unwrap();
	wallet.sync().await;

	let scheduled = only(scheduled_refreshes(&wallet).await, "the remaining vtxo has one scheduled refresh");
	assert_ne!(scheduled.id(), first_id, "a fresh submission");
	let inputs = scheduled.state().participation().inputs.iter().map(|v| v.id()).collect::<Vec<_>>();
	assert_eq!(inputs, vec![b]);
	let movements = wallet.history().await.expect("history");
	let dropped = movements.iter()
		.find(|m| m.subsystem.kind == "refresh" && m.input_vtxos.len() == 2)
		.expect("the movement of the first submission");
	assert_eq!(dropped.status, MovementStatus::Canceled, "dropped, not failed");
	assert!(movements.iter().any(|m| m.status == MovementStatus::Pending
		&& m.input_vtxos == vec![b]), "the new submission has a pending movement");
}

/// A manual refresh takes along the VTXOs that should be refreshed.
#[tokio::test]
async fn a_manual_refresh_takes_the_due_vtxos_along() {
	let ctx = TestContext::new("bark_sdk/a_manual_refresh_takes_the_due_vtxos_along").await;
	let srv = ctx.captaind("server").cfg(|cfg| {
		cfg.round_interval = Duration::from_secs(3600);
	}).funded(btc(10)).create().await;
	let wallet = ctx.bark_sdk("bark", &srv)
		.cfg(|c| c.daemon_manual_sync = true)
		.funded(sat(1_000_000))
		.boarded(sat(300_000))
		.create().await;
	let [old] = wallet.spendable_vtxos().await.expect("list vtxos")
		.try_into().expect("one boarded vtxo");

	// Age it into the should-refresh window (threshold + 28 blocks before
	// expiry), not the must-refresh one.
	let should_from = old.expiry_height().saturating_sub(BlockDelta::new(24 + 28));
	mine_to(&ctx, &srv, should_from + BlockDelta::new(1)).await;
	wallet.chain().invalidate_caches().await;
	wallet.sync().await;
	assert!(wallet.get_vtxos_to_refresh().await.expect("due vtxos").is_empty(),
		"nothing must be refreshed yet");
	let fresh = wallet.board_amount(sat(200_000)).await.expect("board").vtxos;
	ctx.generate_blocks(ark_testing::constants::BOARD_CONFIRMATIONS).await;
	wallet.chain().invalidate_caches().await;
	wallet.sync().await;

	// Refreshing the fresh VTXO takes the old one along.
	let mut log_finished = srv.subscribe_log::<RoundFinished>();
	let (res, _) = tokio::join!(
		wallet.refresh_vtxos(fresh.clone()),
		async {
			tokio::time::sleep(Duration::from_secs(2)).await;
			srv.trigger_round().await;
		},
	);
	res.expect("refresh").expect("a round was joined");
	let finished = log_finished.recv().wait(Duration::from_secs(60)).await
		.expect("the round must finish");
	assert_eq!(finished.nb_input_vtxos, 2, "both vtxos are refreshed in the one round");
}

/// An online wallet refreshes a VTXO itself once it must, and leaves it to
/// the server close to the scheduled height.
#[tokio::test]
async fn maintenance_self_signs_before_the_schedule_and_then_leaves_it_to_the_server() {
	let ctx = TestContext::new("bark_sdk/maintenance_self_signs_before_the_schedule_and_then_leaves_it_to_the_server").await;
	let srv = ctx.captaind("server").cfg(|cfg| {
		cfg.round_interval = Duration::from_secs(3600);
	}).funded(btc(10)).create().await;
	let wallet = ctx.bark_sdk("bark", &srv)
		.cfg(|c| c.daemon_manual_sync = true)
		.boarded(sat(300_000))
		.create().await;
	let [old] = wallet.spendable_vtxos().await.expect("list vtxos")
		.try_into().expect("one boarded vtxo");

	// Inside the must-refresh window, with the scheduled height not close.
	mine_to(&ctx, &srv, old.expiry_height().saturating_sub(BlockDelta::new(20))).await;
	wallet.chain().invalidate_caches().await;
	let due = wallet.get_vtxos_to_refresh().await.expect("due vtxos");
	assert_eq!(due.iter().map(|v| v.id()).collect::<Vec<_>>(), vec![old.id()]);

	let mut log_finished = srv.subscribe_log::<RoundFinished>();
	let (res, _) = tokio::join!(
		wallet.maintenance_refresh(),
		async {
			tokio::time::sleep(Duration::from_secs(2)).await;
			srv.trigger_round().await;
		},
	);
	let status = res.expect("maintenance refresh").expect("a round was joined");
	assert!(status.is_success(), "{status:?}");
	let finished = log_finished.recv().wait(Duration::from_secs(60)).await
		.expect("the round must finish");
	assert_eq!(finished.nb_input_vtxos, 1);

	ctx.generate_blocks(ROUND_CONFIRMATIONS).await;
	let replacement = sync_until_replaced(&ctx, &wallet, old.id()).await;
	let scheduled = only(scheduled_refreshes(&wallet).await, "only the replacement is scheduled");
	let inputs = scheduled.state().participation().inputs.iter().map(|v| v.id()).collect::<Vec<_>>();
	assert_eq!(inputs, vec![replacement.id()], "the old scheduled refresh is gone");

	// Close to the scheduled height, maintenance leaves the VTXO to the server.
	mine_to(&ctx, &srv, replacement.expiry_height().saturating_sub(BlockDelta::new(13))).await;
	wallet.chain().invalidate_caches().await;
	assert!(wallet.get_vtxos_to_refresh().await.expect("due vtxos").is_empty(),
		"a vtxo whose scheduled refresh is about to run is not refreshed again");
	let res = wallet.maintenance_refresh().await.expect("maintenance refresh");
	assert!(res.is_none(), "nothing to do: {res:?}");

	mine_to(&ctx, &srv, replacement.expiry_height().saturating_sub(SCHEDULE_BEFORE_EXPIRY)).await;
	let mut log_finished = srv.subscribe_log::<RoundFinished>();
	srv.trigger_round().await;
	let finished = log_finished.recv().wait(Duration::from_secs(60)).await
		.expect("the server runs the scheduled refresh");
	assert_eq!(finished.nb_input_vtxos, 1);
}

/// A scheduled request moves a refresh earlier, never later.
#[tokio::test]
async fn a_scheduled_request_only_moves_a_refresh_earlier() {
	let ctx = TestContext::new("bark_sdk/a_scheduled_request_only_moves_a_refresh_earlier").await;
	let srv = ctx.captaind("server").cfg(|cfg| {
		cfg.round_interval = Duration::from_secs(3600);
	}).funded(btc(10)).create().await;
	let wallet = ctx.bark_sdk("bark", &srv)
		.cfg(|c| c.daemon_manual_sync = true)
		.boarded(sat(300_000))
		.create().await;
	let [vtxo] = wallet.spendable_vtxos().await.expect("list vtxos")
		.try_into().expect("one boarded vtxo");
	let auto = vtxo.expiry_height().saturating_sub(SCHEDULE_BEFORE_EXPIRY);
	let scheduled = only(scheduled_refreshes(&wallet).await, "one scheduled");
	let first_id = scheduled.id();

	let later = wallet.refresh_vtxos_scheduled(vec![vtxo.id()], auto + BlockDelta::new(5)).await
		.expect("request").expect("a state holds the vtxo");
	assert_eq!(later.id(), first_id, "the earlier schedule stands");
	assert_eq!(later.state().scheduled_height(), Some(auto));
	assert_eq!(scheduled_refreshes(&wallet).await.len(), 1);

	let earlier_height = auto.saturating_sub(BlockDelta::new(5));
	let earlier = wallet.refresh_vtxos_scheduled(vec![vtxo.id()], earlier_height).await
		.expect("request").expect("a state holds the vtxo");
	assert_ne!(earlier.id(), first_id, "a fresh submission");
	assert_eq!(earlier.state().scheduled_height(), Some(earlier_height));
	let remaining = only(scheduled_refreshes(&wallet).await, "the old one is gone");
	assert_eq!(remaining.id(), earlier.id());
	let movements = wallet.history().await.expect("history");
	let refreshes = movements.iter().filter(|m| m.subsystem.kind == "refresh").collect::<Vec<_>>();
	assert_eq!(refreshes.len(), 2, "one movement per submission: {refreshes:?}");
	assert!(refreshes.iter().any(|m| m.status == MovementStatus::Canceled),
		"the replaced submission is canceled");
	assert!(refreshes.iter().any(|m| m.status == MovementStatus::Pending),
		"the new submission is pending");
}

