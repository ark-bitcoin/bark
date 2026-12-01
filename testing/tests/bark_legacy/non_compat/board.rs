use bitcoin::Amount;

use ark_testing::{btc, sat, TestContext};
use ark_testing::constants::BOARD_CONFIRMATIONS;
use ark_testing::util::ToAltString;

#[tokio::test]
async fn bark_board_refused_over_max_board_amount() {
	let ctx = TestContext::new("bark/bark_board_refused_over_max_board_amount").await;
	let srv = ctx.captaind("server").cfg(|cfg| {
		cfg.max_board_amount = Some(sat(500_000));
	}).create().await;
	let bark1 = ctx.bark("bark1", &srv).funded(sat(1_500_000)).create().await;

	// at the limit is allowed
	bark1.board_and_confirm_and_register(&ctx, sat(500_000)).await;

	// exceeds limit, should fail
	//
	// NB a wallet can't board again after a refused board: the cosign is
	// requested before the funding tx is broadcast, so the refusal leaves that
	// tx in bark's wallet unbroadcast, and a later board would spend its change
	// and be refused for an input tx the server doesn't know. So this comes
	// after the board above, and the disabled case below uses a fresh wallet.
	let err = bark1.try_board(sat(600_000)).await.unwrap_err().to_alt_string();
	assert!(err.contains("is above the maximum 0.00500000 BTC"), "err: {err}");

	// zero disables boards entirely
	srv.stop().await.unwrap();
	srv.config_mut().max_board_amount = Some(Amount::ZERO);
	srv.start().await.unwrap();

	let bark2 = ctx.bark("bark2", &srv).funded(sat(500_000)).create().await;
	let err = bark2.try_board(sat(100_000)).await.unwrap_err().to_alt_string();
	assert!(err.contains("boards are disabled"), "err: {err}");
}

/// A board whose funding output is spent before the server trusts it stays
/// locked.
#[tokio::test]
async fn bark_keeps_board_locked_when_funding_spent_before_trust() {
	let ctx = TestContext::new("bark/bark_keeps_board_locked_when_funding_spent_before_trust").await;
	let srv = ctx.captaind("server").funded(btc(1)).create().await;
	let bark = ctx.bark("bark1", &srv).funded(sat(200_000)).create().await;

	let board = bark.board(sat(90_000)).await;
	let vtxo_id = board.vtxos[0];

	// The exit tx spends the funding output. It needs a confirmed funding tx
	// to enter the mempool.
	ctx.generate_blocks(1).await;
	let vtxo = bark.raw_vtxo(vtxo_id).await;
	let exit_tx = vtxo.transactions().next().expect("board vtxo should have one exit tx").tx;
	let child_txid = ctx.broadcast_cpfp(&exit_tx).await;
	srv.bitcoind().await_transaction(child_txid).await;

	ctx.generate_blocks(BOARD_CONFIRMATIONS).await;
	bark.sync().await;

	// The server never creates the vtxo, so it stays Locked
	let vtxos = bark.vtxos_no_sync().await;
	let vtxo_info = vtxos.iter()
		.find(|v| v.vtxo.id == vtxo_id)
		.expect("vtxo should still be in the wallet (locked, pending registration)");
	assert!(
		matches!(vtxo_info.state, bark_json::primitives::VtxoStateInfo::Locked { .. }),
		"board vtxo should be Locked (not Spendable) when its funding was spent",
	);

	let balance = bark.spendable_balance_no_sync().await;
	assert_eq!(balance, Amount::ZERO, "spendable balance should be zero since the server never created the vtxo");
}
