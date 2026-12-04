use ark_testing::{btc, is_bark_version, require_bark_version, sat, signed_sat, TestContext};
use ark_testing::constants::BOARD_CONFIRMATIONS;
use ark_testing::util::{FutureExt, ToAltString};
use bitcoin::Amount;
use bark::movement::{MovementDestination, PaymentMethod};
use futures::StreamExt;

#[tokio::test]
async fn send_simple_arkoor() {
	// The current wallet stores a scheduled refresh for bark2, which bark
	// before 0.6.2 cannot read.
	require_bark_version!(>= "0.6.2");

	let ctx = TestContext::new("bark/send_simple_arkoor").await;
	let srv = ctx.captaind("server").funded(btc(10)).create().await;
	let bark1 = ctx.bark("bark1", &srv).funded(sat(90_000)).create().await;
	let bark2 = ctx.bark("bark2", &srv).funded(sat(5_000)).create().await;

	bark1.board_and_confirm_and_register(&ctx, sat(80_000)).await;

	// Open a wallet client for bark2 and subscribe to notifications before the send
	let bark2_wallet = bark2.client().await;
	// NB: only use `bark2_wallet` from now since we can't have 2 wallets on same persistence yet

	let notifications = bark2_wallet.subscribe_notifications();

	let addr2 = bark2_wallet.new_address().await.unwrap();
	bark1.send_oor(&addr2, sat(20_000)).await;

	// Sync bark2 via the wallet client and receive the notification that the arkoor payment was received
	bark2_wallet.sync().await;
	let movement = notifications.movements().next().ready().await.unwrap();
	assert_eq!(movement.received_on[0], MovementDestination {
		destination: PaymentMethod::Ark(addr2.clone()),
		amount: sat(20_000),
	});

	assert_eq!(60_000, bark1.spendable_balance().await.to_sat());
	assert_eq!(20_000, bark2_wallet.balance().await.unwrap().spendable.to_sat());

	// send a second payment to the same address
	bark1.send_oor(&addr2, sat(30_000)).await;

	// Look up receives for the address that received a payment
	bark2.sync().await;
	let movements = bark2.history_by_arkoor_addr(&addr2).await;
	assert_eq!(movements.len(), 2);
	assert_eq!(movements[0].intended_balance, signed_sat(20_000));
	assert_eq!(movements[0].received_on[0].destination, PaymentMethod::Ark(addr2.clone()).into());
	assert_eq!(movements[1].intended_balance, signed_sat(30_000));
	assert_eq!(movements[1].received_on[0].destination, PaymentMethod::Ark(addr2.clone()).into());

	// Look up receives for a bark2 address that has no payments
	let addr2_unused = bark2.address().await;
	let movements = bark2.history_by_arkoor_addr(&addr2_unused).await;
	assert!(movements.is_empty());
}

/// A payment received while offline is kept even if the VTXO expired before
/// the receiver synced. The sender paid with a valid VTXO; the receiver only
/// needs to refresh it, and the balance says so.
#[tokio::test]
async fn receive_expired_arkoor_while_offline() {
	require_bark_version!(> "0.6.2");

	let ctx = TestContext::new("bark/receive_expired_arkoor_while_offline").await;
	let srv = ctx.captaind("server").funded(btc(10)).create().await;
	let bark1 = ctx.bark("bark1", &srv).funded(sat(1_000_000)).create().await;
	let bark2 = ctx.bark("bark2", &srv).create().await;

	bark1.board_and_confirm_and_register(&ctx, sat(800_000)).await;
	bark1.send_oor(bark2.address().await, sat(100_000)).await;

	// bark2 stays offline until the VTXO has expired.
	ctx.generate_blocks(srv.config().vtxo_lifetime.to_u32() + 1).await;

	bark2.sync().await;
	assert_eq!(bark2.vtxos().await.len(), 1);
	let balance = bark2.offchain_balance().await;
	if is_bark_version!(> "0.7.1") {
		assert_eq!(balance.needs_refresh, sat(100_000), "{balance:?}");
		assert_eq!(balance.spendable, Amount::ZERO, "{balance:?}");
	} else {
		assert_eq!(balance.spendable, sat(100_000), "{balance:?}");
	}
}

#[tokio::test]
async fn send_full_arkoor() {
	let ctx = TestContext::new("bark/send_full_arkoor").await;
	let srv = ctx.captaind("server").funded(btc(10)).create().await;
	let bark1 = ctx.bark("bark1", &srv).funded(sat(90_000)).create().await;
	let bark2 = ctx.bark("bark2", &srv).funded(sat(5_000)).create().await;
	bark1.board(sat(80_000)).await;
	ctx.generate_blocks(BOARD_CONFIRMATIONS).await;

	let addr2 = bark2.address().await;
	bark1.send_oor(addr2, sat(80_000)).await;

	assert_eq!(0, bark1.spendable_balance().await.to_sat());
	assert_eq!(80_000, bark2.spendable_balance().await.to_sat());
}

#[tokio::test]
async fn send_arkoor_package() {
	let ctx = TestContext::new("bark/send_arkoor_package").await;
	let srv = ctx.captaind("server").funded(btc(10)).create().await;
	let bark1 = ctx.bark("bark1", &srv).funded(sat(90_000)).create().await;
	let bark2 = ctx.bark("bark2", &srv).funded(sat(5_000)).create().await;
	bark1.board(sat(20_000)).await;
	bark1.board(sat(20_000)).await;
	bark1.board(sat(20_000)).await;
	ctx.generate_blocks(BOARD_CONFIRMATIONS).await;
	bark1.sync().await;

	let addr2 = bark2.address().await;
	bark1.send_oor(addr2, sat(50_000)).await;

	let [vtxo] = bark1.vtxos().await.try_into().expect("should only remain change vtxo");
	assert_eq!(vtxo.amount, sat(10_000));

	let mut vtxos = bark2.vtxos().await;
	vtxos.sort_by_key(|v| v.amount);
	let [vtxo1, vtxo2, vtxo3] = vtxos.try_into().expect("should have 3 vtxos");
	assert_eq!(vtxo1.amount, sat(10_000));
	assert_eq!(vtxo2.amount, sat(20_000));
	assert_eq!(vtxo3.amount, sat(20_000));
}

#[tokio::test]
async fn oor_change_split() {
	require_bark_version!(> "0.6.1");

	let ctx = TestContext::new("bark/oor_change_split").await;
	let srv = ctx.captaind("server").funded(btc(10)).create().await;
	let bark1 = ctx.bark("bark1", &srv).funded(sat(100_000)).create().await;
	let bark2 = ctx.bark("bark2", &srv).funded(sat(5_000)).create().await;

	bark1.board_and_confirm_and_register(&ctx, sat(80_000)).await;

	// Large change is split in two so that spending builds a tree of
	// change VTXOs instead of a chain.
	bark1.send_oor(&bark2.address().await, sat(20_000)).await;

	let mut vtxos = bark1.vtxos().await;
	vtxos.sort_by_key(|v| v.amount);
	let [piece1, piece2] = vtxos.try_into().expect("should have two change vtxos");
	assert_eq!(piece1.amount, sat(30_000));
	assert_eq!(piece2.amount, sat(30_000));

	// Change too small to split is kept whole.
	bark1.send_oor(&bark2.address().await, sat(45_000)).await;

	let [change] = bark1.vtxos().await.try_into().expect("should have one change vtxo");
	assert_eq!(change.amount, sat(15_000));

	assert_eq!(65_000, bark2.spendable_balance().await.to_sat());
}

#[tokio::test]
async fn send_to_arkade_address_is_rejected() {
	let ctx = TestContext::new("bark/send_to_arkade_address_is_rejected").await;
	let srv = ctx.captaind("server").funded(btc(10)).create().await;
	let bark1 = ctx.bark("bark1", &srv).funded(sat(90_000)).create().await;

	// An Arkade (version 0) address. Bark does not support these and should
	// return an explicit error rather than treating it as an unknown destination.
	let arkade_addr = "ark1qzpq904am6clw3pgqwyh4p02708fy4xs0hcpwt7rwfdttuxsjamecr7zmxcnglmw0pqg99mp96dn5duae0l7cr7lm0gt59nhh4psml45xrdk57";

	let err = bark1.try_send_oor(arkade_addr, sat(10_000), false).await.unwrap_err().to_alt_string();
	assert!(err.contains("Ark address is for different server"), "err: {err:#}");
}

#[tokio::test]
async fn test_ark_address_other_ark() {
	let ctx = TestContext::new("bark/test_ark_address_other_ark").await;

	let srv1 = ctx.captaind("server1").funded(btc(1)).create().await;
	let srv2 = ctx.captaind("server2").funded(btc(1)).create().await;

	let bark1 = ctx.bark("bark1", &srv1).funded(sat(1_000_000)).create().await;
	let bark2 = ctx.bark("bark2", &srv2).funded(sat(1_000_000)).create().await;

	bark1.board(sat(800_000)).await;
	bark2.board(sat(800_000)).await;
	ctx.generate_blocks(BOARD_CONFIRMATIONS).await;
	bark2.sync().await;

	let addr1 = bark1.address().await;
	let err = bark2.try_send_oor(addr1, sat(10_000), false).await.unwrap_err().to_alt_string();
	assert!(err.contains("invalid ark server") || err.contains("Ark address is for different server"), "err: {err:#}");
}

#[tokio::test]
async fn max_arkoor_amount() {
	let ctx = TestContext::new("bark/max_arkoor_amount").await;
	let srv = ctx.captaind("server").funded(btc(10)).cfg(|cfg| {
		cfg.max_arkoor_amount = Some(sat(100_000));
		// The offboard and lightning limits may not exceed the arkoor one,
		// see Config::validate.
		cfg.max_offboard_amount = Some(sat(100_000));
		cfg.max_ln_send_amount = Some(sat(100_000));
	}).create().await;
	let bark1 = ctx.bark("bark1", &srv).funded(sat(500_000)).create().await;
	let bark2 = ctx.bark("bark2", &srv).create().await;

	bark1.board_and_confirm_and_register(&ctx, sat(400_000)).await;

	// the input vtxo exceeds the limit
	let addr2 = bark2.address().await;
	let spendable = bark1.spendable_balance().await;
	let err = bark1.try_send_oor(&addr2, sat(200_000), true).await.unwrap_err().to_alt_string();
	assert!(err.contains("arkoor send amount exceeds limit of 0.00100000 BTC"), "err: {err}");
	bark1.assert_unchanged_after_refusal(spendable).await;

	// a send within the limit still works
	srv.stop().await.unwrap();
	srv.config_mut().max_arkoor_amount = Some(sat(500_000));
	srv.start().await.unwrap();
	// A restart reserves new ports, so bark has to be re-pointed at the server.
	bark1.set_ark_url(&srv).await;

	bark1.send_oor(&addr2, sat(20_000)).await;

	// zero disables arkoor sends entirely, and offboards and lightning sends with them
	srv.stop().await.unwrap();
	srv.config_mut().max_arkoor_amount = Some(sat(0));
	srv.config_mut().max_offboard_amount = Some(sat(0));
	srv.config_mut().max_ln_send_amount = Some(sat(0));
	srv.start().await.unwrap();
	bark1.set_ark_url(&srv).await;

	let err = bark1.try_send_oor(&addr2, sat(20_000), true).await.unwrap_err().to_alt_string();
	assert!(err.contains("arkoor send is temporarily disabled"), "err: {err}");
}
