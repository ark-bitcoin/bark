use std::collections::HashSet;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use ark::{VtxoId, VtxoPolicy};
use ark::lightning::{Invoice, PaymentHash, Preimage};
use bark_json::movements::{MovementDestination, MovementStatus, PaymentMethod};
use bitcoin::consensus::encode::deserialize_hex;
use bitcoin::{Address, Amount, OutPoint, Transaction, Txid};
use bitcoin::params::Params;
use tokio::join;
use bitcoin_ext::TaprootSpendInfoExt;

use ark_testing::{btc, is_bark_version, require_bark_version, sat, signed_sat, TestContext};
use ark_testing::constants::{BOARD_CONFIRMATIONS, ROUND_CONFIRMATIONS};
use ark_testing::util::FutureExt;

fn assert_vec_unsorted_equal(mut a: Vec<VtxoId>, mut b: Vec<VtxoId>) {
	a.sort();
	b.sort();
	assert_eq!(a, b);
}

#[tokio::test]
async fn arkoor_send_receive() {
	let ctx = TestContext::new("movement/arkoor_send_receive").await;
	let srv = ctx.captaind("server").funded(btc(10)).create().await;
	let bark1 = ctx.bark("bark1", &srv).funded(sat(1_000_000)).create().await;
	let bark2 = ctx.bark("bark2", &srv).funded(sat(1_000_000)).create().await;

	bark1.board(sat(100_000)).await;
	bark1.board(sat(100_000)).await;
	bark1.board(sat(100_000)).await;
	ctx.generate_blocks(BOARD_CONFIRMATIONS).await;
	bark1.sync().await;

	// Send funds using three VTXOs.
	let bark1_vtxos_pre_pay = bark1.vtxo_ids().await;
	let bark2_addr = bark2.address().await;
	bark1.send_oor(&bark2_addr, sat(230_000)).await;
	let bark1_vtxos_post_pay = bark1.vtxo_ids().await;
	let bark2_vtxos = bark2.vtxo_ids().await;

	let send_movement = bark1.history().await.last().cloned().unwrap();
	assert_eq!(send_movement.status, MovementStatus::Successful);
	assert_eq!(send_movement.subsystem.name, "bark.arkoor");
	assert_eq!(send_movement.subsystem.kind, "send");
	assert_eq!(send_movement.intended_balance, signed_sat(-230_000));
	assert_eq!(send_movement.effective_balance, signed_sat(-230_000));
	assert_eq!(send_movement.offchain_fee, sat(0));
	assert_eq!(send_movement.sent_to.len(), 1);
	assert_eq!(send_movement.sent_to.first().unwrap(), &MovementDestination {
		destination: PaymentMethod::Ark(bark2_addr.to_string()),
		amount: sat(230_000),
	});
	assert_eq!(send_movement.received_on.len(), 0);
	assert_eq!(send_movement.input_vtxos.len(), 3);
	assert_vec_unsorted_equal(send_movement.input_vtxos, bark1_vtxos_pre_pay);
	assert_eq!(send_movement.output_vtxos.len(), 1);
	assert_eq!(send_movement.output_vtxos, bark1_vtxos_post_pay);
	assert_eq!(send_movement.exited_vtxos.len(), 0);
	assert_eq!(send_movement.time.completed_at.is_some(), true);
	if is_bark_version!(> "0.9.0") {
		// The three inputs create three VTXOs for the destination.
		let metadata = send_movement.metadata.as_ref().unwrap();
		let destination_vtxos = metadata.get("destination_vtxos")
			.map(|v| serde_json::from_value::<Vec<VtxoId>>(v.clone()).unwrap())
			.unwrap();
		assert_vec_unsorted_equal(destination_vtxos, bark2_vtxos.clone());
	} else {
		assert_eq!(send_movement.metadata, None);
	}

	let receive_movement = bark2.history().await.last().cloned().unwrap();
	assert_eq!(receive_movement.status, MovementStatus::Successful);
	assert_eq!(receive_movement.subsystem.name, "bark.arkoor");
	assert_eq!(receive_movement.subsystem.kind, "receive");
	assert_eq!(receive_movement.intended_balance, signed_sat(230_000));
	assert_eq!(receive_movement.effective_balance, signed_sat(230_000));
	assert_eq!(receive_movement.offchain_fee, sat(0));
	assert_eq!(receive_movement.sent_to.len(), 0);
	assert_eq!(receive_movement.received_on.len(), 1);
	assert_eq!(receive_movement.received_on[0], MovementDestination {
		destination: PaymentMethod::Ark(bark2_addr.to_string()),
		amount: sat(230_000),
	});
	assert_eq!(receive_movement.input_vtxos.len(), 0);
	assert_eq!(receive_movement.output_vtxos.len(), 3);
	assert_vec_unsorted_equal(receive_movement.output_vtxos, bark2_vtxos);
	assert_eq!(receive_movement.exited_vtxos.len(), 0);
	assert_eq!(receive_movement.time.completed_at.is_some(), true);
	assert_eq!(receive_movement.metadata, None);
}

#[tokio::test]
async fn board_board() {
	let ctx = TestContext::new("movement/board_board").await;
	let srv = ctx.captaind("server").funded(btc(10)).create().await;
	let bark = ctx.bark("bark", &srv).funded(sat(1_000_000)).create().await;

	bark.board_and_confirm_and_register(&ctx, sat(100_000)).await;
	let vtxos = bark.vtxo_ids().await;
	assert_eq!(vtxos.len(), 1);

	let movement = bark.history().await.last().cloned().unwrap();
	assert_eq!(movement.status, MovementStatus::Successful);
	assert_eq!(movement.subsystem.name, "bark.board");
	assert_eq!(movement.subsystem.kind, "board");
	assert_eq!(movement.intended_balance, signed_sat(100_000));
	assert_eq!(movement.effective_balance, signed_sat(100_000));
	assert_eq!(movement.offchain_fee, sat(0));
	assert_eq!(movement.sent_to.len(), 0);
	assert_eq!(movement.received_on.len(), 0);
	assert_eq!(movement.input_vtxos.len(), 0);
	assert_eq!(movement.output_vtxos.len(), 1);
	assert_eq!(movement.output_vtxos, vtxos);
	assert_eq!(movement.exited_vtxos.len(), 0);
	assert_eq!(movement.time.completed_at.is_some(), true);

	assert_eq!(movement.metadata.is_some(), true);
	let metadata = movement.metadata.as_ref().unwrap();

	let onchain_fee_sat = metadata.get("onchain_fee_sat").map(|f| serde_json::from_value::<Amount>(f.clone()).unwrap());
	assert_eq!(onchain_fee_sat, Some(sat(772)));
	assert_eq!(
		metadata.get("chain_anchor").map(|ca| serde_json::from_value::<OutPoint>(ca.clone()).unwrap()).is_some(),
		true,
	);
}

#[tokio::test]
async fn exit_start() {
	let ctx = TestContext::new("movement/exit_start").await;
	let srv = ctx.captaind("server").funded(btc(10)).create().await;
	let bark = ctx.bark("bark", &srv).funded(sat(1_000_000)).create().await;

	bark.board_and_confirm_and_register(&ctx, sat(100_000)).await;
	let vtxos = bark.vtxos().await;
	assert_eq!(vtxos.len(), 1);
	bark.start_exit_all().await;
	let exits = bark.list_exits().await;
	assert_eq!(exits.len(), 1);
	assert_eq!(exits.first().unwrap().vtxo_id, vtxos.first().unwrap().vtxo.id);

	let movement = bark.history().await.last().cloned().unwrap();
	// Exit movements are created in Pending and only finalize once progress reaches
	// Claimed (Successful) or VtxoAlreadySpent (Canceled). The exit here hasn't been
	// progressed past Start yet.
	assert_eq!(movement.status, MovementStatus::Pending);
	assert_eq!(movement.subsystem.name, "bark.exit");
	assert_eq!(movement.subsystem.kind, "start");
	assert_eq!(movement.intended_balance, signed_sat(-100_000));
	assert_eq!(movement.effective_balance, signed_sat(-100_000));
	assert_eq!(movement.offchain_fee, sat(0));
	assert_eq!(movement.sent_to.len(), 1);
	assert_eq!(movement.sent_to.first().unwrap(), &MovementDestination {
		destination: PaymentMethod::Bitcoin({
			let v = vtxos.first().unwrap();
			let exit_spk = VtxoPolicy::new_pubkey(v.user_pubkey.unwrap())
				.taproot(v.server_pubkey, v.exit_delta, v.expiry_height)
				.script_pubkey();
			Address::from_script(&exit_spk, Params::REGTEST).unwrap().to_string()
		}),
		amount: sat(100_000),
	});
	assert_eq!(movement.received_on.len(), 0);
	assert_eq!(movement.input_vtxos.len(), 1);
	assert_eq!(*movement.input_vtxos.first().unwrap(), vtxos.first().unwrap().id);
	assert_eq!(movement.output_vtxos.len(), 0);
	assert_eq!(movement.exited_vtxos.len(), 0);
	assert!(movement.time.completed_at.is_none(), "pending exit movement should not have completed_at");
	assert_eq!(movement.metadata.is_none(), true);
}

#[tokio::test]
async fn lightning_send_invoice_receive() {
	require_bark_version!(> "0.5.0");

	let ctx = TestContext::new("movement/lightning_send_invoice_receive").await;
	let ln = ctx.new_lightning_setup("ln").await;
	let srv = ctx.captaind("server").lightningd(&ln.internal).funded(btc(10)).create().await;
	let bark1 = ctx.bark("bark1", &srv).funded(sat(1_000_000)).create().await;
	let bark2 = Arc::new(ctx.bark("bark2", &srv).funded(sat(1_000_000)).create().await);

	bark1.board_and_confirm_and_register(&ctx, sat(100_000)).await;
	let bark1_vtxos = bark1.vtxo_ids().await;

	// Verify movements don't exist until a payment is initiated. bark1 will have a board movement.
	assert_eq!(bark1.history().await.len(), 1);
	assert_eq!(bark2.history().await.len(), 0);

	let invoice = Invoice::from_str(&bark2.bolt11_invoice(sat(10_000)).await.invoice).unwrap();
	assert_eq!(bark2.history().await.len(), 0);
	let bark2_clone = bark2.clone();
	srv.wait_for_vtxopool(&ctx).await;
	join!(
		bark1.pay_lightning_wait(&invoice, None),
		async move {
			bark2_clone.lightning_receive_all().wait_millis(60_000).await;
		},
	);

	let send_movement = bark1.history().await.last().cloned().unwrap();
	assert_eq!(send_movement.status, MovementStatus::Successful);
	assert_eq!(send_movement.subsystem.name, "bark.lightning_send");
	assert_eq!(send_movement.subsystem.kind, "send");
	assert_eq!(send_movement.intended_balance, signed_sat(-10_000));
	assert_eq!(send_movement.effective_balance, signed_sat(-10_000));
	assert_eq!(send_movement.offchain_fee, sat(0));
	assert_eq!(send_movement.sent_to.len(), 1);
	assert_eq!(send_movement.sent_to.first().unwrap(), &MovementDestination {
		destination: PaymentMethod::Invoice(invoice.to_string()),
		amount: sat(10_000),
	});
	assert_eq!(send_movement.received_on.len(), 0);
	assert_eq!(send_movement.input_vtxos.len(), 1);
	assert_eq!(send_movement.input_vtxos, bark1_vtxos);
	let nb_change = if is_bark_version!(> "0.6.1") { 2 } else { 1 }; // HTLC VTXOs aren't included here
	assert_eq!(send_movement.output_vtxos.len(), nb_change);
	assert_ne!(send_movement.output_vtxos, bark1_vtxos);
	assert_eq!(send_movement.exited_vtxos.len(), 0);
	assert_eq!(send_movement.time.completed_at.is_some(), true);

	assert_eq!(send_movement.metadata.is_some(), true);
	let metadata = send_movement.metadata.as_ref().unwrap();
	let payment_hash = metadata.get("payment_hash").map(|ph| serde_json::from_value::<PaymentHash>(ph.clone()).unwrap());
	assert_eq!(payment_hash, Some(invoice.payment_hash()));
	assert_eq!(metadata.get("htlc_vtxos").map(|v| serde_json::from_value::<Vec<VtxoId>>(v.clone()).unwrap()).unwrap().len(), 1);
	let payment_preimage = metadata.get("payment_preimage").map(|preimage| serde_json::from_value::<Preimage>(preimage.clone()).unwrap()).unwrap();
	assert_eq!(payment_hash, Some(payment_preimage.compute_payment_hash()));

	let bark2_vtxos = bark2.vtxo_ids().await;
	let receive_movement = bark2.history().await.last().cloned().unwrap();
	assert_eq!(receive_movement.status, MovementStatus::Successful);
	assert_eq!(receive_movement.subsystem.name, "bark.lightning_receive");
	assert_eq!(receive_movement.subsystem.kind, "receive");
	assert_eq!(receive_movement.intended_balance, signed_sat(10_000));
	assert_eq!(receive_movement.effective_balance, signed_sat(10_000));
	assert_eq!(receive_movement.offchain_fee, sat(0));
	assert_eq!(receive_movement.sent_to.len(), 0);
	assert_eq!(receive_movement.received_on.len(), 1);
	assert_eq!(receive_movement.received_on.first().unwrap(), &MovementDestination {
		destination: PaymentMethod::Invoice(invoice.to_string()),
		amount: sat(10_000),
	});
	assert_eq!(receive_movement.input_vtxos.len(), 0);
	assert_eq!(receive_movement.output_vtxos.len(), 1); // HTLC VTXOs aren't included here
	assert_eq!(receive_movement.output_vtxos, bark2_vtxos);
	assert_eq!(receive_movement.exited_vtxos.len(), 0);
	assert_eq!(receive_movement.time.completed_at.is_some(), true);

	assert_eq!(receive_movement.metadata.is_some(), true);
	let metadata = receive_movement.metadata.as_ref().unwrap();
	let payment_hash = metadata.get("payment_hash").map(|ph| serde_json::from_value::<PaymentHash>(ph.clone()).unwrap());
	assert_eq!(payment_hash, Some(invoice.payment_hash()));
	assert_eq!(metadata.get("htlc_vtxos").map(|v| serde_json::from_value::<Vec<VtxoId>>(v.clone()).unwrap()).unwrap().len(), 1);
	let payment_preimage = metadata.get("payment_preimage").map(|preimage| serde_json::from_value::<Preimage>(preimage.clone()).unwrap()).unwrap();
	assert_eq!(payment_hash, Some(payment_preimage.compute_payment_hash()));
}

#[tokio::test]
async fn lightning_send_invoice_revoke() {
	require_bark_version!(> "0.5.0");

	let ctx = TestContext::new("movement/lightning_send_invoice_revoke").await;
	let ln = ctx.new_lightning_setup_no_channel("ln").await;
	let srv = ctx.captaind("server").lightningd(&ln.internal).funded(btc(10)).create().await;
	let bark = ctx.bark("bark1", &srv).funded(sat(1_000_000)).create().await;

	bark.board_and_confirm_and_register(&ctx, sat(100_000)).await;
	let vtxos_pre_pay = bark.vtxo_ids().await;

	// Verify movements don't exist until a payment is initiated. bark1 will have a board movement.
	assert_eq!(bark.history().await.len(), 1);

	let invoice = Invoice::from_str(
		&ln.external.invoice(Some(sat(10_000)), "movement_send_fail", "will fail").await,
	).unwrap();
	srv.wait_for_vtxopool(&ctx).await;
	bark.pay_lightning_wait(&invoice, None).await;
	let vtxos_post_pay = bark.vtxo_ids().await;

	// The revocation updates the send movement instead of creating a new one.
	let history = bark.history().await;
	assert_eq!(history.len(), 2, "expected only the board and send movements");

	let send_movement = history.last().cloned().unwrap();
	assert_eq!(send_movement.status, MovementStatus::Failed);
	assert_eq!(send_movement.subsystem.name, "bark.lightning_send");
	assert_eq!(send_movement.subsystem.kind, "send");
	assert_eq!(send_movement.intended_balance, signed_sat(-10_000));
	assert_eq!(send_movement.effective_balance, signed_sat(0));
	assert_eq!(send_movement.offchain_fee, sat(0));
	assert_eq!(send_movement.sent_to.len(), 1);
	assert_eq!(send_movement.sent_to.first().unwrap(), &MovementDestination {
		destination: PaymentMethod::Invoice(invoice.to_string()),
		amount: sat(10_000),
	});
	assert_eq!(send_movement.received_on.len(), 0);
	assert_eq!(send_movement.input_vtxos.len(), 1);
	assert_eq!(send_movement.input_vtxos, vtxos_pre_pay);
	let nb_change = if is_bark_version!(> "0.6.1") { 2 } else { 1 }; // Change + revocation VTXO
	assert_eq!(send_movement.output_vtxos.len(), nb_change + 1);
	assert_vec_unsorted_equal(send_movement.output_vtxos, vtxos_post_pay);
	assert_eq!(send_movement.exited_vtxos.len(), 0);
	assert_eq!(send_movement.time.completed_at.is_some(), true);

	assert_eq!(send_movement.metadata.is_some(), true);
	let metadata = send_movement.metadata.as_ref().unwrap();
	let payment_hash = metadata.get("payment_hash").map(|ph| serde_json::from_value::<PaymentHash>(ph.clone()).unwrap());
	assert_eq!(payment_hash, Some(invoice.payment_hash()));
	assert_eq!(metadata.get("htlc_vtxos").map(|v| serde_json::from_value::<Vec<VtxoId>>(v.clone()).unwrap()).unwrap().len(), 1);
}

#[tokio::test]
async fn lightning_send_offer() {
	require_bark_version!(> "0.5.0");

	let ctx = TestContext::new("movement/lightning_send_offer").await;
	let ln = ctx.new_lightning_setup("ln").await;
	let srv = ctx.captaind("server").lightningd(&ln.internal).funded(btc(10)).create().await;
	let bark = ctx.bark("bark1", &srv).funded(sat(1_000_000)).create().await;

	bark.board_and_confirm_and_register(&ctx, sat(500_000)).await;

	// Verify movements don't exist until a payment is initiated. bark1 will have a board movement.
	assert_eq!(bark.history().await.len(), 1);

	let mut payment_hashes = HashSet::<PaymentHash>::new();
	let mut htlc_vtxos = HashSet::<VtxoId>::new();
	let offer = ln.external.offer(None, Some("movement_offer")).await;
	ln.sync().await;
	srv.wait_for_vtxopool(&ctx).await;
	for i in 1..5 {
		let amount = sat(i * 10_000);
		let pre_pay = bark.vtxos().await;
		let vtxos_pre_pay = pre_pay.iter().map(|v| v.id).collect::<Vec<_>>();
		bark.pay_lightning_wait(&offer, Some(amount)).await;

		let movement = bark.history().await.last().cloned().unwrap();
		assert_eq!(movement.status, MovementStatus::Successful);
		assert_eq!(movement.subsystem.name, "bark.lightning_send");
		assert_eq!(movement.subsystem.kind, "send");
		assert_eq!(movement.intended_balance, -amount.to_signed().unwrap());
		assert_eq!(movement.effective_balance, -amount.to_signed().unwrap());
		assert_eq!(movement.offchain_fee, sat(0));
		assert_eq!(movement.sent_to.len(), 1);
		assert_eq!(movement.sent_to.first().unwrap(), &MovementDestination {
			destination: PaymentMethod::Offer(offer.clone()),
			amount,
		});
		assert_eq!(movement.received_on.len(), 0);
		// Once change is split, the wallet holds several VTXOs and the
		// payment only spends one of them.
		assert_eq!(movement.input_vtxos.len(), 1);
		assert!(movement.input_vtxos.iter().all(|id| vtxos_pre_pay.contains(id)),
			"inputs should come from the pre-payment VTXO set");
		let input_amount = pre_pay.iter()
			.filter(|v| movement.input_vtxos.contains(&v.id))
			.map(|v| v.amount)
			.sum::<Amount>();
		let nb_change = if is_bark_version!(> "0.6.1") && input_amount - amount > amount {
			2
		} else {
			1
		};
		assert_eq!(movement.output_vtxos.len(), nb_change);
		assert_ne!(movement.output_vtxos, vtxos_pre_pay);
		assert_eq!(movement.exited_vtxos.len(), 0);
		assert_eq!(movement.time.completed_at.is_some(), true);

		assert_eq!(movement.metadata.is_some(), true);
		let metadata = movement.metadata.as_ref().unwrap();
		let payment_hash = metadata.get("payment_hash").map(|ph| serde_json::from_value::<PaymentHash>(ph.clone()).unwrap()).unwrap();
		assert_eq!(payment_hashes.insert(payment_hash), true, "Payment hashes should be unique");

		let htlc_vtxo_ids = metadata.get("htlc_vtxos").map(|v| serde_json::from_value::<Vec<VtxoId>>(v.clone()).unwrap()).unwrap();
		for vtxo_id in htlc_vtxo_ids {
			assert_eq!(htlc_vtxos.insert(vtxo_id), true, "HTLC VTXO IDs should be unique");
		}
	}
}

#[tokio::test]
async fn movement_offboard() {
	let ctx = TestContext::new("movement/movement_offboard").await;
	let srv = ctx.captaind("server").no_vtxo_pool().funded(btc(10)).create().await;
	let bark = ctx.bark("bark", &srv).funded(sat(1_000_000)).create().await;

	bark.board(sat(100_000)).await;
	bark.board(sat(100_000)).await;
	bark.board(sat(100_000)).await;
	ctx.generate_blocks(BOARD_CONFIRMATIONS).await;
	bark.sync().await;

	let vtxos = bark.vtxos().await;
	assert_eq!(vtxos.len(), 3);
	let addr = bark.get_onchain_address().await;
	let offb_vtxo = vtxos.first().unwrap();
	let offboard_txid = bark.offboard_vtxo(offb_vtxo.id, &addr).await;

	let offboard_fee = sat(938);

	// With 0 required confirmations, the movement completes immediately
	let movement = bark.history().await.last().cloned().unwrap();
	assert_eq!(movement.status, MovementStatus::Successful);
	assert_eq!(movement.subsystem.name, "bark.offboard");
	assert_eq!(movement.subsystem.kind, "offboard");
	assert_eq!(movement.intended_balance, -offb_vtxo.amount.to_signed().unwrap());
	assert_eq!(movement.effective_balance, -offb_vtxo.amount.to_signed().unwrap());
	assert_eq!(movement.offchain_fee, offboard_fee);
	assert_eq!(movement.sent_to.len(), 1);
	assert_eq!(movement.sent_to.first().unwrap(), &MovementDestination {
		destination: PaymentMethod::Bitcoin(addr.to_string()),
		amount: offb_vtxo.amount - offboard_fee,
	});
	assert_eq!(movement.received_on.len(), 0);
	assert_eq!(movement.input_vtxos.len(), 1);
	assert_eq!(*movement.input_vtxos.first().unwrap(), offb_vtxo.id);
	assert_eq!(movement.output_vtxos.len(), 0);
	assert_eq!(movement.exited_vtxos.len(), 0);
	assert_eq!(movement.time.completed_at.is_some(), true,
		"completed_at should be set immediately with 0 required confirmations");

	assert_eq!(movement.metadata.is_some(), true);
	assert_eq!(offboard_txid,
		movement.metadata.as_ref().unwrap().get("offboard_txid")
			.map(|txid| serde_json::from_value::<Txid>(txid.clone()).unwrap()).unwrap(),
	);
	assert_eq!(offboard_txid,
		deserialize_hex::<Transaction>(&movement.metadata.as_ref().unwrap().get("offboard_tx")
			.map(|hex| serde_json::from_value::<String>(hex.clone()).unwrap()).unwrap()
		).unwrap().compute_txid(),
	);
}

#[tokio::test]
async fn round_refresh() {
	require_bark_version!(> "0.5.0");

	let ctx = TestContext::new("movement/round_refresh").await;
	let srv = ctx.captaind("server").funded(btc(10)).create().await;
	let bark = ctx.bark("bark", &srv).funded(sat(1_000_000)).create().await;

	bark.board(sat(100_000)).await;
	bark.board(sat(100_000)).await;
	bark.board(sat(100_000)).await;
	ctx.generate_blocks(BOARD_CONFIRMATIONS).await;
	bark.sync().await;

	let vtxos_pre_refresh = bark.vtxo_ids().await;
	assert_eq!(vtxos_pre_refresh.len(), 3);
	ctx.refresh_all(&srv, &[&bark]).await;
	ctx.generate_blocks(ROUND_CONFIRMATIONS).await;
	let vtxos_post_refresh = bark.vtxo_ids().await;

	let movement = bark.history().await.last().cloned().unwrap();
	assert_eq!(movement.status, MovementStatus::Successful);
	assert_eq!(movement.subsystem.name, "bark.round");
	assert_eq!(movement.subsystem.kind, "refresh");
	assert_eq!(movement.intended_balance, signed_sat(0));
	assert_eq!(movement.effective_balance, signed_sat(0));
	assert_eq!(movement.offchain_fee, sat(0));
	assert_eq!(movement.sent_to.len(), 0);
	assert_eq!(movement.received_on.len(), 0);
	assert_eq!(movement.input_vtxos.len(), 3);
	assert_vec_unsorted_equal(movement.input_vtxos, vtxos_pre_refresh);
	assert_eq!(movement.output_vtxos.len(), 1);
	assert_eq!(movement.output_vtxos, vtxos_post_refresh);
	assert_eq!(movement.exited_vtxos.len(), 0);
	assert_eq!(movement.time.completed_at.is_some(), true);

	assert_eq!(movement.metadata.is_some(), true);
	movement.metadata.as_ref().unwrap().get("funding_txid")
		.map(|txid| serde_json::from_value::<Txid>(txid.clone()).unwrap()).unwrap();
}

#[tokio::test]
async fn movement_send_onchain() {
	require_bark_version!(> "0.5.0");

	let ctx = TestContext::new("movement/movement_send_onchain").await;
	let srv = ctx.captaind("server").no_vtxo_pool().cfg(|cfg| {
		cfg.round_interval = Duration::from_secs(3600);
	}).create().await;
	ctx.fund_captaind(&srv, btc(10)).await;

	let bark = ctx.bark("bark", &srv).funded(sat(1_000_000)).create().await;

	bark.board_and_confirm_and_register(&ctx, sat(100_000)).await;

	// 1 consumed VTXO and 1 change VTXO
	let vtxos_pre_send = bark.vtxo_ids().await;
	let addr = bark.get_onchain_address().await;
	let amount = sat(50_000);
	let offboard_txid = bark.send_onchain(&addr, amount).await;
	ctx.generate_blocks(2).await;
	bark.maintain().await;
	let vtxos_post_send = bark.vtxo_ids().await;

	let offboard_fee = sat(938);

	let movement = bark.history().await.last().cloned().unwrap();
	assert_eq!(movement.status, MovementStatus::Successful);
	assert_eq!(movement.subsystem.name, "bark.offboard");
	assert_eq!(movement.subsystem.kind, "send_onchain");
	assert_eq!(movement.intended_balance, -amount.to_signed().unwrap());
	assert_eq!(movement.effective_balance, -(amount + offboard_fee).to_signed().unwrap());
	assert_eq!(movement.offchain_fee, offboard_fee);
	assert_eq!(movement.sent_to.len(), 1);
	assert_eq!(movement.sent_to.first().unwrap(), &MovementDestination {
		destination: PaymentMethod::Bitcoin(addr.to_string()),
		amount: amount,
	});
	assert_eq!(movement.received_on.len(), 0);
	assert_eq!(movement.input_vtxos.len(), 1);
	assert_eq!(movement.input_vtxos, vtxos_pre_send);
	assert_eq!(movement.output_vtxos.len(), 1);
	assert_eq!(movement.output_vtxos, vtxos_post_send);
	assert_eq!(movement.exited_vtxos.len(), 0);
	assert_eq!(movement.time.completed_at.is_some(), true);

	assert_eq!(movement.metadata.is_some(), true);
	let metadata = movement.metadata.as_ref().unwrap();
	assert_eq!(offboard_txid,
		metadata.get("offboard_txid")
			.map(|txid| serde_json::from_value::<Txid>(txid.clone()).unwrap()).unwrap(),
	);
	assert_eq!(offboard_txid,
		deserialize_hex::<Transaction>(&metadata.get("offboard_tx")
			.map(|hex| serde_json::from_value::<String>(hex.clone()).unwrap()).unwrap()
		).unwrap().compute_txid(),
	);
	assert_eq!(metadata.get("offboard_vtxos")
		.map(|v| serde_json::from_value::<Vec<VtxoId>>(v.clone()).unwrap()).unwrap().len(), 1,
	);
}

#[tokio::test]
async fn list_movements() {
	require_bark_version!(> "0.5.0");

	// Initialize the test
	let ctx = TestContext::new("bark/list_movements").await;

	let srv = ctx.captaind("server").cfg(|cfg| {
		cfg.round_interval = Duration::from_secs(3600);
	}).create().await;
	ctx.fund_captaind(&srv, btc(10)).await;

	let bark1 = ctx.bark("bark1", &srv).funded(sat(1_000_000)).create().await;
	let bark2 = ctx.bark("bark2", &srv).funded(sat(1_000_000)).create().await;

	bark2.board(sat(800_000)).await;
	bark1.board(sat(300_000)).await;
	ctx.generate_blocks(BOARD_CONFIRMATIONS).await;
	bark1.sync().await;
	bark2.sync().await;
	let movements = bark1.history().await;
	assert_eq!(movements.len(), 1);
	assert_eq!(movements.last().unwrap().input_vtxos.len(), 0);
	assert_eq!(movements.last().unwrap().output_vtxos.len(), 1);
	assert_eq!(movements.last().unwrap().effective_balance, signed_sat(300_000));
	assert_eq!(movements.last().unwrap().offchain_fee, Amount::ZERO);
	assert!(movements.last().unwrap().sent_to.first().is_none());

	// oor change
	bark1.send_oor(&bark2.address().await, sat(150_000)).await;
	let movements = bark1.history().await;
	assert_eq!(movements.len(), 2);
	assert_eq!(movements.last().unwrap().effective_balance, signed_sat(-150_000));
	assert_eq!(movements.last().unwrap().input_vtxos.len(), 1);
	assert_eq!(movements.last().unwrap().output_vtxos.len(), 1);
	assert_eq!(movements.last().unwrap().sent_to[0].amount, sat(150_000));
	assert_eq!(movements.last().unwrap().offchain_fee, Amount::ZERO);

	// refresh vtxos - trigger round manually
	ctx.refresh_all(&srv, &[&bark1]).await;
	ctx.generate_blocks(ROUND_CONFIRMATIONS).await;

	let movements = bark1.history().await;
	assert_eq!(movements.len(), 3);
	assert_eq!(movements.last().unwrap().effective_balance, signed_sat(0));
	assert_eq!(movements.last().unwrap().input_vtxos.len(), 1);
	assert_eq!(movements.last().unwrap().output_vtxos.len(), 1);
	assert_eq!(movements.last().unwrap().offchain_fee, Amount::ZERO);
	assert_eq!(movements.last().unwrap().sent_to.len(), 0);
	assert_eq!(movements.last().unwrap().received_on.len(), 0);

	// oor vtxo
	bark2.send_oor(&bark1.address().await, sat(330_000)).await;
	let movements = bark1.history().await;

	assert_eq!(movements.len(), 4);
	assert_eq!(movements.last().unwrap().input_vtxos.len(), 0);

	// See https://gitlab.com/ark-bitcoin/bark/-/merge_requests/2579 for why
	// the behavior changed
	if is_bark_version!(> "0.7.1") {
		assert_eq!(movements.last().unwrap().output_vtxos.len(), 2);
	}

	assert_eq!(movements.last().unwrap().effective_balance, signed_sat(330_000));
	assert_eq!(movements.last().unwrap().offchain_fee, Amount::ZERO);
	assert!(movements.last().unwrap().sent_to.first().is_none());
}
