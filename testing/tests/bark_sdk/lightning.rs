use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use bitcoin::Amount;
use futures::StreamExt;
use tokio::sync::watch;
use tokio_stream::Stream;

use ark::{ProtocolEncoding, Vtxo, VtxoPolicy};
use ark::lightning::{Invoice, PaymentHash, Preimage};
use ark::vtxo::Full;
use bitcoin_ext::BlockDelta;
use ark_testing::{TestContext, btc, sat, util::{FutureExt, action_drive_factor, poll_interval, wait_timeout}};
use ark_testing::balance::assert_balance_consistent;
use ark_testing::daemon::captaind::{self, ArkClient, MailboxClient};
use ark_testing::refresh_schedule::{assert_scheduled_since, refresh_generation};

use bark::actions::lightning::pay::LightningSendState;
use bark::actions::lightning::receive::LightningReceiveState;
use bark::movement::MovementStatus;
use bark::subsystem::Subsystem;
use bark::LightningSendOptions;
use cln_rpc::plugins::hold;
use server::database::Db;
use server_rpc::protos;
use server_rpc::protos::mailbox_server::mailbox_message::Message as MailboxMsg;

/// Wait until the hold plugin holds the payment's HTLCs. The invoice turns
/// ACCEPTED only once every HTLC is irrevocably committed and handed to the
/// plugin; a settle before that fails with "no HTLCs to settle".
async fn wait_for_hold_invoice_accepted(
	hold_client: &mut hold::hold_client::HoldClient<tonic::transport::Channel>,
	payment_hash: PaymentHash,
) {
	async {
		loop {
			let invoices = hold_client.list(hold::ListRequest {
				constraint: Some(hold::list_request::Constraint::PaymentHash(
					payment_hash.as_ref().to_vec(),
				)),
			}).await.expect("list hold invoices").into_inner().invoices;
			let invoice = invoices.first().expect("hold invoice should exist");
			if invoice.state() == hold::InvoiceState::Accepted {
				break;
			}
			tokio::time::sleep(poll_interval()).await;
		}
	}.wait_millis(30_000).await
}

#[tokio::test]
async fn pay_hold_succeeds() {
	let ctx = TestContext::new("bark_sdk/pay_hold_succeds").await;

	let lightning = ctx.new_lightning_setup("lightningd").await;
	let srv = ctx.captaind("server").lightningd(&lightning.internal).funded(btc(10)).create().await;

	let board_amount = btc(2);
	let wallet = ctx.bark_sdk("bark", &srv)
		.boarded(board_amount)
		.create().await;

	lightning.sync().await;

	// Build a hold invoice on the external CLN node. The HTLC won't be
	// settled until we hand the preimage to the hold plugin.
	let preimage = Preimage::random();
	let payment_hash = preimage.compute_payment_hash();
	let invoice_amount = btc(0.5);

	let mut hold_client = lightning.external.hold_client().await;
	let invoice = hold_client.invoice(hold::InvoiceRequest {
		payment_hash: payment_hash.as_ref().to_vec(),
		amount_msat: invoice_amount.to_sat() * 1_000,
		description: Some(hold::invoice_request::Description::Memo(
			"sdk_pay_lightning_hold_invoice".into(),
		)),
		min_final_cltv_expiry: Some(18),
		expiry: Some(3600),
		routing_hints: vec![],
	}).await.expect("create hold invoice").into_inner().bolt11;

	// Initiates the payment; HTLCs are now in flight but the external
	// node holds them. pay_lightning_invoice returns once the HTLCs are
	// sent, not once they settle. The change gets a scheduled refresh,
	// checked once the payment settles.
	let generation = refresh_generation(&wallet);
	wallet.pay_lightning_invoice(invoice, None, false).await
		.expect("pay_lightning_invoice failed");

	wait_for_hold_invoice_accepted(&mut hold_client, payment_hash).await;

	// The payment is pending because the receiver hasn't claimed it yet
	// We report this correctly
	let status = wallet.check_lightning_payment(payment_hash, false).await .expect("no-wait check errored");
	match status {
		LightningSendState::InProgress(pending) => {
			let pending_balance = pending.payment_amount + pending.fee;
			let balance = assert_balance_consistent(&wallet, false).await;
			assert_eq!(balance.spendable, board_amount - pending_balance);
			assert_eq!(balance.pending_lightning_send, pending_balance);
		}
		other => panic!("Payment should be pending was {:?}", other),
	};

	// Wait for the payment to get completed
	let waiter = {
		let wallet = wallet.clone();
		tokio::spawn(async move {
			wallet.check_lightning_payment(payment_hash, true).await
		})
	};

	// We should wait if the invoice isn't settled
	tokio::time::sleep(Duration::from_millis(500)).await;
	assert!(!waiter.is_finished(), "waiting check resolved before settlement");

	// Settle the invoice
	hold_client.settle(hold::SettleRequest {
		payment_preimage: preimage.as_ref().to_vec(),
	}).await.expect("settle hold invoice");

	// ready()'s 2s bound is too tight under BARK_DOUBLE_DRIVE_ACTIONS: steps run twice and the send re-polls every 2s.
	let status = waiter.wait_millis(10_000).await.expect("join waiter");
	match &status {
		Ok(LightningSendState::Paid(invoice)) => {
			assert_eq!(invoice.payment_hash, payment_hash);
			assert_eq!(invoice.preimage, preimage);
		},
		err => panic!("Payment did not succeed: {:?}", err),
	}

	// A subsequent check should return the same cached result
	let new_status =  wallet.check_lightning_payment(payment_hash, false).await.expect("Failed to query lightning send");
	assert_eq!(new_status, status.unwrap());

	let balance = assert_balance_consistent(&wallet, false).await;
	assert_eq!(balance.spendable, board_amount - invoice_amount);
	assert_scheduled_since(&wallet, generation).await;
}

#[tokio::test]
async fn pay_hold_with_near_expiry_inputs_succeeds() {
	let ctx = TestContext::new("bark_sdk/pay_hold_with_near_expiry_inputs_succeeds").await;

	let lightning = ctx.new_lightning_setup("lightningd").await;
	// Short vtxo lifetime keeps the block-advance cheap; absurdly long
	// round interval keeps any background refresh out of the picture.
	let srv = ctx.captaind("server").lightningd(&lightning.internal).cfg(|cfg| {
		cfg.vtxo_lifetime = BlockDelta::new(100);
		cfg.round_interval = Duration::from_secs(86400);
	}).funded(btc(10)).create().await;

	let board_amount = btc(2);
	let wallet = ctx.bark_sdk("bark", &srv)
		.boarded(board_amount)
		.create().await;

	// Push the boarded VTXO past its expiry. An expired VTXO can still fund
	// a lightning payment; it and its change count as needs_refresh. The
	// lightning send used to spuriously fail this scenario because it
	// conflated input-VTXO expiry with HTLC expiry; the fresh HTLC's own
	// CLTV (htlc_send_expiry_delta blocks ahead) is still comfortably far
	// out, so the payment should still settle normally.
	ctx.generate_blocks(98).await;

	lightning.sync().await;

	let preimage = Preimage::random();
	let payment_hash = preimage.compute_payment_hash();
	let invoice_amount = btc(0.5);

	let mut hold_client = lightning.external.hold_client().await;
	let invoice = hold_client.invoice(hold::InvoiceRequest {
		payment_hash: payment_hash.as_ref().to_vec(),
		amount_msat: invoice_amount.to_sat() * 1_000,
		description: Some(hold::invoice_request::Description::Memo(
			"pay_hold_with_expired_inputs_succeeds".into(),
		)),
		min_final_cltv_expiry: Some(18),
		expiry: Some(3600),
		routing_hints: vec![],
	}).await.expect("create hold invoice").into_inner().bolt11;

	wallet.pay_lightning_invoice(invoice, None, false).await
		.expect("pay_lightning_invoice failed");

	wait_for_hold_invoice_accepted(&mut hold_client, payment_hash).await;

	// The payment is pending because the receiver hasn't claimed it yet
	// We report this correctly
	let status = wallet.check_lightning_payment(payment_hash, false).await .expect("no-wait check errored");
	match status {
		LightningSendState::InProgress(pending) => {
			let pending_balance = pending.payment_amount + pending.fee;
			let balance = assert_balance_consistent(&wallet, false).await;
			assert_eq!(balance.needs_refresh, board_amount - pending_balance);
			assert_eq!(balance.pending_lightning_send, pending_balance);
		}
		other => panic!("Payment should be pending was {:?}", other),
	};

	// Wait for the payment to get completed
	let waiter = {
		let wallet = wallet.clone();
		tokio::spawn(async move {
			wallet.check_lightning_payment(payment_hash, true).await
		})
	};

	// We should wait if the invoice isn't settled
	tokio::time::sleep(Duration::from_millis(500)).await;
	assert!(!waiter.is_finished(), "waiting check resolved before settlement");

	// Settle the invoice
	hold_client.settle(hold::SettleRequest {
		payment_preimage: preimage.as_ref().to_vec(),
	}).await.expect("settle hold invoice");

	// ready()'s 2s bound is too tight under BARK_DOUBLE_DRIVE_ACTIONS: steps run twice and the send re-polls every 2s.
	let status = waiter.wait_millis(10_000).await.expect("join waiter");
	match &status {
		Ok(LightningSendState::Paid(invoice)) => {
			assert_eq!(invoice.payment_hash, payment_hash);
			assert_eq!(invoice.preimage, preimage);
		},
		err => panic!("Payment did not succeed: {:?}", err),
	}

	// A subsequent check should return the same cached result
	let new_status =  wallet.check_lightning_payment(payment_hash, false).await.expect("Failed to query lightning send");
	assert_eq!(new_status, status.unwrap());

	let balance = assert_balance_consistent(&wallet, false).await;
	assert_eq!(balance.needs_refresh, board_amount - invoice_amount);
}

#[tokio::test]
async fn pay_hold_refused() {
	let ctx = TestContext::new("bark_sdk/pay_hold_refused").await;

	let lightning = ctx.new_lightning_setup("lightningd").await;
	let srv = ctx.captaind("server").lightningd(&lightning.internal).funded(btc(10)).create().await;

	let board_amount = btc(2);
	let wallet = ctx.bark_sdk("bark", &srv)
		.boarded(board_amount)
		.create().await;

	lightning.sync().await;

	// Build a hold invoice on the external CLN node. We never settle it
	// — instead we cancel, which makes the held HTLC fail back through
	// the route.
	let preimage = Preimage::random();
	let payment_hash = preimage.compute_payment_hash();
	let invoice_amount = btc(0.5);

	let mut hold_client = lightning.external.hold_client().await;
	let invoice = hold_client.invoice(hold::InvoiceRequest {
		payment_hash: payment_hash.as_ref().to_vec(),
		amount_msat: invoice_amount.to_sat() * 1_000,
		description: Some(hold::invoice_request::Description::Memo(
			"sdk_pay_lightning_hold_invoice_fail".into(),
		)),
		min_final_cltv_expiry: Some(18),
		expiry: Some(3600),
		routing_hints: vec![],
	}).await.expect("create hold invoice").into_inner().bolt11;

	wallet.pay_lightning_invoice(invoice, None, false).await
		.expect("pay_lightning_invoice failed");

	// The payment is pending because the receiver hasn't claimed or
	// cancelled it yet; while the HTLC is in flight the locked amount
	// should be tracked as pending lightning send and excluded from
	// spendable.
	let status = wallet.check_lightning_payment(payment_hash, false).await.expect("no-wait check errored");
	match status {
		LightningSendState::InProgress(pending) => {
			let pending_balance = pending.payment_amount + pending.fee;
			let balance = assert_balance_consistent(&wallet, false).await;
			assert_eq!(balance.spendable, board_amount - pending_balance);
			assert_eq!(balance.pending_lightning_send, pending_balance);
		}
		other => panic!("Payment should be pending was {:?}", other),
	};

	// Wait for the payment to resolve
	let waiter = {
		let wallet = wallet.clone();
		tokio::spawn(async move {
			wallet.check_lightning_payment(payment_hash, true).await
		})
	};

	// We should wait if the invoice isn't cancelled
	tokio::time::sleep(Duration::from_millis(500)).await;
	assert!(!waiter.is_finished(), "waiting check resolved before cancel");

	// A cancel that races the HTLC into the hold plugin cancels 0 HTLCs and
	// leaves the HTLC held forever.
	wait_for_hold_invoice_accepted(&mut hold_client, payment_hash).await;

	// The VTXOs the revocation restores get a scheduled refresh.
	let generation = refresh_generation(&wallet);

	// Cancel the hold invoice — the HTLC fails back to the server and
	// bark revokes the HTLC vtxos, restoring the funds.
	hold_client.cancel(hold::CancelRequest {
		payment_hash: payment_hash.as_ref().to_vec(),
	}).await.expect("cancel hold invoice");

	// On failure the LightningSend record is removed once revocation completes, so the state
	// is Unknown. With CLN 26.06, xpay reports the destination failure before CLN's own sendpay
	// row transitions to failed, so captaind's immediate listpays reconciliation still sees
	// Pending and marks the attempt Submitted. It only flips to Failed on the next
	// process_payment_attempts tick. Wait long enough for that under
	// BARK_DOUBLE_DRIVE_ACTIONS + a couple of bark re-poll intervals.
	let status = waiter.wait_millis(40_000).await.expect("join waiter")
		.expect("waiting check errored");
	assert_eq!(status, LightningSendState::Unknown);

	// A subsequent check should also report Unknown
	let new_status = wallet.check_lightning_payment(payment_hash, false).await.expect("Failed to query lightning send");
	assert_eq!(new_status, LightningSendState::Unknown);

	// After revocation the HTLC vtxos come back as spendable
	let balance = assert_balance_consistent(&wallet, false).await;
	assert_eq!(balance.spendable, board_amount);
	assert_eq!(balance.pending_lightning_send, btc(0));
	assert_scheduled_since(&wallet, generation).await;
}

/// Any integrator should be able to claim a lightning receive off the raw mailbox stream
/// alone, without depending on bark's own background sync loop or any particular sync method:
/// create an invoice, wait on the mailbox stream for the incoming-HTLC notification, then call
/// `try_claim_lightning_receive` once. No daemon and no background syncing runs, so that single
/// claim call has to complete the receive on its own.
#[tokio::test]
async fn receive_claim_on_mailbox_notification() {
	let ctx = TestContext::new("bark_sdk/receive_claim_on_mailbox_notification").await;

	let lightning = ctx.new_lightning_setup("lightningd").await;
	let srv = ctx.captaind("server").lightningd(&lightning.internal).funded(btc(10)).create().await;
	srv.wait_for_vtxopool(&ctx).await;

	let wallet = ctx.bark_sdk("bark", &srv)
		.cfg(|cfg| cfg.daemon.manual_sync = true)
		.create().await;

	lightning.sync().await;

	let invoice_amount = btc(0.5);
	let invoice = wallet.bolt11_invoice(invoice_amount, None, None).await
		.expect("creating invoice");
	let payment_hash = PaymentHash::from(&invoice);

	// Subscribe to the mailbox stream before the payment arrives.
	let mut mailbox = wallet.subscribe_mailbox_messages(None).await
		.expect("subscribing to mailbox stream");

	let generation = refresh_generation(&wallet);
	let (pay_result, claim_result) = tokio::join!(
		lightning.external.try_pay_bolt11(invoice.to_string()),
		async {
			// Wait for the server's incoming-payment notification.
			loop {
				let msg = mailbox.next().wait_millis(10_000).await
					.expect("mailbox stream ended before notification")
					.expect("mailbox stream error");
				if let Some(MailboxMsg::IncomingLightningPayment(m)) = msg.message {
					assert_eq!(m.payment_hash, payment_hash.to_vec(),
						"notification for unexpected payment");
					break;
				}
			}
			wallet.try_claim_lightning_receive(payment_hash, false).await
		},
	);

	let state = claim_result.expect("try_claim_lightning_receive errored");
	assert!(matches!(state, LightningReceiveState::Settled(_)),
		"receive should be settled after the claim, got {:?}", state);

	pay_result.expect("lightning payment failed");

	let movements = wallet.history().await.expect("movements");
	let recv_mvt = movements.iter()
		.find(|m| m.subsystem.is_subsystem(Subsystem::LIGHTNING_RECEIVE))
		.expect("no lightning receive movement");
	assert_eq!(recv_mvt.status, MovementStatus::Successful,
		"lightning receive movement should be successful, got {:?}", recv_mvt.status);

	let balance = assert_balance_consistent(&wallet, false).await;
	assert_eq!(balance.spendable, invoice_amount);

	// The received VTXOs get a scheduled refresh.
	assert_scheduled_since(&wallet, generation).await;
}

/// A chain tip update after the server commits to the grant must not make the
/// Lightning receive claim fail.
#[tokio::test]
async fn receive_claim_succeeds_after_server_commits_to_grant() {
	let ctx = TestContext::new(
		"bark_sdk/receive_claim_succeeds_after_server_commits_to_grant",
	).await;

	let lightning = ctx.new_lightning_setup("lightningd").await;
	let srv = ctx.captaind("server").lightningd(&lightning.internal)
		.funded(btc(10)).create().await;
	srv.wait_for_vtxopool(&ctx).await;

	/// This proxy forwards the first prepare request so the server commits to
	/// the grant. It then holds the response while the test advances the chain tip.
	#[derive(Clone)]
	struct HoldCommittedGrant {
		held: Arc<AtomicBool>,
		committed: Arc<tokio::sync::Notify>,
		release: Arc<tokio::sync::Notify>,
	}

	#[async_trait::async_trait]
	impl captaind::proxy::ArkRpcProxy for HoldCommittedGrant {
		async fn prepare_lightning_receive_claim(
			&self,
			upstream: &mut ArkClient,
			req: protos::PrepareLightningReceiveClaimRequest,
		) -> Result<protos::PrepareLightningReceiveClaimResponse, tonic::Status> {
			let response = upstream.prepare_lightning_receive_claim(req).await?.into_inner();
			if !self.held.swap(true, Ordering::SeqCst) {
				self.committed.notify_one();
				self.release.notified().await;
			}
			Ok(response)
		}
	}

	let committed = Arc::new(tokio::sync::Notify::new());
	let release = Arc::new(tokio::sync::Notify::new());
	let proxy = srv.start_proxy_no_mailbox(HoldCommittedGrant {
		held: Arc::new(AtomicBool::new(false)),
		committed: committed.clone(),
		release: release.clone(),
	}).await;

	let wallet = ctx.bark_sdk("bark", &proxy)
		.cfg(|cfg| cfg.daemon.manual_sync = true)
		.create().await;

	lightning.sync().await;

	let invoice_amount = btc(0.5);
	let invoice = wallet.bolt11_invoice(invoice_amount, None, None).await
		.expect("create invoice");
	let payment_hash = PaymentHash::from(&invoice);

	tokio::join!(
		async {
			tokio::time::timeout(Duration::from_secs(120),
				lightning.external.try_pay_bolt11(invoice.to_string()),
			).await.expect("Lightning payment timed out")
				.expect("Lightning payment failed");
		},
		async {
			let state = wallet.try_claim_lightning_receive(payment_hash, true).await
				.expect("claim Lightning receive");
			assert!(matches!(state, LightningReceiveState::Settled(_)),
				"receive must settle after the chain tip advances, got {:?}", state);
		},
		async {
			committed.notified().wait_millis(60_000).await;
			// Keep in sync with LIGHTNING_POST_PREPARE_CLAIM_DELTA.
			ctx.generate_blocks(2).await;
			release.notify_one();
		},
	);

	let balance = assert_balance_consistent(&wallet, false).await;
	assert_eq!(balance.spendable, invoice_amount);
}

/// The cooperative claim and the server's hold settler both settle the hold
/// invoice off the same preimage, so either can get there first. Settling the
/// invoice out of band before the claim forces the losing case: the claim
/// must still hand over the claim vtxos rather than fail on the hold plugin's
/// "no HTLCs to settle".
#[tokio::test]
async fn receive_claim_after_hold_invoice_already_settled() {
	let ctx = TestContext::new("bark_sdk/receive_claim_after_hold_invoice_already_settled").await;

	let lightning = ctx.new_lightning_setup("lightningd").await;
	let srv = ctx.captaind("server").lightningd(&lightning.internal).funded(btc(10)).create().await;
	srv.wait_for_vtxopool(&ctx).await;

	let wallet = ctx.bark_sdk("bark", &srv)
		.cfg(|cfg| cfg.daemon.manual_sync = true)
		.create().await;

	lightning.sync().await;

	let invoice_amount = btc(0.5);
	let invoice = wallet.bolt11_invoice(invoice_amount, None, None).await
		.expect("creating invoice");
	let payment_hash = PaymentHash::from(&invoice);
	let preimage = wallet.lightning_receive_checkpoint(payment_hash).await
		.expect("fetching receive checkpoint")
		.expect("receive checkpoint should exist")
		.payment_preimage;

	let mut hold_client = lightning.internal.hold_client().await;

	// Subscribe before the payment arrives.
	let mut mailbox = wallet.subscribe_mailbox_messages(None).await
		.expect("subscribing to mailbox stream");

	let (pay_result, claim_result) = tokio::join!(
		lightning.external.try_pay_bolt11(invoice.to_string()),
		async {
			// The server posts the incoming-payment notification only after
			// it has registered the acceptance, so settling after it keeps
			// the server able to hand over the claim vtxos.
			loop {
				let msg = mailbox.next().wait_millis(10_000).await
					.expect("mailbox stream ended before notification")
					.expect("mailbox stream error");
				if let Some(MailboxMsg::IncomingLightningPayment(_)) = msg.message {
					break;
				}
			}

			// Stand in for the hold settler getting there first.
			hold_client.settle(hold::SettleRequest {
				payment_preimage: preimage.as_ref().to_vec(),
			}).await.expect("settling the hold invoice out of band");

			wallet.try_claim_lightning_receive(payment_hash, true).await
		},
	);

	let state = claim_result.expect("try_claim_lightning_receive errored");
	assert!(matches!(state, LightningReceiveState::Settled(_)),
		"receive should be settled after the claim, got {:?}", state);

	pay_result.expect("lightning payment failed");

	let balance = assert_balance_consistent(&wallet, false).await;
	assert_eq!(balance.spendable, invoice_amount);
}

#[tokio::test]
async fn pay_with_retry_for() {
	let ctx = TestContext::new("bark_sdk/pay_with_retry_for").await;

	let lightning = ctx.new_lightning_setup("lightningd").await;
	let srv = ctx.captaind("server").lightningd(&lightning.internal).funded(btc(10)).create().await;

	let board_amount = btc(2);
	let wallet = ctx.bark_sdk("bark", &srv)
		.boarded(board_amount)
		.create().await;

	lightning.sync().await;

	let max = srv.config().cln_xpay_max_retry_for;

	// The server keeps the time on the attempt, which the xpay monitor waits
	// out before reconciling it. 0 makes a single attempt, and a time above
	// the maximum is capped to it.
	let db = Db::connect(&srv.config().postgres).await.expect("connect to server db");
	let one_sec = Duration::from_secs(1);
	for (retry_for, expected) in [
		(Duration::ZERO, Duration::ZERO),
		(max - one_sec, max - one_sec),
		(max + one_sec, max),
	] {
		let invoice = lightning.external.invoice(Some(btc(0.1)), format!("pay-{:?}", retry_for), "pay").await;
		let opts = LightningSendOptions::default().wait(true).retry_for(Some(retry_for));
		let invoice = wallet.pay_lightning_invoice_with(invoice, None, opts).await
			.expect("pay_lightning_invoice failed");

		let attempt = db.read(async |t|
			t.get_latest_payment_attempt_by_payment_hash(invoice.payment_hash()).await
		).await.expect("db read").expect("payment attempt");
		assert_eq!(attempt.retry_for, Some(expected));
	}
}

/// A mailbox proxy whose subscriptions can be cut and refused on demand,
/// standing in for a connection that died underneath the wallet.
#[derive(Clone)]
struct InterruptibleMailbox {
	down: watch::Sender<bool>,
	/// Counts the subscriptions that reached the server.
	subscriptions: watch::Sender<usize>,
	/// Counts the subscriptions refused while the mailbox was down.
	refused: watch::Sender<usize>,
}

impl InterruptibleMailbox {
	/// Wait until more than `count` subscriptions reached the server.
	async fn wait_for_subscriptions_above(&self, count: usize) {
		self.subscriptions.subscribe().wait_for(|n| *n > count).await
			.expect("sender is alive");
	}

	/// Wait until more than `count` subscriptions were refused.
	async fn wait_for_refused_above(&self, count: usize) {
		self.refused.subscribe().wait_for(|n| *n > count).await
			.expect("sender is alive");
	}
}

#[async_trait::async_trait]
impl captaind::proxy::MailboxRpcProxy for InterruptibleMailbox {
	async fn subscribe_mailbox(
		&self, upstream: &mut MailboxClient, req: protos::mailbox_server::MailboxRequest,
	) -> Result<Box<
		dyn Stream<Item = Result<protos::mailbox_server::MailboxMessage, tonic::Status>> + Unpin + Send + 'static
	>, tonic::Status> {
		let mut down = self.down.subscribe();
		if *down.borrow() {
			self.refused.send_modify(|n| *n += 1);
			return Err(tonic::Status::unavailable("mailbox is down"));
		}

		let stream = upstream.subscribe_mailbox(req).await?.into_inner();
		self.subscriptions.send_modify(|n| *n += 1);
		let cut = async move {
			let _ = down.wait_for(|down| *down).await;
		};
		Ok(Box::new(Box::pin(stream.take_until(cut))))
	}
}

/// Wait until the spendable balance of `wallet` is `expected`, checking
/// again on every notification.
///
/// A receive stores its VTXOs before it dispatches its movement, so the
/// notification that comes with a receive finds the balance updated.
async fn wait_for_spendable(
	wallet: &bark::Wallet,
	notifications: &mut bark::NotificationStream,
	expected: Amount,
) {
	loop {
		let balance = wallet.balance().await.expect("wallet balance");
		if balance.spendable == expected {
			break;
		}
		notifications.next().await.expect("notification stream ended");
	}
}

/// The daemon's mailbox subscription is what notices incoming payments.
/// When it breaks, the daemon must resubscribe shortly after the mailbox
/// is back.
#[tokio::test]
async fn daemon_recovers_from_broken_mailbox_stream() {
	let ctx = TestContext::new("bark_sdk/daemon_recovers_from_broken_mailbox_stream").await;
	let srv = ctx.captaind("server").create().await;

	let mailbox = InterruptibleMailbox {
		down: watch::channel(false).0,
		subscriptions: watch::channel(0).0,
		refused: watch::channel(0).0,
	};
	let down = mailbox.down.clone();
	let proxy = srv.start_proxy_with_mailbox((), mailbox.clone()).await;

	let sender = ctx.bark_sdk("sender", &srv)
		.boarded(sat(400_000))
		.create().await;
	// Long enough that nothing in this test can happen on the sync interval.
	// Sync passes only run when a new block arrives, which relies on the
	// ZMQ tip notifications of the bitcoind backend.
	let sync_interval = Duration::from_secs(24 * 60 * 60);
	let wallet = ctx.bark_sdk("bark", &proxy)
		.cfg(move |cfg| cfg.daemon.sync_interval_secs = sync_interval.as_secs())
		.create().await;

	let mut notifications = wallet.subscribe_notifications();

	// The startup sync reads the mailbox before the daemon subscribes, so
	// only an observed subscription proves there is a stream to cut. The
	// periodic sync does not read the mailbox, so only the stream delivers
	// arkoors from here on.
	mailbox.wait_for_subscriptions_above(0).wait(wait_timeout()).await;
	let address = wallet.new_address().await.expect("new address");
	sender.send_arkoor_payment(&address, sat(100_000)).await.expect("first arkoor send");
	wait_for_spendable(&wallet, &mut notifications, sat(100_000)).ready().await;

	// Cut the subscription and refuse new ones until the daemon tried again.
	// The daemon resubscribes within a few reconnect backoff steps once the
	// mailbox is back, and a payment sent after that arrives right away.
	let subscriptions = *mailbox.subscriptions.borrow();
	let refused = *mailbox.refused.borrow();
	down.send_replace(true);
	mailbox.wait_for_refused_above(refused).wait(Duration::from_secs(10)).await;
	down.send_replace(false);
	mailbox.wait_for_subscriptions_above(subscriptions).wait(Duration::from_secs(10)).await;

	let address = wallet.new_address().await.expect("new address");
	sender.send_arkoor_payment(&address, sat(50_000)).await.expect("second arkoor send");
	wait_for_spendable(&wallet, &mut notifications, sat(150_000)).ready().await;

	assert_balance_consistent(&wallet, false).await;
}

/// Without a mailbox subscription, the daemon's sync passes must still
/// claim a lightning receive, so the payer is not left waiting on an
/// incoming-payment notification that never arrives.
#[tokio::test]
async fn daemon_claims_lightning_receive_while_mailbox_is_down() {
	let ctx = TestContext::new("bark_sdk/daemon_claims_lightning_receive_while_mailbox_is_down").await;

	let lightning = ctx.new_lightning_setup("lightningd").await;
	let srv = ctx.captaind("server").lightningd(&lightning.internal).funded(btc(10)).create().await;
	srv.wait_for_vtxopool(&ctx).await;

	// The mailbox refuses every subscription for the whole test.
	let mailbox = InterruptibleMailbox {
		down: watch::channel(true).0,
		subscriptions: watch::channel(0).0,
		refused: watch::channel(0).0,
	};
	let proxy = srv.start_proxy_with_mailbox((), mailbox).await;

	// bitcoind notifies the daemon of a new block over ZMQ, so there the
	// sync interval is long enough that only a new block triggers a sync
	// pass. The other chain sources have no such notification: the daemon
	// polls their tip on the sync interval, so the passes run on it.
	let block_triggered = ctx.electrs.is_none();
	let sync_interval = if block_triggered {
		Duration::from_secs(24 * 60 * 60)
	} else {
		Duration::from_secs(3)
	};
	let wallet = ctx.bark_sdk("bark", &proxy)
		.cfg(move |cfg| cfg.daemon.sync_interval_secs = sync_interval.as_secs())
		.create().await;
	lightning.sync().await;

	let mut notifications = wallet.subscribe_notifications();

	// The payment resolves once the wallet reveals the preimage, which is up
	// to a sync pass. A pass finds nothing to claim until the server has
	// registered the HTLCs its node accepted, so a block is mined every few
	// seconds to trigger more of them where a new block does so.
	let invoice_amount = sat(200_000);
	let invoice = wallet.bolt11_invoice(invoice_amount, None, None).await
		.expect("creating invoice");
	let payment_hash = PaymentHash::from(&invoice);
	let claim_deadline = async {
		lightning.internal.wait_for_hold_invoice_accepted(payment_hash).await;
		for _ in 0..10 {
			if block_triggered {
				ctx.generate_blocks(1).await;
			}
			tokio::time::sleep(Duration::from_secs(3)).await;
		}
	};
	tokio::select! {
		result = lightning.external.try_pay_bolt11(invoice.to_string()) => {
			result.expect("lightning payment failed");
		},
		() = claim_deadline => panic!("lightning receive not claimed after ten sync passes"),
	}
	wait_for_spendable(&wallet, &mut notifications, invoice_amount).ready().await;

	assert_balance_consistent(&wallet, false).await;
}

fn has_htlc_send_vtxo(req: &protos::RegisterVtxoTransactionsRequest) -> bool {
	req.vtxos.iter().any(|raw| {
		let vtxo = Vtxo::<Full>::deserialize(raw).expect("decode vtxo");
		matches!(vtxo.policy(), VtxoPolicy::ServerHtlcSend(_))
	})
}

/// Refuses HTLC vtxo registrations while `refuse` is set, and acknowledges
/// the next `drop_count` ones without forwarding them.
#[derive(Clone)]
struct HtlcRegistrationProxy {
	refuse: Arc<AtomicBool>,
	drop_count: Arc<AtomicUsize>,
}

#[async_trait::async_trait]
impl captaind::proxy::ArkRpcProxy for HtlcRegistrationProxy {
	async fn register_vtxo_transactions(
		&self, upstream: &mut ArkClient, req: protos::RegisterVtxoTransactionsRequest,
	) -> Result<protos::Empty, tonic::Status> {
		if has_htlc_send_vtxo(&req) {
			if self.refuse.load(Ordering::SeqCst) {
				return Err(tonic::Status::invalid_argument("proxy: registration refused"));
			}
			if self.drop_count.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1)).is_ok() {
				return Ok(protos::Empty {});
			}
		}
		Ok(upstream.register_vtxo_transactions(req).await?.into_inner())
	}
}

/// A send whose HTLC registration is refused completes once the server accepts
/// it, and a send whose HTLCs the server never registered is revoked and refunded.
#[tokio::test]
async fn pay_survives_failed_htlc_registration() {
	let ctx = TestContext::new("bark_sdk/pay_survives_failed_htlc_registration").await;

	let lightning = ctx.new_lightning_setup("lightningd").await;
	let srv = ctx.captaind("server").lightningd(&lightning.internal).funded(btc(10)).create().await;
	let refuse = Arc::new(AtomicBool::new(false));
	let drop_count = Arc::new(AtomicUsize::new(0));
	let proxy = srv.start_proxy_no_mailbox(HtlcRegistrationProxy {
		refuse: refuse.clone(),
		drop_count: drop_count.clone(),
	}).await;

	let board_amount = btc(2);
	let wallet = ctx.bark_sdk("bark", &proxy)
		.cfg(|cfg| cfg.daemon.manual_sync = true)
		.boarded(board_amount)
		.create().await;

	lightning.sync().await;

	let paid_amount = btc(0.5);
	let invoice = lightning.external.invoice(Some(paid_amount), "htlc-registration-refused", "pay").await;
	let invoice = Invoice::from_str(&invoice).expect("parse invoice");

	refuse.store(true, Ordering::SeqCst);
	wallet.pay_lightning_invoice(invoice.clone(), None, false).await
		.expect_err("the send must not continue with unregistered HTLCs");

	refuse.store(false, Ordering::SeqCst);
	let state = wallet.check_lightning_payment(invoice.payment_hash(), true)
		.wait_millis(30_000).await.expect("check payment");
	assert!(matches!(state, LightningSendState::Paid(_)), "state: {state:?}");

	let invoice = lightning.external.invoice(Some(btc(0.5)), "htlc-never-registered", "pay").await;
	let invoice = Invoice::from_str(&invoice).expect("parse invoice");

	drop_count.store(action_drive_factor(), Ordering::SeqCst);
	wallet.pay_lightning_invoice(invoice.clone(), None, false).await
		.expect("the refused payment is revoked");

	let state = wallet.check_lightning_payment(invoice.payment_hash(), false).await
		.expect("check payment");
	assert_eq!(state, LightningSendState::Unknown);

	let balance = assert_balance_consistent(&wallet, false).await;
	assert_eq!(balance.spendable, board_amount - paid_amount);
	assert_eq!(balance.pending_lightning_send, btc(0));
}
