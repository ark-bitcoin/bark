use std::collections::HashSet;
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bitcoin::Amount;
use bitcoin::hashes::{sha256, Hash};
use bitcoin::hex::DisplayHex;
use bitcoin::secp256k1::Keypair;
use futures::future::join_all;
use log::{info, trace};

use ark::{ProtocolEncoding, Vtxo, SECP};
use ark::lightning::PaymentHash;
use bitcoin_ext::{BlockDelta, BlockHeight};
use bitcoin_ext::rpc::RpcApi;
use ark::arkoor::ArkoorDestination;
use ark::attestations::{ArkoorCosignAttestation, LightningReceiveClaimAttestation};
use ark::vtxo::Full;
use ark::vtxo::TapScriptClause;
use ark::vtxo::policy::VtxoPolicyKind;
use bark::Wallet;
use bark::lightning_invoice::{Bolt11Invoice, Currency, InvoiceBuilder, PaymentSecret};
use bark_json::primitives::{VtxoStateInfo, WalletVtxoInfo};
use server_log::{LightningReceiveCanceled, LightningReceiveKeptCommitted};
use server_rpc::protos;
use server::database::Db;
use server::database::htlc_vtxo::HtlcDirection;
use server::database::xpay;
use server::vtxopool::VtxoTarget;

use ark_testing::{Bark, Captaind, TestContext, btc, lightning_test, require_bark_version, sat};
use ark_testing::constants::{BOARD_CONFIRMATIONS, ROUND_CONFIRMATIONS};
use ark_testing::context::LightningPaymentSetup;
use ark_testing::daemon::captaind::{self, ArkClient};
use ark_testing::util::{poll_interval, wait_timeout, FutureExt, ToAltString};
use ark_testing::exit::complete_exit;
use bitcoin_ext::AmountExt;

use cln_rpc::plugins::hold;


/// Asserts that every unspent entry in `vtxo_pool` (`spent_at IS NULL`)
/// references a `vtxo` row with `spend_state = 'pool'`.
async fn assert_vtxopool_consistency_db(db: &Db) {
	let bad = db.read(async |t| {
		let rows = t.query("
			SELECT vtxo.vtxo_id, vtxo.spend_state::text
			FROM vtxo_pool
			JOIN vtxo ON vtxo.vtxo_id = vtxo_pool.vtxo_id
			WHERE vtxo_pool.spent_at IS NULL AND vtxo.spend_state != 'pool'
		", &[]).await?;
		Ok(rows.into_iter()
			.map(|r| (r.get::<_, String>(0), r.get::<_, String>(1)))
			.collect::<Vec<_>>())
	}).await.unwrap();
	assert!(bad.is_empty(),
		"vtxo_pool entries with spent_at IS NULL must have spend_state = 'pool'; got: {:?}",
		bad);
}

/// The number of HTLC-receive VTXOs the server has ever allocated.
async fn count_htlc_recv_vtxos(db: &Db) -> usize {
	db.read(async |t| {
		let row = t.query_one("
			SELECT COUNT(*) FROM vtxo WHERE policy_type = 'server-htlc-receive-v1'
		", &[]).await?;
		Ok(row.get::<_, i64>(0) as usize)
	}).await.unwrap()
}

async fn assert_vtxopool_consistency(srv: &Captaind) {
	let pg_cfg = srv.config().postgres.clone();
	let db = Db::connect(&pg_cfg).await.unwrap();
	assert_vtxopool_consistency_db(&db).await;
}

/// The HTLC-send vtxos `client` holds for `payment_hash`.
async fn htlc_send_vtxo_ids(
	client: &Wallet,
	payment_hash: ark::lightning::PaymentHash,
) -> Vec<ark::VtxoId> {
	let ids = client.all_vtxos().await.unwrap()
		.into_iter()
		.filter_map(|wv| {
			let pol = wv.vtxo.policy().as_server_htlc_send()?;
			(pol.payment_hash == payment_hash).then(|| wv.vtxo.id())
		})
		.collect::<Vec<ark::VtxoId>>();
	assert!(!ids.is_empty(), "the payment should have left HTLC vtxos in the wallet");
	ids
}

/// Force-release the HTLC vtxos back to `Spendable`, whichever holder
/// currently owns each lock, so a test can drive them through spend paths
/// the client would normally refuse. Already-Spendable vtxos are left
/// alone.
async fn force_unlock_htlc_vtxos(client: &Wallet, vtxo_ids: &[ark::VtxoId]) {
	let states: std::collections::HashMap<_, _> = client.all_vtxos().await.unwrap()
		.into_iter().map(|wv| (wv.vtxo.id(), wv.state)).collect();
	for id in vtxo_ids {
		let holder = match states.get(id) {
			Some(bark::vtxo::VtxoState::Locked { holder }) => holder.clone(),
			Some(bark::vtxo::VtxoState::Spendable) => continue,
			other => panic!("expected HTLC vtxo {id} to be Locked or Spendable, was {other:?}"),
		};
		client.unlock_vtxos([*id], holder).await
			.expect("it should be able to unlock vtxos on the db");
	}
}

/// Build a "claim all" revocation request from the HTLC-send vtxos `client`
/// still holds for `payment_hash`, send it straight to the server, and return
/// the error the server responds with (the caller asserts on it).
async fn request_htlc_revocation(
	srv: &Captaind,
	client: &Wallet,
	payment_hash: ark::lightning::PaymentHash,
) -> tonic::Status {
	try_request_htlc_revocation(srv, client, payment_hash).await
		.expect_err("server should refuse revocation for a settled payment")
}

/// Like [request_htlc_revocation], but returns whether the server cosigned.
async fn try_request_htlc_revocation(
	srv: &Captaind,
	client: &Wallet,
	payment_hash: ark::lightning::PaymentHash,
) -> Result<(), tonic::Status> {
	let htlc_vtxo_ids = htlc_send_vtxo_ids(client, payment_hash).await;

	let mut htlc_vtxos = Vec::with_capacity(htlc_vtxo_ids.len());
	let mut keypairs = Vec::with_capacity(htlc_vtxo_ids.len());
	for id in &htlc_vtxo_ids {
		let vtxo = client.get_full_vtxo(*id).await.unwrap();
		keypairs.push(client.get_vtxo_key(&vtxo).await.unwrap());
		htlc_vtxos.push(vtxo);
	}
	revoke_htlc_vtxos(srv, htlc_vtxos, &keypairs).await
}

/// Send a "claim all" revocation of `htlc_vtxos`, signed with `keypairs`,
/// straight to the server.
async fn revoke_htlc_vtxos(
	srv: &Captaind,
	htlc_vtxos: Vec<Vtxo<Full>>,
	keypairs: &[Keypair],
) -> Result<(), tonic::Status> {
	// Any pubkey works for the revocation output; the tests never claim it.
	let revocation_pubkey =
		Keypair::new(&SECP, &mut bip39::rand::thread_rng()).public_key();
	let builder = ark::arkoor::package::ArkoorPackageBuilder::new_claim_all(
		htlc_vtxos,
		ark::VtxoPolicy::new_pubkey(revocation_pubkey),
	).unwrap().generate_user_nonces(keypairs).unwrap();

	let cosign_request =
		protos::ArkoorPackageCosignRequest::from(builder.cosign_request());

	let mut srv_rpc = srv.get_public_rpc().await;
	srv_rpc.request_lightning_pay_htlc_revocation(cosign_request).await.map(|_| ())
}


/// Verify that the server extracts preimages from on-chain HTLC spends
/// and uses them to settle invoices.
///
/// The proxy blocks cooperative settlement, so bark explicitly exits the
/// HTLC VTXOs. The exit publishes the HTLC preimage on-chain, which the
/// server's HtlcSettler extracts to settle the hold invoice.
async fn server_settles_invoice_from_on_chain_htlc_preimage(
	ctx: &TestContext,
	_lightning: &LightningPaymentSetup,
	srv: &Captaind,
	pay: impl AsyncFn(String),
) {
	require_bark_version!(> "0.5.0");

	// Block cooperative settlement so the only path to settle
	// the hold invoice is via on-chain preimage extraction.
	#[derive(Clone)]
	struct BlockCooperativeSettlement;
	#[async_trait::async_trait]
	impl captaind::proxy::ArkRpcProxy for BlockCooperativeSettlement {
		async fn claim_lightning_receive(
			&self,
			_upstream: &mut ArkClient,
			req: server_rpc::protos::ClaimLightningReceiveRequest,
		) -> Result<server_rpc::protos::ArkoorPackageCosignResponse, tonic::Status> {
			info!("payment preimage: {}", req.payment_preimage.as_hex());
			Err(tonic::Status::invalid_argument("Blocked cooperative settlement"))
		}
	}

	let proxy = srv.start_proxy_no_mailbox(BlockCooperativeSettlement).await;

	// bark_recv connects through the proxy so cooperative settlement is blocked,
	// so the claim fails; the test then exits the HTLC VTXOs explicitly.
	let bark_recv = ctx.bark("bark-recv", &proxy.address).funded(btc(3)).create().await;
	bark_recv.board(btc(2)).await;
	ctx.generate_blocks(BOARD_CONFIRMATIONS).await;
	bark_recv.sync().await;

	let invoice_info = bark_recv.bolt11_invoice(btc(1)).await;

	srv.wait_for_vtxopool(&ctx).await;

	// pay and receive must be concurrent: pay blocks until the server
	// settles the hold invoice (which only happens after the on-chain exit
	// reveals the preimage).
	tokio::join!(
		pay(invoice_info.invoice.clone()),
		async {
			// Proxy blocks cooperative settlement, so this errors
			let _ = bark_recv.try_lightning_receive(&invoice_info.invoice).await;

			// The failed claim no longer starts an exit on its own; explicitly
			// exit the HTLC VTXOs so the preimage is published on-chain.
			let invoice = Bolt11Invoice::from_str(&invoice_info.invoice).unwrap();
			bark_recv.client().await.attempt_lightning_receive_exit(&invoice).await.unwrap();

			bark_recv.sync().await;
			assert!(!bark_recv.list_exits().await.is_empty(), "Expected exit to be started");

			info!("Doing exit...");
			complete_exit(&ctx, &bark_recv).await;

			bark_recv.claim_all_exits(bark_recv.get_onchain_address().await).await;
			ctx.generate_blocks(1).await;
		},
	);

	assert_vtxopool_consistency(srv).await;
}
lightning_test!(server_settles_invoice_from_on_chain_htlc_preimage, watchmand, |cfg| {
	// Use a long receive_htlc_forward_timeout so hold invoices stay alive
	// while the exit is driven to completion on-chain.
	cfg.receive_htlc_forward_timeout = Duration::from_secs(5 * 60);
	// To make sure we don't sweep the vtxo before user can broadcast preimage
	cfg.vtxopool.vtxo_lifetime = BlockDelta::new(2048);
});

/// The server must refuse `request_lightning_pay_htlc_revocation` for a
/// payment that has already settled.
///
/// 1. An external invoice is created.
/// 2. bark pays it normally; the payment settles and the preimage is
///    persisted as a paid invoice.
/// 3. We build a fresh revocation request against the (now-spent) HTLC
///    vtxos and call the server's revocation RPC directly. The server
///    must refuse with `InvalidArgument`. The preimage is never included
///    in the error message (it's a bearer secret; per the policy in
///    server-log/src/msgs/lightning.rs it must not appear in log output
///    or RPC responses).
#[tokio::test]
async fn reject_revocation_on_successful_lightning_payment() {
	require_bark_version!(> "0.5.0");

	let ctx = TestContext::new("server/reject_revocation_on_successful_lightning_payment").await;

	let lightning = ctx.new_lightning_setup("lightningd").await;
	let srv = ctx.captaind("server").lightningd(&lightning.internal).create().await;

	let bark_1 = ctx.bark("bark-1", &srv).funded(btc(7)).create().await;
	bark_1.board(btc(5)).await;
	ctx.generate_blocks(BOARD_CONFIRMATIONS).await;

	// 1. External invoice.
	let invoice = lightning.external.invoice(
		Some(btc(2)), "test_payment", "A test payment",
	).await;
	lightning.sync().await;

	// 2. bark pays it successfully end-to-end.
	bark_1.try_pay_lightning(&invoice, None, true).await.unwrap();
	let payment_hash: ark::lightning::PaymentHash =
		Bolt11Invoice::from_str(&invoice).unwrap().into();
	let client = bark_1.client().await;
	assert!(
		client.is_invoice_paid(payment_hash).await.unwrap(),
		"payment should have settled",
	);

	// 3. Build a fresh revocation request from the (now-spent) HTLC vtxos
	// still in bark's DB and send it directly to the server.
	let status = request_htlc_revocation(&srv, &client, payment_hash).await;

	assert_eq!(status.code(), tonic::Code::InvalidArgument);
	assert!(
		status.message().contains("invoice has already been paid"),
		"unexpected server response: {status:?}",
	);
	assert!(
		!status.message().to_lowercase().contains("preimage"),
		"preimage must not appear in the error message",
	);
}

/// Revocation must be refused whenever the invoice is settled, even if the
/// recorded payment-attempt status has diverged from the settlement. The
/// settler (the `htlc_settlement` table) is the source of truth, not the
/// status: the node can settle without the status write committing.
///
/// This locks the fix from commit 1c1613335. With the old code, a status that
/// on its own permits revocation (here, `failed`) would let the server sign the
/// revocation and refund a payment that actually went through: a double-pay.
///
/// Note this exercises the settler gate as a whole (the early `is_settled`
/// bail fires first, since the settlement row is left intact): it pins that the
/// settler, not the attempt status, decides. Isolating the in-write-tx recheck
/// specifically would need a settlement committed between the two checks within
/// a single request, which isn't reproducible without fault injection.
#[tokio::test]
async fn reject_revocation_when_settled_but_status_regressed() {
	require_bark_version!(> "0.5.0");

	let ctx = TestContext::new("server/reject_revocation_when_settled_but_status_regressed").await;

	let lightning = ctx.new_lightning_setup("lightningd").await;
	let srv = ctx.captaind("server").lightningd(&lightning.internal).create().await;

	let bark_1 = ctx.bark("bark-1", &srv).funded(btc(7)).create().await;
	bark_1.board(btc(5)).await;
	ctx.generate_blocks(BOARD_CONFIRMATIONS).await;

	let invoice = lightning.external.invoice(
		Some(btc(2)), "test_payment", "A test payment",
	).await;
	lightning.sync().await;

	bark_1.try_pay_lightning(&invoice, None, true).await.unwrap();
	let payment_hash: ark::lightning::PaymentHash =
		Bolt11Invoice::from_str(&invoice).unwrap().into();
	let client = bark_1.client().await;
	assert!(
		client.is_invoice_paid(payment_hash).await.unwrap(),
		"payment should have settled",
	);

	// Force the attempt status to diverge from the settlement: the preimage
	// stays in htlc_settlement, but the status regresses to `failed`, which on
	// its own would make the attempt eligible for revocation.
	let db = Db::connect(&srv.config().postgres.clone()).await.unwrap();
	db.write(async |t| {
		t.query(
			"UPDATE lightning_payment_attempt SET status = 'failed', updated_at = NOW() WHERE payment_hash = $1",
			&[&payment_hash.to_string()],
		).await?;
		Ok(())
	}).await.unwrap();

	// Build a fresh revocation request from the (now-spent) HTLC vtxos still in
	// bark's DB and send it directly to the server.
	let status = request_htlc_revocation(&srv, &client, payment_hash).await;

	assert_eq!(status.code(), tonic::Code::InvalidArgument);
	assert!(
		status.message().contains("invoice has already been paid"),
		"unexpected server response: {status:?}",
	);
	assert!(
		!status.message().to_lowercase().contains("preimage"),
		"preimage must not appear in the error message",
	);
}

/// The invoice-expiry sweep used to cancel an `HtlcsReady` intra-ark receive
/// and fail the payer's attempt, which made the HTLC-send vtxos revocable
/// while the payee still held the granted HTLC-recv vtxos. The sweep must
/// leave such a receive alone until the HTLC-recv vtxos expired.
#[tokio::test]
async fn intra_ark_invoice_expiry_after_grant_does_not_allow_revoke() {
	let ctx = TestContext::new("server/intra_ark_invoice_expiry_after_grant_does_not_allow_revoke").await;

	let lightning = ctx.new_lightning_setup("lightningd").await;

	let invoice_expiry = Duration::from_secs(15);
	let srv = ctx.captaind("server").lightningd(&lightning.internal).cfg(move |cfg| {
		cfg.invoice_expiry = invoice_expiry;
		cfg.invoice_check_interval = Duration::from_secs(1);
	}).create().await;
	ctx.fund_captaind(&srv, btc(10)).await;
	srv.wait_for_vtxopool(&ctx).await;

	/// Parks the first `claim_lightning_receive` until the test releases it,
	/// so the preimage never reaches the server while the payee holds its
	/// grant.
	#[derive(Clone)]
	struct HoldClaim {
		held: Arc<std::sync::atomic::AtomicBool>,
		arrived: Arc<tokio::sync::Notify>,
		release: Arc<tokio::sync::Notify>,
	}

	#[async_trait::async_trait]
	impl captaind::proxy::ArkRpcProxy for HoldClaim {
		async fn claim_lightning_receive(
			&self,
			upstream: &mut ArkClient,
			req: protos::ClaimLightningReceiveRequest,
		) -> Result<protos::ArkoorPackageCosignResponse, tonic::Status> {
			if !self.held.swap(true, std::sync::atomic::Ordering::SeqCst) {
				self.arrived.notify_one();
				self.release.notified().await;
			}
			Ok(upstream.claim_lightning_receive(req).await?.into_inner())
		}
	}

	let arrived = Arc::new(tokio::sync::Notify::new());
	let release = Arc::new(tokio::sync::Notify::new());
	let proxy = srv.start_proxy_no_mailbox(HoldClaim {
		held: Arc::new(std::sync::atomic::AtomicBool::new(false)),
		arrived: arrived.clone(),
		release: release.clone(),
	}).await;

	let bark_payer = ctx.bark("bark-payer", &proxy.address).funded(btc(3)).create().await;
	let bark_payee = Arc::new(ctx.bark("bark-payee", &proxy.address).create().await);

	let board_amount = btc(2);
	bark_payer.board_and_confirm_and_register(&ctx, board_amount).await;

	let pay_amount = btc(1);
	let invoice_info = bark_payee.bolt11_invoice(pay_amount).await;
	let invoice = Bolt11Invoice::from_str(&invoice_info.invoice).unwrap();
	let typed_payment_hash = PaymentHash::from(&invoice);
	let payment_hash = typed_payment_hash.to_vec();

	bark_payer.pay_lightning(invoice_info.invoice.clone(), None).await;

	// The payee prepares (-> HtlcsReady, HTLC-recv vtxos granted) and the
	// proxy parks its claim.
	let cloned_payee = bark_payee.clone();
	let cloned_invoice = invoice_info.invoice.clone();
	let payee_task = tokio::spawn(async move {
		cloned_payee.try_lightning_receive(&cloned_invoice).wait_millis(120_000).await
	});
	arrived.notified().wait_millis(60_000).await;

	let mut rpc = srv.get_public_rpc().await;
	let status = rpc.check_lightning_receive(protos::CheckLightningReceiveRequest {
		hash: payment_hash.clone(),
		wait: false,
	}).await.unwrap().into_inner().status;
	assert_eq!(status, protos::LightningReceiveStatus::HtlcsReady as i32);

	// Let the invoice expire and wait until the sweep has seen the expired
	// invoice and kept the receive committed.
	let kept = srv.wait_for_log_and::<LightningReceiveKeptCommitted, _>(move |log| {
		log.payment_hash == typed_payment_hash
	}).wait_millis(60_000).await;
	assert!(kept.htlc_recv_expiry.is_some_and(|e| e >= kept.tip),
		"the sweep kept a receive whose HTLC-recvs are not live: {kept:?}");

	let _ = bark_payer.try_run(["maintain"]).await;
	let payer_balance = bark_payer.spendable_balance().await;

	// The payee still holds HTLC-recv vtxos it can claim on-chain with the
	// preimage, so a refund here pays the same payment twice.
	assert!(payer_balance <= board_amount - pay_amount,
		"payer was refunded ({payer_balance}) while the payee holds a granted HTLC-recv");

	// The receive is committed, so the sweep must have left it alone.
	let status = rpc.check_lightning_receive(protos::CheckLightningReceiveRequest {
		hash: payment_hash.clone(),
		wait: false,
	}).await.unwrap().into_inner().status;
	assert_eq!(status, protos::LightningReceiveStatus::HtlcsReady as i32,
		"the sweep canceled a granted receive");

	// Release the parked claim: the committed receive still pays out.
	release.notify_one();
	payee_task.wait_millis(120_000).await
		.expect("payee claim task panicked")
		.expect("claim should still succeed after the invoice expired");

	let payee_balance = bark_payee.spendable_balance().await;
	assert!(payee_balance > Amount::ZERO,
		"payee should have received the lightning payment, balance: {payee_balance}");
	// Only the payer boarded, so together they can never hold more than
	// `board_amount` without the server having paid twice.
	assert!(payer_balance + payee_balance <= board_amount,
		"conservation violated: payer {payer_balance} + payee {payee_balance} exceeds \
		{board_amount}");
}

/// A granted intra-ark receive whose payee withholds the preimage is
/// canceled as soon as its HTLC-recv vtxos expire, even though its invoice is
/// still valid, and canceling it fails the payer's attempt.
#[tokio::test]
async fn intra_ark_granted_receive_canceled_after_htlc_recv_expiry() {
	require_bark_version!(> "0.5.0");

	let ctx = TestContext::new("server/intra_ark_granted_receive_canceled_after_htlc_recv_expiry").await;

	let lightning = ctx.new_lightning_setup("lightningd").await;

	// The watchman tells the server the HTLC-recv vtxos expired unexited.
	let srv = ctx.captaind("server").lightningd(&lightning.internal).watchmand().cfg(|cfg| {
		cfg.invoice_check_interval = Duration::from_secs(1);
	}).create().await;
	ctx.fund_captaind(&srv, btc(10)).await;
	srv.wait_for_vtxopool(&ctx).await;

	/// Refuses `claim_lightning_receive`, so the payee holds its HTLC-recv
	/// vtxos but the preimage never reaches the server.
	#[derive(Clone)]
	struct WithholdPreimage;

	#[async_trait::async_trait]
	impl captaind::proxy::ArkRpcProxy for WithholdPreimage {
		async fn claim_lightning_receive(
			&self,
			_upstream: &mut ArkClient,
			_req: protos::ClaimLightningReceiveRequest,
		) -> Result<protos::ArkoorPackageCosignResponse, tonic::Status> {
			Err(tonic::Status::unavailable("preimage withheld"))
		}
	}

	let proxy = srv.start_proxy_no_mailbox(WithholdPreimage).await;

	let bark_payer = ctx.bark("bark-payer", &proxy.address).funded(btc(3)).create().await;
	let bark_payee = ctx.bark("bark-payee", &proxy.address).create().await;
	bark_payer.board_and_confirm_and_register(&ctx, btc(2)).await;

	let invoice_info = bark_payee.bolt11_invoice(btc(1)).await;
	let invoice = Bolt11Invoice::from_str(&invoice_info.invoice).unwrap();
	let payment_hash = PaymentHash::from(&invoice);

	bark_payer.pay_lightning(invoice_info.invoice.clone(), None).await;

	// The payee takes its HTLC-recv vtxos (-> HtlcsReady) and withholds the
	// preimage.
	let _ = bark_payee.try_lightning_receive_no_wait(&invoice_info.invoice).await;

	let htlc_recv_expiry = srv.htlc_vtxos(payment_hash).await.iter()
		.filter(|h| h.direction() == HtlcDirection::Outgoing)
		.map(|h| h.htlc_expiry())
		.max()
		.expect("the payee was granted HTLC-recv vtxos");
	assert!(!invoice.is_expired());

	let mut canceled = srv.subscribe_log::<LightningReceiveCanceled>();
	let tip = BlockHeight::new(ctx.bitcoind().get_block_count().await as u32);
	let tip = ctx.generate_blocks(htlc_recv_expiry.to_u32() + 1 - tip.to_u32()).await;
	srv.wait_for_sync_height(tip).await;
	srv.watchmand().wait_for_sync_height(tip).await;

	let log = async {
		loop {
			let log = canceled.recv().await.expect("log subscription closed");
			if log.payment_hash == payment_hash {
				return log;
			}
		}
	}.wait_millis(30_000).await;
	assert_eq!(log.reason, "htlc-recv vtxos expired");
	assert!(!invoice.is_expired());

	let status = srv.get_public_rpc().await.check_lightning_payment(protos::CheckLightningPaymentRequest {
		hash: payment_hash.to_vec(),
		wait: true,
	}).wait_millis(30_000).await.expect("check_lightning_payment failed").into_inner();
	assert!(
		matches!(status.payment_status, Some(protos::lightning_payment_status::PaymentStatus::Failed(_))),
		"canceling should fail the payer's attempt, got {:?}", status.payment_status,
	);
}

/// Parks the first `claim_lightning_receive` until the test releases it, so
/// the preimage never reaches the server while the payee holds its grant.
#[derive(Clone)]
struct HoldClaim {
	held: Arc<std::sync::atomic::AtomicBool>,
	arrived: Arc<tokio::sync::Notify>,
	release: Arc<tokio::sync::Notify>,
}

#[async_trait::async_trait]
impl captaind::proxy::ArkRpcProxy for HoldClaim {
	async fn claim_lightning_receive(
		&self,
		upstream: &mut ArkClient,
		req: protos::ClaimLightningReceiveRequest,
	) -> Result<protos::ArkoorPackageCosignResponse, tonic::Status> {
		if !self.held.swap(true, std::sync::atomic::Ordering::SeqCst) {
			self.arrived.notify_one();
			self.release.notified().await;
		}
		Ok(upstream.claim_lightning_receive(req).await?.into_inner())
	}
}

/// An intra-ark payment whose payee holds granted HTLC-recv vtxos and parks
/// its claim, with the payer's attempt forced to `failed`: the state the
/// invoice-expiry sweep used to leave behind, so only the receive side
/// decides whether a revoke goes through.
struct ParkedReceive {
	srv: Arc<Captaind>,
	payer: Wallet,
	payee: Arc<Bark>,
	payment_hash: PaymentHash,
	htlc_recv_expiry: BlockHeight,
	release: Arc<tokio::sync::Notify>,
	payee_task: tokio::task::JoinHandle<anyhow::Result<()>>,
}

impl ParkedReceive {
	async fn setup(ctx: &TestContext) -> ParkedReceive {
		let lightning = ctx.new_lightning_setup("lightningd").await;

		// The watchman tells the server the HTLC-recv vtxos expired unexited.
		let srv = ctx.captaind("server").lightningd(&lightning.internal).watchmand().cfg(|cfg| {
			cfg.invoice_check_interval = Duration::from_secs(1);
		}).create().await;
		ctx.fund_captaind(&srv, btc(10)).await;
		srv.wait_for_vtxopool(ctx).await;

		let arrived = Arc::new(tokio::sync::Notify::new());
		let release = Arc::new(tokio::sync::Notify::new());
		let proxy = srv.start_proxy_no_mailbox(HoldClaim {
			held: Arc::new(std::sync::atomic::AtomicBool::new(false)),
			arrived: arrived.clone(),
			release: release.clone(),
		}).await;

		let bark_payer = ctx.bark("bark-payer", &proxy.address).funded(btc(3)).create().await;
		let payee = Arc::new(ctx.bark("bark-payee", &proxy.address).create().await);
		bark_payer.board_and_confirm_and_register(ctx, btc(2)).await;

		let invoice_info = payee.bolt11_invoice(btc(1)).await;
		let invoice = Bolt11Invoice::from_str(&invoice_info.invoice).unwrap();
		let payment_hash = PaymentHash::from(&invoice);

		bark_payer.pay_lightning(invoice_info.invoice.clone(), None).await;

		// The payee prepares (-> HtlcsReady, HTLC-recv vtxos granted) and the
		// proxy parks its claim.
		let cloned_payee = payee.clone();
		let cloned_invoice = invoice_info.invoice.clone();
		let payee_task = tokio::spawn(async move {
			cloned_payee.try_lightning_receive(&cloned_invoice).wait_millis(120_000).await
		});
		arrived.notified().wait_millis(60_000).await;

		let htlc_recv_expiry = srv.htlc_vtxos(payment_hash).await.iter()
			.filter(|h| h.direction() == HtlcDirection::Outgoing)
			.map(|h| h.htlc_expiry())
			.max()
			.expect("the payee was granted HTLC-recv vtxos");

		let db = Db::connect(&srv.config().postgres.clone()).await.unwrap();
		db.write(async |t| {
			t.query(
				"UPDATE lightning_payment_attempt SET status = 'failed', updated_at = NOW() WHERE payment_hash = $1",
				&[&payment_hash.to_string()],
			).await?;
			Ok(())
		}).await.unwrap();

		let payer = bark_payer.client().await;
		ParkedReceive { srv, payer, payee, payment_hash, htlc_recv_expiry, release, payee_task }
	}

	async fn revoke(&self) -> Result<(), tonic::Status> {
		try_request_htlc_revocation(&self.srv, &self.payer, self.payment_hash).await
	}

	/// Try a revoke at every height until one is cosigned, which must happen
	/// the block after the HTLC-recv vtxos expired.
	async fn revoke_every_block_until_cosigned(&self, ctx: &TestContext) {
		let mut tip = BlockHeight::new(ctx.bitcoind().get_block_count().await as u32);
		loop {
			self.srv.wait_for_sync_height(tip).await;
			self.srv.watchmand().wait_for_sync_height(tip).await;
			match self.revoke().await {
				Ok(()) => {
					assert_eq!(tip, self.htlc_recv_expiry + BlockDelta::new(1),
						"the first revoke should be cosigned right after the HTLC-recv vtxos expired");
					return;
				},
				Err(status) => {
					assert!(tip <= self.htlc_recv_expiry,
						"revoke refused after the HTLC-recv vtxos expired: {status:?}");
					assert!(status.message().contains("already committed"),
						"unexpected refusal: {status:?}");
				},
			}
			ctx.generate_blocks_unsynced(1).await;
			tip = tip + BlockDelta::new(1);
		}
	}

	/// Release the parked claim, which must be refused, leaving the payee
	/// unpaid.
	async fn assert_claim_refused(self) {
		self.release.notify_one();
		self.payee_task.wait_millis(120_000).await
			.expect("payee claim task panicked")
			.expect_err("claim should be refused after the revoke");
		assert_eq!(self.payee.spendable_balance().await, Amount::ZERO);
	}
}

/// The payer of an intra-ark payment tries to revoke at every block height
/// while the payee holds granted HTLC-recv vtxos and withholds the preimage.
/// Every revoke must be refused while the payee can still claim them, and the
/// first one the server cosigns must come right after they expired. The
/// parked claim is then refused.
#[tokio::test]
async fn intra_ark_revoke_refused_until_htlc_recvs_expire() {
	require_bark_version!(> "0.5.0");

	let ctx = TestContext::new("server/intra_ark_revoke_refused_until_htlc_recvs_expire").await;
	let parked = ParkedReceive::setup(&ctx).await;
	parked.revoke_every_block_until_cosigned(&ctx).await;
	parked.assert_claim_refused().await;
}

/// Like [intra_ark_revoke_refused_until_htlc_recvs_expire], but with the
/// receive already canceled. Canceling only refuses the cooperative claim:
/// the payee can still claim live HTLC-recv vtxos on-chain, so the canceled
/// receive must stay committed until they expired.
#[tokio::test]
async fn intra_ark_revoke_refused_on_canceled_receive_until_htlc_recvs_expire() {
	require_bark_version!(> "0.5.0");

	let ctx = TestContext::new("server/intra_ark_revoke_refused_on_canceled_receive_until_htlc_recvs_expire").await;
	let parked = ParkedReceive::setup(&ctx).await;

	let db = Db::connect(&parked.srv.config().postgres.clone()).await.unwrap();
	db.write(async |t| {
		t.query(
			"UPDATE lightning_htlc_subscription SET status = 'canceled', updated_at = NOW() WHERE payment_hash = $1",
			&[&parked.payment_hash.to_string()],
		).await?;
		Ok(())
	}).await.unwrap();

	parked.revoke_every_block_until_cosigned(&ctx).await;
	parked.assert_claim_refused().await;
}

/// Exits, resolutions and on-chain preimages are only recorded by the
/// watchman. While it is behind, the server cannot tell whether the payee
/// exited an HTLC-recv vtxo, so the revoke must be refused past their expiry
/// until the watchman caught up.
#[tokio::test]
async fn intra_ark_revoke_refused_while_watchman_is_behind() {
	require_bark_version!(> "0.5.0");

	let ctx = TestContext::new("server/intra_ark_revoke_refused_while_watchman_is_behind").await;
	let parked = ParkedReceive::setup(&ctx).await;

	parked.srv.watchmand().stop().await.unwrap();

	let tip = BlockHeight::new(ctx.bitcoind().get_block_count().await as u32);
	let tip = ctx.generate_blocks(parked.htlc_recv_expiry.to_u32() + 1 - tip.to_u32()).await;
	parked.srv.wait_for_sync_height(tip).await;

	let status = parked.revoke().await.expect_err("revoke cosigned while the watchman is behind");
	assert!(status.message().contains("already committed"), "unexpected refusal: {status:?}");

	parked.srv.watchmand().start().await.unwrap();
	parked.srv.watchmand().wait_for_sync_height(tip).await;
	parked.revoke().await.expect("revoke should be cosigned once the watchman caught up");
	parked.assert_claim_refused().await;
}

/// HTLC-send vtxos that a client cosigned straight through the server RPC,
/// keyed to a fresh keypair it holds, so a test can initiate and revoke them
/// for any payment hash.
struct RawHtlcSend {
	keypair: Keypair,
	vtxos: Vec<Vtxo<Full>>,
}

impl RawHtlcSend {
	/// Lock `input_ids` of `client` into registered HTLC-send vtxos for
	/// `payment_hash`, without initiating a payment.
	async fn cosign(
		ctx: &TestContext,
		srv: &Captaind,
		client: &Wallet,
		input_ids: &[ark::VtxoId],
		payment_hash: PaymentHash,
	) -> RawHtlcSend {
		let keypair = Keypair::new(&SECP, &mut bip39::rand::thread_rng());
		let vtxos = cosign_htlc_send_to_pubkey(
			ctx, srv, client, input_ids, keypair.public_key(), payment_hash,
		).await;

		let mut srv_rpc = srv.get_public_rpc().await;
		srv_rpc.register_vtxo_transactions(protos::RegisterVtxoTransactionsRequest {
			vtxos: vtxos.iter().map(|v| v.serialize().to_vec()).collect(),
		}).await.unwrap();

		RawHtlcSend { keypair, vtxos }
	}

	async fn initiate(&self, srv: &Captaind, invoice: &str, amount: Amount) -> Result<(), tonic::Status> {
		let mut srv_rpc = srv.get_public_rpc().await;
		srv_rpc.initiate_lightning_payment(protos::InitiateLightningPaymentRequest {
			invoice: invoice.to_string(),
			htlc_vtxo_ids: self.vtxos.iter().map(|v| v.id().to_bytes().to_vec()).collect(),
			payment_amount_sat: amount.to_sat(),
			mailbox_id: None,
			retry_for_secs: None,
		}).await.map(|_| ())
	}

	async fn revoke(&self, srv: &Captaind) -> Result<(), tonic::Status> {
		revoke_htlc_vtxos(srv, self.vtxos.clone(), &vec![self.keypair; self.vtxos.len()]).await
	}
}

/// A server with a victim holding an open bolt11 receive and a funded
/// attacker, both on the same server.
struct ForeignReceive {
	srv: Arc<Captaind>,
	/// The server's node, kept so it isn't stopped on drop.
	_srv_ln: ark_testing::Lightningd,
	payer: Arc<ark_testing::Lightningd>,
	victim: Arc<Bark>,
	attacker: Bark,
	attacker_vtxos: Vec<ark::VtxoId>,
	invoice: String,
	payment_hash: PaymentHash,
	db: Db,
}

impl ForeignReceive {
	async fn setup(ctx: &TestContext) -> ForeignReceive {
		let lightning = ctx.new_lightning_setup("lightningd").await;
		let srv = ctx.captaind("server").lightningd(&lightning.external).funded(btc(10)).create().await;
		srv.wait_for_vtxopool(ctx).await;

		let victim = Arc::new(ctx.bark("victim", &srv).create().await);
		let attacker = ctx.bark("attacker", &srv).funded(btc(3)).create().await;
		let attacker_vtxos = attacker.board_and_confirm_and_register(ctx, btc(2)).await;

		let invoice = victim.bolt11_invoice(btc(1)).await.invoice;
		let payment_hash = PaymentHash::from(&Bolt11Invoice::from_str(&invoice).unwrap());
		let db = Db::connect(&srv.config().postgres.clone()).await.unwrap();

		ForeignReceive {
			srv, _srv_ln: lightning.external, payer: Arc::new(lightning.internal), victim, attacker, attacker_vtxos,
			invoice, payment_hash, db,
		}
	}

	/// Pay the victim's invoice from the external node in the background.
	fn spawn_payment(&self) -> tokio::task::JoinHandle<anyhow::Result<()>> {
		let payer = self.payer.clone();
		let invoice = self.invoice.clone();
		tokio::spawn(async move { payer.try_pay_bolt11(invoice).await })
	}

	/// The victim claims its receive and the external payment completes.
	async fn assert_victim_paid(&self, payment: tokio::task::JoinHandle<anyhow::Result<()>>) {
		self.victim.try_lightning_receive(&self.invoice).wait_millis(60_000).await
			.expect("victim should claim its receive");
		payment.wait_millis(60_000).await.unwrap().expect("external payment should succeed");
		assert!(self.victim.spendable_balance().await > Amount::ZERO);
	}
}

/// Someone who only knows the payment hash of a wallet's receive can't take
/// over its claim: the wallet bound the receive to its claim key.
#[tokio::test]
async fn receive_claim_cannot_be_prepared_by_others() {
	let ctx = TestContext::new("server/receive_claim_cannot_be_prepared_by_others").await;
	let f = ForeignReceive::setup(&ctx).await;

	let payment = f.spawn_payment();
	wait_for_subscription_status(&f.db, f.payment_hash, "accepted").await;
	let sub = f.db.read(async |t| t.get_htlc_subscription_by_payment_hash(f.payment_hash).await)
		.await.unwrap().expect("subscription exists");
	let expiry = sub.lowest_incoming_htlc_expiry.expect("accepted")
		.saturating_sub(f.srv.config().htlc_expiry_delta);

	let key = Keypair::new(&SECP, &mut bip39::rand::thread_rng());
	let err = f.srv.get_public_rpc().await.prepare_lightning_receive_claim(
		protos::PrepareLightningReceiveClaimRequest {
			payment_hash: f.payment_hash.as_ref().to_vec(),
			user_pubkey: key.public_key().serialize().to_vec(),
			htlc_recv_expiry: expiry.into(),
			lightning_receive_anti_dos: None,
			claim_attestation: Some(
				LightningReceiveClaimAttestation::new(f.payment_hash, expiry, &key).serialize(),
			),
		},
	).await.expect_err("only the receiver can prepare the claim");
	assert_eq!(err.code(), tonic::Code::InvalidArgument, "unexpected error: {err:?}");

	f.assert_victim_paid(payment).await;
}

/// While an external payer holds the victim's invoice in `accepted`, a client
/// pays the same invoice intra-Ark. The server fails that payment because the
/// invoice is already being paid, and the client revokes its HTLCs. That
/// failed attempt never funded the receive, so its revoke must not cancel it.
#[tokio::test]
async fn revoke_of_refused_intra_ark_payment_leaves_accepted_receive_open() {
	let ctx = TestContext::new(
		"server/revoke_of_refused_intra_ark_payment_leaves_accepted_receive_open",
	).await;
	let f = ForeignReceive::setup(&ctx).await;

	let payment = f.spawn_payment();
	wait_for_subscription_status(&f.db, f.payment_hash, "accepted").await;

	let attacker_client = f.attacker.client().await;
	let htlcs = RawHtlcSend::cosign(
		&ctx, &f.srv, &attacker_client, &f.attacker_vtxos, f.payment_hash,
	).await;
	// The server records the refusal on the attempt, not in the response.
	htlcs.initiate(&f.srv, &f.invoice, btc(1)).await.unwrap();
	wait_for_attempt_status(&f.db, f.payment_hash, "failed").await;
	htlcs.revoke(&f.srv).await.expect("revoke of the refused payment should be cosigned");

	assert_eq!(
		lightning_subscription_status(&f.db, f.payment_hash).await.as_deref(),
		Some("accepted"),
	);

	f.assert_victim_paid(payment).await;
}

/// An honest sender's payment fails and a client then starts its own payment
/// to the same payment hash, which stays in flight. The honest sender's revoke
/// must be judged on its own failed payment, not on the newer one that merely
/// shares the payment hash.
#[tokio::test]
async fn revoke_judged_on_own_attempt_not_newer_same_hash_attempt() {
	let ctx = TestContext::new(
		"server/revoke_judged_on_own_attempt_not_newer_same_hash_attempt",
	).await;

	let lightning = ctx.new_lightning_setup("lightningd").await;
	let srv = ctx.captaind("server").lightningd(&lightning.internal).funded(btc(10)).create().await;
	let eve_ln = lightning.external;

	let sender = ctx.bark("sender", &srv).funded(btc(3)).create().await;
	let sender_vtxos = sender.board_and_confirm_and_register(&ctx, btc(2)).await;
	let attacker = ctx.bark("attacker", &srv).funded(btc(3)).create().await;
	let attacker_vtxos = attacker.board_and_confirm_and_register(&ctx, btc(2)).await;

	let payment_hash = ark::lightning::Preimage::random().compute_payment_hash();
	let amount = sat(10_000);
	let db = Db::connect(&srv.config().postgres.clone()).await.unwrap();

	// The honest payment goes to a node nobody can route to, so it fails.
	let secp = bitcoin::secp256k1::Secp256k1::new();
	let unknown_key = bitcoin::secp256k1::SecretKey::new(&mut bip39::rand::thread_rng());
	let unroutable = InvoiceBuilder::new(Currency::Regtest)
		.description("unroutable".into())
		.payment_hash(sha256::Hash::from_byte_array(payment_hash.to_byte_array()))
		.payment_secret(PaymentSecret([0x11; 32]))
		.current_timestamp()
		.min_final_cltv_expiry_delta(18)
		.amount_milli_satoshis(amount.to_msat())
		.build_signed(|hash| secp.sign_ecdsa_recoverable(hash, &unknown_key))
		.unwrap();
	let sender_client = sender.client().await;
	let honest = RawHtlcSend::cosign(&ctx, &srv, &sender_client, &sender_vtxos, payment_hash).await;
	honest.initiate(&srv, &unroutable.to_string(), amount).await.unwrap();
	wait_for_attempt_status(&db, payment_hash, "failed").await;

	// The attacker pays its own hold invoice for the same hash and holds it.
	lightning.internal.wait_for_block_sync().await;
	eve_ln.wait_for_block_sync().await;
	let mut eve_hold = eve_ln.hold_client().await;
	let held_invoice = eve_hold.invoice(hold::InvoiceRequest {
		payment_hash: payment_hash.to_byte_array().to_vec(),
		amount_msat: amount.to_msat(),
		description: Some(hold::invoice_request::Description::Memo("held".to_string())),
		min_final_cltv_expiry: Some(18),
		expiry: Some(3600),
		routing_hints: vec![],
	}).await.unwrap().into_inner().bolt11;
	let attacker_client = attacker.client().await;
	let held = RawHtlcSend::cosign(&ctx, &srv, &attacker_client, &attacker_vtxos, payment_hash).await;
	held.initiate(&srv, &held_invoice, amount).await.unwrap();
	wait_for_hold_invoice_accepted(&mut eve_hold, payment_hash).await;

	honest.revoke(&srv).await.expect("revoke of the failed payment should be cosigned");
}

/// While the lightning payment of an attempt is in flight, the server cosigns
/// the revocation of its HTLCs only when the tip is above the HTLC expiry.
#[tokio::test]
async fn revoke_of_in_flight_payment_waits_for_htlc_expiry() {
	let ctx = TestContext::new("server/revoke_of_in_flight_payment_waits_for_htlc_expiry").await;

	let lightning = ctx.new_lightning_setup("lightningd").await;
	let srv = ctx.captaind("server").lightningd(&lightning.internal).funded(btc(10)).create().await;
	let sender = ctx.bark("sender", &srv).funded(btc(3)).create().await;
	let sender_vtxos = sender.board_and_confirm_and_register(&ctx, btc(2)).await;

	// The payee holds the payment and then goes offline, so the attempt stays
	// open when the HTLC of the lightning payment expires.
	let payment_hash = ark::lightning::Preimage::random().compute_payment_hash();
	let amount = sat(10_000);
	lightning.internal.wait_for_block_sync().await;
	lightning.external.wait_for_block_sync().await;
	let mut hold_client = lightning.external.hold_client().await;
	let invoice = hold_client.invoice(hold::InvoiceRequest {
		payment_hash: payment_hash.to_byte_array().to_vec(),
		amount_msat: amount.to_msat(),
		description: Some(hold::invoice_request::Description::Memo("held".to_string())),
		min_final_cltv_expiry: Some(18),
		expiry: Some(3600),
		routing_hints: vec![],
	}).await.unwrap().into_inner().bolt11;
	let client = sender.client().await;
	let htlcs = RawHtlcSend::cosign(&ctx, &srv, &client, &sender_vtxos, payment_hash).await;
	htlcs.initiate(&srv, &invoice, amount).await.unwrap();
	wait_for_hold_invoice_accepted(&mut hold_client, payment_hash).await;
	lightning.external.stop().await.unwrap();

	let assert_refused = async || {
		let err = htlcs.revoke(&srv).await.unwrap_err();
		assert!(err.message().contains("not eligible for revocation yet"), "{err}");
	};
	assert_refused().await;

	let htlc_expiry = htlcs.vtxos[0].policy().as_server_htlc_send().unwrap().htlc_expiry;
	let tip = BlockHeight::new(ctx.bitcoind().get_block_count().await as u32);
	let tip = ctx.generate_blocks(htlc_expiry.to_u32() - tip.to_u32()).await;
	assert_eq!(tip, htlc_expiry);
	srv.wait_for_sync_height(tip).await;
	assert_refused().await;

	let tip = ctx.generate_blocks(1).await;
	srv.wait_for_sync_height(tip).await;
	htlcs.revoke(&srv).await.expect("no revocation above the HTLC expiry");
}

/// Requests the server to sign a HTLC while using a HTCL VTXO as an input
async fn request_second_htlc_cosign(
	ctx: &TestContext,
	srv: &Captaind,
	client: &Wallet,
	htlc_vtxo_ids: &[ark::VtxoId],
) -> tonic::Status {
	let mut htlc_vtxos = Vec::with_capacity(htlc_vtxo_ids.len());
	let mut keypairs = Vec::with_capacity(htlc_vtxo_ids.len());
	for id in htlc_vtxo_ids {
		let vtxo = client.get_full_vtxo(*id).await.unwrap();
		keypairs.push(client.get_vtxo_key(&vtxo).await.unwrap());
		htlc_vtxos.push(vtxo);
	}

	// A payment hash the server has never seen, so the request gets past the
	// already-paid and already-in-progress gates and reaches the input checks.
	let second_hash = ark::lightning::PaymentHash::from(
		sha256::Hash::hash(b"a second invoice").to_byte_array(),
	);
	let tip = BlockHeight::new(ctx.bitcoind().get_block_count().await as u32);
	let htlc_expiry = tip + srv.config().htlc_send_expiry_delta + BlockDelta::new(2);
	let htlc_key = Keypair::new(&SECP, &mut bip39::rand::thread_rng()).public_key();
	let outputs = vec![ArkoorDestination {
		total_amount: htlc_vtxos.iter().map(|v| v.amount()).sum(),
		policy: ark::VtxoPolicy::new_server_htlc_send(htlc_key, second_hash, htlc_expiry),
	}];

	let builder = ark::arkoor::package::ArkoorPackageBuilder::new(
		htlc_vtxos.clone(), outputs,
	).unwrap().generate_user_nonces(&keypairs).unwrap();

	let mut srv_rpc = srv.get_public_rpc().await;
	srv_rpc.request_lightning_pay_htlc_cosign(protos::LightningPayHtlcCosignRequest {
		parts: protos::ArkoorPackageCosignRequest::from(builder.cosign_request()).parts,
	}).await.expect_err("server should refuse an HTLC vtxo as a lightning-send cosign input")
}

/// HTLC VTXOs should not be accepted as inputs for spends (arkoor, rounds or offboards).
#[tokio::test]
async fn refuse_generic_spends_of_htlc_send_vtxo_while_payment_in_flight() {
	require_bark_version!(> "0.5.0");

	let ctx = TestContext::new(
		"server/refuse_generic_spends_of_htlc_send_vtxo_while_payment_in_flight",
	).await;

	let lightning = ctx.new_lightning_setup("lightningd").await;
	let srv = ctx.captaind("server").lightningd(&lightning.internal).funded(btc(10)).create().await;

	// The receiver invoices through the server and never claims, so the
	// payment it funds never settles.
	let bark_recv = ctx.bark("bark-recv", &srv).funded(btc(3)).create().await;
	bark_recv.board_and_confirm_and_register(&ctx, btc(2)).await;
	srv.wait_for_vtxopool(&ctx).await;
	let invoice_info = bark_recv.bolt11_invoice(btc(1)).await;

	let bark_atk = ctx.bark("bark-atk", &srv).funded(btc(3)).create().await;
	bark_atk.board_and_confirm_and_register(&ctx, btc(2)).await;

	// Without `--wait` this returns as soon as the server has been told to pay.
	bark_atk.try_pay_lightning(&invoice_info.invoice, None, false).await.unwrap();

	let payment_hash: ark::lightning::PaymentHash =
		Bolt11Invoice::from_str(&invoice_info.invoice).unwrap().into();
	let client = bark_atk.client().await;
	let htlc_vtxo_ids = htlc_send_vtxo_ids(&client, payment_hash).await;

	// The premise: the server is on the hook for this payment.
	let db = Db::connect(&srv.config().postgres.clone()).await.unwrap();
	let open_attempts = db.read(async |t| Ok(t.query("
		SELECT id FROM lightning_payment_attempt
		WHERE payment_hash = $1 AND status NOT IN ('failed', 'succeeded')
	", &[&payment_hash.to_string()]).await?)).await.unwrap();
	assert_eq!(open_attempts.len(), 1, "the payment should still be in flight");
	assert_eq!(cln_xpay_status(&db, payment_hash).await, None,
		"an intra-Ark payment makes no xpay call");
	assert_eq!(cln_hold_status(&db, payment_hash).await.as_deref(), Some("cancelled"),
		"accepting an intra-Ark payment cancels the hold invoice on the node");

	// 1. Offboard: the server would co-sign a forfeit and pay out on-chain.
	force_unlock_htlc_vtxos(&client, &htlc_vtxo_ids).await;
	let address = ctx.bitcoind().get_new_address();
	let err = client.offboard_vtxos(htlc_vtxo_ids.clone(), address.clone()).await
		.expect_err("server must refuse to offboard an HTLC vtxo");
	let err = format!("{err:#}");
	assert!(err.contains("not spendable as a"), "unexpected error: {err}");

	// Nothing was paid out. Without the fix the server co-signs and broadcasts
	// the offboard, funding this address while it also pays the payee.
	ctx.generate_blocks(1).await;
	assert_eq!(ctx.bitcoind().get_received_by_address(&address), Amount::ZERO,
		"server paid out an HTLC vtxo whose lightning payment is still in flight");

	// 2. Round: forfeits the vtxo instead of offboarding it. Rounds only run on
	// a long interval here, so kick one off alongside.
	force_unlock_htlc_vtxos(&client, &htlc_vtxo_ids).await;
	let (res, _) = tokio::join!(
		client.refresh_vtxos(htlc_vtxo_ids.clone()),
		srv.trigger_round(),
	);
	let err = res.expect_err("server must refuse an HTLC vtxo as a round input");
	let err = format!("{err:#}");
	assert!(err.contains("not spendable"), "unexpected error: {err}");

	// 3. Arkoor, through the one path that accepted HTLC inputs: fund a second
	// invoice with the vtxos already funding this one. Straight to the server,
	// so no client-side state stands in the way.
	let status = request_second_htlc_cosign(&ctx, &srv, &client, &htlc_vtxo_ids).await;
	assert_eq!(status.code(), tonic::Code::InvalidArgument);
	assert!(status.message().contains("not spendable as a"),
		"unexpected server response: {status:?}");
}

/// Drive the server's pay-HTLC cosign for a `ServerHtlcSend` output whose
/// refund/exit key (`user_pubkey`) is `owner` — which need not be the caller.
///
/// The legit client keys the HTLC to a fresh key of its own; here we let the
/// caller point it at an arbitrary third party. Nothing on the cosign path
/// binds the HTLC's owner key to the inputs, so the server signs it. Returns
/// the resulting signed HTLC vtxos.
async fn cosign_htlc_send_to_pubkey(
	ctx: &TestContext,
	srv: &Captaind,
	client: &Wallet,
	input_ids: &[ark::VtxoId],
	owner: bitcoin::secp256k1::PublicKey,
	payment_hash: ark::lightning::PaymentHash,
) -> Vec<Vtxo<Full>> {
	let mut inputs = Vec::with_capacity(input_ids.len());
	let mut keypairs = Vec::with_capacity(input_ids.len());
	for id in input_ids {
		let vtxo = client.get_full_vtxo(*id).await.unwrap();
		keypairs.push(client.get_vtxo_key(&vtxo).await.unwrap());
		inputs.push(vtxo);
	}

	let tip = BlockHeight::new(ctx.bitcoind().get_block_count().await as u32);
	let htlc_expiry = tip + srv.config().htlc_send_expiry_delta + BlockDelta::new(2);
	let policy = ark::VtxoPolicy::new_server_htlc_send(owner, payment_hash, htlc_expiry);

	let builder = ark::arkoor::package::ArkoorPackageBuilder::new_claim_all(
		inputs.clone(), policy,
	).unwrap().generate_user_nonces(&keypairs).unwrap();

	let mut srv_rpc = srv.get_public_rpc().await;
	let response = srv_rpc.request_lightning_pay_htlc_cosign(protos::LightningPayHtlcCosignRequest {
		parts: protos::ArkoorPackageCosignRequest::from(builder.cosign_request()).parts,
	}).await.expect("server cosigns the HTLC; nothing binds its owner key to the inputs")
		.into_inner();

	let cosign_responses =
		ark::arkoor::package::ArkoorPackageCosignResponse::try_from(response).unwrap();
	builder.user_cosign(&keypairs, cosign_responses).unwrap().build_signed_vtxos()
}

/// Refunding HTLCs that never funded a payment must not cancel the receive
/// that shares their payment hash.
///
/// Anyone can copy the payment hash from a published invoice, lock their own
/// vtxos in HTLCs to it and revoke them right away.
#[tokio::test]
async fn unfunded_htlc_revocation_keeps_receive() {
	require_bark_version!(> "0.5.0");

	let ctx = TestContext::new("server/unfunded_htlc_revocation_keeps_receive").await;
	let lightning = ctx.new_lightning_setup("lightningd").await;
	let srv = ctx.captaind("server").lightningd(&lightning.internal).create().await;

	let attacker = ctx.bark("attacker", &srv).funded(sat(200_000)).create().await;
	let input_ids = attacker.board_and_confirm_and_register(&ctx, sat(100_000)).await;
	let attacker_client = attacker.client().await;

	let receiver = ctx.bark("receiver", &srv).create().await;
	let invoice_info = receiver.bolt11_invoice(sat(50_000)).await;
	let invoice = Bolt11Invoice::from_str(&invoice_info.invoice).unwrap();
	let payment_hash = PaymentHash::from(&invoice);

	let refund_key = Keypair::new(&SECP, &mut bip39::rand::thread_rng());
	let htlcs = cosign_htlc_send_to_pubkey(
		&ctx, &srv, &attacker_client, &input_ids, refund_key.public_key(), payment_hash,
	).await;
	attacker_client.register_vtxo_transactions_with_server(&htlcs).await.unwrap();

	let db = Db::connect(&srv.config().postgres).await.unwrap();
	let before = db.read(async |t| t.get_htlc_subscription_by_payment_hash(payment_hash).await)
		.await.unwrap().unwrap();

	let keys = vec![refund_key; htlcs.len()];
	let builder = ark::arkoor::package::ArkoorPackageBuilder::new_claim_all(
		htlcs.iter().cloned(),
		ark::VtxoPolicy::new_pubkey(refund_key.public_key()),
	).unwrap().generate_user_nonces(&keys).unwrap();
	let mut rpc = srv.get_public_rpc().await;
	rpc.request_lightning_pay_htlc_revocation(
		protos::ArkoorPackageCosignRequest::from(builder.cosign_request()),
	).await.expect("the attacker may refund their own uninitiated HTLCs");

	let after = db.read(async |t| t.get_htlc_subscription_by_payment_hash(payment_hash).await)
		.await.unwrap().unwrap();
	assert_eq!(after.id, before.id);
	assert_eq!(after.status, before.status, "unfunded refund canceled the receive");
}

/// A client that lost the response to its HTLC cosign request sends the same
/// request again. The server marked the inputs as spent the first time, so it
/// must cosign again even when the HTLC expiry is no longer acceptable for a
/// new request.
#[tokio::test]
async fn htlc_cosign_is_replayed_after_blocks_were_mined() {
	require_bark_version!(> "0.5.0");

	let ctx = TestContext::new("server/htlc_cosign_is_replayed_after_blocks_were_mined").await;
	let lightning = ctx.new_lightning_setup("lightningd").await;
	let srv = ctx.captaind("server").lightningd(&lightning.internal).create().await;
	let mut rpc = srv.get_public_rpc().await;

	// The wallet only provides the vtxos and their keys; the test talks to the server itself.
	let bark = ctx.bark("bark", &srv).funded(sat(500_000)).create().await;
	let lost_ids = bark.board_and_confirm_and_register(&ctx, sat(100_000)).await;
	let fresh_ids = bark.board_and_confirm_and_register(&ctx, sat(100_000)).await;
	let client = bark.client().await;
	let lost_input = client.get_full_vtxo(lost_ids[0]).await.unwrap();
	let lost_key = client.get_vtxo_key(&lost_input).await.unwrap();
	let fresh_input = client.get_full_vtxo(fresh_ids[0]).await.unwrap();
	let fresh_key = client.get_vtxo_key(&fresh_input).await.unwrap();

	// The lowest HTLC expiry the server accepts at this tip.
	let tip = BlockHeight::new(ctx.bitcoind().get_block_count().await as u32);
	let htlc_expiry = tip + srv.config().htlc_send_expiry_delta;
	let htlc_key = Keypair::new(&SECP, &mut bip39::rand::thread_rng());
	let payment_hash = PaymentHash::from(sha256::Hash::hash(b"lost response").to_byte_array());
	let policy = ark::VtxoPolicy::new_server_htlc_send(htlc_key.public_key(), payment_hash, htlc_expiry);

	// The first response never reaches the client.
	let builder = ark::arkoor::package::ArkoorPackageBuilder::new_claim_all(
		[lost_input.clone()], policy.clone(),
	).unwrap().generate_user_nonces(&[lost_key]).unwrap();
	rpc.request_lightning_pay_htlc_cosign(protos::LightningPayHtlcCosignRequest {
		parts: protos::ArkoorPackageCosignRequest::from(builder.cosign_request()).parts,
	}).await.expect("the first request is cosigned");

	let tip = ctx.generate_blocks(3).await;
	srv.wait_for_sync_height(tip).await;

	// A request with this expiry that the server never cosigned is too late now.
	let other_hash = PaymentHash::from(sha256::Hash::hash(b"too late").to_byte_array());
	let other_policy = ark::VtxoPolicy::new_server_htlc_send(htlc_key.public_key(), other_hash, htlc_expiry);
	let builder = ark::arkoor::package::ArkoorPackageBuilder::new_claim_all(
		[fresh_input], other_policy,
	).unwrap().generate_user_nonces(&[fresh_key]).unwrap();
	let status = rpc.request_lightning_pay_htlc_cosign(protos::LightningPayHtlcCosignRequest {
		parts: protos::ArkoorPackageCosignRequest::from(builder.cosign_request()).parts,
	}).await.expect_err("a new request with a stale expiry is refused");
	assert!(status.message().contains("requested expiry is too low"), "unexpected error: {status:?}");

	// The client sends the lost request again, with new nonces like bark does.
	let builder = ark::arkoor::package::ArkoorPackageBuilder::new_claim_all(
		[lost_input], policy,
	).unwrap().generate_user_nonces(&[lost_key]).unwrap();
	let response = rpc.request_lightning_pay_htlc_cosign(protos::LightningPayHtlcCosignRequest {
		parts: protos::ArkoorPackageCosignRequest::from(builder.cosign_request()).parts,
	}).await.expect("the repeated request is cosigned again").into_inner();

	// The client now holds the HTLCs, so it can take its money back.
	let response = ark::arkoor::package::ArkoorPackageCosignResponse::try_from(response).unwrap();
	let htlcs = builder.user_cosign(&[lost_key], response).unwrap().build_signed_vtxos();
	client.register_vtxo_transactions_with_server(&htlcs).await.unwrap();
	let keys = vec![htlc_key; htlcs.len()];
	revoke_htlc_vtxos(&srv, htlcs, &keys).await.expect("the HTLCs can be revoked");
}

/// The wallet never sees the server's response to its HTLC cosign request and
/// asks again a few blocks later. It must get its HTLCs and complete the
/// payment, not end up with inputs that the server considers spent.
#[tokio::test]
async fn lightning_send_completes_after_lost_htlc_cosign_response() {
	require_bark_version!(> "0.5.0");

	let ctx = TestContext::new("server/lightning_send_completes_after_lost_htlc_cosign_response").await;
	let lightning = ctx.new_lightning_setup("lightningd").await;
	let srv = ctx.captaind("server").lightningd(&lightning.internal).funded(btc(10)).create().await;

	/// Forwards the HTLC cosign request to the server, but drops the
	/// response for as long as `drop_response` is set.
	#[derive(Clone)]
	struct Proxy {
		drop_response: Arc<AtomicBool>,
		cosigned: Arc<AtomicBool>,
	}
	#[async_trait::async_trait]
	impl captaind::proxy::ArkRpcProxy for Proxy {
		async fn request_lightning_pay_htlc_cosign(
			&self, upstream: &mut ArkClient, req: protos::LightningPayHtlcCosignRequest,
		) -> Result<protos::ArkoorPackageCosignResponse, tonic::Status> {
			let response = upstream.request_lightning_pay_htlc_cosign(req).await?.into_inner();
			self.cosigned.store(true, Ordering::Relaxed);
			if self.drop_response.load(Ordering::Relaxed) {
				return Err(tonic::Status::unavailable("proxy: dropped the cosign response"));
			}
			Ok(response)
		}
	}
	let drop_response = Arc::new(AtomicBool::new(true));
	let cosigned = Arc::new(AtomicBool::new(false));
	let proxy = srv.start_proxy_no_mailbox(Proxy {
		drop_response: drop_response.clone(),
		cosigned: cosigned.clone(),
	}).await;

	let board_amount = btc(2);
	let mut bark = ctx.bark("bark", &proxy).funded(btc(3)).create().await;
	bark.board_and_confirm_and_register(&ctx, board_amount).await;

	lightning.sync().await;
	let invoice_amount = btc(0.5);
	let invoice = lightning.external.invoice(Some(invoice_amount), "lost_response", "lost response").await;

	// Cut the wallet off while it keeps asking for a response that never comes.
	bark.set_timeout(Duration::from_secs(5));
	let _ = bark.try_pay_lightning(invoice, None, false).await;
	bark.unset_timeout();
	assert!(cosigned.load(Ordering::Relaxed), "the server should have cosigned the HTLCs");
	assert_eq!(bark.checkpoint_steps().await, vec!["ln_send.InputsLocked".to_string()]);

	let tip = ctx.generate_blocks(3).await;
	srv.wait_for_sync_height(tip).await;

	drop_response.store(false, Ordering::Relaxed);
	async {
		loop {
			bark.maintain().await;
			if bark.offchain_balance().await.pending_lightning_send == Amount::ZERO {
				break;
			}
			tokio::time::sleep(poll_interval()).await;
		}
	}.wait(wait_timeout()).await;

	assert_eq!(bark.spendable_balance().await, board_amount - invoice_amount);
}

/// A malicious sender must not be able to hand a victim a `ServerHtlcSend` vtxo
/// dressed up as an arkoor payment.
///
/// The attacker funds an HTLC out of their own vtxos but keys its refund/exit
/// path (`user_pubkey`) to the victim and sets its payment hash to the
/// attacker's own invoice. The server cosigns it (the cosign path doesn't bind
/// the HTLC owner key). The attacker then posts it to the victim's arkoor
/// mailbox: if it lands, the victim's wallet credits a "payment" that the
/// attacker can immediately claw back over Lightning, and that the victim can
/// never spend (the server refuses HTLC vtxos as spend inputs).
///
/// The server must refuse to store an HTLC-send vtxo in an arkoor mailbox;
/// only final (`Pubkey`) payment vtxos are legitimate arkoor deliveries.
#[tokio::test]
async fn refuse_htlc_send_vtxo_posted_to_arkoor_mailbox() {
	require_bark_version!(> "0.5.0");

	let ctx = TestContext::new("server/refuse_htlc_send_vtxo_posted_to_arkoor_mailbox").await;

	let lightning = ctx.new_lightning_setup("lightningd").await;
	let srv = ctx.captaind("server").lightningd(&lightning.internal).create().await;

	// The victim only ever hands out an Ark address.
	let victim = ctx.bark("victim", &srv).create().await;
	let victim_addr = ark::Address::from_str(&victim.address().await).unwrap();
	let victim_pubkey = victim_addr.policy().user_pubkey().unwrap();
	let blinded_id = victim_addr.delivery().iter().find_map(|d| match d {
		ark::address::VtxoDelivery::ServerMailbox { blinded_id } => Some(blinded_id.clone()),
		_ => None,
	}).expect("victim address carries a server mailbox delivery");

	// The attacker funds a real HTLC out of their own boarded vtxos.
	let attacker = ctx.bark("attacker", &srv).funded(btc(3)).create().await;
	let input_ids = attacker.board_and_confirm_and_register(&ctx, btc(2)).await;
	let attacker_client = attacker.client().await;

	let payment_hash = ark::lightning::PaymentHash::from(
		sha256::Hash::hash(b"attacker invoice").to_byte_array(),
	);
	let htlc_vtxos = cosign_htlc_send_to_pubkey(
		&ctx, &srv, &attacker_client, &input_ids, victim_pubkey, payment_hash,
	).await;
	assert!(!htlc_vtxos.is_empty());
	assert!(htlc_vtxos.iter().all(|v| v.policy().policy_type() == VtxoPolicyKind::ServerHtlcSend),
		"forged vtxos should carry the ServerHtlcSend policy");
	assert!(htlc_vtxos.iter().all(|v| v.user_pubkey() == Some(victim_pubkey)),
		"forged vtxos should be keyed to the victim");

	// The attacker posts the forged "payment" to the victim's mailbox.
	let serialized = htlc_vtxos.iter().map(|v| v.serialize().to_vec()).collect::<Vec<_>>();
	let mut mailbox = srv.get_mailbox_public_rpc().await;
	let res = mailbox.post_arkoor_message(protos::mailbox_server::PostArkoorMessageRequest {
		blinded_id: blinded_id.as_ref().to_vec(),
		vtxos: serialized,
	}).await;

	let status = res.expect_err(
		"server must refuse to deliver an HTLC-send vtxo as an arkoor payment",
	);
	assert_eq!(status.code(), tonic::Code::InvalidArgument,
		"unexpected server response: {status:?}");
}

/// HTLC VTXOs should not be used outside of the lightning payment/receive flow.
/// This test asserts the server does not accept any HTLC VTXO as an input even
/// outside of an ongoing lightning payment.
#[tokio::test]
async fn refuse_generic_spends_of_htlc_send_vtxo_with_no_payment_in_flight() {
	require_bark_version!(> "0.5.0");

	let ctx = TestContext::new(
		"server/refuse_generic_spends_of_htlc_send_vtxo_with_no_payment_in_flight",
	).await;

	let lightning = ctx.new_lightning_setup("lightningd").await;
	let srv = ctx.captaind("server").lightningd(&lightning.internal).funded(btc(10)).create().await;

	/// Accepts the payment request and then does nothing with it.
	#[derive(Clone)]
	struct SwallowInitiate;

	#[async_trait::async_trait]
	impl captaind::proxy::ArkRpcProxy for SwallowInitiate {
		async fn initiate_lightning_payment(
			&self,
			_upstream: &mut ArkClient,
			_req: protos::InitiateLightningPaymentRequest,
		) -> Result<protos::Empty, tonic::Status> {
			Ok(protos::Empty {})
		}

		async fn check_lightning_payment(
			&self,
			_upstream: &mut ArkClient,
			_req: protos::CheckLightningPaymentRequest,
		) -> Result<protos::LightningPaymentStatus, tonic::Status> {
			Ok(protos::LightningPaymentStatus {
				payment_status: Some(
					protos::lightning_payment_status::PaymentStatus::Pending(protos::Empty {}),
				),
			})
		}
	}

	let proxy = srv.start_proxy_no_mailbox(SwallowInitiate).await;

	let bark_atk = ctx.bark("bark-atk", &proxy.address).funded(btc(3)).create().await;
	bark_atk.board_and_confirm_and_register(&ctx, btc(2)).await;

	let invoice = lightning.external.invoice(
		Some(btc(1)), "test_payment", "A test payment",
	).await;
	lightning.sync().await;
	bark_atk.try_pay_lightning(&invoice, None, false).await.unwrap();

	let payment_hash: ark::lightning::PaymentHash =
		Bolt11Invoice::from_str(&invoice).unwrap().into();
	let client = bark_atk.client().await;
	let htlc_vtxo_ids = htlc_send_vtxo_ids(&client, payment_hash).await;

	// The premise: the HTLC vtxos exist and the server never started paying.
	let db = Db::connect(&srv.config().postgres.clone()).await.unwrap();
	let attempts = db.read(async |t| Ok(t.query("
		SELECT id FROM lightning_payment_attempt WHERE payment_hash = $1
	", &[&payment_hash.to_string()]).await?)).await.unwrap();
	assert!(attempts.is_empty(), "the proxy should have swallowed the payment request");

	force_unlock_htlc_vtxos(&client, &htlc_vtxo_ids).await;
	let address = ctx.bitcoind().get_new_address();
	let err = client.offboard_vtxos(htlc_vtxo_ids.clone(), address.clone()).await
		.expect_err("server must refuse to offboard an HTLC vtxo");
	assert!(format!("{err:#}").contains("not spendable as a"), "unexpected error: {err:#}");

	ctx.generate_blocks(1).await;
	assert_eq!(ctx.bitcoind().get_received_by_address(&address), Amount::ZERO,
		"server paid out an HTLC vtxo");

	force_unlock_htlc_vtxos(&client, &htlc_vtxo_ids).await;
	let (res, _) = tokio::join!(
		client.refresh_vtxos(htlc_vtxo_ids.clone()),
		srv.trigger_round(),
	);
	let err = res.expect_err("server must refuse an HTLC vtxo as a round input");
	assert!(format!("{err:#}").contains("not spendable"), "unexpected error: {err:#}");

	let status = request_second_htlc_cosign(&ctx, &srv, &client, &htlc_vtxo_ids).await;
	assert_eq!(status.code(), tonic::Code::InvalidArgument);
	assert!(status.message().contains("not spendable as a"),
		"unexpected server response: {status:?}");
}

/// A banned HTLC vtxo must not be revocable, or a ban could be bypassed by
/// revoking it into fresh pubkey vtxos.
#[tokio::test]
async fn refuse_revocation_of_banned_htlc_send_vtxo() {
	require_bark_version!(> "0.5.0");

	let ctx = TestContext::new("server/refuse_revocation_of_banned_htlc_send_vtxo").await;

	let lightning = ctx.new_lightning_setup("lightningd").await;
	let srv = ctx.captaind("server").lightningd(&lightning.internal).funded(btc(10)).create().await;

	/// Accepts the payment request and then does nothing with it.
	#[derive(Clone)]
	struct SwallowInitiate;

	#[async_trait::async_trait]
	impl captaind::proxy::ArkRpcProxy for SwallowInitiate {
		async fn initiate_lightning_payment(
			&self,
			_upstream: &mut ArkClient,
			_req: protos::InitiateLightningPaymentRequest,
		) -> Result<protos::Empty, tonic::Status> {
			Ok(protos::Empty {})
		}

		async fn check_lightning_payment(
			&self,
			_upstream: &mut ArkClient,
			_req: protos::CheckLightningPaymentRequest,
		) -> Result<protos::LightningPaymentStatus, tonic::Status> {
			Ok(protos::LightningPaymentStatus {
				payment_status: Some(
					protos::lightning_payment_status::PaymentStatus::Pending(protos::Empty {}),
				),
			})
		}
	}

	let proxy = srv.start_proxy_no_mailbox(SwallowInitiate).await;

	let bark = ctx.bark("bark", &proxy.address).funded(btc(3)).create().await;
	bark.board_and_confirm_and_register(&ctx, btc(2)).await;

	let invoice = lightning.external.invoice(
		Some(btc(1)), "test_payment", "A test payment",
	).await;
	lightning.sync().await;
	bark.try_pay_lightning(&invoice, None, false).await.unwrap();

	let payment_hash: ark::lightning::PaymentHash =
		Bolt11Invoice::from_str(&invoice).unwrap().into();
	let client = bark.client().await;
	for id in htlc_send_vtxo_ids(&client, payment_hash).await {
		srv.ban_vtxo(id, 100).await;
	}

	let status = request_htlc_revocation(&srv, &client, payment_hash).await;
	assert_eq!(status.code(), tonic::Code::InvalidArgument);
	assert!(status.message().contains("is banned until block"),
		"unexpected server response: {status:?}");
}

/// HTLC VTXOs need to be revoked and cannot be used as offboard input. The client must
/// provide a Pubkey VTXO.
#[tokio::test]
async fn revoked_htlc_send_vtxo_can_be_offboarded() {
	require_bark_version!(> "0.5.0");

	let ctx = TestContext::new("server/revoked_htlc_send_vtxo_can_be_offboarded").await;

	let lightning = ctx.new_lightning_setup_no_channel("lightningd").await;
	let srv = ctx.captaind("server").lightningd(&lightning.internal).funded(btc(10)).create().await;

	let bark_1 = ctx.bark("bark-1", &srv).funded(btc(3)).create().await;
	bark_1.board_and_confirm_and_register(&ctx, btc(2)).await;

	let invoice = lightning.external.invoice(
		Some(btc(1)), "test_payment", "A test payment",
	).await;
	let payment_hash: ark::lightning::PaymentHash =
		Bolt11Invoice::from_str(&invoice).unwrap().into();
	bark_1.pay_lightning_wait(invoice, None).await;

	// The xpay call failed along with the attempt.
	let db = Db::connect(&srv.config().postgres.clone()).await.unwrap();
	assert_eq!(cln_xpay_status(&db, payment_hash).await.as_deref(), Some("fail"));

	// The revocation gave the funds back as a plain pubkey vtxo.
	let vtxos = bark_1.vtxos().await;
	assert!(!vtxos.is_empty(), "the revocation should have left spendable vtxos");
	assert!(vtxos.iter().all(|v| v.vtxo.policy_type == VtxoPolicyKind::Pubkey),
		"no HTLC vtxo should be left after revocation: {vtxos:#?}");

	// After revocation, client should be able to offboard a regular VTXO using
	// Pubkey policy.
	let address = ctx.bitcoind().get_new_address();
	srv.wait_for_vtxopool(&ctx).await;
	bark_1.offboard_all(&address).await;
	ctx.generate_blocks(1).await;
	assert_ne!(ctx.bitcoind().get_received_by_address(&address), Amount::ZERO,
		"revoked funds should still be offboardable");
}

#[tokio::test]
async fn server_refuse_claim_invoice_not_settled() {
	require_bark_version!(> "0.5.0");

	let ctx = TestContext::new("server/server_refuse_claim_invoice_not_settled").await;

	let lightning = ctx.new_lightning_setup("lightningd").await;

	// Start a server and link it to our cln installation
	let srv = ctx.captaind("server").lightningd(&lightning.external).funded(btc(10)).create().await;

	#[derive(Clone)]
	struct Proxy;
	#[async_trait::async_trait]
	impl captaind::proxy::ArkRpcProxy for Proxy {
		async fn claim_lightning_receive(
			&self, upstream: &mut ArkClient, mut req: protos::ClaimLightningReceiveRequest,
		) -> Result<protos::ArkoorPackageCosignResponse, tonic::Status> {
			req.payment_preimage = vec![1; 32];
			Ok(upstream.claim_lightning_receive(req).await?.into_inner())
		}
	}

	let proxy = srv.start_proxy_no_mailbox(Proxy).await;

	// Start a bark and create a VTXO to be able to board
	let bark = Arc::new(ctx.bark("bark", &proxy.address).funded(btc(3)).create().await);
	bark.board_and_confirm_and_register(&ctx, btc(2)).await;

	let invoice_info = bark.bolt11_invoice(btc(1)).await;

	let cloned = invoice_info.clone();
	tokio::spawn(async move { lightning.internal.pay_bolt11(cloned.invoice).await; });
	let err = bark.try_lightning_receive(&invoice_info.invoice).await.unwrap_err().to_alt_string();
	assert!(err.contains("bad user input: preimage doesn't match payment hash"), "err: {err}");

	assert_vtxopool_consistency(&srv).await;
}

#[tokio::test]
async fn server_should_release_hold_invoice_when_subscription_is_canceled() {
	require_bark_version!(> "0.5.0");

	let ctx = TestContext::new("server/server_should_release_hold_invoice_when_subscription_is_canceled").await;
	let cfg_htlc_forward_timeout = Duration::from_secs(5);

	let lightning = ctx.new_lightning_setup("lightningd").await;

	let srv = ctx.captaind("server").lightningd(&lightning.external).cfg(move |cfg| {
		// Set the receive_htlc_forward_timeout very short so the subscription
		// gets canceled quickly when the receiver doesn't prepare the claim
		cfg.receive_htlc_forward_timeout = cfg_htlc_forward_timeout
	}).create().await;
	ctx.fund_captaind(&srv, btc(10)).await;

	// Start a bark and create a VTXO to be able to board
	let bark = Arc::new(ctx.bark("bark-1", &srv).funded(btc(3)).create().await);
	bark.board_and_confirm_and_register(&ctx, btc(2)).await;

	let invoice_info = bark.bolt11_invoice(btc(1)).await;

	// Spawn the payment - it will be held by the server until claimed or canceled
	let cloned_invoice_info = invoice_info.clone();
	let sender = Arc::new(lightning.internal);
	let cloned_sender = sender.clone();
	let payment_result = tokio::spawn(async move {
		cloned_sender.try_pay_bolt11(cloned_invoice_info.invoice).await
	});

	// Wait for the HTLC forward timeout to elapse plus time for server to process
	tokio::time::sleep(cfg_htlc_forward_timeout + srv.config().invoice_check_interval).await;

	// The payment should fail because the subscription was canceled (receiver didn't claim)
	let err = payment_result.await.unwrap().unwrap_err().to_alt_string();
	assert!(err.contains("incorrect_or_unknown_payment_details"), "err: {err}");

	// The hold invoice was canceled along with the subscription.
	let db = Db::connect(&srv.config().postgres.clone()).await.unwrap();
	let payment_hash: ark::lightning::PaymentHash =
		Bolt11Invoice::from_str(&invoice_info.invoice).unwrap().into();
	wait_for_cln_hold_status(&db, payment_hash, "cancelled").await;

	// Verify the hold invoice was released by trying to pay again - should also fail
	let err = sender.try_pay_bolt11(invoice_info.invoice).await.unwrap_err().to_alt_string();
	assert!(err.contains("incorrect_or_unknown_payment_details"), "err: {err}");

	assert_vtxopool_consistency(&srv).await;
}

/// An accepted HTLC whose expiry turns out too close for the invoice is failed
/// back on the node, not only marked canceled, or it would block the channel
/// until it expires.
#[tokio::test]
async fn rejected_accepted_invoice_releases_held_htlcs() {
	let ctx = TestContext::new("server/rejected_accepted_invoice_releases_held_htlcs").await;
	let lightning = ctx.new_lightning_setup("lightningd").await;
	let srv = ctx.captaind("server").lightningd(&lightning.internal).create().await;

	let payment_hash = ark::lightning::Preimage::random().compute_payment_hash();
	let mut rpc = srv.get_public_rpc().await;
	let bolt11 = rpc.start_lightning_receive(protos::StartLightningReceiveRequest {
		payment_hash: payment_hash.as_ref().to_vec(),
		amount_sat: 100_000,
		min_cltv_delta: 6,
		mailbox_id: None,
		description: None,
		expiry_secs: None,
		claim_pubkey: None,
	}).await.unwrap().into_inner().bolt11;
	let invoice_delta = Bolt11Invoice::from_str(&bolt11).unwrap().min_final_cltv_expiry_delta();

	// The node accepts the payment while captaind isn't watching.
	srv.stop().await.unwrap();
	let mut hold_client = lightning.internal.hold_client().await;
	let payer = Arc::new(lightning.external);
	let pay = tokio::spawn({
		let payer = payer.clone();
		async move { payer.try_pay_bolt11(bolt11).await }
	});
	wait_for_hold_invoice_accepted(&mut hold_client, payment_hash).await;
	let list = hold::ListRequest {
		constraint: Some(hold::list_request::Constraint::PaymentHash(payment_hash.as_ref().to_vec())),
	};
	let lowest_expiry = hold_client.list(list.clone()).await.unwrap().into_inner().invoices[0]
		.htlcs.iter().filter_map(|h| h.cltv_expiry).min().unwrap();

	// Mine until the HTLC no longer leaves the invoice's delta, well before it expires.
	let tip = ctx.bitcoind().get_block_count().await;
	let rejection_tip = lowest_expiry - invoice_delta + 2;
	assert!(tip < rejection_tip && rejection_tip < lowest_expiry);
	ctx.generate_blocks((rejection_tip - tip) as u32).await;
	lightning.internal.wait_for_block_sync().await;

	srv.start().await.unwrap();
	let db = Db::connect(&srv.config().postgres).await.unwrap();
	wait_for_subscription_status(&db, payment_hash, "canceled").await;

	let state = hold_client.list(list).await.unwrap().into_inner().invoices[0].state();
	assert_eq!(state, hold::InvoiceState::Cancelled, "the held HTLCs must be failed back");
	pay.await.unwrap().expect_err("the payment fails once the HTLCs are failed back");
}

#[tokio::test]
async fn server_generated_invoice_has_configured_expiry() {
	require_bark_version!(> "0.5.0");

	let ctx = TestContext::new("server/server_generated_invoice_has_configured_expiry").await;
	let cfg_invoice_expiry = Duration::from_secs(5);

	let lightning = ctx.new_lightning_setup("lightningd").await;

	let srv = ctx.captaind("server").lightningd(&lightning.external).cfg(move |cfg| {
		// Set invoice expiry very short so invoice expires quickly
		cfg.invoice_expiry = cfg_invoice_expiry;
	}).create().await;
	ctx.fund_captaind(&srv, btc(10)).await;

	// Start a bark and create a VTXO to be able to board
	let bark = Arc::new(ctx.bark("bark-1", &srv).funded(btc(3)).create().await);
	bark.board_and_confirm_and_register(&ctx, btc(2)).await;

	let invoice_info = bark.bolt11_invoice(btc(1)).await;
	let invoice = Bolt11Invoice::from_str(&invoice_info.invoice).unwrap();
	let payment_hash = invoice.payment_hash().to_byte_array().to_vec();

	// Add 1 second because the server rounds down to the second
	tokio::time::sleep(cfg_invoice_expiry + Duration::from_secs(1)).await;

	// Poll for the cancellation instead of a single fixed-delay check: the
	// expiry sweep runs on a periodic tick, so a one-shot sleep can race it
	// under CI load.
	let mut rpc = srv.get_public_rpc().await;
	let mut status = protos::LightningReceiveStatus::Created as i32;
	for _ in 0..50 {
		let resp = rpc.check_lightning_receive(protos::CheckLightningReceiveRequest {
			hash: payment_hash.clone(),
			wait: false,
		}).await.unwrap().into_inner();
		status = resp.status;
		if status == protos::LightningReceiveStatus::Canceled as i32 {
			break;
		}
		tokio::time::sleep(poll_interval()).await;
	}
	assert_eq!(status, protos::LightningReceiveStatus::Canceled as i32,
		"expected CANCELED status, got {:?}", status);

	// Sender also rejects expired invoice, confirming expiry was set correctly in the invoice
	let err = lightning.internal.try_pay_bolt11(invoice_info.invoice).await.unwrap_err().to_alt_string();
	assert!(err.contains("Invoice expired"), "err: {err}");

	assert_vtxopool_consistency(&srv).await;
}

/// A caller that asks to wait must still get an immediate answer once the
/// subscription is canceled: no further status change can ever arrive, so
/// waiting would only keep the request open.
#[tokio::test]
async fn check_lightning_receive_returns_on_canceled_subscription() {
	let ctx = TestContext::new("server/check_lightning_receive_returns_on_canceled_subscription").await;

	let lightning = ctx.new_lightning_setup("lightningd").await;
	let srv = ctx.captaind("server").lightningd(&lightning.external).funded(btc(10)).cfg(|cfg| {
		// Short expiry so the invoice is swept and canceled quickly.
		cfg.invoice_expiry = Duration::from_secs(1);
		cfg.invoice_check_interval = Duration::from_secs(1);
	}).create().await;

	let payment_hash = ark::lightning::Preimage::random().compute_payment_hash();
	let mut rpc = srv.get_public_rpc().await;
	rpc.start_lightning_receive(protos::StartLightningReceiveRequest {
		payment_hash: payment_hash.as_ref().to_vec(),
		amount_sat: btc(1).to_sat(),
		min_cltv_delta: 6,
		mailbox_id: None,
		description: None,
		expiry_secs: None,
		claim_pubkey: None,
	}).await.unwrap();

	let db = Db::connect(&srv.config().postgres.clone()).await.unwrap();
	wait_for_subscription_status(&db, payment_hash, "canceled").await;

	let resp = rpc.check_lightning_receive(protos::CheckLightningReceiveRequest {
		hash: payment_hash.as_ref().to_vec(),
		wait: true,
	}).ready().await.unwrap().into_inner();
	assert_eq!(resp.status, protos::LightningReceiveStatus::Canceled as i32);
}

async fn server_claim_lightning_receive_is_idempotent(
	ctx: &TestContext,
	_lightning: &LightningPaymentSetup,
	srv: &Captaind,
	pay: impl AsyncFn(String),
) {
	// The new ServerHtlcRecv policy breaks LN receive for bark 0.5.0 and older
	require_bark_version!(> "0.5.0");

	srv.wait_for_vtxopool(&ctx).await;

	let bark = Arc::new(ctx.bark("bark-1", srv).funded(btc(3)).create().await);
	bark.board_and_confirm_and_register(&ctx, btc(2)).await;

	let invoice_info = bark.bolt11_invoice(btc(1)).await;

	tokio::join!(
		pay(invoice_info.invoice.clone()),
		bark.lightning_receive(&invoice_info.invoice).wait_millis(10_000),
	);

	// Wait for the onboarding round to be deeply enough confirmed
	ctx.generate_blocks(ROUND_CONFIRMATIONS).await;
	bark.spendable_balance().await;

	assert_eq!(bark.spendable_balance().await, btc(3));

	let vtxos_before = bark.vtxo_ids_no_sync().await;
	let status_before = bark.lightning_receive_status(&invoice_info.invoice).await.unwrap();
	assert_eq!(status_before.state, bark_json::cli::LightningReceiveStateKind::Settled);
	assert!(status_before.settled_at.is_some());

	// Claiming again should be a no-op.
	bark.lightning_receive(&invoice_info.invoice).wait_millis(10_000).await;

	assert_eq!(bark.spendable_balance().await, btc(3));
	assert_eq!(bark.vtxo_ids_no_sync().await, vtxos_before);
	assert_eq!(
		bark.lightning_receive_status(&invoice_info.invoice).await.unwrap().settled_at,
		status_before.settled_at,
	);

	assert_vtxopool_consistency(srv).await;
}
lightning_test!(server_claim_lightning_receive_is_idempotent);

/// A receive started without a claim key, the way wallets did before they
/// bound receives to one. Its claim can be prepared with any key.
struct KeylessReceive {
	invoice: String,
	payment_hash: PaymentHash,
}

/// Start a [KeylessReceive] with the CLTV delta wallets used before the
/// post-grant reserve was added.
async fn start_keyless_receive(srv: &Captaind, amount: Amount) -> KeylessReceive {
	// Plus Bark's exit margin, HTLC-recv claim delta, and prepare-claim reserve.
	let min_cltv_delta = {
		let cfg = srv.config();
		cfg.vtxo_exit_delta + cfg.htlc_expiry_delta + BlockDelta::new(12 + 18 + 2)
	};
	let payment_hash = ark::lightning::Preimage::random().compute_payment_hash();
	let invoice = srv.get_public_rpc().await.start_lightning_receive(protos::StartLightningReceiveRequest {
		payment_hash: payment_hash.as_ref().to_vec(),
		amount_sat: amount.to_sat(),
		min_cltv_delta: min_cltv_delta.into(),
		mailbox_id: None,
		description: None,
		expiry_secs: None,
		claim_pubkey: None,
	}).await.unwrap().into_inner().bolt11;
	KeylessReceive { invoice, payment_hash }
}

/// The latest HTLC recv expiry the server accepts for an accepted receive.
///
/// It depends on the chain height when the HTLC arrived, so tests can't
/// hardcode it.
async fn max_htlc_recv_expiry(srv: &Captaind, payment_hash: PaymentHash) -> u32 {
	let db = Db::connect(&srv.config().postgres).await.unwrap();
	let sub = db.read(async |t| t.get_htlc_subscription_by_payment_hash(payment_hash).await)
		.await.unwrap().expect("subscription exists");
	sub.lowest_incoming_htlc_expiry.expect("accepted")
		.saturating_sub(srv.config().htlc_expiry_delta)
		.into()
}

async fn server_returned_htlc_recv_vtxos_identical(
	ctx: &TestContext,
	_lightning: &LightningPaymentSetup,
	srv: &Captaind,
	pay: impl AsyncFn(String),
) {
	// The new ServerHtlcRecv policy breaks LN receive for bark 0.5.0 and older
	require_bark_version!(> "0.5.0");

	srv.wait_for_vtxopool(&ctx).await;

	// keyless, like a receive from an older wallet: any key can prepare it
	let receive = start_keyless_receive(srv, btc(1)).await;

	let mut client = srv.get_public_rpc().await;

	// pay runs concurrently with the gRPC assertions. In intra mode
	// pay_lightning_wait blocks forever (no one claims), so we use select!
	// to drop pay once the assertions complete.
	tokio::select! {
		_ = pay(receive.invoice) => {},
		_ = async {
			// Wait for the payment to be received
			client.check_lightning_receive(protos::CheckLightningReceiveRequest {
				hash: receive.payment_hash.to_vec(),
				wait: true,
			}).wait_millis(10_000).await.unwrap().into_inner();
			let htlc_recv_expiry = max_htlc_recv_expiry(srv, receive.payment_hash).await;

			let keypair = Keypair::new(&SECP, &mut bip39::rand::thread_rng());
			let req_1 = protos::PrepareLightningReceiveClaimRequest {
				payment_hash: receive.payment_hash.to_vec(),
				user_pubkey: keypair.public_key().serialize().to_vec(),
				htlc_recv_expiry,
				lightning_receive_anti_dos: None,
				claim_attestation: None,
			};
			let vtxos_1 = client.prepare_lightning_receive_claim(req_1.clone()).await.unwrap()
				.into_inner().htlc_vtxos.into_iter().map(|b| Vtxo::deserialize(&b))
				.collect::<Result<Vec<Vtxo<Full>>, _>>().unwrap();
			assert!(vtxos_1.iter().all(|v| v.has_all_witnesses()), "first call vtxos should be fully signed");

			// We test once again with the same request
			let vtxos_2 = client.prepare_lightning_receive_claim(req_1).await.unwrap()
				.into_inner().htlc_vtxos.into_iter().map(|b| Vtxo::deserialize(&b))
				.collect::<Result<Vec<Vtxo<Full>>, _>>().unwrap();
			assert!(vtxos_2.iter().all(|v| v.has_all_witnesses()), "retry call vtxos should be fully signed");

			// we change keypair to make sure server don't use it on second request
			let keypair = Keypair::new(&SECP, &mut bip39::rand::thread_rng());
			let req_2 = protos::PrepareLightningReceiveClaimRequest {
				payment_hash: receive.payment_hash.to_vec(),
				user_pubkey: keypair.public_key().serialize().to_vec(),
				htlc_recv_expiry,
				lightning_receive_anti_dos: None,
				claim_attestation: None,
			};

			let vtxos_3 = client.prepare_lightning_receive_claim(req_2).await.unwrap()
				.into_inner().htlc_vtxos.into_iter().map(|b| Vtxo::deserialize(&b))
				.collect::<Result<Vec<Vtxo<Full>>, _>>().unwrap();
			assert!(vtxos_3.iter().all(|v| v.has_all_witnesses()), "third call vtxos should be fully signed");

			assert_eq!(vtxos_1, vtxos_2, "should have the same VTXOs");
			assert_eq!(vtxos_1, vtxos_3, "should have the same VTXOs");
		} => {},
	}

	assert_vtxopool_consistency(srv).await;
}
lightning_test!(server_returned_htlc_recv_vtxos_identical);

/// Hammer `prepare_lightning_receive_claim` with 100 concurrent calls for the
/// same invoice. A single invoice must only ever pay out one set of HTLC
/// VTXOs, no matter how many requests race.
async fn server_concurrent_prepare_lightning_claim(
	ctx: &TestContext,
	_lightning: &LightningPaymentSetup,
	srv: &Captaind,
	pay: impl AsyncFn(String),
) {
	require_bark_version!(> "0.5.0");

	const NB_REQUESTS: usize = 100;

	srv.wait_for_vtxopool(&ctx).await;

	let invoice_amount = btc(1);
	// keyless, like a receive from an older wallet: any key can prepare it
	let receive = start_keyless_receive(srv, invoice_amount).await;

	let pg_cfg = srv.config().postgres.clone();
	let db = Db::connect(&pg_cfg).await.unwrap();

	// pay blocks until the payment is claimed, which never happens here, so
	// we race it against the wait for its HTLC to arrive and then drop it.
	tokio::select! {
		_ = pay(receive.invoice) => panic!("pay returned before any claim"),
		_ = async {
			srv.get_public_rpc().await.check_lightning_receive(
				protos::CheckLightningReceiveRequest {
					hash: receive.payment_hash.to_vec(),
					wait: true,
				},
			).wait_millis(10_000).await.unwrap();
		} => {},
	}
	let htlc_recv_expiry = max_htlc_recv_expiry(srv, receive.payment_hash).await;

	// Fire all requests at once, each over its own connection. Every call
	// uses a fresh user pubkey, so nothing but the server's own bookkeeping
	// ties the requests together.
	let results = join_all((0..NB_REQUESTS).map(|_| async {
		let mut client = srv.get_public_rpc().await;
		client.prepare_lightning_receive_claim(protos::PrepareLightningReceiveClaimRequest {
			payment_hash: receive.payment_hash.to_vec(),
			user_pubkey: Keypair::new(&SECP, &mut bip39::rand::thread_rng())
				.public_key().serialize().to_vec(),
			htlc_recv_expiry,
			lightning_receive_anti_dos: None,
			claim_attestation: None,
		}).await
	})).await;

	// Collect every distinct HTLC vtxo the calls handed out.
	let mut nb_success = 0;
	let mut returned_ids = HashSet::new();
	let mut returned_amount = Amount::ZERO;
	for result in results {
		if let Ok(response) = result {
			nb_success += 1;
			for bytes in response.into_inner().htlc_vtxos {
				let vtxo: Vtxo<Full> = Vtxo::deserialize(&bytes)
					.expect("server returned invalid vtxo");
				if returned_ids.insert(vtxo.id()) {
					returned_amount += vtxo.amount();
				}
			}
		}
	}
	let created = count_htlc_recv_vtxos(&db).await;
	info!("{} of {} concurrent calls succeeded, handing out {} distinct htlc-recv vtxos worth {}, {} created",
		nb_success, NB_REQUESTS, returned_ids.len(), returned_amount, created,
	);

	// However many calls succeed, the invoice must only pay out once:
	// the vtxos handed out must never be worth more than the invoice.
	assert!(nb_success > 0, "not a single request succeeded");
	assert!(returned_amount <= invoice_amount,
		"a {} invoice handed out {} worth of htlc vtxos",
		invoice_amount, returned_amount,
	);
	assert_eq!(created, returned_ids.len(),
		"server allocated {} htlc-recv vtxos but handed out {}",
		created, returned_ids.len(),
	);

	// The losers are told to retry, so a retry after the storm must
	// return the winner's vtxos instead of allocating a new set.
	let retry = srv.get_public_rpc().await
		.prepare_lightning_receive_claim(protos::PrepareLightningReceiveClaimRequest {
			payment_hash: receive.payment_hash.to_vec(),
			user_pubkey: Keypair::new(&SECP, &mut bip39::rand::thread_rng())
				.public_key().serialize().to_vec(),
			htlc_recv_expiry,
			lightning_receive_anti_dos: None,
			claim_attestation: None,
		}).await
		.expect("retry after the storm must succeed").into_inner();
	let retry_ids = retry.htlc_vtxos.iter()
		.map(|b| Vtxo::<Full>::deserialize(b).unwrap().id())
		.collect::<HashSet<_>>();
	assert_eq!(retry_ids, returned_ids, "retry allocated a new htlc set");
	assert_eq!(count_htlc_recv_vtxos(&db).await, created,
		"retry allocated extra htlc-recv vtxos",
	);

	assert_vtxopool_consistency(srv).await;
}
lightning_test!(server_concurrent_prepare_lightning_claim);

/// The server must refuse an HTLC-recv expiry that doesn't leave at
/// least `htlc_expiry_delta` blocks of margin below the inbound
/// Lightning HTLC's expiry. Otherwise a receiver could wait for the
/// inbound HTLC to time out and still claim the Ark VTXO.
async fn refuses_htlc_recv_expiry_past_lowest_incoming_htlc_expiry(
	ctx: &TestContext,
	_lightning: &LightningPaymentSetup,
	srv: &Captaind,
	pay: impl AsyncFn(String),
) {
	require_bark_version!(> "0.5.0");

	srv.wait_for_vtxopool(&ctx).await;

	// keyless, like a receive from an older wallet: any key can prepare it
	let receive = start_keyless_receive(srv, btc(1)).await;

	let mut client = srv.get_public_rpc().await;
	let htlc_expiry_delta = srv.config().htlc_expiry_delta;

	tokio::select! {
		_ = pay(receive.invoice) => {},
		_ = async {
			client.check_lightning_receive(protos::CheckLightningReceiveRequest {
				hash: receive.payment_hash.to_vec(),
				wait: true,
			}).wait_millis(10_000).await.unwrap().into_inner();

			let pg_cfg = srv.config().postgres.clone();
			let db = Db::connect(&pg_cfg).await.unwrap();
			let sub = db.read(async |t|
				t.get_htlc_subscription_by_payment_hash(receive.payment_hash).await
			).await.unwrap().expect("subscription should exist");
			let lowest = sub.lowest_incoming_htlc_expiry
				.expect("Accepted subscription must have lowest_incoming_htlc_expiry");

			// Boundary: requested + delta == lowest + 1. Server must refuse.
			let attacker_expiry = lowest.saturating_sub(htlc_expiry_delta).to_u32() + 1;
			let keypair = Keypair::new(&SECP, &mut bip39::rand::thread_rng());
			let req = protos::PrepareLightningReceiveClaimRequest {
				payment_hash: receive.payment_hash.to_vec(),
				user_pubkey: keypair.public_key().serialize().to_vec(),
				htlc_recv_expiry: attacker_expiry,
				lightning_receive_anti_dos: None,
				claim_attestation: None,
			};
			let err = client.prepare_lightning_receive_claim(req).await
				.expect_err("server must refuse htlc_recv_expiry + delta >= lowest");
			assert_eq!(err.code(), tonic::Code::InvalidArgument,
				"unexpected error: {err:?}");
			assert!(
				err.message().contains("too close to inbound HTLC expiry"),
				"unexpected error message: {}", err.message(),
			);

			// Just below the boundary: requested + delta == lowest. Must accept.
			let safe_expiry = lowest.saturating_sub(htlc_expiry_delta).to_u32();
			let keypair = Keypair::new(&SECP, &mut bip39::rand::thread_rng());
			let req_safe = protos::PrepareLightningReceiveClaimRequest {
				payment_hash: receive.payment_hash.to_vec(),
				user_pubkey: keypair.public_key().serialize().to_vec(),
				htlc_recv_expiry: safe_expiry,
				lightning_receive_anti_dos: None,
				claim_attestation: None,
			};
			client.prepare_lightning_receive_claim(req_safe).await
				.expect("server must accept htlc_recv_expiry just below the safety bound");
		} => {},
	}

	assert_vtxopool_consistency(srv).await;
}
lightning_test!(refuses_htlc_recv_expiry_past_lowest_incoming_htlc_expiry);

/// Reproduces a theft vector in the lightning receive flow.
///
/// The granted HTLC-recv VTXOs are an outgoing HTLC for the server, covered by
/// the inbound Lightning HTLC the payer locked into the server's hold invoice.
/// The server may only release the granted value (cosign the claim) while it
/// can still settle the hold invoice, i.e. while the inbound HTLC is live.
///
/// A malicious receiver requests an invoice with a small `min_cltv_delta`
/// (the server only enforces a maximum), pays it from their own node, prepares
/// the claim and then simply waits for the inbound HTLC to expire: their own
/// node gets refunded, while the subscription stays `HtlcsReady`. The server
/// must refuse the cooperative claim at that point. Otherwise the receiver
/// walks away with the granted VTXO value *and* the refunded payment, and the
/// server's hold settler keeps retrying a settle that can never succeed.
#[tokio::test]
async fn refuse_receive_claim_after_incoming_htlc_expiry() {
	let ctx = TestContext::new("server/refuse_receive_claim_after_incoming_htlc_expiry").await;

	let lightning = ctx.new_lightning_setup("lightningd").await;
	let srv = ctx
		.captaind("server")
		.lightningd(&lightning.internal)
		.funded(btc(10))
		.create()
		.await;

	let bark = ctx.bark("bark-1", &srv).funded(btc(3)).create().await;
	bark.board_and_confirm_and_register(&ctx, btc(2)).await;
	srv.wait_for_vtxopool(&ctx).await;

	// The attacker drives the receive flow directly at the RPC layer so they
	// can pick a small min_cltv_delta and control the timing of the claim.
	let preimage = ark::lightning::Preimage::from([7u8; 32]);
	let payment_hash = preimage.compute_payment_hash();
	let min_cltv_delta = 2u32;
	let mut rpc = srv.get_public_rpc().await;
	let invoice = rpc
		.start_lightning_receive(protos::StartLightningReceiveRequest {
			payment_hash: payment_hash.as_ref().to_vec(),
			amount_sat: btc(1).to_sat(),
			min_cltv_delta,
			mailbox_id: None,
			description: None,
			expiry_secs: None,
			claim_pubkey: None,
		})
		.await
		.expect("start receive failed")
		.into_inner()
		.bolt11;

	// The attacker's own node pays the hold invoice. The payment blocks until
	// it settles or fails, so it runs in the background.
	let payer = lightning.external;
	let pay_task = {
		let invoice = invoice.clone();
		tokio::spawn(async move { payer.try_pay_bolt11(invoice).await })
	};

	// Wait until the server holds the inbound HTLC.
	rpc.check_lightning_receive(protos::CheckLightningReceiveRequest {
		hash: payment_hash.as_ref().to_vec(),
		wait: true,
	})
	.wait_millis(10_000)
	.await
	.expect("inbound HTLC never arrived");

	let db = Db::connect(&srv.config().postgres.clone()).await.unwrap();
	let sub = db
		.read(async |t| t.get_htlc_subscription_by_payment_hash(payment_hash).await)
		.await
		.unwrap()
		.expect("subscription should exist");
	let lowest = sub
		.lowest_incoming_htlc_expiry
		.expect("Accepted subscription must record lowest incoming HTLC expiry");

	// Prepare the claim while the inbound HTLC is still live. The granted
	// HTLC-recv VTXOs are now outstanding value of the server.
	let keypair = Keypair::new(&SECP, &mut bip39::rand::thread_rng());
	let granted = rpc
		.prepare_lightning_receive_claim(protos::PrepareLightningReceiveClaimRequest {
			payment_hash: payment_hash.as_ref().to_vec(),
			user_pubkey: keypair.public_key().serialize().to_vec(),
			htlc_recv_expiry: lowest.saturating_sub(srv.config().htlc_expiry_delta).into(),
			lightning_receive_anti_dos: None,
			claim_attestation: None,
		})
		.await
		.expect("prepare should succeed while the inbound HTLC is live")
		.into_inner()
		.htlc_vtxos
		.into_iter()
		.map(|b| Vtxo::deserialize(&b).expect("server returned invalid vtxo"))
		.collect::<Vec<Vtxo<Full>>>();

	// Wait until the inbound HTLC expired: the attacker's node gets refunded.
	let tip = BlockHeight::new(ctx.bitcoind().get_block_count().await as u32);
	assert!(
		tip < lowest,
		"test premise broken: tip {tip} already past lowest {lowest}"
	);
	ctx.generate_blocks(lowest.checked_blocks_since(tip).unwrap() + 1).await;

	// The attack: claim the granted VTXOs cooperatively. The inbound HTLC is
	// expired, so the server can never settle its hold invoice: cosigning here
	// pays the attacker twice (granted VTXOs plus the refunded payment).
	let builder = ark::arkoor::package::ArkoorPackageBuilder::new_claim_all(
		granted.iter().cloned(),
		ark::VtxoPolicy::new_pubkey(
			Keypair::new(&SECP, &mut bip39::rand::thread_rng()).public_key(),
		),
	)
	.unwrap()
	.generate_user_nonces(&[keypair])
	.unwrap();

	let err = rpc
		.claim_lightning_receive(protos::ClaimLightningReceiveRequest {
			payment_hash: payment_hash.as_ref().to_vec(),
			payment_preimage: preimage.as_ref().to_vec(),
			cosign_request: Some(protos::ArkoorPackageCosignRequest::from(
				builder.cosign_request(),
			)),
		})
		.await
		.expect_err("server must refuse a claim it can no longer settle the inbound HTLC for");
	assert_eq!(
		err.code(),
		tonic::Code::InvalidArgument,
		"unexpected error: {err:?}"
	);

	pay_task.abort();
	assert_vtxopool_consistency(&srv).await;
}

/// A payment hash the server has already settled must not open a new receive.
///
/// The preimage is recorded once an outgoing payment to that hash succeeds, at
/// which point it is public. Issuing a receive for it would let the caller
/// collect server-funded HTLC-recv vtxos while the inbound payment refunds.
#[tokio::test]
async fn settled_hash_cannot_fund_new_receive() {
	require_bark_version!(> "0.5.0");

	let ctx = TestContext::new("server/settled_hash_cannot_fund_new_receive").await;

	let lightning = ctx.new_lightning_setup("lightningd").await;
	let srv = ctx.captaind("server").lightningd(&lightning.internal).funded(btc(10)).create().await;

	let bark = ctx.bark("bark-1", &srv).funded(btc(3)).create().await;
	bark.board_and_confirm_and_register(&ctx, btc(2)).await;
	srv.wait_for_vtxopool(&ctx).await;

	// Attacker-chosen preimage. Paying a small invoice with this hash teaches the
	// server the preimage: it lands in htlc_settlement.
	let preimage_bytes = [9u8; 32];
	let preimage = ark::lightning::Preimage::from(preimage_bytes);
	let payment_hash = preimage.compute_payment_hash();

	lightning.sync().await;
	let seed_invoice = lightning.external.invoice_with_preimage(
		Some(sat(10_000)), "seed", "seed the preimage", preimage_bytes,
	).await;
	bark.pay_lightning_wait(seed_invoice, None).await;

	let db = Db::connect(&srv.config().postgres.clone()).await.unwrap();
	wait_for_preimage_recorded(&db, payment_hash).await;

	// The same hash must now be refused for a receive.
	let err = srv.get_public_rpc().await
		.start_lightning_receive(protos::StartLightningReceiveRequest {
			payment_hash: payment_hash.as_ref().to_vec(),
			amount_sat: btc(1).to_sat(),
			min_cltv_delta: 6,
			mailbox_id: None,
			description: None,
			expiry_secs: None,
			claim_pubkey: None,
		})
		.await
		.expect_err("receive for an already-settled hash must be refused");
	assert_eq!(err.code(), tonic::Code::InvalidArgument, "unexpected error: {err:?}");
	assert!(err.message().contains("already been paid"), "unexpected message: {}", err.message());

	assert_vtxopool_consistency(&srv).await;
}

/// A receive started with a claim key is only prepared for that key, signed
/// by it. Knowing the payment hash, as the payer and every routing node do,
/// is not enough to take over the grant, shape it or look at it.
#[tokio::test]
async fn prepare_lightning_claim_requires_the_claim_key() {
	require_bark_version!(> "0.5.0");

	let ctx = TestContext::new("server/prepare_lightning_claim_requires_the_claim_key").await;
	let lightning = ctx.new_lightning_setup("lightningd").await;
	let payer = Arc::new(lightning.external);
	let srv = ctx.captaind("server").lightningd(&lightning.internal).funded(btc(10)).create().await;
	srv.wait_for_vtxopool(&ctx).await;
	let db = Db::connect(&srv.config().postgres.clone()).await.unwrap();
	let mut rpc = srv.get_public_rpc().await;

	let payment_hash = ark::lightning::Preimage::random().compute_payment_hash();
	let claim_key = Keypair::new(&SECP, &mut bip39::rand::thread_rng());
	let other_key = Keypair::new(&SECP, &mut bip39::rand::thread_rng());
	let start = |claim_key: &Keypair| protos::StartLightningReceiveRequest {
		payment_hash: payment_hash.as_ref().to_vec(),
		amount_sat: 100_000,
		min_cltv_delta: 6,
		mailbox_id: None,
		description: None,
		expiry_secs: None,
		claim_pubkey: Some(claim_key.public_key().serialize().to_vec()),
	};
	let invoice = rpc.start_lightning_receive(start(&claim_key)).await.unwrap().into_inner().bolt11;
	// starting it again returns the same receive, but not for another key
	let again = rpc.start_lightning_receive(start(&claim_key)).await.unwrap().into_inner().bolt11;
	assert_eq!(again, invoice);
	let err = rpc.start_lightning_receive(start(&other_key)).await
		.expect_err("the receive keeps its claim key");
	assert_eq!(err.code(), tonic::Code::InvalidArgument, "unexpected error: {err:?}");

	let pay = tokio::spawn({
		let payer = payer.clone();
		async move { payer.try_pay_bolt11(invoice).await }
	});
	wait_for_subscription_status(&db, payment_hash, "accepted").await;
	let sub = db.read(async |t| t.get_htlc_subscription_by_payment_hash(payment_hash).await)
		.await.unwrap().expect("subscription exists");
	let expiry = sub.lowest_incoming_htlc_expiry.expect("accepted")
		.saturating_sub(srv.config().htlc_expiry_delta);

	let prepare = |key: &Keypair, signer: Option<&Keypair>| protos::PrepareLightningReceiveClaimRequest {
		payment_hash: payment_hash.as_ref().to_vec(),
		user_pubkey: key.public_key().serialize().to_vec(),
		htlc_recv_expiry: expiry.into(),
		lightning_receive_anti_dos: None,
		claim_attestation: signer.map(|s|
			LightningReceiveClaimAttestation::new(payment_hash, expiry, s).serialize()
		),
	};

	for (key, signer) in [
		(&other_key, Some(&other_key)),
		(&claim_key, None),
		(&claim_key, Some(&other_key)),
	] {
		let err = rpc.prepare_lightning_receive_claim(prepare(key, signer)).await
			.expect_err("only the claim key's owner can prepare the claim");
		assert_eq!(err.code(), tonic::Code::InvalidArgument, "unexpected error: {err:?}");
	}
	assert_eq!(count_htlc_recv_vtxos(&db).await, 0);

	let granted = rpc.prepare_lightning_receive_claim(prepare(&claim_key, Some(&claim_key))).await
		.expect("the receiver prepares the claim").into_inner().htlc_vtxos;
	assert!(!granted.is_empty());
	let again = rpc.prepare_lightning_receive_claim(prepare(&claim_key, Some(&claim_key))).await
		.expect("the receiver retries").into_inner().htlc_vtxos;
	assert_eq!(again, granted, "a retry returns the same grant");
	rpc.prepare_lightning_receive_claim(prepare(&other_key, Some(&other_key))).await
		.expect_err("the grant isn't handed to anyone else");

	pay.abort();
}

/// A receive whose hash settled while it was only Accepted must not be granted
/// HTLC-recv vtxos. The inbound HTLC is not collected: the forward timeout
/// cancels the receive and the payer is refunded.
///
/// The race variant that the entry-point check cannot catch:
///
/// 1. Eve makes a small outgoing payment to a hold invoice on her node with hash
///    H, held so no settlement is recorded yet.
/// 2. Eve opens a server receive for H (allowed: not settled yet) and pays it,
///    so the subscription is Accepted.
/// 3. Eve settles the seed invoice. The preimage lands in htlc_settlement; the
///    hold settler sees H while the receive is only Accepted, so it skips and
///    advances past the hash without settling.
/// 4. Eve asks for the grant. Any granted HTLC-recv vtxo could be exited
///    unilaterally through its preimage clause while the inbound HTLC refunds.
#[tokio::test]
async fn settled_hash_cannot_be_granted_htlc_recv_vtxos() {
	require_bark_version!(> "0.5.0");

	let ctx = TestContext::new("server/settled_hash_cannot_be_granted_htlc_recv_vtxos").await;

	let lightning = ctx.new_lightning_setup("lightningd").await;
	let ark_ln = lightning.internal;
	let eve_ln = Arc::new(lightning.external);

	// Long enough that the Accepted receive survives until the grant request,
	// short enough to wait for the cancel that refunds the payer.
	let srv = ctx.captaind("server").lightningd(&ark_ln).funded(btc(10)).cfg(|cfg| {
		cfg.receive_htlc_forward_timeout = Duration::from_secs(20);
	}).create().await;
	let bark = ctx.bark("bark-1", &srv).funded(btc(3)).create().await;
	bark.board_and_confirm_and_register(&ctx, btc(2)).await;
	srv.wait_for_vtxopool(&ctx).await;

	let preimage = ark::lightning::Preimage::random();
	let payment_hash = preimage.compute_payment_hash();

	ark_ln.wait_for_block_sync().await;
	eve_ln.wait_for_block_sync().await;

	// Eve's seed hold invoice for H, paid by the server but held, so no
	// settlement is recorded yet.
	let mut eve_hold = eve_ln.hold_client().await;
	let seed_invoice = eve_hold.invoice(hold::InvoiceRequest {
		payment_hash: payment_hash.to_byte_array().to_vec(),
		amount_msat: sat(10_000).to_msat(),
		description: Some(hold::invoice_request::Description::Memo("seed".to_string())),
		min_final_cltv_expiry: Some(18),
		expiry: Some(3600),
		routing_hints: vec![],
	}).await.unwrap().into_inner().bolt11;
	bark.try_pay_lightning(&seed_invoice, None, false).await.unwrap();
	wait_for_hold_invoice_accepted(&mut eve_hold, payment_hash).await;

	let db = Db::connect(&srv.config().postgres.clone()).await.unwrap();

	// A receive for H is still allowed because H is not settled yet. Eve pays
	// it so the subscription is Accepted.
	let mut rpc = srv.get_public_rpc().await;
	let receive_invoice = rpc.start_lightning_receive(protos::StartLightningReceiveRequest {
		payment_hash: payment_hash.as_ref().to_vec(),
		amount_sat: btc(1).to_sat(),
		min_cltv_delta: 6,
		mailbox_id: None,
		description: None,
		expiry_secs: None,
		claim_pubkey: None,
	}).await.expect("receive should be allowed while H is unsettled").into_inner().bolt11;

	let pay_receive = {
		let eve_ln = eve_ln.clone();
		tokio::spawn(async move { eve_ln.try_pay_bolt11(receive_invoice).await })
	};
	wait_for_subscription_status(&db, payment_hash, "accepted").await;

	// Releasing the seed records the preimage while the receive is Accepted.
	eve_hold.settle(hold::SettleRequest {
		payment_preimage: preimage.as_ref().to_vec(),
	}).await.unwrap();
	wait_for_attempt_status(&db, payment_hash, "succeeded").await;
	wait_for_cln_xpay_status(&db, payment_hash, "success").await;
	wait_for_preimage_recorded(&db, payment_hash).await;

	let sub = db.read(async |t| t.get_htlc_subscription_by_payment_hash(payment_hash).await)
		.await.unwrap().expect("subscription should exist");
	let lowest = sub.lowest_incoming_htlc_expiry
		.expect("Accepted subscription must record lowest incoming HTLC expiry");

	let keypair = Keypair::new(&SECP, &mut bip39::rand::thread_rng());
	let err = rpc.prepare_lightning_receive_claim(protos::PrepareLightningReceiveClaimRequest {
		payment_hash: payment_hash.as_ref().to_vec(),
		user_pubkey: keypair.public_key().serialize().to_vec(),
		htlc_recv_expiry: lowest.saturating_sub(srv.config().htlc_expiry_delta).into(),
		lightning_receive_anti_dos: None,
		claim_attestation: None,
	}).await.expect_err("a settled hash must not be granted HTLC-recv vtxos");
	assert_eq!(err.code(), tonic::Code::InvalidArgument, "unexpected error: {err:?}");
	assert!(err.message().contains("already been paid"), "unexpected error: {err:?}");

	assert_eq!(count_htlc_recv_vtxos(&db).await, 0);

	// The receiver got nothing, so the server must not collect the inbound
	// payment. The forward timeout cancels the receive and the payer is refunded.
	for _ in 0..150 {
		if lightning_subscription_status(&db, payment_hash).await.as_deref() == Some("canceled") {
			break;
		}
		tokio::time::sleep(Duration::from_millis(200)).await;
	}
	assert_eq!(
		lightning_subscription_status(&db, payment_hash).await.as_deref(),
		Some("canceled"),
	);
	assert_eq!(cln_hold_status(&db, payment_hash).await.as_deref(), Some("cancelled"),
		"the hold invoice is canceled along with the receive");
	pay_receive.await.unwrap().expect_err("inbound payment for the receive must be refunded");

	assert_vtxopool_consistency(&srv).await;
}

/// An intra-Ark payment of a receive is refused while an outgoing payment to
/// another invoice with the same payment hash is still open.
///
/// This is what keeps the intra-Ark variant of
/// [settled_hash_cannot_be_granted_htlc_recv_vtxos] out of reach. There the
/// inbound side is the payer's HTLC-send vtxos, so refusing the grant only
/// leaves the payee unpaid if the payer can revoke, and a recorded settlement
/// blocks the revoke. Settling the hash while an intra-Ark receive is
/// Accepted needs a second open attempt for that hash.
#[tokio::test]
async fn intra_ark_payment_refused_while_same_hash_send_is_open() {
	require_bark_version!(> "0.5.0");

	let ctx = TestContext::new("server/intra_ark_payment_refused_while_same_hash_send_is_open").await;

	let lightning = ctx.new_lightning_setup("lightningd").await;
	let ark_ln = lightning.internal;
	let eve_ln = lightning.external;

	let srv = ctx.captaind("server").lightningd(&ark_ln).funded(btc(10)).create().await;
	let eve = ctx.bark("eve", &srv).funded(btc(3)).create().await;
	let payer = ctx.bark("payer", &srv).funded(btc(3)).create().await;
	eve.board_and_confirm_and_register(&ctx, btc(2)).await;
	payer.board_and_confirm_and_register(&ctx, btc(2)).await;
	srv.wait_for_vtxopool(&ctx).await;

	let preimage = ark::lightning::Preimage::random();
	let payment_hash = preimage.compute_payment_hash();

	ark_ln.wait_for_block_sync().await;
	eve_ln.wait_for_block_sync().await;

	// Eve's hold invoice for H, paid through the server and held, so the
	// outgoing attempt for H stays open.
	let mut eve_hold = eve_ln.hold_client().await;
	let seed_invoice = eve_hold.invoice(hold::InvoiceRequest {
		payment_hash: payment_hash.to_byte_array().to_vec(),
		amount_msat: sat(10_000).to_msat(),
		description: Some(hold::invoice_request::Description::Memo("seed".to_string())),
		min_final_cltv_expiry: Some(18),
		expiry: Some(3600),
		routing_hints: vec![],
	}).await.unwrap().into_inner().bolt11;
	eve.try_pay_lightning(&seed_invoice, None, false).await.unwrap();
	wait_for_hold_invoice_accepted(&mut eve_hold, payment_hash).await;

	// A receive for H is allowed: H is not settled.
	let mut rpc = srv.get_public_rpc().await;
	let receive_invoice = rpc.start_lightning_receive(protos::StartLightningReceiveRequest {
		payment_hash: payment_hash.as_ref().to_vec(),
		amount_sat: btc(0.5).to_sat(),
		min_cltv_delta: 6,
		mailbox_id: None,
		description: None,
		expiry_secs: None,
		claim_pubkey: None,
	}).await.expect("receive should be allowed while H is unsettled").into_inner().bolt11;

	let err = payer.try_pay_lightning(&receive_invoice, None, false).await
		.expect_err("intra-Ark payment must be refused while a send to H is open");
	assert!(err.to_string().contains("payment already in progress"), "unexpected error: {err:#}");

	let db = Db::connect(&srv.config().postgres.clone()).await.unwrap();
	assert_eq!(
		lightning_subscription_status(&db, payment_hash).await.as_deref(),
		Some("created"),
	);
	let vtxos = payer.vtxos().await;
	assert!(!vtxos.iter().any(|v| matches!(v.state, VtxoStateInfo::Locked { .. })),
		"payer should not have locked vtxos left: {vtxos:?}",
	);
}

#[tokio::test]
async fn should_refuse_paying_invoice_not_matching_htlcs() {
	require_bark_version!(> "0.5.0");

	let ctx = TestContext::new("server/should_refuse_paying_invoice_not_matching_htlcs").await;

	let lightning = ctx.new_lightning_setup("lightningd").await;

	let dummy_invoice = lightning.external.invoice(None, "dummy_invoice", "A dummy invoice").await;

	// Start a server and link it to our cln installation
	let srv = ctx.captaind("server").lightningd(&lightning.external).funded(btc(10)).create().await;

	#[derive(Clone)]
	struct Proxy(String);
	#[async_trait::async_trait]
	impl captaind::proxy::ArkRpcProxy for Proxy {
		async fn initiate_lightning_payment(
			&self, upstream: &mut ArkClient, mut req: protos::InitiateLightningPaymentRequest,
		) -> Result<protos::Empty, tonic::Status> {
			req.invoice = self.0.clone();
			let err = upstream.initiate_lightning_payment(req).await.unwrap_err();
			assert!(
				err.message().contains("htlc payment hash doesn't match invoice"),
				"unexpected server error: {}", err.message(),
			);
			Err(err)
		}
	}

	let proxy = srv.start_proxy_no_mailbox(Proxy(dummy_invoice)).await;

	// Start a bark and create a VTXO to be able to board
	let bark_1 = ctx.bark("bark-1", &proxy.address).funded(btc(3)).create().await;
	bark_1.board_and_confirm_and_register(&ctx, btc(2)).await;

	let invoice = lightning.external.invoice(Some(btc(1)), "real invoice", "A real invoice").await;

	bark_1.try_pay_lightning(invoice, None, false).await.unwrap();
}

#[tokio::test]
async fn should_cap_retry_for_at_maximum() {
	require_bark_version!(> "0.5.0");

	let ctx = TestContext::new("server/should_cap_retry_for_at_maximum").await;

	let lightning = ctx.new_lightning_setup("lightningd").await;
	let srv = ctx.captaind("server").lightningd(&lightning.internal).funded(btc(10)).create().await;

	// The wallet checks the maximum itself, so ask for more on its behalf.
	#[derive(Clone)]
	struct Proxy;
	#[async_trait::async_trait]
	impl captaind::proxy::ArkRpcProxy for Proxy {
		async fn initiate_lightning_payment(
			&self, upstream: &mut ArkClient, mut req: protos::InitiateLightningPaymentRequest,
		) -> Result<protos::Empty, tonic::Status> {
			req.retry_for_secs = Some(u32::MAX);
			Ok(upstream.initiate_lightning_payment(req).await?.into_inner())
		}
	}

	let proxy = srv.start_proxy_no_mailbox(Proxy).await;

	let bark_1 = ctx.bark("bark-1", &proxy.address).funded(btc(3)).create().await;
	bark_1.board_and_confirm_and_register(&ctx, btc(2)).await;
	lightning.sync().await;

	let invoice = lightning.external.invoice(Some(btc(1)), "real invoice", "A real invoice").await;
	let payment_hash = *Bolt11Invoice::from_str(&invoice).unwrap().payment_hash();
	bark_1.pay_lightning_wait(invoice, None).await;

	let max = srv.config().cln_xpay_max_retry_for;
	let db = Db::connect(&srv.config().postgres).await.unwrap();
	let attempt = db.read(async |t|
		t.get_latest_payment_attempt_by_payment_hash(payment_hash.into()).await
	).await.unwrap().expect("payment attempt");
	assert_eq!(attempt.retry_for, Some(max));
}

#[tokio::test]
async fn should_refuse_paying_invoice_whose_amount_is_higher_than_htlcs() {
	require_bark_version!(> "0.5.0");

	let ctx = TestContext::new("server/should_refuse_paying_invoice_whose_amount_is_higher_than_htlcs").await;

	let lightning = ctx.new_lightning_setup("lightningd").await;

	// Start a server and link it to our cln installation
	let srv = ctx.captaind("server").lightningd(&lightning.external).funded(btc(10)).create().await;

	#[derive(Clone)]
	struct Proxy;
	#[async_trait::async_trait]
	impl captaind::proxy::ArkRpcProxy for Proxy {
		async fn initiate_lightning_payment(
			&self, upstream: &mut ArkClient, mut req: protos::InitiateLightningPaymentRequest,
		) -> Result<protos::Empty, tonic::Status> {
			req.htlc_vtxo_ids.pop();
			let err = upstream.initiate_lightning_payment(req).await.unwrap_err();
			assert!(
				err.message().contains("HTLC VTXO sum of")
					&& err.message().contains("is less than the payment amount of"),
				"unexpected server error: {}", err.message(),
			);
			Err(err)
		}
	}

	let proxy = srv.start_proxy_no_mailbox(Proxy).await;

	// Start a bark and create a VTXO to be able to board
	let bark_1 = ctx.bark("bark-1", &proxy.address).funded(btc(3)).create().await;
	bark_1.board(btc(0.5)).await;
	bark_1.board(btc(0.6)).await;
	ctx.generate_blocks(BOARD_CONFIRMATIONS).await;
	bark_1.sync().await;

	let invoice = lightning.external.invoice(Some(btc(1)), "real invoice", "A real invoice").await;

	bark_1.try_pay_lightning(invoice, None, false).await.unwrap();
}

#[tokio::test]
async fn should_refuse_ln_pay_input_vtxo_that_is_being_exited() {
	require_bark_version!(> "0.5.0");

	let ctx = TestContext::new("server/should_refuse_ln_pay_input_vtxo_that_is_being_exited").await;

	trace!("Start lightningd-1");
	let lightningd = ctx.lightningd("lightningd-1").create().await;

	// the watchmand marks the exited vtxo, which makes the server refuse it
	let srv = ctx.captaind("server").lightningd(&lightningd).watchmand().create().await;

	let bark = ctx.bark("bark", &srv).funded(sat(1_000_000)).create().await;

	bark.board(sat(400_000)).await;
	bark.board(sat(400_000)).await;
	ctx.generate_blocks(BOARD_CONFIRMATIONS).await;

	// We created 2 vtxos, exit A so wallet will be able to spend B. But then we tweak the request to try spending A.
	let [vtxo_a, _vtxo_b] = bark.vtxos().await.try_into().unwrap();

	bark.start_exit_vtxos(&[vtxo_a.id]).await;
	complete_exit(&ctx, &bark).await;

	bark.claim_all_exits(bark.get_onchain_address().await).await;
	ctx.generate_blocks(1).await;

	assert_eq!(bark.onchain_balance().await, sat(596_429));

	#[derive(Clone)]
	struct Proxy(Wallet, WalletVtxoInfo);
	#[async_trait::async_trait]
	impl captaind::proxy::ArkRpcProxy for Proxy {
		async fn request_lightning_pay_htlc_cosign(
			&self, upstream: &mut ArkClient, mut req: protos::LightningPayHtlcCosignRequest,
		) -> Result<protos::ArkoorPackageCosignResponse, tonic::Status> {
			let (_, keypair) = self.0.pubkey_keypair(&self.1.user_pubkey.unwrap()).await.unwrap().unwrap();

			let outputs = req.parts[0].outputs.iter()
				.chain(&req.parts[0].isolated_outputs)
				.map(|o| ArkoorDestination::try_from(o.clone()).unwrap())
				.collect::<Vec<_>>();
			let output_refs = outputs.iter().collect::<Vec<_>>();

			let sig = ArkoorCosignAttestation::new(self.1.id, &output_refs, &keypair);

			req.parts[0].input_vtxo_id = self.1.id.to_bytes().to_vec();
			req.parts[0].attestation = sig.serialize().to_vec();
			Ok(upstream.request_lightning_pay_htlc_cosign(req).await?.into_inner())
		}
	}

	let proxy = srv.start_proxy_no_mailbox(
		Proxy(bark.client().await, vtxo_a.clone())
	).await;

	bark.set_ark_url(&proxy.address).await;

	let invoice = lightningd.invoice(Some(sat(100_000)), "real invoice", "A real invoice").await;

	let err = bark.try_pay_lightning(&invoice, None, false).await.unwrap_err().to_alt_string();
	assert!(err.contains(&format!(
		"bad user input: vtxo {} has exited onchain", vtxo_a.id,
	)), "err: {err}");
}

#[tokio::test]
async fn should_allow_dust_lightning_receive_request() {
	require_bark_version!(> "0.5.0");

	let ctx = TestContext::new("server/should_allow_dust_lightning_receive_request").await;

	trace!("Start lightningd-1");
	let lightningd = ctx.lightningd("lightningd-1").create().await;

	let srv = ctx.captaind("server").lightningd(&lightningd).create().await;

	let bark = ctx.bark("bark", &srv).funded(sat(1_000_000)).create().await;

	bark.board(sat(400_000)).await;
	ctx.generate_blocks(BOARD_CONFIRMATIONS).await;

	bark.try_bolt11_invoice(sat(300)).await.unwrap();

	assert_vtxopool_consistency(&srv).await;
}

#[tokio::test]
async fn should_refuse_over_max_vtxo_amount_lightning_receive_request() {
	require_bark_version!(> "0.5.0");

	let ctx = TestContext::new("server/should_refuse_over_max_vtxo_amount_lightning_receive_request").await;

	trace!("Start lightningd-1");
	let lightningd = ctx.lightningd("lightningd-1").create().await;

	let srv = ctx.captaind("server").lightningd(&lightningd).cfg(|cfg| {
		cfg.max_vtxo_amount = Some(sat(1_000_000));
	}).create().await;

	let bark = ctx.bark("bark", &srv).funded(sat(1_000_000)).create().await;

	bark.board(sat(400_000)).await;
	ctx.generate_blocks(BOARD_CONFIRMATIONS).await;

	#[derive(Clone)]
	struct Proxy;
	#[async_trait::async_trait]
	impl captaind::proxy::ArkRpcProxy for Proxy {
		async fn start_lightning_receive(
			&self, upstream: &mut ArkClient, mut req: protos::StartLightningReceiveRequest,
		) -> Result<protos::StartLightningReceiveResponse, tonic::Status> {
			req.amount_sat = 1_000_001;
			Ok(upstream.start_lightning_receive(req).await?.into_inner())
		}
	}

	let proxy = srv.start_proxy_no_mailbox(Proxy).await;

	bark.set_ark_url(&proxy.address).await;

	let err = bark.try_bolt11_invoice(sat(30_000)).await.unwrap_err().to_alt_string();
	assert!(err.contains("Requested amount exceeds limit of 0.01000000 BTC"), "err: {err}");

	assert_vtxopool_consistency(&srv).await;
}

#[tokio::test]
async fn should_refuse_over_max_ln_receive_amount_invoice_request() {
	let ctx = TestContext::new("server/should_refuse_over_max_ln_receive_amount_invoice_request").await;

	trace!("Start lightningd-1");
	let lightningd = ctx.lightningd("lightningd-1").create().await;

	let srv = ctx.captaind("server").lightningd(&lightningd).cfg(|cfg| {
		cfg.max_ln_receive_amount = Some(sat(100_000));
	}).create().await;

	let bark = ctx.bark("bark", &srv).funded(sat(1_000_000)).create().await;

	bark.board(sat(400_000)).await;
	ctx.generate_blocks(BOARD_CONFIRMATIONS).await;

	let err = bark.try_bolt11_invoice(sat(100_001)).await.unwrap_err().to_alt_string();
	assert!(err.contains("lightning receive amount exceeds limit of 0.00100000 BTC"), "err: {err}");

	// At the limit is still allowed.
	bark.try_bolt11_invoice(sat(100_000)).await.unwrap();

	// zero disables lightning receives entirely
	srv.stop().await.unwrap();
	srv.config_mut().max_ln_receive_amount = Some(Amount::ZERO);
	srv.start().await.unwrap();
	// A restart reserves new ports, so bark has to be re-pointed at the server.
	bark.set_ark_url(&srv).await;

	let err = bark.try_bolt11_invoice(sat(1_000)).await.unwrap_err().to_alt_string();
	assert!(err.contains("lightning receive is temporarily disabled"), "err: {err}");

	assert_vtxopool_consistency(&srv).await;
}

/// The server refuses a payment amount below the amount of the invoice.
#[tokio::test]
async fn initiate_lightning_payment_refuses_underpayment() {
	let ctx = TestContext::new("server/initiate_lightning_payment_refuses_underpayment").await;
	let srv = ctx.captaind("server").create().await;
	let bark = ctx.bark("bark", &srv).funded(sat(200_000)).create().await;
	let input_ids = bark.board_and_confirm_and_register(&ctx, sat(100_000)).await;
	let client = bark.client().await;

	// The server refuses before it contacts a lightning node, so the invoice needs no payee.
	let secp = bitcoin::secp256k1::Secp256k1::new();
	let payee_key = bitcoin::secp256k1::SecretKey::new(&mut bip39::rand::thread_rng());
	let payment_hash = ark::lightning::Preimage::random().compute_payment_hash();
	let invoice = InvoiceBuilder::new(Currency::Regtest)
		.description("underpaid".into())
		.payment_hash(sha256::Hash::from_byte_array(payment_hash.to_byte_array()))
		.payment_secret(PaymentSecret([0x11; 32]))
		.current_timestamp()
		.min_final_cltv_expiry_delta(18)
		.amount_milli_satoshis(sat(50_000).to_msat())
		.build_signed(|hash| secp.sign_ecdsa_recoverable(hash, &payee_key))
		.unwrap();

	let htlcs = RawHtlcSend::cosign(&ctx, &srv, &client, &input_ids, payment_hash).await;
	let err = htlcs.initiate(&srv, &invoice.to_string(), sat(49_999)).await.unwrap_err();
	assert_eq!(err.code(), tonic::Code::InvalidArgument, "{err}");
	assert!(err.message().contains("requested payment amount too low for invoice"), "{err}");
}

#[tokio::test]
async fn max_ln_send_amount() {
	let ctx = TestContext::new("server/max_ln_send_amount").await;

	let lightning = ctx.new_lightning_setup("lightningd").await;

	let srv = ctx.captaind("server").lightningd(&lightning.internal).cfg(|cfg| {
		cfg.max_ln_send_amount = Some(sat(100_000));
	}).create().await;

	let bark = ctx.bark("bark", &srv).funded(btc(1)).create().await;
	bark.board_and_confirm_and_register(&ctx, sat(50_000_000)).await;

	// exceeds limit, should fail
	let invoice = lightning.external.invoice(Some(sat(200_000)), "over", "over the limit").await;
	lightning.sync().await;
	let spendable = bark.spendable_balance().await;
	let err = bark.try_pay_lightning(invoice, None, true).await.unwrap_err().to_alt_string();
	assert!(err.contains("lightning send amount exceeds limit of 0.00100000 BTC"), "err: {err}");

	// The refusal must release the vtxos locked for the HTLC.
	bark.assert_unchanged_after_refusal(spendable).await;

	// a payment within the limit still works
	let invoice = lightning.external.invoice(Some(sat(50_000)), "within", "within the limit").await;
	bark.pay_lightning_wait(invoice, None).await;

	// zero disables lightning sends entirely
	srv.stop().await.unwrap();
	srv.config_mut().max_ln_send_amount = Some(Amount::ZERO);
	srv.start().await.unwrap();
	// A restart reserves new ports, so bark has to be re-pointed at the server.
	bark.set_ark_url(&srv).await;

	let invoice = lightning.external.invoice(Some(sat(10_000)), "disabled", "disabled").await;
	let err = bark.try_pay_lightning(invoice, None, true).await.unwrap_err().to_alt_string();
	assert!(err.contains("lightning send is temporarily disabled"), "err: {err}");
}

#[tokio::test]
async fn server_can_use_multi_input_from_vtxo_pool() {
	require_bark_version!(> "0.5.0");

	let ctx = TestContext::new("server/server_can_use_multi_input_from_vtxo_pool").await;

	let lightning = ctx.new_lightning_setup("lightningd").await;

	// Start a server and link it to our cln installation
	let srv = ctx.captaind("server").lightningd(&lightning.external).cfg(|cfg| {
		cfg.vtxopool.vtxo_targets = vec![
			VtxoTarget { count: 5, amount: sat(100_000) },
		];
	}).create().await;
	ctx.fund_captaind(&srv, btc(10)).await;
	srv.wait_for_vtxopool(&ctx).await;

	// Start a bark and create a VTXO to be able to board
	let bark = Arc::new(ctx.bark("bark", &srv).funded(btc(3)).create().await);
	let board_amount = btc(2);
	bark.board_and_confirm_and_register(&ctx, board_amount).await;

	let pay_amount = sat(200_000);
	let invoice_info = bark.bolt11_invoice(pay_amount).await;
	let invoice = Bolt11Invoice::from_str(&invoice_info.invoice).unwrap();
	let _ = bark.lightning_receive_status(&invoice).await.unwrap();

	let cloned_invoice_info = invoice_info.clone();
	let res1 = tokio::spawn(async move {
		lightning.internal.pay_bolt11(cloned_invoice_info.invoice).await
	});

	bark.lightning_receive(&invoice_info.invoice).wait_millis(10_000).await;

	// We use that to sync and get onboarded vtxos
	let balance = bark.spendable_balance().await;

	// HTLC settlement on lightning side
	res1.ready().await.unwrap();

	assert_eq!(balance, pay_amount + board_amount);

	// The claim settled the hold invoice, and its row says so.
	let db = Db::connect(&srv.config().postgres.clone()).await.unwrap();
	wait_for_cln_hold_status(&db, ark::lightning::PaymentHash::from(&invoice), "paid").await;

	assert_vtxopool_consistency(&srv).await;
}

#[tokio::test]
async fn server_can_use_vtxo_pool_change_for_next_receive() {
	require_bark_version!(> "0.5.0");

	let ctx = TestContext::new("server/server_can_use_vtxo_pool_change_for_next_receive").await;

	let lightning = ctx.new_lightning_setup("lightningd").await;

	// Start a server and link it to our cln installation
	let srv = ctx.captaind("server").lightningd(&lightning.external).cfg(|cfg| {
		cfg.vtxopool.vtxo_targets = vec![
			VtxoTarget { count: 5, amount: sat(100_000) },
		];
	}).create().await;
	ctx.fund_captaind(&srv, btc(10)).await;
	srv.wait_for_vtxopool(&ctx).await;
	ctx.generate_blocks(BOARD_CONFIRMATIONS).await;

	// Start a bark and create a VTXO to be able to board
	let bark = Arc::new(ctx.bark("bark", &srv).funded(btc(3)).create().await);
	let board_amount = btc(2);
	bark.board_and_confirm_and_register(&ctx, board_amount).await;

	let first_pay_amount = sat(50_000);
	let second_pay_amount = sat(25_000);

	let sender = Arc::new(lightning.internal);

	// First block consumes only vtxo of the pool
	{
		let invoice_info = bark.bolt11_invoice(first_pay_amount).await;

		let cloned_invoice_info = invoice_info.clone();
		let cloned_sender = sender.clone();
		let res1 = tokio::spawn(async move {
			cloned_sender.pay_bolt11(cloned_invoice_info.invoice).await
		});


		bark.lightning_receive(&invoice_info.invoice).wait_millis(10_000).await;
		// HTLC settlement on lightning side
		res1.ready().await.unwrap();
	}

	// Second block consumes change from the first block
	{
		let invoice_info = bark.bolt11_invoice(second_pay_amount).await;

		let cloned_invoice_info = invoice_info.clone();
		let cloned_sender = sender.clone();
		let res1 = tokio::spawn(async move {
			cloned_sender.pay_bolt11(cloned_invoice_info.invoice).await
		});


		bark.lightning_receive(&invoice_info.invoice).wait_millis(10_000).await;
		// HTLC settlement on lightning side
		res1.ready().await.unwrap();
	}

	// We use that to sync and get onboarded vtxos
	let balance = bark.spendable_balance().await;

	assert_eq!(balance, first_pay_amount + second_pay_amount + board_amount);

	assert_vtxopool_consistency(&srv).await;
}

#[tokio::test]
async fn vtxo_pool_allocation_stores_checkpoint_vtxos() {
	require_bark_version!(> "0.5.0");

	let ctx = TestContext::new("server/vtxo_pool_allocation_stores_checkpoint_vtxos").await;

	let lightning = ctx.new_lightning_setup("lightningd").await;

	let srv = ctx.captaind("server").lightningd(&lightning.external).cfg(|cfg| {
		cfg.vtxopool.vtxo_targets = vec![
			VtxoTarget { count: 5, amount: sat(100_000) },
		];
	}).create().await;
	ctx.fund_captaind(&srv, btc(10)).await;
	srv.wait_for_vtxopool(&ctx).await;

	let bark = Arc::new(ctx.bark("bark", &srv).funded(btc(3)).create().await);
	bark.board_and_confirm_and_register(&ctx, btc(2)).await;

	let invoice_info = bark.bolt11_invoice(sat(50_000)).await;
	let cloned_invoice_info = invoice_info.clone();
	let res1 = tokio::spawn(async move {
		lightning.internal.pay_bolt11(cloned_invoice_info.invoice).await
	});

	bark.lightning_receive(&invoice_info.invoice).wait_millis(10_000).await;
	// HTLC settlement on lightning side
	res1.ready().await.unwrap();

	// A spent pool vtxo is spent into a checkpoint the server can sweep at
	// expiry, and the allocation's arkoor txs spend that checkpoint in turn.
	let pg_cfg = srv.config().postgres.clone();
	let db = Db::connect(&pg_cfg).await.unwrap();
	let checkpoints = db.read(async |t| {
		let row = t.query_one("
			SELECT COUNT(*)
			FROM vtxo_pool
			JOIN vtxo input ON input.vtxo_id = vtxo_pool.vtxo_id
			JOIN vtxo checkpoint ON checkpoint.vtxo_txid = input.oor_spent_txid
			WHERE vtxo_pool.spent_at IS NOT NULL
				AND checkpoint.policy_type = 'checkpoint'
				AND checkpoint.oor_spent_txid IS NOT NULL
		", &[]).await?;
		Ok(row.get::<_, i64>(0))
	}).await.unwrap();
	assert!(checkpoints > 0,
		"a pool allocation must route through a checkpoint vtxo; found none");
}

#[tokio::test]
async fn initiate_lightning_payment_fails_without_register_vtxo_transactions() {
	require_bark_version!(> "0.5.0");

	let ctx = TestContext::new("server/initiate_lightning_payment_fails_without_register_vtxo_transactions").await;

	let lightning = ctx.new_lightning_setup("lightningd").await;

	// Start a server and link it to our cln installation
	let srv = ctx.captaind("server").lightningd(&lightning.internal).funded(btc(10)).create().await;

	// Create a proxy that drops register_vtxo_transactions calls (returns success without calling upstream)
	#[derive(Clone)]
	struct Proxy;
	#[async_trait::async_trait]
	impl captaind::proxy::ArkRpcProxy for Proxy {
		async fn register_vtxo_transactions(
			&self, _upstream: &mut ArkClient, _req: protos::RegisterVtxoTransactionsRequest,
		) -> Result<protos::Empty, tonic::Status> {
			// Drop the call - return success but don't register with upstream
			Ok(protos::Empty {})
		}
	}

	let proxy = srv.start_proxy_no_mailbox(Proxy).await;

	// Start a bark and create a VTXO
	let bark_1 = ctx.bark("bark-1", &proxy.address).funded(btc(3)).create().await;
	bark_1.board_and_confirm_and_register(&ctx, btc(2)).await;

	let invoice = lightning.external.invoice(Some(btc(1)), "test_payment", "A test payment").await;

	// The payment should fail because register_vtxo_transactions was dropped:
	// the HTLC vtxo stays in `unregistered` state, and check_spendable rejects it.
	let err = bark_1.try_pay_lightning(invoice, None, false).await.unwrap_err();
	assert!(err.to_string().contains("not spendable") && err.to_string().contains("unregistered"),
		"Expected error about unregistered vtxo, got: {err}");
}

/// Verify that `check_lightning_receive` returns via the 30-second
/// poll-interval fallback when the broadcast notification is not
/// received.
///
/// Calls `check_lightning_receive_with_rx` with a disconnected
/// broadcast receiver so the notification can never arrive.  The
/// payment is sent concurrently; the server can only detect the
/// status change through the poll fallback.  Asserts the call took
/// at least 28 seconds.
#[tokio::test]
async fn check_lightning_receive_poll_interval_fallback() {
	let ctx = TestContext::new("server/check_lightning_receive_poll_interval_fallback").await;

	let lightning = ctx.new_lightning_setup("lightningd").await;

	let srv = ctx.new_server_with_cfg("server", Some(&lightning.internal), |_| {}).await;

	// Create a preimage and derive the payment hash.
	let preimage = ark::lightning::Preimage::from(rand::random::<[u8; 32]>());
	let payment_hash = preimage.compute_payment_hash();

	// Create a hold invoice on the server.
	let resp = srv.start_lightning_receive(
		payment_hash, btc(1), BlockDelta::new(18), None, None, None, None,
	).await.unwrap();

	// Create a disconnected receiver: the sender is kept alive so
	// recv() blocks forever instead of returning Closed.
	let (_no_op_tx, mut disconnected_rx) =
		tokio::sync::broadcast::channel::<ark::lightning::PaymentHash>(1);

	let start = std::time::Instant::now();

	// Pay the invoice in the background.  The hold plugin will hold
	// the HTLC so pay_bolt11 blocks until settled or canceled.
	let bolt11 = resp.bolt11;
	tokio::spawn(async move {
		lightning.external.pay_bolt11(bolt11).await;
	});

	// check_lightning_receive_with_rx uses a disconnected receiver so
	// the notification can never arrive.  It can only detect the status
	// change through the 30-second poll fallback.
	let srv_clone = srv.clone();
	let sub = tokio::spawn(async move {
		srv_clone.check_lightning_receive_with_rx(
			payment_hash, true, &mut disconnected_rx,
		).await.unwrap()
	}).await.unwrap();
	let elapsed = start.elapsed();

	assert_eq!(
		sub.status,
		server::database::ln::LightningHtlcSubscriptionStatus::Accepted,
		"expected Accepted status, got {:?}", sub.status,
	);
	assert!(
		elapsed >= Duration::from_secs(28),
		"expected at least ~30s for poll fallback, but took {:?}", elapsed,
	);

	assert_vtxopool_consistency_db(srv.database()).await;
}

/// A waiting `check_lightning_receive` must only re-read its receive for an
/// update on its own payment hash. Updates for other hashes would otherwise
/// make every waiter hit the database.
#[tokio::test]
async fn check_lightning_receive_ignores_other_payment_updates() {
	let ctx = TestContext::new("server/check_lightning_receive_ignores_other_payment_updates").await;
	let lightning = ctx.new_lightning_setup("lightningd").await;
	let srv = ctx.new_server_with_cfg("server", Some(&lightning.internal), |_| {}).await;

	let preimage = ark::lightning::Preimage::from(rand::random::<[u8; 32]>());
	let payment_hash = preimage.compute_payment_hash();
	srv.start_lightning_receive(
		payment_hash, btc(1), BlockDelta::new(18), None, None, None, None,
	).await.unwrap();

	let (update_tx, mut update_rx) = tokio::sync::broadcast::channel::<PaymentHash>(16);
	let srv_clone = srv.clone();
	let wait = tokio::spawn(async move {
		srv_clone.check_lightning_receive_with_rx(payment_hash, true, &mut update_rx).await.unwrap()
	});
	tokio::time::sleep(Duration::from_secs(1)).await;
	assert!(!wait.is_finished(), "an unpaid receive must keep waiting");

	// Change the status without notifying, so only a re-read can see it.
	srv.database().write(async |t| {
		t.execute(
			"UPDATE lightning_htlc_subscription \
			SET status = 'canceled'::lightning_htlc_subscription_status, updated_at = NOW() \
			WHERE payment_hash = $1",
			&[&payment_hash.to_string()],
		).await?;
		Ok(())
	}).await.unwrap();

	let other = ark::lightning::Preimage::from(rand::random::<[u8; 32]>()).compute_payment_hash();
	update_tx.send(other).unwrap();
	tokio::time::sleep(Duration::from_secs(1)).await;
	assert!(!wait.is_finished(), "an update for another payment hash re-read the receive");

	update_tx.send(payment_hash).unwrap();
	let sub = tokio::time::timeout(Duration::from_secs(10), wait).await.unwrap().unwrap();
	assert_eq!(sub.status, server::database::ln::LightningHtlcSubscriptionStatus::Canceled);
}

/// Plant an hArk unlock hash in `round_participation`, returning its preimage.
async fn plant_unlock_preimage(db: &Db, preimage: ark::lightning::Preimage) {
	db.write(async |t| {
		t.execute(
			"INSERT INTO round_participation (unlock_hash, unlock_preimage, round_id, created_at) \
			VALUES ($1, $2, REPEAT('0', 64), NOW())",
			&[
				&preimage.compute_payment_hash().to_string(),
				&preimage.to_string(),
			],
		).await?;
		Ok(())
	}).await.unwrap();
}

/// A receive whose payment hash is an existing hArk unlock hash must be
/// refused: it would put the same secret in two domains at once.
#[tokio::test]
async fn refuse_receive_with_unlock_hash_as_payment_hash() {
	let ctx = TestContext::new("server/refuse_receive_with_unlock_hash_as_payment_hash").await;
	let lightning = ctx.new_lightning_setup("lightningd").await;
	let srv = ctx.captaind("server").lightningd(&lightning.internal).funded(btc(10)).create().await;

	let db = Db::connect(&srv.config().postgres.clone()).await.unwrap();
	let preimage = ark::lightning::Preimage::from([7u8; 32]);
	plant_unlock_preimage(&db, preimage).await;
	let payment_hash = preimage.compute_payment_hash();

	let mut rpc = srv.get_public_rpc().await;
	let err = rpc.start_lightning_receive(protos::StartLightningReceiveRequest {
		payment_hash: payment_hash.as_ref().to_vec(),
		amount_sat: 10_000,
		min_cltv_delta: 8,
		mailbox_id: None,
		description: None,
		expiry_secs: None,
		claim_pubkey: None,
	}).await.expect_err("must refuse a payment hash that is an existing unlock hash");
	assert_eq!(err.code(), tonic::Code::InvalidArgument);
	assert!(err.message().contains("unlock hash"), "unexpected error: {err:?}");
}

/// An invoice expires after the expiry the client asks for, up to the
/// server's `invoice_expiry`, which is also the default. Asking again for the
/// same payment hash returns the existing invoice, unless the expiry differs.
#[tokio::test]
async fn invoice_expiry_is_chosen_by_the_client() {
	let ctx = TestContext::new("server/invoice_expiry_is_chosen_by_the_client").await;
	let lightning = ctx.new_lightning_setup("lightningd").await;
	let srv = ctx.captaind("server").lightningd(&lightning.internal).funded(btc(10)).cfg(|cfg| {
		cfg.invoice_expiry = Duration::from_secs(3600);
	}).create().await;

	let mut rpc = srv.get_public_rpc().await;
	let mut start_for = async |payment_hash: PaymentHash, expiry_secs: Option<u64>| {
		rpc.start_lightning_receive(protos::StartLightningReceiveRequest {
			payment_hash: payment_hash.to_vec(),
			amount_sat: 10_000,
			min_cltv_delta: 8,
			mailbox_id: None,
			description: None,
			expiry_secs,
			claim_pubkey: None,
		}).await.map(|r| Bolt11Invoice::from_str(&r.into_inner().bolt11).unwrap())
	};

	let payment_hash = ark::lightning::Preimage::random().compute_payment_hash();
	let invoice = start_for(payment_hash, Some(600)).await.unwrap();
	assert_eq!(start_for(payment_hash, Some(600)).await.unwrap(), invoice);
	assert_eq!(start_for(payment_hash, None).await.unwrap(), invoice);
	let err = start_for(payment_hash, Some(300)).await
		.expect_err("must refuse an expiry that differs from the existing invoice");
	assert_eq!(err.code(), tonic::Code::InvalidArgument);
	assert!(err.message().contains("already exists"), "unexpected error: {err:?}");

	let mut start = async |expiry_secs: Option<u64>| {
		start_for(ark::lightning::Preimage::random().compute_payment_hash(), expiry_secs).await
	};

	let invoice = start(None).await.unwrap();
	assert_eq!(invoice.expiry_time(), Duration::from_secs(3600));

	let invoice = start(Some(600)).await.unwrap();
	assert_eq!(invoice.expiry_time(), Duration::from_secs(600));

	let err = start(Some(3601)).await.expect_err("must refuse an expiry above the maximum");
	assert_eq!(err.code(), tonic::Code::InvalidArgument);
	assert!(err.message().contains("exceeds the maximum of 3600s"), "unexpected error: {err:?}");

	let err = start(Some(0)).await.expect_err("must refuse an invoice that is born expired");
	assert_eq!(err.code(), tonic::Code::InvalidArgument);
}

/// A lightning send whose payment hash is an existing hArk unlock hash must
/// be refused at the HTLC cosign: it would put the same secret in two
/// domains at once.
#[tokio::test]
async fn refuse_send_with_unlock_hash_as_payment_hash() {
	require_bark_version!(> "0.5.0");

	let ctx = TestContext::new("server/refuse_send_with_unlock_hash_as_payment_hash").await;
	let lightning = ctx.new_lightning_setup("lightningd").await;
	let srv = ctx.captaind("server").lightningd(&lightning.internal).funded(btc(10)).create().await;

	let bark = ctx.bark("bark-1", &srv).funded(sat(500_000)).create().await;
	bark.board_and_confirm_and_register(&ctx, sat(200_000)).await;

	let db = Db::connect(&srv.config().postgres.clone()).await.unwrap();
	let unlock_preimage = ark::lightning::Preimage::from([7u8; 32]);
	plant_unlock_preimage(&db, unlock_preimage).await;

	// The attacker's own invoice with payment_hash == their unlock hash.
	let mut preimage = [0u8; 32];
	preimage.copy_from_slice(unlock_preimage.as_ref());
	let invoice = lightning.external.invoice_with_preimage(
		Some(sat(10_000)), "cross-domain", "x", preimage,
	).await;

	let err = bark.try_pay_lightning(invoice, None, false)
		.await.expect_err("send with an unlock hash as payment hash must be refused");
	let msg = format!("{:#}", err);
	assert!(msg.contains("unlock hash"), "unexpected error: {msg}");
}

/// The `status` of the `lightning_htlc_subscription` row for `payment_hash`.
async fn lightning_subscription_status(
	db: &Db,
	payment_hash: ark::lightning::PaymentHash,
) -> Option<String> {
	db.read(async |t| {
		Ok(t.query_opt(
			"SELECT status::text FROM lightning_htlc_subscription WHERE payment_hash = $1",
			&[&payment_hash.to_string()],
		).await?.map(|r| r.get(0)))
	}).await.unwrap()
}

/// The `status` of the `lightning_payment_attempt` row for `payment_hash`.
async fn lightning_attempt_status(
	db: &Db,
	payment_hash: ark::lightning::PaymentHash,
) -> Option<String> {
	db.read(async |t| {
		Ok(t.query_opt(
			"SELECT status::text FROM lightning_payment_attempt WHERE payment_hash = $1",
			&[&payment_hash.to_string()],
		).await?.map(|r| r.get(0)))
	}).await.unwrap()
}

/// The `status` of the `cln_xpay` row for `payment_hash`.
async fn cln_xpay_status(
	db: &Db,
	payment_hash: ark::lightning::PaymentHash,
) -> Option<String> {
	db.read(async |t| {
		Ok(t.query_opt(
			"SELECT status::text FROM cln_xpay WHERE payment_hash = $1",
			&[&payment_hash.to_string()],
		).await?.map(|r| r.get(0)))
	}).await.unwrap()
}

/// The `status` of the open or most recent `cln_hold` row for `payment_hash`.
async fn cln_hold_status(
	db: &Db,
	payment_hash: ark::lightning::PaymentHash,
) -> Option<String> {
	db.read(async |t| {
		Ok(t.query_opt(
			"SELECT status::text FROM cln_hold WHERE payment_hash = $1 ORDER BY id DESC LIMIT 1",
			&[&payment_hash.to_string()],
		).await?.map(|r| r.get(0)))
	}).await.unwrap()
}

/// Whether a settlement (preimage) for `payment_hash` was recorded.
async fn is_preimage_recorded(
	db: &Db,
	payment_hash: ark::lightning::PaymentHash,
) -> bool {
	db.read(async |t| {
		Ok(t.query_opt(
			"SELECT 1 FROM htlc_settlement WHERE payment_hash = $1",
			&[&payment_hash.to_string()],
		).await?.is_some())
	}).await.unwrap()
}

/// Waits until the server's htlc subscription for `payment_hash` reaches `status`.
async fn wait_for_subscription_status(
	db: &Db,
	payment_hash: ark::lightning::PaymentHash,
	status: &str,
) {
	for _ in 0..50 {
		if lightning_subscription_status(db, payment_hash).await.as_deref() == Some(status) {
			return;
		}
		tokio::time::sleep(Duration::from_millis(200)).await;
	}
	panic!("subscription never reached {status}");
}

/// Waits until a settlement (preimage) for `payment_hash` is recorded.
async fn wait_for_preimage_recorded(
	db: &Db,
	payment_hash: ark::lightning::PaymentHash,
) {
	for _ in 0..50 {
		if is_preimage_recorded(db, payment_hash).await {
			return;
		}
		tokio::time::sleep(Duration::from_millis(200)).await;
	}
	panic!("preimage was never recorded");
}

/// Waits until the payment attempt for `payment_hash` reaches `status`.
async fn wait_for_attempt_status(
	db: &Db,
	payment_hash: ark::lightning::PaymentHash,
	status: &str,
) {
	for _ in 0..50 {
		if lightning_attempt_status(db, payment_hash).await.as_deref() == Some(status) {
			return;
		}
		tokio::time::sleep(Duration::from_millis(200)).await;
	}
	panic!("payment attempt never reached {status}");
}

async fn wait_for_cln_xpay_status(
	db: &Db,
	payment_hash: ark::lightning::PaymentHash,
	status: &str,
) {
	for _ in 0..50 {
		if cln_xpay_status(db, payment_hash).await.as_deref() == Some(status) {
			return;
		}
		tokio::time::sleep(Duration::from_millis(200)).await;
	}
	panic!("cln_xpay row never reached {status}");
}

async fn wait_for_cln_hold_status(
	db: &Db,
	payment_hash: ark::lightning::PaymentHash,
	status: &str,
) {
	for _ in 0..50 {
		if cln_hold_status(db, payment_hash).await.as_deref() == Some(status) {
			return;
		}
		tokio::time::sleep(Duration::from_millis(200)).await;
	}
	panic!("cln_hold row never reached {status}");
}

/// Wait until Eve's hold plugin holds the payment's HTLCs. The invoice turns
/// ACCEPTED only once every HTLC is irrevocably committed and handed to the
/// plugin; a settle before that fails with "no HTLCs to settle".
/// A successful xpay records its preimage at once, also when the payment
/// attempt was closed meanwhile and nothing else would record it.
#[tokio::test]
async fn successful_xpay_records_the_preimage() {
	let ctx = TestContext::new("server/successful_xpay_records_the_preimage").await;

	let lightning = ctx.new_lightning_setup("lightningd").await;
	let ark_ln = lightning.internal;
	let eve_ln = lightning.external;

	let srv = ctx.captaind("server").lightningd(&ark_ln).funded(btc(10)).create().await;
	let bark = ctx.bark("bark", &srv).funded(btc(3)).create().await;
	bark.board_and_confirm_and_register(&ctx, btc(2)).await;

	ark_ln.wait_for_block_sync().await;
	eve_ln.wait_for_block_sync().await;

	// Eve holds the payment, so the server's xpay call doesn't return yet.
	let preimage = ark::lightning::Preimage::random();
	let payment_hash = preimage.compute_payment_hash();
	let mut eve_hold = eve_ln.hold_client().await;
	let bolt11 = eve_hold.invoice(hold::InvoiceRequest {
		payment_hash: payment_hash.to_byte_array().to_vec(),
		amount_msat: sat(10_000).to_msat(),
		description: Some(hold::invoice_request::Description::Memo("held".to_string())),
		min_final_cltv_expiry: Some(18),
		expiry: Some(3600),
		routing_hints: vec![],
	}).await.unwrap().into_inner().bolt11;
	bark.try_pay_lightning(&bolt11, None, false).await.unwrap();
	wait_for_hold_invoice_accepted(&mut eve_hold, payment_hash).await;

	// Close the attempt, so neither the reconciliation after xpay nor the
	// monitor finishes it.
	let db = Db::connect(&srv.config().postgres).await.unwrap();
	let attempt = db.read(async |t| t.get_open_lightning_payment_attempt_by_payment_hash(payment_hash).await)
		.await.unwrap().expect("open attempt");
	db.write(async |t| t.update_lightning_payment_attempt_status(
		&attempt, server::database::ln::LightningPaymentStatus::Failed, Some("closed for the test"),
	).await).await.unwrap().expect("attempt unchanged");

	// Eve settles, so xpay returns the preimage.
	eve_hold.settle(hold::SettleRequest {
		payment_preimage: preimage.as_ref().to_vec(),
	}).await.unwrap();

	async {
		loop {
			let settled = db.read(async |t| t.get_htlc_settlement_by_payment_hash(payment_hash).await)
				.await.unwrap();
			if settled == Some(preimage) {
				break;
			}
			tokio::time::sleep(poll_interval()).await;
		}
	}.wait(wait_timeout()).await;
}

async fn wait_for_hold_invoice_accepted(
	hold_client: &mut hold::hold_client::HoldClient<tonic::transport::Channel>,
	payment_hash: ark::lightning::PaymentHash,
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
			tokio::time::sleep(std::time::Duration::from_millis(100)).await;
		}
	}.wait_millis(30_000).await
}

/// Regression test for the double-pay where a malicious user revoked the
/// outgoing HTLC while still collecting the destination Lightning payment.
///
/// 1. Eve creates a hold invoice on her own node with payment hash H.
/// 2. Eve uses bark to pay that invoice (no-wait), creating htlc_a and
///    launching an in-flight xpay payment.
/// 3. Eve registers a receive on the server with the same H, producing
///    invoice-2.
/// 4. Eve pays invoice-2 from her node, so the server's subscription is
///    Accepted.
/// 5. Eve never claims invoice-2. After receive_htlc_forward_timeout the
///    server cancels the subscription. The outgoing attempt must be left
///    alone: it is not a self-payment of this subscription, it only shares
///    the payment hash.
/// 6. bark syncs; the attempt is still in flight, so no revocation.
/// 7. Eve settles invoice-1 with the preimage. xpay succeeds and the server
///    records it.
///
/// The bug was that `is_self_payment` was derived from the presence of a
/// subscription with the same payment hash, so step 3 retroactively turned
/// the genuine xpay into a "self-payment": step 5 then failed the attempt,
/// bark revoked htlc_a for a refund, and Eve still settled invoice-1 —
/// collecting both the refund and the Lightning payment.
#[tokio::test]
async fn prevent_double_pay_via_canceled_subscription_and_inflight_xpay() {
	require_bark_version!(> "0.5.0");

	let ctx = TestContext::new(
		"server/prevent_double_pay_via_canceled_subscription_and_inflight_xpay",
	).await;
	let cfg_htlc_forward_timeout = Duration::from_secs(5);

	let lightning = ctx.new_lightning_setup("lightningd").await;
	let ark_ln = lightning.internal;
	let eve_ln = Arc::new(lightning.external);

	let srv = ctx.captaind("server").lightningd(&ark_ln).cfg(move |cfg| {
		// Short timeout so the unclaimed receive subscription is canceled quickly.
		cfg.receive_htlc_forward_timeout = cfg_htlc_forward_timeout;
	}).create().await;
	ctx.fund_captaind(&srv, btc(10)).await;

	let bark = Arc::new(ctx.bark("bark-attacker", &srv).funded(btc(3)).create().await);
	bark.board_and_confirm_and_register(&ctx, btc(2)).await;
	srv.wait_for_vtxopool(&ctx).await;

	// Attacker-controlled preimage / payment hash.
	let preimage = ark::lightning::Preimage::random();
	let payment_hash = preimage.compute_payment_hash();
	let amount = btc(1);

	// xpay computes the outgoing CLTV from the node's own tip; if it lags
	// bitcoind's (blocks were generated during setup), the HTLC is rejected
	// as final_incorrect_cltv_expiry.
	ark_ln.wait_for_block_sync().await;
	eve_ln.wait_for_block_sync().await;

	// 1. Hold invoice on Eve's node.
	let mut eve_hold = eve_ln.hold_client().await;
	let invoice_1 = eve_hold.invoice(hold::InvoiceRequest {
		payment_hash: payment_hash.to_byte_array().to_vec(),
		amount_msat: amount.to_msat(),
		description: Some(hold::invoice_request::Description::Memo(
			"repro invoice-1".to_string(),
		)),
		min_final_cltv_expiry: Some(18),
		expiry: Some(3600),
		routing_hints: vec![],
	}).await.unwrap().into_inner().bolt11;

	// 2. bark pays invoice-1 without waiting; xpay is now in flight and the
	//    HTLC is held on Eve's node.
	bark.try_pay_lightning(&invoice_1, None, false).await.unwrap();
	wait_for_hold_invoice_accepted(&mut eve_hold, payment_hash).await;

	// While the HTLC is locked up, Eve's spendable balance is reduced by it.
	let balance_after_pay = bark.spendable_balance().await;
	assert!(
		balance_after_pay <= btc(2) - amount,
		"the HTLC should be deducted from the spendable balance: {balance_after_pay}",
	);

	// 3. Register a server receive with the same payment hash H.
	let invoice_2 = srv.get_public_rpc().await
		.start_lightning_receive(protos::StartLightningReceiveRequest {
			payment_hash: payment_hash.to_byte_array().to_vec(),
			amount_sat: amount.to_sat(),
			min_cltv_delta: 6,
			mailbox_id: None,
			description: None,
			expiry_secs: None,
			claim_pubkey: None,
		}).await.unwrap().into_inner().bolt11;

	// 4. Pay invoice-2 from Eve's node. The HTLC is held by the server's
	//    internal hold invoice; the subscription becomes Accepted.
	let pay_invoice_2 = {
		let eve_ln = eve_ln.clone();
		let invoice_2 = invoice_2.clone();
		tokio::spawn(async move { eve_ln.try_pay_bolt11(invoice_2).await })
	};

	let db = Db::connect(&srv.config().postgres.clone()).await.unwrap();
	wait_for_subscription_status(&db, payment_hash, "accepted").await;

	// 5. Eve never claims invoice-2. After receive_htlc_forward_timeout the
	//    server cancels the subscription. The outgoing attempt is a genuine
	//    xpay, not a self-payment of this subscription, so it must stay open.
	//
	//    NB: the timeout path is the only way a subscription gets canceled;
	//    the CancelLightningReceive RPC is disabled.
	wait_for_subscription_status(&db, payment_hash, "canceled").await;
	assert_ne!(
		lightning_attempt_status(&db, payment_hash).await.as_deref(),
		Some("failed"),
		"canceling the receive must not fail the unrelated outgoing payment",
	);
	assert_ne!(
		cln_xpay_status(&db, payment_hash).await.as_deref(),
		Some("fail"),
		"the xpay call of the outgoing payment must still be pending",
	);

	// 6. bark syncs; the payment is still in flight, so no revocation.
	bark.sync().await;
	assert_eq!(
		bark.spendable_balance().await,
		balance_after_pay,
		"bark must not be refunded while the payment is in flight",
	);

	// 7. Eve settles invoice-1. xpay succeeds and the server records it.
	eve_hold.settle(hold::SettleRequest {
		payment_preimage: preimage.as_ref().to_vec(),
	}).await.unwrap();

	wait_for_attempt_status(&db, payment_hash, "succeeded").await;
	wait_for_cln_xpay_status(&db, payment_hash, "success").await;
	assert!(
		is_preimage_recorded(&db, payment_hash).await,
		"server should record the preimage once xpay succeeds",
	);

	// Eve received the Lightning payment for invoice-1.
	let invoices = eve_hold.list(hold::ListRequest {
		constraint: Some(hold::list_request::Constraint::PaymentHash(
			payment_hash.as_ref().to_vec(),
		)),
	}).await.unwrap().into_inner().invoices;
	assert_eq!(
		invoices.first().map(|i| i.state()),
		Some(hold::InvoiceState::Paid),
		"Eve should have received the Lightning payment for invoice-1",
	);

	// Eve's node failed to pay invoice-2 (the subscription was canceled).
	let pay_2_err = pay_invoice_2.await.unwrap().unwrap_err().to_alt_string();
	assert!(pay_2_err.contains("incorrect_or_unknown_payment_details"), "invoice-2 pay err: {pay_2_err}");

	// bark paid the invoice and was never refunded: it is out exactly the
	// payment amount.
	bark.sync().await;
	let balance_final = bark.spendable_balance().await;
	info!("bark balance after pay: {balance_after_pay}, final: {balance_final}");
	assert!(
		balance_final < balance_after_pay + amount,
		"bark must not recover the htlc_a funds for a payment that settled",
	);

	assert_vtxopool_consistency(&srv).await;
}

/// An intra-Ark receive must not be claimable once the sender has refunded
/// its HTLC-send collateral on-chain.
///
/// The sender pays an invoice of the same server, the receiver prepares its
/// claim and withholds the preimage. The sender exits its HTLC-send VTXOs and
/// spends them through the timeout clause once `htlc_expiry` and
/// `2 * exit_delta` have passed. The server never learned the preimage, so it
/// could not race the refund with its preimage clause. A cooperative claim
/// after that point pays the receiver from the vtxopool against collateral
/// that is already gone.
#[tokio::test]
async fn self_payment_claim_rejected_after_sender_onchain_refund() {
	require_bark_version!(> "0.5.0");

	let ctx = TestContext::new(
		"server/self_payment_claim_rejected_after_sender_onchain_refund",
	).await;
	let lightning = ctx.new_lightning_setup("lightningd").await;
	// Keep the hold cleanup loop from canceling the subscription once the
	// HTLC-recv vtxos expire, so the claim reaches the expiry margin check.
	let srv = ctx.captaind("server").lightningd(&lightning.internal).watchmand()
		.funded(btc(10)).cfg(|cfg| {
			cfg.invoice_check_interval = Duration::from_secs(3600);
			cfg.invoice_expiry = Duration::from_secs(3600);
			cfg.receive_htlc_forward_timeout = Duration::from_secs(3600);
		}).create().await;
	srv.wait_for_vtxopool(&ctx).await;

	let sender = ctx.bark("sender", &srv).funded(sat(1_000_000)).create().await;
	let input_ids = sender.board_and_confirm_and_register(&ctx, sat(100_000)).await;
	let wallet = sender.client().await;

	let preimage = ark::lightning::Preimage::random();
	let payment_hash = preimage.compute_payment_hash();
	let mut rpc = srv.get_public_rpc().await;
	let invoice = rpc.start_lightning_receive(protos::StartLightningReceiveRequest {
		payment_hash: payment_hash.to_vec(),
		amount_sat: 100_000,
		min_cltv_delta: 18,
		mailbox_id: None,
		description: None,
		expiry_secs: None,
		claim_pubkey: None,
	}).await.unwrap().into_inner().bolt11;

	let sender_key = Keypair::new(&SECP, &mut bip39::rand::thread_rng());
	let htlcs = cosign_htlc_send_to_pubkey(
		&ctx, &srv, &wallet, &input_ids, sender_key.public_key(), payment_hash,
	).await;
	wallet.register_vtxo_transactions_with_server(&htlcs).await.unwrap();

	rpc.initiate_lightning_payment(protos::InitiateLightningPaymentRequest {
		invoice,
		payment_amount_sat: 100_000,
		htlc_vtxo_ids: htlcs.iter().map(|v| v.id().to_bytes().to_vec()).collect(),
		mailbox_id: None,
		retry_for_secs: None,
	}).await.unwrap();
	let db = Db::connect(&srv.config().postgres).await.unwrap();
	wait_for_subscription_status(&db, payment_hash, "accepted").await;

	let send_expiry = htlcs.iter()
		.map(|v| v.policy().as_server_htlc_send().unwrap().htlc_expiry)
		.min().unwrap();
	let receiver_key = Keypair::new(&SECP, &mut bip39::rand::thread_rng());
	let mut grants = rpc.prepare_lightning_receive_claim(
		protos::PrepareLightningReceiveClaimRequest {
			payment_hash: payment_hash.to_vec(),
			user_pubkey: receiver_key.public_key().serialize().to_vec(),
			htlc_recv_expiry: send_expiry.saturating_sub(srv.config().htlc_expiry_delta).into(),
			lightning_receive_anti_dos: None,
			claim_attestation: None,
		},
	).await.unwrap().into_inner().htlc_vtxos.into_iter()
		.map(|bytes| Vtxo::<Full>::deserialize(&bytes).unwrap())
		.collect::<Vec<_>>();
	assert!(!grants.is_empty());
	grants.sort_by_key(|v| v.id());

	// The sender exits its HTLC-send VTXOs. The receiver keeps its grants
	// off-chain and holds on to the preimage.
	let mut broadcast = HashSet::new();
	for htlc in &htlcs {
		for item in htlc.transactions() {
			if broadcast.insert(item.tx.compute_txid()) {
				ctx.broadcast_cpfp(&item.tx).await;
				ctx.generate_blocks(1).await;
			}
		}
	}
	let exit_confirmed = BlockHeight::new(ctx.bitcoind().get_block_count().await as u32);

	// Wait for the timeout clause to unlock, then refund every HTLC to the
	// sender through it.
	let clauses = htlcs.iter().map(|v| v.policy().as_server_htlc_send().unwrap()
		.user_claim_after_expiry_clause(v.exit_delta())
	).collect::<Vec<_>>();
	let unlock_height = clauses.iter()
		.map(|c| std::cmp::max(c.timelock_height, exit_confirmed + c.block_delta))
		.max().unwrap();
	let tip = BlockHeight::new(ctx.bitcoind().get_block_count().await as u32);
	ctx.generate_blocks(unlock_height.checked_blocks_since(tip).unwrap_or(0) + 1).await;

	let prevouts = htlcs.iter().map(|v| v.txout()).collect::<Vec<_>>();
	let refund_amount = htlcs.iter().map(|v| v.amount()).sum::<Amount>() - sat(2_000);
	let refund_addr = ctx.bitcoind().sync_client().get_new_address(None, None).unwrap()
		.assume_checked();
	let mut refund = bitcoin::Transaction {
		version: bitcoin::transaction::Version::TWO,
		lock_time: clauses.iter().map(|c| c.locktime()).max_by_key(|l| l.to_consensus_u32()).unwrap(),
		input: htlcs.iter().zip(&clauses).map(|(v, c)| bitcoin::TxIn {
			previous_output: v.point(),
			script_sig: bitcoin::ScriptBuf::new(),
			sequence: c.sequence(),
			witness: bitcoin::Witness::new(),
		}).collect(),
		output: vec![bitcoin::TxOut {
			value: refund_amount,
			script_pubkey: refund_addr.script_pubkey(),
		}],
	};
	let mut witnesses = Vec::with_capacity(htlcs.len());
	{
		let mut shc = bitcoin::sighash::SighashCache::new(&refund);
		for (idx, (htlc, clause)) in htlcs.iter().zip(&clauses).enumerate() {
			let leaf_hash = bitcoin::TapLeafHash::from_script(
				&clause.tapscript(), bitcoin::taproot::LeafVersion::TapScript,
			);
			let sighash = shc.taproot_script_spend_signature_hash(
				idx,
				&bitcoin::sighash::Prevouts::All(&prevouts),
				leaf_hash,
				bitcoin::sighash::TapSighashType::Default,
			).unwrap();
			let sig = SECP.sign_schnorr(&sighash.into(), &sender_key);
			witnesses.push(clause.witness(&sig, &clause.control_block(htlc)));
		}
	}
	for (input, witness) in refund.input.iter_mut().zip(witnesses) {
		input.witness = witness;
	}
	ctx.bitcoind().sync_client().send_raw_transaction(&refund).unwrap();
	let tip = ctx.generate_blocks(1).await;
	srv.watchmand().wait_for_sync_height(tip).await;

	// The server's watchman sees the refund and records it as revoked.
	let mut revoked = false;
	for _ in 0..100 {
		let states = db.read(async |t|
			server::database::htlc_vtxo::get_htlc_vtxo_states_by_payment_hash(t, payment_hash).await
		).await.unwrap();
		revoked = htlcs.iter().all(|htlc| states.iter()
			.find(|s| s.vtxo.vtxo_id == htlc.id())
			.and_then(|s| s.htlc.chain_resolution)
			== Some(server::database::htlc_vtxo::HtlcResolution::Revoked)
		);
		if revoked {
			break;
		}
		tokio::time::sleep(Duration::from_millis(200)).await;
	}
	assert!(revoked, "watchman never recorded the sender's refund");

	assert!(!is_preimage_recorded(&db, payment_hash).await);
	assert_eq!(lightning_subscription_status(&db, payment_hash).await.as_deref(), Some("htlcs-ready"));
	let tip = BlockHeight::new(ctx.bitcoind().get_block_count().await as u32);
	assert!(grants.iter().all(|v| v.expiry_height() > tip),
		"the receive grants must still be live");

	let keys = vec![receiver_key.clone(); grants.len()];
	let builder = ark::arkoor::package::ArkoorPackageBuilder::new_claim_all(
		grants,
		ark::VtxoPolicy::new_pubkey(receiver_key.public_key()),
	).unwrap().generate_user_nonces(&keys).unwrap();
	let result = rpc.claim_lightning_receive(protos::ClaimLightningReceiveRequest {
		payment_hash: payment_hash.to_vec(),
		payment_preimage: preimage.to_vec(),
		cosign_request: Some(protos::ArkoorPackageCosignRequest::from(builder.cosign_request())),
	}).await;

	let err = result.expect_err("claim must be refused after the sender refunded on-chain");
	assert!(err.message().contains("too close to the current chaintip"), "unexpected error: {err:?}");
}

/// When xpay answers late, after its attempt was closed and the invoice
/// retried, its result must not be applied to the retry.
#[tokio::test]
async fn late_xpay_result_does_not_finalize_a_retry() {
	let ctx = TestContext::new("server/late_xpay_result_does_not_finalize_a_retry").await;

	let lightning = ctx.new_lightning_setup("lightningd").await;
	let ark_ln = lightning.internal;
	let eve_ln = lightning.external;

	let srv = ctx.captaind("server").lightningd(&ark_ln).funded(btc(10)).create().await;
	let bark = ctx.bark("bark", &srv).funded(btc(3)).create().await;
	bark.board_and_confirm_and_register(&ctx, btc(2)).await;

	ark_ln.wait_for_block_sync().await;
	eve_ln.wait_for_block_sync().await;

	// Eve holds the payment, so the server's xpay call doesn't return yet.
	let payment_hash = ark::lightning::Preimage::random().compute_payment_hash();
	let mut eve_hold = eve_ln.hold_client().await;
	let bolt11 = eve_hold.invoice(hold::InvoiceRequest {
		payment_hash: payment_hash.to_byte_array().to_vec(),
		amount_msat: sat(10_000).to_msat(),
		description: Some(hold::invoice_request::Description::Memo("late".to_string())),
		min_final_cltv_expiry: Some(18),
		expiry: Some(3600),
		routing_hints: vec![],
	}).await.unwrap().into_inner().bolt11;
	bark.try_pay_lightning(&bolt11, None, false).await.unwrap();
	wait_for_hold_invoice_accepted(&mut eve_hold, payment_hash).await;

	// The first attempt is closed and the invoice retried while xpay is
	// still running. As in the server, each attempt's xpay call ends with it,
	// and the retry gets a call of its own, which it never makes.
	let db = Db::connect(&srv.config().postgres).await.unwrap();
	let first = db.read(async |t| t.get_open_lightning_payment_attempt_by_payment_hash(payment_hash).await)
		.await.unwrap().expect("open attempt");
	db.write(async |t| {
		let first = t.update_lightning_payment_attempt_status(
			&first, server::database::ln::LightningPaymentStatus::Failed, Some("closed for the test"),
		).await?;
		xpay::end_pending_xpay_by_payment_hash(&**t, payment_hash,
			xpay::ClnXpayOutcome::Fail { error_code: None },
		).await?.expect("first xpay call pending");
		Ok(first)
	}).await.unwrap().expect("first attempt unchanged");
	let invoice = ark::lightning::Invoice::from_str(&bolt11).unwrap();
	let retry_id = db.write(async |t| {
		let retry_id = t.store_lightning_payment_start(
			first.lightning_node_id, &invoice, sat(10_000), None, &[], None,
			first.block_height.unwrap(), sat(0), None, Duration::from_secs(3600), Some(sat(1_000)),
		).await?;
		xpay::create_xpay(&**t, &xpay::NewClnXpay {
			lightning_node_id: first.lightning_node_id,
			payment_amount_msat: sat(10_000).to_msat(),
			max_routing_fee_msat: Some(sat(1_000).to_msat()),
			attempt_expiry: jiff::Timestamp::now() + Duration::from_secs(3600),
			partial_msat: None,
			htlc_expiry: None,
			label: Some("retry".to_string()),
			payment_hash,
			user_fee_msat: Some(0),
			user_agent: None,
		}).await?;
		Ok(retry_id)
	}).await.unwrap();
	let retry_created = tokio::time::Instant::now();

	// Releasing the hold makes the first xpay call fail.
	eve_hold.cancel(hold::CancelRequest {
		payment_hash: payment_hash.to_byte_array().to_vec(),
	}).await.unwrap();
	let mut ark_rpc = ark_ln.grpc_client().await;
	async {
		loop {
			let pays = ark_rpc.list_pays(cln_rpc::ListpaysRequest {
				bolt11: None,
				payment_hash: Some(payment_hash.to_vec()),
				status: None, index: None, limit: None, start: None,
			}).await.unwrap().into_inner().pays;
			if pays.iter().any(|p| p.status() == cln_rpc::listpays_pays::ListpaysPaysStatus::Failed) {
				break;
			}
			tokio::time::sleep(poll_interval()).await;
		}
	}.wait(wait_timeout()).await;

	// Give the first xpay result time to reach the db, and the monitor time
	// to check the retry well past the 15s answer timeout: with no record in
	// CLN it may only fail once its retry_for has passed too.
	let deadline = retry_created + Duration::from_secs(30);
	loop {
		let retry = db.read(async |t| t.get_latest_payment_attempt_by_payment_hash(payment_hash).await)
			.await.unwrap().expect("retry attempt");
		assert_eq!(retry.id, retry_id);
		assert_eq!(retry.status, server::database::ln::LightningPaymentStatus::Requested,
			"the first xpay result finalized the retry: {:?}", retry.error,
		);
		assert_eq!(retry.error, None);
		if tokio::time::Instant::now() >= deadline {
			break;
		}
		tokio::time::sleep(poll_interval()).await;
	}
}
