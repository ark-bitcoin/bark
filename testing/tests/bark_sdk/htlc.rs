//! Tests for HTLCs between two users (see `bark::Wallet::create_htlc`).
//!
//! Alice is the payer and Bob is the claimer.

use std::sync::Arc;
use std::sync::atomic::{self, AtomicBool, AtomicUsize};
use std::time::Duration;

use bitcoin::{Amount, SignedAmount};
use bitcoincore_rpc::RpcApi;
use tokio::sync::Notify;

use ark::VtxoPolicy;
use ark::arkoor::package::{ArkoorPackageBuilder, ArkoorPackageCosignResponse};
use ark::lightning::Preimage;
use bark::Wallet;
use bark::actions::htlc::receive::Progress as ReceiveProgress;
use bark::actions::htlc::send::Progress as SendProgress;
use bark::exit::ExitState;
use bark::movement::{Movement, MovementStatus};
use bark::subsystem::Subsystem;
use bitcoin_ext::{BlockDelta, BlockHeight};
use server_log::ProgressBroadcast;
use server_rpc::protos;

use ark_testing::{TestContext, btc, sat};
use ark_testing::balance::assert_balance_consistent;
use ark_testing::context::ToArkUrl;
use ark_testing::context::builders::BarkSdkBuilder;
use ark_testing::daemon::captaind::{self, ArkClient};
use ark_testing::util::{FutureExt, action_drive_factor};

const HTLC_AMOUNT: Amount = Amount::from_sat(300_000);

/// A wallet whose daemon does not sync, so that only the test drives its
/// actions. The daemon syncs on every new tip, and a sync of the test skips
/// an action that the daemon is driving at that moment.
fn wallet<'a>(ctx: &'a TestContext, name: &str, srv: &'a dyn ToArkUrl) -> BarkSdkBuilder<'a> {
	ctx.bark_sdk(name, srv).cfg(|c| c.daemon.manual_sync = true)
}

/// The HTLC movements of the wallet of the given kind, `send` for the payer
/// and `receive` for the claimer.
async fn htlc_movements(wallet: &Wallet, kind: &str) -> Vec<Movement> {
	wallet.history().await.expect("history").into_iter()
		.filter(|m| m.subsystem.is_subsystem(Subsystem::HTLC) && m.subsystem.kind == kind)
		.collect()
}

/// The only HTLC movement of the wallet of the given kind.
async fn htlc_movement(wallet: &Wallet, kind: &str) -> Movement {
	let [movement] = htlc_movements(wallet, kind).await.try_into().expect("one htlc movement");
	movement
}

/// The preimage that the movement of a payer recorded.
fn movement_preimage(movement: &Movement) -> Option<Preimage> {
	let value = movement.metadata.get("preimage")?;
	Some(serde_json::from_value(value.clone()).expect("a preimage"))
}

/// Waits until the wallet sees the given chain tip. It only takes a refund
/// once its own tip is past the expiry. The wallet caches the tip, for longer
/// when its daemon refreshed it, so drop the cache on every poll.
async fn await_tip(wallet: &Wallet, tip: BlockHeight) {
	async {
		loop {
			wallet.chain().invalidate_caches().await;
			if wallet.chain().tip().await.expect("chain tip") >= tip {
				break;
			}
			tokio::time::sleep(Duration::from_millis(100)).await;
		}
	}.wait_millis(10_000).await;
}

/// Counts down from the number of times the wallet runs one action step.
/// While it counts, the proxy that owns it fails the call.
#[derive(Clone)]
struct FirstStep(Arc<AtomicUsize>);

impl FirstStep {
	fn new() -> Self {
		Self(Arc::new(AtomicUsize::new(action_drive_factor())))
	}

	/// Whether this call still belongs to the first run of the step.
	fn take(&self) -> bool {
		self.0.fetch_update(
			atomic::Ordering::Relaxed, atomic::Ordering::Relaxed, |n| n.checked_sub(1),
		).is_ok()
	}
}

/// Forwards every cosign request, but loses the response of the first
/// arkoor, HTLC claim and HTLC refund cosign, like a client that crashed
/// before it could process the response.
#[derive(Clone)]
struct LoseFirstCosignResponseProxy {
	arkoor: FirstStep,
	claim: FirstStep,
	refund: FirstStep,
}

impl LoseFirstCosignResponseProxy {
	fn new() -> Self {
		Self { arkoor: FirstStep::new(), claim: FirstStep::new(), refund: FirstStep::new() }
	}
}

#[async_trait::async_trait]
impl captaind::proxy::ArkRpcProxy for LoseFirstCosignResponseProxy {
	async fn request_arkoor_cosign(
		&self, upstream: &mut ArkClient, req: protos::ArkoorPackageCosignRequest,
	) -> Result<protos::ArkoorPackageCosignResponse, tonic::Status> {
		let resp = upstream.request_arkoor_cosign(req).await?.into_inner();
		if self.arkoor.take() {
			return Err(tonic::Status::internal("proxy: lost the arkoor cosign response"));
		}
		Ok(resp)
	}

	async fn request_htlc_claim_cosign(
		&self, upstream: &mut ArkClient, req: protos::HtlcClaimCosignRequest,
	) -> Result<protos::ArkoorPackageCosignResponse, tonic::Status> {
		let resp = upstream.request_htlc_claim_cosign(req).await?.into_inner();
		if self.claim.take() {
			return Err(tonic::Status::internal("proxy: lost the htlc claim cosign response"));
		}
		Ok(resp)
	}

	async fn request_htlc_refund_cosign(
		&self, upstream: &mut ArkClient, req: protos::ArkoorPackageCosignRequest,
	) -> Result<protos::ArkoorPackageCosignResponse, tonic::Status> {
		let resp = upstream.request_htlc_refund_cosign(req).await?.into_inner();
		if self.refund.take() {
			return Err(tonic::Status::internal("proxy: lost the htlc refund cosign response"));
		}
		Ok(resp)
	}
}

/// Fails the first registration that follows the arkoor cosign step, and
/// counts the arkoor cosign requests.
#[derive(Clone)]
struct FailFirstOutputRegistrationProxy {
	cosigns: Arc<AtomicUsize>,
	registration: FirstStep,
}

#[async_trait::async_trait]
impl captaind::proxy::ArkRpcProxy for FailFirstOutputRegistrationProxy {
	async fn request_arkoor_cosign(
		&self, upstream: &mut ArkClient, req: protos::ArkoorPackageCosignRequest,
	) -> Result<protos::ArkoorPackageCosignResponse, tonic::Status> {
		self.cosigns.fetch_add(1, atomic::Ordering::Relaxed);
		Ok(upstream.request_arkoor_cosign(req).await?.into_inner())
	}

	async fn register_vtxo_transactions(
		&self, upstream: &mut ArkClient, req: protos::RegisterVtxoTransactionsRequest,
	) -> Result<protos::Empty, tonic::Status> {
		// The cosign step registers the inputs before it asks for the cosign.
		let cosigned = self.cosigns.load(atomic::Ordering::Relaxed) >= action_drive_factor();
		if cosigned && self.registration.take() {
			return Err(tonic::Status::internal("proxy: registration failed"));
		}
		Ok(upstream.register_vtxo_transactions(req).await?.into_inner())
	}
}

/// Forwards every arkoor and HTLC claim cosign request, but loses the response
/// for as long as `lose` is set. `lost` fires every time a response is lost.
#[derive(Clone)]
struct LoseCosignResponsesProxy {
	lose: Arc<AtomicBool>,
	lost: Arc<Notify>,
}

impl LoseCosignResponsesProxy {
	fn new() -> Self {
		Self { lose: Arc::new(AtomicBool::new(true)), lost: Arc::new(Notify::new()) }
	}
}

#[async_trait::async_trait]
impl captaind::proxy::ArkRpcProxy for LoseCosignResponsesProxy {
	async fn request_arkoor_cosign(
		&self, upstream: &mut ArkClient, req: protos::ArkoorPackageCosignRequest,
	) -> Result<protos::ArkoorPackageCosignResponse, tonic::Status> {
		let resp = upstream.request_arkoor_cosign(req).await?.into_inner();
		if self.lose.load(atomic::Ordering::Relaxed) {
			self.lost.notify_one();
			return Err(tonic::Status::internal("proxy: lost the arkoor cosign response"));
		}
		Ok(resp)
	}

	async fn request_htlc_claim_cosign(
		&self, upstream: &mut ArkClient, req: protos::HtlcClaimCosignRequest,
	) -> Result<protos::ArkoorPackageCosignResponse, tonic::Status> {
		let resp = upstream.request_htlc_claim_cosign(req).await?.into_inner();
		if self.lose.load(atomic::Ordering::Relaxed) {
			self.lost.notify_one();
			return Err(tonic::Status::internal("proxy: lost the htlc claim cosign response"));
		}
		Ok(resp)
	}
}

/// Answers every HTLC claim cosign request with the given error for as long
/// as `fail` is set. The server does not see these requests.
#[derive(Clone)]
struct FailClaimCosignProxy {
	fail: Arc<AtomicBool>,
	code: tonic::Code,
}

impl FailClaimCosignProxy {
	fn new(code: tonic::Code) -> Self {
		Self { fail: Arc::new(AtomicBool::new(true)), code }
	}
}

#[async_trait::async_trait]
impl captaind::proxy::ArkRpcProxy for FailClaimCosignProxy {
	async fn request_htlc_claim_cosign(
		&self, upstream: &mut ArkClient, req: protos::HtlcClaimCosignRequest,
	) -> Result<protos::ArkoorPackageCosignResponse, tonic::Status> {
		if self.fail.load(atomic::Ordering::Relaxed) {
			return Err(tonic::Status::new(self.code, "proxy: no htlc claim cosign"));
		}
		Ok(upstream.request_htlc_claim_cosign(req).await?.into_inner())
	}
}

#[tokio::test]
async fn htlc_claim_flow() {
	let ctx = TestContext::new("bark_sdk/htlc_claim_flow").await;
	let srv = ctx.captaind("server").funded(btc(10)).create().await;

	let board_amount = btc(1);
	let alice = wallet(&ctx, "alice", &srv).boarded(board_amount).create().await;
	let bob = wallet(&ctx, "bob", &srv).create().await;

	let preimage = Preimage::random();
	let payment_hash = preimage.compute_payment_hash();
	let (bob_keypair, _) = bob.derive_store_next_keypair().await.expect("derive key");

	// Alice creates the HTLC and hands the HTLC VTXO to Bob out-of-band.
	let tip = ctx.generate_blocks(1).await;
	let [htlc_vtxo] = alice.create_htlc(
		HTLC_AMOUNT, bob_keypair.public_key(), payment_hash, tip + BlockDelta::new(64),
	).await.expect("create htlc").try_into().expect("one htlc vtxo");

	let balance = alice.balance().await.expect("balance");
	assert_eq!(balance.spendable, board_amount - HTLC_AMOUNT);

	// The movement of Alice is pending for as long as the HTLC is live.
	alice.sync().await;
	let movement = htlc_movement(&alice, "send").await;
	assert_eq!(movement.status, MovementStatus::Pending);
	assert_eq!(movement.intended_balance, -HTLC_AMOUNT.to_signed().unwrap());
	assert_eq!(movement.effective_balance, -HTLC_AMOUNT.to_signed().unwrap());
	let [pending] = alice.pending_htlc_sends().await.expect("pending sends")
		.try_into().expect("one pending send");
	assert!(matches!(pending.progress, SendProgress::AwaitingSettlement(_)));
	assert_eq!(alice.htlc_preimage(payment_hash).await.expect("preimage"), None);

	// A claim with the wrong preimage doesn't even reach the server, and it
	// leaves nothing in the wallet.
	let wrong_preimage = Preimage::random();
	bob.claim_htlc(std::slice::from_ref(&htlc_vtxo), wrong_preimage).await
		.expect_err("claim with wrong preimage must fail");
	assert!(bob.htlc_vtxos().await.expect("htlc vtxos").is_empty());
	assert!(htlc_movements(&bob, "receive").await.is_empty());

	// Bob claims the HTLC by revealing the preimage.
	let claimed = bob.claim_htlc(std::slice::from_ref(&htlc_vtxo), preimage).await
		.expect("claim htlc");
	assert_eq!(claimed.iter().map(|v| v.amount()).sum::<Amount>(), HTLC_AMOUNT);
	assert_eq!(bob.balance().await.expect("balance").spendable, HTLC_AMOUNT);
	assert!(bob.htlc_vtxos().await.expect("htlc vtxos").is_empty());
	assert!(bob.pending_htlc_receives().await.expect("pending receives").is_empty());
	let movement = htlc_movement(&bob, "receive").await;
	assert_eq!(movement.status, MovementStatus::Successful);
	assert_eq!(movement.effective_balance, HTLC_AMOUNT.to_signed().unwrap());

	// Alice learns of the claim from the server, with the preimage she paid for.
	alice.sync().await;
	let movement = htlc_movement(&alice, "send").await;
	assert_eq!(movement.status, MovementStatus::Successful);
	assert_eq!(movement.effective_balance, -HTLC_AMOUNT.to_signed().unwrap());
	assert_eq!(movement_preimage(&movement), Some(preimage));
	assert_eq!(alice.htlc_preimage(payment_hash).await.expect("preimage"), Some(preimage));
	assert!(alice.pending_htlc_sends().await.expect("pending sends").is_empty());
	assert!(alice.htlc_vtxos().await.expect("htlc vtxos").is_empty());
	assert_eq!(alice.balance().await.expect("balance").spendable, board_amount - HTLC_AMOUNT);

	// The claimed vtxo is a regular spendable vtxo: an onward arkoor
	// send with an htlc transition in its genesis must be accepted.
	let address = alice.new_address().await.expect("new address");
	bob.send_arkoor_payment(&address, sat(100_000)).await.expect("onward send");
}

/// Bob never claims. The first sync of Alice after the HTLC expiry takes the
/// refund.
#[tokio::test]
async fn htlc_refunds_on_sync_after_expiry() {
	let ctx = TestContext::new("bark_sdk/htlc_refunds_on_sync_after_expiry").await;
	let srv = ctx.captaind("server").funded(btc(10)).create().await;

	let board_amount = btc(1);
	let alice = wallet(&ctx, "alice", &srv)
		.boarded(board_amount)
		.create().await;
	let bob = wallet(&ctx, "bob", &srv).create().await;

	let preimage = Preimage::random();
	let (bob_keypair, _) = bob.derive_store_next_keypair().await.expect("derive key");

	let payment_hash = preimage.compute_payment_hash();
	let tip = ctx.generate_blocks(1).await;
	alice.create_htlc(
		HTLC_AMOUNT, bob_keypair.public_key(), payment_hash, tip + BlockDelta::new(16),
	).await.expect("create htlc");

	// There is no refund before the HTLC expiry: a sync changes nothing.
	alice.sync().await;
	assert_eq!(htlc_movement(&alice, "send").await.status, MovementStatus::Pending);
	assert_eq!(alice.balance().await.expect("balance").spendable, board_amount - HTLC_AMOUNT);

	// Once the expiry passed, the refund is granted without any
	// cooperation from the claimer.
	let tip = ctx.generate_blocks(20).await;
	await_tip(&alice, tip).await;
	alice.sync().await;

	let balance = assert_balance_consistent(&alice, false).await;
	assert_eq!(balance.spendable, board_amount);
	assert!(alice.pending_htlc_sends().await.expect("pending sends").is_empty());
	assert!(alice.htlc_vtxos().await.expect("htlc vtxos").is_empty());

	// The movement fails without a change in balance, and it keeps the
	// amount that Alice intended to pay.
	let movement = htlc_movement(&alice, "send").await;
	assert_eq!(movement.status, MovementStatus::Failed);
	assert_eq!(movement.intended_balance, -HTLC_AMOUNT.to_signed().unwrap());
	assert_eq!(movement.effective_balance, SignedAmount::ZERO);
	assert_eq!(movement_preimage(&movement), None);
	assert_eq!(alice.htlc_preimage(payment_hash).await.expect("preimage"), None);
}

#[tokio::test]
async fn htlc_claim_after_expiry_allowed() {
	let ctx = TestContext::new("bark_sdk/htlc_claim_after_expiry_allowed").await;
	let srv = ctx.captaind("server").funded(btc(10)).create().await;

	// A sync of Alice after the expiry would take the refund.
	let alice = wallet(&ctx, "alice", &srv)
		.boarded(btc(1))
		.create().await;
	let bob = wallet(&ctx, "bob", &srv).create().await;

	let preimage = Preimage::random();
	let (bob_keypair, _) = bob.derive_store_next_keypair().await.expect("derive key");

	let tip = ctx.generate_blocks(1).await;
	let [htlc_vtxo] = alice.create_htlc(
		HTLC_AMOUNT, bob_keypair.public_key(), preimage.compute_payment_hash(), tip + BlockDelta::new(16),
	).await.expect("create htlc").try_into().expect("one htlc vtxo");

	// There is no expiry condition on the claim: after expiry, cooperative
	// execution is first-come-first-served between the two parties.
	let tip = ctx.generate_blocks(20).await;
	await_tip(&alice, tip).await;
	bob.claim_htlc(std::slice::from_ref(&htlc_vtxo), preimage).await
		.expect("claim after expiry should still be granted");
	assert_eq!(bob.balance().await.expect("balance").spendable, HTLC_AMOUNT);

	// The payer is too late now: her sync finds the claim, not the refund.
	alice.sync().await;
	let movement = htlc_movement(&alice, "send").await;
	assert_eq!(movement.status, MovementStatus::Successful);
	assert_eq!(movement_preimage(&movement), Some(preimage));
}

/// An HTLC that is funded from several vtxos consists of several HTLC
/// vtxos, which the claimer claims in one call.
#[tokio::test]
async fn htlc_funded_from_several_vtxos() {
	let ctx = TestContext::new("bark_sdk/htlc_funded_from_several_vtxos").await;
	let srv = ctx.captaind("server").funded(btc(10)).create().await;

	let carol = wallet(&ctx, "carol", &srv).boarded(btc(1)).create().await;
	let alice = wallet(&ctx, "alice", &srv).create().await;
	let bob = wallet(&ctx, "bob", &srv).create().await;

	// Alice needs both of her vtxos to fund the HTLC.
	for _ in 0..2 {
		let address = alice.new_address().await.expect("new address");
		carol.send_arkoor_payment(&address, sat(200_000)).await.expect("arkoor send");
	}
	alice.sync().await;
	assert_eq!(alice.balance().await.expect("balance").spendable, sat(400_000));

	let preimage = Preimage::random();
	let (bob_keypair, _) = bob.derive_store_next_keypair().await.expect("derive key");
	let tip = ctx.generate_blocks(1).await;
	let htlc_vtxos = alice.create_htlc(
		HTLC_AMOUNT, bob_keypair.public_key(), preimage.compute_payment_hash(),
		tip + BlockDelta::new(64),
	).await.expect("create htlc");

	assert_eq!(htlc_vtxos.len(), 2);
	assert_eq!(htlc_vtxos.iter().map(|v| v.amount()).sum::<Amount>(), HTLC_AMOUNT);
	assert_eq!(htlc_vtxos[0].policy(), htlc_vtxos[1].policy());
	let balance = assert_balance_consistent(&alice, false).await;
	assert_eq!(balance.spendable, sat(400_000) - HTLC_AMOUNT);

	let claimed = bob.claim_htlc(&htlc_vtxos, preimage).await.expect("claim htlc");
	assert_eq!(claimed.iter().map(|v| v.amount()).sum::<Amount>(), HTLC_AMOUNT);
	assert_eq!(bob.balance().await.expect("balance").spendable, HTLC_AMOUNT);
	assert!(bob.htlc_vtxos().await.expect("htlc vtxos").is_empty());

	alice.sync().await;
	assert_eq!(htlc_movement(&alice, "send").await.status, MovementStatus::Successful);
	assert!(alice.htlc_vtxos().await.expect("htlc vtxos").is_empty());
}

/// The HTLC vtxos of different HTLCs can't be claimed in one call. The
/// wallet refuses before it stores anything.
#[tokio::test]
async fn htlc_vtxos_of_different_htlcs_refused() {
	let ctx = TestContext::new("bark_sdk/htlc_vtxos_of_different_htlcs_refused").await;
	let srv = ctx.captaind("server").funded(btc(10)).create().await;

	let board_amount = btc(1);
	let alice = wallet(&ctx, "alice", &srv)
		.boarded(board_amount)
		.create().await;
	let bob = wallet(&ctx, "bob", &srv).create().await;

	let preimage = Preimage::random();
	let (bob_keypair, _) = bob.derive_store_next_keypair().await.expect("derive key");

	// Every HTLC gets its own refund key, so these two differ.
	let tip = ctx.generate_blocks(1).await;
	let htlc_expiry = tip + BlockDelta::new(16);
	let mut htlc_vtxos = Vec::new();
	for _ in 0..2 {
		let [htlc_vtxo] = alice.create_htlc(
			sat(100_000), bob_keypair.public_key(), preimage.compute_payment_hash(), htlc_expiry,
		).await.expect("create htlc").try_into().expect("one htlc vtxo");
		htlc_vtxos.push(htlc_vtxo);
	}

	let err = bob.claim_htlc(&htlc_vtxos, preimage).await
		.expect_err("claim of two htlcs in one call must fail");
	assert!(format!("{:#}", err).contains("same htlc"), "unexpected error: {:#}", err);
	assert!(bob.htlc_vtxos().await.expect("htlc vtxos").is_empty());
	assert!(bob.pending_htlc_receives().await.expect("pending receives").is_empty());

	// One sync after the expiry takes the refund of both HTLCs.
	assert_eq!(alice.pending_htlc_sends().await.expect("pending sends").len(), 2);
	let tip = ctx.generate_blocks(20).await;
	await_tip(&alice, tip).await;
	alice.sync().await;
	assert!(alice.pending_htlc_sends().await.expect("pending sends").is_empty());
	assert_eq!(alice.balance().await.expect("balance").spendable, board_amount);
}

/// The HTLC cannot outlive the vtxos that fund it, so the wallet funds
/// it from a vtxo that expires late enough, not from the one it would
/// otherwise spend first.
#[tokio::test]
async fn htlc_create_skips_vtxos_that_expire_before_the_htlc() {
	let ctx = TestContext::new(
		"bark_sdk/htlc_create_skips_vtxos_that_expire_before_the_htlc",
	).await;
	let srv = ctx.captaind("server").funded(btc(10)).create().await;

	let alice = wallet(&ctx, "alice", &srv).create().await;
	let bob = wallet(&ctx, "bob", &srv).create().await;

	// Alice gets two vtxos, the second from a later board than the first.
	let carol = wallet(&ctx, "carol", &srv).boarded(btc(1)).create().await;
	let address = alice.new_address().await.expect("new address");
	carol.send_arkoor_payment(&address, sat(200_000)).await.expect("arkoor send");
	ctx.generate_blocks(10).await;
	let dave = wallet(&ctx, "dave", &srv).boarded(btc(1)).create().await;
	let address = alice.new_address().await.expect("new address");
	dave.send_arkoor_payment(&address, sat(200_000)).await.expect("arkoor send");
	alice.sync().await;

	let vtxos = alice.spendable_vtxos().await.expect("spendable vtxos");
	assert_eq!(vtxos.len(), 2);
	let early = vtxos.iter().min_by_key(|v| v.expiry_height()).expect("two vtxos");
	let late = vtxos.iter().max_by_key(|v| v.expiry_height()).expect("two vtxos");
	assert!(early.expiry_height() < late.expiry_height());

	// Only the later vtxo lives as long as this HTLC.
	let preimage = Preimage::random();
	let (bob_keypair, _) = bob.derive_store_next_keypair().await.expect("derive key");
	alice.create_htlc(
		sat(100_000), bob_keypair.public_key(), preimage.compute_payment_hash(),
		late.expiry_height(),
	).await.expect("create htlc from the later vtxo");

	let spendable = alice.spendable_vtxos().await.expect("spendable vtxos");
	assert!(spendable.iter().any(|v| v.id() == early.id()));
	assert!(!spendable.iter().any(|v| v.id() == late.id()));
}

/// The payer takes the refund of an HTLC without telling the claimer. A
/// claim that comes too late fails, and so does its movement.
#[tokio::test]
async fn htlc_claim_of_refunded_htlc_fails() {
	let ctx = TestContext::new("bark_sdk/htlc_claim_of_refunded_htlc_fails").await;
	let srv = ctx.captaind("server").funded(btc(10)).create().await;

	let alice = wallet(&ctx, "alice", &srv)
		.boarded(btc(1))
		.create().await;
	let bob = wallet(&ctx, "bob", &srv).create().await;

	// The steps below are boxed to keep the future of this test small enough
	// for the stack of a test thread.
	Box::pin(async {
		let preimage = Preimage::random();
		let payment_hash = preimage.compute_payment_hash();
		let (bob_keypair, _) = bob.derive_store_next_keypair().await.expect("derive key");

		// Bob claims the first HTLC and is too late for the second.
		let tip = ctx.generate_blocks(1).await;
		let htlc_expiry = tip + BlockDelta::new(16);
		let [claimed] = alice.create_htlc(
			HTLC_AMOUNT, bob_keypair.public_key(), payment_hash, htlc_expiry,
		).await.expect("create htlc").try_into().expect("one htlc vtxo");
		let [refunded] = alice.create_htlc(
			HTLC_AMOUNT, bob_keypair.public_key(), payment_hash, htlc_expiry,
		).await.expect("create htlc").try_into().expect("one htlc vtxo");

		// Alice tells the two HTLCs apart: only the first one is settled.
		bob.claim_htlc(std::slice::from_ref(&claimed), preimage).await.expect("claim htlc");
		alice.sync().await;
		let htlc_vtxos = alice.htlc_vtxos().await.expect("htlc vtxos");
		assert_eq!(htlc_vtxos.iter().map(|v| v.id()).collect::<Vec<_>>(), vec![refunded.id()]);
		let [pending] = alice.pending_htlc_sends().await.expect("pending sends")
			.try_into().expect("one pending send");
		assert_eq!(pending.htlc().expect("a live htlc").vtxo_ids, vec![refunded.id()]);

		// Alice takes the refund of the second HTLC.
		let tip = ctx.generate_blocks(20).await;
		await_tip(&alice, tip).await;
		alice.sync().await;
		assert!(alice.pending_htlc_sends().await.expect("pending sends").is_empty());

		// The server refuses the claim of Bob, and the wallet of Bob finds
		// out that the HTLC is gone.
		let err = bob.claim_htlc(std::slice::from_ref(&refunded), preimage).await
			.expect_err("claim of a refunded htlc must fail");
		assert!(format!("{:#}", err).contains("refund"), "unexpected error: {:#}", err);
		assert!(bob.pending_htlc_receives().await.expect("pending receives").is_empty());
		assert!(bob.htlc_vtxos().await.expect("htlc vtxos").is_empty());
		assert_eq!(bob.balance().await.expect("balance").spendable, HTLC_AMOUNT);

		let movements = htlc_movements(&bob, "receive").await;
		assert_eq!(movements.len(), 2);
		let failed = movements.iter().find(|m| m.input_vtxos == vec![refunded.id()])
			.expect("a movement for the refunded htlc");
		assert_eq!(failed.status, MovementStatus::Failed);
		assert_eq!(failed.intended_balance, HTLC_AMOUNT.to_signed().unwrap());
		assert_eq!(failed.effective_balance, SignedAmount::ZERO);
	}).await;
}

/// The claimer claims an HTLC with the server, and then the payer exits the
/// HTLC VTXO that she still holds. From the expiry her unilateral refund would
/// take the money that the claimer already has, so the watchman broadcasts the
/// cosigned claim first.
#[tokio::test]
async fn watchman_progresses_cosigned_htlc_claim() {
	let ctx = TestContext::new("bark_sdk/watchman_progresses_cosigned_htlc_claim").await;
	let srv = ctx.captaind("server").funded(btc(10)).cfg(|cfg| {
		cfg.vtxopool.vtxo_targets = vec![];
	}).watchmand_cfg(|cfg| {
		cfg.watchman.reaction_interval = Duration::from_secs(15 * 60);
		cfg.watchman.sweep_interval = Duration::from_secs(15 * 60);
	}).create().await;
	let wm = srv.watchmand();
	let mut log_progress = wm.subscribe_log::<ProgressBroadcast>();
	// The watchman pays the CPFP fees of what it broadcasts.
	ctx.bitcoind().fund_addr(wm.wait_wallet_address().await, sat(1_000_000)).await;

	// Alice never syncs, so she does not learn of Bob's claim.
	let alice = wallet(&ctx, "alice", &srv)
		.funded(sat(1_000_000))
		.boarded(sat(400_000))
		.create().await;
	let bob = wallet(&ctx, "bob", &srv).create().await;

	Box::pin(async {
		let preimage = Preimage::random();
		let (bob_keypair, _) = bob.derive_store_next_keypair().await.expect("derive key");
		let tip = ctx.generate_blocks(1).await;
		let [htlc_vtxo] = alice.create_htlc(
			HTLC_AMOUNT, bob_keypair.public_key(), preimage.compute_payment_hash(),
			tip + BlockDelta::new(64),
		).await.expect("create htlc").try_into().expect("one htlc vtxo");
		bob.claim_htlc(std::slice::from_ref(&htlc_vtxo), preimage).await.expect("claim htlc");

		// Alice puts the HTLC VTXO on chain.
		alice.exit_mgr().start_exit_for_vtxos(&[htlc_vtxo.to_bare()]).await.expect("start exit");
		let mut on_chain = false;
		for _ in 0..15 {
			alice.sync_onchain().await.expect("onchain sync");
			alice.progress_exits().await.expect("progress exits");
			let state = alice.exit_mgr().get_exit_vtxo(htlc_vtxo.id()).await
				.map(|e| e.state().clone());
			if matches!(state, Some(ExitState::AwaitingDelta(_))) {
				on_chain = true;
				break;
			}
			ctx.generate_blocks(1).await;
			alice.chain().invalidate_caches().await;
		}
		assert!(on_chain, "the exit of the HTLC VTXO never confirmed");

		let tip = ctx.generate_blocks(wm.config().watchman.progress_grace_period.to_u32()).await;
		wm.wait_for_sync_height(tip).await;

		// The watchman spends the HTLC VTXO with the claim that it cosigned.
		wm.trigger_sweep().await;
		let progress = loop {
			let progress = log_progress.recv().wait_millis(15_000).await.expect("no progress");
			if progress.vtxo_id == htlc_vtxo.id() {
				break progress;
			}
		};
		ctx.await_transactions_across_nodes([progress.cpfp_txid], [wm.bitcoind().as_ref()]).await;
		let claim_tx = wm.bitcoind().sync_client().get_raw_transaction(&progress.txid, None)
			.expect("the claim is in the mempool");
		assert_eq!(claim_tx.input[0].previous_output, htlc_vtxo.point());
		assert!(
			claim_tx.input[0].witness.iter().any(|item| item == preimage.as_ref() as &[u8]),
			"the claim reveals the preimage",
		);
	}).await;
}

/// An HTLC vtxo is valid on its own with any server key, so the payer
/// could hand over an HTLC that a server of its own cosigned.
#[tokio::test]
async fn htlc_claim_refuses_foreign_server() {
	let ctx = TestContext::new("bark_sdk/htlc_claim_refuses_foreign_server").await;
	let srv = ctx.captaind("server").funded(btc(10)).create().await;
	let foreign_srv = ctx.captaind("foreign").funded(btc(10)).create().await;

	let alice = wallet(&ctx, "alice", &foreign_srv).boarded(btc(1)).create().await;
	let bob = wallet(&ctx, "bob", &srv).create().await;

	let preimage = Preimage::random();
	let (bob_keypair, _) = bob.derive_store_next_keypair().await.expect("derive key");

	let tip = ctx.generate_blocks(1).await;
	let [htlc_vtxo] = alice.create_htlc(
		HTLC_AMOUNT,
		bob_keypair.public_key(),
		preimage.compute_payment_hash(),
		tip + BlockDelta::new(64),
	).await.expect("create htlc").try_into().expect("one htlc vtxo");

	let err = bob.claim_htlc(std::slice::from_ref(&htlc_vtxo), preimage).await
		.expect_err("an htlc vtxo of another server must be refused");
	assert!(format!("{:#}", err).contains("foreign server"), "unexpected error: {:#}", err);
	assert!(bob.htlc_vtxos().await.expect("htlc vtxos").is_empty());
}

/// The payer picks the claim exit delta. One above the exit delta of
/// the server takes time from the claimer to claim without the server.
#[tokio::test]
async fn htlc_claim_refuses_long_claim_exit_delta() {
	let ctx = TestContext::new("bark_sdk/htlc_claim_refuses_long_claim_exit_delta").await;
	let srv = ctx.captaind("server").funded(btc(10)).create().await;

	let alice = wallet(&ctx, "alice", &srv).boarded(btc(1)).create().await;
	let bob = wallet(&ctx, "bob", &srv).create().await;

	let (bob_keypair, _) = bob.derive_store_next_keypair().await.expect("derive key");

	// The wallet does not let Alice pick the delay, so she creates the HTLC by hand.
	let [input] = alice.spendable_vtxos().await.expect("vtxos").try_into().expect("one vtxo");
	let input = alice.get_full_vtxo(input.id()).await.expect("full vtxo");
	let alice_keypair = alice.get_vtxo_key(&input).await.expect("vtxo key");
	let tip = ctx.generate_blocks(1).await;
	let preimage = Preimage::random();
	let policy = VtxoPolicy::new_htlc(
		bob_keypair.public_key(),
		alice_keypair.public_key(),
		preimage.compute_payment_hash(),
		tip + BlockDelta::new(64),
		input.exit_delta() + BlockDelta::new(1),
	).expect("htlc policy");
	let builder = ArkoorPackageBuilder::new_claim_all([input], policy)
		.expect("arkoor builder").generate_user_nonces(&[alice_keypair]).expect("nonces");
	let response = srv.get_public_rpc().await.request_arkoor_cosign(
		protos::ArkoorPackageCosignRequest::from(builder.cosign_request()),
	).await.expect("the server cosigns a longer claim exit delta").into_inner();
	let response = ArkoorPackageCosignResponse::try_from(response).expect("cosign response");
	let [htlc_vtxo] = builder.user_cosign(&[alice_keypair], response).expect("user cosign")
		.build_signed_vtxos().try_into().expect("one htlc vtxo");

	let err = bob.claim_htlc(std::slice::from_ref(&htlc_vtxo), preimage).await
		.expect_err("an htlc vtxo with a long claim exit delta must be refused");
	assert!(format!("{:#}", err).contains("claim exit delta"), "unexpected error: {:#}", err);
	assert!(bob.htlc_vtxos().await.expect("htlc vtxos").is_empty());
}

#[tokio::test]
async fn htlc_expiry_bounds_enforced() {
	let ctx = TestContext::new("bark_sdk/htlc_expiry_bounds_enforced").await;
	let srv = ctx.captaind("server").funded(btc(10)).create().await;

	let alice = wallet(&ctx, "alice", &srv).boarded(btc(1)).create().await;
	let bob = wallet(&ctx, "bob", &srv).create().await;

	let preimage = Preimage::random();
	let (bob_keypair, _) = bob.derive_store_next_keypair().await.expect("derive key");

	// An expiry at or below the chain tip is refused client-side.
	let tip = ctx.generate_blocks(1).await;
	alice.create_htlc(
		HTLC_AMOUNT, bob_keypair.public_key(), preimage.compute_payment_hash(), tip,
	).await.expect_err("htlc expiry at the chain tip must fail");

	// An expiry beyond the ark expiry of the funding vtxo is refused
	// client-side too: the HTLC cannot outlive the vtxo that funds it.
	// The test context uses a vtxo lifetime of 432 blocks.
	let err = alice.create_htlc(
		HTLC_AMOUNT, bob_keypair.public_key(), preimage.compute_payment_hash(), tip + BlockDelta::new(10_000),
	).await.expect_err("htlc expiry past the ark expiry must fail");
	assert!(format!("{:#}", err).contains("ark expiry"), "unexpected error: {:#}", err);

	// An expiry that is no block height is an error, not a panic.
	let err = alice.create_htlc(
		HTLC_AMOUNT, bob_keypair.public_key(), preimage.compute_payment_hash(),
		BlockHeight::new(500_000_000),
	).await.expect_err("htlc expiry above the maximum height must fail");
	assert!(format!("{:#}", err).contains("invalid htlc expiry"), "unexpected error: {:#}", err);

	// None of them left a movement or an action behind.
	assert!(htlc_movements(&alice, "send").await.is_empty());
	assert!(alice.pending_htlc_sends().await.expect("pending sends").is_empty());
}

/// Every HTLC flow asks the server to cosign once more when it lost the
/// response, and the server replays the cosign because the request did not
/// change.
#[tokio::test]
async fn htlc_flows_complete_after_lost_cosign_response() {
	let ctx = TestContext::new("bark_sdk/htlc_flows_complete_after_lost_cosign_response").await;
	let srv = ctx.captaind("server").funded(btc(10)).create().await;
	let proxy = srv.start_proxy_no_mailbox(LoseFirstCosignResponseProxy::new()).await;

	let board_amount = btc(1);
	let alice = wallet(&ctx, "alice", &proxy)
		.boarded(board_amount)
		.create().await;
	let bob = wallet(&ctx, "bob", &proxy).create().await;

	let preimage = Preimage::random();
	let payment_hash = preimage.compute_payment_hash();
	let (bob_keypair, _) = bob.derive_store_next_keypair().await.expect("derive key");

	// The proxy loses the response of the first arkoor cosign.
	let tip = ctx.generate_blocks(1).await;
	let [htlc_vtxo] = alice.create_htlc(
		HTLC_AMOUNT, bob_keypair.public_key(), payment_hash, tip + BlockDelta::new(64),
	).await.expect("create htlc despite the lost response").try_into().expect("one htlc vtxo");
	assert_eq!(alice.balance().await.expect("balance").spendable, board_amount - HTLC_AMOUNT);

	// The proxy loses the response of the first claim cosign.
	bob.claim_htlc(std::slice::from_ref(&htlc_vtxo), preimage).await
		.expect("claim htlc despite the lost response");
	assert_eq!(bob.balance().await.expect("balance").spendable, HTLC_AMOUNT);
	alice.sync().await;
	assert!(alice.pending_htlc_sends().await.expect("pending sends").is_empty());

	// The proxy loses the response of the first refund cosign, so the
	// refund takes one more sync.
	let tip = ctx.generate_blocks(1).await;
	alice.create_htlc(
		HTLC_AMOUNT, bob_keypair.public_key(), payment_hash, tip + BlockDelta::new(16),
	).await.expect("create second htlc");
	let tip = ctx.generate_blocks(20).await;
	await_tip(&alice, tip).await;
	alice.sync().await;
	assert_eq!(alice.pending_htlc_sends().await.expect("pending sends").len(), 1);
	alice.sync().await;
	assert_eq!(alice.balance().await.expect("balance").spendable, board_amount - HTLC_AMOUNT);

	assert!(alice.pending_htlc_sends().await.expect("pending sends").is_empty());
	assert!(bob.pending_htlc_receives().await.expect("pending receives").is_empty());
}

/// When the registration of the cosigned outputs fails, the wallet registers
/// the outputs it stored again. It does not ask the server to cosign again.
#[tokio::test]
async fn htlc_create_registers_stored_outputs_after_failed_registration() {
	let ctx = TestContext::new(
		"bark_sdk/htlc_create_registers_stored_outputs_after_failed_registration",
	).await;
	let srv = ctx.captaind("server").funded(btc(10)).create().await;
	let cosigns = Arc::new(AtomicUsize::new(0));
	let proxy = srv.start_proxy_no_mailbox(FailFirstOutputRegistrationProxy {
		cosigns: cosigns.clone(),
		registration: FirstStep::new(),
	}).await;

	let board_amount = btc(1);
	let alice = wallet(&ctx, "alice", &proxy).boarded(board_amount).create().await;
	let bob = wallet(&ctx, "bob", &srv).create().await;

	let preimage = Preimage::random();
	let (bob_keypair, _) = bob.derive_store_next_keypair().await.expect("derive key");

	let tip = ctx.generate_blocks(1).await;
	let [htlc_vtxo] = alice.create_htlc(
		HTLC_AMOUNT, bob_keypair.public_key(), preimage.compute_payment_hash(),
		tip + BlockDelta::new(64),
	).await.expect("create htlc despite the failed registration")
		.try_into().expect("one htlc vtxo");

	assert_eq!(cosigns.load(atomic::Ordering::Relaxed), action_drive_factor());
	assert_eq!(alice.balance().await.expect("balance").spendable, board_amount - HTLC_AMOUNT);

	// The server knows the HTLC VTXO: it cosigns the claim.
	bob.claim_htlc(std::slice::from_ref(&htlc_vtxo), preimage).await.expect("claim htlc");
}

/// A create that stops after the server cosigned leaves a checkpoint that
/// holds the inputs. The next sync finishes the HTLC from that checkpoint.
#[tokio::test]
async fn htlc_create_resumes_on_sync_after_interrupted_call() {
	let ctx = TestContext::new("bark_sdk/htlc_create_resumes_on_sync_after_interrupted_call").await;
	let srv = ctx.captaind("server").funded(btc(10)).create().await;
	let proxy = LoseCosignResponsesProxy::new();
	let proxy_srv = srv.start_proxy_no_mailbox(proxy.clone()).await;

	let board_amount = btc(1);
	let alice = wallet(&ctx, "alice", &proxy_srv)
		.boarded(board_amount)
		.create().await;
	let bob = wallet(&ctx, "bob", &srv).create().await;

	let preimage = Preimage::random();
	let payment_hash = preimage.compute_payment_hash();
	let (bob_keypair, _) = bob.derive_store_next_keypair().await.expect("derive key");
	let tip = ctx.generate_blocks(1).await;
	let htlc_expiry = tip + BlockDelta::new(64);

	// The server cosigns, the response is lost and the caller goes away.
	tokio::select! {
		res = alice.create_htlc(HTLC_AMOUNT, bob_keypair.public_key(), payment_hash, htlc_expiry) => {
			panic!("the proxy should have lost the cosign response: {:?}",
				res.map(|vtxos| vtxos.iter().map(|v| v.id()).collect::<Vec<_>>()),
			);
		},
		_ = proxy.lost.notified() => {},
	}

	// The checkpoint holds the inputs, so nothing else can spend them.
	let pending = alice.pending_htlc_sends().await.expect("pending sends");
	assert_eq!(pending.len(), 1);
	assert_eq!(pending[0].progress, SendProgress::Cosigning);
	let balance = assert_balance_consistent(&alice, false).await;
	assert_eq!(balance.spendable, Amount::ZERO);
	assert_eq!(balance.pending_arkoor_send, board_amount);
	alice.create_htlc(HTLC_AMOUNT, bob_keypair.public_key(), payment_hash, htlc_expiry).await
		.expect_err("the inputs are held by the first create");

	// The sync sends the same request and the server replays the cosign.
	proxy.lose.store(false, atomic::Ordering::Relaxed);
	alice.sync_pending_htlcs().await.expect("sync pending htlcs");

	// The HTLC is live now, and the action waits for Bob.
	let pending = alice.pending_htlc_sends().await.expect("pending sends");
	assert_eq!(pending.len(), 1);
	assert!(matches!(pending[0].progress, SendProgress::AwaitingSettlement(_)));
	let balance = assert_balance_consistent(&alice, false).await;
	assert_eq!(balance.spendable, board_amount - HTLC_AMOUNT);
	let htlc_vtxos = alice.htlc_vtxos().await.expect("htlc vtxos");
	assert_eq!(htlc_vtxos.len(), 1);
	assert_eq!(htlc_vtxos[0].amount(), HTLC_AMOUNT);

	// The HTLC is the one the server cosigned: it cosigns the claim.
	let htlc_vtxo = alice.get_full_vtxos(&[htlc_vtxos[0].id()]).await.expect("full vtxo").remove(0);
	bob.claim_htlc(std::slice::from_ref(&htlc_vtxo), preimage).await.expect("claim htlc");
	assert_eq!(bob.balance().await.expect("balance").spendable, HTLC_AMOUNT);
}

/// A claim that stops after the server cosigned stays alive: the server knows
/// the preimage. The next sync finishes the claim.
#[tokio::test]
async fn htlc_claim_resumes_on_sync_after_interrupted_call() {
	let ctx = TestContext::new("bark_sdk/htlc_claim_resumes_on_sync_after_interrupted_call").await;
	let srv = ctx.captaind("server").funded(btc(10)).create().await;
	let proxy = LoseCosignResponsesProxy::new();
	let proxy_srv = srv.start_proxy_no_mailbox(proxy.clone()).await;

	let alice = wallet(&ctx, "alice", &srv).boarded(btc(1)).create().await;
	let bob = wallet(&ctx, "bob", &proxy_srv)
		.create().await;

	let preimage = Preimage::random();
	let (bob_keypair, _) = bob.derive_store_next_keypair().await.expect("derive key");
	let tip = ctx.generate_blocks(1).await;
	let [htlc_vtxo] = alice.create_htlc(
		HTLC_AMOUNT, bob_keypair.public_key(), preimage.compute_payment_hash(),
		tip + BlockDelta::new(64),
	).await.expect("create htlc").try_into().expect("one htlc vtxo");

	// The server cosigns, the response is lost and the caller goes away.
	tokio::select! {
		res = bob.claim_htlc(std::slice::from_ref(&htlc_vtxo), preimage) => {
			panic!("the proxy should have lost the cosign response: {:?}",
				res.map(|vtxos| vtxos.iter().map(|v| v.id()).collect::<Vec<_>>()),
			);
		},
		_ = proxy.lost.notified() => {},
	}

	// The claim is pending, with its movement.
	let [pending] = bob.pending_htlc_receives().await.expect("pending receives")
		.try_into().expect("one pending receive");
	assert_eq!(pending.progress, ReceiveProgress::Claiming);
	assert_eq!(pending.htlc_vtxo_ids, vec![htlc_vtxo.id()]);
	assert_eq!(htlc_movement(&bob, "receive").await.status, MovementStatus::Pending);
	assert_eq!(bob.balance().await.expect("balance").spendable, Amount::ZERO);

	// The sync sends the same request and the server replays the cosign.
	proxy.lose.store(false, atomic::Ordering::Relaxed);
	bob.sync_pending_htlcs().await.expect("sync pending htlcs");

	assert!(bob.pending_htlc_receives().await.expect("pending receives").is_empty());
	assert_eq!(bob.balance().await.expect("balance").spendable, HTLC_AMOUNT);
	let movement = htlc_movement(&bob, "receive").await;
	assert_eq!(movement.status, MovementStatus::Successful);
	assert_eq!(movement.effective_balance, HTLC_AMOUNT.to_signed().unwrap());
}

/// The server rejects the claim of an HTLC that nobody spent. The wallet
/// keeps the claim: another call with the same HTLC VTXOs goes on with it.
#[tokio::test]
async fn htlc_claim_stays_pending_after_rejection() {
	let ctx = TestContext::new("bark_sdk/htlc_claim_stays_pending_after_rejection").await;
	let srv = ctx.captaind("server").funded(btc(10)).create().await;
	let proxy = FailClaimCosignProxy::new(tonic::Code::InvalidArgument);
	let proxy_srv = srv.start_proxy_no_mailbox(proxy.clone()).await;

	let alice = wallet(&ctx, "alice", &srv).boarded(btc(1)).create().await;
	let bob = wallet(&ctx, "bob", &proxy_srv)
		.create().await;

	let preimage = Preimage::random();
	let (bob_keypair, _) = bob.derive_store_next_keypair().await.expect("derive key");
	let tip = ctx.generate_blocks(1).await;
	let [htlc_vtxo] = alice.create_htlc(
		HTLC_AMOUNT, bob_keypair.public_key(), preimage.compute_payment_hash(),
		tip + BlockDelta::new(64),
	).await.expect("create htlc").try_into().expect("one htlc vtxo");

	bob.claim_htlc(std::slice::from_ref(&htlc_vtxo), preimage).await
		.expect_err("the proxy rejects the claim");
	let [pending] = bob.pending_htlc_receives().await.expect("pending receives")
		.try_into().expect("one pending receive");
	assert_eq!(pending.progress, ReceiveProgress::Claiming);
	assert_eq!(htlc_movement(&bob, "receive").await.status, MovementStatus::Pending);
	assert_eq!(bob.htlc_vtxos().await.expect("htlc vtxos").len(), 1);

	// A sync tries again, and the claim stays pending.
	bob.sync_pending_htlcs().await.expect("sync pending htlcs");
	assert_eq!(bob.pending_htlc_receives().await.expect("pending receives").len(), 1);

	proxy.fail.store(false, atomic::Ordering::Relaxed);
	let claimed = bob.claim_htlc(std::slice::from_ref(&htlc_vtxo), preimage).await
		.expect("claim htlc");
	assert_eq!(claimed.iter().map(|v| v.amount()).sum::<Amount>(), HTLC_AMOUNT);
	assert!(bob.pending_htlc_receives().await.expect("pending receives").is_empty());
	assert_eq!(bob.balance().await.expect("balance").spendable, HTLC_AMOUNT);
	// Both calls belong to the same claim.
	assert_eq!(htlc_movement(&bob, "receive").await.status, MovementStatus::Successful);
}

/// The server does not answer the claim and the HTLC is about to expire. The
/// wallet registers the HTLC VTXO for emergency exit, and the exit claims it
/// on-chain with the preimage.
#[tokio::test]
async fn htlc_claim_exits_when_server_does_not_cosign_in_time() {
	let ctx = TestContext::new("bark_sdk/htlc_claim_exits_when_server_does_not_cosign_in_time").await;
	let srv = ctx.captaind("server").funded(btc(10)).create().await;
	let proxy = FailClaimCosignProxy::new(tonic::Code::Internal);
	let proxy_srv = srv.start_proxy_no_mailbox(proxy.clone()).await;

	// Alice never syncs, so she does not take the refund.
	let alice = wallet(&ctx, "alice", &srv)
		.boarded(btc(1))
		.create().await;
	// Bob pays the CPFP fees of his exit.
	let bob = wallet(&ctx, "bob", &proxy_srv)
		.funded(sat(1_000_000))
		.create().await;

	Box::pin(async {
		let preimage = Preimage::random();
		let (bob_keypair, _) = bob.derive_store_next_keypair().await.expect("derive key");

		// The HTLC expires before an exit that starts later could claim it.
		let tip = ctx.generate_blocks(1).await;
		let [htlc_vtxo] = alice.create_htlc(
			HTLC_AMOUNT, bob_keypair.public_key(), preimage.compute_payment_hash(),
			tip + BlockDelta::new(16),
		).await.expect("create htlc").try_into().expect("one htlc vtxo");

		let err = bob.claim_htlc(std::slice::from_ref(&htlc_vtxo), preimage).await
			.expect_err("the proxy does not answer the claim");
		assert!(format!("{:#}", err).contains("emergency exit"), "unexpected error: {:#}", err);
		assert!(bob.pending_htlc_receives().await.expect("pending receives").is_empty());
		assert!(bob.exit_mgr().get_exit_vtxo(htlc_vtxo.id()).await.is_some());
		let movement = htlc_movement(&bob, "receive").await;
		assert_eq!(movement.status, MovementStatus::Failed);
		assert_eq!(movement.exited_vtxos, vec![htlc_vtxo.id()]);

		// The exit claims the HTLC VTXO through the claim clause.
		let mut claimable = Vec::new();
		for _ in 0..(srv.config().vtxo_exit_delta.to_u32() * 3) {
			bob.sync_onchain().await.expect("onchain sync");
			bob.progress_exits().await.expect("progress exits");
			claimable = bob.exit_mgr().list_claimable().await;
			if !claimable.is_empty() {
				break;
			}
			ctx.generate_blocks(1).await;
			bob.chain().invalidate_caches().await;
		}
		assert!(!claimable.is_empty(), "the exit of the HTLC VTXO never became claimable");
		let claim = bob.exit_mgr()
			.drain_exits(&claimable, &bob, ctx.bitcoind().get_new_address(), None).await
			.expect("drain exits")
			.extract_tx().expect("claim tx");
		assert_eq!(claim.input[0].previous_output, htlc_vtxo.point());
		assert!(
			claim.input[0].witness.iter().any(|item| item == preimage.as_ref() as &[u8]),
			"the claim reveals the preimage",
		);
		ctx.mine([&claim]).await;
	}).await;
}
