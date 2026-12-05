//! Tests for the barkd endpoints of HTLCs between two users.

use std::time::Instant;

use bitcoin::{Amount, SignedAmount};

use ark::lightning::{PaymentHash, Preimage};
use bark_json::movements::{Movement, MovementStatus};

use ark_testing::{btc, require_bark_version, sat, Barkd, TestContext};
use ark_testing::util::{poll_interval, wait_timeout};

const HTLC_AMOUNT: Amount = Amount::from_sat(300_000);

/// The `bark.htlc` movement of the given kind for the given payment hash.
async fn htlc_movement(barkd: &Barkd, kind: &str, payment_hash: PaymentHash) -> Movement {
	let movements = barkd.history(None, None).await.into_iter()
		.filter(|m| m.subsystem.name == "bark.htlc" && m.subsystem.kind == kind)
		.filter(|m| {
			let metadata = m.metadata.as_ref().expect("htlc movement has metadata");
			metadata["payment_hash"] == payment_hash.to_string()
		})
		.collect::<Vec<_>>();
	let [movement] = movements.try_into().expect("one htlc movement");
	movement
}

/// A payer creates two HTLCs through barkd. The claimer claims the first one
/// and the payer gets the preimage. Nobody claims the second one and the
/// payer gets its refund on a sync after the HTLC expiry.
#[tokio::test]
async fn htlc_claim_and_refund_barkd() {
	require_bark_version!(> "0.9.1");

	let ctx = TestContext::new("barkd/htlc_claim_and_refund_barkd").await;

	let srv = ctx.captaind("server").funded(btc(10)).create().await;
	let payer = ctx.barkd("payer", &srv).boarded(sat(1_000_000)).create().await;
	let claimer = ctx.barkd("claimer", &srv).create().await;
	let start_balance = payer.bark_balance().await.spendable;

	// The claimer gives a claim public key to the payer, who creates the HTLC.
	let preimage = Preimage::random();
	let payment_hash = preimage.compute_payment_hash();
	let claim_pubkey = claimer.htlc_claim_pubkey().await;
	let htlc_expiry = payer.tip().await.tip_height + 64;
	let htlc_vtxos = payer.create_htlc(HTLC_AMOUNT, claim_pubkey, payment_hash, htlc_expiry).await;
	assert_eq!(htlc_vtxos.iter().map(|v| v.vtxo.amount).sum::<Amount>(), HTLC_AMOUNT);
	for vtxo in &htlc_vtxos {
		assert_eq!(vtxo.payment_hash, payment_hash);
		assert_eq!(vtxo.claim_pubkey, claim_pubkey);
		assert_eq!(u32::from(vtxo.htlc_expiry), htlc_expiry);
	}
	assert_eq!(payer.htlc_vtxos().await, htlc_vtxos);
	assert_eq!(payer.bark_balance().await.spendable, start_balance - HTLC_AMOUNT);
	assert_eq!(payer.htlc_preimage(payment_hash).await, None);
	let movement = htlc_movement(&payer, "send", payment_hash).await;
	assert_eq!(movement.status, MovementStatus::Pending);

	// A preimage of another payment hash is a bad request.
	let encoded = htlc_vtxos.iter().map(|v| v.encoded.0.clone()).collect::<Vec<_>>();
	let err = claimer.try_claim_htlc(encoded.clone(), &Preimage::random().to_string()).await
		.expect_err("claim with wrong preimage must fail");
	assert!(format!("{:#}", err).contains("does not match the payment hash"),
		"unexpected error: {:#}", err);

	// The claimer claims the HTLC with the encoded HTLC VTXOs.
	let claimed = claimer.try_claim_htlc(encoded, &preimage.to_string()).await
		.expect("claim htlc");
	assert_eq!(claimed.iter().map(|v| v.amount).sum::<Amount>(), HTLC_AMOUNT);
	assert_eq!(claimer.bark_balance().await.spendable, HTLC_AMOUNT);
	assert!(claimer.htlc_vtxos().await.is_empty());
	let movement = htlc_movement(&claimer, "receive", payment_hash).await;
	assert_eq!(movement.status, MovementStatus::Successful);
	assert_eq!(movement.effective_balance, HTLC_AMOUNT.to_signed().unwrap());

	// The payer learns of the claim on a sync and gets the preimage.
	payer.sync().await;
	assert_eq!(payer.htlc_preimage(payment_hash).await, Some(preimage));
	assert!(payer.htlc_vtxos().await.is_empty());
	let movement = htlc_movement(&payer, "send", payment_hash).await;
	assert_eq!(movement.status, MovementStatus::Successful);
	assert_eq!(movement.effective_balance, -HTLC_AMOUNT.to_signed().unwrap());

	// Nobody claims the second HTLC.
	let payment_hash = Preimage::random().compute_payment_hash();
	let claim_pubkey = claimer.htlc_claim_pubkey().await;
	let htlc_expiry = payer.tip().await.tip_height + 16;
	payer.create_htlc(HTLC_AMOUNT, claim_pubkey, payment_hash, htlc_expiry).await;
	assert_eq!(payer.bark_balance().await.spendable, start_balance - HTLC_AMOUNT * 2);

	// There is no refund before the HTLC expiry.
	payer.sync().await;
	assert_eq!(htlc_movement(&payer, "send", payment_hash).await.status, MovementStatus::Pending);

	// After the HTLC expiry, a sync of the payer takes the refund.
	ctx.generate_blocks(20).await;
	let deadline = Instant::now() + wait_timeout();
	loop {
		payer.sync().await;
		let movement = htlc_movement(&payer, "send", payment_hash).await;
		if movement.status != MovementStatus::Pending {
			assert_eq!(movement.status, MovementStatus::Failed);
			assert_eq!(movement.intended_balance, -HTLC_AMOUNT.to_signed().unwrap());
			assert_eq!(movement.effective_balance, SignedAmount::ZERO);
			break;
		}
		assert!(Instant::now() < deadline, "the payer did not take the refund");
		tokio::time::sleep(poll_interval()).await;
	}
	assert_eq!(payer.bark_balance().await.spendable, start_balance - HTLC_AMOUNT);
	assert_eq!(payer.htlc_preimage(payment_hash).await, None);
	assert!(payer.htlc_vtxos().await.is_empty());
}
