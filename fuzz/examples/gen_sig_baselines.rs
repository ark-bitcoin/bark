//! One-shot generator for the signature baselines embedded in the sig-check
//! fuzz targets.
//!
//! The signing constructors use `rand::random()` aux-rand, so a runtime-built
//! baseline differs every process start and a saved crash would not reproduce.
//! This builds each artifact once and prints it as a hex constant to paste into
//! the target, which reconstructs it via `deserialize`. The signed message uses
//! only deterministic context (fixed keys / VTXO_VECTORS), so captured
//! signatures keep verifying.
//!
//! Run with: `cargo run --example gen_sig_baselines` (from `fuzz/`), then paste
//! the printed constants into the target. `cargo test --bins` fails when an
//! embedded baseline no longer verifies, which is the signal to re-run this.

use ark::attestations::{
	ArkoorCosignAttestation, Challenge, DelegatedRoundParticipationAttestation,
	LightningReceiveAttestation, OffboardRequestAttestation, RoundAttemptAttestation,
	VtxoStatusAttestation,
};
use ark::arkoor::ArkoorDestination;
use ark::encode::ProtocolEncoding;
use ark::forfeit::HashLockedForfeitBundle;
use ark::lightning::PaymentHash;
use ark::mailbox::MailboxAuthorization;
use ark::musig;
use ark::offboard::OffboardRequest;
use ark::test_util::VTXO_VECTORS;
use ark::tree::signed::builder::SignedTreeBuilder;
use ark::tree::signed::VtxoTreeSpec;
use ark::{SignedVtxoRequest, Vtxo, VtxoPolicy, VtxoRequest};
use bitcoin::absolute::LockTime;
use bitcoin::hashes::{sha256, Hash};
use bitcoin::secp256k1::Keypair;
use bitcoin::transaction::Version;
use bitcoin::{Amount, FeeRate, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, Witness};
use std::str::FromStr;

fn hex(bytes: &[u8]) -> String {
	bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

fn print_const(name: &str, bytes: &[u8]) {
	println!("const {}: &str =\n\t\"{}\";", name, hex(bytes));
}

fn main() {
	gen_mailbox();
	gen_attestations();
	gen_context_bind();
	gen_forfeit();
	gen_tree_cosign();
}

fn gen_mailbox() {
	let key = Keypair::from_str(
		"f2a9eaeba1cdb8411dfda3c9ca391e4ad29938c4f0b9c0709376fc4a1cbf0e5d",
	).unwrap();
	let expiry = jiff::Timestamp::from_second(4102444800).unwrap();
	let auth = MailboxAuthorization::new(&key, expiry);
	assert!(auth.verify());
	println!("// ---- mailbox_auth_sig_check ----");
	print_const("BASELINE_HEX", &auth.serialize());
	println!();
}

fn gen_attestations() {
	let user_key = VTXO_VECTORS.arkoor3_user_key;
	let vtxo: Vtxo = VTXO_VECTORS.arkoor3_vtxo.clone();

	let payment_hash: PaymentHash = sha256::Hash::from_byte_array([0x11; 32]).into();
	let challenge = Challenge::new([0x22; 32]);

	let vtxo_req = VtxoRequest {
		amount: Amount::from_sat(10_000),
		policy: VtxoPolicy::new_pubkey(user_key.public_key()),
	};
	let vtxo_reqs = vec![vtxo_req.clone()];

	let (_, nonce_pub) = musig::nonce_pair(&user_key);
	let signed_vtxo_reqs = vec![SignedVtxoRequest {
		vtxo: vtxo_req.clone(),
		cosign_pubkey: user_key.public_key(),
		nonces: vec![nonce_pub],
	}];

	let offboard_req = OffboardRequest {
		script_pubkey: ScriptBuf::new_op_return(b""),
		net_amount: Amount::from_sat(5_000),
		deduct_fees_from_gross_amount: false,
		fee_rate: FeeRate::from_sat_per_kwu(1_000),
	};
	let offboard_inputs = vec![vtxo.id()];

	let arkoor_outputs_owned = vec![ArkoorDestination {
		total_amount: Amount::from_sat(10_000),
		policy: VtxoPolicy::new_pubkey(user_key.public_key()),
	}];
	let arkoor_outputs_refs: Vec<&ArkoorDestination> = arkoor_outputs_owned.iter().collect();

	let round_attempt =
		RoundAttemptAttestation::new(challenge, vtxo.id(), &signed_vtxo_reqs, &user_key);
	let delegated =
		DelegatedRoundParticipationAttestation::new(vtxo.id(), &vtxo_reqs, &user_key);
	let ln_receive = LightningReceiveAttestation::new(payment_hash, vtxo.id(), &user_key);
	let vtxo_status = VtxoStatusAttestation::new(vtxo.id(), &user_key);
	let offboard_att =
		OffboardRequestAttestation::new(&offboard_req, &offboard_inputs, &user_key);
	let arkoor_cosign =
		ArkoorCosignAttestation::new(vtxo.id(), &arkoor_outputs_refs, &user_key);

	round_attempt.verify(challenge, &vtxo, &signed_vtxo_reqs).unwrap();
	delegated.verify(&vtxo, &vtxo_reqs).unwrap();
	ln_receive.verify(payment_hash, &vtxo).unwrap();
	vtxo_status.verify(&vtxo).unwrap();
	offboard_att.verify(&offboard_req, &offboard_inputs, &vtxo).unwrap();
	arkoor_cosign.verify(&vtxo, vtxo.user_pubkey().unwrap(), &arkoor_outputs_refs).unwrap();

	println!("// ---- attestation_sig_check ----");
	print_const("ROUND_ATTEMPT_HEX", &round_attempt.serialize());
	print_const("DELEGATED_HEX", &delegated.serialize());
	print_const("LN_RECEIVE_HEX", &ln_receive.serialize());
	print_const("VTXO_STATUS_HEX", &vtxo_status.serialize());
	print_const("OFFBOARD_HEX", &offboard_att.serialize());
	print_const("ARKOOR_COSIGN_HEX", &arkoor_cosign.serialize());
	println!();
}

/// The attestations over context A of each selector in attestation_context_bind,
/// and the public nonce of its signed requests. Each context here must equal the
/// one that the target builds.
fn gen_context_bind() {
	let secp = bitcoin::secp256k1::Secp256k1::new();
	let user_key = VTXO_VECTORS.arkoor3_user_key;
	let vtxo: Vtxo = VTXO_VECTORS.arkoor3_vtxo.clone();
	let pool0 = Keypair::from_seckey_slice(&secp, &[1; 32]).unwrap().public_key();

	let (_, nonce) = musig::nonce_pair(&user_key);
	let req = VtxoRequest {
		amount: Amount::from_sat(10_000),
		policy: VtxoPolicy::new_pubkey(pool0),
	};
	let reqs = vec![req.clone()];
	let signed_reqs = vec![SignedVtxoRequest {
		vtxo: req,
		cosign_pubkey: pool0,
		nonces: vec![nonce],
	}];
	let challenge = Challenge::new([0x22; 32]);
	let payment_hash: PaymentHash = sha256::Hash::from_byte_array([0x11; 32]).into();
	let offboard_req = OffboardRequest {
		script_pubkey: ScriptBuf::new(),
		net_amount: Amount::from_sat(5_000),
		deduct_fees_from_gross_amount: false,
		fee_rate: FeeRate::from_sat_per_kwu(1_000),
	};
	let offboard_inputs = vec![vtxo.id()];
	let outputs = vec![ArkoorDestination {
		total_amount: Amount::from_sat(10_000),
		policy: VtxoPolicy::new_pubkey(pool0),
	}];
	let output_refs: Vec<&ArkoorDestination> = outputs.iter().collect();

	let round_attempt = RoundAttemptAttestation::new(challenge, vtxo.id(), &signed_reqs, &user_key);
	let delegated = DelegatedRoundParticipationAttestation::new(vtxo.id(), &reqs, &user_key);
	let ln_receive = LightningReceiveAttestation::new(payment_hash, vtxo.id(), &user_key);
	let offboard = OffboardRequestAttestation::new(&offboard_req, &offboard_inputs, &user_key);
	let arkoor_cosign = ArkoorCosignAttestation::new(vtxo.id(), &output_refs, &user_key);

	round_attempt.verify(challenge, &vtxo, &signed_reqs).unwrap();
	delegated.verify(&vtxo, &reqs).unwrap();
	ln_receive.verify(payment_hash, &vtxo).unwrap();
	offboard.verify(&offboard_req, &offboard_inputs, &vtxo).unwrap();
	arkoor_cosign.verify(&vtxo, vtxo.user_pubkey().unwrap(), &output_refs).unwrap();

	println!("// ---- attestation_context_bind ----");
	print_const("NONCE_HEX", &nonce.serialize());
	print_const("ROUND_ATTEMPT_HEX", &round_attempt.serialize());
	print_const("DELEGATED_HEX", &delegated.serialize());
	print_const("LN_RECEIVE_HEX", &ln_receive.serialize());
	print_const("OFFBOARD_HEX", &offboard.serialize());
	print_const("ARKOOR_COSIGN_HEX", &arkoor_cosign.serialize());
	println!();
}

fn gen_forfeit() {
	let vtxo = VTXO_VECTORS.arkoor3_vtxo.clone();
	let user_key = VTXO_VECTORS.arkoor3_user_key;
	let (_server_sec, server_pub_nonce) = musig::nonce_pair(&VTXO_VECTORS.server_key);

	let unlock_preimage: [u8; 32] = [0x33; 32];
	let unlock_hash = sha256::Hash::hash(&unlock_preimage);

	let bundle =
		HashLockedForfeitBundle::new(&vtxo, unlock_hash, &user_key, &server_pub_nonce).unwrap();
	bundle.verify(&vtxo, &server_pub_nonce).unwrap();

	println!("// ---- forfeit_bundle_partial_sig_check ----");
	print_const("BUNDLE_HEX", &bundle.serialize());
	print_const("SERVER_NONCE_HEX", &server_pub_nonce.serialize());
	println!();
}

fn gen_tree_cosign() {
	let user_key = Keypair::from_str(
		"985247fb0ef008f8043b6be28add87710d42d482433ef287235bfe041ee6cc11",
	).unwrap();
	let user_cosign_key = Keypair::from_str(
		"5255d132d6ec7d4fc2a41c8f0018bb14343489ddd0344025cc60c7aa2b3fda6a",
	).unwrap();
	let server_key = Keypair::from_str(
		"1fb316e653eec61de11c6b794636d230379509389215df1ceb520b65313e5426",
	).unwrap();
	let server_cosign_key = Keypair::from_str(
		"52a506fbae3b725749d2486afd4761841ec685b841c2967e30f24182c4b02eed",
	).unwrap();

	let expiry_height = 100_000u32;
	let exit_delta = 24u16;
	let unlock_preimage: [u8; 32] = [0x77; 32];

	let policy = VtxoPolicy::new_pubkey(user_key.public_key());
	let vtxos = vec![
		VtxoRequest { amount: Amount::from_sat(1_000), policy: policy.clone() },
		VtxoRequest { amount: Amount::from_sat(2_000), policy: policy.clone() },
	];

	let builder = SignedTreeBuilder::new(
		vtxos.iter().cloned(),
		user_cosign_key.public_key(),
		unlock_preimage,
		expiry_height.into(),
		server_key.public_key(),
		server_cosign_key.public_key(),
		exit_delta.into(),
	).unwrap();

	let funding_tx = Transaction {
		version: Version::TWO,
		lock_time: LockTime::ZERO,
		input: vec![TxIn {
			previous_output: OutPoint::null(),
			script_sig: ScriptBuf::new(),
			sequence: Sequence::ZERO,
			witness: Witness::new(),
		}],
		output: vec![builder.funding_txout()],
	};
	let utxo = OutPoint::new(funding_tx.compute_txid(), 0);
	let builder = builder.set_utxo(utxo).generate_user_nonces(&user_cosign_key);
	let user_pub_nonces = builder.user_pub_nonces().to_vec();

	let cosign = SignedTreeBuilder::new_for_cosign(
		vtxos.iter().cloned(),
		user_cosign_key.public_key(),
		unlock_preimage,
		expiry_height.into(),
		server_key.public_key(),
		server_cosign_key.public_key(),
		exit_delta.into(),
		utxo,
		user_pub_nonces,
	).unwrap().server_cosign(&server_cosign_key);

	builder.verify_cosign_response(&cosign).unwrap();
	let signed = builder.build_tree(&cosign, &user_cosign_key).unwrap();
	let baseline_sigs = signed.cosign_sigs.clone();

	let spec: VtxoTreeSpec = signed.spec.clone();
	let unsigned = spec.into_unsigned_tree(signed.utxo);
	unsigned.verify_cosign_sigs(&baseline_sigs).unwrap();

	println!("// ---- vtxo_tree_cosign_check ----");
	println!("// {} cosign sigs (64 bytes each)", baseline_sigs.len());
	let joined: Vec<u8> = baseline_sigs.iter().flat_map(|s| s.serialize()).collect();
	print_const("COSIGN_SIGS_HEX", &joined);
	println!();
}
