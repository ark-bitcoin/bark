//! One-shot generator for the decode targets' seed corpora.
//!
//! Without seeds those targets cold-start from nothing, and every nested pubkey
//! field (compressed point, on-curve x) is a wall a mutation-only fuzzer clears
//! with vanishing probability — so deep objects are effectively unreachable.
//! This writes one valid starting input per decode target into
//! `fuzz_corpora/<target>/input/` of a bark-qa clone, decoding each back through
//! the exact target path before writing so a seed is never junk.
//!
//! Run with: `cargo run --example gen_fixtures -- <path to bark-qa>` (from `fuzz/`).

use ark::arkoor::ArkoorDestination;
use ark::arkoor::package::{ArkoorPackageBuilder, ArkoorPackageCosignRequest};
use ark::attestations::{
	ArkoorCosignAttestation, Challenge, DelegatedRoundParticipationAttestation,
	LightningReceiveAttestation, OffboardRequestAttestation, RoundAttemptAttestation,
	VtxoStatusAttestation,
};
use ark::encode::ProtocolEncoding;
use ark::forfeit::HashLockedForfeitBundle;
use ark::lightning::PaymentHash;
use ark::mailbox::{BlindedMailboxIdentifier, MailboxAuthorization, MailboxIdentifier};
use ark::musig::{self, PartialSignature, PublicNonce};
use ark::offboard::OffboardRequest;
use ark::test_util::VTXO_VECTORS;
use ark::tree::signed::{SignedVtxoTreeSpec, VtxoLeafSpec, VtxoTreeSpec};
use ark::vtxo::{Bare, Full};
use ark::{ServerVtxoPolicy, SignedVtxoRequest, Vtxo, VtxoId, VtxoPolicy, VtxoRequest};
use bitcoin::hashes::{sha256, Hash};
use bitcoin::secp256k1::{schnorr, Keypair};
use bitcoin::{Amount, CompressedPublicKey, FeeRate, OutPoint, ScriptBuf, Txid};
use prost::Message;
use server_rpc::protos::ArkoorPackageCosignRequest as ProtoArkoorPackageCosignRequest;
use std::fs;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::OnceLock;

/// The `fuzz_corpora` directory of the bark-qa clone given on the command line.
static CORPORA: OnceLock<PathBuf> = OnceLock::new();

/// Write `bytes` to `fuzz_corpora/<target>/input/<name>` in the bark-qa clone.
fn write_seed(target: &str, name: &str, bytes: &[u8]) {
	let dir = CORPORA.get().expect("corpora dir is set").join(target).join("input");
	fs::create_dir_all(&dir).expect("create seed dir");
	fs::write(dir.join(name), bytes).expect("write seed");
	println!("// seed {target}/{name} ({} bytes)", bytes.len());
}

/// Build the seed `prefix ++ payload`, decode `payload` through `T` as the
/// target does (its selector byte is `prefix`), and write it — panicking if it
/// does not decode or does not encode back to the same bytes, so a broken seed
/// is never written.
fn seed<T: ProtocolEncoding>(target: &str, name: &str, prefix: &[u8], payload: &[u8]) {
	let value = T::deserialize(payload)
		.unwrap_or_else(|e| panic!("seed {target}/{name} must decode as {}: {e:?}",
			std::any::type_name::<T>()));
	assert!(value.serialize() == payload,
		"seed {target}/{name} must encode back to the same bytes as {}",
		std::any::type_name::<T>());
	let mut full = prefix.to_vec();
	full.extend_from_slice(payload);
	write_seed(target, name, &full);
}

/// Like [`seed`] but skips a payload that does not decode as `T` or does not
/// encode back to the same bytes. Used
/// where a fixture serialized under one policy parameterisation is offered as a
/// seed for another (`Vtxo<_, ServerVtxoPolicy>` reads a user-policy encoding as
/// `User(..)`, but not every fixture is guaranteed to round-trip that way).
fn seed_if<T: ProtocolEncoding>(target: &str, name: &str, prefix: &[u8], payload: &[u8]) {
	if T::deserialize(payload).is_ok_and(|v| v.serialize() == payload) {
		let mut full = prefix.to_vec();
		full.extend_from_slice(payload);
		write_seed(target, name, &full);
	} else {
		println!("// skip seed {target}/{name}: does not round-trip as {}",
			std::any::type_name::<T>());
	}
}

fn main() {
	let bark_qa = std::env::args().nth(1).expect("usage: gen_fixtures <path to bark-qa>");
	let corpora = PathBuf::from(bark_qa).join("fuzz_corpora");
	assert!(corpora.is_dir(), "{} does not exist; give the path of a bark-qa clone", corpora.display());
	CORPORA.set(corpora).unwrap();
	seed_decode_corpora();
}

/// Write one validated seed per decode/roundtrip target. Selector-byte targets
/// get the byte as the seed's `prefix`; the payload is a real serialized object.
fn seed_decode_corpora() {
	println!("// ---- decode seed corpora ----");

	// --- VTXO-derived (board is a single-transition user VTXO; the arkoor htlc
	// out VTXO has the deepest genesis chain in the fixtures) ---
	let board = VTXO_VECTORS.board_vtxo.clone();
	let deep = VTXO_VECTORS.arkoor_htlc_out_vtxo.clone();

	seed::<VtxoId>("vtxo_id_decode", "board_id", &[], &board.id().serialize());

	// A user pubkey policy encodes identically to `ServerVtxoPolicy::User(..)`,
	// so the same bytes seed both selector slots; add a server-only variant too.
	let user_policy = board.policy().clone().serialize();
	seed::<VtxoPolicy>("vtxo_policy_decode", "user", &[1], &user_policy);
	seed_if::<ServerVtxoPolicy>("vtxo_policy_decode", "server_from_user", &[0], &user_policy);
	seed::<ServerVtxoPolicy>("vtxo_policy_decode", "server_owned", &[0],
		&ServerVtxoPolicy::new_server_owned().serialize());

	// full_vtxo_decode: data[0]%2 selects VtxoPolicy (1) vs ServerVtxoPolicy (0).
	let board_full = board.serialize();
	seed::<Vtxo<Full, VtxoPolicy>>("full_vtxo_decode", "board_user", &[1], &board_full);
	seed_if::<Vtxo<Full, ServerVtxoPolicy>>("full_vtxo_decode", "board_server", &[0], &board_full);
	seed::<Vtxo<Full, VtxoPolicy>>("full_vtxo_decode", "arkoor_user", &[1], &deep.serialize());

	// bare_vtxo_decode: no selector; decodes Vtxo<Bare, ServerVtxoPolicy>.
	let board_bare = board.clone().into_bare().serialize();
	seed_if::<Vtxo<Bare, ServerVtxoPolicy>>("bare_vtxo_decode", "board", &[], &board_bare);

	// --- mailbox identifiers (33-byte compressed points) ---
	let pk = VTXO_VECTORS.arkoor3_user_key.public_key();
	seed::<MailboxIdentifier>("mailbox_id_decode", "id", &[],
		&MailboxIdentifier::from_pubkey(pk).serialize());
	seed::<BlindedMailboxIdentifier>("mailbox_id_decode", "blinded", &[],
		&BlindedMailboxIdentifier::from_pubkey(pk).serialize());

	// --- mailbox authorization (roundtrip decoder) ---
	let mailbox_key = Keypair::from_str(
		"f2a9eaeba1cdb8411dfda3c9ca391e4ad29938c4f0b9c0709376fc4a1cbf0e5d",
	).unwrap();
	let expiry = jiff::Timestamp::from_second(4102444800).unwrap();
	seed::<MailboxAuthorization>("mailbox_auth_decode", "auth", &[],
		&MailboxAuthorization::new(&mailbox_key, expiry).serialize());

	// --- forfeit bundle + the musig types it embeds ---
	let ff_vtxo = VTXO_VECTORS.arkoor3_vtxo.clone();
	let ff_user_key = VTXO_VECTORS.arkoor3_user_key;
	let (_srv_sec, srv_nonce) = musig::nonce_pair(&VTXO_VECTORS.server_key);
	let unlock_hash = sha256::Hash::hash(&[0x33u8; 32]);
	let bundle = HashLockedForfeitBundle::new(&ff_vtxo, unlock_hash, &ff_user_key, &srv_nonce)
		.unwrap();
	seed::<HashLockedForfeitBundle>("forfeit_bundle_decode", "bundle", &[], &bundle.serialize());
	// musig_decode: data[0]%2 selects PublicNonce (0) vs PartialSignature (1).
	seed::<PublicNonce>("musig_decode", "nonce", &[0], &bundle.user_nonce.serialize());
	seed::<PartialSignature>("musig_decode", "part_sig", &[1], &bundle.part_sig.serialize());

	// --- attestations (decode only; data[0] selects the type) ---
	let att_key = VTXO_VECTORS.arkoor3_user_key;
	let att_id = ff_vtxo.id();
	let req = VtxoRequest {
		amount: Amount::from_sat(10_000),
		policy: VtxoPolicy::new_pubkey(att_key.public_key()),
	};
	let signed_req = SignedVtxoRequest {
		vtxo: req.clone(),
		cosign_pubkey: att_key.public_key(),
		nonces: vec![musig::nonce_pair(&att_key).1],
	};
	seed::<RoundAttemptAttestation>("attestation_decode", "round_attempt", &[0],
		&RoundAttemptAttestation::new(Challenge::new([0x22; 32]), att_id, &[signed_req], &att_key)
			.serialize());
	seed::<DelegatedRoundParticipationAttestation>("attestation_decode", "delegated", &[1],
		&DelegatedRoundParticipationAttestation::new(att_id, &[req.clone()], &att_key).serialize());
	let hash: PaymentHash = sha256::Hash::from_byte_array([0x11; 32]).into();
	seed::<LightningReceiveAttestation>("attestation_decode", "lightning_receive", &[2],
		&LightningReceiveAttestation::new(hash, att_id, &att_key).serialize());
	seed::<VtxoStatusAttestation>("attestation_decode", "vtxo_status", &[3],
		&VtxoStatusAttestation::new(att_id, &att_key).serialize());
	let offb = OffboardRequest {
		script_pubkey: ScriptBuf::new(),
		net_amount: Amount::from_sat(5_000),
		deduct_fees_from_gross_amount: false,
		fee_rate: FeeRate::from_sat_per_kwu(1_000),
	};
	seed::<OffboardRequestAttestation>("attestation_decode", "offboard", &[4],
		&OffboardRequestAttestation::new(&offb, &[att_id], &att_key).serialize());
	let dest = ArkoorDestination { total_amount: Amount::from_sat(10_000), policy: req.policy };
	seed::<ArkoorCosignAttestation>("attestation_decode", "arkoor_cosign", &[5],
		&ArkoorCosignAttestation::new(att_id, &[&dest], &att_key).serialize());

	// --- arkoor cosign request, as the server RPC receives it. The dust output
	// makes the builder isolate outputs, so the request has every field. ---
	let outputs = vec![
		ArkoorDestination { total_amount: Amount::from_sat(9_900), policy: dest.policy.clone() },
		ArkoorDestination { total_amount: Amount::from_sat(100), policy: dest.policy.clone() },
	];
	let package = ArkoorPackageBuilder::new([ff_vtxo.clone()], outputs).unwrap()
		.generate_user_nonces(&[att_key]).unwrap();
	let cosign_bytes = ProtoArkoorPackageCosignRequest::from(package.cosign_request()).encode_to_vec();
	let decoded = ProtoArkoorPackageCosignRequest::decode(cosign_bytes.as_slice()).unwrap();
	let request = ArkoorPackageCosignRequest::<VtxoId>::try_from(decoded)
		.expect("seed arkoor_cosign_request_decode/package must convert");
	assert!(request.requests.iter().all(|r| !r.user_pub_nonces.is_empty()
		&& !r.outputs.is_empty() && !r.isolated_outputs.is_empty()));
	write_seed("arkoor_cosign_request_decode", "package", &cosign_bytes);

	// --- offboard requests, in the layout of offboard_request_decode:
	// [8B net_amount LE][script_pubkey] ---
	let secp = bitcoin::secp256k1::Secp256k1::new();
	let offboard_pk = att_key.public_key();
	let offboard_scripts = [
		("p2tr", ScriptBuf::new_p2tr(&secp, offboard_pk.x_only_public_key().0, None)),
		("p2wpkh", ScriptBuf::new_p2wpkh(&CompressedPublicKey(offboard_pk).wpubkey_hash())),
	];
	for (name, script_pubkey) in offboard_scripts {
		let req = OffboardRequest {
			script_pubkey,
			net_amount: Amount::from_sat(5_000),
			deduct_fees_from_gross_amount: false,
			fee_rate: FeeRate::ZERO,
		};
		req.validate()
			.unwrap_or_else(|e| panic!("seed offboard_request_decode/{name} must validate: {e}"));
		let mut bytes = req.net_amount.to_sat().to_le_bytes().to_vec();
		bytes.extend_from_slice(req.script_pubkey.as_bytes());
		write_seed("offboard_request_decode", name, &bytes);
	}

	// --- tree specs (decode only; signature validity is irrelevant here) ---
	let (leaf, spec, signed) = build_decode_tree();
	seed::<VtxoLeafSpec>("vtxo_leaf_spec_decode", "leaf", &[], &leaf.serialize());
	seed::<VtxoTreeSpec>("vtxo_tree_spec_decode", "spec", &[], &spec.serialize());
	seed::<SignedVtxoTreeSpec>("signed_vtxo_tree_decode", "signed", &[], &signed.serialize());
	println!();
}

/// A small multi-leaf tree for the tree-spec decode seeds. Dummy signatures:
/// the decode path only reads their bytes, it does not verify them.
fn build_decode_tree() -> (VtxoLeafSpec, VtxoTreeSpec, SignedVtxoTreeSpec) {
	let secp = bitcoin::secp256k1::Secp256k1::new();
	let server_key = Keypair::from_seckey_slice(&secp, &[0x33; 32]).unwrap();
	let global_cosign_key = Keypair::from_seckey_slice(&secp, &[0x44; 32]).unwrap();

	let leaves = (1u8..=4).map(|i| {
		let user_key = Keypair::from_seckey_slice(&secp, &[i.wrapping_mul(7) | 1; 32]).unwrap();
		let cosign_key = Keypair::from_seckey_slice(&secp, &[i.wrapping_mul(13) | 1; 32]).unwrap();
		VtxoLeafSpec {
			vtxo: VtxoRequest {
				amount: Amount::from_sat(100_000),
				policy: VtxoPolicy::new_pubkey(user_key.public_key()),
			},
			cosign_pubkey: Some(cosign_key.public_key()),
			unlock_hash: sha256::Hash::from_byte_array([i; 32]),
		}
	}).collect::<Vec<_>>();
	let leaf = leaves[0].clone();

	let spec = VtxoTreeSpec::new(
		leaves,
		server_key.public_key(),
		101_000.into(),
		2016.into(),
		vec![global_cosign_key.public_key()],
	).unwrap();

	let dummy = schnorr::Signature::from_slice(&[0u8; 64]).unwrap();
	let sigs = vec![dummy; spec.nb_internal_nodes()];
	let utxo = OutPoint::new(Txid::from_byte_array([0x66; 32]), 0);
	let signed = SignedVtxoTreeSpec::new(spec.clone(), utxo, sigs);

	(leaf, spec, signed)
}
