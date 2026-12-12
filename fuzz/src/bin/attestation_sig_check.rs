//! Fuzz six of the attestation `verify()` methods at `lib/src/attestations.rs`.
//! Each is a Schnorr signature over a message tied to a VTXO owner; accepting a
//! forged one lets an attacker impersonate an owner across the round, lightning,
//! offboard, arkoor, and status paths.
//!
//! Fixture-plus-mutator with a first-byte selector.
//! The six baselines are embedded hex constants
//! (from `examples/gen_sig_baselines.rs`) so saved crashes reproduce; each is
//! spliced, re-decoded, and verified against the fixture's deterministic context.
//! Oracle: any mutated attestation that verifies must re-serialize to its baseline.

use std::sync::LazyLock;

use honggfuzz::fuzz;

use ark::encode::ProtocolEncoding;
use ark::attestations::{
	ArkoorCosignAttestation, Challenge, DelegatedRoundParticipationAttestation,
	LightningReceiveAttestation, OffboardRequestAttestation, RoundAttemptAttestation,
	VtxoStatusAttestation,
};
use ark::arkoor::ArkoorDestination;
use ark::lightning::PaymentHash;
use ark::musig;
use ark::offboard::OffboardRequest;
use ark::test_util::VTXO_VECTORS;
use ark::{SignedVtxoRequest, Vtxo, VtxoPolicy, VtxoRequest};
use bitcoin::hashes::{sha256, Hash};
use bitcoin::{Amount, FeeRate, ScriptBuf};

// Baselines signed once by `examples/gen_sig_baselines.rs` (each a 64-byte
// Schnorr signature) against the deterministic context built in the fixture
// below.
const ROUND_ATTEMPT_HEX: &str =
	"c3fc3764007950a533cb4dce408eb4a94101650d431eb1a76622dd79a0f4fe498d071908ed9e71e83e97c4b46449958e634da75f8e455957dd979e8b31b53e26";
const DELEGATED_HEX: &str =
	"e90d24a853acb60f03b49a0cf1159b949e80c9016be6ea25155060fe2ccd5a712dabe75bb52456d3c7476bd4633c9305dcad527ed9315912fb40a974d5e88a4d";
const LN_RECEIVE_HEX: &str =
	"9a8a713a3c6884289eb0bd98bfa58f22f945ee45e50afe7731829656615190613de365e7f5e6c64fa978ef73058300b463e2eb95d25628d9b006d3a71c3198f7";
const VTXO_STATUS_HEX: &str =
	"b99b2d42aa5085c287070cc9fdd218939e7cfc5b3849132282f532fc6e6d6f696648359d1b7b55c4c56ca6d50879a5c254d9498dc849a3feb15b9d285fb5f955";
const OFFBOARD_HEX: &str =
	"c2c084f367e56d7d534afdb3d68f2c7ecd4117d1c8c6a8e6b81e50299ccea3a2741d52f5b7816e95b6af8f01bfe117143922caa3683ad051456c06348609f105";
const ARKOOR_COSIGN_HEX: &str =
	"98b935ea9473ee8109c46a9ae62fcde7c8f282a413b392a0681b4131dc4c1536880313e2b46e785dc0c40378918374aea804789c77b1aa333607075a4c5c35e4";

struct Fixture {
	vtxo: Vtxo,
	payment_hash: PaymentHash,
	challenge: Challenge,
	signed_vtxo_reqs: Vec<SignedVtxoRequest>,
	vtxo_reqs: Vec<VtxoRequest>,
	offboard_req: OffboardRequest,
	offboard_inputs: Vec<ark::VtxoId>,
	arkoor_outputs_owned: Vec<ArkoorDestination>,

	round_attempt_bytes: Vec<u8>,
	delegated_bytes: Vec<u8>,
	ln_receive_bytes: Vec<u8>,
	vtxo_status_bytes: Vec<u8>,
	offboard_bytes: Vec<u8>,
	arkoor_cosign_bytes: Vec<u8>,
}

impl Fixture {
	fn arkoor_outputs(&self) -> Vec<&ArkoorDestination> {
		self.arkoor_outputs_owned.iter().collect()
	}
}

static FIXTURE: LazyLock<Fixture> = LazyLock::new(|| {
	let user_key = VTXO_VECTORS.arkoor3_user_key;
	let vtxo: Vtxo = VTXO_VECTORS.arkoor3_vtxo.clone();

	let payment_hash: PaymentHash =
		sha256::Hash::from_byte_array([0x11; 32]).into();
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
	let arkoor_outputs_refs: Vec<&ArkoorDestination> =
		arkoor_outputs_owned.iter().collect();

	// Reconstruct each attestation from its embedded baseline and self-check
	// that it still verifies against the deterministic context above.
	let round_attempt_bytes = unhex(ROUND_ATTEMPT_HEX);
	RoundAttemptAttestation::deserialize(&mut round_attempt_bytes.as_slice())
		.expect("embedded round-attempt must decode")
		.verify(challenge, &vtxo, &signed_vtxo_reqs)
		.expect("embedded round-attempt must verify");

	let delegated_bytes = unhex(DELEGATED_HEX);
	DelegatedRoundParticipationAttestation::deserialize(&mut delegated_bytes.as_slice())
		.expect("embedded delegated must decode")
		.verify(&vtxo, &vtxo_reqs)
		.expect("embedded delegated must verify");

	let ln_receive_bytes = unhex(LN_RECEIVE_HEX);
	LightningReceiveAttestation::deserialize(&mut ln_receive_bytes.as_slice())
		.expect("embedded ln-receive must decode")
		.verify(payment_hash, &vtxo)
		.expect("embedded ln-receive must verify");

	let vtxo_status_bytes = unhex(VTXO_STATUS_HEX);
	VtxoStatusAttestation::deserialize(&mut vtxo_status_bytes.as_slice())
		.expect("embedded vtxo-status must decode")
		.verify(&vtxo)
		.expect("embedded vtxo-status must verify");

	let offboard_bytes = unhex(OFFBOARD_HEX);
	OffboardRequestAttestation::deserialize(&mut offboard_bytes.as_slice())
		.expect("embedded offboard must decode")
		.verify(&offboard_req, &offboard_inputs, &vtxo)
		.expect("embedded offboard must verify");

	let arkoor_cosign_bytes = unhex(ARKOOR_COSIGN_HEX);
	ArkoorCosignAttestation::deserialize(&mut arkoor_cosign_bytes.as_slice())
		.expect("embedded arkoor-cosign must decode")
		.verify(&vtxo, vtxo.user_pubkey().expect("pubkey vtxo"), &arkoor_outputs_refs)
		.expect("embedded arkoor-cosign must verify");

	Fixture {
		vtxo,
		payment_hash,
		challenge,
		signed_vtxo_reqs,
		vtxo_reqs,
		offboard_req,
		offboard_inputs,
		arkoor_outputs_owned,

		round_attempt_bytes,
		delegated_bytes,
		ln_receive_bytes,
		vtxo_status_bytes,
		offboard_bytes,
		arkoor_cosign_bytes,
	}
});

/// Decode a compile-time hex constant (see `examples/gen_sig_baselines.rs`).
fn unhex(s: &str) -> Vec<u8> {
	assert!(s.len() % 2 == 0, "hex constant must have even length");
	(0..s.len())
		.step_by(2)
		.map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("valid hex constant"))
		.collect()
}

fn main() {
	LazyLock::force(&FIXTURE);
	loop {
		fuzz!(|data| {
			bark_fuzz::harness::guard("attestation_sig_check", data, do_test);
		});
	}
}

fn do_test(data: &[u8]) {
	if data.len() < 3 {
		return;
	}

	let f = &*FIXTURE;
	let selector = data[0] % 6;
	let payload = &data[1..];

	match selector {
		0 => {
			let Some(mutated) = splice(&f.round_attempt_bytes, payload) else {
				return;
			};
			let Ok(att) = RoundAttemptAttestation::deserialize(&mut mutated.as_slice()) else {
				return;
			};
			if att.verify(f.challenge, &f.vtxo, &f.signed_vtxo_reqs).is_ok() {
				bark_fuzz::oracle_assert_eq!(att.serialize(), f.round_attempt_bytes,
					"round-attempt verify accepted mutated attestation");
			}
		}
		1 => {
			let Some(mutated) = splice(&f.delegated_bytes, payload) else {
				return;
			};
			let Ok(att) = DelegatedRoundParticipationAttestation::deserialize(
				&mut mutated.as_slice(),
			) else {
				return;
			};
			if att.verify(&f.vtxo, &f.vtxo_reqs).is_ok() {
				bark_fuzz::oracle_assert_eq!(att.serialize(), f.delegated_bytes,
					"delegated verify accepted mutated attestation");
			}
		}
		2 => {
			let Some(mutated) = splice(&f.ln_receive_bytes, payload) else {
				return;
			};
			let Ok(att) = LightningReceiveAttestation::deserialize(
				&mut mutated.as_slice(),
			) else {
				return;
			};
			if att.verify(f.payment_hash, &f.vtxo).is_ok() {
				bark_fuzz::oracle_assert_eq!(att.serialize(), f.ln_receive_bytes,
					"ln-receive verify accepted mutated attestation");
			}
		}
		3 => {
			let Some(mutated) = splice(&f.vtxo_status_bytes, payload) else {
				return;
			};
			let Ok(att) = VtxoStatusAttestation::deserialize(
				&mut mutated.as_slice(),
			) else {
				return;
			};
			if att.verify(&f.vtxo).is_ok() {
				bark_fuzz::oracle_assert_eq!(att.serialize(), f.vtxo_status_bytes,
					"vtxo-status verify accepted mutated attestation");
			}
		}
		4 => {
			let Some(mutated) = splice(&f.offboard_bytes, payload) else {
				return;
			};
			let Ok(att) = OffboardRequestAttestation::deserialize(
				&mut mutated.as_slice(),
			) else {
				return;
			};
			if att.verify(&f.offboard_req, &f.offboard_inputs, &f.vtxo).is_ok() {
				bark_fuzz::oracle_assert_eq!(att.serialize(), f.offboard_bytes,
					"offboard verify accepted mutated attestation");
			}
		}
		5 => {
			let Some(mutated) = splice(&f.arkoor_cosign_bytes, payload) else {
				return;
			};
			let Ok(att) = ArkoorCosignAttestation::deserialize(
				&mut mutated.as_slice(),
			) else {
				return;
			};
			let outputs = f.arkoor_outputs();
			let cosign_pubkey = f.vtxo.user_pubkey().expect("pubkey vtxo");
			if att.verify(&f.vtxo, cosign_pubkey, &outputs).is_ok() {
				bark_fuzz::oracle_assert_eq!(att.serialize(), f.arkoor_cosign_bytes,
					"arkoor-cosign verify accepted mutated attestation");
			}
		}
		_ => bark_fuzz::oracle_unreachable!(),
	}
}

fn splice(original: &[u8], payload: &[u8]) -> Option<Vec<u8>> {
	if payload.len() < 2 || original.is_empty() {
		return None;
	}
	let offset = (payload[0] as usize) % original.len();
	let want_len = payload[1] as usize;
	let available = payload.len() - 2;
	let len = want_len.min(available).min(original.len() - offset);
	if len == 0 {
		return None;
	}
	let mut mutated = original.to_vec();
	mutated[offset..offset + len].copy_from_slice(&payload[2..2 + len]);
	Some(mutated)
}

#[cfg(test)]
mod tests {
	use super::*;

	/// The embedded baselines are signatures over a context built from
	/// `VTXO_VECTORS`. If either drifts, they stop verifying and the fixture's
	/// `expect`s fire on the first iteration, so the target files a crash every
	/// run instead of fuzzing. Force the fixture here so `cargo test` catches
	/// that before a fuzz run does.
	#[test]
	fn embedded_baselines_still_verify() {
		LazyLock::force(&FIXTURE);
	}

	/// Drive the verify oracle across the selector and payload space. A mutated
	/// signature that verifies but does not match its baseline breaks the oracle
	/// and panics here.
	#[test]
	fn verify_oracle_holds() {
		LazyLock::force(&FIXTURE);
		for sel in 0u8..8 {
			for seed in 0u8..32 {
				let mut input = vec![sel];
				for k in 0..48u8 {
					input.push(seed.wrapping_add(k).wrapping_mul(7));
				}
				do_test(&input);
			}
		}
	}
}
