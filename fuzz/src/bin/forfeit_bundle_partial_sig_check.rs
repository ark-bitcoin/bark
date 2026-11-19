//! Fuzz `HashLockedForfeitBundle::verify(vtxo, server_nonce)` — the MuSig
//! partial-sig + taproot-tweak check binding a user to forfeit a VTXO on
//! preimage reveal. A forged accept lets a user skip forfeit on an HTLC payment.
//!
//! Fixture-plus-mutator. The bundle and its
//! paired server nonce are embedded hex constants (from
//! `examples/gen_sig_baselines.rs`) so saved crashes reproduce. Oracle: any mutated
//! bundle that verifies must re-serialize to the baseline.

use std::sync::LazyLock;

use honggfuzz::fuzz;

use ark::encode::ProtocolEncoding;
use ark::forfeit::HashLockedForfeitBundle;
use ark::musig;
use ark::test_util::VTXO_VECTORS;
use ark::vtxo::{Full, Vtxo};

// Baseline bundle + the server nonce it was signed against, from
// `examples/gen_sig_baselines.rs` (preimage `[0x33; 32]`,
// `VTXO_VECTORS.arkoor3_*`).
const BUNDLE_HEX: &str =
	"0167754b5920d282ad276e8c80e1088f09238698bb674906fe47a0bfe2e985591200000000deb0e38ced1e41de6f92e70e80c418d2d356afaaa99e26f5939dbc7d3ef4772a036ccdfab92d93fa93a218f3de56c3a005d228cd770579324143b868a531f4005402a1ddfd655241573235f7cdb2a96ad6633a6052e9b2c081d5a923ffd94ffa03dc4f4efbaf469ecf5cba124871df943cf2fdaa6dbc52f242d050ca85f8061b0aa6";
const SERVER_NONCE_HEX: &str =
	"0306a7d234650678885802e637e3b57e4695b3d04367df3c250913920f8dc4447002825e688004f33807b53fefcd65014cbd64062a89c4d5c596dde3ce2e7cc9ec72";

struct Fixture {
	vtxo: Vtxo<Full>,
	server_pub_nonce: musig::PublicNonce,
	baseline_bytes: Vec<u8>,
}

static FIXTURE: LazyLock<Fixture> = LazyLock::new(|| {
	let vtxo = VTXO_VECTORS.arkoor3_vtxo.clone();

	let baseline_bytes = unhex(BUNDLE_HEX);
	let server_pub_nonce =
		musig::PublicNonce::deserialize(&mut unhex(SERVER_NONCE_HEX).as_slice())
			.expect("embedded server nonce must decode");

	let bundle = HashLockedForfeitBundle::deserialize(&mut baseline_bytes.as_slice())
		.expect("embedded baseline bundle must decode");
	bundle.verify(&vtxo, &server_pub_nonce)
		.expect("embedded forfeit bundle must verify");

	Fixture {
		vtxo,
		server_pub_nonce,
		baseline_bytes,
	}
});

fn main() {
	LazyLock::force(&FIXTURE);
	loop {
		fuzz!(|data| {
			bark_fuzz::harness::guard("forfeit_bundle_partial_sig_check", data, do_test);
		});
	}
}

fn do_test(data: &[u8]) {
	if data.len() < 2 {
		return;
	}

	let f = &*FIXTURE;
	let Some(mutated) = splice(&f.baseline_bytes, data) else {
		return;
	};

	let Ok(bundle) = HashLockedForfeitBundle::deserialize(&mut mutated.as_slice()) else {
		return;
	};

	if bundle.verify(&f.vtxo, &f.server_pub_nonce).is_ok() {
		bark_fuzz::oracle_assert_eq!(bundle.serialize(), f.baseline_bytes,
			"verify accepted a mutated forfeit bundle");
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

/// Decode a compile-time hex constant (see `examples/gen_sig_baselines.rs`).
fn unhex(s: &str) -> Vec<u8> {
	assert!(s.len() % 2 == 0, "hex constant must have even length");
	(0..s.len())
		.step_by(2)
		.map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("valid hex constant"))
		.collect()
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

	/// Drive the verify oracle across the splice offset and payload space. A
	/// mutated signature that verifies but does not match its baseline breaks
	/// the oracle and panics here.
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
