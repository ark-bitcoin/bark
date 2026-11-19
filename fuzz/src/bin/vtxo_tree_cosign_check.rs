//! Fuzz `UnsignedVtxoTree::verify_cosign_sigs` (`lib/src/tree/signed.rs`) — the
//! loop of Schnorr verifies over a client-supplied cosign-signature tree.
//! Accepting a bad signature poisons round integrity.
//!
//! Fixture-plus-mutator: a minimal 2-leaf tree
//! from fixed keys, with the ceremony's random sigs replaced by a baseline
//! from `examples/gen_sig_baselines.rs` (embedded so saved crashes reproduce).
//! Oracle: any mutated sig vector that verifies must byte-match the baseline.

use std::str::FromStr;
use std::sync::LazyLock;

use honggfuzz::fuzz;

use ark::VtxoPolicy;
use ark::tree::signed::{
	builder::SignedTreeBuilder, UnsignedVtxoTree, VtxoTreeSpec,
};
use ark::{VtxoRequest};
use bitcoin::secp256k1::{schnorr, Keypair};
use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, Witness};
use bitcoin::absolute::LockTime;
use bitcoin::transaction::Version;

/// Baseline cosign signatures (64 bytes each, concatenated) for the
/// deterministic 2-leaf tree built below, from
/// `examples/gen_sig_baselines.rs`.
const COSIGN_SIGS_HEX: &str =
	"65f0362f15fef080959796830593cdb8db4dd1acf7b28e3631cb64ceb1000c4d5fce57db0ccc784a5b5da8145f217ebdaa363560ec56d2fd295bc3f762b86852";

struct Fixture {
	unsigned: UnsignedVtxoTree,
	baseline_sigs: Vec<schnorr::Signature>,
}

static FIXTURE: LazyLock<Fixture> = LazyLock::new(|| {
	let user_key = Keypair::from_str(
		"985247fb0ef008f8043b6be28add87710d42d482433ef287235bfe041ee6cc11",
	).expect("valid fixed user key");
	let user_cosign_key = Keypair::from_str(
		"5255d132d6ec7d4fc2a41c8f0018bb14343489ddd0344025cc60c7aa2b3fda6a",
	).expect("valid fixed user cosign key");
	let server_key = Keypair::from_str(
		"1fb316e653eec61de11c6b794636d230379509389215df1ceb520b65313e5426",
	).expect("valid fixed server key");
	let server_cosign_key = Keypair::from_str(
		"52a506fbae3b725749d2486afd4761841ec685b841c2967e30f24182c4b02eed",
	).expect("valid fixed server cosign key");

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
	).expect("valid tree");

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
	let builder = builder
		.set_utxo(utxo)
		.generate_user_nonces(&user_cosign_key);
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
	).expect("valid cosign builder").server_cosign(&server_cosign_key);

	builder.verify_cosign_response(&cosign)
		.expect("server cosign response must verify");

	let signed = builder.build_tree(&cosign, &user_cosign_key)
		.expect("build must succeed");

	// The tree structure is deterministic, but `signed.cosign_sigs` is not (the
	// ceremony above used random MuSig nonces). Use a baseline from
	// `examples/gen_sig_baselines.rs` so crash inputs reproduce across runs.
	let baseline_sigs: Vec<schnorr::Signature> = unhex(COSIGN_SIGS_HEX)
		.chunks_exact(64)
		.map(|c| schnorr::Signature::from_slice(c).expect("valid embedded sig"))
		.collect();
	debug_assert_eq!(baseline_sigs.len(), signed.cosign_sigs.len(),
		"embedded sig count must match the tree's internal-node count");

	// Reconstruct the unsigned tree so we can call verify_cosign_sigs.
	let spec: VtxoTreeSpec = signed.spec.clone();
	let unsigned = spec.into_unsigned_tree(signed.utxo);

	unsigned.verify_cosign_sigs(&baseline_sigs)
		.expect("fixture baseline sigs must verify");

	Fixture { unsigned, baseline_sigs }
});

fn main() {
	LazyLock::force(&FIXTURE);
	loop {
		fuzz!(|data| {
			bark_fuzz::harness::guard("vtxo_tree_cosign_check", data, do_test);
		});
	}
}

fn do_test(data: &[u8]) {
	if data.len() < 3 {
		return;
	}

	let f = &*FIXTURE;
	if f.baseline_sigs.is_empty() {
		return;
	}

	// Mode selector: 0 = mutate a signature, 1 = truncate the vector.
	let mode = data[0] & 1;
	let mut mutated = f.baseline_sigs.clone();

	match mode {
		0 => {
			let sig_idx = (data[1] as usize) % mutated.len();
			let mut sig_bytes = mutated[sig_idx].serialize();
			let offset = (data[2] as usize) % sig_bytes.len();
			let available = data.len() - 3;
			let len = available.min(sig_bytes.len() - offset);
			if len == 0 {
				return;
			}
			sig_bytes[offset..offset + len]
				.copy_from_slice(&data[3..3 + len]);
			let Ok(new_sig) = schnorr::Signature::from_slice(&sig_bytes) else {
				return;
			};
			mutated[sig_idx] = new_sig;
		}
		1 => {
			let truncate_to = (data[1] as usize) % (mutated.len() + 1);
			mutated.truncate(truncate_to);
		}
		_ => bark_fuzz::oracle_unreachable!(),
	}

	if let Ok(()) = f.unsigned.verify_cosign_sigs(&mutated) {
		bark_fuzz::oracle_assert_eq!(mutated, f.baseline_sigs,
			"verify_cosign_sigs accepted mutated sigs");
	}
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

	/// The embedded baselines are the cosign signatures of a tree built from
	/// fixed keys. If the tree or its signed messages drift, they stop verifying
	/// and the fixture's `expect`s fire on the first iteration, so the target
	/// files a crash every run instead of fuzzing. Force the fixture here so
	/// `cargo test` catches that before a fuzz run does.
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
