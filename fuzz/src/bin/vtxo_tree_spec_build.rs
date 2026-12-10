//! Fuzz reconstructing a VTXO tree from a client-influenced `VtxoTreeSpec`:
//! `unsigned_transactions` and `cosign_agg_pks` (`lib/src/tree/signed.rs`). The
//! spec is a flat leaf vector, but node count, ~2N transactions, and a MuSig
//! aggregation per node are derived from `nb_leaves()` — O(N) work the
//! `MAX_VEC_SIZE` decode cap does not bound.
//!
//! The fuzzer controls both the leaf *count* and each leaf's contents: amount,
//! which user pubkey the leaf policy commits to, and whether the leaf carries a
//! cosign pubkey (pubkeys are drawn from a small fixed pool so no per-iteration
//! secp work is needed). Mixed cosign-present/absent leaves stay well-formed
//! because the aggregation always chains the global cosign key.
//!
//! Every spec goes through the real wire decoder before the build. Oracles:
//! every spec decodes and encodes to the same bytes, because each one is inside
//! the decode limits; no panic for any tree;
//! `unsigned_transactions().len() == cosign_agg_pks().count() == nb_nodes()`.
//! Compute-DoS shows up via honggfuzz's per-input timeout.

use std::sync::LazyLock;

use honggfuzz::fuzz;

use bark_fuzz::harness::OracleResultExt;

use ark::VtxoRequest;
use ark::VtxoPolicy;
use ark::encode::ProtocolEncoding;
use ark::tree::signed::{VtxoLeafSpec, VtxoTreeSpec};
use bitcoin::hashes::{sha256, Hash};
use bitcoin::secp256k1::{Keypair, PublicKey, Secp256k1};
use bitcoin::{Amount, OutPoint};

/// Cap on leaves built per iteration. Kept modest so the target stays a fast
/// no-panic/structural fuzzer; the decoder itself permits far more.
const MAX_LEAVES: usize = 256;
/// Bytes of fuzz input consumed per leaf record (see `parse_leaf`).
const LEAF_STRIDE: usize = 3;
/// Size of the fixed pubkey pool the fuzzer selects leaf keys from.
const POOL: usize = 8;

struct Fixture {
	keys: Vec<PublicKey>,
	server_pubkey: PublicKey,
	global_cosign_pubkey: PublicKey,
	point: OutPoint,
}

static FIXTURE: LazyLock<Fixture> = LazyLock::new(|| {
	let secp = Secp256k1::new();
	let keys = (0..POOL as u8)
		.map(|i| Keypair::from_seckey_slice(&secp, &[i.wrapping_mul(9) | 1; 32])
			.expect("valid sk").public_key())
		.collect();
	let server_key = Keypair::from_seckey_slice(&secp, &[0x33; 32]).expect("valid sk");
	let global_cosign_key = Keypair::from_seckey_slice(&secp, &[0x44; 32]).expect("valid sk");
	let point = OutPoint::new(bitcoin::Txid::from_byte_array([0x66; 32]), 1);

	Fixture {
		keys,
		server_pubkey: server_key.public_key(),
		global_cosign_pubkey: global_cosign_key.public_key(),
		point,
	}
});

fn main() {
	LazyLock::force(&FIXTURE);
	loop {
		fuzz!(|data| {
			bark_fuzz::harness::guard("vtxo_tree_spec_build", data, do_test);
		});
	}
}

fn do_test(data: &[u8]) {
	if data.len() < LEAF_STRIDE {
		return;
	}
	let f = &*FIXTURE;

	let leaves: Vec<VtxoLeafSpec> = data
		.chunks_exact(LEAF_STRIDE)
		.take(MAX_LEAVES)
		.map(|rec| parse_leaf(f, rec))
		.collect();
	if leaves.is_empty() {
		return;
	}

	let spec = VtxoTreeSpec::new(
		leaves,
		f.server_pubkey,
		101_000.into(),
		2016.into(),
		vec![f.global_cosign_pubkey],
	).oracle("the key pool holds no server key, so every leaf must pass the key check");

	// Every spec here is inside the decode limits: valid heights, at most
	// MAX_LEAVES leaves, and pubkey policies. So the wire decoder must accept
	// it and give the same bytes back.
	let bytes = spec.serialize();
	let decoded = VtxoTreeSpec::deserialize(&bytes)
		.oracle("a spec inside the decode limits must decode");
	bark_fuzz::oracle_assert_eq!(decoded.serialize(), bytes, "decoded spec must encode to the same bytes");

	let txs = decoded.unsigned_transactions(f.point);
	bark_fuzz::oracle_assert_eq!(
		txs.len(), decoded.nb_nodes(),
		"unsigned_transactions count must equal nb_nodes",
	);
	// Drive the per-node MuSig key aggregation as well.
	bark_fuzz::oracle_assert_eq!(decoded.cosign_agg_pks().count(), decoded.nb_nodes());
}

/// Build one leaf from a `LEAF_STRIDE`-byte record: flags select the policy /
/// cosign pubkeys and whether a cosign key is present; the remaining bytes set
/// the amount.
fn parse_leaf(f: &Fixture, rec: &[u8]) -> VtxoLeafSpec {
	let flags = rec[0];
	let policy_key = f.keys[((flags >> 1) & 0b111) as usize % POOL];
	let cosign_pubkey = if flags & 1 == 1 {
		Some(f.keys[((flags >> 4) & 0b111) as usize % POOL])
	} else {
		None
	};
	// Non-zero amount from the record's remaining bytes.
	let amount = Amount::from_sat(330 + u16::from_le_bytes([rec[1], rec[2]]) as u64);

	VtxoLeafSpec {
		vtxo: VtxoRequest {
			amount,
			policy: VtxoPolicy::new_pubkey(policy_key),
		},
		cosign_pubkey,
		unlock_hash: sha256::Hash::from_byte_array([flags; 32]),
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	/// Drive the real build over many leaf counts and flag patterns (mixed
	/// cosign-present/absent, varied keys/amounts). do_test's own oracle asserts
	/// `unsigned_transactions().len() == cosign_agg_pks().count() == nb_nodes()`,
	/// so this fails if any shape breaks the structural invariant or panics.
	#[test]
	fn build_oracle_holds_for_varied_specs() {
		for seed in 0u8..24 {
			for n in [1usize, 2, 3, 5, 8, 17, 33] {
				let mut input = Vec::with_capacity(n * LEAF_STRIDE);
				for i in 0..n {
					let b = seed.wrapping_add(i as u8).wrapping_mul(11);
					input.extend_from_slice(&[b, b.wrapping_mul(3), b.wrapping_mul(7)]);
				}
				do_test(&input);
			}
		}
	}
}
