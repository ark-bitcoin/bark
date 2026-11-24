//! Fuzz the decode -> build path of `SignedVtxoTreeSpec`: `deserialize` then
//! `into_cached_tree()` (`lib/src/tree/signed.rs`). The server builds all final
//! transactions from an ingested spec before verifying any signature, so a
//! decoded-but-inconsistent spec that panics or indexes out of bounds is a
//! crash-DoS.
//!
//! Fixture-plus-mutator. Oracles: no panic
//! building the cached tree from any spec the decoder accepts and whose leaves
//! total a spendable amount; the built tx vector has `nb_nodes()` entries;
//! the root tx pays out the tree's total required value.

use std::sync::LazyLock;

use honggfuzz::fuzz;

use ark::VtxoPolicy;
use ark::VtxoRequest;
use ark::encode::ProtocolEncoding;
use ark::tree::signed::{SignedVtxoTreeSpec, VtxoLeafSpec, VtxoTreeSpec};
use bitcoin::amount::CheckedSum;
use bitcoin::hashes::{sha256, Hash};
use bitcoin::secp256k1::{schnorr, Keypair, Secp256k1};
use bitcoin::{Amount, OutPoint, Txid};

struct Fixture {
	baseline_bytes: Vec<u8>,
}

static FIXTURE: LazyLock<Fixture> = LazyLock::new(|| {
	let secp = Secp256k1::new();
	let server_key = Keypair::from_seckey_slice(&secp, &[0x33; 32]).expect("valid sk");
	let global_cosign_key = Keypair::from_seckey_slice(&secp, &[0x44; 32]).expect("valid sk");

	// A handful of distinct leaves so the tree has internal nodes.
	let leaves = (1u8..=4).map(|i| {
		let user_key = Keypair::from_seckey_slice(&secp, &[i.wrapping_mul(7) | 1; 32])
			.expect("valid sk");
		let cosign_key = Keypair::from_seckey_slice(&secp, &[i.wrapping_mul(13) | 1; 32])
			.expect("valid sk");
		VtxoLeafSpec {
			vtxo: VtxoRequest {
				amount: Amount::from_sat(100_000),
				policy: VtxoPolicy::new_pubkey(user_key.public_key()),
			},
			cosign_pubkey: Some(cosign_key.public_key()),
			unlock_hash: sha256::Hash::from_byte_array([i; 32]),
		}
	}).collect::<Vec<_>>();

	let spec = VtxoTreeSpec::new(
		leaves,
		server_key.public_key(),
		101_000.into(),
		2016.into(),
		vec![global_cosign_key.public_key()],
	).expect("fixture leaves use no server key");

	// Dummy signatures; validity is irrelevant to the *build* path (it only
	// pushes the bytes into the witness). One per internal node.
	let dummy = schnorr::Signature::from_slice(&[0u8; 64]).expect("64 bytes");
	let sigs = vec![dummy; spec.nb_internal_nodes()];
	let utxo = OutPoint::new(Txid::from_byte_array([0x66; 32]), 0);

	let signed = SignedVtxoTreeSpec::new(spec, utxo, sigs);
	let baseline_bytes = signed.serialize();

	// Sanity: the fixture must build cleanly.
	let nb_nodes = signed.spec.nb_nodes();
	bark_fuzz::oracle_assert_eq!(signed.into_cached_tree().txs.len(), nb_nodes);

	Fixture { baseline_bytes }
});

fn main() {
	LazyLock::force(&FIXTURE);
	loop {
		fuzz!(|data| {
			bark_fuzz::harness::guard("signed_vtxo_tree_build", data, do_test);
		});
	}
}

fn do_test(data: &[u8]) {
	let f = &*FIXTURE;

	let Some(mutated) = bark_fuzz::splice(&f.baseline_bytes, data) else {
		return;
	};

	let Ok(signed) = SignedVtxoTreeSpec::deserialize(&mut mutated.as_slice()) else {
		return;
	};

	let Some(total_value) = signed.spec.iter_vtxos()
		.map(|leaf| leaf.vtxo.amount)
		.checked_sum()
	else {
		return;
	};

	let nb_nodes = signed.spec.nb_nodes();
	let cached = signed.into_cached_tree();
	bark_fuzz::oracle_assert_eq!(
		cached.txs.len(), nb_nodes,
		"cached tree tx count must equal nb_nodes",
	);

	// Value conservation. Fee anchors are zero-value and every non-root tx pays
	// out what its parent assigned it, so the root's outputs must total
	// the tree's required value (`test_tree_amounts`, lib/src/tree/signed.rs).
	// Summed with `checked_sum` so a violation reports through the oracle
	// channel rather than as another contained overflow panic.
	let root_value = cached.txs.last().expect("nb_nodes is never zero")
		.output.iter().map(|o| o.value).checked_sum();
	bark_fuzz::oracle_assert_eq!(
		root_value, Some(total_value),
		"root tx must pay out the tree's total required value",
	);
}
