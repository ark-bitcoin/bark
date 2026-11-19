//! Fuzz per-VTXO ingress validation on a multi-transition chain:
//! `Vtxo::validate(&anchor_tx)`, `transactions()`, and `is_standard()`
//! (`lib/src/vtxo/mod.rs`). Validation walks the whole genesis chain, verifying
//! a signature per hop and reconstructing every exit tx, so cost scales with
//! chain length (bounded only by the decoder's `MAX_VEC_SIZE`).
//!
//! Uses `arkoor_htlc_out_vtxo` (the deepest fixture VTXO) to exercise the
//! multi-hop walk, unlike `vtxo_chain_validate` which splices a single-transition
//! board VTXO. Oracles: no panic on any decoder-accepted VTXO; if `validate` is
//! Ok then `validate_unsigned` is too, and `transactions()` (validate-gated) does
//! not panic.

use std::sync::LazyLock;

use honggfuzz::fuzz;

use ark::VtxoPolicy;
use ark::encode::ProtocolEncoding;
use ark::test_util::VTXO_VECTORS;
use ark::vtxo::{Full, Vtxo};
use bitcoin::Transaction;

use bark_fuzz::harness::OracleResultExt;

struct Fixture {
	baseline_bytes: Vec<u8>,
	anchor_tx: Transaction,
}

static FIXTURE: LazyLock<Fixture> = LazyLock::new(|| {
	let vtxo: Vtxo<Full, VtxoPolicy> = VTXO_VECTORS.arkoor_htlc_out_vtxo.clone();
	let anchor_tx = VTXO_VECTORS.anchor_tx.clone();

	vtxo.validate(&anchor_tx).expect("fixture vtxo must validate");
	vtxo.validate_unsigned(&anchor_tx)
		.expect("fixture vtxo must structurally validate");

	Fixture {
		baseline_bytes: vtxo.serialize(),
		anchor_tx,
	}
});

fn main() {
	LazyLock::force(&FIXTURE);
	loop {
		fuzz!(|data| {
			bark_fuzz::harness::guard("vtxo_validate_chain_cost", data, do_test);
		});
	}
}

fn do_test(data: &[u8]) {
	let f = &*FIXTURE;

	let Some(mutated) = bark_fuzz::splice(&f.baseline_bytes, data) else {
		return;
	};

	let Ok(vtxo) = Vtxo::<Full, VtxoPolicy>::deserialize(&mut mutated.as_slice()) else {
		return;
	};

	let validated = vtxo.validate(&f.anchor_tx).is_ok();
	if validated {
		// Refinement: signature-checking validate implies structural validate.
		// Oracle channel: reported even though a bare panic would be contained.
		vtxo.validate_unsigned(&f.anchor_tx).oracle(
			"validate Ok but validate_unsigned Err: refinement violated",
		);
		// Post-validation only (transactions() requires a valid VTXO): the
		// exit-tx reconstruction walks the full chain and must not panic.
		let _ = vtxo.transactions().count();
		let _ = vtxo.is_standard();
	}
}
