//! Fuzz `Vtxo::validate(&anchor_tx)` (`lib/src/vtxo/mod.rs`), which captaind
//! runs on every client-supplied VTXO (board, register, arkoor, mailbox). It
//! walks the genesis chain verifying a signature per hop.
//!
//! Fixture-plus-mutator: splice into the
//! serialized `board_vtxo`, re-decode, validate. Oracles: no panic; refinement
//! — if `validate` is Ok, `validate_unsigned` must be too.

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
	let vtxo: Vtxo<Full, VtxoPolicy> = VTXO_VECTORS.board_vtxo.clone();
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
			bark_fuzz::harness::guard("vtxo_chain_validate", data, do_test);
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

	// Refinement: signature-checking validate implies structural
	// validate. A divergence here is a real bug (oracle channel: reported
	// even though a bare panic here would be contained by the server).
	if validated {
		vtxo.validate_unsigned(&f.anchor_tx).oracle(
			"validate Ok but validate_unsigned Err: refinement violated",
		);
	}
}
