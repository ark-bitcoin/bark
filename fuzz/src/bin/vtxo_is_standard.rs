//! Fuzz `Vtxo::is_standard()` (`lib/src/vtxo/mod.rs`), the script-standardness
//! walk over a client VTXO's output + sibling outputs.
//!
//! Fixture-plus-mutator: splice into a real
//! serialized VTXO and re-decode so most iterations reach the walk. Oracle:
//! `is_standard()` must not panic on any VTXO the decoder accepts.

use std::sync::LazyLock;

use honggfuzz::fuzz;

use ark::encode::ProtocolEncoding;
use ark::test_util::VTXO_VECTORS;
use ark::vtxo::policy::VtxoPolicy;
use ark::vtxo::{Full, Vtxo};

static BASELINE: LazyLock<Vec<u8>> =
	LazyLock::new(|| VTXO_VECTORS.board_vtxo.serialize());

fn main() {
	LazyLock::force(&BASELINE);
	loop {
		fuzz!(|data| {
			bark_fuzz::harness::guard("vtxo_is_standard", data, do_test);
		});
	}
}

fn do_test(data: &[u8]) {
	let Some(mutated) = bark_fuzz::splice(&BASELINE, data) else {
		return;
	};
	if let Ok(vtxo) = Vtxo::<Full, VtxoPolicy>::deserialize(&mut mutated.as_slice()) {
		let _ = vtxo.is_standard();
	}
}
