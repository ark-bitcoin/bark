use honggfuzz::fuzz;

use ark::VtxoId;
use ark::encode::{ProtocolDecodingError, ProtocolEncoding};

use bark_fuzz::harness::OracleResultExt;
use bark_fuzz::oracle_assert_eq;

fn main() {
	loop {
		fuzz!(|data| {
			bark_fuzz::harness::guard("vtxo_id_decode", data, do_test);
		});
	}
}

fn do_test(data: &[u8]) {
	let result: Result<VtxoId, ProtocolDecodingError> =
		VtxoId::deserialize(&mut data.as_ref());

	if let Ok(id) = result {
		let serialized = id.serialize();
		bark_fuzz::oracle_canonical(data, &serialized);

		let id2: VtxoId = VtxoId::deserialize(&mut serialized.as_slice())
			.oracle("re-serialization should succeed");

		let serialized2 = id2.serialize();
		oracle_assert_eq!(
			serialized, serialized2,
			"serialization should be deterministic"
		);

		// Ensure OutPoint conversion does not panic
		let _outpoint = id.to_point();
	}
}
