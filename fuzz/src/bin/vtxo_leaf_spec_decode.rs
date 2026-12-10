use honggfuzz::fuzz;

use bark_fuzz::harness::OracleResultExt;

use ark::encode::ProtocolEncoding;
use ark::tree::signed::VtxoLeafSpec;

fn main() {
	loop {
		fuzz!(|data| {
			bark_fuzz::harness::guard("vtxo_leaf_spec_decode", data, do_test);
		});
	}
}

fn do_test(data: &[u8]) {
	let result = VtxoLeafSpec::deserialize(&mut data.as_ref());

	if let Ok(spec) = result {
		let serialized = spec.serialize();
		bark_fuzz::oracle_canonical(data, &serialized);

		let spec2 = VtxoLeafSpec::deserialize(&mut serialized.as_slice())
			.oracle("re-serialization should succeed");

		let serialized2 = spec2.serialize();
		bark_fuzz::oracle_assert_eq!(serialized, serialized2, "serialization should be deterministic");
	}
}
