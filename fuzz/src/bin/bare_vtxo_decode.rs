use honggfuzz::fuzz;

use bark_fuzz::harness::OracleResultExt;

use ark::ServerVtxoPolicy;
use ark::encode::{ProtocolEncoding, ReadExt};
use ark::vtxo::{Bare, Vtxo};

/// Length of the current VTXO encoding before the genesis item count: version
/// (2), amount (8), expiry height (4), server pubkey (33), exit delta (2) and
/// anchor point (36).
const GENESIS_COUNT_OFFSET: usize = 85;

fn main() {
	loop {
		fuzz!(|data| {
			bark_fuzz::harness::guard("bare_vtxo_decode", data, do_test);
		});
	}
}

fn do_test(data: &[u8]) {
	let result = Vtxo::<Bare, ServerVtxoPolicy>::deserialize(&mut data.as_ref());

	if let Ok(vtxo) = result {
		let serialized = vtxo.serialize();
		// Two other forms decode too: an older encoding version, which encodes
		// again as the current version, and a full encoding, whose genesis the
		// bare decoder drops. Only an input in the current version and the bare
		// form (no genesis items) must come back.
		let bare_form = data.get(GENESIS_COUNT_OFFSET..)
			.is_some_and(|mut count| count.read_compact_size().is_ok_and(|n| n == 0));
		if bare_form && data.get(..2) == serialized.get(..2) {
			bark_fuzz::oracle_canonical(data, &serialized);
		}

		let vtxo2 = Vtxo::<Bare, ServerVtxoPolicy>::deserialize(&mut serialized.as_slice())
			.oracle("re-serialization should succeed");
		bark_fuzz::oracle_assert_eq!(vtxo, vtxo2, "bare vtxo roundtrip should be equal");

		let serialized2 = vtxo2.serialize();
		bark_fuzz::oracle_assert_eq!(serialized, serialized2, "serialization should be deterministic");

		if let Ok(user) = vtxo.try_into_user_vtxo() {
			let user_serialized = user.serialize();
			bark_fuzz::oracle_assert_eq!(serialized, user_serialized, "user policy serialization should be equal");
		}
	}
}
