//! Roundtrip-fuzz six of the attestation decoders. `data[0]` selects the type
//! (first-byte selector); the rest is the payload.

use honggfuzz::fuzz;

use bark_fuzz::harness::OracleResultExt;

use ark::attestations::{
	ArkoorCosignAttestation, DelegatedRoundParticipationAttestation,
	LightningReceiveAttestation, OffboardRequestAttestation,
	RoundAttemptAttestation, VtxoStatusAttestation,
};
use ark::encode::ProtocolEncoding;

fn main() {
	loop {
		fuzz!(|data| {
			bark_fuzz::harness::guard("attestation_decode", data, do_test);
		});
	}
}

fn do_test(data: &[u8]) {
	if data.is_empty() {
		return;
	}
	let payload = &data[1..];
	match data[0] % 6 {
		0 => roundtrip::<RoundAttemptAttestation>(payload),
		1 => roundtrip::<DelegatedRoundParticipationAttestation>(payload),
		2 => roundtrip::<LightningReceiveAttestation>(payload),
		3 => roundtrip::<VtxoStatusAttestation>(payload),
		4 => roundtrip::<OffboardRequestAttestation>(payload),
		5 => roundtrip::<ArkoorCosignAttestation>(payload),
		_ => bark_fuzz::oracle_unreachable!(),
	}
}

fn roundtrip<T: ProtocolEncoding + PartialEq + std::fmt::Debug>(data: &[u8]) {
	let result = T::deserialize(&mut data.as_ref());

	if let Ok(value) = result {
		let serialized = value.serialize();
		bark_fuzz::oracle_canonical(data, &serialized);

		let value2 = T::deserialize(&mut serialized.as_slice())
			.oracle("re-serialization should succeed");
		bark_fuzz::oracle_assert_eq!(value, value2, "attestation roundtrip should be equal");

		let serialized2 = value2.serialize();
		bark_fuzz::oracle_assert_eq!(serialized, serialized2, "serialization should be deterministic");
	}
}
