use honggfuzz::fuzz;

use bark_fuzz::harness::OracleResultExt;

use ark::encode::{ProtocolDecodingError, ProtocolEncoding};
use ark::musig::{PartialSignature, PublicNonce};

fn main() {
	loop {
		fuzz!(|data| {
			bark_fuzz::harness::guard("musig_decode", data, do_test);
		});
	}
}

fn do_test(data: &[u8]) {
	if data.is_empty() {
		return;
	}

	// Use first byte to select which type to fuzz
	let selector = data[0] % 2;
	let payload = &data[1..];

	match selector {
		0 => test_public_nonce(payload),
		1 => test_partial_signature(payload),
		_ => bark_fuzz::oracle_unreachable!(),
	}
}

fn test_public_nonce(data: &[u8]) {
	let result: Result<PublicNonce, ProtocolDecodingError> =
		PublicNonce::deserialize(&mut data.as_ref());

	if let Ok(nonce) = result {
		let serialized = nonce.serialize();
		bark_fuzz::oracle_canonical(data, &serialized);

		let nonce2: PublicNonce = PublicNonce::deserialize(&mut serialized.as_slice())
			.oracle("re-serialization should succeed");

		let serialized2 = nonce2.serialize();
		bark_fuzz::oracle_assert_eq!(
			serialized, serialized2,
			"serialization should be deterministic"
		);
	}
}

fn test_partial_signature(data: &[u8]) {
	let result: Result<PartialSignature, ProtocolDecodingError> =
		PartialSignature::deserialize(&mut data.as_ref());

	if let Ok(sig) = result {
		let serialized = sig.serialize();
		bark_fuzz::oracle_canonical(data, &serialized);

		let sig2: PartialSignature = PartialSignature::deserialize(&mut serialized.as_slice())
			.oracle("re-serialization should succeed");

		let serialized2 = sig2.serialize();
		bark_fuzz::oracle_assert_eq!(
			serialized, serialized2,
			"serialization should be deterministic"
		);
	}
}
