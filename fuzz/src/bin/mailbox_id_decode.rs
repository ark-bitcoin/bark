use honggfuzz::fuzz;

use bark_fuzz::harness::OracleResultExt;

use ark::encode::{ProtocolDecodingError, ProtocolEncoding};
use ark::mailbox::{BlindedMailboxIdentifier, MailboxIdentifier};

fn main() {
	loop {
		fuzz!(|data| {
			bark_fuzz::harness::guard("mailbox_id_decode", data, do_test);
		});
	}
}

fn do_test(data: &[u8]) {
	// Test MailboxIdentifier
	{
		let result: Result<MailboxIdentifier, ProtocolDecodingError> =
			MailboxIdentifier::deserialize(&mut data.as_ref());

		if let Ok(id) = result {
			// This must not panic — the decode validated the curve point
			let _pk = id.as_pubkey();

			let serialized = id.serialize();
			bark_fuzz::oracle_canonical(data, &serialized);

			let id2 = MailboxIdentifier::deserialize(&mut serialized.as_slice())
				.oracle("re-serialization should succeed");

			let serialized2 = id2.serialize();
			bark_fuzz::oracle_assert_eq!(serialized, serialized2, "serialization should be deterministic");
		}
	}

	// Test BlindedMailboxIdentifier
	{
		let result: Result<BlindedMailboxIdentifier, ProtocolDecodingError> =
			BlindedMailboxIdentifier::deserialize(&mut data.as_ref());

		if let Ok(id) = result {
			// This must not panic — the decode validated the curve point
			let _pk = id.as_pubkey();

			let serialized = id.serialize();
			bark_fuzz::oracle_canonical(data, &serialized);

			let id2 = BlindedMailboxIdentifier::deserialize(&mut serialized.as_slice())
				.oracle("re-serialization should succeed");

			let serialized2 = id2.serialize();
			bark_fuzz::oracle_assert_eq!(serialized, serialized2, "serialization should be deterministic");
		}
	}
}
