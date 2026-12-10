//! Fuzz `MailboxAuthorization::verify()`, which captaind runs on every mailbox
//! read; a `verify()` that accepts a mutated authorization breaks mailbox
//! access control.
//!
//! Fixture-plus-mutator: splice fuzzer bytes
//! into a valid baseline, re-decode, and verify. The baseline is embedded as a
//! hex constant (from `examples/gen_sig_baselines.rs`) rather than signed at
//! runtime, so a saved crash reproduces.
//!
//! Oracle: any mutated auth that still verifies must re-serialize to the
//! baseline. The one exception is the negated (opposite-parity) mailbox key,
//! which verifies under BIP340's x-only check but is not a valid bark identity;
//! it is skipped in `do_test`.

use std::sync::LazyLock;

use honggfuzz::fuzz;

use ark::encode::ProtocolEncoding;
use ark::mailbox::MailboxAuthorization;
use bitcoin::secp256k1::{PublicKey, Secp256k1};

/// Valid authorization from `examples/gen_sig_baselines.rs` (far-future expiry;
/// `verify()` is pure so no clock dependency).
const BASELINE_HEX: &str =
	"03178e228dd91b8b54f0df1c6314c0a25647f3b05f0fdb8484c736854e2ee3773d005786f40000000057b78384e61a96f65ca0910020e5777b82f311909dc048c3a832ddf05b721231ed88e0d50ab996d6bf1243cca45c4e0bdef380612d82cfb361c93b032a4a3db5";

struct Fixture {
	bytes: Vec<u8>,
	/// Negation of the fixture's mailbox key (same x, opposite parity): the one
	/// non-canonical encoding that still verifies but bark never uses.
	neg_pubkey: PublicKey,
}

static FIXTURE: LazyLock<Fixture> = LazyLock::new(|| {
	let bytes = unhex(BASELINE_HEX);
	let auth = MailboxAuthorization::deserialize(&mut bytes.as_slice())
		.expect("embedded baseline must decode");
	assert!(auth.verify(), "embedded baseline authorization must verify");

	let secp = Secp256k1::new();
	let neg_pubkey = auth.mailbox().as_pubkey().negate(&secp);

	Fixture { bytes, neg_pubkey }
});

fn main() {
	LazyLock::force(&FIXTURE);
	loop {
		fuzz!(|data| {
			bark_fuzz::harness::guard("mailbox_auth_sig_check", data, do_test);
		});
	}
}

fn do_test(data: &[u8]) {
	if data.len() < 2 {
		return;
	}

	let original = &FIXTURE.bytes;
	let mut mutated = original.clone();

	let offset = (data[0] as usize) % mutated.len().max(1);
	let want_len = data[1] as usize;
	let available = data.len() - 2;
	let len = want_len.min(available).min(mutated.len() - offset);
	if len == 0 {
		return;
	}
	mutated[offset..offset + len].copy_from_slice(&data[2..2 + len]);

	let Ok(auth) = MailboxAuthorization::deserialize(&mut mutated.as_slice()) else {
		return;
	};

	if auth.verify() {
		// Skip the negated-key case (verifies under BIP340 but not a bark identity)
		// only when the parity byte is the only change.
		if auth.mailbox().as_pubkey() == FIXTURE.neg_pubkey && mutated[1..] == original[1..] {
			return;
		}
		// Any other verifying auth must be byte-identical to the fixture.
		bark_fuzz::oracle_assert_eq!(
			auth.serialize(), *original,
			"verify() accepted a mutated auth with different serialized form",
		);
	}
}

/// Decode a compile-time hex constant. Panics on malformed input, which can
/// only happen if the embedded constant above is edited by hand incorrectly.
fn unhex(s: &str) -> Vec<u8> {
	assert!(s.len() % 2 == 0, "hex constant must have even length");
	(0..s.len())
		.step_by(2)
		.map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("valid hex constant"))
		.collect()
}

#[cfg(test)]
mod tests {
	use super::*;

	/// The embedded baseline is an authorization signed with a fixed key. If its
	/// encoding or its signed message drifts, it stops verifying and the
	/// fixture's `assert!` fires on the first iteration, so the target files a
	/// crash every run instead of fuzzing. Force the fixture here so
	/// `cargo test` catches that before a fuzz run does.
	#[test]
	fn embedded_baselines_still_verify() {
		LazyLock::force(&FIXTURE);
	}

	/// Drive the verify oracle across the overwrite offset and payload space. A
	/// mutated signature that verifies but does not match its baseline breaks
	/// the oracle and panics here.
	#[test]
	fn verify_oracle_holds() {
		LazyLock::force(&FIXTURE);
		for sel in 0u8..8 {
			for seed in 0u8..32 {
				let mut input = vec![sel];
				for k in 0..48u8 {
					input.push(seed.wrapping_add(k).wrapping_mul(7));
				}
				do_test(&input);
			}
		}
	}
}
