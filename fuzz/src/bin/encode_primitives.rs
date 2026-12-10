//! Fuzz the encoding primitives of `ark::encode` with values that the input
//! builds, not with raw bytes: compact sizes, the optional hash and public
//! key, `Cow`, the script-size bound of `TxOut` and the vector-size bound.
//!
//! The decode targets reach these primitives only with the lengths and fields
//! of their corpora, and a round-trip oracle cannot see a decoder that rejects
//! a valid value: the target skips each input that does not decode. Here each
//! value is valid by construction, or just past a bound. Oracles:
//! - a valid value decodes to the same value and encodes to the same bytes,
//! - a compact size uses its minimal form, and each longer form is rejected,
//! - a value past a bound is rejected.
//!
//! `data[0]` selects the primitive; the rest are its parameters.

use std::borrow::Cow;
use std::fmt::Debug;
use std::sync::LazyLock;

use honggfuzz::fuzz;

use ark::encode::{
	OversizedVectorError, ProtocolEncoding, ReadExt, WriteExt, MAX_SCRIPT_PUBKEY_SIZE, MAX_VEC_SIZE,
};
use bark_fuzz::harness::OracleResultExt;
use bark_fuzz::{oracle_assert, oracle_assert_eq, oracle_unreachable};
use bitcoin::hashes::{sha256, Hash};
use bitcoin::secp256k1::{All, Keypair, PublicKey, Secp256k1};
use bitcoin::{Amount, ScriptBuf, TxOut};

static SECP: LazyLock<Secp256k1<All>> = LazyLock::new(Secp256k1::new);

fn main() {
	LazyLock::force(&SECP);
	loop {
		fuzz!(|data| {
			bark_fuzz::harness::guard("encode_primitives", data, do_test);
		});
	}
}

fn do_test(data: &[u8]) {
	let Some((&kind, rest)) = data.split_first() else {
		return;
	};
	match kind % 6 {
		0 => compact_size(rest),
		1 => optional_hash(rest),
		2 => optional_pubkey(rest),
		3 => cow(rest),
		4 => txout(rest),
		5 => vector_size(rest),
		_ => oracle_unreachable!(),
	}
}

/// Little-endian u64 from the first 8 bytes of `data`, padded with zeros.
fn le_u64(data: &[u8]) -> u64 {
	let mut buf = [0u8; 8];
	let n = data.len().min(8);
	buf[..n].copy_from_slice(&data[..n]);
	u64::from_le_bytes(buf)
}

/// The first 32 bytes of `data`, padded with `pad`.
fn bytes32(data: &[u8], pad: u8) -> [u8; 32] {
	let mut buf = [pad; 32];
	let n = data.len().min(32);
	buf[..n].copy_from_slice(&data[..n]);
	buf
}

/// `bytes`, the encoding of `value`, must decode to `value` and encode to
/// `bytes` again.
fn must_roundtrip<T: ProtocolEncoding + PartialEq + Debug>(value: &T, bytes: &[u8]) {
	let decoded = T::deserialize(bytes).oracle("a valid value must decode");
	oracle_assert_eq!(&decoded, value, "the decoded value must equal the original");
	oracle_assert_eq!(decoded.serialize(), bytes, "the decoded value must encode to the same bytes");
}

fn compact_size(data: &[u8]) {
	let value = le_u64(data);
	let minimal_len = match value {
		0..=0xFC => 1,
		0xFD..=0xFFFF => 3,
		0x1_0000..=0xFFFF_FFFF => 5,
		_ => 9,
	};

	let mut bytes = Vec::new();
	let written = bytes.emit_compact_size(value).oracle("a write to a Vec cannot fail");
	oracle_assert_eq!(written, bytes.len(), "emit_compact_size must return the written length");
	oracle_assert_eq!(bytes.len(), minimal_len, "a compact size must use its minimal form");

	let mut reader = bytes.as_slice();
	let decoded = reader.read_compact_size().oracle("a minimal compact size must decode");
	oracle_assert_eq!(decoded, value, "a compact size must decode to its value");
	oracle_assert!(reader.is_empty(), "a compact size must use all of its bytes");

	// Each longer form of the same value is not minimal and must be rejected.
	for len in [3, 5, 9] {
		if len <= minimal_len {
			continue;
		}
		// A longer form exists only for a value that fits the shorter field.
		let longer: Vec<u8> = match len {
			3 => [&[0xFD][..], &(value as u16).to_le_bytes()[..]].concat(),
			5 => [&[0xFE][..], &(value as u32).to_le_bytes()[..]].concat(),
			_ => [&[0xFF][..], &value.to_le_bytes()[..]].concat(),
		};
		oracle_assert!(longer.as_slice().read_compact_size().is_err(),
			"the {len}-byte form of {value} is not minimal and must be rejected");
	}
}

fn optional_hash(data: &[u8]) {
	let Some((&flag, rest)) = data.split_first() else {
		return;
	};
	let value = (flag & 1 == 1).then(|| sha256::Hash::from_byte_array(bytes32(rest, 0)));
	must_roundtrip(&value, &value.serialize());

	// Only the prefix bytes 0 (none) and 1 (some) are valid.
	if flag > 1 {
		let bad = [&[flag][..], &[0u8; 32][..]].concat();
		oracle_assert!(Option::<sha256::Hash>::deserialize(&bad).is_err(),
			"the prefix byte {flag} must be rejected");
	}
}

fn optional_pubkey(data: &[u8]) {
	let Some((&flag, rest)) = data.split_first() else {
		return;
	};
	let value = if flag & 1 == 1 {
		let Ok(key) = Keypair::from_seckey_slice(&*SECP, &bytes32(rest, 1)) else {
			return;
		};
		Some(key.public_key())
	} else {
		None
	};
	must_roundtrip::<Option<PublicKey>>(&value, &value.serialize());
}

fn cow(data: &[u8]) {
	let hash = sha256::Hash::hash(data);
	oracle_assert_eq!(Cow::Borrowed(&hash).serialize(), hash.serialize(),
		"a borrowed value must encode like the value");
	must_roundtrip::<Cow<sha256::Hash>>(&Cow::Owned(hash), &hash.serialize());
}

fn txout(data: &[u8]) {
	if data.len() < 9 {
		return;
	}
	let value = Amount::from_sat(le_u64(&data[..8]));
	// Script lengths from 0 to twice the bound, so both sides of it.
	let len = data[8] as usize % (2 * MAX_SCRIPT_PUBKEY_SIZE + 1);
	let txout = TxOut { value, script_pubkey: ScriptBuf::from_bytes(vec![0x51; len]) };
	let bytes = txout.serialize();
	if len <= MAX_SCRIPT_PUBKEY_SIZE {
		must_roundtrip(&txout, &bytes);
	} else {
		oracle_assert!(TxOut::deserialize(&bytes).is_err(),
			"a script of {len} bytes is over the bound and must be rejected");
	}
}

fn vector_size(data: &[u8]) {
	let Some((&flag, rest)) = data.split_first() else {
		return;
	};
	let requested = le_u64(rest) as usize;
	let (accepted, limit) = if flag & 1 == 1 {
		(OversizedVectorError::check::<[u8; 32]>(requested).is_ok(), MAX_VEC_SIZE / 32)
	} else {
		(OversizedVectorError::check::<u8>(requested).is_ok(), MAX_VEC_SIZE)
	};
	oracle_assert_eq!(accepted, requested <= limit,
		"a vector of {requested} items must be accepted only up to the limit of {limit}");
}
