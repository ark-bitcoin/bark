//! Fuzz the lightning invoice a client submits (anonymously reachable).
//! `ark::lightning::Invoice::from_str` dispatches to the BOLT11/BOLT12 parsers,
//! and the wrapper accessors (network / amount / payment hash / signature) then
//! run over the parsed invoice. The underlying BOLT parsers are LDK's
//! (`lightning-invoice` / `lightning`, fuzzed upstream) — this target exercises
//! Bark's wrapper dispatch and accessor logic on top of them. See
//! lib/src/lightning.rs.
//!
//! Two modes, routed by content (so the curated `ln…` seeds are used verbatim):
//! * **raw** — inputs that already look like an invoice (start with `ln`) are
//!   parsed as-is. Covers BOLT12 (no bech32 checksum) and the BOLT11
//!   checksum-rejection path.
//! * **checksum-repaired BOLT11** — a BOLT11's 6-char bech32 checksum is a wall
//!   a mutation-only fuzzer never clears, so every mutated seed is rejected
//!   before the tagged-field parser runs. Any other input is treated as an HRP
//!   selector plus a stream of 5-bit data groups, given a *valid* checksum, and
//!   handed to the parser — so mutations land inside the field parsing
//!   (timestamp, tagged fields, amount) instead of bouncing off the checksum.

use std::borrow::Cow;
use std::str::FromStr;

use honggfuzz::fuzz;

use ark::lightning::Invoice;

fn main() {
	loop {
		fuzz!(|data| {
			bark_fuzz::harness::guard("bolt_invoice_parse", data, do_test);
		});
	}
}

fn do_test(data: &[u8]) {
	if data.is_empty() {
		return;
	}

	// Real invoices (BOLT11 and BOLT12) all begin with "ln"; route those to the
	// parser verbatim (only on valid UTF-8, so the budget goes to the parser
	// rather than encoding rejection). Everything else is checksum-repaired.
	let looks_like_invoice = data.len() >= 2
		&& data[0].eq_ignore_ascii_case(&b'l')
		&& data[1].eq_ignore_ascii_case(&b'n');

	let invoice_str: Cow<str> = if looks_like_invoice {
		match std::str::from_utf8(data) {
			Ok(s) => Cow::Borrowed(s),
			Err(_) => return,
		}
	} else {
		match build_bolt11(data) {
			Some(s) => Cow::Owned(s),
			None => return,
		}
	};

	if let Ok(invoice) = Invoice::from_str(&invoice_str) {
		// None of the wrapper accessors may panic on a successfully parsed
		// invoice. `into_bolt11` consumes, so call it last.
		let _ = invoice.network();
		let _ = invoice.amount_msat();
		let _ = invoice.payment_hash();
		let _ = invoice.check_signature();
		let _ = invoice.into_bolt11();
	}
}

/// bech32 charset (BIP173). Index = 5-bit value.
const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

/// A spread of real BOLT11 human-readable parts: bare network prefixes plus a
/// few amount-bearing ones so the amount parser is exercised too.
const HRPS: &[&str] = &[
	"lnbc", "lntb", "lnbcrt", "lntbs",
	"lnbc2500u", "lnbc20m", "lnbc1p", "lntb1p5",
];

/// Assemble a syntactically valid, correctly-checksummed BOLT11 string from
/// fuzzer bytes: first byte picks the HRP, the rest become 5-bit data groups.
fn build_bolt11(input: &[u8]) -> Option<String> {
	if input.is_empty() {
		return None;
	}
	let hrp = HRPS[input[0] as usize % HRPS.len()];
	// Each remaining byte contributes one 5-bit data group (its low 5 bits).
	let data: Vec<u8> = input[1..].iter().map(|b| b & 0x1f).collect();
	if data.is_empty() {
		return None;
	}

	let mut s = String::with_capacity(hrp.len() + 1 + data.len() + 6);
	s.push_str(hrp);
	s.push('1');
	for &v in &data {
		s.push(CHARSET[v as usize] as char);
	}
	for &v in &bech32_checksum(hrp.as_bytes(), &data) {
		s.push(CHARSET[v as usize] as char);
	}
	Some(s)
}

/// The BIP173 checksum step-function.
fn bech32_polymod(values: &[u8]) -> u32 {
	const GEN: [u32; 5] = [0x3b6a_57b2, 0x2650_8e6d, 0x1ea1_19fa, 0x3d42_33dd, 0x2a14_62b3];
	let mut chk: u32 = 1;
	for &v in values {
		let top = (chk >> 25) as u8;
		chk = ((chk & 0x01ff_ffff) << 5) ^ (v as u32);
		for (i, g) in GEN.iter().enumerate() {
			if (top >> i) & 1 == 1 {
				chk ^= g;
			}
		}
	}
	chk
}

fn hrp_expand(hrp: &[u8]) -> Vec<u8> {
	let mut v = Vec::with_capacity(hrp.len() * 2 + 1);
	v.extend(hrp.iter().map(|c| c >> 5));
	v.push(0);
	v.extend(hrp.iter().map(|c| c & 0x1f));
	v
}

/// The six 5-bit checksum groups for `hrp` + `data` (bech32, checksum const 1).
fn bech32_checksum(hrp: &[u8], data: &[u8]) -> [u8; 6] {
	let mut values = hrp_expand(hrp);
	values.extend_from_slice(data);
	values.extend_from_slice(&[0; 6]);
	let pm = bech32_polymod(&values) ^ 1;
	let mut out = [0u8; 6];
	for (i, o) in out.iter_mut().enumerate() {
		*o = ((pm >> (5 * (5 - i))) & 0x1f) as u8;
	}
	out
}

#[cfg(test)]
mod tests {
	use super::*;

	/// A string is valid bech32 iff the polymod over hrp+data+checksum is 1.
	/// LDK's decoder makes the same check, so passing it means a
	/// constructed invoice clears the checksum and reaches the field parser.
	fn is_valid(hrp: &[u8], data: &[u8]) -> bool {
		let mut v = hrp_expand(hrp);
		v.extend_from_slice(data);
		v.extend_from_slice(&bech32_checksum(hrp, data));
		bech32_polymod(&v) == 1
	}

	#[test]
	fn checksum_self_consistent() {
		for hrp in HRPS {
			for len in [0usize, 1, 7, 35, 104, 200] {
				let data: Vec<u8> = (0..len).map(|i| (i as u8) & 0x1f).collect();
				assert!(is_valid(hrp.as_bytes(), &data), "hrp={hrp} len={len}");
			}
		}
	}

	#[test]
	fn built_string_is_well_formed() {
		let s = build_bolt11(&[0u8; 120]).expect("non-empty input builds");
		assert!(s.starts_with("lnbc"));
		assert!(s.contains('1'));
		assert!(s.is_ascii());
		// All chars after the separator must be in the bech32 charset.
		let sep = s.rfind('1').unwrap();
		assert!(s[sep + 1..].bytes().all(|b| CHARSET.contains(&b)));
	}
}
