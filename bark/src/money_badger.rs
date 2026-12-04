//! South African merchant QRs bridged to lightning by Money Badger.
//!
//! Money Badger does not issue QR codes. South African merchants show the QR
//! code of their existing payment provider (Pick n Pay, Zapper, SnapScan,
//! Scan to Pay and others). Money Badger bridges such a QR to lightning: the
//! QR content, percent-encoded, becomes the user part of a lightning address
//! at Money Badger's domain. Resolving that address through the regular
//! LNURL-pay flow (LUD-16 and LUD-06) then yields a BOLT11 invoice for the
//! rand amount the QR carries, and Money Badger settles rand with the
//! merchant. The wallet only needs to recognize the QR formats; everything
//! downstream is the regular lightning payment flow.
//!
//! The pattern table mirrors Blink's reference implementation
//! (`blinkbitcoin/blink-client`, `src/parsing/merchants/money-badger-merchants.ts`),
//! re-implemented here because that repository carries no license.

use bitcoin::Network;
use bitcoin::bech32::{self, Bech32, Hrp};
use lnurllib::lnurl::LnUrl;

/// `LnUrl` encodes itself as bech32 with this HRP.
const LNURL_HRP: Hrp = Hrp::parse_unchecked("lnurl");

/// The LNURL-pay domain that resolves merchant QRs, per network. Money Badger
/// serves mainnet on `cryptoqr.net` and test networks on its staging host.
fn lnurlp_domain(network: Network) -> Option<&'static str> {
	match network {
		Network::Bitcoin => Some("cryptoqr.net"),
		Network::Signet | Network::Regtest => Some("staging.cryptoqr.net"),
		_ => None,
	}
}

/// A merchant QR format known to Money Badger.
struct Merchant {
	/// The merchant or payment provider name, shown to the user.
	title: &'static str,
	/// Extracts the Money Badger identifier from the QR content, if the
	/// content matches this format. Most formats use the whole content;
	/// some use only the matched reference code.
	identifier: fn(&str) -> Option<&str>,
}

/// Returns the whole content when it contains `needle`,
/// ASCII-case-insensitively. Blink matches these formats with a
/// case-insensitive `.*needle.*` regex.
fn contains<'a>(content: &'a str, needle: &str) -> Option<&'a str> {
	debug_assert!(needle.bytes().all(|b| b.is_ascii_lowercase() || !b.is_ascii_alphabetic()));
	if content.to_ascii_lowercase().contains(needle) {
		Some(content)
	} else {
		None
	}
}

/// Blink: `.*(zapper\.com|\d+\.zap\.pe).*` — a Zapper URL, or a host of the
/// shape `<digits>.zap.pe`.
fn zapper(content: &str) -> Option<&str> {
	if contains(content, "zapper.com").is_some() {
		return Some(content);
	}
	let lower = content.to_ascii_lowercase();
	let mut from = 0;
	while let Some(pos) = lower[from..].find(".zap.pe") {
		// One or more digits must come right before the host.
		if content[..from + pos].bytes().next_back().is_some_and(|b| b.is_ascii_digit()) {
			return Some(content);
		}
		from += pos + 1;
	}
	None
}

/// Blink: `SK-\d{1,}-\d{23}` — a Standard Bank Scan to Pay reference.
fn scantopay_reference(content: &str) -> Option<&str> {
	let lower = content.to_ascii_lowercase();
	let mut from = 0;
	while let Some(pos) = lower[from..].find("sk-") {
		let start = from + pos;
		let rest = &content[start + 3..];
		let digits1 = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
		let after = &rest[digits1..];
		if digits1 >= 1 && after.starts_with('-') {
			let digits2 = after[1..].bytes().take_while(|b| b.is_ascii_digit()).count();
			if digits2 >= 23 {
				return Some(&content[start..start + 3 + digits1 + 1 + 23]);
			}
		}
		from = start + 1;
	}
	None
}

/// Blink: `CRSTPC-\d+-\d+-\d+-\d+-\d+` — a Servest parking reference.
fn servest_parking(content: &str) -> Option<&str> {
	let lower = content.to_ascii_lowercase();
	let mut from = 0;
	while let Some(pos) = lower[from..].find("crstpc-") {
		let start = from + pos;
		let mut rest = &content[start + 7..];
		let mut end = start + 7;
		let mut matched = true;
		for group in 0..5 {
			let digits = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
			if digits == 0 {
				matched = false;
				break;
			}
			end += digits;
			rest = &rest[digits..];
			if group < 4 {
				if !rest.starts_with('-') {
					matched = false;
					break;
				}
				end += 1;
				rest = &rest[1..];
			}
		}
		if matched {
			return Some(&content[start..end]);
		}
		from = start + 1;
	}
	None
}

/// Blink: `.{2}/.{4}/.{20}` — a generic Pay@ bill payment code: two
/// characters, a slash, four characters, a slash, twenty characters.
fn payat_generic(content: &str) -> Option<&str> {
	/// Regex `.` excludes line terminators.
	fn dot(c: char) -> bool {
		!matches!(c, '\n' | '\r' | '\u{2028}' | '\u{2029}')
	}

	let chars: Vec<(usize, char)> = content.char_indices().collect();
	let n = chars.len();
	for w in 0..n {
		// The shape takes 28 characters: 2 + 1 + 4 + 1 + 20.
		if w + 28 > n {
			break;
		}
		let c = |k: usize| chars[w + k].1;
		if dot(c(0)) && dot(c(1)) && c(2) == '/'
			&& (3..7).all(|k| dot(c(k))) && c(7) == '/'
			&& (8..28).all(|k| dot(c(k)))
		{
			let end = if w + 28 == n { content.len() } else { chars[w + 28].0 };
			return Some(&content[chars[w].0..end]);
		}
	}
	None
}

/// Blink: `^\d{10}$` — a Scan to Pay code of exactly ten digits.
fn scantopay_ten_digits(content: &str) -> Option<&str> {
	if content.len() == 10 && content.bytes().all(|b| b.is_ascii_digit()) {
		Some(content)
	} else {
		None
	}
}

/// The known merchant QR formats, in Blink's order. The first match wins.
const MERCHANTS: &[Merchant] = &[
	Merchant { title: "Pick n Pay", identifier: |c| contains(c, "za.co.electrum.picknpay") },
	Merchant { title: "Ecentric", identifier: |c| contains(c, "za.co.ecentric") },
	Merchant { title: "Yoyo", identifier: |c| contains(c, "wigroup.co").or_else(|| contains(c, "yoyogroup.co")) },
	Merchant { title: "Zapper", identifier: zapper },
	Merchant { title: "Pay@", identifier: |c| contains(c, "payat.io") },
	Merchant { title: "Paynow Netcash", identifier: |c| contains(c, "paynow.netcash.co.za") },
	Merchant { title: "Paynow Sagepay", identifier: |c| contains(c, "paynow.sagepay.co.za") },
	Merchant { title: "Scan to Pay", identifier: scantopay_reference },
	Merchant { title: "Transaction Junction", identifier: |c| contains(c, "transactionjunction.co.za") },
	Merchant { title: "Servest Parking", identifier: servest_parking },
	Merchant { title: "Pay@", identifier: payat_generic },
	Merchant { title: "Scan to Pay", identifier: |c| contains(c, "scantopay.io") },
	Merchant { title: "Scan to Pay", identifier: scantopay_ten_digits },
	Merchant { title: "SnapScan", identifier: |c| contains(c, "snapscan") },
];

/// Percent-encodes every byte outside the RFC 3986 unreserved set, like
/// Blink's `strictUriEncode`. The QR content is untrusted input that becomes
/// one URL path segment, so even `/`, `?` and `%` itself are encoded.
fn strict_uri_encode(s: &str) -> String {
	let mut out = String::with_capacity(s.len());
	for &b in s.as_bytes() {
		match b {
			b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
				out.push(b as char)
			},
			_ => out.push_str(&format!("%{:02X}", b)),
		}
	}
	out
}

/// Recognizes a Money Badger merchant QR and builds the LNURL-pay link that
/// resolves it.
///
/// Returns the link and the merchant or payment provider name. Returns
/// `None` when the content matches no known format, when the network has no
/// Money Badger endpoint, or when the link is too long to encode as bech32.
pub(crate) fn lnurl_for_merchant_qr(
	network: Network,
	qr_content: &str,
) -> Option<(LnUrl, &'static str)> {
	let domain = lnurlp_domain(network)?;
	let content = qr_content.trim();
	let (title, identifier) = MERCHANTS.iter()
		.find_map(|m| (m.identifier)(content).map(|id| (m.title, id)))?;

	let url = format!("https://{}/.well-known/lnurlp/{}", domain, strict_uri_encode(identifier));

	// `LnUrl` encodes itself as bech32 when displayed or serialized. Guard
	// against a QR too long for that, like `lnurlp_scheme_to_lnurl` does.
	bech32::encode::<Bech32>(LNURL_HRP, url.as_bytes()).ok()?;

	Some((LnUrl::from_url(url), title))
}

#[cfg(test)]
mod test {
	use super::*;

	fn url(network: Network, qr_content: &str) -> Option<String> {
		lnurl_for_merchant_qr(network, qr_content).map(|(lnurl, _)| lnurl.url)
	}

	fn mainnet_url(qr_content: &str) -> Option<String> {
		url(Network::Bitcoin, qr_content)
	}


	#[test]
	fn picknpay_emv_qr() {
		let emv = "00020126260008za.co.mp0110248723666427530023za.co.electrum.picknpay0122ydgKJviKSomaVw0297RaZw5303710540571.406304CE9C";
		assert_eq!(mainnet_url(emv).as_deref(), Some(
			"https://cryptoqr.net/.well-known/lnurlp/00020126260008za.co.mp0110248723666427530023za.co.electrum.picknpay0122ydgKJviKSomaVw0297RaZw5303710540571.406304CE9C",
		));

		// The match is case-insensitive; the identifier keeps its case.
		let upper = "00020129530023ZA.CO.ELECTRUM.PICKNPAY0122RD2HAK3KTI53EC/CONFIRM520458125303710540115802ZA5916CRYPTOQRTESTSCAN6002CT63049BE2";
		assert_eq!(mainnet_url(upper).as_deref(), Some(
			"https://cryptoqr.net/.well-known/lnurlp/00020129530023ZA.CO.ELECTRUM.PICKNPAY0122RD2HAK3KTI53EC%2FCONFIRM520458125303710540115802ZA5916CRYPTOQRTESTSCAN6002CT63049BE2",
		));

		// Signet and regtest use the staging endpoint.
		let emv = "00020129530023za.co.electrum.picknpay0122a/r4RBWjSNGflZtjFg4VJQ530371054041.2363044A53";
		let expected = "https://staging.cryptoqr.net/.well-known/lnurlp/00020129530023za.co.electrum.picknpay0122a%2Fr4RBWjSNGflZtjFg4VJQ530371054041.2363044A53";
		assert_eq!(url(Network::Signet, emv).as_deref(), Some(expected));
		assert_eq!(url(Network::Regtest, emv).as_deref(), Some(expected));

		// Other networks have no Money Badger endpoint.
		assert_eq!(url(Network::Testnet, emv), None);
	}

	#[test]
	fn merchant_urls() {
		// The whole QR content becomes the identifier, percent-encoded.
		assert_eq!(mainnet_url("https://za.wigroup.co/bill/415267598").as_deref(), Some(
			"https://cryptoqr.net/.well-known/lnurlp/https%3A%2F%2Fza.wigroup.co%2Fbill%2F415267598",
		));
		assert_eq!(mainnet_url("http://pay.zapper.com?t=6&i=40895:49955:7[34|0.00|3:10[39|ZAR,38|DillonDev").as_deref(), Some(
			"https://cryptoqr.net/.well-known/lnurlp/http%3A%2F%2Fpay.zapper.com%3Ft%3D6%26i%3D40895%3A49955%3A7%5B34%7C0.00%7C3%3A10%5B39%7CZAR%2C38%7CDillonDev",
		));
		assert_eq!(mainnet_url("http://2.zap.pe?t=6&i=40895:49955:7[34|0.00|3:10[39|ZAR,38|DillonDev").as_deref(), Some(
			"https://cryptoqr.net/.well-known/lnurlp/http%3A%2F%2F2.zap.pe%3Ft%3D6%26i%3D40895%3A49955%3A7%5B34%7C0.00%7C3%3A10%5B39%7CZAR%2C38%7CDillonDev",
		));
		assert_eq!(mainnet_url("https://portal.payat.io/transactions/view?id=12345").as_deref(), Some(
			"https://cryptoqr.net/.well-known/lnurlp/https%3A%2F%2Fportal.payat.io%2Ftransactions%2Fview%3Fid%3D12345",
		));
		assert_eq!(mainnet_url("https://paynow.netcash.co.za/qr/ABCDEF123456").as_deref(), Some(
			"https://cryptoqr.net/.well-known/lnurlp/https%3A%2F%2Fpaynow.netcash.co.za%2Fqr%2FABCDEF123456",
		));
		assert_eq!(mainnet_url("https://paynow.sagepay.co.za/pay/XYZ789").as_deref(), Some(
			"https://cryptoqr.net/.well-known/lnurlp/https%3A%2F%2Fpaynow.sagepay.co.za%2Fpay%2FXYZ789",
		));
		assert_eq!(mainnet_url("https://www.transactionjunction.co.za/tj/8787").as_deref(), Some(
			"https://cryptoqr.net/.well-known/lnurlp/https%3A%2F%2Fwww.transactionjunction.co.za%2Ftj%2F8787",
		));
		assert_eq!(mainnet_url("https://scantopay.io/qr/0123456789").as_deref(), Some(
			"https://cryptoqr.net/.well-known/lnurlp/https%3A%2F%2Fscantopay.io%2Fqr%2F0123456789",
		));
		assert_eq!(mainnet_url("https://pos.snapscan.io/qr/merchant1").as_deref(), Some(
			"https://cryptoqr.net/.well-known/lnurlp/https%3A%2F%2Fpos.snapscan.io%2Fqr%2Fmerchant1",
		));
	}

	#[test]
	fn reference_codes() {
		// Standard Bank Scan to Pay, Servest parking and generic Pay@ use
		// only the matched code as the identifier.
		assert_eq!(mainnet_url("SK-123-12345678901234567890123").as_deref(), Some(
			"https://cryptoqr.net/.well-known/lnurlp/SK-123-12345678901234567890123",
		));
		assert_eq!(mainnet_url("sk-1-12345678901234567890123").as_deref(), Some(
			"https://cryptoqr.net/.well-known/lnurlp/sk-1-12345678901234567890123",
		));
		assert_eq!(mainnet_url("CRSTPC-1-22-333-4444-55555").as_deref(), Some(
			"https://cryptoqr.net/.well-known/lnurlp/CRSTPC-1-22-333-4444-55555",
		));
		assert_eq!(mainnet_url("ab/abcd/abcdefghijklmnopqrst").as_deref(), Some(
			"https://cryptoqr.net/.well-known/lnurlp/ab%2Fabcd%2Fabcdefghijklmnopqrst",
		));
		// A Scan to Pay code is exactly ten digits.
		assert_eq!(mainnet_url("9876543210").as_deref(), Some(
			"https://cryptoqr.net/.well-known/lnurlp/9876543210",
		));

		// The code is found inside surrounding text.
		assert_eq!(mainnet_url("pay SK-123-12345678901234567890123 now").as_deref(), Some(
			"https://cryptoqr.net/.well-known/lnurlp/SK-123-12345678901234567890123",
		));

		// Near misses do not match.
		assert_eq!(mainnet_url("SK-123-123456789012345678901"), None); // 21 digits
		assert_eq!(mainnet_url("CRSTPC-1-22-333-4444"), None);
		assert_eq!(mainnet_url("ab/abcd/abcdefghijklmnopqrs"), None); // 19 after last slash
		assert_eq!(mainnet_url("987654321"), None); // nine digits
		assert_eq!(mainnet_url("98765432100"), None); // 11 digits
	}

	#[test]
	fn unicode_and_emoji_are_encoded() {
		let unicode = "00020129530023za.co.electrum.picknpay0122RD2HAK3KTI53EC/confirm★測試520458125303710540115802ZA5916cryptoqrtestscan6002CT63049BE2";
		assert_eq!(mainnet_url(unicode).as_deref(), Some(
			"https://cryptoqr.net/.well-known/lnurlp/00020129530023za.co.electrum.picknpay0122RD2HAK3KTI53EC%2Fconfirm%E2%98%85%E6%B8%AC%E8%A9%A6520458125303710540115802ZA5916cryptoqrtestscan6002CT63049BE2",
		));
	}

	#[test]
	fn zapper_special_characters() {
		let qr = r#"http://5.zap.pe?t=4&i=rAT%)=o\O'Bd2Cl!WXAE('"=7F>)aN!<>?YJ-3ad!l+gR:Ms_d6t(?`:Msuo(3!l"AoVg2Gq^paT]Z?Y"98E32`WZS1,L`f!!!'g('4I;"u.qo!!3-#/*^XK!!-%alYMQ:O@#?E!<<*"!!-5+"#;
		assert_eq!(mainnet_url(qr).as_deref(), Some(
			"https://cryptoqr.net/.well-known/lnurlp/http%3A%2F%2F5.zap.pe%3Ft%3D4%26i%3DrAT%25%29%3Do%5CO%27Bd2Cl%21WXAE%28%27%22%3D7F%3E%29aN%21%3C%3E%3FYJ-3ad%21l%2BgR%3AMs_d6t%28%3F%60%3AMsuo%283%21l%22AoVg2Gq%5EpaT%5DZ%3FY%2298E32%60WZS1%2CL%60f%21%21%21%27g%28%274I%3B%22u.qo%21%213-%23%2F%2A%5EXK%21%21-%25alYMQ%3AO%40%23%3FE%21%3C%3C%2A%22%21%21-5%2B",
		));
	}

	#[test]
	fn unrecognized_content() {
		assert_eq!(mainnet_url(""), None);
		assert_eq!(mainnet_url("not a payment request"), None);
		assert_eq!(mainnet_url("https://example.com/pay"), None);
		assert_eq!(mainnet_url("lntbs100u1p5j0x82sp5d0rwfh7tgrrlwsegy9rx3tzpt36cqwjqza5x4wvc"), None);
		// Whitespace around the content is ignored.
		assert_eq!(mainnet_url(" 9876543210 ").as_deref(), Some(
			"https://cryptoqr.net/.well-known/lnurlp/9876543210",
		));
	}

	#[test]
	fn too_long_for_bech32() {
		let long = format!("https://pos.snapscan.io/qr/{}", "a".repeat(2000));
		assert_eq!(mainnet_url(&long), None);
	}

	#[test]
	fn merchant_name_is_returned() {
		let (_, title) = lnurl_for_merchant_qr(Network::Bitcoin, "9876543210").unwrap();
		assert_eq!(title, "Scan to Pay");
		let (_, title) = lnurl_for_merchant_qr(
			Network::Bitcoin,
			"00020126260008za.co.mp0110248723666427530023za.co.electrum.picknpay0122ydgKJviKSomaVw0297RaZw5303710540571.406304CE9C",
		).unwrap();
		assert_eq!(title, "Pick n Pay");
	}
}
