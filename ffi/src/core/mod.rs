pub mod notification;
#[cfg(feature = "nwc")]
pub mod nwc;
pub mod onchain;
pub mod wallet;

use anyhow::{bail, Context};

use crate::error::Error;

/// Require every input of `psbt` to carry a final scriptSig or witness.
///
/// `Psbt::extract_tx` fills a missing one with an empty value, so an
/// unfinalized PSBT still yields a transaction, one the network rejects.
pub(crate) fn ensure_psbt_finalized(psbt: &bitcoin::Psbt) -> anyhow::Result<()> {
	for (idx, input) in psbt.inputs.iter().enumerate() {
		if input.final_script_sig.is_none() && input.final_script_witness.is_none() {
			bail!("PSBT is not finalized: input {} has no final scriptSig or witness", idx);
		}
	}
	Ok(())
}

/// `v` as a `u64` when it is a whole number from 0 to 2^53 - 1, the largest
/// integer an f64, and so a JS number, holds exactly. `as u64` would instead
/// turn NaN and negatives into 0 and infinities into `u64::MAX`, and drop a
/// fraction.
#[cfg(any(feature = "wasm-web", test))]
pub(crate) fn exact_u64(v: f64) -> Option<u64> {
	const MAX_SAFE_INTEGER: f64 = 9_007_199_254_740_991.0;
	if v.is_finite() && v >= 0.0 && v.fract() == 0.0 && v <= MAX_SAFE_INTEGER {
		Some(v as u64)
	} else {
		None
	}
}

/// Parse a Bitcoin address and require it to belong to `network`.
///
/// `assume_checked` would discard the network, and `script_pubkey` derives
/// from the payload alone, so a wrong-network address still builds a valid
/// output on the wallet's real network, paying a key nobody meant to use there.
pub(crate) fn parse_address(
	address: &str,
	network: bitcoin::Network,
) -> Result<bitcoin::Address, Error> {
	let parsed = address
		.trim()
		.parse::<bitcoin::Address<bitcoin::address::NetworkUnchecked>>()
		.context("invalid bitcoin address")?;

	parsed
		.require_network(network)
		.with_context(|| format!("bitcoin address is not valid on {}", network))
		.map_err(Error::from)
}

#[cfg(test)]
mod tests {
	use super::*;
	use bitcoin::Network;

	/// Mainnet vs the testnet family is the split a user actually hits.
	const MAINNET_P2WPKH: &str = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
	const REGTEST_P2WPKH: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";

	#[test]
	fn accepts_an_address_for_the_wallets_network() {
		let addr = parse_address(MAINNET_P2WPKH, Network::Bitcoin).unwrap();
		assert_eq!(addr.to_string(), MAINNET_P2WPKH);
	}

	#[test]
	fn surrounding_whitespace_is_tolerated() {
		let addr = parse_address(&format!("  {}\n", MAINNET_P2WPKH), Network::Bitcoin).unwrap();
		assert_eq!(addr.to_string(), MAINNET_P2WPKH);
	}

	#[test]
	fn refuses_an_address_from_another_network() {
		let err = parse_address(REGTEST_P2WPKH, Network::Bitcoin)
			.expect_err("a regtest address must not be accepted by a mainnet wallet");
		assert!(err.message().contains("not valid on"), "{}", err.message());

		let err = parse_address(MAINNET_P2WPKH, Network::Regtest)
			.expect_err("a mainnet address must not be accepted by a regtest wallet");
		assert!(err.message().contains("not valid on"), "{}", err.message());
	}

	/// The old path turned a regtest address into a spendable mainnet script.
	#[test]
	fn a_wrong_network_address_no_longer_yields_a_spendable_script() {
		let leaked = REGTEST_P2WPKH
			.parse::<bitcoin::Address<bitcoin::address::NetworkUnchecked>>()
			.unwrap()
			.assume_checked()
			.script_pubkey();
		assert!(leaked.is_p2wpkh(), "old path produced a spendable script");
		assert!(parse_address(REGTEST_P2WPKH, Network::Bitcoin).is_err());
	}

	#[test]
	fn refuses_a_malformed_address() {
		let err = parse_address("not-an-address", Network::Bitcoin)
			.expect_err("a malformed address should be refused");
		assert!(err.message().contains("invalid bitcoin address"), "{}", err.message());
	}

	#[test]
	fn exact_u64_takes_only_whole_numbers_a_js_number_holds_exactly() {
		assert_eq!(exact_u64(0.0), Some(0));
		assert_eq!(exact_u64(1_000.0), Some(1_000));
		assert_eq!(exact_u64(9_007_199_254_740_991.0), Some(9_007_199_254_740_991));
		for v in [1000.9, 1.9, -1.0, f64::NAN, f64::INFINITY, 9_007_199_254_740_992.0, u64::MAX as f64] {
			assert_eq!(exact_u64(v), None, "{v}");
		}
	}

	fn psbt_with_inputs(n: usize) -> bitcoin::Psbt {
		use bitcoin::hashes::Hash;
		use bitcoin::{absolute::LockTime, transaction::Version, OutPoint, Transaction, TxIn};
		let tx = Transaction {
			version: Version::TWO,
			lock_time: LockTime::ZERO,
			input: (0..n as u32)
				.map(|vout| TxIn {
					previous_output: OutPoint::new(bitcoin::Txid::all_zeros(), vout),
					..Default::default()
				})
				.collect(),
			output: vec![],
		};
		bitcoin::Psbt::from_unsigned_tx(tx).unwrap()
	}

	#[test]
	fn an_unsigned_psbt_is_not_finalized() {
		let err = ensure_psbt_finalized(&psbt_with_inputs(1)).unwrap_err();
		assert!(err.to_string().contains("input 0"), "{}", err);
	}

	#[test]
	fn every_input_must_be_finalized() {
		let mut psbt = psbt_with_inputs(2);
		psbt.inputs[0].final_script_witness = Some(bitcoin::Witness::from_slice(&[[1u8; 64]]));
		let err = ensure_psbt_finalized(&psbt).unwrap_err();
		assert!(err.to_string().contains("input 1"), "{}", err);

		psbt.inputs[1].final_script_sig = Some(bitcoin::ScriptBuf::new());
		ensure_psbt_finalized(&psbt).unwrap();
	}
}
