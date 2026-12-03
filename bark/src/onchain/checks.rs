//! Checks on what an [OnchainWalletTrait](super::OnchainWalletTrait)
//! implementation hands back.
//!
//! The trait can be implemented outside bark, for example by an app across an
//! FFI boundary, so bark checks each transaction it gets back before signing a
//! board with it or broadcasting it next to an exit transaction.

use bitcoin::{Amount, Psbt, Script, ScriptBuf, Transaction};

use bitcoin_ext::TransactionExt;

use crate::onchain::CpfpError;

/// Check that `tx` pays every `(script, amount)` in `required`, counted as a
/// multiset. Extra outputs are allowed: change is legitimate.
pub(crate) fn check_pays(tx: &Transaction, required: &[(ScriptBuf, Amount)]) -> anyhow::Result<()> {
	let mut available = tx.output.iter().collect::<Vec<_>>();

	for (script, amount) in required {
		match available.iter().position(|o| &o.script_pubkey == script && o.value == *amount) {
			Some(i) => {
				available.swap_remove(i);
			},
			None => bail!(
				"wallet returned a transaction that does not pay {} sats to {}",
				amount.to_sat(), script.to_hex_string(),
			),
		}
	}

	Ok(())
}

/// Check that every output of `tx` pays `script`. The amount is the wallet's
/// to decide when draining, the recipient is not.
pub(crate) fn check_pays_only(tx: &Transaction, script: &Script) -> anyhow::Result<()> {
	if tx.output.is_empty() || tx.output.iter().any(|o| o.script_pubkey.as_script() != script) {
		bail!("wallet returned a transaction paying somewhere other than {}", script.to_hex_string());
	}
	Ok(())
}

/// Check that `signed` is `unsigned` with every input finalized.
///
/// Signing fills in witnesses and must not touch inputs or outputs. An
/// input left without a final scriptSig or witness would still extract into
/// a transaction, one the network rejects.
pub(crate) fn check_signed(unsigned: &Transaction, signed: &Psbt) -> anyhow::Result<()> {
	if signed.unsigned_tx != *unsigned {
		bail!("wallet signed a different transaction than it was given");
	}
	for (idx, input) in signed.inputs.iter().enumerate() {
		if input.final_script_sig.is_none() && input.final_script_witness.is_none() {
			bail!("PSBT is not finalized: input {} has no final scriptSig or witness", idx);
		}
	}
	Ok(())
}

/// Check that `child` spends the P2A fee anchor of `parent`. Other inputs,
/// which fund the child, are allowed.
pub(crate) fn check_spends_fee_anchor(child: &Transaction, parent: &Transaction) -> Result<(), CpfpError> {
	let (anchor, _) = parent.fee_anchor()
		.ok_or_else(|| CpfpError::NoFeeAnchor(parent.compute_txid()))?;
	if !child.input.iter().any(|i| i.previous_output == anchor) {
		return Err(CpfpError::CreateError(format!(
			"wallet returned a CPFP transaction that does not spend the fee anchor {}", anchor,
		)));
	}
	Ok(())
}

#[cfg(test)]
mod test {
	use bitcoin::{absolute::LockTime, transaction::Version, OutPoint, TxIn, TxOut, Txid, Witness};
	use bitcoin::hashes::Hash;

	use super::*;

	fn spk(byte: u8) -> ScriptBuf {
		ScriptBuf::from_bytes(vec![0x51, byte])
	}

	fn tx(inputs: &[OutPoint], outputs: Vec<TxOut>) -> Transaction {
		Transaction {
			version: Version::TWO,
			lock_time: LockTime::ZERO,
			input: inputs.iter().map(|o| TxIn { previous_output: *o, ..Default::default() }).collect(),
			output: outputs,
		}
	}

	fn tx_paying(outs: &[(ScriptBuf, u64)]) -> Transaction {
		let outputs = outs.iter()
			.map(|(s, v)| TxOut { script_pubkey: s.clone(), value: Amount::from_sat(*v) })
			.collect();
		tx(&[OutPoint::new(Txid::all_zeros(), 0)], outputs)
	}

	#[test]
	fn check_pays_wants_every_destination_and_allows_change() {
		let required = [(spk(1), Amount::from_sat(1000))];
		check_pays(&tx_paying(&[(spk(1), 1000)]), &required).unwrap();
		check_pays(&tx_paying(&[(spk(2), 5000), (spk(1), 1000)]), &required).unwrap();
		check_pays(&tx_paying(&[(spk(2), 1000)]), &required).unwrap_err();
		check_pays(&tx_paying(&[(spk(1), 999)]), &required).unwrap_err();
	}

	#[test]
	fn check_pays_needs_one_output_per_duplicate_destination() {
		let required = [(spk(1), Amount::from_sat(1000)), (spk(1), Amount::from_sat(1000))];
		check_pays(&tx_paying(&[(spk(1), 1000)]), &required).unwrap_err();
		check_pays(&tx_paying(&[(spk(1), 1000), (spk(1), 1000)]), &required).unwrap();
	}

	#[test]
	fn check_pays_only_refuses_any_other_recipient() {
		check_pays_only(&tx_paying(&[(spk(1), 1000)]), &spk(1)).unwrap();
		check_pays_only(&tx_paying(&[(spk(1), 1000), (spk(2), 10)]), &spk(1)).unwrap_err();
		check_pays_only(&tx_paying(&[]), &spk(1)).unwrap_err();
	}

	#[test]
	fn check_signed_wants_the_same_transaction_finalized() {
		let unsigned = tx_paying(&[(spk(1), 1000)]);
		let mut signed = Psbt::from_unsigned_tx(unsigned.clone()).unwrap();
		let err = check_signed(&unsigned, &signed).unwrap_err();
		assert!(err.to_string().contains("input 0"), "{}", err);

		signed.inputs[0].final_script_witness = Some(Witness::from_slice(&[[1u8; 64]]));
		check_signed(&unsigned, &signed).unwrap();

		let other = tx_paying(&[(spk(2), 1000)]);
		let err = check_signed(&other, &signed).unwrap_err();
		assert!(err.to_string().contains("different transaction"), "{}", err);
	}

	#[test]
	fn check_spends_fee_anchor_wants_the_anchor_spent() {
		let parent = tx_paying(&[(spk(1), 1000)]);
		let mut parent_with_anchor = parent.clone();
		parent_with_anchor.output.push(bitcoin_ext::fee::fee_anchor());
		let anchor = OutPoint::new(parent_with_anchor.compute_txid(), 1);
		let funding = OutPoint::new(Txid::all_zeros(), 7);

		let wrong = tx(&[funding], vec![]);
		check_spends_fee_anchor(&wrong, &parent_with_anchor).unwrap_err();
		let right = tx(&[funding, anchor], vec![]);
		check_spends_fee_anchor(&right, &parent_with_anchor).unwrap();

		match check_spends_fee_anchor(&right, &parent) {
			Err(CpfpError::NoFeeAnchor(txid)) => assert_eq!(txid, parent.compute_txid()),
			other => panic!("expected NoFeeAnchor, got {:?}", other),
		}
	}
}
