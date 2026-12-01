//! Callback-based onchain wallet adapter
//!
//! This module allows foreign languages (Dart, Swift, Kotlin) to provide their own
//! onchain wallet implementations via UniFFI callbacks. The adapter implements the
//! Bark onchain wallet trait by forwarding calls to the callback interface.

use std::sync::{Arc, Mutex};

use anyhow::{bail, Context};
use async_trait::async_trait;
use log::{error, warn};
use bitcoin::{Address, Amount, FeeRate, Psbt, Script, ScriptBuf, Transaction};

use bark::chain::ChainSource;
use bark::onchain::{CpfpError, MakeCpfpFees, OnchainWalletTrait};
use bitcoin_ext::TransactionExt;

use crate::error::Error;
use crate::types::{CpfpParams, Destination};

/// Callback interface for custom onchain wallet implementations
///
/// Foreign languages implement this trait to provide their own wallet functionality.
#[uniffi::export(with_foreign)]
pub trait CustomOnchainWalletCallbacks: Send + Sync {
	/// Get the wallet balance in satoshis
	///
	/// `OnchainWallet::balance` returns an error from this to its caller. Where
	/// bark needs a balance internally, an error falls back to the last value
	/// this returned, or 0 if none yet.
	fn get_balance(&self) -> Result<u64, Error>;

	/// Prepare a transaction to send to given destinations
	///
	/// # Arguments
	/// * `destinations` - List of destinations with addresses and amounts
	/// * `fee_rate_sat_per_vb` - Fee rate in sats per vbyte
	///
	/// # Returns
	/// Base64-encoded PSBT. Rejected unless it pays every destination the
	/// exact amount asked for; extra outputs (change) are fine.
	fn prepare_tx(
		&self,
		destinations: Vec<Destination>,
		fee_rate_sat_per_vb: u64,
	) -> Result<String, Error>;

	/// Prepare a transaction that drains the wallet to a single address
	///
	/// # Arguments
	/// * `address` - Bitcoin address to drain to
	/// * `fee_rate_sat_per_vb` - Fee rate in sats per vbyte
	///
	/// # Returns
	/// Base64-encoded PSBT. Rejected unless every output pays `address`.
	fn prepare_drain_tx(
		&self,
		address: String,
		fee_rate_sat_per_vb: u64,
	) -> Result<String, Error>;

	/// Sign and finalize a PSBT, without recording the transaction
	///
	/// The wallet must not treat the transaction as spent yet: a board that
	/// fails after signing has to leave the wallet untouched. Once the
	/// transaction is broadcast, Bark reports it through `register_tx`.
	///
	/// # Arguments
	/// * `psbt_base64` - Base64-encoded PSBT
	///
	/// # Returns
	/// Base64-encoded fully signed PSBT (all witnesses filled in). Rejected
	/// unless the unsigned transaction is unchanged.
	fn sign_psbt(&self, psbt_base64: String) -> Result<String, Error>;

	/// Whether a script pubkey belongs to the wallet's keychains
	///
	/// # Arguments
	/// * `script_pubkey_hex` - Hex-encoded script pubkey
	fn is_mine(&self, script_pubkey_hex: String) -> Result<bool, Error>;

	/// Register an unconfirmed transaction relevant to the wallet
	///
	/// # Arguments
	/// * `tx_hex` - Hex-encoded transaction
	fn register_tx(&self, tx_hex: String) -> Result<(), Error>;

	/// Mark a wallet-known transaction as evicted from the mempool
	///
	/// Bark calls this when a CPFP it broadcast was RBF-replaced by a competing
	/// party, so the tx's inputs should return to coin selection immediately
	/// instead of waiting for the sync eviction grace period. Only ever called
	/// for a tx that has definitively been superseded on-chain.
	///
	/// # Arguments
	/// * `txid` - Hex-encoded transaction id
	fn evict_tx(&self, txid: String) -> Result<(), Error>;

	/// Create a signed P2A CPFP transaction
	///
	/// The child spends the parent's P2A anchor and pays the fee for the
	/// whole package: at least (parent vsize + child vsize) times
	/// `effective_fee_rate_sat_per_vb`, the parent being zero-fee.
	///
	/// For `fees_type == "Rbf"` the child replaces what already spends the
	/// anchor, so bitcoind's replacement rules apply on top. With
	/// `replacement_vsize` the child's vsize, plus the parent's when
	/// `parent_in_mempool` is false, the child must also pay at least:
	/// * `replaced_fee_sats + incremental_relay_fee_sat_per_vb * replacement_vsize`
	/// * `(replaced_fee_rate_sat_per_vb + incremental_relay_fee_sat_per_vb) * replacement_vsize`
	///
	/// # Arguments
	/// * `params` - CPFP transaction parameters
	///
	/// # Returns
	/// Hex-encoded signed CPFP transaction. Rejected unless it spends the
	/// parent it was given.
	fn make_signed_p2a_cpfp(&self, params: CpfpParams) -> Result<String, Error>;

	/// Store a signed P2A CPFP transaction in the wallet
	///
	/// # Arguments
	/// * `tx_hex` - Hex-encoded transaction
	fn store_signed_p2a_cpfp(&self, tx_hex: String) -> Result<(), Error>;

	/// Sync the wallet with the chain.
	///
	/// Called by Bark (e.g. the background daemon) to ask the wallet to refresh
	/// its view of the chain before reading balances or building transactions.
	/// Implementations bring their own chain backend up to date — Bark's chain
	/// source is intentionally not passed across the FFI boundary.
	fn sync(&self) -> Result<(), Error>;
}

/// Rust adapter that implements Bark's onchain wallet trait using the callback
/// interface. What the foreign callbacks return is checked before it is used.
pub struct CallbackWalletAdapter {
	callbacks: Arc<dyn CustomOnchainWalletCallbacks>,
	/// `balance()` is infallible upstream, so on error it returns this rather
	/// than a zero that reads as "no funds".
	last_balance: Mutex<Option<Amount>>,
}

impl CallbackWalletAdapter {
	pub fn new(callbacks: Arc<dyn CustomOnchainWalletCallbacks>) -> Self {
		Self { callbacks, last_balance: Mutex::new(None) }
	}

	/// Read the balance from the callback, failing when the callback fails.
	/// A successful read is kept for [`OnchainWalletTrait::balance`].
	pub(crate) fn read_balance(&self) -> Result<Amount, Error> {
		let balance = Amount::from_sat(self.callbacks.get_balance()?);
		*self.last_balance.lock().unwrap() = Some(balance);
		Ok(balance)
	}

	/// Run the callback's `sync`, then read the balance it reports, in sats.
	pub(crate) fn sync_and_read_balance(&self) -> Result<u64, Error> {
		self.callbacks.sync()?;
		Ok(self.read_balance()?.to_sat())
	}
}

/// Convert the parent `tx` and bark's fee target into the FFI-friendly CPFP
/// params. Rates round up, so the child never pays less than bark asked for.
fn cpfp_params(tx: &Transaction, fees: MakeCpfpFees) -> CpfpParams {
	let tx_hex = hex::encode(bitcoin::consensus::serialize(tx));
	match fees {
		MakeCpfpFees::Effective(fr) => CpfpParams {
			tx_hex,
			fees_type: "Effective".to_string(),
			effective_fee_rate_sat_per_vb: fr.to_sat_per_vb_ceil(),
			replaced_fee_sats: None,
			replaced_fee_rate_sat_per_vb: None,
			incremental_relay_fee_sat_per_vb: None,
			parent_in_mempool: None,
		},
		MakeCpfpFees::Rbf {
			min_effective_fee_rate,
			replaced_fee,
			replaced_fee_rate,
			incremental_relay_fee,
			parent_in_mempool,
		} => CpfpParams {
			tx_hex,
			fees_type: "Rbf".to_string(),
			effective_fee_rate_sat_per_vb: min_effective_fee_rate.to_sat_per_vb_ceil(),
			replaced_fee_sats: Some(replaced_fee.to_sat()),
			replaced_fee_rate_sat_per_vb: Some(replaced_fee_rate.to_sat_per_vb_ceil()),
			incremental_relay_fee_sat_per_vb: Some(incremental_relay_fee.to_sat_per_vb_ceil()),
			parent_in_mempool: Some(parent_in_mempool),
		},
	}
}

/// Check that `tx` pays every `(script, amount)` in `required`, counted as a
/// multiset. Extra outputs are allowed: change is legitimate.
fn check_pays(tx: &Transaction, required: &[(ScriptBuf, Amount)]) -> anyhow::Result<()> {
	let mut available: Vec<_> = tx.output.iter().collect();

	for (script, amount) in required {
		match available
			.iter()
			.position(|o| &o.script_pubkey == script && o.value == *amount)
		{
			Some(i) => {
				available.swap_remove(i);
			},
			None => bail!(
				"wallet returned a transaction that does not pay {} sats to {}",
				amount.to_sat(),
				script.to_hex_string(),
			),
		}
	}

	Ok(())
}

/// Check that `child` spends the P2A fee anchor of `parent`. Other inputs,
/// which fund the child, are allowed.
fn check_spends_fee_anchor(child: &Transaction, parent: &Transaction) -> Result<(), CpfpError> {
	let (anchor, _) = parent
		.fee_anchor()
		.ok_or_else(|| CpfpError::NoFeeAnchor(parent.compute_txid()))?;
	if !child.input.iter().any(|i| i.previous_output == anchor) {
		return Err(CpfpError::CreateError(format!(
			"returned CPFP transaction does not spend the fee anchor {}",
			anchor,
		)));
	}
	Ok(())
}

#[async_trait]
impl OnchainWalletTrait for CallbackWalletAdapter {
	async fn balance(&self) -> Amount {
		match self.read_balance() {
			Ok(balance) => balance,
			Err(e) => {
				error!(
					"CustomOnchainWalletCallbacks::get_balance failed: {}",
					e.message()
				);
				match *self.last_balance.lock().unwrap() {
					Some(stale) => {
						warn!("Reusing the last known balance of {} sats", stale.to_sat());
						stale
					},
					None => {
						error!("No balance has ever been read; reporting 0, which will \
								look like an empty wallet and may block boarding or exits");
						Amount::ZERO
					},
				}
			},
		}
	}

	async fn address(&mut self) -> anyhow::Result<Address> {
		// Callback wallets have no address callback; foreign wallets generate
		// addresses on their own side.
		Err(anyhow::anyhow!("address() not supported for callback wallets"))
	}

	async fn sync(&mut self, _chain: &ChainSource) -> anyhow::Result<()> {
		// Forwards to the foreign wallet's own `sync`. Bark's `ChainSource`
		// (esplora/bitcoind) is not used by the foreign implementation — it
		// owns its chain backend — so it is not passed across the FFI.
		self.callbacks.sync().context("sync failed")?;
		Ok(())
	}

	async fn is_mine(&self, spk: &Script) -> anyhow::Result<bool> {
		let spk_hex = hex::encode(spk.as_bytes());
		self.callbacks
			.is_mine(spk_hex)
			.map_err(|e| anyhow::anyhow!("is_mine failed: {}", e.message()))
	}

	async fn register_tx(&mut self, tx: &Transaction) -> anyhow::Result<()> {
		let tx_hex = hex::encode(bitcoin::consensus::serialize(tx));
		self.callbacks
			.register_tx(tx_hex)
			.map_err(|e| anyhow::anyhow!("register_tx failed: {}", e.message()))?;
		Ok(())
	}

	async fn evict_tx(&mut self, txid: bitcoin::Txid) -> anyhow::Result<()> {
		self.callbacks
			.evict_tx(txid.to_string())
			.map_err(|e| anyhow::anyhow!("evict_tx failed: {}", e.message()))?;
		Ok(())
	}

	async fn prepare_tx(
		&mut self,
		destinations: &[(Address, Amount)],
		fee_rate: FeeRate,
	) -> anyhow::Result<Psbt> {
		// Convert destinations to FFI-friendly type
		let dests: Vec<Destination> = destinations
			.iter()
			.map(|(addr, amt)| Destination {
				address: addr.to_string(),
				amount_sats: amt.to_sat(),
			})
			.collect();

		// Get fee rate in sat/vB
		let fee_rate_sat_per_vb = fee_rate.to_sat_per_vb_ceil();

		// Call callback
		let psbt_base64 = self
			.callbacks
			.prepare_tx(dests, fee_rate_sat_per_vb)
			.map_err(|e| anyhow::anyhow!("prepare_tx failed: {}", e.message()))?;

		// Decode PSBT from base64
		use base64::Engine;
		let psbt_bytes = base64::engine::general_purpose::STANDARD.decode(&psbt_base64)?;
		let psbt = Psbt::deserialize(&psbt_bytes)?;

		let required: Vec<_> = destinations
			.iter()
			.map(|(addr, amt)| (addr.script_pubkey(), *amt))
			.collect();
		check_pays(&psbt.unsigned_tx, &required)
			.context("prepare_tx returned a transaction paying the wrong outputs")?;

		Ok(psbt)
	}

	async fn prepare_drain_tx(
		&mut self,
		destination: Address,
		fee_rate: FeeRate,
	) -> anyhow::Result<Psbt> {
		let fee_rate_sat_per_vb = fee_rate.to_sat_per_vb_ceil();

		let psbt_base64 = self
			.callbacks
			.prepare_drain_tx(destination.to_string(), fee_rate_sat_per_vb)
			.map_err(|e| anyhow::anyhow!("prepare_drain_tx failed: {}", e.message()))?;

		use base64::Engine;
		let psbt_bytes = base64::engine::general_purpose::STANDARD.decode(&psbt_base64)?;
		let psbt = Psbt::deserialize(&psbt_bytes)?;

		// The amount is the wallet's to decide, the recipient is not.
		let spk = destination.script_pubkey();
		if psbt.unsigned_tx.output.is_empty()
			|| psbt.unsigned_tx.output.iter().any(|o| o.script_pubkey != spk)
		{
			bail!("prepare_drain_tx returned a transaction paying somewhere other than {destination}");
		}

		Ok(psbt)
	}

	async fn sign_psbt(&mut self, psbt: Psbt) -> anyhow::Result<Psbt> {
		// Serialize PSBT to base64
		use base64::Engine;
		let psbt_bytes = psbt.serialize();
		let psbt_base64 = base64::engine::general_purpose::STANDARD.encode(&psbt_bytes);

		// Call callback
		let signed_base64 = self
			.callbacks
			.sign_psbt(psbt_base64)
			.map_err(|e| anyhow::anyhow!("sign_psbt failed: {}", e.message()))?;

		// Decode the fully signed PSBT returned by the callback
		let signed_bytes = base64::engine::general_purpose::STANDARD.decode(&signed_base64)?;
		let signed_psbt = Psbt::deserialize(&signed_bytes)?;

		// Signing fills in witnesses; it must not touch inputs or outputs.
		if signed_psbt.unsigned_tx != psbt.unsigned_tx {
			bail!("sign_psbt returned a different transaction than it was given");
		}
		crate::core::ensure_psbt_finalized(&signed_psbt)
			.context("sign_psbt returned a PSBT that is not ready to broadcast")?;

		Ok(signed_psbt)
	}

	/// Sign, then record the transaction through `register_tx`.
	///
	/// Bark itself no longer calls this; it is here for the trait.
	async fn finish_psbt(&mut self, psbt: Psbt) -> anyhow::Result<Psbt> {
		let signed_psbt = self.sign_psbt(psbt).await?;
		let tx = signed_psbt.clone().extract_tx()?;
		self.register_tx(&tx).await?;
		Ok(signed_psbt)
	}

	async fn make_signed_p2a_cpfp(
		&mut self,
		tx: &Transaction,
		fees: MakeCpfpFees,
	) -> Result<Transaction, CpfpError> {
		let params = cpfp_params(tx, fees);

		// Call callback
		let cpfp_tx_hex = self
			.callbacks
			.make_signed_p2a_cpfp(params)
			.map_err(|e| CpfpError::CreateError(e.message()))?;

		// Decode transaction
		let cpfp_tx_bytes = hex::decode(&cpfp_tx_hex)
			.map_err(|e| CpfpError::InternalError(format!("Invalid hex: {}", e)))?;
		let cpfp_tx: Transaction = bitcoin::consensus::deserialize(&cpfp_tx_bytes)
			.map_err(|e| CpfpError::InternalError(format!("Invalid transaction: {}", e)))?;

		check_spends_fee_anchor(&cpfp_tx, tx)?;

		Ok(cpfp_tx)
	}

	async fn store_signed_p2a_cpfp(&mut self, tx: &Transaction) -> anyhow::Result<(), CpfpError> {
		let tx_hex = hex::encode(bitcoin::consensus::serialize(tx));

		self.callbacks
			.store_signed_p2a_cpfp(tx_hex)
			.map_err(|e| CpfpError::StoreError(e.message()))?;

		Ok(())
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use bitcoin::{absolute::LockTime, transaction::Version, TxOut};

	fn spk(byte: u8) -> ScriptBuf {
		ScriptBuf::from_bytes(vec![byte; 22])
	}

	fn tx_paying(outs: &[(ScriptBuf, u64)]) -> Transaction {
		Transaction {
			version: Version::TWO,
			lock_time: LockTime::ZERO,
			input: vec![],
			output: outs
				.iter()
				.map(|(s, v)| TxOut { value: Amount::from_sat(*v), script_pubkey: s.clone() })
				.collect(),
		}
	}

	#[test]
	fn accepts_the_requested_destinations() {
		let tx = tx_paying(&[(spk(1), 1000), (spk(2), 500)]);
		check_pays(&tx, &[(spk(1), Amount::from_sat(1000))]).unwrap();
	}

	#[test]
	fn a_change_output_is_allowed() {
		let tx = tx_paying(&[(spk(1), 1000), (spk(9), 4242)]);
		check_pays(&tx, &[(spk(1), Amount::from_sat(1000))]).unwrap();
	}

	/// The case this guards: a wallet that pays someone else instead.
	#[test]
	fn refuses_a_substituted_destination() {
		let tx = tx_paying(&[(spk(7), 1000)]);
		check_pays(&tx, &[(spk(1), Amount::from_sat(1000))]).unwrap_err();
	}

	#[test]
	fn refuses_a_short_payment() {
		let tx = tx_paying(&[(spk(1), 999)]);
		check_pays(&tx, &[(spk(1), Amount::from_sat(1000))]).unwrap_err();
	}

	/// Two equal destinations need two outputs, not one counted twice.
	#[test]
	fn duplicate_destinations_need_one_output_each() {
		let one = tx_paying(&[(spk(1), 1000)]);
		let required = [(spk(1), Amount::from_sat(1000)), (spk(1), Amount::from_sat(1000))];
		check_pays(&one, &required).unwrap_err();

		let two = tx_paying(&[(spk(1), 1000), (spk(1), 1000)]);
		check_pays(&two, &required).unwrap();
	}

	/// Callbacks with a settable balance that count `sync` calls. The other
	/// callbacks are not used by these tests.
	#[derive(Default)]
	pub(crate) struct MockCallbacks {
		pub(crate) balance: Mutex<Option<u64>>,
		pub(crate) syncs: std::sync::atomic::AtomicUsize,
	}

	impl CustomOnchainWalletCallbacks for MockCallbacks {
		fn get_balance(&self) -> Result<u64, Error> {
			self.balance.lock().unwrap().ok_or_else(|| Error::from("balance unavailable"))
		}
		fn prepare_tx(&self, _: Vec<Destination>, _: u64) -> Result<String, Error> {
			unimplemented!()
		}
		fn prepare_drain_tx(&self, _: String, _: u64) -> Result<String, Error> {
			unimplemented!()
		}
		fn sign_psbt(&self, _: String) -> Result<String, Error> {
			unimplemented!()
		}
		fn is_mine(&self, _: String) -> Result<bool, Error> {
			unimplemented!()
		}
		fn register_tx(&self, _: String) -> Result<(), Error> {
			unimplemented!()
		}
		fn evict_tx(&self, _: String) -> Result<(), Error> {
			unimplemented!()
		}
		fn make_signed_p2a_cpfp(&self, _: CpfpParams) -> Result<String, Error> {
			unimplemented!()
		}
		fn store_signed_p2a_cpfp(&self, _: String) -> Result<(), Error> {
			unimplemented!()
		}
		fn sync(&self) -> Result<(), Error> {
			self.syncs.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
			Ok(())
		}
	}

	#[tokio::test]
	async fn a_failed_balance_read_is_an_error_but_balance_reuses_the_last_one() {
		let callbacks = Arc::new(MockCallbacks::default());
		let adapter = CallbackWalletAdapter::new(callbacks.clone());

		adapter.read_balance().unwrap_err();
		assert_eq!(adapter.balance().await, Amount::ZERO);

		*callbacks.balance.lock().unwrap() = Some(1_234);
		assert_eq!(adapter.read_balance().unwrap(), Amount::from_sat(1_234));

		*callbacks.balance.lock().unwrap() = None;
		adapter.read_balance().unwrap_err();
		assert_eq!(adapter.balance().await, Amount::from_sat(1_234));
	}

	#[test]
	fn sync_runs_the_callback_sync_and_returns_its_balance() {
		let callbacks = Arc::new(MockCallbacks::default());
		*callbacks.balance.lock().unwrap() = Some(5_000);
		let adapter = CallbackWalletAdapter::new(callbacks.clone());

		assert_eq!(adapter.sync_and_read_balance().unwrap(), 5_000);
		assert_eq!(callbacks.syncs.load(std::sync::atomic::Ordering::SeqCst), 1);
	}

	fn child_spending(outpoints: &[bitcoin::OutPoint]) -> Transaction {
		let mut tx = tx_paying(&[(spk(3), 330)]);
		tx.input = outpoints
			.iter()
			.map(|o| bitcoin::TxIn { previous_output: *o, ..Default::default() })
			.collect();
		tx
	}

	#[test]
	fn a_cpfp_child_must_spend_the_fee_anchor() {
		let parent = tx_paying(&[(spk(1), 1000), (bitcoin_ext::fee::P2A_SCRIPT.clone(), 0)]);
		let txid = parent.compute_txid();
		let funding = bitcoin::OutPoint::new(tx_paying(&[(spk(5), 5000)]).compute_txid(), 0);

		// Spends the parent, but its regular output instead of the anchor.
		let wrong = child_spending(&[bitcoin::OutPoint::new(txid, 0), funding]);
		check_spends_fee_anchor(&wrong, &parent).unwrap_err();

		let right = child_spending(&[funding, bitcoin::OutPoint::new(txid, 1)]);
		check_spends_fee_anchor(&right, &parent).unwrap();
	}

	#[test]
	fn a_parent_without_a_fee_anchor_is_refused() {
		let parent = tx_paying(&[(spk(1), 1000)]);
		let child = child_spending(&[bitcoin::OutPoint::new(parent.compute_txid(), 0)]);
		match check_spends_fee_anchor(&child, &parent) {
			Err(CpfpError::NoFeeAnchor(_)) => {},
			other => panic!("unexpected result: {:?}", other),
		}
	}

	#[test]
	fn cpfp_params_for_an_effective_target() {
		let tx = tx_paying(&[(spk(1), 1000)]);
		let params = cpfp_params(&tx, MakeCpfpFees::Effective(FeeRate::from_sat_per_vb_u32(5)));
		assert_eq!(params.tx_hex, hex::encode(bitcoin::consensus::serialize(&tx)));
		assert_eq!(params.fees_type, "Effective");
		assert_eq!(params.effective_fee_rate_sat_per_vb, 5);
		assert_eq!(params.replaced_fee_sats, None);
		assert_eq!(params.replaced_fee_rate_sat_per_vb, None);
		assert_eq!(params.incremental_relay_fee_sat_per_vb, None);
		assert_eq!(params.parent_in_mempool, None);
	}

	#[test]
	fn cpfp_params_for_a_replacement_round_rates_up() {
		let tx = tx_paying(&[(spk(1), 1000)]);
		let params = cpfp_params(&tx, MakeCpfpFees::Rbf {
			min_effective_fee_rate: FeeRate::from_sat_per_vb_u32(10),
			replaced_fee: Amount::from_sat(2_345),
			// 1.5 sat/vB, which must not round down to 1.
			replaced_fee_rate: FeeRate::from_sat_per_kwu(375),
			incremental_relay_fee: FeeRate::from_sat_per_vb_u32(1),
			parent_in_mempool: false,
		});
		assert_eq!(params.fees_type, "Rbf");
		assert_eq!(params.effective_fee_rate_sat_per_vb, 10);
		assert_eq!(params.replaced_fee_sats, Some(2_345));
		assert_eq!(params.replaced_fee_rate_sat_per_vb, Some(2));
		assert_eq!(params.incremental_relay_fee_sat_per_vb, Some(1));
		assert_eq!(params.parent_in_mempool, Some(false));
	}
}
