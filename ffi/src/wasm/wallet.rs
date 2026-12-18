#![allow(non_snake_case)]

use std::sync::Arc;

use bark::onchain::OnchainWalletTrait;
use serde::{Deserialize, Serialize};
use tsify::Tsify;
use tsify::Ts;
use wasm_bindgen::prelude::*;

use crate::config::Config;
use crate::core::onchain::OnchainWallet as CoreOnchainWallet;
use crate::core::wallet::{seed_from_str, OpenArgs as CoreOpenArgs, Wallet as CoreWallet};
use crate::error::Error;
use crate::types::{
	AddressWithIndex, ArkInfo, Balance, BalanceSummary, Bip321Uri, Bip321UriOptions,
	BoardFundingInfo, DebugInfo, EmergencyExitFeeEstimate, ExitCancelResult,
	ExitClaimTransaction, ExitProgressStatus, ExitTransactionStatus, ExitVtxo, FeeEstimate,
	ImportVtxoArgs, LightningInvoice, LightningReceive, LightningSend, LightningSendStatus,
	MaintenanceRefresh, Movement, Network, OffboardResult, PaymentMethod, PaymentRequest,
	PaymentResult, PendingBoard, PresignedExits, RecoveryReport, RecoveryStatus,
	RemainingExitTransactions, RoundState, RoundStatus, Vtxo, VtxoLockHolder, WalletProperties,
};
use crate::wasm::db::indexed_db_client;
use crate::wasm::{amount_sats_from_js, fee_rate_sat_per_vb_from_js};
use crate::wasm::notification::NotificationHolder;
use crate::wasm::onchain::OnchainWallet;

fn js_err(e: impl Into<Error>) -> JsError {
	JsError::new(&e.into().message())
}

#[derive(Serialize, Deserialize, Tsify)]
#[serde(rename_all = "camelCase")]
pub struct PayLightningInvoiceArgs {
	pub invoice: String,
	#[tsify(optional)]
	pub amountSats: Option<u64>,
	#[tsify(optional)]
	pub wait: Option<bool>,
	/// Seconds the Ark server keeps trying to pay, capped to the server's
	/// maximum. Omit to leave it to the server; 0 makes a single attempt.
	#[tsify(optional)]
	pub retryForSecs: Option<u64>,
}

#[derive(Serialize, Deserialize, Tsify)]
#[serde(rename_all = "camelCase")]
pub struct PayLightningOfferArgs {
	pub offer: String,
	#[tsify(optional)]
	pub amountSats: Option<u64>,
	#[tsify(optional)]
	pub wait: Option<bool>,
	/// Seconds the Ark server keeps trying to pay, capped to the server's
	/// maximum. Omit to leave it to the server; 0 makes a single attempt.
	#[tsify(optional)]
	pub retryForSecs: Option<u64>,
}

#[derive(Serialize, Deserialize, Tsify)]
#[serde(rename_all = "camelCase")]
pub struct PayLightningAddressArgs {
	pub lightningAddress: String,
	pub amountSats: u64,
	#[tsify(optional)]
	pub comment: Option<String>,
	#[tsify(optional)]
	pub wait: Option<bool>,
	/// Seconds the Ark server keeps trying to pay, capped to the server's
	/// maximum. Omit to leave it to the server; 0 makes a single attempt.
	#[tsify(optional)]
	pub retryForSecs: Option<u64>,
}

#[derive(Serialize, Deserialize, Tsify)]
#[serde(rename_all = "camelCase")]
pub struct PayLnurlArgs {
	pub lnurl: String,
	pub amountSats: u64,
	#[tsify(optional)]
	pub comment: Option<String>,
	#[tsify(optional)]
	pub wait: Option<bool>,
	/// Seconds the Ark server keeps trying to pay, capped to the server's
	/// maximum. Omit to leave it to the server; 0 makes a single attempt.
	#[tsify(optional)]
	pub retryForSecs: Option<u64>,
}

#[derive(Serialize, Deserialize, Tsify)]
#[serde(rename_all = "camelCase")]
pub struct EstimatePaymentFeeArgs {
	pub method: PaymentMethod,
	pub amountSats: u64,
}

#[derive(Serialize, Deserialize, Tsify)]
#[serde(rename_all = "camelCase")]
pub struct SendPaymentArgs {
	pub method: PaymentMethod,
	#[tsify(optional)]
	pub amountSats: Option<u64>,
	/// Only sent to lightning addresses and LNURL.
	#[tsify(optional)]
	pub comment: Option<String>,
	#[tsify(optional)]
	pub wait: Option<bool>,
	/// Seconds the Ark server keeps trying to pay, capped to the server's
	/// maximum. Omit to leave it to the server; 0 makes a single attempt.
	/// Only affects lightning.
	#[tsify(optional)]
	pub retryForSecs: Option<u64>,
}

#[derive(Serialize, Deserialize, Tsify)]
#[serde(rename_all = "camelCase")]
pub struct Bolt11InvoiceArgs {
	pub amountSats: u64,
	#[tsify(optional)]
	pub description: Option<String>,
	#[tsify(optional)]
	pub token: Option<String>,
	/// Seconds the invoice can be paid for. Defaults to, and cannot exceed,
	/// the Ark server's invoice expiry; creating the invoice fails if the
	/// server does not honour it. Must be at least 1.
	#[tsify(optional)]
	pub expirySecs: Option<u64>,
}

#[derive(Serialize, Deserialize, Tsify)]
#[serde(rename_all = "camelCase")]
pub struct Bolt11InvoiceForAddressArgs {
	pub amountSats: u64,
	/// Ark address the claimed VTXO is delivered to.
	pub claimDestination: String,
	#[tsify(optional)]
	pub description: Option<String>,
	#[tsify(optional)]
	pub token: Option<String>,
	/// Works as in [`Bolt11InvoiceArgs::expirySecs`].
	#[tsify(optional)]
	pub expirySecs: Option<u64>,
}

#[derive(Serialize, Deserialize, Tsify)]
#[serde(rename_all = "camelCase")]
pub struct ProgressExitsArgs {
	#[tsify(optional)]
	pub feeRateSatPerVb: Option<u64>,
}

#[derive(Serialize, Deserialize, Tsify)]
#[serde(rename_all = "camelCase")]
pub struct DrainExitsArgs {
	pub vtxoIds: Vec<String>,
	/// Claim every exit. Mutually exclusive with `vtxoIds`, so a list filtered
	/// down to nothing is an error rather than a sweep.
	#[tsify(optional)]
	pub drainAll: Option<bool>,
	pub address: String,
	#[tsify(optional)]
	pub feeRateSatPerVb: Option<u64>,
}

#[derive(Serialize, Deserialize, Tsify)]
#[serde(rename_all = "camelCase")]
pub struct CheckLightningPaymentArgs {
	pub paymentHash: String,
	#[tsify(optional)]
	pub wait: Option<bool>,
}

#[derive(Serialize, Deserialize, Tsify)]
#[serde(rename_all = "camelCase")]
pub struct GetExitStatusArgs {
	pub vtxoId: String,
	pub includeHistory: bool,
	pub includeTransactions: bool,
}

#[derive(Serialize, Deserialize, Tsify)]
#[serde(rename_all = "camelCase")]
pub struct LockVtxosArgs {
	pub vtxoIds: Vec<String>,
	/// Who the lock belongs to. Omit only when the reason is genuinely
	/// unknown — an attributed lock is what lets `unlockVtxos` tell your
	/// reservation apart from another subsystem's.
	#[tsify(optional)]
	pub holder: Option<VtxoLockHolder>,
}

#[derive(Serialize, Deserialize, Tsify)]
#[serde(rename_all = "camelCase")]
pub struct UnlockVtxosArgs {
	pub vtxoIds: Vec<String>,
	/// Only unlock VTXOs currently held by this holder. Omit to unlock
	/// regardless of holder, which bypasses the guard.
	#[tsify(optional)]
	pub expectedHolder: Option<VtxoLockHolder>,
}

#[derive(Serialize, Deserialize, Tsify)]
#[serde(rename_all = "camelCase")]
pub struct ListExitsArgs {
	#[tsify(optional)]
	pub includeHistory: Option<bool>,
	#[tsify(optional)]
	pub includeTransactions: Option<bool>,
}

#[derive(Serialize, Deserialize, Tsify)]
#[serde(rename_all = "camelCase")]
pub struct PresignEmergencyExitArgs {
	/// VTXOs to presign. Omit for every spendable VTXO; an empty list
	/// presigns nothing.
	#[tsify(optional)]
	pub vtxoIds: Option<Vec<String>>,
	/// Fee rate for the CPFP children. Omit for the chain's fast rate.
	#[tsify(optional)]
	pub feeRateSatPerVb: Option<u64>,
}

#[derive(Serialize, Deserialize, Tsify)]
#[serde(rename_all = "camelCase")]
pub struct RemainingExitTransactionsArgs {
	/// VTXOs to list. Omit for every spendable VTXO; an empty list lists
	/// nothing.
	#[tsify(optional)]
	pub vtxoIds: Option<Vec<String>>,
}

#[derive(Serialize, Deserialize, Tsify)]
#[serde(rename_all = "camelCase")]
pub struct TryClaimLightningReceiveArgs {
	pub paymentHash: String,
	#[tsify(optional)]
	pub wait: Option<bool>,
}

#[derive(Serialize, Deserialize, Tsify)]
#[serde(rename_all = "camelCase")]
pub struct TryClaimAllLightningReceivesArgs {
	#[tsify(optional)]
	pub wait: Option<bool>,
}

/// Optional arguments for [`Wallet::open`]
///
/// Every field has a default, so callers only set what they need.
#[derive(Serialize, Deserialize, Tsify)]
#[serde(rename_all = "camelCase")]
pub struct OpenWalletArgs {
	/// Whether to run the background daemon
	///
	/// The daemon syncs the wallet, refreshes VTXOs that are close to expiry
	/// as the config's `autoRefreshStrategy` says, and progresses emergency
	/// exits. When disabled, nothing does this in the background. Call `sync`
	/// regularly: it keeps a refresh scheduled with the Ark server for each
	/// VTXO, which runs before the VTXO expires. Call `maintenance` to refresh
	/// VTXOs that are close to expiry, and call `progressExits` while an
	/// emergency exit is in progress. Call `OnchainWallet.sync` before
	/// `progressExits`.
	///
	/// Default: true
	#[tsify(optional)]
	#[serde(default = "default_true")]
	pub run_daemon: bool,

	/// Optional name for IndexedDb
	///
	/// Default: name based on wallet fingerprint
	#[tsify(optional)]
	#[serde(default)]
	pub indexed_db_name: Option<String>,

	/// Whether to create a new wallet if no wallet exists
	///
	///  Default: true
	#[tsify(optional)]
	#[serde(default = "default_true")]
	pub create_if_not_exists: bool,

	/// Whether to create a new wallet even if the Ark server cannot be reached
	///
	/// Default: false
	#[tsify(optional)]
	#[serde(default)]
	pub create_without_server: bool,

	/// Whether to skip the recovery from seed
	///
	/// The recovery starts on the open that creates the wallet locally, makes
	/// network calls, and resumes on every sync until it is done; its outcome
	/// is available from `recoveryStatus()`. Set this to open without it.
	///
	/// Default: false
	#[tsify(optional)]
	#[serde(default)]
	pub skip_recovery: bool,
}

fn default_true() -> bool { true }

#[wasm_bindgen]
pub struct Wallet {
	core: CoreWallet,
	/// The onchain wallet supplied at open time, if any. Kept so JS can
	/// recover a usable handle via [`Wallet::onchain_wallet`] after `open`
	/// consumed the one it was given.
	onchain: Option<Arc<CoreOnchainWallet>>,
}

impl Wallet {
	fn wrap(core: CoreWallet, onchain: Option<Arc<CoreOnchainWallet>>) -> Self {
		Self { core, onchain }
	}

	#[cfg_attr(not(feature = "nwc"), allow(dead_code))]
	pub(crate) fn core(&self) -> &CoreWallet {
		&self.core
	}

	async fn open_impl(
		network: Network,
		mnemonic_or_seed: String,
		config: Config,
		onchain: Option<Arc<CoreOnchainWallet>>,
		args: OpenWalletArgs,
	) -> Result<Wallet, JsError> {
		let btc_network = network.into();
		let seed = seed_from_str(btc_network, &mnemonic_or_seed)?;
		#[cfg(feature = "nwc")]
		let nwc_store = {
			let wallet_db = args.indexed_db_name.clone()
				// The name `platform_default` gives the wallet's database.
				.unwrap_or_else(|| seed.fingerprint().to_string());
			Arc::new(crate::wasm::nwc::IdbNwcStore::new(crate::wasm::nwc::nwc_db_name(&wallet_db)))
		};
		let db = if let Some(db) = args.indexed_db_name {
			indexed_db_client(&db).await?
		} else {
			bark::persist::platform_default(Option::<&str>::None, Some(seed.fingerprint())).await
				.map_err(js_err)?
		};
		let core = CoreWallet::open(network, mnemonic_or_seed, config, CoreOpenArgs {
			run_daemon: args.run_daemon,
			persister: Some(db),
			onchain: onchain.as_ref().map(|w| {
				w.inner() as Arc::<tokio::sync::RwLock<dyn OnchainWalletTrait>>
			}),
			create_if_not_exists: args.create_if_not_exists,
			create_without_server: args.create_without_server,
			skip_recovery: args.skip_recovery,
			#[cfg(feature = "nwc")]
			nwc_store: Some(nwc_store),
		}).await?;
		Ok(Self::wrap(core, onchain))
	}
}

impl Drop for Wallet {
	fn drop(&mut self) {
		// The daemon owns the mailbox/round/sync processes when `runDaemon` was
		// set. Without this its tasks outlive the handle. `stop_daemon` is a
		// no-op when no daemon is running.
		self.core.stop_daemon();
	}
}

#[wasm_bindgen]
impl Wallet {
	// -- Construction ---------------------------------------------------------

	/// Open a wallet, mirroring [`bark::Wallet::open`]: a single entry point
	/// with everything optional. Set `createIfNotExists` to create the wallet
	/// if it doesn't exist yet (replacing the old `create` constructor).
	///
	/// The onchain wallet is supplied here at open time; onchain operations
	/// (boarding, exits, ...) use it internally and no longer take it per-call.
	///
	/// NOTE: passing `onchain` here CONSUMES the JS handle (wasm-bindgen moves
	/// exported types passed by value): after this call its methods throw
	/// `null pointer passed to rust`. Prefer `openWithOnchain`, which borrows
	/// the handle and leaves it usable, or recover a fresh handle with
	/// `onchainWallet()` after opening.
	pub async fn open(
		network: Ts<Network>,
		mnemonic_or_seed: String,
		config: Ts<Config>,
		onchain: Option<OnchainWallet>,
		args: Ts<OpenWalletArgs>,
	) -> Result<Wallet, JsError> {
		let network = network.to_rust()?;
		let config = config.to_rust()?;
		let args = args.to_rust()?;
		Self::open_impl(network, mnemonic_or_seed, config, onchain.map(|w| w.inner), args).await
	}

	/// Like [`Wallet::open`], but borrows the onchain wallet handle instead of
	/// consuming it: the same `OnchainWallet` instance stays valid for
	/// `balance()` / `newAddress()` / `send()` / `sync()`, and it and the
	/// wallet share one underlying bdk wallet (no persister divergence).
	///
	/// Both handles should still be `free()`d on teardown; each drop only
	/// releases its own reference.
	#[wasm_bindgen(js_name = openWithOnchain)]
	pub async fn open_with_onchain(
		network: Ts<Network>,
		mnemonic_or_seed: String,
		config: Ts<Config>,
		onchain: &OnchainWallet,
		args: Ts<OpenWalletArgs>,
	) -> Result<Wallet, JsError> {
		let network = network.to_rust()?;
		let config = config.to_rust()?;
		let args = args.to_rust()?;
		Self::open_impl(network, mnemonic_or_seed, config, Some(onchain.inner.clone()), args).await
	}

	/// A handle to the onchain wallet this wallet was opened with, or
	/// `undefined` if it was opened without one. The returned handle shares
	/// the underlying bdk wallet with this wallet and must be `free()`d by the
	/// caller when no longer needed.
	#[wasm_bindgen(js_name = onchainWallet)]
	pub fn onchain_wallet(&self) -> Option<OnchainWallet> {
		self.onchain.as_ref().map(|inner| OnchainWallet { inner: inner.clone() })
	}

	/// Low-level function to initialize a wallet
	///
	/// You probably want to use [`Wallet::open`] instead.
	pub async fn create(
		network: Ts<Network>,
		mnemonic_or_seed: String,
		config: Ts<Config>,
		indexedDbName: Option<String>,
		createWithoutServer: bool,
	) -> Result<(), JsError> {
		let network = network.to_rust()?;
		let config = config.to_rust()?;
		let btc_network = network.into();
		let seed = seed_from_str(btc_network, &mnemonic_or_seed)?;
		let db = if let Some(db) = indexedDbName {
			indexed_db_client(&db).await?
		} else {
			bark::persist::platform_default(Option::<&str>::None, Some(seed.fingerprint())).await
				.map_err(js_err)?
		};
		CoreWallet::create(
			network, mnemonic_or_seed, config, &*db, createWithoutServer,
		).await?;
		Ok(())
	}

	// -- Sync & Maintenance ---------------------------------------------------

	pub async fn sync(&self) -> Result<(), JsError> {
		Ok(self.core.sync().await?)
	}

	/// Scan for VTXOs that were force-exited on-chain without the user asking
	/// and route them into the unilateral-exit flow so the funds can be claimed.
	/// This already runs automatically as part of `sync`.
	#[wasm_bindgen(js_name = syncForceExitedVtxos)]
	pub async fn sync_force_exited_vtxos(&self) -> Result<(), JsError> {
		Ok(self.core.sync_force_exited_vtxos().await?)
	}

	pub async fn maintenance(&self) -> Result<(), JsError> {
		Ok(self.core.maintenance().await?)
	}

	// -- Address --------------------------------------------------------------

	#[wasm_bindgen(js_name = newAddress)]
	pub async fn new_address(&self) -> Result<String, JsError> {
		Ok(self.core.new_address().await?)
	}

	#[wasm_bindgen(js_name = newAddressWithIndex)]
	pub async fn new_address_with_index(&self) -> Result<Ts<AddressWithIndex>, JsError> {
		Ok(self.core.new_address_with_index().await?.into_ts()?)
	}

	#[wasm_bindgen(js_name = peekAddress)]
	pub async fn peek_address(&self, index: u32) -> Result<String, JsError> {
		Ok(self.core.peek_address(index).await?)
	}

	// -- Balance & VTXOs ------------------------------------------------------

	pub async fn balance(&self) -> Result<Ts<Balance>, JsError> {
		Ok(self.core.balance().await?.into_ts()?)
	}

	/// The numbers to show a user, without the breakdown of `balance`: what
	/// they can spend, what needs a refresh, what is pending and the total.
	#[wasm_bindgen(js_name = balanceSummary)]
	pub async fn balance_summary(&self) -> Result<Ts<BalanceSummary>, JsError> {
		Ok(self.core.balance_summary().await?.into_ts()?)
	}

	pub async fn vtxos(&self) -> Result<Vec<Ts<Vtxo>>, JsError> {
		Ok(self.core.vtxos().await?.into_iter().map(|v| v.into_ts()).collect::<Result<Vec<_>, _>>()?)
	}

	#[wasm_bindgen(js_name = getVtxoById)]
	pub async fn get_vtxo_by_id(&self, vtxoId: String) -> Result<Ts<Vtxo>, JsError> {
		Ok(self.core.get_vtxo_by_id(vtxoId).await?.into_ts()?)
	}

	#[wasm_bindgen(js_name = spendableVtxos)]
	pub async fn spendable_vtxos(&self) -> Result<Vec<Ts<Vtxo>>, JsError> {
		Ok(self.core.spendable_vtxos().await?.into_iter().map(|v| v.into_ts()).collect::<Result<Vec<_>, _>>()?)
	}

	#[wasm_bindgen(js_name = allVtxos)]
	pub async fn all_vtxos(&self) -> Result<Vec<Ts<Vtxo>>, JsError> {
		Ok(self.core.all_vtxos().await?.into_iter().map(|v| v.into_ts()).collect::<Result<Vec<_>, _>>()?)
	}

	#[wasm_bindgen(js_name = getExpiringVtxos)]
	pub async fn get_expiring_vtxos(&self, thresholdBlocks: u32) -> Result<Vec<Ts<Vtxo>>, JsError> {
		Ok(self.core.get_expiring_vtxos(thresholdBlocks).await?.into_iter().map(|v| v.into_ts()).collect::<Result<Vec<_>, _>>()?)
	}

	#[wasm_bindgen(js_name = getVtxosToRefresh)]
	pub async fn get_vtxos_to_refresh(&self) -> Result<Vec<Ts<Vtxo>>, JsError> {
		Ok(self.core.get_vtxos_to_refresh().await?.into_iter().map(|v| v.into_ts()).collect::<Result<Vec<_>, _>>()?)
	}

	// -- Offboarding ----------------------------------------------------------

	#[wasm_bindgen(js_name = offboardAll)]
	pub async fn offboard_all(&self, bitcoinAddress: String) -> Result<Ts<OffboardResult>, JsError> {
		Ok(self.core.offboard_all(bitcoinAddress).await?.into_ts()?)
	}

	#[wasm_bindgen(js_name = offboardVtxos)]
	pub async fn offboard_vtxos(
		&self,
		vtxoIds: Vec<String>,
		bitcoinAddress: String,
	) -> Result<Ts<OffboardResult>, JsError> {
		Ok(self.core.offboard_vtxos(vtxoIds, bitcoinAddress).await?.into_ts()?)
	}

	// -- Lightning send -------------------------------------------------------

	#[wasm_bindgen(js_name = payLightningInvoice)]
	pub async fn pay_lightning_invoice(
		&self,
		args: Ts<PayLightningInvoiceArgs>,
	) -> Result<Ts<LightningSendStatus>, JsError> {
		let args = args.to_rust()?;
		Ok(self
			.core
			.pay_lightning_invoice(args.invoice, args.amountSats, args.wait.unwrap_or(false), args.retryForSecs)
			.await?.into_ts()?)
	}

	#[wasm_bindgen(js_name = payLightningOffer)]
	pub async fn pay_lightning_offer(
		&self,
		args: Ts<PayLightningOfferArgs>,
	) -> Result<Ts<LightningSendStatus>, JsError> {
		let args = args.to_rust()?;
		Ok(self
			.core
			.pay_lightning_offer(args.offer, args.amountSats, args.wait.unwrap_or(false), args.retryForSecs)
			.await?.into_ts()?)
	}

	/// Pay to a Lightning Address (`user@domain`), resolved via LNURL-pay.
	///
	/// The LNURL endpoint is fetched with the browser's `fetch`, so it must
	/// allow cross-origin requests (and the page's CSP `connect-src` must
	/// permit it).
	#[wasm_bindgen(js_name = payLightningAddress)]
	pub async fn pay_lightning_address(
		&self,
		args: Ts<PayLightningAddressArgs>,
	) -> Result<Ts<LightningSendStatus>, JsError> {
		let args = args.to_rust()?;
		Ok(self
			.core
			.pay_lightning_address(
				args.lightningAddress,
				args.amountSats,
				args.comment,
				args.wait.unwrap_or(false),
				args.retryForSecs,
			)
			.await?.into_ts()?)
	}

	/// Pay a raw LNURL-pay link (`lnurl1…`). Errors if the link decodes to a
	/// non-pay LNURL (auth, withdraw, channel).
	///
	/// Same cross-origin caveat as `payLightningAddress`.
	#[wasm_bindgen(js_name = payLnurl)]
	pub async fn pay_lnurl(&self, args: Ts<PayLnurlArgs>) -> Result<Ts<LightningSendStatus>, JsError> {
		let args = args.to_rust()?;
		Ok(self
			.core
			.pay_lnurl(
				args.lnurl,
				args.amountSats,
				args.comment,
				args.wait.unwrap_or(false),
				args.retryForSecs,
			)
			.await?.into_ts()?)
	}

	#[wasm_bindgen(js_name = checkLightningPayment)]
	pub async fn check_lightning_payment(
		&self,
		args: Ts<CheckLightningPaymentArgs>,
	) -> Result<Ts<LightningSendStatus>, JsError> {
		let args = args.to_rust()?;
		Ok(self.core.check_lightning_payment(args.paymentHash, args.wait.unwrap_or(false)).await?.into_ts()?)
	}

	#[wasm_bindgen(js_name = lightningSendState)]
	pub async fn lightning_send_state(
		&self,
		paymentHash: String,
	) -> Result<Ts<LightningSendStatus>, JsError> {
		Ok(self.core.lightning_send_state(paymentHash).await?.into_ts()?)
	}

	#[wasm_bindgen(js_name = isInvoicePaid)]
	pub async fn is_invoice_paid(&self, paymentHash: String) -> Result<bool, JsError> {
		Ok(self.core.is_invoice_paid(paymentHash).await?)
	}

	#[wasm_bindgen(js_name = pendingLightningSends)]
	pub async fn pending_lightning_sends(&self) -> Result<Vec<Ts<LightningSend>>, JsError> {
		Ok(self.core.pending_lightning_sends().await?.into_iter().map(|v| v.into_ts()).collect::<Result<Vec<_>, _>>()?)
	}

	#[wasm_bindgen(js_name = stuckFailedLightningSends)]
	pub async fn stuck_failed_lightning_sends(&self) -> Result<Vec<Ts<LightningSend>>, JsError> {
		Ok(self.core.stuck_failed_lightning_sends().await?.into_iter().map(|v| v.into_ts()).collect::<Result<Vec<_>, _>>()?)
	}

	#[wasm_bindgen(js_name = allowLightningSendToExit)]
	pub async fn allow_lightning_send_to_exit(
		&self,
		paymentHash: String,
	) -> Result<(), JsError> {
		Ok(self.core.allow_lightning_send_to_exit(paymentHash).await?)
	}

	// -- Lightning receive ----------------------------------------------------

	#[wasm_bindgen(js_name = bolt11Invoice)]
	pub async fn bolt11_invoice(
		&self,
		args: Ts<Bolt11InvoiceArgs>,
	) -> Result<Ts<LightningInvoice>, JsError> {
		let args = args.to_rust()?;
		Ok(self.core.bolt11_invoice(args.amountSats, args.description, args.token, args.expirySecs).await?.into_ts()?)
	}

	/// Create an invoice whose claimed VTXO is delivered to `claimDestination`
	/// (an Ark address), letting that wallet receive while offline.
	///
	/// The claim is signed directly to that address's own policy, so this wallet
	/// has no custodial control and cannot redirect the payment. It can still
	/// strand it: delivering the signed output to the destination's mailbox is a
	/// separate step only this wallet can perform, and the recipient has no
	/// independent way to recover the funds until it happens. Delivery resumes
	/// automatically on restart, so a crash recovers on its own — but running
	/// this for someone else means they trust you to stay online and eventually
	/// deliver, not that they trust you with custody.
	///
	/// A `claimDestination` owned by this wallet is claimed locally instead of
	/// going through its mailbox.
	#[wasm_bindgen(js_name = bolt11InvoiceForAddress)]
	pub async fn bolt11_invoice_for_address(
		&self,
		args: Ts<Bolt11InvoiceForAddressArgs>,
	) -> Result<Ts<LightningInvoice>, JsError> {
		let args = args.to_rust()?;
		Ok(self.core.bolt11_invoice_for_address(
			args.amountSats, args.claimDestination, args.description, args.token, args.expirySecs,
		).await?.into_ts()?)
	}

	#[wasm_bindgen(js_name = tryClaimAllLightningReceives)]
	pub async fn try_claim_all_lightning_receives(
		&self,
		args: Ts<TryClaimAllLightningReceivesArgs>,
	) -> Result<Vec<Ts<LightningReceive>>, JsError> {
		let args = args.to_rust()?;
		Ok(self.core.try_claim_all_lightning_receives(args.wait.unwrap_or(false)).await?.into_iter().map(|v| v.into_ts()).collect::<Result<Vec<_>, _>>()?)
	}

	#[wasm_bindgen(js_name = pendingLightningReceives)]
	pub async fn pending_lightning_receives(&self) -> Result<Vec<Ts<LightningReceive>>, JsError> {
		Ok(self.core.pending_lightning_receives().await?.into_iter().map(|v| v.into_ts()).collect::<Result<Vec<_>, _>>()?)
	}

	#[wasm_bindgen(js_name = claimableLightningReceiveBalanceSats)]
	pub async fn claimable_lightning_receive_balance_sats(&self) -> Result<f64, JsError> {
		Ok(self.core.claimable_lightning_receive_balance_sats().await? as f64)
	}

	/// Triage a payment hash: settled or in-progress. Errors if no lightning
	/// receive is known for this payment hash.
	#[wasm_bindgen(js_name = lightningReceiveState)]
	pub async fn lightning_receive_state(
		&self,
		paymentHash: String,
	) -> Result<Ts<LightningReceive>, JsError> {
		Ok(self.core.lightning_receive_state(paymentHash).await?.into_ts()?)
	}

	#[wasm_bindgen(js_name = tryClaimLightningReceive)]
	pub async fn try_claim_lightning_receive(
		&self,
		args: Ts<TryClaimLightningReceiveArgs>,
	) -> Result<Ts<LightningReceive>, JsError> {
		let args = args.to_rust()?;
		Ok(self.core.try_claim_lightning_receive(args.paymentHash, args.wait.unwrap_or(false)).await?.into_ts()?)
	}

	#[wasm_bindgen(js_name = cancelLightningReceive)]
	pub async fn cancel_lightning_receive(&self, paymentHash: String) -> Result<(), JsError> {
		Ok(self.core.cancel_lightning_receive(paymentHash).await?)
	}

	#[wasm_bindgen(js_name = attemptLightningReceiveExit)]
	pub async fn attempt_lightning_receive_exit(
		&self,
		paymentHash: String,
	) -> Result<(), JsError> {
		Ok(self.core.attempt_lightning_receive_exit(paymentHash).await?)
	}

	// -- Arkoor ---------------------------------------------------------------

	/// Returns the id of the movement that records the payment.
	#[wasm_bindgen(js_name = sendArkoorPayment)]
	pub async fn send_arkoor_payment(
		&self,
		arkAddress: String,
		amountSats: f64,
	) -> Result<u32, JsError> {
		Ok(self.core.send_arkoor_payment(arkAddress, amount_sats_from_js(amountSats)?).await?)
	}

	/// Whether this wallet can pay `address` out-of-round: same network and
	/// server, a supported VTXO policy, and only delivery mechanisms this bark
	/// supports. An address listing no delivery mechanism is valid. Throws only
	/// when the address does not parse.
	#[wasm_bindgen(js_name = validateArkoorAddress)]
	pub async fn validate_arkoor_address(&self, address: String) -> Result<bool, JsError> {
		Ok(self.core.validate_arkoor_address(address).await?)
	}

	/// Send `amountSats` from the offchain balance to an onchain address, as
	/// an offboard. Returns the offboard txid and its movement id.
	#[wasm_bindgen(js_name = sendOnchain)]
	pub async fn send_onchain(&self, address: String, amountSats: f64) -> Result<Ts<OffboardResult>, JsError> {
		Ok(self.core.send_onchain(address, amount_sats_from_js(amountSats)?).await?.into_ts()?)
	}

	// -- Payment requests -----------------------------------------------------

	/// Parse any payment string bark understands: a BIP 321 `bitcoin:` URI, a
	/// `lightning:` URI (any case), a BOLT11 invoice, a BOLT12 offer, a
	/// lightning address, an LNURL-pay link or LUD-17 `lnurlp://` URI, an Ark
	/// address, a bitcoin address or a hex output script. Surrounding
	/// whitespace is not trimmed.
	///
	/// Problems with a single option are reported in that option's `errors`.
	/// Throws only when nothing in the string can be paid at all.
	#[wasm_bindgen(js_name = parsePaymentRequest)]
	pub async fn parse_payment_request(
		&self,
		payment: String,
	) -> Result<Ts<PaymentRequest>, JsError> {
		Ok(self.core.parse_payment_request(payment).await?.into_ts()?)
	}

	#[wasm_bindgen(js_name = estimatePaymentFee)]
	pub async fn estimate_payment_fee(
		&self,
		args: Ts<EstimatePaymentFeeArgs>,
	) -> Result<Ts<FeeEstimate>, JsError> {
		let args = args.to_rust()?;
		Ok(self.core.estimate_payment_fee(args.method, args.amountSats).await?.into_ts()?)
	}

	/// Pay `method` over the matching rail: Ark, lightning or onchain.
	///
	/// `amountSats` is required for addresses and LNURL, and for invoices and
	/// offers without an amount (`AvailablePaymentMethod.requiresAmount`).
	/// LNURL endpoints are fetched cross-origin, as in `payLightningAddress`.
	#[wasm_bindgen(js_name = sendPayment)]
	pub async fn send_payment(
		&self,
		args: Ts<SendPaymentArgs>,
	) -> Result<Ts<PaymentResult>, JsError> {
		let args = args.to_rust()?;
		Ok(self
			.core
			.send_payment(
				args.method,
				args.amountSats,
				args.comment,
				args.wait.unwrap_or(false),
				args.retryForSecs,
			)
			.await?
			.into_ts()?)
	}

	/// Build a BIP 321 `bitcoin:` URI with a new Ark address, a new BOLT11
	/// invoice (when there is an amount) and the caller's onchain address,
	/// as `options` selects.
	#[wasm_bindgen(js_name = bip321Uri)]
	pub async fn bip321_uri(
		&self,
		options: Ts<Bip321UriOptions>,
	) -> Result<Ts<Bip321Uri>, JsError> {
		let options = options.to_rust()?;
		Ok(self.core.bip321_uri(options).await?.into_ts()?)
	}

	// -- History --------------------------------------------------------------

	pub async fn history(&self) -> Result<Vec<Ts<Movement>>, JsError> {
		Ok(self.core.history().await?.into_iter().map(|v| v.into_ts()).collect::<Result<Vec<_>, _>>()?)
	}

	#[wasm_bindgen(js_name = historyByPaymentMethod)]
	pub async fn history_by_payment_method(
		&self,
		paymentMethodType: String,
		paymentMethodValue: String,
	) -> Result<Vec<Ts<Movement>>, JsError> {
		Ok(self.core.history_by_payment_method(paymentMethodType, paymentMethodValue).await?.into_iter().map(|v| v.into_ts()).collect::<Result<Vec<_>, _>>()?)
	}

	// -- Refresh --------------------------------------------------------------

	/// Refresh the given VTXOs in the next round and wait until the round
	/// ends. Returns the status of the round, or `undefined` when nothing was
	/// refreshed. A round that fails or is canceled returns an error.
	#[wasm_bindgen(js_name = refreshVtxos)]
	pub async fn refresh_vtxos(
		&self,
		vtxoIds: Vec<String>,
	) -> Result<Option<Ts<RoundStatus>>, JsError> {
		Ok(self.core.refresh_vtxos(vtxoIds).await?.map(|v| v.into_ts()).transpose()?)
	}

	/// Refresh the VTXOs that need it, as the config's `autoRefreshStrategy`
	/// says. Returns the refresh it made, or `undefined` when nothing was
	/// refreshed. A self-signed round that fails or is canceled returns an
	/// error.
	#[wasm_bindgen(js_name = maintenanceRefresh)]
	pub async fn maintenance_refresh(&self) -> Result<Option<Ts<MaintenanceRefresh>>, JsError> {
		Ok(self.core.maintenance_refresh().await?.map(|v| v.into_ts()).transpose()?)
	}

	#[wasm_bindgen(js_name = refreshVtxosDelegated)]
	pub async fn refresh_vtxos_delegated(
		&self,
		vtxoIds: Vec<String>,
	) -> Result<Option<Ts<RoundState>>, JsError> {
		Ok(self.core.refresh_vtxos_delegated(vtxoIds).await?.map(|v| v.into_ts()).transpose()?)
	}

	/// Schedule a delegated refresh for `scheduledHeight` instead of the next
	/// round. The refresh fee is priced against the VTXO's remaining lifetime at
	/// that height, and the server charges less the closer a VTXO is to expiry,
	/// so scheduling further out never costs more than refreshing now.
	#[wasm_bindgen(js_name = refreshVtxosScheduled)]
	pub async fn refresh_vtxos_scheduled(
		&self,
		vtxoIds: Vec<String>,
		scheduledHeight: u32,
	) -> Result<Option<Ts<RoundState>>, JsError> {
		Ok(self.core.refresh_vtxos_scheduled(vtxoIds, scheduledHeight).await?.map(|v| v.into_ts()).transpose()?)
	}

	// -- Recovery -------------------------------------------------------------

	/// Recover the given VTXO ids from the server, importing the ones this
	/// wallet owns that are still spendable. Use it to retry ids a previous
	/// recovery reported as `failed` or `abandoned`.
	///
	/// Fails while a recovery from seed is being driven, as both work on the
	/// same locked VTXOs.
	///
	/// `gapLimit` overrides `vtxoKeyGapLimit` from the wallet config for the key
	/// scan that decides which of `vtxoIds` this wallet owns. Widen it to reach
	/// ids a previous scan bucketed as `foreign`.
	#[wasm_bindgen(js_name = recoverVtxos)]
	pub async fn recover_vtxos(
		&self,
		vtxoIds: Vec<String>,
		gapLimit: Option<u32>,
	) -> Result<Ts<RecoveryReport>, JsError> {
		Ok(self.core.recover_vtxos(vtxoIds, gapLimit).await?.into_ts()?)
	}

	/// Outcome of the recovery from seed as `open` saw it. A snapshot: it
	/// does not change after open, see `pendingRecovery` for the live state.
	///
	/// Recovery starts on the open that creates the wallet locally, unless
	/// `skipRecovery` is set. A later open reports `in-progress` while that
	/// recovery is not done, and `not-run` otherwise. `failed` means the
	/// recovery could not be started or read back — bark logs that and lets
	/// open succeed — so funds may be missing. `in-progress` means it stopped
	/// before it was done; every sync resumes it. `completed` carries the
	/// final report, and `isComplete === false` there means funds may still be
	/// missing.
	#[wasm_bindgen(js_name = recoveryStatus)]
	pub fn recovery_status(&self) -> Result<Ts<RecoveryStatus>, JsError> {
		Ok(self.core.recovery_status().into_ts()?)
	}

	/// The report of the recovery from seed as `open` saw it, or `undefined`
	/// if it did not run or failed. Use `recoveryStatus` to tell these apart.
	#[wasm_bindgen(js_name = recoveryReport)]
	pub fn recovery_report(&self) -> Result<Option<Ts<RecoveryReport>>, JsError> {
		Ok(self.core.recovery_report().map(|v| v.into_ts()).transpose()?)
	}

	/// The report of the recovery from seed in progress, or `undefined` once
	/// it is done (or if none ever ran). Its `failed` VTXOs are the ones still
	/// missing: they are kept locked until the server gives their status.
	///
	/// When a recovery resumed after open is done, bark only logs its final
	/// report; it cannot be read here. VTXOs it gave up on (`abandoned`) stay
	/// locked, so they still show in `vtxos`.
	#[wasm_bindgen(js_name = pendingRecovery)]
	pub async fn pending_recovery(&self) -> Result<Option<Ts<RecoveryReport>>, JsError> {
		Ok(self.core.pending_recovery().await?.map(|v| v.into_ts()).transpose()?)
	}

	/// Drive the recovery from seed in progress, if any, until it is done or
	/// parks again. Does nothing while another drive holds its lock.
	///
	/// This already runs as part of `sync`; call it to resume the recovery on
	/// demand.
	#[wasm_bindgen(js_name = syncPendingRecovery)]
	pub async fn sync_pending_recovery(&self) -> Result<(), JsError> {
		Ok(self.core.sync_pending_recovery().await?)
	}

	// -- Info -----------------------------------------------------------------

	pub async fn properties(&self) -> Result<Ts<WalletProperties>, JsError> {
		Ok(self.core.properties().await?.into_ts()?)
	}

	pub fn fingerprint(&self) -> String {
		self.core.fingerprint()
	}

	pub async fn network(&self) -> Result<Ts<Network>, JsError> {
		Ok(self.core.network().await?.into_ts()?)
	}

	pub fn config(&self) -> Result<Ts<Config>, JsError> {
		Ok(self.core.config().into_ts()?)
	}

	#[wasm_bindgen(js_name = arkInfo)]
	pub async fn ark_info(&self) -> Result<Option<Ts<ArkInfo>>, JsError> {
		Ok(self.core.ark_info().await.map(|v| v.into_ts()).transpose()?)
	}

	#[wasm_bindgen(js_name = nextRoundStartTime)]
	pub async fn next_round_start_time(&self) -> Result<f64, JsError> {
		Ok(self.core.next_round_start_time().await? as f64)
	}

	// -- Boarding -------------------------------------------------------------

	/// Board `amountSats` from the onchain wallet.
	///
	/// `expiryHeight` sets the block height at which the board VTXO expires.
	/// It defaults to `boardLifetime` from the wallet config blocks from the
	/// tip, capped at the server's VTXO lifetime; an expiry beyond that
	/// lifetime, or too close to the tip to confirm and register in time, is
	/// refused.
	#[wasm_bindgen(js_name = boardAmount)]
	pub async fn board_amount(
		&self,
		amountSats: f64,
		expiryHeight: Option<u32>,
	) -> Result<Ts<PendingBoard>, JsError> {
		Ok(self.core.board_amount(amount_sats_from_js(amountSats)?, expiryHeight).await?.into_ts()?)
	}

	/// Board all funds of the onchain wallet. See `boardAmount` for
	/// `expiryHeight`.
	#[wasm_bindgen(js_name = boardAll)]
	pub async fn board_all(&self, expiryHeight: Option<u32>) -> Result<Ts<PendingBoard>, JsError> {
		Ok(self.core.board_all(expiryHeight).await?.into_ts()?)
	}

	/// Derive a fresh key, open a board cosign session with the server and
	/// return the address to fund a board with from elsewhere, e.g. as a
	/// payjoin receiver. Pass the returned info to `boardPsbt` with the
	/// funding PSBT, before anyone broadcasts the funding transaction. See
	/// `boardAmount` for `expiryHeight`.
	#[wasm_bindgen(js_name = boardFundingAddress)]
	pub async fn board_funding_address(
		&self,
		expiryHeight: Option<u32>,
	) -> Result<Ts<BoardFundingInfo>, JsError> {
		Ok(self.core.board_funding_address(expiryHeight).await?.into_ts()?)
	}

	/// Rebuild the funding info of a funding address made before
	/// `BoardFundingInfo` carried `userPubkey`, from the `keypairIndex` and
	/// `expiryHeight` stored alongside it.
	///
	/// Only for boards funded through the old `boardFundingAddress`. If the
	/// server's key or exit delta changed since, the rebuilt address won't
	/// match and `boardPsbt` refuses the PSBT.
	#[wasm_bindgen(js_name = legacyBoardFundingAddress)]
	pub async fn legacy_board_funding_address(
		&self,
		keypairIndex: u32,
		expiryHeight: u32,
	) -> Result<Ts<BoardFundingInfo>, JsError> {
		Ok(self
			.core
			.legacy_board_funding_address(keypairIndex, expiryHeight)
			.await?.into_ts()?)
	}

	/// Board from a funding PSBT paying the address of `funding`, made by
	/// `boardFundingAddress`.
	///
	/// A finalized PSBT is broadcast by bark; an unfinalized one leaves the
	/// broadcast to another party and bark waits for the transaction to
	/// appear. Nobody may broadcast the funding transaction before this
	/// returns.
	///
	/// The board commits to the PSBT's txid, and the server accepts one
	/// cosign request per board cosign session. For a changed funding
	/// transaction, make a new funding address and PSBT.
	///
	/// Fails once `funding` is too close to its expiry height; make a new
	/// funding address then.
	#[wasm_bindgen(js_name = boardPsbt)]
	pub async fn board_psbt(
		&self,
		psbtBase64: String,
		funding: Ts<BoardFundingInfo>,
	) -> Result<Ts<PendingBoard>, JsError> {
		let funding = funding.to_rust()?;
		Ok(self.core.board_psbt(psbtBase64, funding).await?.into_ts()?)
	}

	#[wasm_bindgen(js_name = syncPendingBoards)]
	pub async fn sync_pending_boards(&self) -> Result<(), JsError> {
		Ok(self.core.sync_pending_boards().await?)
	}

	#[wasm_bindgen(js_name = pendingBoards)]
	pub async fn pending_boards(&self) -> Result<Vec<Ts<PendingBoard>>, JsError> {
		Ok(self.core.pending_boards().await?.into_iter().map(|v| v.into_ts()).collect::<Result<Vec<_>, _>>()?)
	}

	#[wasm_bindgen(js_name = pendingBoardVtxos)]
	pub async fn pending_board_vtxos(&self) -> Result<Vec<Ts<Vtxo>>, JsError> {
		Ok(self.core.pending_board_vtxos().await?.into_iter().map(|v| v.into_ts()).collect::<Result<Vec<_>, _>>()?)
	}

	#[wasm_bindgen(js_name = pendingRoundInputVtxos)]
	pub async fn pending_round_input_vtxos(&self) -> Result<Vec<Ts<Vtxo>>, JsError> {
		Ok(self.core.pending_round_input_vtxos().await?.into_iter().map(|v| v.into_ts()).collect::<Result<Vec<_>, _>>()?)
	}

	#[wasm_bindgen(js_name = pendingLightningSendVtxos)]
	pub async fn pending_lightning_send_vtxos(&self) -> Result<Vec<Ts<Vtxo>>, JsError> {
		Ok(self.core.pending_lightning_send_vtxos().await?.into_iter().map(|v| v.into_ts()).collect::<Result<Vec<_>, _>>()?)
	}

	// -- VTXO locking ---------------------------------------------------------

	#[wasm_bindgen(js_name = lockVtxos)]
	pub async fn lock_vtxos(&self, args: Ts<LockVtxosArgs>) -> Result<(), JsError> {
		let args = args.to_rust()?;
		Ok(self.core.lock_vtxos(args.vtxoIds, args.holder).await?)
	}

	#[wasm_bindgen(js_name = unlockVtxos)]
	pub async fn unlock_vtxos(&self, args: Ts<UnlockVtxosArgs>) -> Result<(), JsError> {
		let args = args.to_rust()?;
		Ok(self.core.unlock_vtxos(args.vtxoIds, args.expectedHolder).await?)
	}

	// -- Exits ----------------------------------------------------------------

	#[wasm_bindgen(js_name = startExitForEntireWallet)]
	pub async fn start_exit_for_entire_wallet(&self) -> Result<(), JsError> {
		Ok(self.core.start_exit_for_entire_wallet().await?)
	}

	#[wasm_bindgen(js_name = syncExits)]
	pub async fn sync_exits(&self) -> Result<(), JsError> {
		Ok(self.core.sync_exits().await?)
	}

	/// Progress the emergency exits. Pays the CPFP fees from the onchain wallet.
	///
	/// When `runDaemon` is false, call `OnchainWallet.sync` first.
	#[wasm_bindgen(js_name = progressExits)]
	pub async fn progress_exits(
		&self,
		args: Ts<ProgressExitsArgs>,
	) -> Result<Vec<Ts<ExitProgressStatus>>, JsError> {
		let args = args.to_rust()?;
		Ok(self.core.progress_exits(args.feeRateSatPerVb).await?.into_iter().map(|v| v.into_ts()).collect::<Result<Vec<_>, _>>()?)
	}

	#[wasm_bindgen(js_name = startExitForVtxos)]
	pub async fn start_exit_for_vtxos(&self, vtxoIds: Vec<String>) -> Result<(), JsError> {
		Ok(self.core.start_exit_for_vtxos(vtxoIds).await?)
	}

	#[wasm_bindgen(js_name = startExitForVtxosIncludingNonStandard)]
	pub async fn start_exit_for_vtxos_including_non_standard(
		&self,
		vtxoIds: Vec<String>,
	) -> Result<(), JsError> {
		Ok(self.core.start_exit_for_vtxos_including_non_standard(vtxoIds).await?)
	}

	#[wasm_bindgen(js_name = cancelExit)]
	pub async fn cancel_exit(&self, vtxoId: String) -> Result<Ts<ExitCancelResult>, JsError> {
		Ok(self.core.cancel_exit(vtxoId).await?.into_ts()?)
	}

	#[wasm_bindgen(js_name = listClaimableExits)]
	pub async fn list_claimable_exits(&self) -> Result<Vec<Ts<ExitVtxo>>, JsError> {
		Ok(self.core.list_claimable_exits().await?.into_iter().map(|v| v.into_ts()).collect::<Result<Vec<_>, _>>()?)
	}

	#[wasm_bindgen(js_name = getExitVtxos)]
	pub async fn get_exit_vtxos(&self) -> Result<Vec<Ts<ExitVtxo>>, JsError> {
		Ok(self.core.get_exit_vtxos().await?.into_iter().map(|v| v.into_ts()).collect::<Result<Vec<_>, _>>()?)
	}

	/// Status of every exit this wallet ever started, live and finished.
	#[wasm_bindgen(js_name = listAllExits)]
	pub async fn list_all_exits(&self, args: Ts<ListExitsArgs>) -> Result<Vec<Ts<ExitTransactionStatus>>, JsError> {
		let args = args.to_rust()?;
		Ok(self.core.list_all_exits(
			args.includeHistory.unwrap_or(false), args.includeTransactions.unwrap_or(false),
		).await?.into_iter().map(|v| v.into_ts()).collect::<Result<Vec<_>, _>>()?)
	}

	/// Status of the exits that are still progressing.
	#[wasm_bindgen(js_name = listLiveExits)]
	pub async fn list_live_exits(&self, args: Ts<ListExitsArgs>) -> Result<Vec<Ts<ExitTransactionStatus>>, JsError> {
		let args = args.to_rust()?;
		Ok(self.core.list_live_exits(
			args.includeHistory.unwrap_or(false), args.includeTransactions.unwrap_or(false),
		).await?.into_iter().map(|v| v.into_ts()).collect::<Result<Vec<_>, _>>()?)
	}

	/// Status of the exits in a terminal state. They stay queryable after
	/// completion.
	#[wasm_bindgen(js_name = listFinishedExits)]
	pub async fn list_finished_exits(&self, args: Ts<ListExitsArgs>) -> Result<Vec<Ts<ExitTransactionStatus>>, JsError> {
		let args = args.to_rust()?;
		Ok(self.core.list_finished_exits(
			args.includeHistory.unwrap_or(false), args.includeTransactions.unwrap_or(false),
		).await?.into_iter().map(|v| v.into_ts()).collect::<Result<Vec<_>, _>>()?)
	}

	#[wasm_bindgen(js_name = hasPendingExits)]
	pub async fn has_pending_exits(&self) -> Result<bool, JsError> {
		Ok(self.core.has_pending_exits().await?)
	}

	#[wasm_bindgen(js_name = pendingExitsTotalSats)]
	pub async fn pending_exits_total_sats(&self) -> Result<f64, JsError> {
		Ok(self.core.pending_exits_total_sats().await? as f64)
	}

	#[wasm_bindgen(js_name = drainExits)]
	pub async fn drain_exits(&self, args: Ts<DrainExitsArgs>) -> Result<Ts<ExitClaimTransaction>, JsError> {
		let args = args.to_rust()?;
		Ok(self
			.core
			.drain_exits(
				args.vtxoIds,
				args.drainAll.unwrap_or(false),
				args.address,
				args.feeRateSatPerVb,
			)
			.await?.into_ts()?)
	}

	#[wasm_bindgen(js_name = allExitsClaimableAtHeight)]
	pub async fn all_exits_claimable_at_height(&self) -> Result<Option<u32>, JsError> {
		Ok(self.core.all_exits_claimable_at_height().await?)
	}

	#[wasm_bindgen(js_name = getExitStatus)]
	pub async fn get_exit_status(
		&self,
		args: Ts<GetExitStatusArgs>,
	) -> Result<Option<Ts<ExitTransactionStatus>>, JsError> {
		let args = args.to_rust()?;
		Ok(self.core.get_exit_status(args.vtxoId, args.includeHistory, args.includeTransactions).await?.map(|v| v.into_ts()).transpose()?)
	}

	#[wasm_bindgen(js_name = signExitClaimInputs)]
	pub async fn sign_exit_claim_inputs(&self, psbtBase64: String) -> Result<String, JsError> {
		Ok(self.core.sign_exit_claim_inputs(psbtBase64).await?)
	}

	/// Sign, without broadcasting, the CPFP child of every exit transaction
	/// that still needs broadcasting to emergency-exit the given VTXOs, for as
	/// long as confirmed onchain funds last. Mirrors bark-rest
	/// `POST /exits/presign`.
	///
	/// Omit `vtxoIds` to presign every spendable VTXO; an empty list presigns
	/// nothing. `feeRateSatPerVb` defaults to the chain's fast rate. Syncs the
	/// onchain wallet and exits first.
	///
	/// Execute the result wave by wave: broadcast a wave's packages together
	/// and wait for them, and its `inMempool` transactions, to confirm before
	/// the next. No funds are reserved, so a later onchain spend can
	/// invalidate the children. The children are signed: store the result
	/// securely.
	#[wasm_bindgen(js_name = presignEmergencyExit)]
	pub async fn presign_emergency_exit(
		&self,
		args: Ts<PresignEmergencyExitArgs>,
	) -> Result<Ts<PresignedExits>, JsError> {
		let args = args.to_rust()?;
		Ok(self
			.core
			.presign_emergency_exit(args.vtxoIds, args.feeRateSatPerVb)
			.await?.into_ts()?)
	}

	/// List every exit transaction of the given VTXOs still awaiting
	/// confirmation, so anyone can broadcast the exits on the user's behalf.
	/// Mirrors bark-rest `GET /exits/remaining`.
	///
	/// Omit `vtxoIds` to cover every spendable VTXO; an empty list covers
	/// nothing. Read-only: signs nothing and never touches the onchain wallet.
	/// Statuses of started exits reflect the last `syncExits`.
	#[wasm_bindgen(js_name = remainingExitTransactions)]
	pub async fn remaining_exit_transactions(
		&self,
		args: Ts<RemainingExitTransactionsArgs>,
	) -> Result<Ts<RemainingExitTransactions>, JsError> {
		let args = args.to_rust()?;
		Ok(self
			.core
			.remaining_exit_transactions(args.vtxoIds)
			.await?.into_ts()?)
	}

	// -- Rounds ---------------------------------------------------------------

	#[wasm_bindgen(js_name = pendingRoundStates)]
	pub async fn pending_round_states(&self) -> Result<Vec<Ts<RoundState>>, JsError> {
		Ok(self.core.pending_round_states().await?.into_iter().map(|v| v.into_ts()).collect::<Result<Vec<_>, _>>()?)
	}

	#[wasm_bindgen(js_name = cancelPendingRound)]
	pub async fn cancel_pending_round(&self, roundId: u32) -> Result<(), JsError> {
		Ok(self.core.cancel_pending_round(roundId).await?)
	}

	#[wasm_bindgen(js_name = cancelAllPendingRounds)]
	pub async fn cancel_all_pending_rounds(&self) -> Result<(), JsError> {
		Ok(self.core.cancel_all_pending_rounds().await?)
	}

	#[wasm_bindgen(js_name = progressPendingRounds)]
	pub async fn progress_pending_rounds(&self) -> Result<(), JsError> {
		Ok(self.core.progress_pending_rounds().await?)
	}

	// -- Server ---------------------------------------------------------------

	#[wasm_bindgen(js_name = reconnectServer)]
	pub async fn reconnect_server(&self) -> Result<(), JsError> {
		Ok(self.core.reconnect_server().await?)
	}

	// -- VTXO Expiry & Refresh Scheduling ------------------------------------

	#[wasm_bindgen(js_name = getFirstExpiringVtxoBlockheight)]
	pub async fn get_first_expiring_vtxo_blockheight(&self) -> Result<Option<u32>, JsError> {
		Ok(self.core.get_first_expiring_vtxo_blockheight().await?)
	}

	#[wasm_bindgen(js_name = getNextRequiredRefreshBlockheight)]
	pub async fn get_next_required_refresh_blockheight(&self) -> Result<Option<u32>, JsError> {
		Ok(self.core.get_next_required_refresh_blockheight().await?)
	}

	// -- Broadcast ------------------------------------------------------------

	#[wasm_bindgen(js_name = broadcastTx)]
	pub async fn broadcast_tx(&self, txHex: String) -> Result<String, JsError> {
		Ok(self.core.broadcast_tx(txHex).await?)
	}

	// -- Mailbox --------------------------------------------------------------

	#[wasm_bindgen(js_name = mailboxIdentifier)]
	pub fn mailbox_identifier(&self) -> Result<String, JsError> {
		Ok(self.core.mailbox_identifier()?)
	}

	/// The network, mailbox id and VTXO xpub, as `bark debug-info` prints
	/// them. Users can share this in support requests.
	#[wasm_bindgen(js_name = debugInfo)]
	pub async fn debug_info(&self) -> Result<Ts<DebugInfo>, JsError> {
		Ok(self.core.debug_info().await?.into_ts()?)
	}

	/// Create a hex-encoded authorization that lets whoever holds it read this
	/// wallet's mailbox from the Ark server for `expirySecs` from now, so 86400
	/// for 24 hours. An authorization cannot be revoked early, so keep the
	/// window short.
	#[wasm_bindgen(js_name = mailboxAuthorization)]
	pub fn mailbox_authorization(&self, expirySecs: u32) -> Result<String, JsError> {
		Ok(self.core.mailbox_authorization(expirySecs)?)
	}

	// -- VTXO Import / Export -------------------------------------------------

	/// Import a VTXO from its serialized form (hex or base64).
	///
	/// The VTXO is stored in the state the server reports for it, so one that
	/// was already spent is recorded as spent rather than refused. Pass `args`
	/// to widen the key-scan gap limit, skip the server status check, or allow
	/// partial success; omit it for the defaults.
	#[wasm_bindgen(js_name = importVtxo)]
	pub async fn import_vtxo(
		&self,
		encodedVtxo: String,
		args: Option<Ts<ImportVtxoArgs>>,
	) -> Result<(), JsError> {
		let args = args.map(|v| v.to_rust()).transpose()?;
		Ok(self.core.import_vtxo(encodedVtxo, args).await?)
	}

	/// Import several VTXOs (hex or base64) under a single key scan and a
	/// single write, which is why this is not just a loop over `importVtxo`.
	///
	/// Returns the ids now held — whether this call stored them or found them
	/// already present — so a failed batch can be retried. One VTXO that cannot
	/// be imported discards the whole batch unless `args.allowPartial` is set,
	/// in which case the ones that did import are kept.
	#[wasm_bindgen(js_name = importVtxos)]
	pub async fn import_vtxos(
		&self,
		encodedVtxos: Vec<String>,
		args: Option<Ts<ImportVtxoArgs>>,
	) -> Result<Vec<String>, JsError> {
		let args = args.map(|v| v.to_rust()).transpose()?;
		Ok(self.core.import_vtxos(encodedVtxos, args).await?)
	}

	/// Hex-encoded serialization of the full VTXO (genesis chain included),
	/// re-importable via `importVtxo`. Mirrors bark-rest `GET /vtxos/{id}/encoded`.
	#[wasm_bindgen(js_name = vtxoEncoded)]
	pub async fn vtxo_encoded(&self, vtxoId: String) -> Result<String, JsError> {
		Ok(self.core.vtxo_encoded(vtxoId).await?)
	}

	// -- Fee Estimation -------------------------------------------------------

	#[wasm_bindgen(js_name = estimateBoardFee)]
	pub async fn estimate_board_fee(&self, amountSats: f64) -> Result<Ts<FeeEstimate>, JsError> {
		Ok(self.core.estimate_board_fee(amount_sats_from_js(amountSats)?).await?.into_ts()?)
	}

	#[wasm_bindgen(js_name = estimateOffboardFee)]
	pub async fn estimate_offboard_fee(
		&self,
		address: String,
		vtxoIds: Vec<String>,
	) -> Result<Ts<FeeEstimate>, JsError> {
		Ok(self.core.estimate_offboard_fee(address, vtxoIds).await?.into_ts()?)
	}

	#[wasm_bindgen(js_name = estimateRefreshFee)]
	pub async fn estimate_refresh_fee(&self, vtxoIds: Vec<String>) -> Result<Ts<FeeEstimate>, JsError> {
		Ok(self.core.estimate_refresh_fee(vtxoIds).await?.into_ts()?)
	}

	#[wasm_bindgen(js_name = estimateLightningSendFee)]
	pub async fn estimate_lightning_send_fee(
		&self,
		amountSats: f64,
	) -> Result<Ts<FeeEstimate>, JsError> {
		Ok(self.core.estimate_lightning_send_fee(amount_sats_from_js(amountSats)?).await?.into_ts()?)
	}

	#[wasm_bindgen(js_name = estimateLightningReceiveFee)]
	pub async fn estimate_lightning_receive_fee(
		&self,
		amountSats: f64,
	) -> Result<Ts<FeeEstimate>, JsError> {
		Ok(self.core.estimate_lightning_receive_fee(amount_sats_from_js(amountSats)?).await?.into_ts()?)
	}

	#[wasm_bindgen(js_name = estimateArkoorPaymentFee)]
	pub async fn estimate_arkoor_payment_fee(
		&self,
		amountSats: f64,
	) -> Result<Ts<FeeEstimate>, JsError> {
		Ok(self.core.estimate_arkoor_payment_fee(amount_sats_from_js(amountSats)?).await?.into_ts()?)
	}

	#[wasm_bindgen(js_name = estimateOffboardAllFee)]
	pub async fn estimate_offboard_all_fee(&self, address: String) -> Result<Ts<FeeEstimate>, JsError> {
		Ok(self.core.estimate_offboard_all_fee(address).await?.into_ts()?)
	}

	#[wasm_bindgen(js_name = estimateSendOnchainFee)]
	pub async fn estimate_send_onchain_fee(
		&self,
		address: String,
		amountSats: f64,
	) -> Result<Ts<FeeEstimate>, JsError> {
		Ok(self.core.estimate_send_onchain_fee(address, amount_sats_from_js(amountSats)?).await?.into_ts()?)
	}

	/// Estimate the onchain cost of unilaterally (emergency) exiting VTXOs.
	/// Mirrors bark-rest `GET /exits/fee`.
	///
	/// Pass an empty `vtxoIds` to price exiting the whole wallet (every
	/// spendable VTXO). `feeRateSatPerVb` applies to both legs; omit it to use
	/// the chain's fast rate for the broadcast leg and regular rate for the
	/// claim leg. `destination` only affects the claim transaction's weight.
	/// `feeMargin` scales the broadcast leg (finite and non-negative; default
	/// 1.2).
	///
	/// Already-confirmed exit transactions cost nothing. The estimate never
	/// reads the onchain wallet, so it works before the wallet holds funds.
	#[wasm_bindgen(js_name = estimateEmergencyExitFee)]
	pub async fn estimate_emergency_exit_fee(
		&self,
		vtxoIds: Vec<String>,
		feeRateSatPerVb: Option<f64>,
		destination: Option<String>,
		feeMargin: Option<f64>,
	) -> Result<Ts<EmergencyExitFeeEstimate>, JsError> {
		let fee_rate = feeRateSatPerVb.map(fee_rate_sat_per_vb_from_js).transpose()?;
		Ok(self
			.core
			.estimate_emergency_exit_fee(vtxoIds, fee_rate, destination, feeMargin)
			.await?.into_ts()?)
	}

	// -- Notifications --------------------------------------------------------

	pub fn notifications(&self) -> NotificationHolder {
		NotificationHolder::new(self.core.inner())
	}

	// -- Daemon ---------------------------------------------------------------

	/// Start the background daemon, which drives mailbox messages, round
	/// events, server-connection checks and periodic syncs.
	///
	/// Only needed when the wallet was opened with `runDaemon: false`; opening
	/// with the default already starts it. Calling this while the daemon is
	/// already running is a no-op.
	#[wasm_bindgen(js_name = runDaemon)]
	pub fn run_daemon(&self) -> Result<(), JsError> {
		Ok(self.core.start_daemon()?)
	}

	/// Wake the background daemon: restart it on a new connection to the
	/// Ark server, or start it when it isn't running. Call this when the
	/// page becomes visible again, as the connection may have died while
	/// the browser suspended the page, without the daemon noticing for over
	/// a minute.
	///
	/// This returns at once. The new daemon gives the previous one a few
	/// seconds to finish its work in flight and aborts what is left. While
	/// `stopDaemonWait` waits, the daemon starts once that is done.
	#[wasm_bindgen(js_name = wakeDaemon)]
	pub fn wake_daemon(&self) -> Result<(), JsError> {
		Ok(self.core.wake_daemon()?)
	}

	/// Stop the background daemon. A no-op when it isn't running.
	///
	/// Nothing drives the mailbox afterwards: call `sync` (or wake the
	/// daemon with `wakeDaemon`) to pick up incoming payments.
	///
	/// This also happens automatically on `free()`.
	#[wasm_bindgen(js_name = stopDaemon)]
	pub fn stop_daemon(&self) {
		self.core.stop_daemon();
	}

	/// Stop the background daemon. In the browser bark cancels the daemon but
	/// cannot wait for it to finish, so unlike natively it may still be
	/// running when this resolves. No-op when no daemon is running.
	#[wasm_bindgen(js_name = stopDaemonWait)]
	pub async fn stop_daemon_wait(&self) -> Result<(), JsError> {
		Ok(self.core.stop_daemon_wait().await?)
	}
}
