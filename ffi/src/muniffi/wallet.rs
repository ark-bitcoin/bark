use std::sync::Arc;

use anyhow::Context;

use crate::{types, Error};
use crate::config::Config;
use crate::core::notification::NotificationHolder;
use crate::core::wallet::{Wallet as CoreWallet, OpenArgs as CoreOpenArgs};
use crate::types::Network;
use crate::muniffi::db::{open_sqlite_db, resolve_datadir};
use crate::muniffi::onchain::OnchainWallet;
use crate::muniffi::runtime::run_async;

/// Arguments for [`Wallet::open`], mirroring [`bark::OpenWalletArgs`].
///
/// `datadir` and `onchain` have no default. The other fields have one, except
/// in Go, where a `bool` field that is not set is `false`.
#[derive(uniffi::Record)]
pub struct WalletOpenArgs {
	/// Whether to run the background daemon
	///
	/// The daemon syncs the wallet, refreshes VTXOs that are close to expiry
	/// as the config's `auto_refresh_strategy` says, and progresses emergency
	/// exits. When disabled, nothing does this in the background. Call `sync`
	/// regularly: it keeps a refresh scheduled with the Ark server for each
	/// VTXO, which runs before the VTXO expires. Call `maintenance` to refresh
	/// VTXOs that are close to expiry, and call `progress_exits` while an
	/// emergency exit is in progress. Call `OnchainWallet::sync` before
	/// `progress_exits`.
	///
	/// Default: true
	#[uniffi(default = true)]
	pub run_daemon: bool,

	/// The data directory to use for this wallet: a filesystem path or a
	/// `file://` URI (such as Expo's `Directory.uri`)
	pub datadir: String,

	/// The onchain wallet to use, if any
	///
	/// Default: none
	pub onchain: Option<Arc<OnchainWallet>>,

	/// Whether to create a new wallet if no wallet exists
	///
	///  Default: true
	#[uniffi(default = true)]
	pub create_if_not_exists: bool,

	/// Whether to create a new wallet even if the Ark server cannot be reached
	///
	/// Default: false
	#[uniffi(default = false)]
	pub create_without_server: bool,

	/// Whether to skip the recovery from seed
	///
	/// The recovery starts on the open that creates the wallet locally, makes
	/// network calls, and resumes on every sync until it is done; its outcome
	/// is available from `Wallet::recovery_status`. Set this to open without
	/// it.
	///
	/// Default: false
	#[uniffi(default = false)]
	pub skip_recovery: bool,
}

/// UniFFI-facing Bark wallet.
///
/// Wraps `core::Wallet` and adds:
/// - `run_async` runtime offload on every entry point
/// - daemon shutdown on drop
/// - LNURL `pay_lightning_address`
/// - Daemon control methods
/// - Notification holder
/// - Callback onchain dispatch
#[derive(uniffi::Object)]
pub struct Wallet {
	core: CoreWallet,
	/// Direct handle to bark::Wallet so callback-onchain methods can bypass
	/// `core::Wallet` (which only knows BDK).
	inner: bark::Wallet,
}

impl Wallet {
	fn wrap(core: CoreWallet) -> Arc<Self> {
		let inner = core.inner().clone();
		Arc::new(Self { core, inner })
	}

	#[cfg_attr(not(feature = "nwc"), allow(dead_code))]
	pub(crate) fn core(&self) -> &CoreWallet {
		&self.core
	}
}

/// Low-level function to initialize a wallet
///
/// You probably want to use [`Wallet::open`] instead.
///
/// `datadir` is a filesystem path or a `file://` URI.
#[uniffi::export(async_runtime = "tokio")]
pub async fn init_wallet(
	network: Network,
	mnemonic_or_seed: String,
	config: Config,
	datadir: String,
	allow_unreachable_server: bool,
) -> Result<(), Error> {
	run_async(async move {
		let datadir = resolve_datadir(&datadir)?;
		let db = open_sqlite_db(&datadir)
			.with_context(|| format!("opening sqlite in {}", datadir.display()))?;
		let lock_manager = bark::lock_manager::platform_default(Some(&datadir), None)?;
		CoreWallet::create(
			network, mnemonic_or_seed, config, &*db, &*lock_manager, allow_unreachable_server,
		).await?;
		Ok(())
	})
	.await
}

#[uniffi::export(async_runtime = "tokio")]
impl Wallet {
	// ------------------------------------------------------------------------
	// Construction
	// ------------------------------------------------------------------------

	/// Open a wallet (creating it first if `create_if_not_exists` is set),
	/// mirroring [`bark::Wallet::open`]: a single entry point with everything
	/// else optional (see [`WalletOpenArgs`]). For the explicit
	/// initialize-but-don't-open path, use the top-level `init_wallet`.
	///
	/// `mnemonic_or_seed` accepts either a BIP-39 mnemonic phrase or a 64-byte
	/// hex-encoded seed.
	#[uniffi::constructor]
	pub async fn open(
		network: Network,
		mnemonic_or_seed: String,
		config: Config,
		args: WalletOpenArgs,
	) -> Result<Arc<Self>, Error> {
		run_async(async move {
			let datadir = resolve_datadir(&args.datadir)?;
			#[cfg(feature = "nwc")]
			let nwc_store = Arc::new(crate::muniffi::nwc::FileNwcStore::new(&datadir));
			let core = CoreWallet::open(network, mnemonic_or_seed, config, CoreOpenArgs {
				persister: Some(open_sqlite_db(&datadir)?),
				datadir: Some(datadir),
				lock_manager: None,
				onchain: args.onchain.map(|w| w.inner_dyn()),
				run_daemon: args.run_daemon,
				create_if_not_exists: args.create_if_not_exists,
				create_without_server: args.create_without_server,
				skip_recovery: args.skip_recovery,
				#[cfg(feature = "nwc")]
				nwc_store: Some(nwc_store),
			})
			.await?;
			Ok(Self::wrap(core))
		})
		.await
	}

	// ------------------------------------------------------------------------
	// Sync & Maintenance
	// ------------------------------------------------------------------------

	pub async fn sync(&self) -> Result<(), Error> {
		let core = self.core.clone();
		run_async(async move { core.sync().await }).await
	}

	/// Scan for VTXOs that were force-exited on-chain without the user asking
	/// and route them into the unilateral-exit flow so the funds can be claimed.
	///
	/// This already runs automatically as part of [`Self::sync`]; call it
	/// directly to trigger the scan on demand.
	pub async fn sync_force_exited_vtxos(&self) -> Result<(), Error> {
		let core = self.core.clone();
		run_async(async move { core.sync_force_exited_vtxos().await }).await
	}

	pub async fn maintenance(&self) -> Result<(), Error> {
		let core = self.core.clone();
		run_async(async move { core.maintenance().await }).await
	}

	// ------------------------------------------------------------------------
	// Address
	// ------------------------------------------------------------------------

	pub async fn new_address(&self) -> Result<String, Error> {
		let core = self.core.clone();
		run_async(async move { core.new_address().await }).await
	}

	pub async fn new_address_with_index(&self) -> Result<types::AddressWithIndex, Error> {
		let core = self.core.clone();
		run_async(async move { core.new_address_with_index().await }).await
	}

	pub async fn peek_address(&self, index: u32) -> Result<String, Error> {
		let core = self.core.clone();
		run_async(async move { core.peek_address(index).await }).await
	}

	// ------------------------------------------------------------------------
	// Balance & VTXOs
	// ------------------------------------------------------------------------

	pub async fn balance(&self) -> Result<types::Balance, Error> {
		let core = self.core.clone();
		run_async(async move { core.balance().await }).await
	}

	/// The numbers to show a user, without the breakdown of `balance`: what
	/// they can spend, what needs a refresh, what is pending and the total.
	pub async fn balance_summary(&self) -> Result<types::BalanceSummary, Error> {
		let core = self.core.clone();
		run_async(async move { core.balance_summary().await }).await
	}

	pub async fn vtxos(&self) -> Result<Vec<types::Vtxo>, Error> {
		let core = self.core.clone();
		run_async(async move { core.vtxos().await }).await
	}

	pub async fn get_vtxo_by_id(&self, vtxo_id: String) -> Result<types::Vtxo, Error> {
		let core = self.core.clone();
		run_async(async move { core.get_vtxo_by_id(vtxo_id).await }).await
	}

	pub async fn spendable_vtxos(&self) -> Result<Vec<types::Vtxo>, Error> {
		let core = self.core.clone();
		run_async(async move { core.spendable_vtxos().await }).await
	}

	pub async fn all_vtxos(&self) -> Result<Vec<types::Vtxo>, Error> {
		let core = self.core.clone();
		run_async(async move { core.all_vtxos().await }).await
	}

	pub async fn get_expiring_vtxos(
		&self,
		threshold_blocks: u32,
	) -> Result<Vec<types::Vtxo>, Error> {
		let core = self.core.clone();
		run_async(async move { core.get_expiring_vtxos(threshold_blocks).await }).await
	}

	pub async fn get_vtxos_to_refresh(&self) -> Result<Vec<types::Vtxo>, Error> {
		let core = self.core.clone();
		run_async(async move { core.get_vtxos_to_refresh().await }).await
	}

	// ------------------------------------------------------------------------
	// VTXO locking
	// ------------------------------------------------------------------------

	/// Reserve VTXOs so wallet-driven flows leave them alone: a locked VTXO is
	/// excluded from coin selection.
	///
	/// `holder` is what `unlockVtxos` matches on to stop one subsystem
	/// releasing another's lock. Atomic, and re-locking with the same holder
	/// is a no-op.
	pub async fn lock_vtxos(
		&self,
		vtxo_ids: Vec<String>,
		holder: Option<types::VtxoLockHolder>,
	) -> Result<(), Error> {
		let core = self.core.clone();
		run_async(async move { core.lock_vtxos(vtxo_ids, holder).await }).await
	}

	/// Release VTXOs locked by `lockVtxos`.
	///
	/// Every VTXO must currently be held by `expected_holder` or nothing is
	/// unlocked; that is what stops cleanup freeing a VTXO a payment or
	/// in-flight round has since claimed. Leaving it unset bypasses the guard
	/// entirely, so reserve that for recovery.
	pub async fn unlock_vtxos(
		&self,
		vtxo_ids: Vec<String>,
		expected_holder: Option<types::VtxoLockHolder>,
	) -> Result<(), Error> {
		let core = self.core.clone();
		run_async(async move { core.unlock_vtxos(vtxo_ids, expected_holder).await }).await
	}

	// ------------------------------------------------------------------------
	// Offboarding
	// ------------------------------------------------------------------------

	pub async fn offboard_all(
		&self,
		bitcoin_address: String,
	) -> Result<types::OffboardResult, Error> {
		let core = self.core.clone();
		run_async(async move { core.offboard_all(bitcoin_address).await }).await
	}

	pub async fn offboard_vtxos(
		&self,
		vtxo_ids: Vec<String>,
		bitcoin_address: String,
	) -> Result<types::OffboardResult, Error> {
		let core = self.core.clone();
		run_async(async move { core.offboard_vtxos(vtxo_ids, bitcoin_address).await }).await
	}

	// ------------------------------------------------------------------------
	// Lightning (send)
	// ------------------------------------------------------------------------

	/// Pay a BOLT11 invoice.
	///
	/// `retry_for_secs` is how long the Ark server keeps trying to pay,
	/// capped to the server's maximum; `None` leaves it to the server and 0
	/// makes a single attempt. The same holds for every `pay_*` method.
	#[uniffi::method(default(wait = false, retry_for_secs = None))]
	pub async fn pay_lightning_invoice(
		&self,
		invoice: String,
		amount_sats: Option<u64>,
		wait: bool,
		retry_for_secs: Option<u64>,
	) -> Result<types::LightningSendStatus, Error> {
		let core = self.core.clone();
		run_async(async move {
			core.pay_lightning_invoice(invoice, amount_sats, wait, retry_for_secs).await
		})
		.await
	}

	/// Pay to a Lightning Address (`user@domain`), resolved via LNURL-pay.
	#[uniffi::method(default(wait = false, retry_for_secs = None))]
	pub async fn pay_lightning_address(
		&self,
		lightning_address: String,
		amount_sats: u64,
		comment: Option<String>,
		wait: bool,
		retry_for_secs: Option<u64>,
	) -> Result<types::LightningSendStatus, Error> {
		let core = self.core.clone();
		run_async(async move {
			core.pay_lightning_address(lightning_address, amount_sats, comment, wait, retry_for_secs)
				.await
		})
		.await
	}

	/// Pay a raw LNURL-pay link (`lnurl1…`).
	///
	/// Resolves the LNURL-pay endpoint to a BOLT11 invoice and pays it. Errors
	/// if the link decodes to a non-pay LNURL (auth, withdraw, channel).
	#[uniffi::method(default(wait = false, retry_for_secs = None))]
	pub async fn pay_lnurl(
		&self,
		lnurl: String,
		amount_sats: u64,
		comment: Option<String>,
		wait: bool,
		retry_for_secs: Option<u64>,
	) -> Result<types::LightningSendStatus, Error> {
		let core = self.core.clone();
		run_async(async move {
			core.pay_lnurl(lnurl, amount_sats, comment, wait, retry_for_secs).await
		})
		.await
	}

	#[uniffi::method(default(wait = false, retry_for_secs = None))]
	pub async fn pay_lightning_offer(
		&self,
		offer: String,
		amount_sats: Option<u64>,
		wait: bool,
		retry_for_secs: Option<u64>,
	) -> Result<types::LightningSendStatus, Error> {
		let core = self.core.clone();
		run_async(async move {
			core.pay_lightning_offer(offer, amount_sats, wait, retry_for_secs).await
		})
		.await
	}

	#[uniffi::method(default(wait = false))]
	pub async fn check_lightning_payment(
		&self,
		payment_hash: String,
		wait: bool,
	) -> Result<types::LightningSendStatus, Error> {
		let core = self.core.clone();
		run_async(async move { core.check_lightning_payment(payment_hash, wait).await }).await
	}

	/// Read-only triage, for polling after a send started with `wait = false`.
	/// Unlike `checkLightningPayment`, never advances the action.
	pub async fn lightning_send_state(
		&self,
		payment_hash: String,
	) -> Result<types::LightningSendStatus, Error> {
		let core = self.core.clone();
		run_async(async move { core.lightning_send_state(payment_hash).await }).await
	}

	/// Cheap "has this invoice ever been paid?", answered from the local fact
	/// table without consulting the server.
	pub async fn is_invoice_paid(&self, payment_hash: String) -> Result<bool, Error> {
		let core = self.core.clone();
		run_async(async move { core.is_invoice_paid(payment_hash).await }).await
	}

	pub async fn pending_lightning_sends(&self) -> Result<Vec<types::LightningSend>, Error> {
		let core = self.core.clone();
		run_async(async move { core.pending_lightning_sends().await }).await
	}

	/// Failed lightning sends whose HTLC revocation also failed.
	pub async fn stuck_failed_lightning_sends(
		&self,
	) -> Result<Vec<types::LightningSend>, Error> {
		let core = self.core.clone();
		run_async(async move { core.stuck_failed_lightning_sends().await }).await
	}

	/// Opt one stuck send into auto-exiting its HTLCs as they near expiry.
	pub async fn allow_lightning_send_to_exit(
		&self,
		payment_hash: String,
	) -> Result<(), Error> {
		let core = self.core.clone();
		run_async(async move { core.allow_lightning_send_to_exit(payment_hash).await }).await
	}

	// ------------------------------------------------------------------------
	// Lightning (receive)
	// ------------------------------------------------------------------------

	/// Create an invoice for an incoming lightning payment.
	///
	/// `expiry_secs` is how long the invoice can be paid for. It defaults to,
	/// and cannot exceed, the Ark server's invoice expiry; creating the invoice
	/// fails if the server does not honour it. Must be at least 1.
	#[uniffi::method(default(token = None, expiry_secs = None))]
	pub async fn bolt11_invoice(
		&self,
		amount_sats: u64,
		description: Option<String>,
		token: Option<String>,
		expiry_secs: Option<u64>,
	) -> Result<types::LightningInvoice, Error> {
		let core = self.core.clone();
		run_async(async move {
			core.bolt11_invoice(amount_sats, description, token, expiry_secs).await
		})
		.await
	}

	/// Create an invoice whose claimed VTXO is delivered to `claim_destination`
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
	/// A `claim_destination` owned by this wallet is claimed locally instead of
	/// going through its mailbox.
	///
	/// `expiry_secs` works as in [`Self::bolt11_invoice`].
	#[uniffi::method(default(description = None, token = None, expiry_secs = None))]
	pub async fn bolt11_invoice_for_address(
		&self,
		amount_sats: u64,
		claim_destination: String,
		description: Option<String>,
		token: Option<String>,
		expiry_secs: Option<u64>,
	) -> Result<types::LightningInvoice, Error> {
		let core = self.core.clone();
		run_async(async move {
			core.bolt11_invoice_for_address(
				amount_sats, claim_destination, description, token, expiry_secs,
			)
			.await
		})
		.await
	}

	#[uniffi::method(default(wait = false))]
	pub async fn try_claim_all_lightning_receives(
		&self,
		wait: bool,
	) -> Result<Vec<types::LightningReceive>, Error> {
		let core = self.core.clone();
		run_async(async move { core.try_claim_all_lightning_receives(wait).await }).await
	}

	pub async fn pending_lightning_receives(
		&self,
	) -> Result<Vec<types::LightningReceive>, Error> {
		let core = self.core.clone();
		run_async(async move { core.pending_lightning_receives().await }).await
	}

	pub async fn claimable_lightning_receive_balance_sats(&self) -> Result<u64, Error> {
		let core = self.core.clone();
		run_async(async move { core.claimable_lightning_receive_balance_sats().await }).await
	}

	/// Triage a payment hash: settled or in-progress. Errors if no lightning
	/// receive is known for this payment hash.
	pub async fn lightning_receive_state(
		&self,
		payment_hash: String,
	) -> Result<types::LightningReceive, Error> {
		let core = self.core.clone();
		run_async(async move { core.lightning_receive_state(payment_hash).await }).await
	}

	#[uniffi::method(default(wait = false))]
	pub async fn try_claim_lightning_receive(
		&self,
		payment_hash: String,
		wait: bool,
	) -> Result<types::LightningReceive, Error> {
		let core = self.core.clone();
		run_async(async move { core.try_claim_lightning_receive(payment_hash, wait).await }).await
	}

	pub async fn cancel_lightning_receive(&self, payment_hash: String) -> Result<(), Error> {
		let core = self.core.clone();
		run_async(async move { core.cancel_lightning_receive(payment_hash).await }).await
	}

	/// Force-exit an unfinished lightning receive.
	pub async fn attempt_lightning_receive_exit(
		&self,
		payment_hash: String,
	) -> Result<(), Error> {
		let core = self.core.clone();
		run_async(async move { core.attempt_lightning_receive_exit(payment_hash).await }).await
	}

	// ------------------------------------------------------------------------
	// Arkoor
	// ------------------------------------------------------------------------

	/// Send an out-of-round payment to an Ark address.
	///
	/// An address this bark cannot deliver to (see `validateArkoorAddress`) is
	/// rejected up front, leaving the VTXOs spendable rather than cosigned.
	///
	/// Returns the id of the movement that records the payment.
	pub async fn send_arkoor_payment(
		&self,
		ark_address: String,
		amount_sats: u64,
	) -> Result<u32, Error> {
		let core = self.core.clone();
		run_async(async move { core.send_arkoor_payment(ark_address, amount_sats).await }).await
	}

	/// Whether this wallet can pay `address` out-of-round: same network and
	/// server, a supported VTXO policy, and only delivery mechanisms this bark
	/// supports. An address listing no delivery mechanism is valid. Errors only
	/// when the address does not parse.
	pub async fn validate_arkoor_address(&self, address: String) -> Result<bool, Error> {
		let core = self.core.clone();
		run_async(async move { core.validate_arkoor_address(address).await }).await
	}

	/// Send `amount_sats` from the offchain balance to an onchain address,
	/// as an offboard. Returns the offboard txid and its movement id.
	pub async fn send_onchain(
		&self,
		address: String,
		amount_sats: u64,
	) -> Result<types::OffboardResult, Error> {
		let core = self.core.clone();
		run_async(async move { core.send_onchain(address, amount_sats).await }).await
	}

	// ------------------------------------------------------------------------
	// Payment requests
	// ------------------------------------------------------------------------

	/// Parse any payment string bark understands: a BIP 321 `bitcoin:` URI, a
	/// `lightning:` URI (any case), a BOLT11 invoice, a BOLT12 offer, a
	/// lightning address, an LNURL-pay link or LUD-17 `lnurlp://` URI, an Ark
	/// address, a bitcoin address or a hex output script. Surrounding
	/// whitespace is not trimmed.
	///
	/// Problems with a single option (wrong network, an Ark address of
	/// another server, an amount mismatch) are reported in that option's
	/// `errors`. Errors only when nothing in the string can be paid at all.
	/// Checking an Ark address needs a server connection.
	pub async fn parse_payment_request(
		&self,
		payment: String,
	) -> Result<types::PaymentRequest, Error> {
		let core = self.core.clone();
		run_async(async move { core.parse_payment_request(payment).await }).await
	}

	/// Estimate the fee of paying `amount_sats` to `method`.
	pub async fn estimate_payment_fee(
		&self,
		method: types::PaymentMethod,
		amount_sats: u64,
	) -> Result<types::FeeEstimate, Error> {
		let core = self.core.clone();
		run_async(async move { core.estimate_payment_fee(method, amount_sats).await }).await
	}

	/// Pay `method` over the matching rail: Ark, lightning or onchain.
	///
	/// `amount_sats` is required for addresses and LNURL, and for invoices
	/// and offers without an amount (`AvailablePaymentMethod.requires_amount`).
	/// `comment` only reaches lightning addresses and LNURL. `wait` and
	/// `retry_for_secs` only affect lightning. `retry_for_secs` is how long
	/// the Ark server keeps trying to pay, capped to the server's maximum;
	/// `None` leaves it to the server and 0 makes a single attempt.
	#[uniffi::method(default(amount_sats = None, comment = None, wait = false, retry_for_secs = None))]
	pub async fn send_payment(
		&self,
		method: types::PaymentMethod,
		amount_sats: Option<u64>,
		comment: Option<String>,
		wait: bool,
		retry_for_secs: Option<u64>,
	) -> Result<types::PaymentResult, Error> {
		let core = self.core.clone();
		run_async(async move {
			core.send_payment(method, amount_sats, comment, wait, retry_for_secs).await
		})
		.await
	}

	/// Build a BIP 321 `bitcoin:` URI with a new Ark address, a new BOLT11
	/// invoice (when there is an amount) and the caller's onchain address,
	/// as `options` selects.
	pub async fn bip321_uri(
		&self,
		options: types::Bip321UriOptions,
	) -> Result<types::Bip321Uri, Error> {
		let core = self.core.clone();
		run_async(async move { core.bip321_uri(options).await }).await
	}

	// ------------------------------------------------------------------------
	// History
	// ------------------------------------------------------------------------

	pub async fn history(&self) -> Result<Vec<types::Movement>, Error> {
		let core = self.core.clone();
		run_async(async move { core.history().await }).await
	}

	pub async fn history_by_payment_method(
		&self,
		payment_method_type: String,
		payment_method_value: String,
	) -> Result<Vec<types::Movement>, Error> {
		let core = self.core.clone();
		run_async(async move {
			core.history_by_payment_method(payment_method_type, payment_method_value)
				.await
		})
		.await
	}

	// ------------------------------------------------------------------------
	// Refresh
	// ------------------------------------------------------------------------

	/// Refresh the given VTXOs in the next round and wait until the round
	/// ends. Returns the status of the round, or `None` when nothing was
	/// refreshed. A round that fails or is canceled returns an error.
	pub async fn refresh_vtxos(
		&self,
		vtxo_ids: Vec<String>,
	) -> Result<Option<types::RoundStatus>, Error> {
		let core = self.core.clone();
		run_async(async move { core.refresh_vtxos(vtxo_ids).await }).await
	}

	/// Refresh the VTXOs that need it, as the config's `auto_refresh_strategy`
	/// says. Returns the refresh it made, or `None` when nothing was
	/// refreshed. A self-signed round that fails or is canceled returns an
	/// error.
	pub async fn maintenance_refresh(&self) -> Result<Option<types::MaintenanceRefresh>, Error> {
		let core = self.core.clone();
		run_async(async move { core.maintenance_refresh().await }).await
	}

	pub async fn refresh_vtxos_delegated(
		&self,
		vtxo_ids: Vec<String>,
	) -> Result<Option<types::RoundState>, Error> {
		let core = self.core.clone();
		run_async(async move { core.refresh_vtxos_delegated(vtxo_ids).await }).await
	}

	/// Schedule a delegated refresh for `scheduled_height` instead of the next
	/// round. The refresh fee is priced against the VTXO's remaining lifetime at
	/// that height, and the server charges less the closer a VTXO is to expiry,
	/// so scheduling further out never costs more than refreshing now.
	pub async fn refresh_vtxos_scheduled(
		&self,
		vtxo_ids: Vec<String>,
		scheduled_height: u32,
	) -> Result<Option<types::RoundState>, Error> {
		let core = self.core.clone();
		run_async(async move {
			core.refresh_vtxos_scheduled(vtxo_ids, scheduled_height).await
		})
		.await
	}

	// ------------------------------------------------------------------------
	// Recovery
	// ------------------------------------------------------------------------

	/// Recover the given VTXO ids from the server, importing the ones this
	/// wallet owns that are still spendable. Use it to retry ids a previous
	/// recovery reported as `failed` or `abandoned`.
	///
	/// Fails while a recovery from seed is being driven, as both work on the
	/// same locked VTXOs.
	///
	/// `gap_limit` overrides `Config.vtxo_key_gap_limit` for the key scan that
	/// decides which of `vtxo_ids` this wallet owns. Widen it to reach ids a
	/// previous scan bucketed as `foreign`.
	#[uniffi::method(default(gap_limit = None))]
	pub async fn recover_vtxos(
		&self,
		vtxo_ids: Vec<String>,
		gap_limit: Option<u32>,
	) -> Result<types::RecoveryReport, Error> {
		let core = self.core.clone();
		run_async(async move { core.recover_vtxos(vtxo_ids, gap_limit).await }).await
	}

	/// Outcome of the recovery from seed as `Wallet::open` saw it. A
	/// snapshot: it does not change after open, see `pending_recovery` for the
	/// live state.
	///
	/// Recovery starts on the open that creates the wallet locally, unless
	/// `WalletOpenArgs.skip_recovery` is set. A later open reports
	/// `InProgress` while that recovery is not done, and `NotRun` otherwise.
	/// `Failed` means the recovery could not be started or read back — bark
	/// logs that and lets open succeed — so funds may be missing. `InProgress`
	/// means it stopped before it was done; every sync resumes it. `Completed`
	/// carries the final report, and `isComplete == false` there means funds
	/// may still be missing.
	pub fn recovery_status(&self) -> types::RecoveryStatus {
		self.core.recovery_status()
	}

	/// The report of the recovery from seed as `Wallet::open` saw it, or none
	/// if it did not run or failed. Use `recovery_status` to tell these apart.
	pub fn recovery_report(&self) -> Option<types::RecoveryReport> {
		self.core.recovery_report()
	}

	/// The report of the recovery from seed in progress, or none once it is
	/// done (or if none ever ran). Its `failed` VTXOs are the ones still
	/// missing: they are kept locked until the server gives their status.
	///
	/// When a recovery resumed after open is done, bark only logs its final
	/// report; it cannot be read here. VTXOs it gave up on (`abandoned`) stay
	/// locked, so they still show in `vtxos`.
	pub async fn pending_recovery(&self) -> Result<Option<types::RecoveryReport>, Error> {
		let core = self.core.clone();
		run_async(async move { core.pending_recovery().await }).await
	}

	/// Drive the recovery from seed in progress, if any, until it is done or
	/// parks again. Does nothing while another drive holds its lock.
	///
	/// This already runs as part of `sync`; call it to resume the recovery on
	/// demand.
	pub async fn sync_pending_recovery(&self) -> Result<(), Error> {
		let core = self.core.clone();
		run_async(async move { core.sync_pending_recovery().await }).await
	}

	// ------------------------------------------------------------------------
	// Info
	// ------------------------------------------------------------------------

	pub async fn properties(&self) -> Result<types::WalletProperties, Error> {
		let core = self.core.clone();
		run_async(async move { core.properties().await }).await
	}

	pub fn fingerprint(&self) -> String {
		self.core.fingerprint()
	}

	pub async fn network(&self) -> Result<types::Network, Error> {
		let core = self.core.clone();
		run_async(async move { core.network().await }).await
	}

	pub async fn config(&self) -> Config {
		let core = self.core.clone();
		run_async(async move { core.config() }).await
	}

	pub async fn ark_info(&self) -> Option<types::ArkInfo> {
		let core = self.core.clone();
		run_async(async move { core.ark_info().await }).await
	}

	pub async fn next_round_start_time(&self) -> Result<u64, Error> {
		let core = self.core.clone();
		run_async(async move { core.next_round_start_time().await }).await
	}

	// ------------------------------------------------------------------------
	// Boarding (requires onchain wallet)
	// ------------------------------------------------------------------------

	/// Board `amount_sats` from the onchain wallet.
	///
	/// `expiry_height` sets the block height at which the board VTXO expires.
	/// It defaults to `Config.board_lifetime` blocks from the tip, capped at
	/// the server's VTXO lifetime; an expiry beyond that lifetime, or too
	/// close to the tip to confirm and register in time, is refused.
	#[uniffi::method(default(expiry_height = None))]
	pub async fn board_amount(
		&self,
		amount_sats: u64,
		expiry_height: Option<u32>,
	) -> Result<types::PendingBoard, Error> {
		let core = self.core.clone();
		run_async(async move { core.board_amount(amount_sats, expiry_height).await }).await
	}

	/// Board all funds of the onchain wallet. See `board_amount` for
	/// `expiry_height`.
	#[uniffi::method(default(expiry_height = None))]
	pub async fn board_all(&self, expiry_height: Option<u32>) -> Result<types::PendingBoard, Error> {
		let core = self.core.clone();
		run_async(async move { core.board_all(expiry_height).await }).await
	}

	/// Derive a fresh key, open a board cosign session with the server and
	/// return the address to fund a board with from elsewhere, e.g. as a
	/// payjoin receiver. Pass the returned info to `board_psbt` with the
	/// funding PSBT, before anyone broadcasts the funding transaction. See
	/// `board_amount` for `expiry_height`.
	#[uniffi::method(default(expiry_height = None))]
	pub async fn board_funding_address(
		&self,
		expiry_height: Option<u32>,
	) -> Result<types::BoardFundingInfo, Error> {
		let core = self.core.clone();
		run_async(async move { core.board_funding_address(expiry_height).await }).await
	}

	/// Rebuild the funding info of a funding address made before
	/// `BoardFundingInfo` carried `user_pubkey`, from the `keypair_index` and
	/// `expiry_height` stored alongside it.
	///
	/// Only for boards funded through the old `board_funding_address`. If the
	/// server's key or exit delta changed since, the rebuilt address won't
	/// match and `board_psbt` refuses the PSBT.
	pub async fn legacy_board_funding_address(
		&self,
		keypair_index: u32,
		expiry_height: u32,
	) -> Result<types::BoardFundingInfo, Error> {
		let core = self.core.clone();
		run_async(async move {
			core.legacy_board_funding_address(keypair_index, expiry_height).await
		})
		.await
	}

	/// Board from a funding PSBT paying the address of `funding`, made by
	/// `board_funding_address`.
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
	pub async fn board_psbt(
		&self,
		psbt_base64: String,
		funding: types::BoardFundingInfo,
	) -> Result<types::PendingBoard, Error> {
		let core = self.core.clone();
		run_async(async move { core.board_psbt(psbt_base64, funding).await }).await
	}

	pub async fn sync_pending_boards(&self) -> Result<(), Error> {
		let core = self.core.clone();
		run_async(async move { core.sync_pending_boards().await }).await
	}

	pub async fn pending_boards(&self) -> Result<Vec<types::PendingBoard>, Error> {
		let core = self.core.clone();
		run_async(async move { core.pending_boards().await }).await
	}

	pub async fn pending_board_vtxos(&self) -> Result<Vec<types::Vtxo>, Error> {
		let core = self.core.clone();
		run_async(async move { core.pending_board_vtxos().await }).await
	}

	pub async fn pending_round_input_vtxos(&self) -> Result<Vec<types::Vtxo>, Error> {
		let core = self.core.clone();
		run_async(async move { core.pending_round_input_vtxos().await }).await
	}

	pub async fn pending_lightning_send_vtxos(&self) -> Result<Vec<types::Vtxo>, Error> {
		let core = self.core.clone();
		run_async(async move { core.pending_lightning_send_vtxos().await }).await
	}

	// ------------------------------------------------------------------------
	// Unilateral Exits
	// ------------------------------------------------------------------------

	pub async fn start_exit_for_entire_wallet(&self) -> Result<(), Error> {
		let core = self.core.clone();
		run_async(async move { core.start_exit_for_entire_wallet().await }).await
	}

	pub async fn sync_exits(&self) -> Result<(), Error> {
		let core = self.core.clone();
		run_async(async move { core.sync_exits().await }).await
	}

	/// Progress the emergency exits. Pays the CPFP fees from the onchain wallet.
	///
	/// When `run_daemon` is false, call `OnchainWallet::sync` first.
	pub async fn progress_exits(
		&self,
		fee_rate_sat_per_vb: Option<u64>,
	) -> Result<Vec<types::ExitProgressStatus>, Error> {
		let core = self.core.clone();
		run_async(async move { core.progress_exits(fee_rate_sat_per_vb).await }).await
	}

	pub async fn start_exit_for_vtxos(&self, vtxo_ids: Vec<String>) -> Result<(), Error> {
		let core = self.core.clone();
		run_async(async move { core.start_exit_for_vtxos(vtxo_ids).await }).await
	}

	/// Like `startExitForVtxos`, but skips dust and standardness checks.
	///
	/// Only for VTXOs already onchain, or a node that accepts non-standard
	/// transactions; otherwise the exit transactions may be unrelayable.
	pub async fn start_exit_for_vtxos_including_non_standard(
		&self,
		vtxo_ids: Vec<String>,
	) -> Result<(), Error> {
		let core = self.core.clone();
		run_async(async move {
			core.start_exit_for_vtxos_including_non_standard(vtxo_ids).await
		})
		.await
	}

	/// Cancel a unilateral exit still in its abortable window.
	///
	/// The VTXO stays spendable either way, and a lock you took yourself is
	/// yours to release. Expected refusals come back in the result rather than
	/// as an error, and cancelling twice succeeds.
	pub async fn cancel_exit(
		&self,
		vtxo_id: String,
	) -> Result<types::ExitCancelResult, Error> {
		let core = self.core.clone();
		run_async(async move { core.cancel_exit(vtxo_id).await }).await
	}

	pub async fn list_claimable_exits(&self) -> Result<Vec<types::ExitVtxo>, Error> {
		let core = self.core.clone();
		run_async(async move { core.list_claimable_exits().await }).await
	}

	/// Live exits only. Finished exits leave this list; see
	/// `list_finished_exits` and `get_exit_status`.
	pub async fn get_exit_vtxos(&self) -> Result<Vec<types::ExitVtxo>, Error> {
		let core = self.core.clone();
		run_async(async move { core.get_exit_vtxos().await }).await
	}

	/// Status of every exit this wallet ever started, live and finished.
	#[uniffi::method(default(include_history = false, include_transactions = false))]
	pub async fn list_all_exits(
		&self,
		include_history: bool,
		include_transactions: bool,
	) -> Result<Vec<types::ExitTransactionStatus>, Error> {
		let core = self.core.clone();
		run_async(async move {
			core.list_all_exits(include_history, include_transactions).await
		})
		.await
	}

	/// Status of the exits that are still progressing.
	#[uniffi::method(default(include_history = false, include_transactions = false))]
	pub async fn list_live_exits(
		&self,
		include_history: bool,
		include_transactions: bool,
	) -> Result<Vec<types::ExitTransactionStatus>, Error> {
		let core = self.core.clone();
		run_async(async move {
			core.list_live_exits(include_history, include_transactions).await
		})
		.await
	}

	/// Status of the exits in a terminal state: claimed, canceled, or aborted
	/// because the VTXO was already spent or swept. They stay queryable after
	/// completion, so a client need not snapshot them at drain time.
	#[uniffi::method(default(include_history = false, include_transactions = false))]
	pub async fn list_finished_exits(
		&self,
		include_history: bool,
		include_transactions: bool,
	) -> Result<Vec<types::ExitTransactionStatus>, Error> {
		let core = self.core.clone();
		run_async(async move {
			core.list_finished_exits(include_history, include_transactions).await
		})
		.await
	}

	pub async fn has_pending_exits(&self) -> Result<bool, Error> {
		let core = self.core.clone();
		run_async(async move { core.has_pending_exits().await }).await
	}

	pub async fn pending_exits_total_sats(&self) -> Result<u64, Error> {
		let core = self.core.clone();
		run_async(async move { core.pending_exits_total_sats().await }).await
	}

	pub async fn all_exits_claimable_at_height(&self) -> Result<Option<u32>, Error> {
		let core = self.core.clone();
		run_async(async move { core.all_exits_claimable_at_height().await }).await
	}

	/// Status of one exit, live or finished. `None` if no exit was ever
	/// started for the VTXO.
	pub async fn get_exit_status(
		&self,
		vtxo_id: String,
		include_history: bool,
		include_transactions: bool,
	) -> Result<Option<types::ExitTransactionStatus>, Error> {
		let core = self.core.clone();
		run_async(async move {
			core.get_exit_status(vtxo_id, include_history, include_transactions)
				.await
		})
		.await
	}

	/// Build a PSBT claiming exited VTXOs to `address`.
	///
	/// Draining everything must be asked for with `drain_all`, so an id list
	/// filtered down to nothing is an error rather than a sweep. Ids are parsed
	/// all-or-nothing; well-formed ids that are not claimable are skipped.
	#[uniffi::method(default(drain_all = false))]
	pub async fn drain_exits(
		&self,
		vtxo_ids: Vec<String>,
		drain_all: bool,
		address: String,
		fee_rate_sat_per_vb: Option<u64>,
	) -> Result<types::ExitClaimTransaction, Error> {
		let core = self.core.clone();
		run_async(async move {
			core.drain_exits(vtxo_ids, drain_all, address, fee_rate_sat_per_vb)
				.await
		})
		.await
	}

	pub async fn sign_exit_claim_inputs(&self, psbt_base64: String) -> Result<String, Error> {
		let core = self.core.clone();
		run_async(async move { core.sign_exit_claim_inputs(psbt_base64).await }).await
	}

	/// Sign, without broadcasting, the CPFP child of every exit transaction
	/// that still needs broadcasting to emergency-exit the given VTXOs, for as
	/// long as confirmed onchain funds last. Mirrors bark-rest
	/// `POST /exits/presign`.
	///
	/// Omit `vtxo_ids` to presign every spendable VTXO; an empty list presigns
	/// nothing. `fee_rate_sat_per_vb` defaults to the chain's fast rate. Syncs
	/// the onchain wallet and exits first.
	///
	/// Execute the result wave by wave: broadcast a wave's packages together
	/// and wait for them, and its `in_mempool` transactions, to confirm before
	/// the next. No funds are reserved, so a later onchain spend can
	/// invalidate the children. The children are signed: store the result
	/// securely.
	///
	/// Needs the built-in onchain wallet; with callback wallets
	/// (`CustomOnchainWalletCallbacks`) it fails.
	#[uniffi::method(default(vtxo_ids = None, fee_rate_sat_per_vb = None))]
	pub async fn presign_emergency_exit(
		&self,
		vtxo_ids: Option<Vec<String>>,
		fee_rate_sat_per_vb: Option<u64>,
	) -> Result<types::PresignedExits, Error> {
		let core = self.core.clone();
		run_async(async move {
			core.presign_emergency_exit(vtxo_ids, fee_rate_sat_per_vb).await
		})
		.await
	}

	/// List every exit transaction of the given VTXOs still awaiting
	/// confirmation, so anyone can broadcast the exits on the user's behalf.
	/// Mirrors bark-rest `GET /exits/remaining`.
	///
	/// Omit `vtxo_ids` to cover every spendable VTXO; an empty list covers
	/// nothing. Read-only: signs nothing and never touches the onchain wallet,
	/// so it works with callback wallets too. Statuses of started exits reflect
	/// the last `sync_exits`.
	#[uniffi::method(default(vtxo_ids = None))]
	pub async fn remaining_exit_transactions(
		&self,
		vtxo_ids: Option<Vec<String>>,
	) -> Result<types::RemainingExitTransactions, Error> {
		let core = self.core.clone();
		run_async(async move { core.remaining_exit_transactions(vtxo_ids).await }).await
	}

	// ------------------------------------------------------------------------
	// Rounds
	// ------------------------------------------------------------------------

	pub async fn pending_round_states(&self) -> Result<Vec<types::RoundState>, Error> {
		let core = self.core.clone();
		run_async(async move { core.pending_round_states().await }).await
	}

	pub async fn cancel_pending_round(&self, round_id: u32) -> Result<(), Error> {
		let core = self.core.clone();
		run_async(async move { core.cancel_pending_round(round_id).await }).await
	}

	pub async fn cancel_all_pending_rounds(&self) -> Result<(), Error> {
		let core = self.core.clone();
		run_async(async move { core.cancel_all_pending_rounds().await }).await
	}

	pub async fn progress_pending_rounds(&self) -> Result<(), Error> {
		let core = self.core.clone();
		run_async(async move { core.progress_pending_rounds().await }).await
	}

	// ------------------------------------------------------------------------
	// Server
	// ------------------------------------------------------------------------

	pub async fn reconnect_server(&self) -> Result<(), Error> {
		let core = self.core.clone();
		run_async(async move { core.reconnect_server().await }).await
	}

	// ------------------------------------------------------------------------
	// VTXO Expiry & Refresh Scheduling
	// ------------------------------------------------------------------------

	pub async fn get_first_expiring_vtxo_blockheight(&self) -> Result<Option<u32>, Error> {
		let core = self.core.clone();
		run_async(async move { core.get_first_expiring_vtxo_blockheight().await }).await
	}

	pub async fn get_next_required_refresh_blockheight(&self) -> Result<Option<u32>, Error> {
		let core = self.core.clone();
		run_async(async move { core.get_next_required_refresh_blockheight().await }).await
	}

	// ------------------------------------------------------------------------
	// Broadcasting
	// ------------------------------------------------------------------------

	pub async fn broadcast_tx(&self, tx_hex: String) -> Result<String, Error> {
		let core = self.core.clone();
		run_async(async move { core.broadcast_tx(tx_hex).await }).await
	}

	// ------------------------------------------------------------------------
	// Mailbox
	// ------------------------------------------------------------------------

	pub fn mailbox_identifier(&self) -> Result<String, Error> {
		self.core.mailbox_identifier()
	}

	/// The network, mailbox id and VTXO xpub, as `bark debug-info` prints
	/// them. Users can share this in support requests.
	pub async fn debug_info(&self) -> Result<types::DebugInfo, Error> {
		let core = self.core.clone();
		run_async(async move { core.debug_info().await }).await
	}

	/// Create a hex-encoded authorization that lets whoever holds it read this
	/// wallet's mailbox from the Ark server for `expiry_secs` from now, so 86400
	/// for 24 hours. An authorization cannot be revoked early, so keep the
	/// window short.
	pub fn mailbox_authorization(&self, expiry_secs: u32) -> Result<String, Error> {
		self.core.mailbox_authorization(expiry_secs)
	}

	// ------------------------------------------------------------------------
	// VTXO Import / Export
	// ------------------------------------------------------------------------

	/// Import a VTXO from its serialized form (hex or base64).
	///
	/// The VTXO is stored in the state the server reports for it, so one that
	/// was already spent is recorded as spent rather than refused. Pass `args`
	/// to widen the key-scan gap limit, skip the server status check, or allow
	/// partial success; omit it for the defaults.
	///
	/// The first parameter keeps its historical `vtxo_base64` name for foreign
	/// binding compatibility (uniffi exposes parameter names), but hex as
	/// returned by [`Wallet::vtxo_encoded`] is accepted too.
	#[uniffi::method(default(args = None))]
	pub async fn import_vtxo(
		&self,
		vtxo_base64: String,
		args: Option<types::ImportVtxoArgs>,
	) -> Result<(), Error> {
		let core = self.core.clone();
		run_async(async move { core.import_vtxo(vtxo_base64, args).await }).await
	}

	/// Import several VTXOs (hex or base64) under a single key scan and a
	/// single write, which is why this is not just a loop over `import_vtxo`.
	///
	/// Returns the ids now held — whether this call stored them or found them
	/// already present — so a failed batch can be retried. One VTXO that cannot
	/// be imported discards the whole batch unless `args.allow_partial` is set,
	/// in which case the ones that did import are kept.
	#[uniffi::method(default(args = None))]
	pub async fn import_vtxos(
		&self,
		encoded_vtxos: Vec<String>,
		args: Option<types::ImportVtxoArgs>,
	) -> Result<Vec<String>, Error> {
		let core = self.core.clone();
		run_async(async move { core.import_vtxos(encoded_vtxos, args).await }).await
	}

	/// Hex-encoded serialization of the full VTXO (genesis chain included),
	/// re-importable via [`Wallet::import_vtxo`]. Mirrors bark-rest
	/// `GET /vtxos/{id}/encoded`.
	pub async fn vtxo_encoded(&self, vtxo_id: String) -> Result<String, Error> {
		let core = self.core.clone();
		run_async(async move { core.vtxo_encoded(vtxo_id).await }).await
	}

	// ------------------------------------------------------------------------
	// Fee Estimation
	// ------------------------------------------------------------------------

	pub async fn estimate_board_fee(
		&self,
		amount_sats: u64,
	) -> Result<types::FeeEstimate, Error> {
		let core = self.core.clone();
		run_async(async move { core.estimate_board_fee(amount_sats).await }).await
	}

	pub async fn estimate_offboard_fee(
		&self,
		address: String,
		vtxo_ids: Vec<String>,
	) -> Result<types::FeeEstimate, Error> {
		let core = self.core.clone();
		run_async(async move { core.estimate_offboard_fee(address, vtxo_ids).await }).await
	}

	pub async fn estimate_refresh_fee(
		&self,
		vtxo_ids: Vec<String>,
	) -> Result<types::FeeEstimate, Error> {
		let core = self.core.clone();
		run_async(async move { core.estimate_refresh_fee(vtxo_ids).await }).await
	}

	pub async fn estimate_lightning_send_fee(
		&self,
		amount_sats: u64,
	) -> Result<types::FeeEstimate, Error> {
		let core = self.core.clone();
		run_async(async move { core.estimate_lightning_send_fee(amount_sats).await }).await
	}

	pub async fn estimate_lightning_receive_fee(
		&self,
		amount_sats: u64,
	) -> Result<types::FeeEstimate, Error> {
		let core = self.core.clone();
		run_async(async move { core.estimate_lightning_receive_fee(amount_sats).await }).await
	}

	pub async fn estimate_arkoor_payment_fee(
		&self,
		amount_sats: u64,
	) -> Result<types::FeeEstimate, Error> {
		let core = self.core.clone();
		run_async(async move { core.estimate_arkoor_payment_fee(amount_sats).await }).await
	}

	pub async fn estimate_offboard_all_fee(
		&self,
		address: String,
	) -> Result<types::FeeEstimate, Error> {
		let core = self.core.clone();
		run_async(async move { core.estimate_offboard_all_fee(address).await }).await
	}

	pub async fn estimate_send_onchain_fee(
		&self,
		address: String,
		amount_sats: u64,
	) -> Result<types::FeeEstimate, Error> {
		let core = self.core.clone();
		run_async(async move { core.estimate_send_onchain_fee(address, amount_sats).await }).await
	}

	/// Estimate the onchain cost of unilaterally (emergency) exiting VTXOs.
	/// Mirrors bark-rest `GET /exits/fee`.
	///
	/// Pass an empty `vtxo_ids` to price exiting the whole wallet (every
	/// spendable VTXO). `fee_rate_sat_per_vb` applies to both legs; omit it to
	/// use the chain's fast rate for the broadcast leg and regular rate for
	/// the claim leg. `destination` only affects the claim transaction's weight.
	/// `fee_margin` scales the broadcast leg (finite and non-negative; default
	/// 1.2).
	///
	/// The estimate never reads the onchain wallet, so it works before the
	/// wallet holds funds and with callback wallets
	/// (`CustomOnchainWalletCallbacks`) too.
	#[uniffi::method(default(fee_margin = None))]
	pub async fn estimate_emergency_exit_fee(
		&self,
		vtxo_ids: Vec<String>,
		fee_rate_sat_per_vb: Option<u64>,
		destination: Option<String>,
		fee_margin: Option<f64>,
	) -> Result<types::EmergencyExitFeeEstimate, Error> {
		let core = self.core.clone();
		run_async(async move {
			core.estimate_emergency_exit_fee(vtxo_ids, fee_rate_sat_per_vb, destination, fee_margin).await
		})
		.await
	}

	// ------------------------------------------------------------------------
	// Notifications
	// ------------------------------------------------------------------------

	pub fn notifications(&self) -> Arc<NotificationHolder> {
		NotificationHolder::new(&self.inner)
	}

	// ------------------------------------------------------------------------
	// Daemon
	// ------------------------------------------------------------------------

	/// Start the background daemon. The onchain wallet used by the daemon is
	/// the one supplied to `Wallet::open` (see `WalletOpenArgs.onchain`).
	pub async fn run_daemon(&self) -> Result<(), Error> {
		let core = self.core.clone();
		run_async(async move { core.start_daemon() }).await?;
		Ok(())
	}

	/// Wake the background daemon: restart it on a new connection to the
	/// Ark server, or start it when it is not running. Call this when the
	/// app returns to the foreground, as the connection may have died while
	/// the app was suspended, without the daemon noticing for over a minute.
	///
	/// This returns at once. The new daemon gives the previous one a few
	/// seconds to finish its work in flight and aborts what is left. While
	/// `stop_daemon_wait` waits, the daemon starts once that is done.
	pub async fn wake_daemon(&self) -> Result<(), Error> {
		let core = self.core.clone();
		run_async(async move { core.wake_daemon() }).await
	}

	/// Stop the background daemon. This does not wait for it to finish: use
	/// `stop_daemon_wait` for that.
	pub async fn stop_daemon(&self) -> Result<(), Error> {
		self.core.stop_daemon();
		Ok(())
	}

	/// Stop the background daemon and wait until it has finished, e.g. before
	/// deleting the wallet's datadir. No-op when no daemon is running.
	///
	/// Call this, then release the wallet, before you open the same datadir
	/// again. Releasing the wallet stops its daemon but does not wait for it,
	/// and the datadir stays locked until the daemon has finished. An open in
	/// that time fails with "another process is already using datadir".
	///
	/// A call made while another one waits waits for that stop to finish. A
	/// start made while a call waits goes ahead, so callers that need the
	/// daemon to stay stopped must not start it during teardown.
	pub async fn stop_daemon_wait(&self) -> Result<(), Error> {
		let core = self.core.clone();
		run_async(async move { core.stop_daemon_wait().await }).await
	}
}

impl Drop for Wallet {
	fn drop(&mut self) {
		self.core.stop_daemon();
	}
}
