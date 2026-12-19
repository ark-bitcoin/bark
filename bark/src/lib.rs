//! ![bark: Ark on bitcoin](https://gitlab.com/ark-bitcoin/bark/-/raw/master/assets/bark-header-white.jpg)
//!
//! <div align="center">
//! <h1>Bark: Ark on bitcoin</h1>
//! <p>Fast, low-cost, self-custodial payments on bitcoin.</p>
//! </div>
//!
//! <p align="center">
//! <br />
//! <a href="https://docs.second.tech">Docs</a> ·
//! <a href="https://gitlab.com/ark-bitcoin/bark/-/issues">Issues</a> ·
//! <a href="https://second.tech">Website</a> ·
//! <a href="https://blog.second.tech">Blog</a> ·
//! <a href="https://www.youtube.com/@2ndbtc">YouTube</a>
//! </p>
//!
//! <div align="center">
//!
//! [![Release](https://img.shields.io/gitlab/v/release/ark-bitcoin/bark?gitlab_url=https://gitlab.com&sort=semver&label=release)
//! [![Project Status](https://img.shields.io/badge/status-active-brightgreen.svg)](https://gitlab.com/ark-bitcoin/bark)
//! [![License](https://img.shields.io/badge/license-MIT-blue.svg)](https://gitlab.com/ark-bitcoin/bark/-/blob/master/LICENSE)
//! [![PRs welcome](https://img.shields.io/badge/PRs-welcome-brightgreen?logo=git)](https://gitlab.com/ark-bitcoin/bark/-/blob/master/CONTRIBUTING.md)
//! [![Community](https://img.shields.io/badge/community-forum-blue?logo=discourse)](https://community.second.tech)
//!
//! </div>
//! <br />
//!
//! Bark is an implementation of the Ark protocol on bitcoin, led by [Second](https://second.tech).
//!
//! # A tour of Bark
//!
//! Integrating the Ark-protocol offers
//!
//! - 🏃‍♂️ **Smooth boarding**: No channels to open, no on-chain setup required—create a wallet and start transacting
//! - 🤌 **Simplified UX**: Send and receive without managing channels, liquidity, or routing
//! - 🌐 **Universal payments**: Send Ark, Lightning, and on-chain payments from a single off-chain balance
//! - 🔌 **Easier integration**: Client-server architecture reduces complexity compared to P2P protocols
//! - 💸 **Lower costs**: Instant payments at a fraction of on-chain fees
//! - 🔒 **Self-custodial**: Users maintain full control of their funds at all times
//!
//! This guide puts focus on how to use the Rust-API and assumes
//! some basic familiarity with the Ark protocol. We refer to the
//! [protocol docs](http://docs.second.tech/ark-protocol) for an introduction.
//!
//! ## Creating an Ark wallet
//!
//! The user experience of setting up an Ark wallet is pretty similar
//! to setting up an onchain wallet. You need to provide a [bip39::Mnemonic] which
//! can be used to recover funds. Typically, most apps request the user
//! to write down the mnemonic or ensure they use another method for a secure back-up.
//!
//! The user can select an Ark server and a [chain::ChainSource] as part of
//! the configuration. The example below configures
//!
//! You will also need a place to store all [ark::Vtxo]s on the users device.
//! We have implemented [`persist::sqlite::SqliteClient`] which is a sane default on most devices
//! (requires the `sqlite` feature). However, it is possible to implement a
//! [BarkPersister] if you have other requirements.
//!
//! The code-snippet below shows how you can create a [Wallet].
//!
//! ```no_run
//! use std::path::PathBuf;
//! use std::sync::Arc;
//! use bark::{Config, onchain, Wallet, OpenWalletArgs, WalletSeed};
//! use bark::lock_manager::memory::MemoryLockManager;
//! use bark::persist::sqlite::SqliteClient;
//!
//! const MNEMONIC_FILE : &str = "mnemonic";
//!
//! #[tokio::main]
//! async fn main() {
//! 	// Pick the bitcoin network that will be used
//! 	let network = bitcoin::Network::Signet;
//!
//! 	// Configure the wallet
//! 	let config = Config {
//! 		server_address: String::from("https://ark.signet.2nd.dev"),
//! 		esplora_address: Some(String::from("https://esplora.signet.2nd.dev")),
//! 		..Config::network_default(network)
//! 	};
//!
//! 	// Create a sqlite database
//! 	let datadir = PathBuf::from("./bark");
//! 	tokio::fs::create_dir_all(&datadir).await.unwrap();
//!
//! 	// Generate a mnemonic and store it somewhere. To open the wallet
//! 	// again, read it back as in the next example.
//! 	let mnemonic = bip39::Mnemonic::generate(12).expect("12 is valid");
//! 	tokio::fs::write(datadir.join(MNEMONIC_FILE), mnemonic.to_string().as_bytes()).await.unwrap();
//! 	let seed = WalletSeed::new_from_mnemonic(network, &mnemonic);
//!
//! 	let wallet = Wallet::open(network, seed, config, OpenWalletArgs {
//! 		datadir: Some(datadir),
//! 		..Default::default()
//! 	}).await.unwrap();
//! }
//! ```
//!
//! ## Opening an existing Ark wallet
//!
//! The [Wallet] can be opened again by providing the [bip39::Mnemonic] and
//! the [BarkPersister] again. Note, that [`persist::sqlite::SqliteClient`] implements the [BarkPersister]-trait.
//!
//! ```no_run
//! # use std::sync::Arc;
//! # use std::path::PathBuf;
//! # use std::str::FromStr;
//! #
//! # use bip39;
//! # use bitcoin::Network;
//! # use tokio::fs;
//! #
//! # use bark::{Config, Wallet, WalletSeed, OpenWalletArgs};
//! # use bark::lock_manager::memory::MemoryLockManager;
//! # use bark::persist::sqlite::SqliteClient;
//! #
//! const MNEMONIC_FILE : &str = "mnemonic";
//!
//! #[tokio::main]
//! async fn main() {
//! 	let datadir = PathBuf::from("./bark");
//! 	let config = Config {
//! 		server_address: String::from("https://ark.signet.2nd.dev"),
//! 		esplora_address: Some(String::from("https://esplora.signet.2nd.dev")),
//! 		..Config::network_default(Network::Signet)
//! 	};
//!
//! 	let mnemonic_str = fs::read_to_string(datadir.join(MNEMONIC_FILE)).await.unwrap();
//! 	let mnemonic = bip39::Mnemonic::from_str(&mnemonic_str).unwrap();
//! 	let seed = WalletSeed::new_from_mnemonic(Network::Signet, &mnemonic);
//! 	let wallet = Wallet::open(Network::Signet, seed, config, OpenWalletArgs {
//! 		datadir: Some(datadir),
//! 		..Default::default()
//! 	}).await.unwrap();
//! }
//! ```
//!
//! ## Boarding coins
//!
//! Boarding moves on-chain bitcoin from the wallet's on-chain wallet into a vtxo.
//! The vtxo becomes spendable once the funding transaction has
//! [ark::ArkInfo::required_board_confirmations] and the board is registered with
//! the server, which [Wallet::maintenance] does for you.
//!
//! A board vtxo expires [Config::board_lifetime] blocks after the tip by default.
//! Use [Wallet::board] to pick another expiry height, or to fund the board from
//! another wallet: see [BoardBuilder].
//!
//! ```no_run
//! # use std::str::FromStr;
//! # use std::path::PathBuf;
//! #
//! # use bitcoin::Network;
//! # use tokio::fs;
//! #
//! # use bark::{Config, Wallet, OpenWalletArgs, WalletSeed};
//! #
//! # const MNEMONIC_FILE : &str = "mnemonic";
//! #
//! # async fn get_wallet() -> Wallet {
//! #   let datadir = PathBuf::from("./bark");
//! #
//! #   let mnemonic_str = fs::read_to_string(datadir.join(MNEMONIC_FILE)).await.unwrap();
//! #   let mnemonic = bip39::Mnemonic::from_str(&mnemonic_str).unwrap();
//! #   let seed = WalletSeed::new_from_mnemonic(Network::Signet, &mnemonic);
//! #
//! #   let config = Config::network_default(bitcoin::Network::Signet);
//! #   Wallet::open(Network::Signet, seed, config, OpenWalletArgs {
//! #   	datadir: Some(datadir),
//! #   	..Default::default()
//! #   }).await.unwrap()
//! # }
//! #
//! #[tokio::main]
//! async fn main() -> anyhow::Result<()> {
//! 	let wallet = get_wallet().await;
//!
//! 	// Board with the default expiry.
//! 	let board = wallet.board_amount(bitcoin::Amount::from_sat(100_000)).await?;
//!
//! 	// Or board everything, expiring after roughly one day.
//! 	let tip = wallet.chain().tip().await?;
//! 	let board = wallet.board()
//! 		.expiry(tip + bitcoin_ext::BlockDelta::new(144))
//! 		.all()
//! 		.build().await?;
//! 	Ok(())
//! }
//! ```
//!
//! ## Receiving coins
//!
//! Bark receives Ark payments on an [ark::Address]. Call
//! [Wallet::new_address] to generate one.
//!
//! If you are on signet and your Ark server is [https://ark.signet.2nd.dev](https://ark.signet.2nd.dev),
//! you can request some sats from our [faucet](https://signet.2nd.dev).
//!
//! ```no_run
//! # use std::sync::Arc;
//! # use std::str::FromStr;
//! # use std::path::PathBuf;
//! #
//! # use bitcoin::Network;
//! # use tokio::fs;
//! #
//! # use bark::{Config, Wallet, OpenWalletArgs, WalletSeed};
//! # use bark::lock_manager::memory::MemoryLockManager;
//! # use bark::persist::sqlite::SqliteClient;
//! #
//! # const MNEMONIC_FILE : &str = "mnemonic";
//! #
//! # async fn get_wallet() -> Wallet {
//! #   let datadir = PathBuf::from("./bark");
//! #
//! #   let mnemonic_str = fs::read_to_string(datadir.join(MNEMONIC_FILE)).await.unwrap();
//! #   let mnemonic = bip39::Mnemonic::from_str(&mnemonic_str).unwrap();
//! #   let seed = WalletSeed::new_from_mnemonic(Network::Signet, &mnemonic);
//! #
//! #   let config = Config::network_default(bitcoin::Network::Signet);
//! #   Wallet::open(Network::Signet, seed, config, OpenWalletArgs {
//! #   	datadir: Some(datadir),
//! #   	..Default::default()
//! #   }).await.unwrap()
//! # }
//!
//! #[tokio::main]
//! async fn main() -> anyhow::Result<()> {
//! 	let wallet = get_wallet().await;
//! 	let address: ark::Address = wallet.new_address().await?;
//! 	Ok(())
//! }
//! ```
//!
//! ## Sending coins
//!
//! Bark can pay to an [ark::Address], a BOLT11 invoice, a BOLT12 offer,
//! a lightning address, an LNURL-pay link, an onchain [bitcoin::Address]
//! or a BIP 321 payment URI, all from the same off-chain balance.
//!
//! Use [Wallet::parse_payment_request] to parse whatever payment string
//! your user pasted. The resulting [PaymentRequest] lists each way the
//! destination can be paid as an [AvailablePaymentMethod].
//!
//! Some payment methods need an amount from your user, e.g. a bare address
//! or an amountless invoice. Use [movement::PaymentMethod::requires_amount]
//! to decide whether to prompt for one. You can also show the cost of a
//! payment upfront with [Wallet::estimate_payment_fee].
//!
//! ```no_run
//! # use std::sync::Arc;
//! # use std::str::FromStr;
//! # use std::path::PathBuf;
//! #
//! # use bitcoin::Network;
//! # use tokio::fs;
//! #
//! # use bark::{Config, Wallet, OpenWalletArgs, WalletSeed};
//! # use bark::lock_manager::memory::MemoryLockManager;
//! # use bark::persist::sqlite::SqliteClient;
//! #
//! # const MNEMONIC_FILE : &str = "mnemonic";
//! #
//! # async fn get_wallet() -> Wallet {
//! #   let datadir = PathBuf::from("./bark");
//! #
//! #   let mnemonic_str = fs::read_to_string(datadir.join(MNEMONIC_FILE)).await.unwrap();
//! #   let mnemonic = bip39::Mnemonic::from_str(&mnemonic_str).unwrap();
//! #   let seed = WalletSeed::new_from_mnemonic(Network::Signet, &mnemonic);
//! #
//! #   let config = Config::network_default(bitcoin::Network::Signet);
//! #   Wallet::open(Network::Signet, seed, config, OpenWalletArgs {
//! #   	datadir: Some(datadir),
//! #   	..Default::default()
//! #   }).await.unwrap()
//! # }
//! #
//! #[tokio::main]
//! async fn main() -> anyhow::Result<()> {
//! 	let mut wallet = get_wallet().await;
//!
//! 	// Sending spends your vtxos, so make sure the wallet is synced.
//! 	wallet.sync().await;
//!
//! 	// Anything your user can paste: an Ark address, a BOLT11 invoice,
//! 	// a BOLT12 offer, a lightning address, a bitcoin address or a
//! 	// BIP 321 payment URI.
//! 	let destination = "tark1pwh9vsmezqqpharv69q4z8m6x364d5m5prnmcalcalq9pdmzw0y7mpveck4pcfhezqypczkrrj3lkx5ue4qrf4jc7ztpt9htdttmh2judhqnu7aue8p0y9mq47jn9z";
//!
//! 	// Parse the destination into its available payment options.
//! 	let request = wallet.parse_payment_request(destination).await?;
//!
//! 	// Or estimate fees and pick an option in your interface.
//! 	let option = request.default_option().expect("no usable payment method");
//!
//! 	// Use the request amount, or ask your user for one.
//! 	let amount = request.amount.or(Some(bitcoin::Amount::from_sat(10_000)));
//!
//! 	// Use the pay output in your app.
//! 	let pay_output = wallet.send_payment(&option.method, amount, None::<&str>, true).await?;
//!
//! 	Ok(())
//! }
//! ```
//!
//! ## Inspecting the wallet
//!
//! An Ark wallet contains [ark::Vtxo]s. These are just like normal utxos
//! in a bitcoin wallet. They just haven't been confirmed on chain (yet).
//! However, the user remains in full control of the funds and can perform
//! a unilateral exit at any time.
//!
//! The snippet below shows how you can inspect your [WalletVtxo]s.
//!
//! ```no_run
//! # use std::sync::Arc;
//! # use std::str::FromStr;
//! # use std::path::PathBuf;
//! #
//! # use bitcoin::Network;
//! # use tokio::fs;
//! #
//! # use bark::{Config, Wallet, OpenWalletArgs, WalletSeed};
//! # use bark::lock_manager::memory::MemoryLockManager;
//! # use bark::persist::sqlite::SqliteClient;
//! #
//! # const MNEMONIC_FILE : &str = "mnemonic";
//! #
//! # async fn get_wallet() -> Wallet {
//! #   let datadir = PathBuf::from("./bark");
//! #
//! #   let mnemonic_str = fs::read_to_string(datadir.join(MNEMONIC_FILE)).await.unwrap();
//! #   let mnemonic = bip39::Mnemonic::from_str(&mnemonic_str).unwrap();
//! #   let seed = WalletSeed::new_from_mnemonic(Network::Signet, &mnemonic);
//! #
//! #   let config = Config::network_default(bitcoin::Network::Signet);
//! #   Wallet::open(Network::Signet, seed, config, OpenWalletArgs {
//! #   	datadir: Some(datadir),
//! #   	..Default::default()
//! #   }).await.unwrap()
//! # }
//! #
//!
//! #[tokio::main]
//! async fn main() -> anyhow::Result<()> {
//! 	let mut wallet = get_wallet().await;
//!
//! 	// The vtxo's command doesn't sync your wallet
//! 	// When you're not running the daemon, make sure your app is synced
//! 	// before inspecting the wallet
//! 	wallet.sync().await;
//!
//! 	let vtxos: Vec<bark::WalletVtxo> = wallet.vtxos().await.unwrap();
//! 	Ok(())
//! }
//! ```
//!
//! Use [Wallet::balance] if you are only interested in the balance.
//!
//! ## Participating in a round
//!
//! You can participate in a round to refresh your coins. Typically,
//! you want to refresh coins which are soon to expire or you might
//! want to aggregate multiple small vtxos to keep the cost of exit
//! under control.
//!
//! As a wallet developer you can implement your own refresh strategy.
//! This gives you full control over which [ark::Vtxo]s are refreshed and
//! which aren't.
//!
//! This example uses [RefreshStrategy::must_refresh] which is a sane
//! default that selects all [ark::Vtxo]s that must be refreshed.
//!
//! ```no_run
//! # use std::sync::Arc;
//! # use std::str::FromStr;
//! # use std::path::PathBuf;
//! #
//! # use bitcoin::Network;
//! # use tokio::fs;
//! #
//! # use bark::{Config, Wallet, OpenWalletArgs, WalletSeed};
//! # use bark::lock_manager::memory::MemoryLockManager;
//! # use bark::persist::sqlite::SqliteClient;
//! #
//! # const MNEMONIC_FILE : &str = "mnemonic";
//! #
//! # async fn get_wallet() -> Wallet {
//! #   let datadir = PathBuf::from("./bark");
//! #
//! #   let mnemonic_str = fs::read_to_string(datadir.join(MNEMONIC_FILE)).await.unwrap();
//! #   let mnemonic = bip39::Mnemonic::from_str(&mnemonic_str).unwrap();
//! #   let seed = WalletSeed::new_from_mnemonic(Network::Signet, &mnemonic);
//! #
//! #   let config = Config::network_default(bitcoin::Network::Signet);
//! #   Wallet::open(Network::Signet, seed, config, OpenWalletArgs {
//! #   	datadir: Some(datadir),
//! #   	..Default::default()
//! #   }).await.unwrap()
//! # }
//! #
//! use bark::vtxo::RefreshStrategy;
//!
//! #[tokio::main]
//! async fn main() -> anyhow::Result<()> {
//! 	let wallet = get_wallet().await;
//!
//! 	// Select all vtxos that refresh soon
//! 	let tip = wallet.chain().tip().await?;
//! 	let fee_rate = wallet.chain().fee_rates().await.fast;
//! 	let strategy = RefreshStrategy::must_refresh(&wallet, tip, fee_rate);
//!
//! 	let vtxos = wallet.spendable_vtxos_with(&strategy).await?;
//!		wallet.refresh_vtxos(vtxos).await?;
//! 	Ok(())
//! }
//! ```
//!
//! Terms of service may apply, check your server's `ArkInfo.tos_link`.

#[cfg(all(any(target_os = "android", target_os = "ios"), feature = "tls-native-roots"))]
compile_error!("feature `tls-native-roots` can't be used on Android or iOS, use `tls-webpki-roots` instead");

pub extern crate ark;

pub extern crate bip39;
pub extern crate lightning_invoice;
pub extern crate lnurl as lnurllib;

#[macro_use] extern crate anyhow;
#[macro_use] extern crate async_trait;
#[macro_use] extern crate serde;

pub mod actions;
pub mod chain;
pub mod exit;
pub use bark_common::fs_perms;
pub use bark_common::secret;
pub mod movement;
#[cfg(feature = "nwc")]
pub mod nwc;
pub mod onchain;
pub mod payment_request;
pub mod persist;
pub mod refresh;
pub mod round;
pub mod subsystem;
pub mod vtxo;

pub mod lock_manager;

mod arkoor;
mod balance;
mod board;
mod config;
mod htlc;
mod daemon;
mod fees;
mod import;
mod lightning;
mod mailbox;
mod money_badger;
mod notification;
mod offboard;
#[cfg(feature = "socks5-proxy")]
pub mod proxy;
mod recovery;
mod psbtext;
mod utils;

pub use self::arkoor::{ArkoorCreateResult, ArkoorAddressError};
pub use self::balance::{Balance, BalanceSummary};
pub use self::config::{
	AutoRefreshStrategy, BarkNetwork, Config, DaemonConfig, DEFAULT_VTXO_KEY_GAP_LIMIT,
	MAX_VTXO_KEY_GAP_LIMIT,
};
pub use self::daemon::{tip_watcher, DaemonHandle};
pub use self::fees::FeeEstimate;
pub use self::lightning::{Bolt11InvoiceBuilder, LightningSendOptions};
pub use self::import::{ImportVtxoArgs, ImportVtxoError};
pub use self::notification::{WalletNotification, NotificationStream};
pub use self::board::{BoardBuilder, BoardFundingSession};
pub use self::offboard::OffboardResult;
pub use self::payment_request::{
	AvailablePaymentMethod, PaymentInitOutput, PaymentMethodParsingError, PaymentRequest,
};
pub use self::recovery::{MAX_RECOVERY_ATTEMPTS, RecoveryReport, RecoveryReportEntry, RecoveryStatus};
pub use self::utils::url_with_default_https_scheme;
pub use self::vtxo::WalletVtxo;

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context};
use bip39::Mnemonic;
use bitcoin::{Amount, FeeRate, Network, OutPoint};
use bitcoin::bip32::{self, ChildNumber, Fingerprint};
use bitcoin::secp256k1::{self, Keypair, PublicKey};
use futures::stream::FuturesUnordered;
use log::{debug, error, info, trace, warn};
use tokio_stream::StreamExt;

use ark::{ArkInfo, ProtocolEncoding, Vtxo, VtxoId, VtxoPolicy, VtxoRequest};
use ark::attestations::VtxoStatusAttestation;
use ark::address::VtxoDelivery;
use ark::fees::{validate_and_subtract_fee_min_dust, VtxoFeeInfo};
use ark::mailbox::MailboxIdentifier;
use ark::rounds::{RoundAttempt, RoundEvent};
use ark::vtxo::{Full, PubkeyVtxoPolicy, VtxoRef, VTXO_DUST};
use ark::vtxo::policy::signing::VtxoSigner;
use bitcoin_ext::{BlockDelta, BlockHeight, TxStatus};
use server_rpc::{
	protos, ServerConnection, MAX_NB_REGISTER_VTXOS,
	MAX_NB_VTXO_IDS,
};
use server_rpc::protos::VtxoSpendState;
use server_rpc::client::{ConnectError, CreateEndpointError};

use crate::chain::{CachedChainSource, ChainSource, ChainSourceSpec};
use crate::exit::{Exit, ExitError, PresignedExits, RemainingExitTransactions};
use crate::lock_manager::LockManager;
use crate::movement::{Movement, MovementId, PaymentMethod};
use crate::movement::manager::MovementManager;
use crate::notification::NotificationDispatch;
use crate::onchain::{OnchainWalletTrait, Utxo};
use crate::persist::BarkPersister;
use crate::persist::models::{RoundStateId, StoredRoundState, Unlocked};
#[cfg(feature = "socks5-proxy")]
use crate::proxy::proxy_for_url;
use crate::refresh::{MaintenanceRefresh, RefreshManager};
use crate::round::{RoundFlowKind, RoundParticipation, RoundSecretNonces, RoundStatus};
use crate::subsystem::RoundMovement;
use crate::utils::rejected_vtxos_from_error;
use crate::vtxo::{FilterVtxos, VtxoState, VtxoStateKind, VtxoValidationError};
use crate::vtxo::selection::{must_refresh_height, InputSelection, SelectedFeeInfos};

#[cfg(all(feature = "wasm-web", feature = "socks5-proxy"))]
compile_error!("features `wasm-web` does not support feature `socks5-proxy");

#[cfg(all(feature = "wasm-web", feature = "bitcoind-rpc"))]
compile_error!("`wasm-web` does not support the `bitcoind-rpc` feature");

/// Derivation index for Bark usage
const BARK_PURPOSE_INDEX: u32 = 350;
/// Derivation index used to generate keypairs to sign VTXOs
const VTXO_KEYS_INDEX: u32 = 0;
/// Derivation index used to generate keypair for the mailbox
const MAILBOX_KEY_INDEX: u32 = 1;
/// Derivation index used to generate keypair for the recovery mailbox
const RECOVERY_MAILBOX_KEY_INDEX: u32 = 2;
const MISSING_SERVER_TRANSPORT_HELP: &str =
	"This build of bark-wallet does not include an Ark server transport backend. Enable feature `bark-wallet/native` or `bark-wallet/wasm-web` to use server-backed wallet functionality.";

/// The timeout value to use for streaming subscribe requests to the Ark server
const SUBSCRIBE_REQUEST_TIMEOUT: Duration = Duration::from_secs(60 * 60);

lazy_static::lazy_static! {
	/// Global secp context.
	static ref SECP: secp256k1::Secp256k1<secp256k1::All> = secp256k1::Secp256k1::new();
}

/// Cap on server-advertised round nonces; each requested output allocates
/// this many musig nonce pairs, so a huge value would DoS the client.
const MAX_NB_ROUND_NONCES: usize = 16;

/// Minimum `vtxo_exit_delta` accepted on mainnet: roughly eight hours of
/// blocks to notice the server-only timeout leaf and broadcast a unilateral
/// exit. Non-production networks (regtest, signet, testnet) only require it
/// to be non-zero so tests and integrator sessions can use short deltas.
const MIN_MAINNET_VTXO_EXIT_DELTA: BlockDelta = BlockDelta::new(96);

/// Refuse an [ArkInfo] whose parameters would make participation unsafe:
/// `vtxo_lifetime` must leave room to board and broadcast a unilateral exit
/// before the server-only timeout leaf activates and exceed twice the refresh
/// threshold; `vtxo_exit_delta` must keep its CSV window; `nb_round_nonces`
/// must be non-zero and bounded.
fn check_ark_info_safe(
	ark_info: &ArkInfo,
	vtxo_exit_margin: BlockDelta,
	vtxo_refresh_expiry_threshold: BlockDelta,
) -> anyhow::Result<()> {
	let required = ark_info.required_board_confirmations;
	let margin = vtxo_exit_margin.to_u16() as usize;
	let min_safe = required.saturating_add(margin);
	ensure!(ark_info.vtxo_exit_delta > BlockDelta::ZERO,
		"server-advertised vtxo_exit_delta is 0; refusing to connect",
	);
	ensure!(ark_info.nb_round_nonces > 0,
		"server-advertised nb_round_nonces is 0; refusing to connect",
	);
	ensure!(ark_info.nb_round_nonces <= MAX_NB_ROUND_NONCES,
		"server-advertised nb_round_nonces {} exceeds cap {}; refusing to connect",
		ark_info.nb_round_nonces, MAX_NB_ROUND_NONCES,
	);
	if ark_info.network == Network::Bitcoin {
		// No upper bound: a long lifetime is safe because unilateral exit is
		// always available before the server-only timeout leaf activates.
		ensure!((ark_info.vtxo_lifetime.to_u16() as usize) > min_safe,
			"server-advertised vtxo_lifetime {} is unsafe (minimum > {} = \
			required_board_confirmations {} + vtxo_exit_margin {}); refusing to connect",
			ark_info.vtxo_lifetime, min_safe, required, margin,
		);
		// Otherwise a refresh barely leaves the refresh window and maintenance keeps paying.
		let min_refresh = 2 * vtxo_refresh_expiry_threshold.to_u16() as usize;
		ensure!((ark_info.vtxo_lifetime.to_u16() as usize) > min_refresh,
			"server-advertised vtxo_lifetime {} is unsafe (minimum > {} = 2 * \
			vtxo_refresh_expiry_threshold {}); refusing to connect",
			ark_info.vtxo_lifetime, min_refresh, vtxo_refresh_expiry_threshold,
		);
		ensure!(ark_info.vtxo_exit_delta >= MIN_MAINNET_VTXO_EXIT_DELTA,
			"server-advertised vtxo_exit_delta {} is below the mainnet minimum of {} \
			 blocks; refusing to connect",
			ark_info.vtxo_exit_delta, MIN_MAINNET_VTXO_EXIT_DELTA,
		);
	}
	Ok(())
}

/// Log that the server public key has changed.
///
/// Recommends that the user perform an emergency exit to recover their
/// funds on-chain, since a rotated server pubkey makes the original VTXO
/// spend/exit conditions unreachable.
fn log_server_pubkey_changed_error(expected: PublicKey, got: PublicKey) {
	error!(
	    "
Server public key has changed!

The Ark server's public key is different from the one stored when this
wallet was created. This typically happens when:

	- The server operator has rotated their keys
	- You are connecting to a different server
	- The server has been replaced

For safety, this wallet will not connect to the server until you
resolve this. You can recover your funds on-chain by doing an emergency exit.

This will exit your VTXOs to on-chain Bitcoin without needing the server's cooperation.

Expected: {expected}
Got:      {got}")
}

/// Log that the server mailbox pubkey has changed.
fn log_server_mailbox_pubkey_changed_error(expected: PublicKey, got: PublicKey) {
	error!(
	    "
Server mailbox public key has changed!

The Ark server's mailbox public key is different from the one stored when this
wallet was created. This typically happens when:

	- The server operator has rotated their keys
	- You are connecting to a different server
	- The server has been replaced

For safety, this wallet will not connect to the server until you resolve this.

Unlike a server pubkey change, your VTXOs are not at risk - the mailbox pubkey
only affects address receive semantics. Any Ark addresses you previously
shared will stop receiving new payments; you will need to share new addresses
after reconnecting.

Expected: {expected}
Got:      {got}")
}

/// The detailled balance of a Lightning receive.
#[derive(Debug, Clone)]
pub struct LightningReceiveBalance {
	/// Sum of all pending lightning invoices
	pub total: Amount,
	/// Sum of all invoices for which we received the HTLC VTXOs
	pub claimable: Amount,
}

/// Useful Bark wallet info
#[derive(Debug, Clone)]
pub struct DebugInfo {
	/// The bitcoin network the wallet operates on
	pub network: Network,
	/// The ID of the wallet's server mailbox
	pub mailbox_id: MailboxIdentifier,
	/// The xpub from which all VTXO keypairs are derived
	pub vtxo_xpub: bip32::Xpub,
}

pub struct UtxoInfo {
	pub outpoint: OutPoint,
	pub amount: Amount,
	pub confirmation_height: Option<u32>,
}

impl From<Utxo> for UtxoInfo {
	fn from(value: Utxo) -> Self {
		match value {
			Utxo::Local(o) => UtxoInfo {
				outpoint: o.outpoint,
				amount: o.amount,
				confirmation_height: o.confirmation_height.map(|h| h.to_u32()),
			},
			Utxo::Exit(e) => UtxoInfo {
				outpoint: e.vtxo.point(),
				amount: e.vtxo.amount(),
				confirmation_height: Some(e.height.to_u32()),
			},
		}
	}
}

/// Represents an offchain balance structure consisting of available funds, pending amounts in
/// unconfirmed rounds, and pending exits.
pub struct OffchainBalance {
	/// Funds currently available for use. This reflects the spendable balance.
	pub available: Amount,
	/// Funds that are pending in unconfirmed operational rounds.
	pub pending_in_round: Amount,
	/// Funds being unilaterally exited. These may require more onchain confirmations to become
	/// available onchain.
	pub pending_exit: Amount,
}

/// Read-only properties of the Bark wallet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WalletProperties {
	/// The Bitcoin network to run Bark on.
	///
	/// Default value: signet.
	pub network: Network,

	/// The wallet fingerpint
	///
	/// Used on wallet loading to check mnemonic correctness
	pub fingerprint: Fingerprint,

	/// The server public key from the initial connection.
	///
	/// This is used to detect if the Ark server has been replaced,
	/// which could indicate a malicious server. If the server pubkey
	/// changes, the wallet will refuse to connect and warn the user
	/// to perform an emergency exit.
	pub server_pubkey: Option<PublicKey>,

	/// The server's mailbox public key.
	///
	/// Stored so that Ark addresses can be generated without a live
	/// connection to the Ark server. `None` indicates a wallet created
	/// before this field was added; the value is populated on the first
	/// successful handshake. If the key changes, the wallet refuses to
	/// connect until the user resolves the rotation.
	pub server_mailbox_pubkey: Option<PublicKey>,
}

/// Struct representing an extended private key derived from a
/// wallet's seed, used to derive child VTXO keypairs
///
/// The master key is derived by applying a hardened derivation
/// step at index 350 from the wallet's seed (`m/350'`). The VTXO
/// seed is derived by applying a hardened derivation step at
/// index 0 from the master key (`m/350'/0'`).
pub struct WalletSeed {
	master: bip32::Xpriv,
	vtxo: bip32::Xpriv,
}

impl WalletSeed {
	/// Create a new [WalletSeed] from a given BIP-32 master seed
	pub fn new_from_seed(network: Network, seed: &[u8; 64]) -> Self {
		let bark_path = [ChildNumber::from_hardened_idx(BARK_PURPOSE_INDEX).unwrap()];
		let master = bip32::Xpriv::new_master(network, seed)
			.expect("invalid seed")
			.derive_priv(&SECP, &bark_path)
			.expect("purpose is valid");

		let vtxo_path = [ChildNumber::from_hardened_idx(VTXO_KEYS_INDEX).unwrap()];
		let vtxo = master.derive_priv(&SECP, &vtxo_path)
			.expect("vtxo path is valid");

		Self { master, vtxo }
	}

	/// Create a new [WalletSeed] from a given BIP-39 [Mnemonic]
	pub fn new_from_mnemonic(network: Network, mnemonic: &Mnemonic) -> Self {
		Self::new_from_seed(network, &mnemonic.to_seed(""))
	}

	pub fn fingerprint(&self) -> Fingerprint {
		self.master.fingerprint(&SECP)
	}

	fn derive_vtxo_keypair(&self, idx: u32) -> Keypair {
		self.vtxo.derive_priv(&SECP, &[idx.into()]).unwrap().to_keypair(&SECP)
	}

	fn to_mailbox_keypair(&self) -> Keypair {
		let mailbox_path = [ChildNumber::from_hardened_idx(MAILBOX_KEY_INDEX).unwrap()];
		self.master.derive_priv(&SECP, &mailbox_path).unwrap().to_keypair(&SECP)
	}

	fn to_recovery_mailbox_keypair(&self) -> Keypair {
		let mailbox_path = [ChildNumber::from_hardened_idx(RECOVERY_MAILBOX_KEY_INDEX).unwrap()];
		self.master.derive_priv(&SECP, &mailbox_path).unwrap().to_keypair(&SECP)
	}
}

/// Additional arguments for the [Wallet::open] function
pub struct OpenWalletArgs {
	/// Whether to run the background daemon
	///
	/// The daemon syncs the wallet, refreshes VTXOs that are close to expiry,
	/// and progresses emergency exits. When disabled, nothing does this in the
	/// background. [Wallet::sync] alone does not refresh VTXOs: call
	/// [Wallet::maintenance] regularly so that VTXOs do not expire, and call
	/// [Wallet::progress_exits] while an emergency exit is in progress.
	///
	/// Default: true
	pub run_daemon: bool,

	/// The data directory to use for this wallet
	///
	/// This field can be used under most platforms as an alternative to
	/// providing the `persister` and `lock_manager` fields.
	///
	/// This field is ignored if `persister` and `lock_manager` are provided
	/// or for the wasm32 platform.
	///
	/// Default: none
	pub datadir: Option<PathBuf>,

	/// The persister to use for this wallet
	///
	/// Default: returned by [`crate::persist::platform_default`]
	pub persister: Option<Arc<dyn BarkPersister>>,

	/// The lock manager to use for this wallet
	///
	/// Default: returned by [`crate::lock_manager::platform_default`]
	///
	/// On some platforms (linux, macos, windows) the default lock manager
	/// requires a datadir be provided.
	pub lock_manager: Option<Box<dyn LockManager>>,

	/// The onchain wallet to use, if any
	///
	/// Default: none
	pub onchain: Option<Arc<tokio::sync::RwLock<dyn OnchainWalletTrait>>>,

	/// Whether to create a new wallet if no wallet exists
	///
	///  Default: true
	pub create_if_not_exists: bool,

	/// Whether to create a new wallet even if the Ark server cannot be reached
	///
	/// Default: false
	pub create_without_server: bool,

	/// Whether to skip recovering VTXOs from the recovery mailbox.
	///
	/// When false (the default), recovery runs when the wallet is created.
	/// Opening an existing wallet does not start a new recovery.
	///
	/// Default: false
	pub skip_recovery: bool,

	/// A callback function to be called with the outcome of the recovery scan.
	///
	/// Called exactly once per successful open, including when no scan ran, so
	/// the absence of a call never has to be interpreted.
	///
	/// Default: none
	pub on_recovery_finished: Option<Box<dyn FnOnce(RecoveryStatus) + Send + Sync>>,
}

impl Default for OpenWalletArgs {
	fn default() -> Self {
	    Self {
			run_daemon: true,
			onchain: None,
			datadir: None,
			persister: None,
			lock_manager: None,
			create_if_not_exists: true,
			create_without_server: false,
			skip_recovery: false,
			on_recovery_finished: None,
		}
	}
}

struct WalletInner {
	/// The chain source the wallet is connected to
	chain: Arc<CachedChainSource>,

	/// Exit subsystem handling unilateral exits and on-chain reconciliation outside Ark rounds.
	exit: Exit,

	/// Allows easy creation of and management of wallet fund movements.
	movements: Arc<MovementManager>,

	/// Dispatch for wallet notifications
	notifications: NotificationDispatch,

	/// Active runtime configuration for networking, fees, policies and thresholds.
	config: Config,

	/// Persistence backend for wallet state (keys metadata, VTXOs, movements, round state, etc.).
	db: Arc<dyn BarkPersister>,

	/// Coordinates access to the wallet's protected resources. The caller
	/// picks a backend whose enforcement scope matches how the wallet is
	/// deployed; see [`crate::lock_manager`].
	lock_manager: Box<dyn LockManager>,

	/// Deterministic seed material used to generate wallet keypairs.
	seed: WalletSeed,

	/// The running Nostr Wallet Connect services, once a persister has been
	/// registered with [Wallet::init_nwc]. NWC is tied to the daemon: it starts
	/// with [Wallet::start_daemon] and stops with [Wallet::stop_daemon].
	#[cfg(feature = "nwc")]
	nwc: parking_lot::Mutex<Option<std::sync::Arc<crate::nwc::NwcManager>>>,

	/// Live connection to an Ark server for round participation and synchronization.
	///
	/// Lazily initialised on first use via [`Wallet::require_server`]. A
	/// [`OnceCell`] is the right primitive here: concurrent callers on a
	/// cold cell all await the same in-flight `connect_to_server` future
	/// instead of each opening a fresh gRPC channel. The cell itself is
	/// swapped out by [`Wallet::reconnect_server`].
	server: parking_lot::RwLock<Arc<tokio::sync::OnceCell<ServerConnection>>>,

	/// Onchain wallet used for boarding, exit fee-bumping, and onchain syncing.
	///
	/// When present, the wallet can perform onchain operations without the
	/// caller having to supply a wallet on every call.
	onchain: Option<Arc<tokio::sync::RwLock<dyn OnchainWalletTrait>>>,

	/// A handle to the currently running daemon, if any.
	daemon: parking_lot::Mutex<Option<DaemonHandle>>,

	/// Held for the whole of [Wallet::stop_daemon_wait], so a call that overlaps
	/// another waits for that stop to finish.
	stop_wait: tokio::sync::Mutex<()>,

	/// The last chain tip at which we scanned spendable VTXOs for on-chain (force) exits.
	/// The scan is skipped while the tip is unchanged, since a VTXO's on-chain status can
	/// only change across blocks.
	last_force_exit_scan_tip: tokio::sync::Mutex<Option<BlockHeight>>,

	/// In-memory MuSig2 secret cosign nonces for in-flight round attempts.
	/// See [`RoundSecretNonces`].
	pub(crate) round_secret_nonces: RoundSecretNonces,

	/// The report of the last recovery that finished in this process. The
	/// recovery action drops its checkpoint when it is done, so this is where the
	/// final report is read from.
	finished_recovery: parking_lot::Mutex<Option<RecoveryReport>>,

	/// Whether the scheduled delegated refreshes need a flush.
	/// See [`crate::refresh`].
	refresh: RefreshManager,
}

/// The central entry point for using this library as an Ark wallet.
///
/// Note that a [Wallet] instance can freely be [Clone]'ed to refer to the same
/// wallet.
///
/// Overview
/// - Wallet encapsulates the complete Ark client implementation:
///   - address generation (Ark addresses/keys)
///     - [Wallet::new_address],
///     - [Wallet::new_address_with_index],
///     - [Wallet::peek_address],
///     - [Wallet::validate_arkoor_address]
///   - boarding onchain funds into Ark from an onchain wallet (see [onchain::OnchainWalletTrait])
///     - [Wallet::board_amount],
///     - [Wallet::board_all],
///     - [Wallet::board]: configure a board, or fund it from another wallet with
///       [Wallet::board_psbt]
///   - offboarding Ark funds to move them back onchain
///     - [Wallet::offboard_vtxos],
///     - [Wallet::offboard_all]
///   - sending and receiving Ark payments (including to BOLT11/BOLT12 invoices)
///     - [Wallet::send_arkoor_payment],
///     - [Wallet::pay_lightning_invoice],
///     - [Wallet::pay_lightning_address],
///     - [Wallet::pay_lightning_offer]
///   - tracking, selecting, and refreshing VTXOs
///     - [Wallet::vtxos],
///     - [Wallet::vtxos_with],
///     - [Wallet::refresh_vtxos]
///   - syncing with the Ark server, emergency exits and performing general maintenance
///     - [Wallet::maintenance]: Syncs everything off-chain and refreshes VTXOs where
///       necessary,
///     - [Wallet::maintenance_refresh]: Refreshes VTXOs where necessary without syncing
///       anything, as [Config::auto_refresh_strategy] says,
///     - [Wallet::sync]: Syncs feerates, the mailbox, rounds, boards, offboards, arkoor sends,
///       Lightning sends and receives, force-exited VTXOs, and a recovery from seed in progress,
///     - [Wallet::sync_onchain]: Syncs the on-chain wallet,
///     - [Wallet::sync_exits]: Updates the status of emergency exits and advances each exit as
///       far as possible,
///     - [Wallet::sync_pending_lightning_send_vtxos]: Drives pending Lightning payments,
///     - [Wallet::try_claim_all_lightning_receives]: Claims pending Lightning receives, and
///       waits for payment when `wait` is true,
///     - [Wallet::sync_pending_boards]: Drives pending boards: broadcasts them when it can, waits
///       for confirmations, and registers them with the Ark server for use in off-chain
///       payments. A board funded from an unfinalized PSBT waits for another party to
///       broadcast its funding transaction
///
/// Key capabilities
/// - Address management:
///   - derive and peek deterministic Ark addresses and their indices
/// - Funds lifecycle:
///   - board funds from an external onchain wallet onto the Ark
///   - send out-of-round Ark payments (arkoor)
///   - offboard funds to onchain addresses
///   - manage HTLCs and Lightning receives/sends
/// - VTXO management:
///   - query spendable and pending VTXOs
///   - refresh expiring or risky VTXOs
///   - compute balance broken down by spendable/pending states
/// - Synchronization and maintenance:
///   - sync against the Ark server and the onchain source
///   - reconcile pending rounds, exits, and offchain state
///   - periodic maintenance helpers (e.g., auto-register boards, refresh policies)
///
/// Construction and persistence
///
/// A [Wallet] is opened or created using a mnemonic and a backend implementing [BarkPersister].
/// The [Wallet::open] function allows for opening and creating a wallet if it doesn't exist yet.
/// Check out the documentation on [OpenWalletArgs] for all optional arguments.
///
/// Example
/// ```no_run
/// use std::path::PathBuf;
/// use std::sync::Arc;
/// use tokio::fs;
/// use bark::{Config, onchain, Wallet, OpenWalletArgs, WalletSeed};
/// use bark::lock_manager::memory::MemoryLockManager;
/// use bark::persist::sqlite::SqliteClient;
///
/// const MNEMONIC_FILE : &str = "mnemonic";
///
/// #[tokio::main]
/// async fn main() {
/// 	// Pick the bitcoin network that will be used
/// 	let network = bitcoin::Network::Signet;
///
/// 	// Configure the wallet
/// 	let config = Config {
/// 		server_address: String::from("https://ark.signet.2nd.dev"),
/// 		esplora_address: Some(String::from("https://esplora.signet.2nd.dev")),
/// 		..Config::network_default(network)
/// 	};
///
/// 	// Create a sqlite database
/// 	let datadir = PathBuf::from("./bark");
/// 	fs::create_dir_all(&datadir).await.unwrap();
///
/// 	// Generate a mnemonic and store it somewhere. To open the wallet
/// 	// again, read it back instead of generating a new one.
/// 	let mnemonic = bip39::Mnemonic::generate(12).expect("12 is valid");
/// 	fs::write(datadir.join(MNEMONIC_FILE), mnemonic.to_string().as_bytes()).await.unwrap();
/// 	let seed = WalletSeed::new_from_mnemonic(network, &mnemonic);
///
/// 	let wallet = Wallet::open(network, seed, config, OpenWalletArgs {
/// 		datadir: Some(datadir),
/// 		..Default::default()
/// 	}).await.unwrap();
/// }
/// ```
#[derive(Clone)]
pub struct Wallet {
	inner: Arc<WalletInner>,
}

impl Wallet {
	pub async fn network(&self) -> anyhow::Result<Network> {
		Ok(self.properties().await?.network)
	}

	/// Access the server's chain source
	pub fn chain(&self) -> &Arc<CachedChainSource> {
		&self.inner.chain
	}

	/// Access the exit manager
	pub fn exit_mgr(&self) -> &Exit {
		&self.inner.exit
	}

	/// Access the movements manager
	pub fn movements_mgr(&self) -> &MovementManager {
		&self.inner.movements
	}

	/// Peek at the keypair directly after currently last revealed one,
	/// together with its index, without storing it.
	pub async fn peek_next_keypair(&self) -> anyhow::Result<(Keypair, u32)> {
		let last_revealed = self.inner.db.get_last_vtxo_key_index().await?;

		let index = last_revealed.map(|i| i + 1).unwrap_or(u32::MIN);
		let keypair = self.inner.seed.derive_vtxo_keypair(index);

		Ok((keypair, index))
	}

	/// Derive and store the keypair directly after currently last revealed one,
	/// together with its index.
	pub async fn derive_store_next_keypair(&self) -> anyhow::Result<(Keypair, u32)> {
		let (keypair, index) = self.peek_next_keypair().await?;
		self.inner.db.store_vtxo_key(index, keypair.public_key()).await?;
		Ok((keypair, index))
	}

	#[deprecated(note = "use peek_keypair instead")]
	pub async fn peak_keypair(&self, index: u32) -> anyhow::Result<Keypair> {
		self.peek_keypair(index).await
	}

	/// Retrieves a keypair based on the provided index and checks if the corresponding public key
	/// exists in the [Vtxo] database.
	///
	/// # Arguments
	///
	/// * `index` - The index used to derive a keypair.
	///
	/// # Returns
	///
	/// * `Ok(Keypair)` - If the keypair is successfully derived and its public key exists in the
	///   database.
	/// * `Err(anyhow::Error)` - If the public key does not exist in the database or if an error
	///   occurs during the database query.
	pub async fn peek_keypair(&self, index: u32) -> anyhow::Result<Keypair> {
		let keypair = self.inner.seed.derive_vtxo_keypair(index);
		if self.inner.db.get_public_key_idx(&keypair.public_key()).await?.is_some() {
			Ok(keypair)
		} else {
			bail!("VTXO key {} does not exist, please derive it first", index)
		}
	}

	/// Map each key in `wanted` we can derive from our seed to its keypair.
	///
	/// Keys the wallet already revealed come from the database. The rest are
	/// matched by one scan of the unrevealed key space, which tolerates a run of
	/// `gap_limit` indices that do not match and extends that window on every
	/// match. Only keys at or below a match are stored, so a scan that matches
	/// nothing leaves the key index unchanged. Keys that never match are absent
	/// from the result.
	///
	/// Errors if `gap_limit` is above [MAX_VTXO_KEY_GAP_LIMIT].
	pub(crate) async fn find_vtxo_keypairs(
		&self,
		wanted: impl IntoIterator<Item = PublicKey>,
		gap_limit: u32,
	) -> anyhow::Result<HashMap<PublicKey, Keypair>> {
		// Disallow unreasonable gap limits to avoid allocating enormous amounts of memory.
		if gap_limit > MAX_VTXO_KEY_GAP_LIMIT {
			bail!("vtxo key gap limit {gap_limit} is above the maximum of {}",
				MAX_VTXO_KEY_GAP_LIMIT);
		}

		// A revealed key is already on record, so only scan for what is left.
		let mut found = HashMap::new();
		let mut unrevealed = HashSet::new();
		for pubkey in wanted {
			match self.pubkey_keypair(&pubkey).await? {
				Some((_idx, keypair)) => { found.insert(pubkey, keypair); },
				None => { unrevealed.insert(pubkey); },
			}
		}
		if unrevealed.is_empty() {
			return Ok(found);
		}

		// We should derive unrevealed keys, so we add one to the last key index.
		let start_idx = self.inner.db.get_last_vtxo_key_index().await?.map(|i| i + 1).unwrap_or(0);
		let mut frontier = start_idx.saturating_add(gap_limit);
		let mut idx = start_idx;
		let mut gap = Vec::<(u32, PublicKey)>::new();
		while idx <= frontier && !unrevealed.is_empty() {
			let keypair = self.inner.seed.derive_vtxo_keypair(idx);
			let pubkey = keypair.public_key();
			if unrevealed.remove(&pubkey) {
				// Reveal this key and the unmatched keys below it, because the
				// wallet issues keys in sequence.
				gap.push((idx, pubkey));
				self.inner.db.store_vtxo_keys(&gap).await?;
				gap.clear();
				found.insert(pubkey, keypair);

				// `frontier` is the last index the scan tests. This index matched,
				// so the next run of unused indices starts at idx + 1.
				frontier = idx.saturating_add(1).saturating_add(gap_limit);
			} else {
				gap.push((idx, pubkey));
			}
			let Some(next_idx) = idx.checked_add(1) else { break };
			idx = next_idx;
		}

		Ok(found)
	}

	/// Retrieves the [Keypair] for a provided [PublicKey]
	///
	/// # Arguments
	///
	/// * `public_key` - The public key for which the keypair must be found
	///
	/// # Returns
	/// * `Ok(Some(u32, Keypair))` - If the pubkey is found, the derivation-index and keypair are
	///                              returned
	/// * `Ok(None)` - If the pubkey cannot be found in the database
	/// * `Err(anyhow::Error)` - If an error occurred related to the database query
	pub async fn pubkey_keypair(&self, public_key: &PublicKey) -> anyhow::Result<Option<(u32, Keypair)>> {
		if let Some(index) = self.inner.db.get_public_key_idx(&public_key).await? {
			Ok(Some((index, self.inner.seed.derive_vtxo_keypair(index))))
		} else {
			Ok(None)
		}
	}

	/// Retrieves the [Keypair] for a provided [Vtxo]
	///
	/// # Arguments
	///
	/// * `vtxo` - The vtxo for which the key must be found
	///
	/// # Returns
	/// * `Ok(Some(Keypair))` - If the pubkey is found, the keypair is returned
	/// * `Err(anyhow::Error)` - If the corresponding public key doesn't exist
	///   in the database or a database error occurred.
	pub async fn get_vtxo_key(&self, vtxo: impl VtxoRef) -> anyhow::Result<Keypair> {
		let bare_vtxo = match vtxo.as_bare_vtxo() {
			Some(bare) => bare,
			None => Cow::Owned(self.get_vtxo_by_id(vtxo.vtxo_id()).await?.vtxo),
		};
		let pubkey = self.find_signable_clause(&bare_vtxo).await
			.context("VTXO is not signable by wallet")?
			.pubkey();
		let idx = self.inner.db.get_public_key_idx(&pubkey).await?
			.context("VTXO key not found")?;
		Ok(self.inner.seed.derive_vtxo_keypair(idx))
	}

	#[deprecated(note = "use peek_address instead")]
	pub async fn peak_address(&self, index: u32) -> anyhow::Result<ark::Address> {
		self.peek_address(index).await
	}

	/// Peek for an [ark::Address] at the given key index.
	///
	/// May return an error if the address at the given index has not been derived yet.
	pub async fn peek_address(&self, index: u32) -> anyhow::Result<ark::Address> {
		let properties = self.properties().await?;
		let network = properties.network;
		let keypair = self.peek_keypair(index).await?;
		let mailbox = self.mailbox_identifier();


		let (server_pubkey, mailbox_pubkey) =
			if let (Some(spk), Some(mpk)) = (properties.server_pubkey, properties.server_mailbox_pubkey) {
				(spk, mpk)
			} else {
				let (_, ark_info) = self.require_server().await?;
				(ark_info.server_pubkey, ark_info.mailbox_pubkey)
			};

		Ok(ark::Address::builder()
			.testnet(network != bitcoin::Network::Bitcoin)
			.server_pubkey(server_pubkey)
			.pubkey_policy(keypair.public_key())
			.mailbox(mailbox_pubkey, mailbox, &keypair)
			.context("failed to assign mailbox")?
			.into_address()
			.context("failed to build address")?)
	}

	/// Generate a new [ark::Address] and returns the index of the key used to create it.
	///
	/// This derives and stores the keypair directly after currently last revealed one.
	pub async fn new_address_with_index(&self) -> anyhow::Result<(ark::Address, u32)> {
		let (_, index) = self.derive_store_next_keypair().await?;
		let addr = self.peek_address(index).await?;
		Ok((addr, index))
	}

	/// Generate a new mailbox [ark::Address].
	pub async fn new_address(&self) -> anyhow::Result<ark::Address> {
		let (addr, _) = self.new_address_with_index().await?;
		Ok(addr)
	}

	/// Sign an arbitrary message with the key of the given [ark::Address].
	///
	/// Returns `Ok(None)` if the address is not one of this wallet's own
	/// addresses or its key has not been derived yet.
	///
	/// The resulting signature can be verified with
	/// [ark::message::verify_for_address] against the address.
	pub async fn sign_message(
		&self,
		message: &[u8],
		address: &ark::Address,
	) -> anyhow::Result<Option<secp256k1::schnorr::Signature>> {
		let pubkey = address.policy().user_pubkey().context("unsupported VTXO policy")?;
		let Some((_, keypair)) = self.pubkey_keypair(&pubkey).await? else {
			return Ok(None);
		};
		Ok(Some(ark::message::sign(&keypair, message)))
	}

	/// Create a new wallet
	///
	/// This function simply initiates a new wallet; use [Wallet::open] to open
	/// it afterwards. That open does not recover VTXOs from the mnemonic. To
	/// restore a wallet, call [Wallet::open] with `create_if_not_exists` set to
	/// true instead: it creates the wallet and, unless `skip_recovery` is set,
	/// runs the recovery.
	///
	/// `lock_manager` coordinates access to the wallet's protected resources. Pick a backend
	/// whose enforcement scope matches how the wallet is deployed — see [`crate::lock_manager`].
	pub async fn create(
		network: Network,
		seed: &WalletSeed,
		config: &Config,
		db: &dyn BarkPersister,
		lock_manager: &dyn LockManager,
		allow_unreachable_server: bool,
	) -> anyhow::Result<()> {
		trace!("Config: {:?}", config);

		let wallet_fingerprint = seed.fingerprint();

		// Block concurrent creators against the same locking universe. A
		// short timeout is fine: if a sibling process wins the race they
		// will have committed the wallet by the time we'd time out, and
		// the `read_properties` check below catches that case cleanly.
		let create_guard = lock_manager.lock(
			&format!("{}.create", wallet_fingerprint),
			Duration::from_secs(5),
		).await.context("wallet initialization already in progress")?;

		if let Some(existing) = db.read_properties().await? {
			trace!("Existing config: {:?}", existing);
			bail!("cannot overwrite already existing config")
		}

		// Try to connect to the server and get its pubkey. An unsafe ArkInfo
		// is treated the same as an unreachable server: when
		// `allow_unreachable_server` is set, both drop to `(None, None)` so
		// we can still produce an offline wallet and revisit the server on
		// the next open.
		let (server_pubkey, mailbox_pubkey) = match Self::connect_to_server(&config, network).await {
			Ok(conn) => {
				let ark_info = conn.ark_info().await;
				match check_ark_info_safe(
					&ark_info, config.vtxo_exit_margin, config.vtxo_refresh_expiry_threshold,
				) {
					Ok(()) => (Some(ark_info.server_pubkey), Some(ark_info.mailbox_pubkey)),
					Err(err) if allow_unreachable_server => {
						warn!("server-advertised ArkInfo is unsafe, \
							treating as unavailable: {:#}", err);
						(None, None)
					},
					Err(err) => return Err(err),
				}
			},
			Err(_) if allow_unreachable_server => (None, None),
			Err(err) => {
				bail!("Failed to connect to provided server: {:#}", err);
			},
		};

		let properties = WalletProperties {
			network,
			fingerprint: wallet_fingerprint,
			server_pubkey,
			server_mailbox_pubkey: mailbox_pubkey,
		};

		// write the config to db
		db.init_wallet(&properties).await.context("cannot init wallet in the database")?;
		info!("Created wallet with fingerprint: {}", wallet_fingerprint);
		if let Some(pk) = server_pubkey {
			info!("Stored server pubkey: {}", pk);
		}

		// The wallet exists from this point on — drop the creation lock
		// so another process is free to open it.
		drop(create_guard);

		Ok(())
	}

	/// Open an existing wallet or create one if `options.create_if_not_exists` is true
	pub async fn open(
		network: Network,
		seed: WalletSeed,
		config: Config,
		args: OpenWalletArgs,
	) -> anyhow::Result<Wallet> {
		if !(1..=3).contains(&config.change_vtxo_split_factor) {
			bail!("change_vtxo_split_factor must be 1, 2 or 3, got {}",
				config.change_vtxo_split_factor,
			);
		}
		// A config built in code has not been through Config::load.
		config.check_refresh_schedule()?;

		let fingerprint = seed.fingerprint();
		let lock_manager = if let Some(lm) = args.lock_manager {
			lm
		} else {
			crate::lock_manager::platform_default(args.datadir.as_ref(), Some(fingerprint))
				.context("failed to instantiate platform default lock manager")?
		};

		let db = if let Some(db) = args.persister {
			db
		} else {
			if let Some(ref datadir) = args.datadir {
				#[cfg(not(target_arch = "wasm32"))]
				if !datadir.exists() && args.create_if_not_exists {
					tokio::fs::create_dir_all(datadir).await.with_context(|| format!(
						"failed to create datadir at {}", datadir.display(),
					))?;
				}
			}
			crate::persist::platform_default(args.datadir.as_ref(), Some(fingerprint)).await
				.context("failed to instantiate platform default persister")?
		};

		let mut created_now = false;
		let properties = if let Some(p) = db.read_properties().await? {
			p
		} else if args.create_if_not_exists {
			Self::create(
				network, &seed, &config, &*db, &*lock_manager, args.create_without_server,
			).await.context("error creating new wallet")?;
			created_now = true;
			db.read_properties().await?
				.context("create failed: no wallet properties after Wallet::create was called")?
		} else {
			bail!("wallet does not exist; use Wallet::create or \
				set options.create_if_not_exists to true");
		};

		if properties.fingerprint != fingerprint {
			bail!("incorrect mnemonic")
		}

		let chain_source = if let Some(ref url) = config.esplora_address {
			ChainSourceSpec::Esplora {
				url: url.clone(),
			}
		} else if let Some(ref url) = config.bitcoind_address {
			let auth = if let Some(ref c) = config.bitcoind_cookiefile {
				bitcoin_ext::rpc::Auth::CookieFile(c.clone())
			} else {
				bitcoin_ext::rpc::Auth::UserPass(
					config.bitcoind_user.clone().context("need bitcoind auth config")?,
					config.bitcoind_pass.as_ref().context("need bitcoind auth config")?
						.leak_ref().clone(),
				)
			};
			ChainSourceSpec::Bitcoind {
				url: url.clone(),
				auth,
				zmq: config.bitcoind_zmq_address.clone(),
			}
		} else {
			bail!("Need to either provide esplora or bitcoind info");
		};

		#[cfg(feature = "socks5-proxy")]
		let chain_proxy = proxy_for_url(&config.socks5_proxy, chain_source.url())?;
		let chain_source_client = ChainSource::new(
			chain_source, properties.network,
			#[cfg(feature = "socks5-proxy")] chain_proxy.as_deref(),
		).await?;
		let chain = Arc::new(CachedChainSource::new(chain_source_client, config.fallback_fee_rate));
		chain.require_version().await
			.context("provided chain source doesn't meet version requirement")?;

		let server = parking_lot::RwLock::new(Arc::new(tokio::sync::OnceCell::new()));

		let notifications = NotificationDispatch::new();
		let movements = Arc::new(MovementManager::new(db.clone(), notifications.clone()));
		let exit = Exit::new(db.clone(), chain.clone(), movements.clone()).await?;

		let onchain = args.onchain;
		let ret = Wallet { inner: Arc::new(WalletInner {
			config, db, lock_manager, seed, exit, movements, notifications, server, chain,
			onchain,
			daemon: parking_lot::Mutex::new(None),
			stop_wait: tokio::sync::Mutex::new(()),
			#[cfg(feature = "nwc")]
			nwc: parking_lot::Mutex::new(None),
			last_force_exit_scan_tip: tokio::sync::Mutex::new(None),
			round_secret_nonces: RoundSecretNonces::new(),
			finished_recovery: parking_lot::Mutex::new(None),
			refresh: RefreshManager::new(),
		})};

		ret.inner.exit.load().await
			.context("error loading exit system after opening wallet")?;

		let recovery = if !created_now {
			// A recovery an earlier open started is resumed by the sync.
			match ret.pending_recovery().await {
				Ok(Some(recovery)) => RecoveryStatus::InProgress(recovery.report),
				Ok(None) => RecoveryStatus::NotRun,
				Err(e) => RecoveryStatus::Failed(e),
			}
		} else if args.skip_recovery {
			info!("Seed-based wallet recovery explicitly skipped");
			RecoveryStatus::NotRun
		} else {
			// Recover any VTXOs the server knows for our keys or that were
			// backed up to the seed-derived recovery mailbox. Best-effort so it
			// can't abort wallet creation, but a failure means funds may be
			// missing — surface it loudly.
			let status = ret.start_recovery().await;
			match &status {
				RecoveryStatus::Failed(e) => error!("VTXO recovery from seed could not be \
					started; funds may be missing from this wallet: {:#}", e),
				RecoveryStatus::InProgress(report) => warn!("VTXO recovery from seed is not \
					done: {} vtxos are still missing and kept locked; it resumes on the next \
					sync", report.failed().len()),
				RecoveryStatus::NotRun | RecoveryStatus::Completed(_) => {},
			}
			status
		};

		if args.run_daemon {
			ret.start_daemon()
				.context("failed to start daemon after opening wallet")?;
		}

		// Last, so the callback only ever fires for an open that returns a wallet.
		if let Some(callback) = args.on_recovery_finished {
			callback(recovery);
		}

		Ok(ret)
	}

	/// Builds a wallet on an in-memory database, with a chain source and an
	/// Ark server that cannot be reached, for tests of paths that must not
	/// reach either: a call that does reach them fails. The connection is
	/// returned because dropping it drops the database.
	#[cfg(all(test, feature = "sqlite"))]
	pub(crate) async fn offline_for_test() -> (Wallet, rusqlite::Connection) {
		let lock_manager = Box::new(crate::lock_manager::memory::MemoryLockManager::new());
		Self::offline_for_test_with_locks(lock_manager).await
	}

	/// Same as [Self::offline_for_test], with the given lock manager.
	#[cfg(all(test, feature = "sqlite"))]
	pub(crate) async fn offline_for_test_with_locks(
		lock_manager: Box<dyn LockManager>,
	) -> (Wallet, rusqlite::Connection) {
		let network = Network::Regtest;
		let seed = WalletSeed::new_from_seed(network, &[1; 64]);
		let mut config = Config::network_default(network);
		config.server_address = "http://127.0.0.1:1".to_owned();

		let (path, conn) = crate::persist::sqlite::helpers::in_memory_db();
		let db: Arc<dyn BarkPersister> = Arc::new(crate::persist::sqlite::SqliteClient::open(path).unwrap());
		db.init_wallet(&WalletProperties {
			network,
			fingerprint: seed.fingerprint(),
			server_pubkey: None,
			server_mailbox_pubkey: None,
		}).await.unwrap();

		let chain = Arc::new(CachedChainSource::offline_for_test(network));
		let notifications = NotificationDispatch::new();
		let movements = Arc::new(MovementManager::new(db.clone(), notifications.clone()));
		let exit = Exit::new(db.clone(), chain.clone(), movements.clone()).await.unwrap();
		let wallet = Wallet { inner: Arc::new(WalletInner {
			config, db, seed, exit, movements, notifications, chain,
			lock_manager,
			server: parking_lot::RwLock::new(Arc::new(tokio::sync::OnceCell::new())),
			onchain: None,
			daemon: parking_lot::Mutex::new(None),
			stop_wait: tokio::sync::Mutex::new(()),
			finished_recovery: parking_lot::Mutex::new(None),
			last_force_exit_scan_tip: tokio::sync::Mutex::new(None),
			round_secret_nonces: RoundSecretNonces::new(),
			#[cfg(feature = "nwc")]
			nwc: parking_lot::Mutex::new(None),
			refresh: RefreshManager::new(),
		})};
		(wallet, conn)
	}

	/// Returns the config used to create/load the bark [Wallet].
	pub fn config(&self) -> &Config {
		&self.inner.config
	}

	/// Retrieves the [WalletProperties] of the current bark [Wallet].
	pub async fn properties(&self) -> anyhow::Result<WalletProperties> {
		let properties = self.inner.db.read_properties().await?.context("Wallet is not initialised")?;
		Ok(properties)
	}

	/// Returns the fingerprint of the wallet.
	pub fn fingerprint(&self) -> Fingerprint {
		self.inner.seed.fingerprint()
	}

	/// Returns the xpub from which all VTXO keypairs are derived.
	pub fn vtxo_xpub(&self) -> bip32::Xpub {
		bip32::Xpub::from_priv(&SECP, &self.inner.seed.vtxo)
	}

	/// Returns wallet information that helps to debug issues.
	pub async fn debug_info(&self) -> anyhow::Result<DebugInfo> {
		Ok(DebugInfo {
			network: self.network().await?,
			mailbox_id: self.mailbox_identifier(),
			vtxo_xpub: self.vtxo_xpub(),
		})
	}

	async fn connect_to_server(
		config: &Config,
		network: Network,
	) -> anyhow::Result<ServerConnection> {
		let server_address = crate::utils::url_with_default_https_scheme(&config.server_address);
		let mut builder = ServerConnection::builder()
			.address(&server_address)
			.network(network);

		#[cfg(feature = "socks5-proxy")]
		if let Some(proxy) = proxy_for_url(&config.socks5_proxy, &server_address)? {
			builder = builder.proxy(&proxy)
		}

		if let Some(ref ua) = config.user_agent {
			builder = builder.user_agent(ua);
		}

		builder.connect().await.map_err(wrap_server_connect_error)
			.context("Failed to connect to Ark server")
	}

	async fn require_server(&self) -> anyhow::Result<(ServerConnection, ArkInfo)> {
		// Connect lazily if not yet connected. `get_or_try_init` ensures
		// concurrent callers on a cold cell all await the same in-flight
		// connect future instead of each opening a fresh gRPC channel.
		let conn = self.server_cell().get_or_try_init(|| async {
			let network = self.properties().await?.network;
			Self::connect_to_server(&self.inner.config, network).await
				.context("You should be connected to Ark server to perform this action")
		}).await?.clone();

		let ark_info = conn.ark_info().await;
		check_ark_info_safe(
			&ark_info,
			self.inner.config.vtxo_exit_margin,
			self.inner.config.vtxo_refresh_expiry_threshold,
		)?;
		self.check_and_store_server_keys(&ark_info).await?;

		Ok((conn, ark_info))
	}

	/// The cell holding the current connection to the Ark server.
	///
	/// Returns a clone so the lock on [WalletInner::server]
	/// is never held across an await point.
	pub(crate) fn server_cell(&self) -> Arc<tokio::sync::OnceCell<ServerConnection>> {
		self.inner.server.read().clone()
	}

	/// Replace the connection to the Ark server with a newly established one.
	///
	/// An existing connection only notices that its network path died once
	/// its keepalive times out. Call this when the connection is likely
	/// stale, for example after the process was suspended or the network
	/// changed.
	///
	/// The existing connection is kept if the new one cannot be established
	/// or if the server behind it is rejected.
	pub async fn reconnect_server(&self) -> anyhow::Result<()> {
		let network = self.properties().await?.network;
		let conn = Self::connect_to_server(&self.inner.config, network).await?;
		self.check_server(&conn).await?;
		*self.inner.server.write() = Arc::new(tokio::sync::OnceCell::new_with(Some(conn)));

		Ok(())
	}

	/// Check that `srv` is reachable and that the
	/// Ark server behind it is safe to use.
	async fn check_server(&self, srv: &ServerConnection) -> anyhow::Result<()> {
		srv.check_connection().await?;
		let ark_info = srv.ark_info().await;
		ark_info.fees.validate().context("invalid fee schedule")?;
		check_ark_info_safe(
			&ark_info,
			self.inner.config.vtxo_exit_margin,
			self.inner.config.vtxo_refresh_expiry_threshold,
		)?;
		self.check_and_store_server_keys(&ark_info).await?;

		Ok(())
	}

	/// Returns the configured onchain wallet, if any.
	pub fn onchain(&self) -> Option<Arc<tokio::sync::RwLock<dyn OnchainWalletTrait>>> {
		self.inner.onchain.clone()
	}

	/// Sync the internal onchain wallet against the chain source, if one is configured.
	pub async fn sync_onchain(&self) -> anyhow::Result<()> {
		if let Some(onchain) = self.inner.onchain.as_ref() {
			onchain.write().await.sync(self.chain()).await?;
		}
		Ok(())
	}

	/// Validate that the server's public keys match what we have stored,
	/// and persist them if this is the first time connecting after an upgrade.
	///
	/// Returns an error (via `bail!`) if either the server pubkey or mailbox
	/// pubkey differs from the stored value; callers must not proceed with
	/// server operations on error.
	async fn check_and_store_server_keys(&self, ark_info: &ArkInfo) -> anyhow::Result<()> {
		let properties = self.properties().await?;

		if let Some(stored_pubkey) = properties.server_pubkey {
			if stored_pubkey != ark_info.server_pubkey {
				log_server_pubkey_changed_error(stored_pubkey, ark_info.server_pubkey);
				bail!("Server public key has changed. You should exit all your VTXOs!");
			}
		} else {
			self.inner.db.set_server_pubkey(ark_info.server_pubkey).await?;
			info!("Stored server pubkey for existing wallet: {}", ark_info.server_pubkey);
		}

		if let Some(stored_mailbox_pubkey) = properties.server_mailbox_pubkey {
			if stored_mailbox_pubkey != ark_info.mailbox_pubkey {
				log_server_mailbox_pubkey_changed_error(stored_mailbox_pubkey, ark_info.mailbox_pubkey);
				bail!("Server mailbox public key has changed.");
			}
		} else {
			self.inner.db.set_server_mailbox_pubkey(ark_info.mailbox_pubkey).await?;
			info!("Stored server mailbox pubkey for existing wallet: {}", ark_info.mailbox_pubkey);
		}

		Ok(())
	}

	/// Return [ArkInfo] fetched on last handshake with the Ark server
	pub async fn ark_info(&self) -> anyhow::Result<Option<ArkInfo>> {
		match self.server_cell().get() {
			Some(srv) => Ok(Some(srv.ark_info().await)),
			None => Ok(None),
		}
	}

	/// Return [ArkInfo], connecting lazily if not yet connected.
	///
	/// Errors if the server cannot be reached or if the server's pubkey
	/// or mailbox pubkey no longer matches what was stored at wallet
	/// creation.
	pub async fn require_ark_info(&self) -> anyhow::Result<ArkInfo> {
		let (_, ark_info) = self.require_server().await?;
		Ok(ark_info)
	}

	/// Fetches [Vtxo]'s funding transaction and validates the VTXO against it.
	pub async fn validate_vtxo(&self, vtxo: &Vtxo<Full>) -> Result<(), VtxoValidationError> {
		let tx = self.inner.chain.get_tx(&vtxo.chain_anchor().txid).await
			.map_err(VtxoValidationError::Chain)?
			.ok_or(VtxoValidationError::AnchorNotFound)?;

		vtxo.validate(&tx).map_err(VtxoValidationError::Invalid)
	}

	/// Ask the server for `vtxo_id`'s spend state.
	///
	/// `keypair` must be the VTXO's private key so we can prove ownership.
	pub(crate) async fn fetch_vtxo_spend_state(
		&self,
		vtxo_id: VtxoId,
		keypair: &Keypair,
	) -> anyhow::Result<VtxoSpendState> {
		let (mut srv, _) = self.require_server().await?;
		let attestation = VtxoStatusAttestation::new(vtxo_id, keypair);
		let resp = srv.client.get_vtxo_status(protos::GetVtxoStatusRequest {
			vtxo_id: vtxo_id.to_bytes().to_vec(),
			attestation: attestation.serialize(),
		}).await.with_context(|| format!("error fetching status for vtxo {vtxo_id}"))?.into_inner();

		VtxoSpendState::try_from(resp.spend_state).map_err(|_| anyhow::anyhow!(
			"server returned unknown spend state {} for vtxo {vtxo_id}; this wallet may \
			need updating", resp.spend_state,
		))
	}

	/// Ask the server for the spend state of every VTXO in `queries`, in
	/// batches of [`MAX_NB_VTXO_IDS`].
	///
	/// Each keypair must be its VTXO's private key so we can prove ownership.
	///
	/// Returns the spend states, and the ids whose batch the server answered. A
	/// VTXO the server does not know, whose batch request failed, or whose answer
	/// is unusable, has no spend state. Only a server that cannot be reached is
	/// an error.
	pub(crate) async fn fetch_vtxo_spend_states(
		&self,
		queries: &[(VtxoId, &Keypair)],
	) -> anyhow::Result<(HashMap<VtxoId, VtxoSpendState>, HashSet<VtxoId>)> {
		let mut ret = HashMap::with_capacity(queries.len());
		let mut answered = HashSet::new();
		if queries.is_empty() {
			return Ok((ret, answered));
		}

		let (mut srv, _) = self.require_server().await?;
		for chunk in queries.chunks(MAX_NB_VTXO_IDS) {
			let req = protos::GetVtxosStatusByIdsRequest {
				vtxos: chunk.iter().map(|(id, keypair)| protos::VtxoStatusQuery {
					vtxo_id: id.to_bytes().to_vec(),
					attestation: VtxoStatusAttestation::new(*id, keypair).serialize(),
				}).collect(),
			};
			let resp = match srv.client.get_vtxos_status_by_ids(req).await {
				Ok(resp) => resp.into_inner(),
				Err(e) => {
					warn!("Could not fetch the status of {} vtxos from server: {:#}", chunk.len(), e);
					continue;
				},
			};
			answered.extend(chunk.iter().map(|(id, _)| *id));

			// The caller decides what an unanswered id means and logs it.
			for raw in &resp.missing_vtxo_ids {
				match VtxoId::from_slice(raw) {
					Ok(id) => debug!("Server does not know vtxo {id}, no status returned"),
					Err(_) => debug!("Server reported an undecodable missing vtxo id: {raw:?}"),
				}
			}

			for status in &resp.vtxos {
				let Ok(id) = VtxoId::from_slice(&status.vtxo_id) else {
					warn!("Server returned a status for an undecodable vtxo id: {:?}", status.vtxo_id);
					continue;
				};
				match VtxoSpendState::try_from(status.spend_state) {
					Ok(state) => {
						ret.insert(id, state);
					},
					Err(_) => warn!(
						"server returned unknown spend state {} for vtxo {id}; this wallet may \
						need updating", status.spend_state,
					),
				}
			}
		}

		Ok((ret, answered))
	}

	/// Retrieves the full state of a [Vtxo] for a given [VtxoId] if it exists in the database.
	pub async fn get_vtxo_by_id(&self, vtxo_id: VtxoId) -> anyhow::Result<WalletVtxo> {
		let vtxo = self.inner.db.get_wallet_vtxo(vtxo_id).await
			.with_context(|| format!("Error when querying vtxo {} in database", vtxo_id))?
			.with_context(|| format!("The VTXO with id {} cannot be found", vtxo_id))?;
		Ok(vtxo)
	}

	/// Hydrate a VTXO into its full form, including the unilateral exit chain.
	///
	/// [Wallet::get_vtxo_by_id] returns the bare form ([WalletVtxo] holds
	/// [Vtxo<ark::vtxo::Bare>]). This method reads the genesis chain from the
	/// database and reassembles the full VTXO. Use it from external SDK
	/// callers that need the chain (e.g. to feed into [ArkoorPackageBuilder](ark::arkoor::ArkoorPackageBuilder)
	/// or [Wallet::register_vtxo_transactions_with_server]).
	pub async fn get_full_vtxo(&self, vtxo_id: VtxoId) -> anyhow::Result<Vtxo<Full>> {
		self.inner.db.get_full_vtxo(vtxo_id).await
			.with_context(|| format!("Error when querying full vtxo {} in database", vtxo_id))?
			.with_context(|| format!("The VTXO with id {} cannot be found", vtxo_id))
	}

	/// Similar to [Wallet::get_full_vtxo] but it retrieves the full variant of each given VTXO.
	pub async fn get_full_vtxos<V: VtxoRef>(
		&self,
		vtxos: impl IntoIterator<Item = V>,
	) -> anyhow::Result<Vec<Vtxo<Full>>> {
		let ids = vtxos.into_iter().map(|v| v.vtxo_id()).collect::<Vec<_>>();
		self.inner.db.get_full_vtxos(&ids).await
			.with_context(||
				format!("Error when querying full vtxos in database with IDs: {:?}", ids)
			)
	}

	/// Fetches all movements ordered from newest to oldest.
	#[deprecated(since="0.1.0-beta.5", note = "Use Wallet::history instead")]
	pub async fn movements(&self) -> anyhow::Result<Vec<Movement>> {
		self.history().await
	}

	/// Fetches all wallet fund movements ordered from newest to oldest.
	pub async fn history(&self) -> anyhow::Result<Vec<Movement>> {
		Ok(self.inner.db.get_all_movements().await?)
	}

	/// Applies an [RFC 7396](https://www.rfc-editor.org/rfc/rfc7396) JSON Merge Patch to the
	/// metadata of a movement.
	///
	/// ```no_run
	/// # use serde_json::json;
	/// # async fn example(
	/// #     wallet: &bark::Wallet,
	/// #     id: bark::movement::MovementId,
	/// # ) -> anyhow::Result<()> {
	/// // Add or overwrite a key.
	/// wallet.update_history_metadata(id, &json!({"note": "refund issued"})).await?;
	///
	/// // Delete a key (null means remove).
	/// wallet.update_history_metadata(id, &json!({"note": null})).await?;
	///
	/// // Nested merge.
	/// wallet.update_history_metadata(id, &json!({"counterparty": {"name": "Alice"}})).await?;
	/// # Ok(()) }
	/// ```
	pub async fn update_history_metadata(
		&self,
		movement_id: MovementId,
		patch: &serde_json::Value,
	) -> anyhow::Result<()> {
		self.inner.movements.patch_metadata(movement_id, patch).await?;
		Ok(())
	}

	/// Query the wallet history by the given payment method
	pub async fn history_by_payment_method(
		&self,
		payment_method: &PaymentMethod,
	) -> anyhow::Result<Vec<Movement>> {
		let mut ret = self.inner.db.get_movements_by_payment_method(payment_method).await?;
		ret.sort_by_key(|m| m.id);
		Ok(ret)
	}

	/// Returns all VTXOs from the database.
	pub async fn all_vtxos(&self) -> anyhow::Result<Vec<WalletVtxo>> {
		Ok(self.inner.db.get_all_vtxos().await?)
	}

	/// Returns all not spent vtxos
	pub async fn vtxos(&self) -> anyhow::Result<Vec<WalletVtxo>> {
		Ok(self.inner.db.get_vtxos_by_state(&VtxoStateKind::UNSPENT_STATES).await?)
	}

	/// Returns all vtxos matching the provided predicate
	pub async fn vtxos_with(&self, filter: &impl FilterVtxos) -> anyhow::Result<Vec<WalletVtxo>> {
		let mut vtxos = self.vtxos().await?;
		filter.filter_vtxos(&mut vtxos).await.context("error filtering vtxos")?;
		Ok(vtxos)
	}

	/// Returns all spendable vtxos
	pub async fn spendable_vtxos(&self) -> anyhow::Result<Vec<WalletVtxo>> {
		Ok(self.vtxos_with(&VtxoStateKind::Spendable).await?)
	}

	/// Returns all spendable vtxos matching the provided predicate
	pub async fn spendable_vtxos_with(
		&self,
		filter: &impl FilterVtxos,
	) -> anyhow::Result<Vec<WalletVtxo>> {
		let mut vtxos = self.spendable_vtxos().await?;
		filter.filter_vtxos(&mut vtxos).await.context("error filtering vtxos")?;
		Ok(vtxos)
	}

	/// Returns all vtxos that will expire within `threshold` blocks
	pub async fn get_expiring_vtxos(
		&self,
		threshold: BlockDelta,
	) -> anyhow::Result<Vec<WalletVtxo>> {
		let tip = self.inner.chain.tip().await?;
		let filter = |v: &WalletVtxo| -> anyhow::Result<bool> {
			Ok(tip >= must_refresh_height(v.expiry_height(), threshold))
		};
		Ok(self.spendable_vtxos_with(&filter).await?)
	}

	/// Performs maintenance tasks and refreshes the VTXOs that need it, as
	/// [Config::auto_refresh_strategy] says. This can spend bitcoin because a
	/// refresh may cost fees.
	///
	/// This syncs the wallet with [Wallet::sync], makes progress on pending
	/// rounds, and then runs [Wallet::maintenance_refresh]. With the
	/// self-signed strategy, it first cancels the pending interactive
	/// participations, then waits for the refresh round to finish, which can
	/// take a long time. It does not sync the on-chain wallet or create CPFP
	/// transactions for emergency exits.
	pub async fn maintenance(&self) -> anyhow::Result<()> {
		let strategy = self.config().auto_refresh_strategy;
		info!("Starting wallet maintenance, with the {} refresh strategy", strategy);
		self.sync().await;

		// First try progress any rounds that exist, best effort.
		let rounds = self.progress_pending_rounds(None).await;
		if let Err(e) = rounds.as_ref() {
			warn!("Error progressing pending rounds: {:#}", e);
		}

		// The self-signed refresh joins a round of its own, so cancel the
		// participations still open. Delegated ones cannot be: they are the
		// scheduled refreshes.
		if strategy == AutoRefreshStrategy::SelfSigned {
			let states = self.inner.db.get_pending_round_state_ids().await?;
			for id in states {
				let mut state = match self.lock_wait_round_state(id).await {
					Ok(Some(s)) => s,
					Ok(None) => continue, // round disappeared, not our problem
					Err(e) => {
						warn!("Failed to lock round state with id {}: {:#}", id, e);
						continue;
					}
				};
				if state.state().flow_kind() == RoundFlowKind::DelegatedPending {
					continue;
				}
				debug!("Cancelling pending round participation {}", id);
				if let Err(e) = state.state_mut().try_cancel(self).await {
					warn!("Error cancelling pending round: {:#}", e);
				}
			}
		}

		let refresh = self.maintenance_refresh().await;
		if let Err(e) = refresh.as_ref() {
			warn!("Error refreshing VTXOs: {:#}", e);
		}

		if rounds.is_err() || refresh.is_err() {
			bail!("Maintenance encountered errors.\nprogress_rounds: {:#?}\nrefresh: {:#?}",
				rounds, refresh,
			);
		}

		Ok(())
	}

	/// Actively join the given in-flight round `attempt` with all VTXOs due for
	/// maintenance refresh, dropping any input the server rejects as unusable and
	/// re-submitting the rest to the *same* attempt (the server keeps its submit
	/// window open after a rejection, so the corrected participation still lands
	/// in this round).
	///
	/// This is the shared core of self-signed maintenance: the blocking
	/// [Wallet::maintenance_refresh] calls it and then drives the round to
	/// completion, while the daemon calls it on the round Attempt event and lets
	/// [Wallet::progress_pending_rounds] carry the round forward.
	///
	/// Returns the id of the round state we joined, or `None` if there was
	/// nothing economical to refresh.
	pub(crate) async fn join_round_for_maintenance_refresh(
		&self,
		attempt: &RoundAttempt,
	) -> anyhow::Result<Option<RoundStateId>> {
		// Joining the attempt locks the inputs right away.
		let _guard = self.lock_refresh_schedule().await?;
		self.maintenance_refresh_retry_loop(|part| async move {
			info!("Joining round {} for maintenance refresh ({} vtxos)",
				attempt.round_seq, part.inputs.len());
			Ok(Some(self.join_attempt_interactive(
				part, attempt, Some(RoundMovement::Refresh),
			).await?.id()))
		}).await.context("failed to join round for maintenance refresh")
	}

	/// Submits a delegated refresh for the next round of the VTXOs that are due
	/// to be refreshed, if any, dropping inputs the server rejects. Also
	/// updates the scheduled refreshes of the other VTXOs (see
	/// [crate::refresh]). It leaves out the inputs of a scheduled refresh the
	/// server may run already.
	async fn delegated_maintenance_refresh(&self) -> anyhow::Result<Option<RoundStateId>> {
		let states = self.request_delegated_refresh(Vec::new(), None).await
			.context("failed to schedule delegated maintenance refresh")?;
		Ok(states.first().map(|s| s.id()))
	}

	/// The retry loop of the interactive maintenance refresh.
	///
	/// Selects the VTXOs due for refresh (minus any the server has already rejected
	/// as unusable), runs `attempt_refresh` for them, and if it fails naming unusable
	/// inputs, drops those and retries — up to 10 times. The submission validates
	/// inputs synchronously, so a rejection surfaces here.
	async fn maintenance_refresh_retry_loop<F, Fut>(
		&self,
		attempt_refresh: F,
	) -> anyhow::Result<Option<RoundStateId>>
	where
		F: Fn(RoundParticipation) -> Fut,
		Fut: Future<Output = anyhow::Result<Option<RoundStateId>>>,
	{
		let mut excluded = HashSet::new();
		for _ in 0..10 {
			let vtxos = self.get_vtxos_to_refresh_with_excluded(excluded.iter().copied()).await?;
			match (vtxos.is_empty(), excluded.is_empty()) {
				// Every VTXO due for refresh has been excluded as unusable by the server:
				// there is nothing left to submit, so surface an error rather than
				// silently reporting success.
				(true, false) => {
					warn!("no VTXOs to refresh after exclusions: {:?}", excluded);
					bail!("no VTXOs to refresh after excluding: {:?}", excluded);
				},
				// Nothing was due for refresh in the first place.
				(true, true) => return Ok(None),
				// Still have VTXOs to submit (possibly after dropping some exclusions).
				(false, _) => {},
			}
			let part = match self.build_refresh_participation(vtxos).await? {
				Some(participation) => participation,
				None => return Ok(None),
			};

			match attempt_refresh(part).await {
				Ok(state_id) => return Ok(state_id),
				Err(e) => {
					let rejected = rejected_vtxos_from_error(&e).into_iter()
						.filter(|id| !excluded.contains(id))
						.collect::<Vec<_>>();
					if rejected.is_empty() {
						return Err(e);
					}
					warn!("Maintenance refresh rejected {} unusable input(s) ({:?}); \
						retrying without them", rejected.len(), rejected);
					excluded.extend(rejected);
				},
			}
		}
		bail!("Maintenance refresh failed after 10 retries");
	}

	/// Refreshes all VTXOs that are due to be refreshed, if any, as
	/// [Config::auto_refresh_strategy] says.
	///
	/// This will include any VTXOs within the expiry threshold
	/// ([Config::vtxo_refresh_expiry_threshold]) or at the server's maximum
	/// exit depth. If there is at least one of those, it also includes VTXOs
	/// that should be refreshed soon, for example those which are
	/// uneconomical to exit due to onchain network conditions.
	///
	/// - [AutoRefreshStrategy::SelfSigned]: waits for a round to start, joins
	///   it, dropping any inputs the server rejects as unusable and retrying
	///   within the same attempt, then drives that round to completion.
	/// - [AutoRefreshStrategy::Delegated]: submits a delegated refresh for the
	///   next round, dropping any inputs the server rejects, and returns
	///   without waiting for the round. It leaves out the inputs of a
	///   scheduled refresh the server may run already.
	/// - [AutoRefreshStrategy::Disabled]: does nothing. The scheduled
	///   delegated refreshes still run at their height.
	///
	/// Returns `None` if nothing was refreshed.
	pub async fn maintenance_refresh(&self) -> anyhow::Result<Option<MaintenanceRefresh>> {
		match self.config().auto_refresh_strategy {
			AutoRefreshStrategy::SelfSigned => Ok(self.self_signed_maintenance_refresh().await?
				.map(MaintenanceRefresh::SelfSigned)),
			AutoRefreshStrategy::Delegated => Ok(self.delegated_maintenance_refresh().await?
				.map(MaintenanceRefresh::Delegated)),
			AutoRefreshStrategy::Disabled => Ok(None),
		}
	}

	/// The self-signed [Wallet::maintenance_refresh]: joins the next round
	/// and drives it to completion. Returns the [RoundStatus] the round ended
	/// in, if a refresh occurs.
	async fn self_signed_maintenance_refresh(&self) -> anyhow::Result<Option<RoundStatus>> {
		if self.get_vtxos_to_refresh().await?.is_empty() {
			return Ok(None);
		}

		info!("Waiting for round to perform maintenance refresh...");
		let mut events = self.subscribe_round_events().await?;
		while let Some(event) = events.next().await {
			let event = event.context("error on round event stream")?;
			if let RoundEvent::Attempt(a) = event && a.attempt_seq == 0 {
				debug!("Round {} started, triggering maintenance refresh", a.round_seq);
				let state_id = match self.join_round_for_maintenance_refresh(&a).await? {
					Some(id) => id,
					None => return Ok(None),
				};
				// We submitted up-front, so drive the (now ongoing) round to completion
				// on this same event stream.
				let state = self.lock_wait_round_state(state_id).await?
					.context("maintenance refresh round state vanished after joining")?;
				let status = self.drive_round_state(state, &mut events).await?;
				self.flush_refresh_schedule_after_round().await;
				return Ok(Some(status));
			}
		}
		Ok(None)
	}

	/// Update the scheduled refreshes after a round the caller drove to its end.
	/// Errors are only logged: the round itself succeeded.
	async fn flush_refresh_schedule_after_round(&self) {
		if let Err(e) = self.flush_refresh_schedule_if_due().await {
			warn!("Error updating the scheduled refreshes: {:#}", e);
		}
	}

	/// Sync offchain wallet and update onchain fees. This is a much more lightweight alternative
	/// to [Wallet::maintenance] as it will not refresh VTXOs or sync the onchain wallet.
	///
	/// Notes:
	/// - Exits are only synced if we detect onchain activity which has force-exited our VTXO.
	/// - Then the scheduled refreshes are updated if something changed (see
	///   [crate::refresh]). This submits participations for VTXOs without one.
	///   The fee is paid only when the round runs, near the VTXO's expiry.
	pub async fn sync(&self) {
		self.inner.chain.invalidate_caches().await;

		futures::join!(
			async {
				// NB: order matters here, if syncing call fails,
				// we still want to update the fee rates
				if let Err(e) = self.inner.chain.update_fee_rates(self.inner.config.fallback_fee_rate).await {
					warn!("Error updating fee rates: {:#}", e);
				}
			},
			async {
				if let Err(e) = self.sync_mailbox().await {
					warn!("Error in mailbox sync: {:#}", e);
				}
			},
			async {
				if let Err(e) = self.sync_pending_rounds().await {
					warn!("Error while trying to progress rounds awaiting confirmations: {:#}", e);
				}
			},
			async {
				if let Err(e) = self.sync_pending_lightning_send_vtxos().await {
					warn!("Error syncing pending lightning payments: {:#}", e);
				}
			},
			async {
				if let Err(e) = self.sync_pending_arkoor_sends().await {
					warn!("Error syncing pending arkoor sends: {:#}", e);
				}
			},
			async {
				if let Err(e) = self.sync_pending_arkoor_receives().await {
					warn!("Error syncing pending arkoor receives: {:#}", e);
				}
			},
			async {
				if let Err(e) = self.sync_pending_htlcs().await {
					warn!("Error syncing pending htlcs: {:#}", e);
				}
			},
			async {
				if let Err(e) = self.try_claim_all_lightning_receives(false).await {
					warn!("Error claiming pending lightning receives: {:#}", e);
				}
			},
			async {
				if let Err(e) = self.sync_pending_boards().await {
					warn!("Error syncing pending boards: {:#}", e);
				}
			},
			async {
				if let Err(e) = self.sync_pending_offboards().await {
					warn!("Error syncing pending offboards: {:#}", e);
				}
			},
			async {
				if let Err(e) = self.sync_pending_recovery().await {
					warn!("Error resuming recovery from seed: {:#}", e);
				}
			},
			async {
				if let Err(e) = self.sync_force_exited_vtxos().await {
					warn!("Error scanning for on-chain-exited VTXOs: {:#}", e);
				}
			},
			async {
				// Re-assert recovery state so vtxos whose mailbox post or
				// registration failed at store time, or that predate the
				// recovery mechanism, get caught up (non-critical).
				if let Err(e) = self.catchup_recovery_vtxos().await {
					warn!("Failed to catch up recovery VTXOs with server: {:#}", e);
				}
			}
		);

		// Last: the syncs above can store new VTXOs and free inputs.
		self.flush_refresh_schedule_after_round().await;
	}

	/// Sync the status of emergency exits
	///
	/// This checks the transaction status of each exit, advances each exit as far as possible,
	/// and rebroadcasts an exit package whose CPFP left the mempool. It does not create or
	/// fee-bump CPFP transactions. Use [Wallet::progress_exits] for that.
	pub async fn sync_exits(&self) -> anyhow::Result<()> {
		self.exit_mgr().sync(&self).await?;
		Ok(())
	}

	/// Progress unilateral exits
	///
	/// This risks spending users' funds because progressing pending exits pays
	/// onchain fees for their CPFP transactions.
	pub async fn progress_exits(&self) -> anyhow::Result<()> {
		self.exit_mgr().progress_exits_with_cpfp(&self, None).await?;
		Ok(())
	}

	/// Presign the CPFP children needed to unilaterally (emergency) exit the given VTXOs.
	///
	/// Syncs the onchain wallet and the exits first, so the children spend the current funds
	/// and the plan reflects the current chain state, then calls
	/// [Exit::presign_emergency_exit]; see it and [PresignedExits] for the broadcast rules and
	/// the wallet state this touches.
	pub async fn presign_emergency_exit(
		&self,
		vtxos: &[VtxoId],
		fee_rate: Option<FeeRate>,
	) -> anyhow::Result<PresignedExits, ExitError> {
		self.sync_onchain().await.map_err(|e| ExitError::InternalError {
			error: format!("failed to sync the onchain wallet: {:#}", e),
		})?;
		self.sync_exits().await.map_err(|e| ExitError::InternalError {
			error: format!("failed to sync exits: {:#}", e),
		})?;
		self.exit_mgr().presign_emergency_exit(vtxos, self, fee_rate).await
	}

	/// List the exit transactions still awaiting confirmation for the given VTXOs.
	///
	/// Thin wrapper over [Exit::remaining_exit_transactions]; see it for the semantics.
	pub async fn remaining_exit_transactions(
		&self,
		vtxos: &[VtxoId],
	) -> anyhow::Result<RemainingExitTransactions, ExitError> {
		self.exit_mgr().remaining_exit_transactions(vtxos).await
	}

	/// Detect spendable VTXOs that were exited on-chain without the user asking for it — e.g.
	/// the server's watchman progressing a shared tree, or a third party's unilateral exit
	/// dragging a parent on-chain — and route them into the unilateral-exit flow so the funds
	/// can be claimed on-chain.
	///
	/// Such VTXOs are otherwise left `Spendable` by a normal sync even though the server now
	/// rejects spending them, leaving the user stuck. We detect them by checking, on each new
	/// chain tip, whether any spendable VTXO's own funding tx is already on-chain.
	///
	/// This is deliberately independent of the onchain wallet sync, since the onchain wallet
	/// may be disabled. The caller must also ensure that the wallet state is up to date before
	/// calling this.
	pub async fn sync_force_exited_vtxos(&self) -> anyhow::Result<()> {
		// A VTXO's on-chain status can only change across blocks, so only scan when the tip moves.
		let tip = self.inner.chain.tip().await?;
		let mut lock = self.inner.last_force_exit_scan_tip.lock().await;
		if *lock == Some(tip) {
			return Ok(());
		}

		// Skip VTXOs already being exited.
		let exiting = self.exit_mgr().get_exit_vtxo_ids().await;
		let mut vtxos = self.inner.db.get_vtxos_by_state(&[VtxoStateKind::Spendable]).await?
			.into_iter()
			.filter(|v| !exiting.contains(&v.vtxo.id()))
			.collect::<Vec<_>>();
		// Also retry claims below whose exit never got stored, e.g. after a crash. A canceled
		// entry is one from before the claim, overwritten when the exit restarts: the user can't
		// cancel an adopted exit, since cancel_exit refuses once the VTXO's funding tx is
		// on-chain, which is what got it adopted.
		//
		// This assumes one process maintains the wallet, as the datadir lock enforces: another
		// one could also find no live exit here and start a second one.
		vtxos.extend(self.inner.db.get_exited_vtxos_without_live_exit().await?
			.into_iter()
			.filter(|v| !exiting.contains(&v.vtxo.id())));

		// Check each candidate's funding tx in parallel.
		let mut checked = FuturesUnordered::new();
		for wv in vtxos {
			let chain = self.inner.chain.clone();
			checked.push(async move {
				let txid = wv.vtxo_id().to_point().txid;
				let status = chain.tx_status(txid).await;
				(wv, status)
			});
		}

		let mut to_exit = Vec::new();
		while let Some((vtxo, status)) = futures::StreamExt::next(&mut checked).await {
			match status {
				Ok(TxStatus::NotFound) => if vtxo.state.kind() == VtxoStateKind::Exited {
					// The claimed exit left the mempool, so the VTXO is spendable again.
					match self.exit_mgr().release_vtxo_without_exit(vtxo.vtxo.id()).await {
						Ok(true) => info!("Released VTXO {}, its claimed exit is no longer on-chain",
							vtxo.vtxo.id(),
						),
						Ok(false) => {},
						Err(e) => warn!("Failed to release VTXO {}: {:#}", vtxo.vtxo.id(), e),
					}
				},
				Ok(_) => {
					if vtxo.state.kind() == VtxoStateKind::Spendable {
						// Claim it atomically, the snapshot is stale and a payment may hold it now.
						let claimed = self.set_vtxo_states(
							[vtxo.vtxo.id()], &VtxoState::Exited, &[VtxoStateKind::Spendable],
						).await;
						if let Err(e) = claimed {
							info!("Not adopting the on-chain exit of VTXO {}: {:#}",
								vtxo.vtxo.id(), e,
							);
							continue;
						}
					}
					info!("VTXO {} was exited on-chain without us; routing it to a claimable exit",
						vtxo.vtxo.id(),
					);
					to_exit.push(vtxo.vtxo);
				},
				Err(e) => warn!("Could not check on-chain status of VTXO {}: {:#}",
					vtxo.vtxo.id(), e,
				),
			}
		}

		// One at a time, so one failure doesn't hold up the others. A failed one stays
		// claimed without an exit and is retried on the next block.
		let mut started = false;
		for vtxo in &to_exit {
			match self.exit_mgr().start_exit_for_vtxos(&[vtxo]).await {
				Ok(()) => started = true,
				Err(e) => warn!("Failed to start exit for on-chain-exited VTXO {}: {:#}",
					vtxo.id(), e,
				),
			}
		}

		*lock = Some(tip);
		if started {
			self.sync_exits().await
				.context("failed to sync exits after starting new ones")?;
		}

		Ok(())
	}

	/// Drop a specific [Vtxo] from the database. This is destructive and will result in a loss of
	/// funds.
	pub async fn dangerous_drop_vtxo(&self, vtxo_id: VtxoId) -> anyhow::Result<()> {
		warn!("Drop vtxo {} from the database", vtxo_id);
		self.inner.db.remove_vtxo(vtxo_id).await?;
		Ok(())
	}

	/// Drop all VTXOs from the database. This is destructive and will result in a loss of funds.
	//TODO(stevenroose) improve the way we expose dangerous methods
	pub async fn dangerous_drop_all_vtxos(&self) -> anyhow::Result<()> {
		warn!("Dropping all vtxos from the db...");
		for vtxo in self.vtxos().await? {
			self.inner.db.remove_vtxo(vtxo.id()).await?;
		}

		self.exit_mgr().dangerous_clear_exit().await?;
		Ok(())
	}

	/// Checks if the provided VTXO has some counterparty risk in the current wallet.
	///
	/// An arkoor vtxo is considered to have some counterparty risk if it is
	/// (directly or not) based on round VTXOs that aren't owned by the
	/// wallet. The check inspects the genesis chain, so this takes a full
	/// VTXO; callers working from a bare listing should hydrate via
	/// [Wallet::get_full_vtxo] or [BarkPersister::get_full_vtxos] first.
	async fn has_counterparty_risk(&self, vtxo: &Vtxo<Full>) -> anyhow::Result<bool> {
		for past_pks in vtxo.past_arkoor_pubkeys() {
			let mut owns_any = false;
			for past_pk in past_pks {
				if self.inner.db.get_public_key_idx(&past_pk).await?.is_some() {
					owns_any = true;
					break;
				}
			}
			if !owns_any {
				return Ok(true);
			}
		}

		let my_clause = self.find_signable_clause(vtxo).await;
		Ok(!my_clause.is_some())
	}

	/// Builds a participation that refreshes `vtxos` into a single new VTXO.
	///
	/// With more VTXOs than the server takes in one participation, only those
	/// that expire first are included. Returns [None] if `vtxos` is empty.
	pub async fn build_refresh_participation<V: VtxoRef>(
		&self,
		vtxos: impl IntoIterator<Item = V>,
	) -> anyhow::Result<Option<RoundParticipation>> {
		self.inner_build_refresh_participation(vtxos, None).await
	}

	/// Shared by the refresh builders; `height` defaults to the chain tip.
	async fn inner_build_refresh_participation<V: VtxoRef>(
		&self,
		vtxos: impl IntoIterator<Item = V>,
		height: Option<BlockHeight>,
	) -> anyhow::Result<Option<RoundParticipation>> {
		let mut vtxos = {
			let iter = vtxos.into_iter();
			let size_hint = iter.size_hint();
			let mut vtxos = Vec::<Vtxo<Full>>::with_capacity(size_hint.1.unwrap_or(size_hint.0));
			for vref in iter {
				// We use a Vec here instead of a HashMap or a HashSet of IDs because for the kinds
				// of elements we expect to deal with, a Vec is likely to be quicker. The overhead
				// of hashing each ID and making additional allocations isn't likely to be worth it
				// for what is likely to be a handful of VTXOs or at most a couple of hundred.
				let id = vref.vtxo_id();
				if vtxos.iter().any(|v| v.id() == id) {
					bail!("duplicate VTXO id: {}", id);
				}
				let vtxo = if let Some(vtxo) = vref.into_full_vtxo() {
					vtxo
				} else {
					// Listings/selection return bare wallet vtxos; the round
					// flow needs the full chain to forfeit and register.
					self.inner.db.get_full_vtxo(id).await?
						.with_context(|| format!("vtxo with id {} not found", id))?
				};
				vtxos.push(vtxo);
			}
			vtxos
		};

		if vtxos.is_empty() {
			info!("Skipping refresh since no VTXOs are provided.");
			return Ok(None);
		}

		// The server refuses more inputs than its cap, so refresh the ones
		// expiring first and leave the rest for a later round.
		let (_, ark_info) = self.require_server().await?;
		let max_inputs = self.planner_config(&ark_info).max_inputs;
		if vtxos.len() > max_inputs {
			warn!("Refreshing only the {} of {} VTXOs that expire first",
				max_inputs, vtxos.len(),
			);
			vtxos.sort_by_key(|v| v.expiry_height());
			vtxos.truncate(max_inputs);
		}
		let total_amount = vtxos.iter().map(|v| v.amount()).sum::<Amount>();

		// Calculate refresh fees
		let refresh_height = match height {
			Some(height) => height,
			None => self.inner.chain.tip().await?,
		};

		let vtxo_fee_infos = vtxos.iter()
			.map(|v| VtxoFeeInfo::from_vtxo_and_tip(v, refresh_height));
		let fee = ark_info.fees.refresh.calculate(vtxo_fee_infos).context("fee overflowed")?;
		let output_amount = validate_and_subtract_fee_min_dust(total_amount, fee, VTXO_DUST)?;

		info!("Refreshing {} VTXOs (total amount = {}, fee = {}, output = {}).",
			vtxos.len(), total_amount, fee, output_amount,
		);
		// Check the single output before a key is derived for it, so a
		// refresh the server refuses costs no key.
		if let Some(max) = ark_info.max_vtxo_amount {
			ensure!(output_amount <= max,
				"the refresh output of {} exceeds the server's maximum VTXO amount of {}",
				output_amount, max,
			);
		}
		match ark_info.max_round_amount {
			Some(max) if max == Amount::ZERO => bail!(refresh::ROUNDS_DISABLED),
			Some(max) => ensure!(output_amount <= max,
				"the refresh output of {} exceeds the server's maximum round amount of {}",
				output_amount, max,
			),
			None => {},
		}

		let (user_keypair, _) = self.derive_store_next_keypair().await?;
		let req = VtxoRequest {
			policy: VtxoPolicy::Pubkey(PubkeyVtxoPolicy { user_pubkey: user_keypair.public_key() }),
			amount: output_amount,
		};

		Ok(Some(RoundParticipation {
			inputs: vtxos,
			outputs: vec![req],
			unblinded_mailbox_id: None,
			cosigner_strategy: ark::cosigner::CosignerStrategy::Unrestricted,
		}))
	}

	/// This will refresh the provided VTXOs in an interactive round and wait until end
	///
	/// With more VTXOs than the server takes in one participation, only the
	/// ones that expire first are refreshed. The rest stay for another call.
	///
	/// VTXOs that must or should be refreshed are added too (see
	/// [Wallet::interactive_refresh_set]).
	///
	/// Returns the [RoundStatus] of the round if a successful refresh occurred.
	/// It will return [None] if no [Vtxo] needed to be refreshed.
	pub async fn refresh_vtxos<V: VtxoRef>(
		&self,
		vtxos: impl IntoIterator<Item = V>,
	) -> anyhow::Result<Option<RoundStatus>> {
		let vtxos = vtxos.into_iter().map(|v| v.vtxo_id()).collect::<Vec<_>>();
		if vtxos.is_empty() {
			return Ok(None);
		}
		let state = match self.join_next_round_refresh(vtxos).await? {
			Some(state) => state,
			None => return Ok(None),
		};

		info!("Waiting for a round start...");
		let mut events = self.subscribe_round_events().await?;
		let status = self.drive_round_state(state, &mut events).await?;
		self.flush_refresh_schedule_after_round().await;
		Ok(Some(status))
	}

	/// Register an interactive refresh of `vtxos` for the next round.
	///
	/// Does not wait for the round: the caller or the daemon drives it.
	/// VTXOs that must or should be refreshed are added too (see
	/// [Wallet::interactive_refresh_set]).
	///
	/// Like [Wallet::refresh_vtxos], it refreshes at most as many VTXOs as the
	/// server takes in one participation, the ones that expire first.
	/// The inputs of the returned state's participation are the VTXOs that
	/// were included.
	///
	/// Returns [None] if there is nothing to refresh.
	pub async fn join_next_round_refresh(
		&self,
		vtxos: Vec<VtxoId>,
	) -> anyhow::Result<Option<StoredRoundState>> {
		// Held only until registration: a flush then leaves the inputs alone.
		let _guard = self.lock_refresh_schedule().await?;
		let set = self.interactive_refresh_set(vtxos).await?;
		let participation = match self.build_refresh_participation(set).await? {
			Some(participation) => participation,
			None => return Ok(None),
		};
		Ok(Some(self.join_next_round(participation, Some(RoundMovement::Refresh)).await?))
	}

	/// This will refresh all provided VTXOs in delegated (non-interactive)
	/// mode, in the next round. VTXOs that must or should be refreshed are
	/// added too (see [Wallet::request_delegated_refresh]).
	///
	/// Returns the [StoredRoundState] holding the first provided VTXO, to
	/// track the round with sync. Returns [None] if no [Vtxo] was provided.
	pub async fn refresh_vtxos_delegated<V: VtxoRef>(
		&self,
		vtxos: impl IntoIterator<Item = V>,
	) -> anyhow::Result<Option<StoredRoundState<Unlocked>>> {
		self.refresh_vtxos_delegated_at(vtxos, None).await
	}

	/// Same as [Wallet::refresh_vtxos_delegated] but it schedules the refresh for
	/// the given block height instead of the next round (see [Wallet::join_delegated_round]).
	/// A VTXO scheduled earlier keeps its schedule, and the returned state
	/// is the one holding it.
	pub async fn refresh_vtxos_scheduled<V: VtxoRef>(
		&self,
		vtxos: impl IntoIterator<Item = V>,
		scheduled_height: BlockHeight,
	) -> anyhow::Result<Option<StoredRoundState<Unlocked>>> {
		self.refresh_vtxos_delegated_at(vtxos, Some(scheduled_height)).await
	}

	async fn refresh_vtxos_delegated_at<V: VtxoRef>(
		&self,
		vtxos: impl IntoIterator<Item = V>,
		scheduled_height: Option<BlockHeight>,
	) -> anyhow::Result<Option<StoredRoundState<Unlocked>>> {
		let vtxos = vtxos.into_iter().map(|v| v.vtxo_id()).collect::<Vec<_>>();
		let first = match vtxos.first() {
			Some(id) => *id,
			None => {
				info!("Skipping refresh since no VTXOs are provided.");
				return Ok(None);
			},
		};
		let states = self.request_delegated_refresh(vtxos, scheduled_height).await?;
		Ok(states.into_iter().find(|s| {
			s.state().participation().inputs.iter().any(|v| v.id() == first)
		}))
	}

	/// This will find all VTXOs that meets must-refresh criteria. Then, if there are some VTXOs to
	/// refresh, it will also add those that meet should-refresh criteria. It leaves out the
	/// inputs of a scheduled refresh the server may run already.
	pub async fn get_vtxos_to_refresh(&self) -> anyhow::Result<Vec<WalletVtxo>> {
		let ids = self.interactive_refresh_set(Vec::new()).await?;
		let mut vtxos = self.spendable_vtxos().await?;
		vtxos.retain(|v| ids.contains(&v.id()));
		Ok(vtxos)
	}

	/// Similar to [Wallet::get_vtxos_to_refresh] but it allows VTXOs to be excluded from the
	/// result.
	pub async fn get_vtxos_to_refresh_with_excluded<V: VtxoRef>(
		&self,
		exclude: impl IntoIterator<Item = V>,
	) -> anyhow::Result<Vec<WalletVtxo>> {
		let mut vtxos = self.get_vtxos_to_refresh().await?;
		for v in exclude.into_iter() {
			if let Some(index) = vtxos.iter().position(|vtxo| vtxo.id() == v.vtxo_id()) {
				vtxos.swap_remove(index);
			}
		}
		Ok(vtxos)
	}

	/// Returns the block height at which the first VTXO will expire
	pub async fn get_first_expiring_vtxo_blockheight(
		&self,
	) -> anyhow::Result<Option<BlockHeight>> {
		Ok(self.spendable_vtxos().await?.iter().map(|v| v.expiry_height()).min())
	}

	/// Returns the first block height at which a VTXO must be refreshed
	/// because it is within [Config::vtxo_refresh_expiry_threshold] blocks
	/// of its expiry
	pub async fn get_next_required_refresh_blockheight(
		&self,
	) -> anyhow::Result<Option<BlockHeight>> {
		let first_expiry = self.get_first_expiring_vtxo_blockheight().await?;
		Ok(first_expiry.map(|h| {
			must_refresh_height(h, self.inner.config.vtxo_refresh_expiry_threshold)
		}))
	}

	/// Base [InputSelection] for spending VTXOs: skips VTXOs whose exit
	/// depth the server would reject as arkoor inputs. Those can only be
	/// spent again after a refresh.
	async fn spend_input_selection(&self) -> anyhow::Result<InputSelection> {
		let mut selection = InputSelection::new();
		if let Some(info) = self.ark_info().await? {
			selection = selection.max_exit_depth(info.max_vtxo_exit_depth);
		}
		Ok(selection)
	}

	/// Select any spendable VTXOs to cover the provided amount.
	async fn select_any_vtxos_to_cover(
		&self,
		amount: Amount,
	) -> anyhow::Result<Vec<WalletVtxo>> {
		self.spend_input_selection().await?.select(self.spendable_vtxos().await?, amount)
	}

	/// Determines which VTXOs to use for a fee-paying transaction where the fee is added on top of
	/// the desired amount. E.g., a lightning payment, a send-onchain payment.
	///
	/// See [InputSelection::fee_scheme].
	async fn select_any_vtxos_to_cover_with_fee<F>(
		&self,
		amount: Amount,
		calc_fee: F,
	) -> anyhow::Result<(Vec<WalletVtxo>, Amount)>
	where
		F: for<'a> Fn(Amount, SelectedFeeInfos<'a>) -> anyhow::Result<Amount>,
	{
		let tip = self.inner.chain.tip().await?;
		self.spend_input_selection().await?
			.fee_scheme(tip, calc_fee)
			.select(self.spendable_vtxos().await?, amount)
	}

	/// Starts a daemon for the wallet.
	///
	/// The daemon begins by replacing the wallet's connection to the Ark
	/// server, and replaces it again whenever it has to reconnect.
	///
	/// The daemon uses the onchain wallet stored in [OpenWalletArgs::onchain] (if any)
	/// for background onchain syncing and exit fee-bumping.
	///
	/// The daemon holds only a weak reference to the wallet, so it doesn't
	/// keep the wallet alive: when the last [Wallet] clone is dropped, the
	/// daemon shuts itself down. Any single unit of daemon work in flight
	/// (a sync pass, a round participation) finishes gracefully first.
	pub fn start_daemon(&self) -> anyhow::Result<()> {
		let mut daemon = self.inner.daemon.lock();
		if daemon.is_some() {
			warn!("Called Wallet::start_daemon while daemon was already running.");
			return Ok(());
		}

		let handle = crate::daemon::start_daemon(self);
		let _ = daemon.insert(handle);

		// NWC is part of the daemon's lifetime rather than the host process's,
		// so a wallet that is closed and reopened stops and restarts serving.
		#[cfg(feature = "nwc")]
		if let Some(manager) = self.inner.nwc.lock().as_ref() {
			manager.start_all();
		}

		Ok(())
	}

	/// Wakes the daemon for the wallet: restarts it on a new connection to
	/// the Ark server, or starts one if none is running.
	///
	/// A connection can die without the daemon noticing for over a minute,
	/// for example when a mobile app is suspended in the background. Call
	/// this when the app returns to the foreground: the new daemon
	/// reconnects and, unless [crate::DaemonConfig::manual_sync] is set, syncs
	/// right away instead of waiting on the stale connection. While the
	/// server is unreachable it keeps trying to reconnect and does not use
	/// the stale connection.
	///
	/// This returns right away. The new daemon first gives the previous one
	/// a few seconds to finish its work in flight. Whatever is still
	/// running after that is aborted, because a request stuck on the dead
	/// connection would otherwise keep holding wallet locks the new daemon
	/// needs. The interrupted work is picked up again by the new daemon's
	/// sync, like after a crash.
	pub fn wake_daemon(&self) -> anyhow::Result<()> {
		let mut daemon = self.inner.daemon.lock();
		let previous = daemon.take();
		// NWC serving survives a restart, so it only starts here when no
		// daemon was running, as in [Wallet::start_daemon].
		#[cfg(feature = "nwc")]
		let start_nwc = previous.is_none();
		*daemon = Some(crate::daemon::wake_daemon(self, previous));

		#[cfg(feature = "nwc")]
		if start_nwc {
			if let Some(manager) = self.inner.nwc.lock().as_ref() {
				manager.start_all();
			}
		}

		Ok(())
	}

	/// Register Nostr Wallet Connect, serving the connections in `connections`
	/// on the relays stored with them.
	///
	/// Call before [Wallet::start_daemon]; serving begins when the daemon
	/// starts. With no relays, which is the default, nothing is served and no
	/// relay is dialled until some are set on the returned manager.
	///
	/// The `persister` is supplied by the caller because where connections and
	/// relays belong differs by embedder: a daemon has a datadir, a browser
	/// wallet does not. `connections` is whatever that persister loaded.
	#[cfg(feature = "nwc")]
	pub fn init_nwc(
		&self,
		connections: crate::nwc::ConnectionStore,
		persister: std::sync::Arc<dyn crate::nwc::ConnectionPersister>,
	) -> anyhow::Result<std::sync::Arc<crate::nwc::NwcManager>> {
		// The handler and the manager share one store: the manager serves the
		// connections that the handler authorises against and charges.
		let connections = std::sync::Arc::new(parking_lot::RwLock::new(connections));
		let handler = std::sync::Arc::new(crate::nwc::WalletHandler::new(
			self.clone(),
			std::sync::Arc::clone(&connections),
		));

		let manager = crate::nwc::NwcManager::new(handler, connections, persister);
		*self.inner.nwc.lock() = Some(std::sync::Arc::clone(&manager));

		Ok(manager)
	}

	/// The running NWC services, if [Wallet::init_nwc] registered any.
	#[cfg(feature = "nwc")]
	pub fn nwc(&self) -> Option<std::sync::Arc<crate::nwc::NwcManager>> {
		self.inner.nwc.lock().clone()
	}

	/// Stops the daemon for the wallet if it is running, otherwise does nothing.
	pub fn stop_daemon(&self) {
		// NWC stops under the daemon lock, so a concurrent
		// [Wallet::start_daemon] cannot restart it in between.
		let mut daemon = self.inner.daemon.lock();
		#[cfg(feature = "nwc")]
		if let Some(manager) = self.inner.nwc.lock().as_ref() {
			manager.stop_all();
		}

		if let Some(handle) = daemon.take() {
			handle.stop();
		}
	}

	/// Stops the daemon for the wallet if it is running and waits until its
	/// tasks have finished.
	///
	/// A call made while another one waits waits for that stop to finish, then
	/// stops a daemon started in the meantime. A start made while a call waits
	/// goes ahead, so callers that need the daemon to stay stopped, e.g. to
	/// wipe the datadir, must not start it meanwhile.
	pub async fn stop_daemon_wait(&self) -> anyhow::Result<()> {
		let _stop_wait = self.inner.stop_wait.lock().await;
		let handle = {
			// See [Wallet::stop_daemon] for why NWC stops under the daemon lock.
			let mut daemon = self.inner.daemon.lock();
			#[cfg(feature = "nwc")]
			if let Some(manager) = self.inner.nwc.lock().as_ref() {
				manager.stop_all();
			}
			daemon.take()
		};
		if let Some(handle) = handle {
			handle.stop_wait().await?;
		}
		Ok(())
	}

	/// Posts the IDs of all non-spent (spendable, locked and exited) VTXOs
	/// to the server's recovery mailbox and re-registers their fully-signed
	/// transaction chains, so a wallet recovering from seed can rebuild
	/// its state. Both server endpoints are idempotent.
	///
	/// Exited VTXOs are backed up too: their exit transactions being
	/// broadcast doesn't mean the on-chain outputs were claimed, and a
	/// wallet recovering from seed must learn about the exit to claim
	/// the funds.
	///
	/// VTXOs whose mailbox post and chain registration both succeeded once
	/// are marked [WalletVtxo::registered] and skipped from then on, so
	/// repeated syncs don't re-upload — or even re-read — the whole wallet.
	///
	/// VTXOs of boards that are still in progress are left out: the server
	/// only gets a vtxo row for those once the board registers, and that
	/// step posts them for recovery itself.
	async fn catchup_recovery_vtxos(&self) -> anyhow::Result<()> {
		let mut ids = self.inner.db.get_unregistered_vtxo_ids().await?;
		if ids.is_empty() {
			return Ok(());
		}

		// TODO(pc): Investigate if we should first load `WalletVtxo` in case we have other reasons
		//  to exclude VTXOs other than pending boards. This works for now.
		let in_progress_boards = self.boards_in_progress().await?;
		ids.retain(|id| !in_progress_boards.iter().any(|b| b.vtxo_id == *id));
		if ids.is_empty() {
			return Ok(());
		}

		// The mailbox post and the chain registration are independent and
		// both idempotent, so one failing must not stop the other. A vtxo
		// is only marked registered once both succeeded for it, so a failed
		// mailbox post keeps every vtxo eligible for the next catch-up.
		let posted = self.post_recovery_vtxo_ids(ids.iter().copied()).await
			.context("failed to post recovery vtxo IDs");
		let registered = self.register_recovery_vtxo_chains(&ids, posted.is_ok()).await;

		match (posted, registered) {
			(Ok(()), registered) => registered,
			(posted, Ok(())) => posted,
			(Err(posted), Err(registered)) => {
				Err(registered.context(format!("mailbox post also failed: {:#}", posted)))
			},
		}
	}

	/// Registers the fully-signed transaction chains of the given wallet
	/// VTXOs with the server, in chunks with a per-vtxo fallback. When
	/// `mark_registered` is set, every successfully registered vtxo is
	/// marked [WalletVtxo::registered]. Part of
	/// [`Self::catchup_recovery_vtxos`].
	async fn register_recovery_vtxo_chains(
		&self,
		ids: &[VtxoId],
		mark_registered: bool,
	) -> anyhow::Result<()> {
		const CHUNK_SIZE: usize = 20;
		let mut failed = 0;
		for chunk_ids in ids.chunks(CHUNK_SIZE) {
			// Load the full vtxos one chunk at a time: exit chains can be
			// tens of KB each, so don't hold every chain in memory at once.
			let chunk = self.inner.db.get_full_vtxos(chunk_ids).await
				.context("failed to load full vtxos for recovery registration")?;
			ensure!(chunk.len() == chunk_ids.len(),
				"loaded {} full vtxos for {} ids", chunk.len(), chunk_ids.len(),
			);

			let mut succeeded = Vec::with_capacity(chunk.len());
			match self.register_vtxo_transactions_with_server(&chunk).await {
				Ok(()) => succeeded.extend(chunk.iter().map(|v| v.id())),
				Err(e) => {
					debug!("Failed to register chunk of {} vtxo transactions, \
						retrying one by one: {:#}", chunk.len(), e,
					);
					for vtxo in &chunk {
						match self.register_vtxo_transactions_with_server(
							std::slice::from_ref(vtxo),
						).await {
							Ok(()) => succeeded.push(vtxo.id()),
							Err(e) => {
								error!("Failed to register vtxo {} transactions with server; \
									recovery from seed may miss it until registration succeeds: {:#}",
									vtxo.id(), e,
								);
								failed += 1;
							},
						}
					}
				},
			}
			if mark_registered && !succeeded.is_empty() {
				self.inner.db.mark_vtxos_registered(&succeeded).await
					.context("failed to mark vtxos as registered for recovery")?;
			}
		}
		if failed > 0 {
			bail!("failed to register {} of {} vtxo transactions", failed, ids.len());
		}
		Ok(())
	}

	/// Registers the signed transaction chains for the given VTXOs with the
	/// server, in batches of [`MAX_NB_REGISTER_VTXOS`]. This must be called
	/// before spending VTXOs so the server can publish forfeits if needed.
	pub async fn register_vtxo_transactions_with_server<V: AsRef<Vtxo<Full>>>(
		&self,
		vtxos: impl IntoIterator<Item = V>,
	) -> anyhow::Result<()> {
		let vtxos = vtxos.into_iter().map(|v| v.as_ref().serialize()).collect::<Vec<_>>();
		if vtxos.is_empty() {
			return Ok(());
		}

		let (mut srv, _) = self.require_server().await?;
		for chunk in vtxos.chunks(MAX_NB_REGISTER_VTXOS) {
			srv.client.register_vtxo_transactions(protos::RegisterVtxoTransactionsRequest {
				vtxos: chunk.to_vec(),
			}).await.context("failed to register vtxo transactions")?;
		}

		Ok(())
	}
}

fn wrap_server_connect_error(err: ConnectError) -> anyhow::Error {
	match err {
		ConnectError::CreateEndpoint(CreateEndpointError::NoTransportBackend) => {
			anyhow!(MISSING_SERVER_TRANSPORT_HELP)
		},
		other => anyhow::Error::from(other),
	}
}

impl std::ops::Drop for WalletInner {
	fn drop(&mut self) {
		// The daemon task holds only a Weak reference to this struct (see
		// [crate::daemon]), precisely so that it can't keep the wallet alive
		// after the last user-held [Wallet] clone is dropped. That also means
		// nobody is left to stop it at that point — do it here. Cancelling
		// the token wakes the daemon loops immediately; the task finishes
		// detached (Drop can't await it).
		if let Some(handle) = self.daemon.lock().take() {
			handle.stop();
		}
	}
}

#[cfg(test)]
mod tests {
	use bitcoin::{Amount, FeeRate, Network};
	use bitcoin::secp256k1::PublicKey;

	use ark::ArkInfo;
	use bitcoin_ext::BlockDelta;
	use server_rpc::client::CreateEndpointError;

	use super::{
		check_ark_info_safe, wrap_server_connect_error,
		MAX_NB_ROUND_NONCES, MIN_MAINNET_VTXO_EXIT_DELTA, MISSING_SERVER_TRANSPORT_HELP,
	};

	/// Before the stop lock, the second call found no daemon to stop and
	/// returned while the first was still waiting for the daemon's tasks.
	#[cfg(feature = "sqlite")]
	#[tokio::test]
	async fn an_overlapping_stop_waits_for_the_first() {
		use std::future::Future;
		use std::task::Poll;

		let (wallet, _conn) = super::Wallet::offline_for_test().await;

		// On this current-thread runtime the daemon only runs while the test
		// awaits, so the first stop is still waiting for it when polled once.
		wallet.start_daemon().unwrap();
		let mut first = Box::pin(wallet.stop_daemon_wait());
		let mut second = Box::pin(wallet.stop_daemon_wait());
		let pending = std::future::poll_fn(|cx| Poll::Ready((
			first.as_mut().poll(cx).is_pending(),
			second.as_mut().poll(cx).is_pending(),
		)));
		assert_eq!(pending.await, (true, true), "a stop returned before the daemon stopped");

		first.await.unwrap();
		second.await.unwrap();
	}

	#[test]
	fn no_transport_connect_error_is_reworded_for_wallet_users() {
		let err = wrap_server_connect_error(CreateEndpointError::NoTransportBackend.into());
		assert!(err.to_string().contains(MISSING_SERVER_TRANSPORT_HELP));
		assert!(err.to_string().contains("feature `bark-wallet/native` or `bark-wallet/wasm-web`"));
	}

	fn ark_info_with_lifetime(vtxo_lifetime: u16, required_board_confirmations: usize) -> ArkInfo {
		use std::str::FromStr as _;
		let pk = PublicKey::from_str(
			"0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
		).unwrap();
		#[allow(deprecated)]
		ArkInfo {
			network: Network::Regtest,
			server_pubkey: pk,
			mailbox_pubkey: pk,
			round_interval: std::time::Duration::from_secs(60),
			nb_round_nonces: 8,
			vtxo_exit_delta: BlockDelta::new(48),
			vtxo_lifetime: BlockDelta::new(vtxo_lifetime),
			htlc_send_expiry_delta: BlockDelta::new(100),
			htlc_expiry_delta: BlockDelta::new(100),
			max_vtxo_amount: None,
			required_board_confirmations,
			max_user_invoice_cltv_delta: BlockDelta::new(100),
			min_board_amount: Amount::from_sat(1000),
			max_board_amount: None,
			vtxo_expiry_delta: BlockDelta::new(vtxo_lifetime),
			offboard_feerate: FeeRate::ZERO,
			max_offboard_inputs: 1,
			max_round_participation_outputs: 4,
			max_round_participation_inputs: None,
			max_round_amount: None,
			ln_receive_anti_dos_required: false,
			fees: Default::default(),
			max_vtxo_exit_depth: 10,
			tos_link: None,
		}
	}

	#[test]
	fn ark_info_with_zero_lifetime_is_rejected() {
		let mut ai = ark_info_with_lifetime(0, 6);
		ai.network = Network::Bitcoin;
		ai.vtxo_exit_delta = MIN_MAINNET_VTXO_EXIT_DELTA;
		let err = check_ark_info_safe(&ai, BlockDelta::new(12), BlockDelta::ZERO)
			.unwrap_err().to_string();
		assert!(err.contains("unsafe"), "unexpected error: {err}");
	}

	#[test]
	fn ark_info_at_the_boundary_is_rejected() {
		// vtxo_lifetime == required + margin: still not strictly greater than
		// the minimum, so the strict check refuses it.
		let mut ai = ark_info_with_lifetime(6 + 12, 6);
		ai.network = Network::Bitcoin;
		ai.vtxo_exit_delta = MIN_MAINNET_VTXO_EXIT_DELTA;
		assert!(check_ark_info_safe(&ai, BlockDelta::new(12), BlockDelta::ZERO).is_err());
	}

	#[test]
	fn ark_info_one_block_over_the_boundary_is_accepted() {
		let ai = ark_info_with_lifetime(6 + 12 + 1, 6);
		check_ark_info_safe(&ai, BlockDelta::new(12), BlockDelta::ZERO).unwrap();
	}

	#[test]
	fn ark_info_generous_lifetime_is_accepted() {
		let ai = ark_info_with_lifetime(4032, 6);
		check_ark_info_safe(&ai, BlockDelta::new(12), BlockDelta::ZERO).unwrap();
	}

	#[test]
	fn ark_info_with_zero_vtxo_exit_delta_is_rejected() {
		let mut ai = ark_info_with_lifetime(4032, 6);
		ai.vtxo_exit_delta = BlockDelta::ZERO;
		let err = check_ark_info_safe(&ai, BlockDelta::new(12), BlockDelta::ZERO)
			.unwrap_err().to_string();
		assert!(err.contains("vtxo_exit_delta"), "unexpected error: {err}");
	}

	#[test]
	fn ark_info_below_mainnet_vtxo_exit_delta_is_rejected() {
		let mut ai = ark_info_with_lifetime(4032, 6);
		ai.network = Network::Bitcoin;
		ai.vtxo_exit_delta = MIN_MAINNET_VTXO_EXIT_DELTA.saturating_sub(BlockDelta::new(1));
		let err = check_ark_info_safe(&ai, BlockDelta::new(12), BlockDelta::ZERO)
			.unwrap_err().to_string();
		assert!(err.contains("mainnet minimum"), "unexpected error: {err}");
	}

	#[test]
	fn ark_info_at_mainnet_vtxo_exit_delta_is_accepted() {
		let mut ai = ark_info_with_lifetime(4032, 6);
		ai.network = Network::Bitcoin;
		ai.vtxo_exit_delta = MIN_MAINNET_VTXO_EXIT_DELTA;
		check_ark_info_safe(&ai, BlockDelta::new(12), BlockDelta::ZERO).unwrap();
	}

	#[test]
	fn ark_info_lifetime_must_exceed_twice_the_refresh_threshold() {
		let threshold = BlockDelta::new(144);
		for lifetime in [287, 288] {
			let mut ai = ark_info_with_lifetime(lifetime, 6);
			ai.network = Network::Bitcoin;
			ai.vtxo_exit_delta = MIN_MAINNET_VTXO_EXIT_DELTA;
			let err = check_ark_info_safe(&ai, BlockDelta::new(12), threshold)
				.unwrap_err().to_string();
			assert!(err.contains("vtxo_refresh_expiry_threshold"), "unexpected error: {err}");
		}

		let mut ai = ark_info_with_lifetime(289, 6);
		ai.network = Network::Bitcoin;
		ai.vtxo_exit_delta = MIN_MAINNET_VTXO_EXIT_DELTA;
		check_ark_info_safe(&ai, BlockDelta::new(12), threshold).unwrap();
	}

	#[test]
	fn ark_info_with_zero_nb_round_nonces_is_rejected() {
		let mut ai = ark_info_with_lifetime(4032, 6);
		ai.nb_round_nonces = 0;
		let err = check_ark_info_safe(&ai, BlockDelta::new(12), BlockDelta::ZERO)
			.unwrap_err().to_string();
		assert!(err.contains("nb_round_nonces"), "unexpected error: {err}");
	}

	#[test]
	fn ark_info_at_nb_round_nonces_cap_is_accepted() {
		let mut ai = ark_info_with_lifetime(4032, 6);
		ai.nb_round_nonces = MAX_NB_ROUND_NONCES;
		check_ark_info_safe(&ai, BlockDelta::new(12), BlockDelta::ZERO).unwrap();
	}

	#[test]
	fn ark_info_over_nb_round_nonces_cap_is_rejected() {
		// the cap holds on every network, not only on mainnet
		let mut ai = ark_info_with_lifetime(4032, 6);
		ai.nb_round_nonces = MAX_NB_ROUND_NONCES + 1;
		let err = check_ark_info_safe(&ai, BlockDelta::new(12), BlockDelta::ZERO)
			.unwrap_err().to_string();
		assert!(err.contains("nb_round_nonces"), "unexpected error: {err}");

		ai.network = Network::Bitcoin;
		ai.vtxo_exit_delta = MIN_MAINNET_VTXO_EXIT_DELTA;
		let err = check_ark_info_safe(&ai, BlockDelta::new(12), BlockDelta::ZERO)
			.unwrap_err().to_string();
		assert!(err.contains("nb_round_nonces"), "unexpected error: {err}");
	}

}
