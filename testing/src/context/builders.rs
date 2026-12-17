use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Context;
use ark::musig;
use bark::{BarkNetwork, OpenWalletArgs, WalletSeed};
use bark::onchain::{OnchainWallet, OnchainWalletTrait};
use bark::persist::BarkPersister;
use bark::persist::sqlite::SqliteClient;
use bitcoin::Amount;
use bitcoin_ext::BlockHeight;
use log::warn;
use server::wallet::MNEMONIC_FILE;
use tokio::fs;

use crate::constants::BOARD_CONFIRMATIONS;
use crate::daemon::barkd::{Barkd, BarkdChainSource};
use crate::daemon::cosignerd::{Cosignerd, CosignerdConfig};
use crate::http_proxy::{HttpProxy, HttpProxyHandler};
use crate::daemon::watchmand::Watchmand;
use crate::{Bark, Bitcoind, Captaind, Lightningd, LightningdConfig};
use crate::util::{poll_interval, FutureExt};
use super::TestContext;

// If the caller asked us to board but didn't specify how much
// onchain to send, cover all board amounts plus a generous fee
// buffer.
const BOARD_ONCHAIN_FEE_BUFFER: Amount = Amount::from_sat(100_000);

pub struct CaptaindBuilder<'a> {
	ctx: &'a TestContext,
	name: String,
	bitcoind: Option<Arc<Bitcoind>>,
	own_bitcoind: bool,
	fund_amount: Option<Amount>,
	lightningd: Option<&'a Lightningd>,
	mod_cfg: Option<Box<dyn FnOnce(&mut server::Config)>>,
	no_vtxo_pool: bool,
	watchmand: bool,
	mod_watchmand_cfg: Option<Box<dyn FnOnce(&mut server::config::watchmand::Config)>>,
	exec: Option<PathBuf>,
}

impl<'a> CaptaindBuilder<'a> {
	pub(super) fn new(ctx: &'a TestContext, name: impl AsRef<str>) -> Self {
		CaptaindBuilder {
			ctx,
			name: name.as_ref().to_string(),
			bitcoind: None,
			own_bitcoind: false,
			fund_amount: None,
			lightningd: None,
			mod_cfg: None,
			no_vtxo_pool: false,
			watchmand: true,
			mod_watchmand_cfg: None,
			exec: None,
		}
	}

	/// Run this server on a specific captaind binary instead of
	/// CAPTAIND_EXEC, e.g. an old release from [Captaind::old_exec].
	pub fn exec(mut self, exec: PathBuf) -> Self {
		self.exec = Some(exec);
		self
	}

	/// Stop the vtxo pool from issuing. Offboards are funded from the rounds
	/// wallet, which trusts its own unconfirmed change, so an offboard can end
	/// up spending a still-unconfirmed pool issuance tx — a flaky ancestor.
	/// Use this on offboard tests that don't need pool vtxos.
	pub fn no_vtxo_pool(mut self) -> Self {
		self.no_vtxo_pool = true;
		self
	}

	pub fn bitcoind(mut self, bitcoind: Arc<Bitcoind>) -> Self {
		self.bitcoind = Some(bitcoind);
		self
	}

	/// Run this server and its watchmand on their own bitcoind instead of the
	/// test's bitcoind.
	///
	/// By default the server shares the test's bitcoind, so a reorg or a
	/// `prioritisetransaction` on `ctx.bitcoind()` also hits the server. Use this
	/// when a test needs the server's chain to differ from the test's, like the
	/// nursery tests.
	pub fn own_bitcoind(mut self) -> Self {
		self.own_bitcoind = true;
		self
	}

	pub fn funded(mut self, amount: Amount) -> Self {
		self.fund_amount = Some(amount);
		self
	}

	pub fn lightningd(mut self, ln: &'a Lightningd) -> Self {
		self.lightningd = Some(ln);
		self
	}

	pub fn cfg(mut self, f: impl FnOnce(&mut server::Config) + 'static) -> Self {
		self.mod_cfg = Some(Box::new(f));
		self
	}

	/// Also start a watchmand process next to this captaind, like in
	/// production. On by default: watchmand creates board vtxos.
	pub fn watchmand(mut self) -> Self {
		self.watchmand = true;
		self
	}

	/// Start this captaind without a watchmand.
	pub fn no_watchmand(mut self) -> Self {
		self.watchmand = false;
		self
	}

	/// Adjust the config of the watchmand that accompanies this captaind.
	/// Implies [`Self::watchmand`].
	pub fn watchmand_cfg(
		mut self,
		f: impl FnOnce(&mut server::config::watchmand::Config) + 'static,
	) -> Self {
		self.watchmand = true;
		self.mod_watchmand_cfg = Some(Box::new(f));
		self
	}

	/// Create the server but do not register it as the main server for the test
	pub async fn create_unregistered(self) -> Captaind {
		let bitcoind = match self.bitcoind {
			Some(bitcoind) => bitcoind,
			None if self.own_bitcoind => {
				Arc::new(self.ctx.new_bitcoind(format!("{}_bitcoind", self.name)).await)
			},
			None => self.ctx.bitcoind_arc(),
		};

		let mut cfg = self.ctx.captaind_default_cfg(
			&self.name, &bitcoind, self.lightningd,
		).await;
		if let Some(mod_cfg) = self.mod_cfg {
			mod_cfg(&mut cfg);
		}
		if self.no_vtxo_pool {
			cfg.vtxopool.vtxo_targets.clear();
		}

		let ret = Captaind::new(&self.name, bitcoind.clone(), cfg);
		if let Some(exec) = self.exec {
			ret.set_exec(Some(exec));
		}
		ret.start().await.unwrap();

		if self.watchmand {
			let mut watchmand = self.ctx.watchmand(format!("{}-watchmand", self.name))
				.bitcoind(bitcoind);
			if let Some(mod_cfg) = self.mod_watchmand_cfg {
				watchmand = watchmand.cfg(mod_cfg);
			}
			ret.attach_watchmand(watchmand.create(&ret).await);
		}

		if let Some(amount) = self.fund_amount {
			self.ctx.fund_captaind(&ret, amount).await;
		}

		ret
	}

	/// Create the server and register it as the main server for the test
	pub async fn create(self) -> Arc<Captaind> {
		let ctx = self.ctx;
		let ret = Arc::new(self.create_unregistered().await);
		ctx.register_test_captaind(ret.clone());
		ret
	}
}

pub struct WatchmandBuilder<'a> {
	ctx: &'a TestContext,
	name: String,
	bitcoind: Option<Arc<Bitcoind>>,
	own_bitcoind: bool,
	mod_cfg: Option<Box<dyn FnOnce(&mut server::config::watchmand::Config)>>,
}

impl<'a> WatchmandBuilder<'a> {
	pub(super) fn new(ctx: &'a TestContext, name: impl AsRef<str>) -> Self {
		WatchmandBuilder {
			ctx,
			name: name.as_ref().to_string(),
			bitcoind: None,
			own_bitcoind: false,
			mod_cfg: None,
		}
	}

	pub fn bitcoind(mut self, bitcoind: Arc<Bitcoind>) -> Self {
		self.bitcoind = Some(bitcoind);
		self
	}

	/// Run this watchmand on its own bitcoind instead of the test's bitcoind.
	///
	/// By default it shares the test's bitcoind. Use this when a test reorgs or
	/// partitions the watchmand's node alone, like `watchman_reindexes_frontier`.
	pub fn own_bitcoind(mut self) -> Self {
		self.own_bitcoind = true;
		self
	}

	pub fn cfg(mut self, f: impl FnOnce(&mut server::config::watchmand::Config) + 'static) -> Self {
		self.mod_cfg = Some(Box::new(f));
		self
	}

	pub async fn create(self, srv: &Captaind) -> Watchmand {
		let bitcoind = match self.bitcoind {
			Some(bitcoind) => bitcoind,
			None if self.own_bitcoind => {
				Arc::new(self.ctx.new_bitcoind(format!("{}_bitcoind", self.name)).await)
			},
			None => self.ctx.bitcoind_arc(),
		};

		let mut cfg = self.ctx.watchmand_default_cfg(
			&self.name, &bitcoind, srv,
		).await;
		if let Some(mod_cfg) = self.mod_cfg {
			mod_cfg(&mut cfg);
		}

		// we need to create the datadir and copy the server mnemonic
		fs::create_dir_all(&cfg.data_dir).await.expect("failed to create watchmand datadir");
		fs::copy(
			srv.config().data_dir.join(MNEMONIC_FILE),
			cfg.data_dir.join(MNEMONIC_FILE),
		).await.expect("failed to copy mnemonic file for watchmand");

		let ret = Watchmand::new(&self.name, bitcoind, cfg);
		ret.start().await.unwrap();

		ret
	}
}

// ── BarkdBuilder ────────────────────────────────────────────────────

pub struct BarkdBuilder<'a> {
	ctx: &'a TestContext,
	name: String,
	srv: &'a Captaind,
	own_bitcoind: bool,
	mnemonic: Option<String>,
	birthday_height: Option<u32>,
	mod_cfg: Option<Box<dyn FnOnce(&mut bark::Config)>>,
	fund_amount: Option<Amount>,
	board_amount: Option<Amount>,
	env: std::collections::HashMap<String, String>,
	args: Vec<String>,
}

impl<'a> BarkdBuilder<'a> {
	pub(super) fn new(
		ctx: &'a TestContext,
		name: impl AsRef<str>,
		srv: &'a Captaind,
	) -> Self {
		BarkdBuilder {
			ctx,
			name: name.as_ref().to_string(),
			srv,
			own_bitcoind: false,
			mnemonic: None,
			birthday_height: None,
			mod_cfg: None,
			fund_amount: None,
			board_amount: None,
			env: std::collections::HashMap::new(),
			args: Vec::new(),
		}
	}

	/// Set an extra environment variable on the spawned barkd process.
	pub fn env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
		self.env.insert(key.into(), value.into());
		self
	}

	/// Add an extra command-line argument to the spawned barkd process.
	pub fn arg(mut self, arg: impl Into<String>) -> Self {
		self.args.push(arg.into());
		self
	}

	/// Use a bitcoind of its own as chain source instead of the test's bitcoind.
	///
	/// By default barkd shares the test's bitcoind. Use this when a test needs
	/// barkd to see a different chain than the server.
	pub fn own_bitcoind(mut self) -> Self {
		self.own_bitcoind = true;
		self
	}

	/// Start barkd with `--no-auth`, disabling bearer-token authentication.
	pub fn no_auth(self) -> Self {
		self.arg("--no-auth")
	}

	pub fn cfg(mut self, f: impl FnOnce(&mut bark::Config) + 'static) -> Self {
		self.mod_cfg = Some(Box::new(f));
		self
	}

	/// Fund the daemon's onchain wallet with `amount` after the wallet has
	/// been created.
	pub fn funded(mut self, amount: Amount) -> Self {
		self.fund_amount = Some(amount);
		self
	}

	/// Provide `amount` of on-chain coins to the daemon's wallet and then
	/// board it all into Ark. Returns once the board tx is confirmed and
	/// the resulting VTXO has been registered with the Ark server.
	pub fn boarded(mut self, amount: Amount) -> Self {
		self.board_amount = Some(amount);
		self
	}

	pub fn mnemonic(mut self, mnemonic: String) -> Self {
		self.mnemonic = Some(mnemonic);
		self
	}

	/// Enable the `GET /wallet/mnemonic` endpoint, which barkd disables by
	/// default. Needed by tests that read the seed back out of the daemon.
	pub fn expose_mnemonic(self) -> Self {
		self.env("BARKD_EXPOSE_MNEMONIC", "true")
	}

	pub async fn create(self) -> Barkd {
		let (chain_source, bitcoind) = if let Some(electrs) = &self.ctx.electrs {
			(BarkdChainSource::Esplora(electrs.rest_url()), None)
		} else {
			let bd = if self.own_bitcoind {
				Arc::new(self.ctx.new_bitcoind(format!("{}_bitcoind", self.name)).await)
			} else {
				self.ctx.bitcoind_arc()
			};
			let chain_source = BarkdChainSource::Bitcoind {
				url: bd.rpc_url(),
				cookie: bd.rpc_cookie(),
			};
			(chain_source, Some(bd))
		};

		let datadir = self.ctx.datadir.join(&self.name);

		let mut cfg = self.ctx.bark_default_cfg(self.srv, bitcoind.as_deref());
		if let Some(mod_cfg) = self.mod_cfg {
			mod_cfg(&mut cfg);
		}
		std::fs::create_dir_all(&datadir).unwrap();
		std::fs::write(datadir.join("config.toml"), crate::bark::config_toml(&cfg)).unwrap();

		let daemon = Barkd::new(
			&self.name, datadir, self.srv.ark_url(), chain_source, bitcoind,
		);
		for (k, v) in self.env {
			daemon.set_env(k, v);
		}
		for arg in self.args {
			daemon.add_arg(arg);
		}
		daemon.set_board_wait(self.ctx.board_wait(self.srv));
		daemon.start().await.expect("failed to start barkd");

		let (mnemonic, birthday_height) = match (self.mnemonic, self.birthday_height) {
			(Some(mnemonic), Some(birthday_height)) => (Some(mnemonic), Some(birthday_height)),
			(Some(mnemonic), None) => (Some(mnemonic), Some(1)),
			(None, Some(_)) => {
				warn!("birthday_height is set but mnemonic is not, ignoring.");
				(None, None)
			},
			(None, None) => (None, None),
		};

		daemon.create_wallet_with(mnemonic, birthday_height).await
			.expect("failed to create barkd wallet");

		if let Some(amount) = self.board_amount {
			self.ctx.fund_barkd(&daemon, amount).await;
			// Force an onchain sync so the funding tx is visible before
			// board_all tries to spend it.
			daemon.onchain_sync().await;
			let b = daemon.board_all().await;
			self.ctx.await_transaction(b.funding_tx.txid).await;
			self.ctx.generate_blocks(BOARD_CONFIRMATIONS).await;
			// Wait until the board is registered with the server and spendable,
			// not just confirmed — a single sync here races the server's chain
			// catch-up and can leave the wallet with no spendable VTXOs.
			daemon.wait_for_boards_synced().await;
		}

		if let Some(amount) = self.fund_amount {
			self.ctx.fund_barkd(&daemon, amount).await;
		}

		daemon
	}
}

// ── BarkBuilder ─────────────────────────────────────────────────────

pub struct BarkBuilder<'a> {
	ctx: &'a TestContext,
	name: String,
	srv: &'a dyn super::ToArkUrl,
	own_bitcoind: bool,
	fund_amount: Option<Amount>,
	board_amounts: Vec<Amount>,
	server_address: Option<String>,
	chain_address: Option<String>,
	socks5_proxy: Option<String>,
	mod_cfg: Option<Box<dyn FnOnce(&mut bark::Config)>>,
	exec: Option<PathBuf>,
	mnemonic: Option<bip39::Mnemonic>,
}

impl<'a> BarkBuilder<'a> {
	pub(super) fn new(ctx: &'a TestContext, name: impl AsRef<str>, srv: &'a dyn super::ToArkUrl) -> Self {
		BarkBuilder {
			ctx,
			name: name.as_ref().to_string(),
			srv,
			own_bitcoind: false,
			fund_amount: None,
			board_amounts: Vec::new(),
			server_address: None,
			chain_address: None,
			socks5_proxy: None,
			mod_cfg: None,
			exec: None,
			mnemonic: None,
		}
	}

	/// Restore the wallet from the given BIP-39 mnemonic instead of
	/// generating a fresh one, with the chain birthday at genesis.
	pub fn mnemonic(mut self, mnemonic: bip39::Mnemonic) -> Self {
		self.mnemonic = Some(mnemonic);
		self
	}

	/// Create and drive this wallet with a specific bark binary rather than
	/// `BARK_EXEC`, so an upgrade test can start from an older release.
	pub fn exec(mut self, exec: impl Into<PathBuf>) -> Self {
		self.exec = Some(exec.into());
		self
	}

	pub fn own_bitcoind(mut self) -> Self {
		self.own_bitcoind = true;
		self
	}

	pub fn funded(mut self, amount: Amount) -> Self {
		self.fund_amount = Some(amount);
		self
	}

	pub fn boarded(mut self, amount: Amount) -> Self {
		self.board_amounts.push(amount);
		self
	}

	/// Override the Ark server address (e.g. with a .onion address).
	pub fn server_address(mut self, addr: impl Into<String>) -> Self {
		self.server_address = Some(addr.into());
		self
	}

	/// Override the chain source address (esplora or bitcoind, whichever
	/// the test context uses) with e.g. a .onion address.
	pub fn chain_address(mut self, addr: impl Into<String>) -> Self {
		self.chain_address = Some(addr.into());
		self
	}

	/// Route non-local traffic through a SOCKS5 proxy.
	pub fn socks5_proxy(mut self, proxy: impl Into<String>) -> Self {
		self.socks5_proxy = Some(proxy.into());
		self
	}

	pub fn cfg(mut self, f: impl FnOnce(&mut bark::Config) + 'static) -> Self {
		self.mod_cfg = Some(Box::new(f));
		self
	}

	pub async fn create(self) -> Bark {
		self.try_create().await.unwrap()
	}

	pub async fn try_create(self) -> anyhow::Result<Bark> {
		let bitcoind = if self.ctx.electrs.is_some() {
			None
		} else if self.own_bitcoind {
			Some(Arc::new(self.ctx.new_bitcoind(format!("{}_bitcoind", self.name)).await))
		} else {
			Some(self.ctx.bitcoind_arc())
		};

		let mut cfg = self.ctx.bark_default_cfg(self.srv, bitcoind.as_deref());

		if let Some(addr) = self.server_address {
			cfg.server_address = addr;
		}
		if let Some(addr) = self.chain_address {
			if cfg.esplora_address.is_some() {
				cfg.esplora_address = Some(addr);
			} else {
				cfg.bitcoind_address = Some(addr);
			}
		}
		cfg.socks5_proxy = self.socks5_proxy;

		if let Some(mod_cfg) = self.mod_cfg {
			mod_cfg(&mut cfg);
		}

		let datadir = self.ctx.datadir.join(&self.name);
		let mnemonic = self.mnemonic.map(|m| m.to_string());
		let birthday = mnemonic.as_ref().map(|_| BlockHeight::new(0));
		let bark = Bark::try_new_with_create_opts(
			&self.name, datadir, BarkNetwork::Regtest, cfg, bitcoind, mnemonic, birthday, false, self.exec,
		).await?.with_board_wait(self.ctx.board_wait(self.srv));

		let fund_amount = self.fund_amount.or_else(|| {
			if self.board_amounts.is_empty() {
				None
			} else {
				Some(self.board_amounts.iter().copied().sum::<Amount>() + BOARD_ONCHAIN_FEE_BUFFER)
			}
		});
		if let Some(amount) = fund_amount {
			self.ctx.fund_bark(&bark, amount).await;
		}
		if !self.board_amounts.is_empty() {
			self.ctx.generate_blocks(1).await;
			for amount in &self.board_amounts {
				let b = bark.try_board(*amount).await.context("board_amount")?;
				self.ctx.await_transaction(b.funding_tx.txid).await;
			}
			self.ctx.generate_blocks(BOARD_CONFIRMATIONS).await;
			bark.sync().await;
		}

		Ok(bark)
	}
}

// ── BarkSdkBuilder ──────────────────────────────────────────────────

/// Builds an in-process [`bark::Wallet`] for `bark-sdk` integration tests.
///
/// Mirrors [`BarkBuilder`], but instead of spawning the `bark` CLI binary
/// it constructs a [`bark::Wallet`] directly via the library API and
/// returns it ready to use.
pub struct BarkSdkBuilder<'a> {
	ctx: &'a TestContext,
	name: String,
	srv: &'a dyn super::ToArkUrl,
	fund_amount: Option<Amount>,
	board_amounts: Vec<Amount>,
	legacy_boards: bool,
	mod_cfg: Option<Box<dyn FnOnce(&mut bark::Config)>>,
	mnemonic: Option<bip39::Mnemonic>,
}

impl<'a> BarkSdkBuilder<'a> {
	pub(super) fn new(
		ctx: &'a TestContext,
		name: impl AsRef<str>,
		srv: &'a dyn super::ToArkUrl,
	) -> Self {
		BarkSdkBuilder {
			ctx,
			name: name.as_ref().to_string(),
			srv,
			fund_amount: None,
			board_amounts: Vec::new(),
			legacy_boards: false,
			mod_cfg: None,
			mnemonic: None,
		}
	}

	/// Use the given BIP-39 mnemonic instead of generating a fresh one.
	/// Lets a test recover into a new wallet from another wallet's seed.
	pub fn mnemonic(mut self, mnemonic: bip39::Mnemonic) -> Self {
		self.mnemonic = Some(mnemonic);
		self
	}

	pub fn cfg(mut self, f: impl FnOnce(&mut bark::Config) + 'static) -> Self {
		self.mod_cfg = Some(Box::new(f));
		self
	}

	/// Send `amount` to a fresh onchain address of the wallet before
	/// returning it. If unset and [`Self::boarded`] is set, enough
	/// onchain funds are sent automatically to cover all boards plus
	/// fees.
	pub fn funded(mut self, amount: Amount) -> Self {
		self.fund_amount = Some(amount);
		self
	}

	/// Board `amount` from the onchain wallet into Ark, wait for the
	/// configured number of board confirmations, and sync the wallet so
	/// the resulting VTXO is registered with the Ark server.
	///
	/// May be called multiple times to produce multiple distinct VTXOs;
	/// each call appends a separate board.
	pub fn boarded(mut self, amount: Amount) -> Self {
		self.board_amounts.push(amount);
		self
	}

	/// Board the [Self::boarded] amounts through the legacy board endpoints,
	/// like a bark from before the board service.
	pub fn legacy_boards(mut self) -> Self {
		self.legacy_boards = true;
		self
	}

	pub async fn create(self) -> bark::Wallet {
		self.try_create().await.unwrap()
	}

	pub async fn try_create(self) -> anyhow::Result<bark::Wallet> {
		let bitcoind = if self.ctx.electrs.is_some() {
			None
		} else {
			Some(self.ctx.bitcoind_arc())
		};

		let mut cfg = self.ctx.bark_default_cfg(self.srv, bitcoind.as_deref());
		if let Some(mod_cfg) = self.mod_cfg {
			mod_cfg(&mut cfg);
		}

		let datadir = self.ctx.datadir.join(&self.name);
		fs::create_dir_all(&datadir).await
			.with_context(|| format!("creating bark-sdk datadir at {}", datadir.display()))?;

		let network = BarkNetwork::Regtest.as_bitcoin();
		let mnemonic = if let Some(m) = self.mnemonic {
			m
		} else {
			bip39::Mnemonic::generate(12).context("mnemonic")?
		};
		fs::write(datadir.join("mnemonic"), mnemonic.to_string()).await
			.context("writing mnemonic file")?;
		fs::write(
			datadir.join("config.toml"),
			crate::bark::config_toml(&cfg),
		).await.context("writing config.toml")?;

		let db: Arc<dyn BarkPersister> = Arc::new(
			SqliteClient::open(datadir.join("db.sqlite")).context("opening sqlite db")?,
		);

		let onchain = Arc::new(tokio::sync::RwLock::new(OnchainWallet::load_or_create(
			network, mnemonic.to_seed(""), db.clone(),
		).await.context("creating onchain wallet")?));

		let seed = WalletSeed::new_from_mnemonic(network, &mnemonic);
		let wallet = bark::Wallet::open(network, seed, cfg, OpenWalletArgs {
			persister: Some(db),
			create_if_not_exists: true,
			onchain: Some(onchain.clone()),
			..Default::default()
		}).await.context("creating bark wallet")?;

		let fund_amount = self.fund_amount.or_else(|| {
			if self.board_amounts.is_empty() {
				None
			} else {
				Some(self.board_amounts.iter().copied().sum::<Amount>() + BOARD_ONCHAIN_FEE_BUFFER)
			}
		});
		if let Some(amount) = fund_amount {
			let mut onchain = onchain.write().await;
			let address = onchain.address().await.context("onchain address")?;
			self.ctx.bitcoind().fund_addr(address, amount).await;
			self.ctx.bitcoind().generate(1).await;
			self.ctx.await_block_count_sync().await;
			onchain.sync(wallet.chain()).await.context("onchain sync after funding")?;
		}

		if self.legacy_boards && !self.board_amounts.is_empty() {
			let ark_info = wallet.ark_info().await?.context("no ark info")?;
			for amount in &self.board_amounts {
				let (keypair, _) = wallet.derive_store_next_keypair().await?;
				let expiry_height = wallet.chain().tip().await? + ark_info.vtxo_lifetime;
				#[allow(deprecated)]
				let funding = wallet.legacy_board_funding_address(keypair.public_key(), expiry_height)
					.await?;
				let psbt = {
					let mut onchain = onchain.write().await;
					let fee_rate = wallet.chain().fee_rates().await.regular;
					let psbt = onchain.prepare_tx(&[(funding.address().clone(), *amount)], fee_rate)
						.await?;
					onchain.finish_psbt(psbt).await?
				};
				let board = wallet.board_psbt(psbt, &funding).await.context("legacy board")?;
				self.ctx.await_transaction(board.funding_tx.compute_txid()).await;
			}
			self.ctx.generate_blocks(BOARD_CONFIRMATIONS).await;
			wallet.chain().invalidate_caches().await;
			wallet.sync_pending_boards().await?;
		} else if !self.board_amounts.is_empty() {
			self.ctx.try_board(&wallet, &self.board_amounts).await?;
		}

		Ok(wallet)
	}
}

// ── LightningdBuilder ───────────────────────────────────────────────

pub struct LightningdBuilder<'a> {
	ctx: &'a TestContext,
	name: String,
	own_bitcoind: bool,
}

impl<'a> LightningdBuilder<'a> {
	pub(super) fn new(ctx: &'a TestContext, name: impl AsRef<str>) -> Self {
		LightningdBuilder {
			ctx,
			name: name.as_ref().to_string(),
			own_bitcoind: false,
		}
	}

	pub fn own_bitcoind(mut self) -> Self {
		self.own_bitcoind = true;
		self
	}

	pub async fn create(self) -> Lightningd {
		let bitcoind = if self.own_bitcoind {
			Arc::new(self.ctx.new_bitcoind(format!("{}_bitcoind", self.name)).await)
		} else {
			self.ctx.bitcoind_arc()
		};

		// Generate a block with a fresh timestamp so bitcoind exits
		// initialblockdownload mode. Without this, CLN reports
		// "Bitcoind is not up-to-date with network." indefinitely
		// when started from a stale snapshot.
		bitcoind.generate(1).await;

		let cfg = LightningdConfig {
			network: String::from("regtest"),
			bitcoin_dir: bitcoind.datadir(),
			bitcoin_rpcport: bitcoind.rpc_port(),
			lightning_dir: self.ctx.datadir.join(&self.name),
		};

		let ret = Lightningd::new(&self.name, bitcoind, cfg);
		ret.start().await.unwrap();

		// wait for grpc to be available
		async {
			loop {
				if ret.try_grpc_client().await.is_ok() {
					break;
				} else {
					tokio::time::sleep(poll_interval()).await;
				}
			}
		}.wait_millis(5000).await;

		ret
	}
}

pub struct CosignerdBuilder<'a> {
	ctx: &'a TestContext,
	name: String,
	coordinators: Vec<bitcoin::secp256k1::PublicKey>,
	mod_cfg: Option<Box<dyn FnOnce(&mut CosignerdConfig)>>,
	proxy: Option<Arc<dyn HttpProxyHandler>>,
}

impl<'a> CosignerdBuilder<'a> {
	pub(super) fn new(ctx: &'a TestContext, name: impl AsRef<str>) -> Self {
		CosignerdBuilder {
			ctx,
			name: name.as_ref().to_owned(),
			coordinators: Vec::new(),
			mod_cfg: None,
			proxy: None,
		}
	}

	/// Serve only the listed coordinators. Without any, anyone is served.
	pub fn coordinator(mut self, pubkey: bitcoin::secp256k1::PublicKey) -> Self {
		self.coordinators.push(pubkey);
		self
	}

	/// Changes the cosigner's config. Its `listen` and `domain` are set when
	/// it starts.
	pub fn cfg(mut self, f: impl FnOnce(&mut CosignerdConfig) + 'static) -> Self {
		self.mod_cfg = Some(Box::new(f));
		self
	}

	/// Puts a proxy in front of the cosigner. The cosigner takes the proxy's
	/// address as its domain, so the registry and servers reach it there.
	pub fn proxy(mut self, handler: impl HttpProxyHandler) -> Self {
		self.proxy = Some(Arc::new(handler));
		self
	}

	/// Starts the cosigner with a fresh identity key.
	pub async fn create(self) -> Cosignerd {
		let proxy = match self.proxy {
			Some(handler) => Some(HttpProxy::start(handler).await),
			None => None,
		};
		let mut rng = bitcoin::secp256k1::rand::thread_rng();
		let identity_key = bitcoin::secp256k1::SecretKey::new(&mut rng).secret_bytes();
		let mut cfg = CosignerdConfig {
			data_dir: self.ctx.datadir.join(&self.name),
			coordinators: self.coordinators.into_iter().map(musig::pubkey_to).collect(),
			// a server asks its cosigners for a full round, 4^8 outputs for a test server
			max_nonces: 21845,
			max_cosign_body_bytes: 128 * 1024 * 1024,
			// set when it starts
			listen: SocketAddr::from(([127, 0, 0, 1], 0)),
			domain: String::new(),
		};
		if let Some(mod_cfg) = self.mod_cfg {
			mod_cfg(&mut cfg);
		}
		let domain = proxy.as_ref().map(|p| p.domain());
		let ret = Cosignerd::new(&self.name, identity_key, domain, cfg);
		ret.start().await.expect("cosignerd failed to start");
		if let Some(proxy) = proxy {
			proxy.set_upstream(ret.url());
		}
		ret
	}
}
