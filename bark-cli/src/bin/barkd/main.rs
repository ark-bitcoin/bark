use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;

use anyhow::{bail, Context};
use bitcoin::hex::FromHex;
use bitcoin::secp256k1::rand::{self, RngCore};
use clap::{Parser, Subcommand};
use clap::builder::BoolishValueParser;
use log::{info, warn};

use bark_json::web::{BarkNetwork, BitcoindAuth, ChainSourceConfig, CreateWalletRequest};
use bark_rest::{Config, OnGetMnemonic, OnWalletCreate, OnWalletDelete, RestServer, ServerState};
use bark_rest::http::HeaderValue;
use bark_rest::error::ContextExt;
use bark_rest::auth::AuthToken;

use bark::fs_perms;

#[cfg(feature = "barkd-nwc")]
mod nwc;

use bark_cli::VERSION_DEV_MARKER;
use bark_cli::connection;
use bark_cli::log::init_logging;
use bark_cli::wallet::{
	ConfigOpts, CreateOpts, create_wallet, open_wallet, read_mnemonic, AUTH_TOKEN_FILE,
};
use tokio_util::sync::CancellationToken;


/// The full version string we show in our binary.
/// (BARK_VERSION and GIT_HASH are set in build.rs)
const FULL_VERSION: &str = concat!(env!("BARK_VERSION"), " (", env!("GIT_HASH"), ")");

/// Wire-level client identity sent in `x-user-agent` on every RPC.
const USER_AGENT: &str = concat!("barkd/", env!("BARK_VERSION"));

/// The NWC manager, shared between startup and the wallet lifecycle callbacks.
///
/// `None` means there is no wallet to serve.
#[cfg(feature = "barkd-nwc")]
type SharedNwcManager = Arc<parking_lot::RwLock<Option<Arc<bark::nwc::NwcManager>>>>;


fn default_datadir() -> String {
	home::home_dir().or_else(|| {
		std::env::current_dir().ok()
	}).unwrap_or_else(|| {
		"./".into()
	}).join(".bark").display().to_string()
}

/// The datadir environment variable shared with `bark` and `bark-cli`.
const DATADIR_ENV: &str = "BARK_DATADIR";

/// Older name of [DATADIR_ENV], still read when [DATADIR_ENV] is not set.
const DEPRECATED_DATADIR_ENV: &str = "BARKD_DATADIR";

/// Where the datadir came from.
#[derive(Debug, PartialEq, Eq)]
enum DatadirSource {
	Flag,
	Env,
	DeprecatedEnv,
	Default,
}

/// Pick the datadir from, in order: `--datadir`, `BARK_DATADIR`,
/// `BARKD_DATADIR` and the default.
///
/// Fails when `BARK_DATADIR` and `BARKD_DATADIR` name different
/// directories and no `--datadir` is given.
fn resolve_datadir(
	flag: Option<String>,
	env: Option<String>,
	deprecated_env: Option<String>,
) -> anyhow::Result<(String, DatadirSource)> {
	if let Some(datadir) = flag {
		return Ok((datadir, DatadirSource::Flag));
	}

	match (env, deprecated_env) {
		(Some(datadir), Some(deprecated)) if datadir != deprecated => bail!(
			"{} ({}) and the deprecated {} ({}) name different datadirs, \
			set both to the same directory or pass --datadir",
			DATADIR_ENV, datadir, DEPRECATED_DATADIR_ENV, deprecated,
		),
		(Some(datadir), _) => Ok((datadir, DatadirSource::Env)),
		(None, Some(deprecated)) => Ok((deprecated, DatadirSource::DeprecatedEnv)),
		(None, None) => Ok((default_datadir(), DatadirSource::Default)),
	}
}

/// Read an environment variable, treating an empty value as unset.
fn non_empty_env(name: &str) -> Option<String> {
	std::env::var(name).ok().filter(|v| !v.is_empty())
}

#[cfg(any(feature = "barkd-web-ui", test))]
fn ui_default_chain_source() -> String {
	let mut config = ConfigOpts::default();
	config.fill_network_defaults(bark::BarkNetwork::Mainnet);
	config.esplora.expect("no esplora in mainnet default")
}

#[cfg(any(feature = "barkd-web-ui", test))]
fn ui_default_ark_server() -> String {
	let mut config = ConfigOpts::default();
	config.fill_network_defaults(bark::BarkNetwork::Mainnet);
	config.ark.expect("no ark server in mainnet default")
}

#[derive(Parser)]
#[command(name = "barkd", about = "Bark daemon", version = FULL_VERSION)]
struct Cli {
	/// Enable verbose logging
	#[arg(
		long,
		short = 'v',
		env = "BARK_VERBOSE",
		global = true,
		value_parser = BoolishValueParser::new(),
	)]
	verbose: bool,
	/// Disable all terminal logging
	#[arg(
		long,
		short = 'q',
		env = "BARK_QUIET",
		global = true,
		value_parser = BoolishValueParser::new(),
	)]
	quiet: bool,

	/// Write the debug log to this file instead of the default
	/// `<datadir>/debug.log`
	#[arg(long, env = "BARK_LOGFILE", global = true, conflicts_with = "no_logfile")]
	logfile: Option<PathBuf>,
	/// Disable the debug log file entirely
	#[arg(
		long,
		env = "BARK_NO_LOGFILE",
		global = true,
		conflicts_with = "logfile",
		value_parser = BoolishValueParser::new(),
	)]
	no_logfile: bool,

	/// The datadir of the bark wallet
	///
	/// Defaults to `BARK_DATADIR`, then to the deprecated `BARKD_DATADIR`,
	/// then to `~/.bark`.
	#[arg(long, global = true)]
	datadir: Option<String>,

	#[command(subcommand)]
	command: Option<Command>,

	/// The port to listen on
	#[arg(long, env = "BARKD_BIND_PORT")]
	port: Option<u16>,
	/// The host to listen on. Defaults to loopback; any other value may expose
	/// the API to other machines on your network or the public internet.
	#[arg(long, env = "BARKD_BIND_HOST")]
	host: Option<String>,

	/// Comma-separated list of allowed CORS origins (e.g. "http://localhost:3001,https://myapp.example.com").
	/// Defaults to denying all cross-origin requests; any value may expose the
	/// API to browser clients on other origins.
	#[arg(long, env = "BARKD_ALLOWED_ORIGINS", value_delimiter = ',')]
	allowed_origins: Vec<String>,

	/// Expose `GET /api/v1/wallet/mnemonic`, which returns the wallet's BIP-39
	/// mnemonic phrase. Disabled by default; while disabled the endpoint
	/// responds with 404. Pass `--expose-mnemonic` (or set
	/// `BARKD_EXPOSE_MNEMONIC=true`) to enable it.
	#[arg(
		long,
		env = "BARKD_EXPOSE_MNEMONIC",
		default_value_t = false,
		value_parser = BoolishValueParser::new(),
	)]
	expose_mnemonic: bool,

	/// Disables all authentication.
	///
	/// Anyone who can access the HTTP port can create invoices, spend all coins
	/// and might retrieve the mnemonic.
	///
	/// This option is mainly useful for testing and development.
	///
	/// Deliberately has no environment variable. We don't want auth to be
	/// disabled by an inherited environment.
	#[arg(long)]
	no_auth: bool,

	/// Disables all authentication and permits a non-loopback bind.
	///
	/// Implies --no-auth, so it is passed on its own. Anything that can route
	/// to the bind address gets full wallet access, so only use this when
	/// something else restricts who can reach the port.
	#[arg(long)]
	dangerously_allow_remote_no_auth: bool,

	/// Don't serve the embedded bark-web wallet UI.
	#[cfg(feature = "barkd-web-ui")]
	#[arg(long, env = "BARKD_NO_UI", value_parser = BoolishValueParser::new())]
	no_ui: bool,

	/// Ark server URL the UI's create-wallet flow uses while no wallet is
	/// loaded
	#[cfg(feature = "barkd-web-ui")]
	#[arg(long, env = "BARKD_UI_DEFAULT_ARK_SERVER", default_value_t = ui_default_ark_server())]
	ui_default_ark_server: String,

	/// Chain source (esplora) URL the UI's create-wallet flow uses while no
	/// wallet is loaded
	#[cfg(feature = "barkd-web-ui")]
	#[arg(long, env = "BARKD_UI_DEFAULT_CHAIN_SOURCE", default_value_t = ui_default_chain_source())]
	ui_default_chain_source: String,

	/// Network the UI's create-wallet flow uses while no wallet is loaded
	#[cfg(feature = "barkd-web-ui")]
	#[arg(long, env = "BARKD_UI_DEFAULT_NETWORK", default_value = "mainnet")]
	ui_default_network: String,
}

#[derive(Subcommand)]
enum Command {
	/// Manage auth secrets
	Secret {
		#[command(subcommand)]
		action: SecretCommand,
	},
}

fn parse_hex_secret(s: &str) -> Result<[u8; 32], String> {
	<[u8; 32]>::from_hex(s)
		.map_err(|_| "must be exactly 64 hex characters (32 bytes)".to_string())
}

#[derive(Subcommand)]
enum SecretCommand {
	/// Print the current bearer token.
	Show,
	/// Regenerate the default auth secret and print the bearer token.
	/// If --secret is provided, use that instead of generating a random one.
	Refresh {
		/// Optional 32-byte hex secret to use instead of a random one
		#[arg(long, value_parser = parse_hex_secret)]
		secret: Option<[u8; 32]>,
	},
}

impl Cli {
	fn to_config(&self) -> anyhow::Result<Config> {
		let mut cfg = Config::default();
		if let Some(port) = &self.port {
			if *port == 0 {
				bail!("--port 0 is not supported; barkd listens on a fixed \
					port (default {})", cfg.port);
			}
			cfg.port = *port;
		}
		if let Some(host) = &self.host {
			cfg.host = host.parse()
				.with_context(|| format!("invalid bind host: {host}"))?;
		}
		// Validate that each origin is a well-formed origin (scheme://host[:port]).
		for origin in &self.allowed_origins {
			origin.parse::<HeaderValue>()
				.with_context(|| format!("invalid CORS origin: {origin}"))?;
			let valid = (origin.starts_with("http://") || origin.starts_with("https://"))
				&& !origin.ends_with('/')
				&& origin.matches("://").count() == 1;
			if !valid {
				bail!(
					"invalid CORS origin: {origin} \
					(expected format: http://host[:port] or https://host[:port])"
				);
			}
		}
		cfg.allowed_origins = self.allowed_origins.clone();
		Ok(cfg)
	}

	/// Either flag disables auth; only the dangerous one also permits a
	/// non-loopback bind.
	fn auth_disabled(&self) -> bool {
		self.no_auth || self.dangerously_allow_remote_no_auth
	}
}

/// Refuse to run without auth on a bind address other hosts can reach, unless
/// the operator asked for exactly that with the dangerous flag.
fn check_remote_no_auth(host: IpAddr, allow_remote: bool) -> anyhow::Result<()> {
	if host.is_loopback() || allow_remote {
		return Ok(());
	}

	bail!(
		"refusing to start: --no-auth with bind host {host} would give full wallet access \
		to every client that can reach the port. Bind a loopback address, or use \
		--dangerously-allow-remote-no-auth instead if reachability is restricted by other \
		means (and terminate TLS in front of barkd)",
	);
}

/// Runs a thread that will watch for SIGTERM and ctrl-c signals and
/// returns when a signal is received
async fn run_shutdown_signal_listener(shutdown: CancellationToken) {
	async fn signal_recv() {
		#[cfg(unix)]
		{
			let mut sigterm = tokio::signal::unix::signal(
				tokio::signal::unix::SignalKind::terminate()
			).expect("Failed to listen for SIGTERM");

			sigterm.recv().await;
			info!("SIGTERM received! Sending shutdown signal...");
			return;
		}

		#[cfg(windows)]
		{
			let mut ctrl_break = tokio::signal::windows::ctrl_break()
				.expect("Failed to listen for CTRL+BREAK");

			ctrl_break.recv().await;
			info!("CTRL+BREAK received! Sending shutdown signal...");
			return
		}

		#[cfg(not(any(unix, windows)))]
		{
			log::warn!("Unknown platform, not listening for shutdown signals");
			std::future::pending().await
		}
	}

	tokio::select! {
		_ = signal_recv() => {},
		r = tokio::signal::ctrl_c() => match r {
			Ok(()) => info!("Ctrl+C received! Sending shutdown signal..."),
			Err(e) => panic!("failed to listen to ctrl-c signal: {e}"),
		},
	}

	shutdown.cancel();
}

/// Load the auth token from the datadir. Returns `None` if the file
/// doesn't exist.
fn load_auth_token(datadir: &PathBuf) -> anyhow::Result<Option<AuthToken>> {
	let path = datadir.join(AUTH_TOKEN_FILE);
	if !path.exists() {
		return Ok(None);
	}

	let str = std::fs::read_to_string(&path)
		.with_context(|| format!("failed to read {}", path.display()))?;
	Ok(Some(AuthToken::decode(&str)?))
}

/// Write the auth token to the datadir.
fn store_auth_token(datadir: &PathBuf, token: &AuthToken) -> anyhow::Result<()> {
	let path = datadir.join(AUTH_TOKEN_FILE);
	// This also handles `secret refresh`, which overwrites an existing token.
	fs_perms::write_atomic_owner_only(&path, token.encode().as_bytes())
}

/// Generate a random auth token and persist it to the datadir.
fn generate_store_auth_token(datadir: &PathBuf) -> anyhow::Result<AuthToken> {
	let mut secret = [0u8; 32];
	rand::thread_rng().fill_bytes(&mut secret);
	let token = AuthToken::new(secret);
	store_auth_token(datadir, &token)?;
	Ok(token)
}

fn wallet_create_request_to_create_opts(req: CreateWalletRequest) -> anyhow::Result<CreateOpts> {
	let mnemonic = if let Some(mnemonic) = req.mnemonic {
		Some(bip39::Mnemonic::from_str(&mnemonic).badarg("Invalid mnemonic")?)
	} else {
		None
	};

	let mut config = ConfigOpts {
		ark: req.ark_server,
		esplora: None,
		bitcoind: None,
		bitcoind_cookie: None,
		bitcoind_user: None,
		bitcoind_pass: None,
		socks5_proxy: None,
		gap_limit: req.gap_limit,
	};

	if let Some(chain_source) = req.chain_source {
		match chain_source {
			ChainSourceConfig::Esplora { url } => {
				config.esplora = Some(url);
			},
			ChainSourceConfig::Bitcoind { bitcoind, bitcoind_auth } => {
				config.bitcoind = Some(bitcoind);
				match bitcoind_auth {
					BitcoindAuth::Cookie { cookie } => {
						config.bitcoind_cookie = Some(cookie);
					},
					BitcoindAuth::UserPass { user, pass } => {
						config.bitcoind_user = Some(user);
						config.bitcoind_pass = Some(pass);
					},
				}
			},
		}
	}

	Ok(CreateOpts {
		force: req.force,
		use_filestore: false,
		mainnet: req.network == BarkNetwork::Mainnet,
		regtest: req.network == BarkNetwork::Regtest,
		signet: req.network == BarkNetwork::Signet,
		mutinynet: req.network == BarkNetwork::Mutinynet,
		mnemonic: mnemonic,
		birthday_height: req.birthday_height.map(Into::into),
		config: config,
	})
}

/// Pick the rustls crypto provider for this process.
///
/// Every TLS connection barkd makes, to the Ark server, to esplora and to NWC
/// relays, goes through rustls' process-level default provider. rustls only
/// infers one when exactly one provider feature is enabled, and feature
/// unification can enable both: bark's own graph uses ring, while a dependency
/// can pull in aws-lc-rs. rustls then panics on the first handshake rather
/// than at startup.
///
/// Installing ring before anything connects makes the choice the same however
/// barkd was built.
#[cfg(any(feature = "tls-native-roots", feature = "tls-webpki-roots", feature = "barkd-nwc"))]
fn install_crypto_provider() {
	// An error means something already installed a provider, which is just as
	// good as installing one here.
	let _ = rustls::crypto::ring::default_provider().install_default();
}

#[tokio::main]
async fn main() -> anyhow::Result<()>{
	#[cfg(any(feature = "tls-native-roots", feature = "tls-webpki-roots", feature = "barkd-nwc"))]
	install_crypto_provider();

	let cli = Cli::parse();

	let (datadir_str, datadir_source) = resolve_datadir(
		cli.datadir.clone(),
		non_empty_env(DATADIR_ENV),
		non_empty_env(DEPRECATED_DATADIR_ENV),
	)?;
	let datadir = PathBuf::from_str(&datadir_str).unwrap();

	let datadir_existed = datadir.exists();
	std::fs::create_dir_all(&datadir)
		.with_context(|| format!("failed to create datadir {}", datadir.display()))?;
	if !datadir_existed {
		fs_perms::harden(&datadir, 0o700)?;
	}

	init_logging(cli.verbose, cli.quiet, &datadir, cli.logfile.clone(), cli.no_logfile);

	if datadir_existed {
		fs_perms::warn_if_loose(&datadir, 0o700);
	}

	if datadir_source == DatadirSource::DeprecatedEnv {
		warn!("{} is deprecated and will be removed in a future release, use {} instead",
			DEPRECATED_DATADIR_ENV, DATADIR_ENV,
		);
	}

	// Handle subcommands that don't start the daemon.
	if let Some(command) = &cli.command {
		if cli.port.is_some() || cli.host.is_some() {
			warn!("--port and --host are only used when running the daemon, ignoring");
		}

		match command {
			Command::Secret { action: SecretCommand::Show } => {
				let token = load_auth_token(&datadir)?
					.context("no auth token found - run `barkd secret refresh` to generate one")?;
				println!("{}", token.encode());
				return Ok(());
			},
			Command::Secret { action: SecretCommand::Refresh { secret: user_secret } } => {
				let token = if let Some(bytes) = user_secret {
					let token = AuthToken::new(*bytes);
					store_auth_token(&datadir, &token)?;
					token
				} else {
					generate_store_auth_token(&datadir)?
				};
				info!("Restart barkd for the new token to take effect.");
				println!("{}", token.encode());
				return Ok(());
			},
		}
	}

	let config = cli.to_config()?;

	let shutdown = CancellationToken::new();

	info!("Starting barkd version {} with datadir {}", FULL_VERSION, datadir.display());

	if env!("BARK_VERSION").contains(VERSION_DEV_MARKER) {
		warn!("You're running a custom build of barkd, which might cause unexpected issues. \
			Consider building at one of the tagged versions or using the release builds.");
	}

	let _barkd_lock = connection::acquire_barkd_lock(&datadir)?;

	// Server can bind to 0.0.0.0 (unspecified)
	// If that happens client must connect to 127.0.0.1
	let mut connect_addr = config.socket_addr();
	if connect_addr.ip().is_unspecified() {
		connect_addr.set_ip(match connect_addr.ip() {
			IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::LOCALHOST),
			IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::LOCALHOST),
		});
	}
	connection::store_barkd_url(&datadir, &format!("http://{}", connect_addr))?;

	let auth_token = if cli.auth_disabled() {
		check_remote_no_auth(config.host, cli.dangerously_allow_remote_no_auth)?;
		if cli.allowed_origins.is_empty() {
			warn!("Auth is disabled and no CORS origins are configured - \
				any client that can reach this port has full API access.");
		}
		None
	} else {
		let token = match load_auth_token(&datadir)? {
			Some(token) => token,
			None => {
				let token = generate_store_auth_token(&datadir)?;
				info!("No auth token found - generated a new one. Use `barkd secret show` to view it.");
				token
			},
		};
		Some(token)
	};

	// NWC is registered before the daemon starts, because the daemon is what
	// brings the relay connections up.
	#[cfg(feature = "barkd-nwc")]
	let nwc_manager: SharedNwcManager = Arc::new(parking_lot::RwLock::new(None));

	let wallet = open_wallet(&datadir, USER_AGENT).await?;

	let wallet_opt = if let Some(wallet) = wallet {
		#[cfg(feature = "barkd-nwc")]
		{
			*nwc_manager.write() = Some(nwc::register(&wallet, &datadir)?);
		}

		wallet.start_daemon()?;
		info!("Wallet loaded and daemon started");
		Some(wallet)
	} else {
		warn!("No wallet found. Starting rest server without daemon");
		None
	};

	let on_wallet_create: Box<OnWalletCreate> = Box::new({
		let datadir = datadir.clone();
		#[cfg(feature = "barkd-nwc")]
		let nwc_manager = Arc::clone(&nwc_manager);

		move |req: CreateWalletRequest| {
			let datadir = datadir.clone();
			#[cfg(feature = "barkd-nwc")]
			let nwc_manager = Arc::clone(&nwc_manager);

			Box::pin(async move {
				let create_opts = wallet_create_request_to_create_opts(req)?;
				create_wallet(&datadir, USER_AGENT, create_opts).await?;
				let wallet = open_wallet(&datadir, USER_AGENT).await?
					.expect("Wallet should exist");

				// Warm up `wallet.server` before spawning the daemon so
				// that subsequent REST requests don't race with the daemon's
				// first connection check.
				if let Err(e) = wallet.reconnect_server().await {
					warn!("Ark server handshake failed on wallet creation: {:#}", e);
				}

				// A wallet created at runtime gets NWC too, otherwise the
				// feature would only ever work for wallets that predate startup.
				// Registered before the daemon starts, which is what connects.
				#[cfg(feature = "barkd-nwc")]
				{
					*nwc_manager.write() = Some(nwc::register(&wallet, &datadir)?);
				}

				wallet.start_daemon()?;

				Ok::<_, anyhow::Error>(wallet)
			})
		}
	});

	let on_wallet_delete: Box<OnWalletDelete> = Box::new({
		let datadir = datadir.clone();
		#[cfg(feature = "barkd-nwc")]
		let nwc_manager = Arc::clone(&nwc_manager);
		move || {
			let datadir = datadir.clone();
			#[cfg(feature = "barkd-nwc")]
			let nwc_manager = Arc::clone(&nwc_manager);

			// NB: No need to stop the daemon here, it will be stopped when the wallet is removed from the server state

			Box::pin(async move {
				// The NWC services are not part of the server state, so they
				// have to be stopped explicitly. Leaving them running would
				// keep answering apps from a wallet that no longer exists.
				#[cfg(feature = "barkd-nwc")]
				if let Some(manager) = nwc_manager.write().take() {
					manager.stop_all();
				}

				// The wipe removes nwc.json along with the wallet, so
				// connections do not outlive the wallet they spend from.
				connection::wipe_datadir_except_barkd_files(&datadir)?;
				Ok(())
			})
		}
	});

	let on_get_mnemonic: Option<Box<OnGetMnemonic>> = if cli.expose_mnemonic {
		let datadir = datadir.clone();
		Some(Box::new(move || {
			let datadir = datadir.clone();
			Box::pin(async move { read_mnemonic(&datadir).await })
		}))
	} else {
		None
	};

	let inner_wallet = wallet_opt.as_ref().map(|w| w.clone());
	let builder = ServerState::builder()
		.wallet(wallet_opt)
		.auth_token(auth_token)
		.on_wallet_create(on_wallet_create)
		.on_wallet_delete(on_wallet_delete)
		.on_get_mnemonic(on_get_mnemonic);

	#[cfg(feature = "barkd-nwc")]
	let builder = builder.nwc(Arc::new(
		nwc::NwcApiImpl::new(Arc::clone(&nwc_manager)),
	) as Arc<dyn bark_rest::NwcApi>);

	// Serve the embedded bark-web SPA from the same origin as the REST API.
	#[cfg(feature = "barkd-web-ui")]
	let builder = builder.web(if cli.no_ui {
		None
	} else {
		Some(bark_rest::web::WebConfig {
			ark_server: cli.ui_default_ark_server.clone(),
			chain_source: cli.ui_default_chain_source.clone(),
			network: cli.ui_default_network.clone(),
			wallet_data_path: datadir_str.clone(),
			datadir: datadir.clone(),
		})
	});

	let state = builder.build(shutdown.clone());
	let server = RestServer::start(&config, Arc::new(state), shutdown.clone()).await?;

	run_shutdown_signal_listener(shutdown.clone()).await;

	#[cfg(feature = "barkd-nwc")]
	if let Some(manager) = nwc_manager.write().take() {
		manager.stop_all();
	}

	if let Some(wallet) = inner_wallet {
		wallet.stop_daemon();
	}

	if let Err(e) = server.stop_wait().await {
		warn!("Error while stopping REST server: {:#}", e);
	}

	Ok(())
}

#[cfg(test)]
mod test {
	use super::*;

	#[test]
	fn defaults_dont_panic() {
		// assert that mainnet_default_chain_source does not panic
		let _ = ui_default_chain_source();
		// assert that mainnet_default_ark_server does not panic
		let _ = ui_default_ark_server();
	}

	/// `--expose-mnemonic` is a bare presence flag: absent means the mnemonic
	/// endpoint is disabled, present means enabled. This guards both the
	/// disabled-by-default behavior and the flag form; the env-var value form
	/// (`BARKD_EXPOSE_MNEMONIC=true`) is covered by the barkd integration tests.
	#[test]
	fn expose_mnemonic_flag_parsing() {
		let cli = Cli::try_parse_from(["barkd"])
			.expect("bare invocation should parse");
		assert!(!cli.expose_mnemonic, "mnemonic exposure must be off by default");

		let cli = Cli::try_parse_from(["barkd", "--expose-mnemonic"])
			.expect("--expose-mnemonic should parse");
		assert!(cli.expose_mnemonic, "--expose-mnemonic must enable exposure");
	}

	/// Nothing reports the actually bound address, so an OS-assigned port
	/// would leave the daemon unreachable by convention.
	#[test]
	fn to_config_rejects_port_zero() {
		let cli = Cli::try_parse_from(["barkd", "--port", "0"])
			.expect("--port 0 should parse");
		let err = cli.to_config().unwrap_err();
		assert!(
			err.to_string().contains("--port 0 is not supported"),
			"unexpected error: {}", err,
		);

		let cli = Cli::try_parse_from(["barkd", "--port", "3001"])
			.expect("--port 3001 should parse");
		assert_eq!(cli.to_config().unwrap().port, 3001);
	}

	/// Both flags are bare presence flags with no env-var form; that auth can't
	/// be disabled through the environment is covered by the barkd integration
	/// tests.
	#[test]
	fn no_auth_flag_parsing() {
		let cli = Cli::try_parse_from(["barkd"])
			.expect("bare invocation should parse");
		assert!(!cli.auth_disabled(), "auth must be required by default");
		assert!(!cli.dangerously_allow_remote_no_auth, "remote must be off by default");

		let cli = Cli::try_parse_from(["barkd", "--no-auth"])
			.expect("--no-auth should parse");
		assert!(cli.auth_disabled(), "--no-auth must disable auth");
		assert!(!cli.dangerously_allow_remote_no_auth, "--no-auth must not permit remote binds");

		// The dangerous flag stands on its own: it disables auth too.
		let cli = Cli::try_parse_from(["barkd", "--dangerously-allow-remote-no-auth"])
			.expect("--dangerously-allow-remote-no-auth should parse");
		assert!(cli.auth_disabled(), "the dangerous flag must disable auth on its own");
		assert!(cli.dangerously_allow_remote_no_auth, "the dangerous flag must permit remote binds");
	}

	#[test]
	fn datadir_resolution_order() {
		let s = |v: &str| Some(v.to_owned());

		let (dir, source) = resolve_datadir(s("/flag"), s("/env"), s("/old")).unwrap();
		assert_eq!((dir.as_str(), source), ("/flag", DatadirSource::Flag));

		let (dir, source) = resolve_datadir(None, s("/env"), None).unwrap();
		assert_eq!((dir.as_str(), source), ("/env", DatadirSource::Env));

		let (dir, source) = resolve_datadir(None, s("/same"), s("/same")).unwrap();
		assert_eq!((dir.as_str(), source), ("/same", DatadirSource::Env));

		let (dir, source) = resolve_datadir(None, None, s("/old")).unwrap();
		assert_eq!((dir.as_str(), source), ("/old", DatadirSource::DeprecatedEnv));

		let (dir, source) = resolve_datadir(None, None, None).unwrap();
		assert_eq!((dir, source), (default_datadir(), DatadirSource::Default));

		let err = resolve_datadir(None, s("/env"), s("/old")).unwrap_err();
		assert!(err.to_string().contains("name different datadirs"), "unexpected error: {}", err);
	}

	#[test]
	fn remote_no_auth_needs_dangerous_flag() {
		let addr = |s: &str| s.parse::<IpAddr>().unwrap();

		check_remote_no_auth(addr("127.0.0.1"), false).expect("IPv4 loopback");
		check_remote_no_auth(addr("::1"), false).expect("IPv6 loopback");

		for host in ["0.0.0.0", "192.168.1.10", "::"] {
			check_remote_no_auth(addr(host), false)
				.expect_err(&format!("{host} is reachable from other hosts"));
			check_remote_no_auth(addr(host), true)
				.unwrap_or_else(|e| panic!("{host} should be allowed by the flag: {e:#}"));
		}
	}
}
