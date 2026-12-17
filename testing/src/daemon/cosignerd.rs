//! cosignerd and registryd, run from their binaries.

use std::env;
use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::Context;
use bitcoin::hex::DisplayHex;
use bitcoin::secp256k1::PublicKey;
use log::trace;
use serde::Serialize;
use tokio::fs;
use tokio::process::Command;

use ark::musig;
use snot_cosignerd_client::apis::{configuration, identity_api, session_api};
use snot_protocol::protocol::SessionStatus;
use snot_protocol::secp;
use snot_registry_client::apis::{self, default_api};
use snot_registry_client::models::RegisterRequest;

use crate::constants::env::{COSIGNERD_EXEC, REGISTRYD_EXEC};
use crate::daemon::{Daemon, DaemonHelper};
use crate::ports::pick_port;
use crate::util::{poll_interval, resolve_path};

fn exec(env_name: &str, binary: &str) -> PathBuf {
	if let Ok(e) = env::var(env_name) {
		resolve_path(e).unwrap_or_else(|_| panic!("failed to resolve {}", env_name))
	} else if let Ok(e) = which::which(binary) {
		e
	} else {
		panic!("{} env not set", env_name)
	}
}

fn local_address() -> SocketAddr {
	SocketAddr::from(([127, 0, 0, 1], pick_port()))
}

/// A libpq connection string, which unlike a URL takes a database name with slashes.
pub fn database_url(cfg: &server::config::Postgres) -> String {
	let mut ret = format!("host={} port={} dbname='{}'", cfg.host, cfg.port, cfg.name);
	if let Some(ref user) = cfg.user {
		ret.push_str(&format!(" user={}", user));
	}
	if let Some(ref password) = cfg.password {
		ret.push_str(&format!(" password={}", password.leak_ref()));
	}
	ret
}

/// The cosignerd config keys the tests set. The daemon defaults the others.
#[derive(Debug, Clone, Serialize)]
pub struct CosignerdConfig {
	pub data_dir: PathBuf,
	pub listen: SocketAddr,
	pub domain: String,
	pub max_nonces: usize,
	pub max_cosign_body_bytes: usize,
	pub coordinators: Vec<secp::PublicKey>,
}

/// The registryd config keys the tests set. The daemon defaults the others.
#[derive(Debug, Clone, Serialize)]
pub struct RegistrydConfig {
	pub listen: SocketAddr,
	pub database_url: String,
	pub allow_insecure: bool,
}

pub type Cosignerd = Daemon<CosignerdHelper>;

pub struct CosignerdHelper {
	name: String,
	identity_key: [u8; 32],
	/// The domain the cosigner signs for, if not its own address.
	domain: Option<String>,
	cfg: parking_lot::Mutex<CosignerdConfig>,
}

impl Cosignerd {
	/// Every start sets the config's `listen` and, without a `domain` given
	/// here, its `domain` to that address.
	pub fn new(
		name: impl AsRef<str>,
		identity_key: [u8; 32],
		domain: Option<String>,
		cfg: CosignerdConfig,
	) -> Self {
		Daemon::wrap(CosignerdHelper {
			name: name.as_ref().to_owned(),
			identity_key,
			domain,
			cfg: parking_lot::Mutex::new(cfg),
		})
	}

	pub fn pubkey(&self) -> PublicKey {
		let key = secp::Keypair::from_secret_bytes(self.inner.identity_key).unwrap();
		musig::pubkey_from(key.public_key())
	}

	/// Where the registry lists the cosigner: at its own address, or at that
	/// of the proxy in front of it.
	pub fn domain(&self) -> String {
		self.inner.cfg.lock().domain.clone()
	}

	/// The cosigner's own address, also with a proxy in front of it.
	pub fn url(&self) -> String {
		self.inner.url()
	}

	pub async fn session_status(&self, session_pubkey: PublicKey) -> SessionStatus {
		let pk = musig::pubkey_to(session_pubkey).to_string();
		session_api::status(&self.inner.client(), &pk).await.unwrap_or_else(|e| {
			panic!("no status of session {} at {}: {}", session_pubkey, self.name(), e)
		})
	}

	/// Whether the cosigner still holds the session. One its coordinator ended
	/// is gone.
	pub async fn has_session(&self, session_pubkey: PublicKey) -> bool {
		let pk = musig::pubkey_to(session_pubkey).to_string();
		match session_api::status(&self.inner.client(), &pk).await {
			Ok(_) => true,
			Err(snot_cosignerd_client::apis::Error::ResponseError(r))
				if r.status.as_u16() == 404 => false,
			Err(e) => panic!("no status of session {} at {}: {}", session_pubkey, self.name(), e),
		}
	}
}

impl CosignerdHelper {
	fn url(&self) -> String {
		format!("http://{}", self.cfg.lock().listen)
	}

	fn client(&self) -> configuration::Configuration {
		configuration::Configuration {
			base_path: self.url(),
			..Default::default()
		}
	}

	fn config_file(&self) -> PathBuf {
		self.datadir().join("cosignerd.toml")
	}
}

#[async_trait]
impl DaemonHelper for CosignerdHelper {
	fn name(&self) -> &str {
		&self.name
	}

	fn datadir(&self) -> PathBuf {
		self.cfg.lock().data_dir.clone()
	}

	async fn make_reservations(&self) -> anyhow::Result<()> {
		let listen = local_address();
		let mut cfg = self.cfg.lock();
		cfg.listen = listen;
		cfg.domain = self.domain.clone().unwrap_or_else(|| listen.to_string());
		Ok(())
	}

	async fn prepare(&self) -> anyhow::Result<()> {
		fs::create_dir_all(self.datadir()).await?;
		let key_file = self.datadir().join("identity.key");
		fs::write(&key_file, self.identity_key.as_hex().to_string()).await
			.context("failed to write the identity key")?;
		// cosignerd refuses a key file others can read.
		#[cfg(unix)]
		{
			use std::fs::Permissions;
			use std::os::unix::fs::PermissionsExt;

			fs::set_permissions(&key_file, Permissions::from_mode(0o600)).await?;
		}
		Ok(())
	}

	async fn get_command(&self) -> anyhow::Result<Command> {
		let config = toml::to_string(&*self.cfg.lock())?;
		fs::write(self.config_file(), config).await.context("failed to write the config")?;

		let mut cmd = Command::new(exec(COSIGNERD_EXEC, "cosignerd"));
		// The daemon reads every COSIGNERD_* variable as config.
		cmd.env_remove(COSIGNERD_EXEC);
		cmd.arg("-C").arg(self.config_file());
		trace!("cosignerd command: {:?}", cmd);
		Ok(cmd)
	}

	async fn wait_for_init(&self) -> anyhow::Result<()> {
		while identity_api::info(&self.client()).await.is_err() {
			tokio::time::sleep(poll_interval()).await;
		}
		Ok(())
	}
}

pub type Registryd = Daemon<RegistrydHelper>;

pub struct RegistrydHelper {
	name: String,
	datadir: PathBuf,
	cfg: parking_lot::Mutex<RegistrydConfig>,
}

impl Registryd {
	/// Every start sets the config's `listen`.
	pub fn new(
		name: impl AsRef<str>,
		datadir: PathBuf,
		cfg: RegistrydConfig,
	) -> Self {
		Daemon::wrap(RegistrydHelper {
			name: name.as_ref().to_owned(),
			datadir,
			cfg: parking_lot::Mutex::new(cfg),
		})
	}

	pub fn url(&self) -> String {
		self.inner.url()
	}

	/// Registers the cosigner, which the registry accepts only once it has
	/// checked the cosigner's well-known file and identity.
	pub async fn register(&self, cosigner: &Cosignerd) {
		let req = RegisterRequest {
			pubkey: musig::pubkey_to(cosigner.pubkey()),
			domain: cosigner.domain(),
		};
		match default_api::register_cosigner(&self.inner.client(), req).await {
			Ok(_) => {},
			Err(apis::Error::ResponseError(r)) => {
				panic!("registering {} failed: {} {}", cosigner.name(), r.status, r.content);
			},
			Err(e) => panic!("registering {} failed: {}", cosigner.name(), e),
		}
	}
}

impl RegistrydHelper {
	fn url(&self) -> String {
		format!("http://{}", self.cfg.lock().listen)
	}

	fn client(&self) -> apis::configuration::Configuration {
		apis::configuration::Configuration {
			base_path: self.url(),
			..Default::default()
		}
	}
}

#[async_trait]
impl DaemonHelper for RegistrydHelper {
	fn name(&self) -> &str {
		&self.name
	}

	fn datadir(&self) -> PathBuf {
		self.datadir.clone()
	}

	async fn make_reservations(&self) -> anyhow::Result<()> {
		self.cfg.lock().listen = local_address();
		Ok(())
	}

	async fn prepare(&self) -> anyhow::Result<()> {
		fs::create_dir_all(&self.datadir).await?;
		Ok(())
	}

	async fn get_command(&self) -> anyhow::Result<Command> {
		let config = toml::to_string(&*self.cfg.lock())?;
		let config_file = self.datadir.join("registryd.toml");
		fs::write(&config_file, config).await.context("failed to write the config")?;

		let mut cmd = Command::new(exec(REGISTRYD_EXEC, "registryd"));
		// The daemon reads every REGISTRYD_* variable as config.
		cmd.env_remove(REGISTRYD_EXEC);
		cmd.arg("-C").arg(config_file);
		trace!("registryd command: {:?}", cmd);
		Ok(cmd)
	}

	async fn wait_for_init(&self) -> anyhow::Result<()> {
		while default_api::list_cosigners(&self.client(), None, None, None, None).await.is_err() {
			tokio::time::sleep(poll_interval()).await;
		}
		Ok(())
	}
}
