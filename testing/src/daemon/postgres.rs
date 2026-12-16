use std::env;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::{Duration, Instant};

use log::{debug, error, trace};
use tokio::fs;
use tokio::io::AsyncWriteExt;
use tokio::process::{Child, Command};
use tokio_postgres::{Client, Config, NoTls};

use server::config;
use server::secret::Secret;

use crate::constants::env::POSTGRES_BINS;
use crate::daemon::{Daemon, DaemonHelper};
use crate::daemon::bitcoind::snapshot::open_lock_file;
use crate::ports::pick_port;
use crate::util::{get_cargo_workspace, poll_interval, resolve_path};


const LOCK_DIR: &str = "/tmp/ark-testing-postgres-locks";

pub fn host_base_config() -> config::Postgres {
	config::Postgres {
		name: String::new(), // left empty to be filled
		host: env::var("TEST_POSTGRES_HOST").unwrap_or(String::from("localhost")),
		port: 5432,
		user: Some("postgres".into()),
		password: Some(Secret::new("postgres".into())),
		max_connections: 10,
		connection_timeout_secs: 10,
		idle_timeout_secs: 600,
	}
}


pub type Postgres = Daemon<PostgresHelper>;

impl Postgres {
	fn initdb() -> PathBuf {
		if let Ok(e) = std::env::var(&POSTGRES_BINS) {
			resolve_path(&PathBuf::from_str(&e).unwrap().join("initdb"))
				.expect("failed to resolve $POSTGRES_BINS/initdb")
		} else if let Ok(e) = which::which("initdb") {
			e
		} else {
			panic!("POSTGRES_BINS env not set")
		}
	}

	async fn initdb_version() -> anyhow::Result<String> {
		let output = Command::new(Postgres::initdb()).arg("--version").output().await?;
		ensure!(output.status.success(), "initdb --version failed: {:?}", output);
		Ok(String::from_utf8(output.stdout)?)
	}

	fn postgres() -> PathBuf {
		if let Ok(e) = std::env::var(&POSTGRES_BINS) {
			resolve_path(format!("{}/postgres", e)).expect("failed to resolve $POSTGRES_BINS/postgres")
		} else if let Ok(e) = which::which("postgres") {
			e.into()
		} else {
			panic!("POSTGRES_BINS env not set")
		}
	}

	pub fn new(name: impl AsRef<str>, datadir: PathBuf) -> Self {
		let inner = PostgresHelper::new(name, datadir);
		Daemon::wrap(inner)
	}

	pub fn helper(&self) -> &PostgresHelper {
		&self.inner
	}
}

pub struct PostgresHelper {
	pub name: String,
	pub datadir: PathBuf,
	port: parking_lot::Mutex<Option<u16>>,
}

impl PostgresHelper {
	pub fn new(name: impl AsRef<str>, datadir: PathBuf) -> PostgresHelper {
		PostgresHelper {
			name: name.as_ref().to_string(),
			datadir: datadir,
			port: parking_lot::Mutex::new(None),
		}
	}

	pub fn port(&self) -> u16 {
		self.port.lock().expect("port should be set")
	}

	pub fn into_config(&self, dbname: &str) -> config::Postgres {
		config::Postgres {
			name: dbname.to_owned(),
			host: String::from("localhost"),
			port: self.port(),
			user: None,
			password: None,
			max_connections: 10,
			connection_timeout_secs: 10,
			idle_timeout_secs: 600,
		}
	}

	pub async fn try_connect(&self, dbname: Option<&str>) -> anyhow::Result<Client> {
		let mut config = Config::new();

		if let Some(dbname) = dbname {
			// user can define a specific database to connect to for testing
			config.dbname(dbname);
		} else {
			// we use default database to connect and create testing ones
			config.dbname("postgres");
		}

		config.host("localhost");
		config.port(self.port());

		let (client, connection) = config.connect(NoTls).await?;
		tokio::spawn(async move {
			if let Err(e) = connection.await {
				panic!("postgres daemon connection error: {}", e);
			}
		});

		Ok(client)
	}

	pub async fn is_ready(&self) -> bool {
		self.try_connect(None).await.is_ok()
	}

	pub fn pgdata(&self) -> PathBuf {
		self.datadir.join("pg_data")
	}
}

#[async_trait]
impl DaemonHelper for PostgresHelper {
	fn name(&self) -> &str {
		&self.name
	}

	fn datadir(&self) -> PathBuf {
		self.datadir.clone()
	}

	async fn make_reservations(&self) -> anyhow::Result<()> {
		let db_port = pick_port();

		trace!("Reserved postgres port = {}", db_port);
		*self.port.lock() = Some(db_port);

		Ok(())
	}

	async fn prepare(&self) -> anyhow::Result<()> {
		fs::create_dir_all(LOCK_DIR).await.expect("failed to create postgres lock dir");

		if self.datadir.exists() {
			fs::remove_dir_all(&self.datadir).await.expect("failed to clear postgres datadir");
		}
		fs::create_dir_all(&self.datadir()).await.expect("failed to create postgres datadir");

		let template_dir = get_cargo_workspace().join("test/_postgres_template");
		ensure_template(&template_dir).await?;

		// Copy under a shared lock, so a concurrent rebuild cannot delete
		// the template during the copy.
		let lock_file = open_lock_file(&template_dir);
		lock_file.lock_shared().expect("failed to lock postgres template for copying");
		let status = Command::new("cp")
			.arg("-a")
			.arg(template_dir.join("pg_data"))
			.arg(self.pgdata())
			.status().await?;
		ensure!(status.success(), "failed to copy postgres template");

		Ok(())
	}

	async fn get_command(&self) -> anyhow::Result<Command> {
		let mut cmd = Command::new(Postgres::postgres());
		cmd.args([
			"-k", LOCK_DIR,
			"-D", &self.pgdata().display().to_string(),
			"-p", &self.port().to_string(),
			// The datadir is recreated on every start, so it never has to
			// survive a crash. Syncing it only costs disk writes.
			"-c", "fsync=off",
			"-c", "synchronous_commit=off",
			"-c", "full_page_writes=off",
		]);

		debug!("postgresql command: {:?}", cmd);

		return Ok(cmd)
	}

	async fn wait_for_init(&self) -> anyhow::Result<()> {
		loop {
			if self.is_ready().await {
				return Ok(());
			}
			tokio::time::sleep(poll_interval()).await;
		}
	}

	fn prepare_kill(&self, child: &mut Child) {
		// Postgres removes its shared memory segments only when it shuts
		// down by itself. SIGQUIT is the immediate shutdown: it does not
		// wait for clients and writes no checkpoint, so it also works
		// when the datadir is already removed.
		let Some(pid) = child.id() else { return };
		let pid = nix::unistd::Pid::from_raw(pid as i32);
		if nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGQUIT).is_err() {
			return;
		}

		let start = Instant::now();
		while start.elapsed() < Duration::from_secs(5) {
			if !matches!(child.try_wait(), Ok(None)) {
				break;
			}
			std::thread::sleep(Duration::from_millis(10));
		}
	}
}

/// Make sure `template_dir` holds a `pg_data` dir made by the current
/// initdb. Tests copy it, because initdb takes most of the time of a
/// postgres start.
///
/// The first test to see a missing or outdated template rebuilds it under
/// an exclusive lock. Other tests wait for the lock and then reuse it.
async fn ensure_template(template_dir: &Path) -> anyhow::Result<()> {
	let version = Postgres::initdb_version().await?;
	let version_file = template_dir.join("version");
	let is_valid = || std::fs::read_to_string(&version_file).is_ok_and(|v| v == version);

	if is_valid() {
		return Ok(());
	}

	let lock_file = open_lock_file(template_dir);
	lock_file.lock().expect("failed to lock postgres template");

	// Another test can build the template while this test waits for the lock.
	if is_valid() {
		return Ok(());
	}

	trace!("Creating postgres template in {}", template_dir.display());
	if template_dir.exists() {
		fs::remove_dir_all(template_dir).await.expect("failed to remove outdated postgres template");
	}
	let pgdata = template_dir.join("pg_data");
	fs::create_dir_all(&pgdata).await.expect("failed to create postgres template dir");

	let output = Command::new(Postgres::initdb())
		.args(["-D", &pgdata.display().to_string(),
			"--encoding=UTF8",
			"--locale=C.UTF-8",
		])
		.output()
		.await
		.expect("cannot init postgres");

	if !output.status.success() {
		let stderr = String::from_utf8(output.clone().stderr)?;
		error!("stderr: {}", stderr);
		bail!("Failed to init postgres db: {:?}", output);
	}

	let conf_path = pgdata.join("postgresql.conf");
	let shared_buffers = "\n# Custom shared memory settings\nshared_buffers = 256MB\n";
	fs::OpenOptions::new()
		.append(true)
		.open(&conf_path)
		.await?
		.write_all(shared_buffers.as_bytes())
		.await?;

	// Write the version last: its presence marks a complete template.
	fs::write(&version_file, &version).await?;
	debug!("Postgres template created in {}", template_dir.display());
	Ok(())
}
