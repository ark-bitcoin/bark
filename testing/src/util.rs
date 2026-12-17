
use std::{env, fmt};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::process::ExitStatus;
use std::sync::OnceLock;
use std::time::Duration;

use anyhow::Context;
use log::error;
use semver::Version;
use tokio::fs;
use tokio::process::Child;
use tokio::sync::Notify;
use tokio::time::Instant;

use crate::constants::{DEFAULT_POLL_INTERVAL, DEFAULT_WAIT_TIMEOUT};
use crate::constants::env::{
	BARK_DOUBLE_DRIVE_ACTIONS, OLD_BARK_EXEC, CHAIN_SOURCE, TEST_DIRECTORY,
	TEST_POLL_INTERVAL_MS, TEST_WAIT_TIMEOUT_MILLIS,
	TX_PROPAGATION_TIMEOUT_MILLIS,
};
use crate::daemon::electrs::ElectrsType;

pub enum TestContextChainSource {
	BitcoinCore,
	ElectrsRest(ElectrsType),
}

impl TestContextChainSource {
	pub fn as_str(&self) -> &'static str {
		match self {
			TestContextChainSource::BitcoinCore => "bitcoind",
			TestContextChainSource::ElectrsRest(ElectrsType::Esplora) => "esplora",
			TestContextChainSource::ElectrsRest(ElectrsType::Mempool) => "mempool",
		}
	}
}

impl From<String> for TestContextChainSource {
	fn from(s: String) -> Self {
		match s.as_str() {
			"bitcoind" => TestContextChainSource::BitcoinCore,
			"esplora" => TestContextChainSource::ElectrsRest(ElectrsType::Esplora),
			"mempool" => TestContextChainSource::ElectrsRest(ElectrsType::Mempool),
			_ => panic!("invalid chain source {}", s),
		}
	}
}

pub fn init_logging() {
	use std::io::Write;

	// every test calls this, so we ignore the error it throws on the
	// all calls after the first
	let _ = env_logger::Builder::new()
		.filter_level(log::LevelFilter::Trace)
		.filter_module("rustls", log::LevelFilter::Off)
		.filter_module("tonic", log::LevelFilter::Off)
		.filter_module("tokio_postgres", log::LevelFilter::Off)
		.filter_module("h2", log::LevelFilter::Off)
		.filter_module("tower", log::LevelFilter::Off)
		.filter_module("hyper_util", log::LevelFilter::Off)
		// Span enter/exit/drop from #[instrument] and trace_span! forward through
		// the `tracing::span` / `tracing::span::active` targets rather than the
		// module they were declared in, so the h2/tower module mutes above don't
		// catch them. This is the flood that shows up as "[TRACE h2::… ] -> foo;"
		// in nextest's stdout dumps: the module_path is h2's but the log target
		// is `tracing::span::active`.
		.filter_module("tracing::span", log::LevelFilter::Off)
		.parse_env(env_logger::Env::new().filter("TEST_LOG"))
		.format(|out, rec| {
			let now = jiff::ZonedDateTime::now();
			let ts = now.strftime("%H:%M:%S.%3f");
			let lvl = rec.level();
			let module = rec.module_path().expect("no module");
			let msg = rec.args();
			if module.starts_with("ark_testing") || module.starts_with("bark") {
				let module = module.strip_prefix("ark_").unwrap_or(module);
				let file = rec.file().expect("log record without file");
				let file = file.split("testing/src/").last().unwrap();
				let line = rec.line().expect("log record without line");
				writeln!(out, "[{ts} {lvl: >5} {module} {file}:{line}] {msg}")
			} else {
				writeln!(out, "[{ts} {lvl: >5} {module}] {msg}")
			}
		})
		.target(env_logger::Target::Stdout)
		.try_init();
}

/// Resolves the directory when it is a relative path, and
/// returns canonicalized path.
///
/// Returns error if path doesn't exist.
pub fn resolve_path(path: impl AsRef<Path>) -> anyhow::Result<PathBuf> {
	let path = path.as_ref().to_path_buf();
	let path = if path.is_relative() {
		let cur = env::current_dir().expect("failed to get current dir");
		let abs = cur.join(&path);
		if abs.exists() {
			abs
		} else {
			bail!("relative path {} doesn't exist for current directory {}",
				path.display(), cur.display(),
			);
		}
	} else {
		path
	};
	Ok(path.canonicalize()
		.with_context(|| format!("failed to canonicalize path {}", path.display()))?)
}

/// Returns the directory where all test data will be written
///
/// By default this is written in the `./test` directory at the project root.
/// You can also set `TEST_DIRECTORY` to pick another location.
pub async fn test_data_directory() -> PathBuf {
	let path = if let Some(dir) = env::var_os(TEST_DIRECTORY) {
		let path = PathBuf::from(dir);
		if path.is_relative() {
			get_cargo_workspace().join(path)
		} else {
			path
		}
	} else {
		get_cargo_workspace().join("test")
	};

	if !path.exists() {
		fs::create_dir_all(&path).await.unwrap();
	};
	path.canonicalize().unwrap()
}

/// The root of the current cargo workspace
pub fn get_cargo_workspace() -> PathBuf {
	static WORKSPACE: OnceLock<PathBuf> = OnceLock::new();
	WORKSPACE.get_or_init(|| {
		// cargo and nextest set this for the test binary, so no cargo process is needed
		if let Some(dir) = env::var_os("CARGO_MANIFEST_DIR") {
			return Path::new(&dir).parent().expect("ark-testing is inside the workspace").to_path_buf();
		}
		let output = std::process::Command::new("cargo")
			.args(["locate-project", "--workspace", "--message-format=plain"])
			.output()
			.unwrap();
		let cargo_path = String::from_utf8(output.stdout).unwrap();
		Path::new(&cargo_path.trim()).parent().unwrap().to_path_buf()
	}).clone()
}

pub fn is_running(child: &mut Child) -> bool {
	match child.try_wait() {
		Ok(None) => true,
		Ok(Some(_status)) => false,
		Err(err) => {
			error!("Failed to get status of Child={:?}: {:?}", child, err);
			false
		},
	}
}

/// Runs `check` each time `changed` is notified, and at least once every
/// [poll_interval], until it returns a value.
pub async fn wait_for_change<T>(changed: &Notify, mut check: impl FnMut() -> Option<T>) -> T {
	loop {
		// Register before the check, so a change in between still wakes us.
		let notified = changed.notified();
		tokio::pin!(notified);
		notified.as_mut().enable();
		if let Some(ret) = check() {
			return ret;
		}
		let _ = tokio::time::timeout(poll_interval(), notified).await;
	}
}

/// Wait until the child exits, returning its exit status if we could read it.
pub async fn wait_for_completion(child: &mut Child) -> Option<ExitStatus> {
	loop {
		match child.try_wait() {
			Ok(Some(status)) => return Some(status),
			Ok(None) => tokio::time::sleep(poll_interval()).await,
			Err(err) => {
				error!("Failed to get status of Child={:?}: {:?}", child, err);
				return None;
			},
		}
	}
}

pub fn get_bark_chain_source_from_env() -> TestContextChainSource {
	if let Ok(cs) = env::var(&CHAIN_SOURCE) {
		TestContextChainSource::from(cs)
	} else {
		TestContextChainSource::BitcoinCore
	}
}

pub fn get_tx_propagation_timeout_millis() -> u64 {
	if let Ok(timeout) = env::var(TX_PROPAGATION_TIMEOUT_MILLIS) {
		timeout.parse::<u64>()
			.expect(&format!("{} should be in milliseconds", TX_PROPAGATION_TIMEOUT_MILLIS))
	} else {
		30_000
	}
}

/// The interval between attempts in poll loops.
///
/// Defaults to [DEFAULT_POLL_INTERVAL], can be overridden with the
/// TEST_POLL_INTERVAL_MS env var.
pub fn poll_interval() -> Duration {
	if let Ok(interval) = env::var(TEST_POLL_INTERVAL_MS) {
		Duration::from_millis(interval.parse::<u64>()
			.expect(&format!("{} should be in milliseconds", TEST_POLL_INTERVAL_MS)))
	} else {
		DEFAULT_POLL_INTERVAL
	}
}

/// How long test helpers wait for a daemon to reach a state.
///
/// Defaults to [DEFAULT_WAIT_TIMEOUT], can be overridden with the
/// TEST_WAIT_TIMEOUT_MILLIS env var.
pub fn wait_timeout() -> Duration {
	if let Ok(timeout) = env::var(TEST_WAIT_TIMEOUT_MILLIS) {
		Duration::from_millis(timeout.parse::<u64>()
			.expect(&format!("{} should be in milliseconds", TEST_WAIT_TIMEOUT_MILLIS)))
	} else {
		DEFAULT_WAIT_TIMEOUT
	}
}

/// How many times the wallet executor runs each action step: 2 under the
/// reentrancy double-drive (`BARK_DOUBLE_DRIVE_ACTIONS`), 1 otherwise.
///
/// Tests that count per-step side effects (e.g. server RPCs seen by a proxy)
/// must scale their expectations by this factor.
pub fn action_drive_factor() -> usize {
	if env::var_os(BARK_DOUBLE_DRIVE_ACTIONS).is_some() { 2 } else { 1 }
}

/// The released bark binary an upgrade test starts from. Panics rather than
/// skipping when unset, so the job cannot go green while testing nothing.
pub fn old_bark_exec() -> PathBuf {
	let raw = env::var(OLD_BARK_EXEC).unwrap_or_else(|_| panic!(
		"{} is not set. The upgrade tests need a released bark binary to start \
		 from; fetch one with contrib/fetch-bark-release.py and point this at it.",
		OLD_BARK_EXEC,
	));
	let path = resolve_path(&raw)
		.unwrap_or_else(|e| panic!("failed to resolve {}={}: {:#}", OLD_BARK_EXEC, raw, e));
	assert!(path.exists(), "{}={} does not exist", OLD_BARK_EXEC, path.display());
	path
}

/// Extension trait for futures.
#[async_trait]
pub trait FutureExt: Future {

	/// Add a timeout of the given [Duration]
	#[track_caller]
	fn try_wait(self, duration: Duration) -> tokio::time::Timeout<Self> where Self: Sized {
		tokio::time::timeout(duration, self)
	}

	/// Add a timeout of the given [Duration]
	#[track_caller]
	async fn wait(self, duration: Duration) -> Self::Output where Self: Sized {
		match self.try_wait(duration).await {
			Ok(v) => v,
			Err(_) => {
				error!("future timed out");
				panic!("future timed out");
			},
		}
	}

	/// Add a timeout of the given number of milliseconds.
	#[track_caller]
	fn try_wait_millis(self, milliseconds: u64) -> tokio::time::Timeout<Self> where Self: Sized {
		self.try_wait(Duration::from_millis(milliseconds))
	}

	/// Add a timeout of the given number of milliseconds.
	#[track_caller]
	async fn wait_millis(self, milliseconds: u64) -> Self::Output where Self: Sized {
		self.wait(Duration::from_millis(milliseconds)).await
	}

	/// Add a short timeout.
	#[track_caller]
	fn try_fast(self) -> tokio::time::Timeout<Self> where Self: Sized {
		self.try_wait_millis(2000)
	}

	/// Awaits a future for a short period. Using this assumes that the future is already complete,
	/// so if the operation times out, we panic because a test is likely failing unexpectedly.
	#[track_caller]
	async fn ready(self) -> Self::Output where Self: Sized {
		match self.try_fast().await {
			Ok(v) => v,
			Err(_) => {
				error!("future timed out");
				panic!("future timed out");
			},
		}
	}
}

impl<T: Future> FutureExt for T {}

/// Extension trait for channel receivers.
#[async_trait]
pub trait ReceiverExt<T> {
	/// Collect all pending items in a Vec.
	fn collect(&mut self) -> Vec<T>;

	/// Collect all items that show up within the given time
	async fn collect_for(&mut self, duration: Duration) -> Vec<T>;

	/// Empty all pending items.
	fn clear(&mut self);
}

#[async_trait]
impl<T: Send> ReceiverExt<T> for tokio::sync::mpsc::UnboundedReceiver<T> {
	fn collect(&mut self) -> Vec<T> {
		let mut ret = Vec::new();
		while let Ok(v) = self.try_recv() {
			ret.push(v);
		}
		ret
	}

	async fn collect_for(&mut self, duration: Duration) -> Vec<T> {
		let timeout = tokio::time::sleep_until(Instant::now() + duration);
		tokio::pin! { timeout }

		// first collect all already ready items
		let mut ret = self.collect();

		loop {
			tokio::select! {
				item = self.recv() => {
					if let Some(i) = item {
						ret.push(i);
					}
				}
				_ = &mut timeout => break,
			}
		}
		ret
	}

	fn clear(&mut self) {
		while let Ok(_) = self.try_recv() {}
	}
}

/// A bark version that is either a semver version or a dev (unreleased) build.
///
/// Dev builds report either "DIRTY" (older builds) or a version containing
/// a "-dev" marker, e.g. "0.6.0-dev". Dev is considered greater than any
/// semver version, so that version checks like
/// `require_version >= "0.1.0-beta.8"` pass on dev builds.
#[derive(Debug, Clone, Eq, PartialEq)]
pub enum BarkVersion {
	Release(Version),
	Dev,
}

impl BarkVersion {
	pub fn parse(s: &str) -> BarkVersion {
		if s == "DIRTY" || s.contains("-dev") {
			BarkVersion::Dev
		} else {
			BarkVersion::Release(Version::parse(s).expect("invalid semver version"))
		}
	}

	pub fn is_dev(&self) -> bool {
		matches!(self, BarkVersion::Dev)
	}

	pub fn is_release(&self) -> bool {
		matches!(self, BarkVersion::Release(_))
	}
}

impl fmt::Display for BarkVersion {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		match self {
			BarkVersion::Dev => write!(f, "DEV"),
			BarkVersion::Release(v) => write!(f, "{}", v),
		}
	}
}

impl Ord for BarkVersion {
	fn cmp(&self, other: &Self) -> std::cmp::Ordering {
		match (self, other) {
			(BarkVersion::Dev, BarkVersion::Dev) => std::cmp::Ordering::Equal,
			(BarkVersion::Dev, _) => std::cmp::Ordering::Greater,
			(_, BarkVersion::Dev) => std::cmp::Ordering::Less,
			(BarkVersion::Release(a), BarkVersion::Release(b)) => a.cmp(b),
		}
	}
}

impl PartialOrd for BarkVersion {
	fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
		Some(self.cmp(other))
	}
}

/// Trait similar to [ToString] that returns the alt string
pub trait ToAltString: fmt::Display {
	fn to_alt_string(&self) -> String {
		format!("{:#}", self)
	}
}
impl<T: fmt::Display> ToAltString for T {}
