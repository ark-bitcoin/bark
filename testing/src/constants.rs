use std::time::Duration;

pub const BOARD_CONFIRMATIONS: u32 = 3;
pub const ROUND_CONFIRMATIONS: u32 = 6;
pub const OFFBOARD_CONFIRMATIONS: u32 = 0;
/// Default interval between attempts in poll loops.
/// Can be overridden with the TEST_POLL_INTERVAL_MS env var.
pub const DEFAULT_POLL_INTERVAL: Duration = Duration::from_millis(100);
/// Default time test helpers wait for a daemon to reach a state.
/// Can be overridden with the TEST_WAIT_TIMEOUT_MILLIS env var.
pub const DEFAULT_WAIT_TIMEOUT: Duration = Duration::from_secs(30);

pub mod env {
	pub const TEST_DIRECTORY: &str = "TEST_DIRECTORY";
	pub const BITCOIND_EXEC: &str = "BITCOIND_EXEC";
	/// The time-out used by the bitcoincore_rpc-client in seconds
	/// If the time-out is exceeded a SocketError(Os { code: 35: WouldBlock, ...})
	/// is returned
	pub const BITCOINRPC_TIMEOUT_SECS: &str = "BITCOINRPC_TIMEOUT_SECS";
	pub const ESPLORA_ELECTRS_EXEC: &str = "ESPLORA_ELECTRS_EXEC";
	pub const MEMPOOL_ELECTRS_EXEC: &str = "MEMPOOL_ELECTRS_EXEC";
	pub const BARK_EXEC: &str = "BARK_EXEC";
	pub const BARK_CLIENT_EXEC: &str = "BARK_CLIENT_EXEC";
	pub const BARKD_EXEC: &str = "BARKD_EXEC";
	pub const CAPTAIND_EXEC: &str = "CAPTAIND_EXEC";
	/// Path to a previous captaind release binary. Used by the
	/// server-migrations tests to start a server on the old version
	/// and upgrade it to the current binary mid-test.
	pub const OLD_CAPTAIND_EXEC: &str = "OLD_CAPTAIND_EXEC";
	pub const WATCHMAND_EXEC: &str = "WATCHMAND_EXEC";
	pub const COSIGNERD_EXEC: &str = "COSIGNERD_EXEC";
	pub const REGISTRYD_EXEC: &str = "REGISTRYD_EXEC";
	pub const LIGHTNINGD_DOCKER_IMAGE: &str = "LIGHTNINGD_DOCKER_IMAGE";
	pub const LIGHTNINGD_EXEC: &str = "LIGHTNINGD_EXEC";
	pub const LIGHTNINGD_PLUGIN_DIR: &str = "LIGHTNINGD_PLUGIN_DIR";
	pub const CHAIN_SOURCE: &str = "CHAIN_SOURCE";
	// If a daemon isn't initialized in DAEMON_INIT_TIMEOUT_MILLIS
	// the test will fail
	pub const DAEMON_INIT_TIMEOUT_MILLIS: &str = "DAEMON_INIT_TIMEOUT_MILLIS";
	// If a bark command doesn't return in BARK_COMMAND_TIMEOUT_MILLIS
	// the test will fail
	pub const BARK_COMMAND_TIMEOUT_MILLIS: &str = "BARK_COMMAND_TIMEOUT_MILLIS";
	/// The number of worker threads bark and barkd are allowed to use
	pub const BARK_TOKIO_WORKER_THREADS: &str = "BARK_TOKIO_WORKER_THREADS";
	// The maximum time to wait for a transaction to be propagated to a node, in milliseconds.
	pub const TX_PROPAGATION_TIMEOUT_MILLIS: &str = "TX_PROPAGATION_TIMEOUT_MILLIS";
	/// The interval between attempts in poll loops, in milliseconds.
	/// Defaults to [super::DEFAULT_POLL_INTERVAL].
	pub const TEST_POLL_INTERVAL_MS: &str = "TEST_POLL_INTERVAL_MS";
	/// How long test helpers wait for a daemon to reach a state, in
	/// milliseconds. Defaults to [super::DEFAULT_WAIT_TIMEOUT].
	pub const TEST_WAIT_TIMEOUT_MILLIS: &str = "TEST_WAIT_TIMEOUT_MILLIS";
	/// The env var to reach postgres binaries folder
	pub const POSTGRES_BINS: &str = "POSTGRES_BINS";
	/// By default, all artifacts of a tests are deleted after a succesful run.
	/// We only keep the data for failed tests
	/// When KEEP_ALL_TEST_DATA is set all test data is kept by default
	pub const KEEP_ALL_TEST_DATA: &str = "KEEP_ALL_TEST_DATA";
	/// Use an external database to run the tests
	pub const TEST_POSTGRES_HOST: &str = "TEST_POSTGRES_HOST";
	/// Use filestore (JSON file) persistence instead of SQLite for bark wallets.
	/// Set to "1" to enable.
	pub const USE_FILESTORE: &str = "USE_FILESTORE";
	/// Path to a pre-generated bitcoind snapshot directory.
	/// When set, tests copy the snapshot instead of generating blocks from scratch.
	pub const BITCOIND_SNAPSHOT_DIR: &str = "BITCOIND_SNAPSHOT_DIR";
	/// When set, the wallet executor runs every action step twice to check
	/// reentrancy (debug builds only). See `just int-bark-int-action-reentrancy`.
	pub const BARK_DOUBLE_DRIVE_ACTIONS: &str = "BARK_DOUBLE_DRIVE_ACTIONS";
	/// The released bark binary an upgrade test starts from, `BARK_EXEC` staying
	/// the build under test. Required by the `upgrade` tests.
	pub const OLD_BARK_EXEC: &str = "OLD_BARK_EXEC";
	pub const TOR_EXEC: &str = "TOR_EXEC";
}

pub mod bitcoind {
	pub const BITCOINRPC_TEST_AUTH: &str = "test:7859aeb9ce7176a4f5c53de996bd5d5b$af59d74cb4b2973fe92f421b3345a3c985d111a28cefa694ffa498bcc4212fdc";
	pub const BITCOINRPC_TEST_USER: &str = "test";
	pub const BITCOINRPC_TEST_PASSWORD: &str = "test";
}
