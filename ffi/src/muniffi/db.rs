
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;

use anyhow::{anyhow, bail, Context};
use log::{info, warn};
use rusqlite::{OpenFlags, OptionalExtension};

use bark::persist::sqlite::{SqliteClient, DEFAULT_DB_FILE};

use crate::error::Error;
use crate::types::Network;

/// Database filename bark-ffi used before v0.3.0. Still honoured on open.
const LEGACY_DB_FILE: &str = "bark.sqlite";

/// What [`read_datadir_info`] found in a wallet directory.
#[derive(Clone, Debug, uniffi::Record)]
pub struct DatadirInfo {
	/// Path of the database file that was read.
	pub db_file: String,
	pub network: Network,
	/// Fingerprint of the wallet seed, as `Wallet::fingerprint` returns it.
	/// Compare it against the seed you are about to open with to catch a
	/// restore-over-the-wrong-wallet before any file is touched.
	pub fingerprint: String,
}

/// The directory a `datadir` argument names.
///
/// Takes a filesystem path, returned unchanged, or a `file://` URI such as
/// Expo's `Directory.uri`, which is percent-decoded into its path. Any other
/// URI scheme (an Android `content://` URI, say) is an error: the wallet needs
/// a real directory for its database and lock file.
pub(crate) fn resolve_datadir(datadir: &str) -> anyhow::Result<PathBuf> {
	let Some(scheme) = uri_scheme(datadir) else {
		return Ok(PathBuf::from(datadir));
	};
	if !scheme.eq_ignore_ascii_case("file") {
		bail!(
			"unsupported datadir URI scheme \"{}\": pass a filesystem path or a file:// URI",
			scheme,
		);
	}
	let url = url::Url::parse(datadir)
		.with_context(|| format!("invalid datadir URI {}", datadir))?;
	// An unencoded `?` or `#` in a directory name starts a query or fragment,
	// which `to_file_path` drops, so the path would silently come out short.
	if url.query().is_some() || url.fragment().is_some() {
		bail!(
			"datadir URI {} has a query or fragment; percent-encode any '?' or '#' in the path",
			datadir,
		);
	}
	url.to_file_path()
		.map_err(|()| anyhow!("datadir URI {} does not name a local path", datadir))
}

/// The scheme of `s` if it starts like a URI (`<scheme>:/`).
///
/// A one-letter scheme followed by a single slash is a Windows drive letter
/// (`C:/wallet`), and a colon without a slash after it is part of a relative
/// file name (`bark:1`), so neither makes `s` a URI. A one-letter scheme
/// followed by `//` (`x://wallet`) does.
fn uri_scheme(s: &str) -> Option<&str> {
	let (scheme, rest) = s.split_once(':')?;
	let mut chars = scheme.chars();
	let is_scheme = (scheme.len() > 1 || rest.starts_with("//"))
		&& chars.next().is_some_and(|c| c.is_ascii_alphabetic())
		&& chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'));
	(is_scheme && rest.starts_with('/')).then_some(scheme)
}

/// Whether the database file `path` exists. Only its absence counts as
/// `false`: something else at `path`, or an error reading it, such as a
/// directory the app may not traverse, is an error.
fn is_existing_file(path: &Path) -> anyhow::Result<bool> {
	match std::fs::metadata(path) {
		Ok(m) if m.is_file() => Ok(true),
		Ok(_) => bail!("{} exists but is not a file", path.display()),
		Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
		Err(e) => Err(e).with_context(|| format!("failed to inspect {}", path.display())),
	}
}

/// The database file of the wallet in `datadir`, if one exists. Both the
/// inspection and the open of a datadir pick the file with this: the legacy
/// name is used only when the current one is absent.
fn existing_db_path(datadir: &Path) -> anyhow::Result<Option<PathBuf>> {
	let db_path = datadir.join(DEFAULT_DB_FILE);
	if is_existing_file(&db_path)? {
		return Ok(Some(db_path));
	}
	let compat = datadir.join(LEGACY_DB_FILE);
	if is_existing_file(&compat)? {
		return Ok(Some(compat));
	}
	Ok(None)
}

/// Whether `datadir` holds an initialized bark wallet.
///
/// `datadir` is a filesystem path or a `file://` URI.
///
/// Answers without side effects: the database is opened read-only, no
/// migration runs and no file or directory is created. Returns `false` for a
/// missing or empty directory and for a database that never got its wallet
/// properties (for example after a crash during creation). Returns an error
/// when a database exists but cannot be read, or when the directory cannot be
/// inspected, so a corrupt or unreachable wallet is never mistaken for an
/// absent one.
#[uniffi::export]
pub fn wallet_exists(datadir: String) -> Result<bool, Error> {
	Ok(read_datadir_info(datadir)?.is_some())
}

/// Network and seed fingerprint of the wallet in `datadir`, or `None` when no
/// wallet is initialized there. Same side-effect guarantees as
/// [`wallet_exists`].
///
/// Not named `datadir_info`: the Go bindings would export it as `DatadirInfo`,
/// which collides with the record of the same name.
#[uniffi::export]
pub fn read_datadir_info(datadir: String) -> Result<Option<DatadirInfo>, Error> {
	let datadir = resolve_datadir(&datadir)?;
	let Some(db_path) = existing_db_path(&datadir)? else {
		return Ok(None);
	};
	Ok(read_wallet_properties(&db_path)?)
}

fn read_wallet_properties(db_path: &Path) -> anyhow::Result<Option<DatadirInfo>> {
	let conn = rusqlite::Connection::open_with_flags(
		db_path,
		OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
	).with_context(|| format!("failed to open {} read-only", db_path.display()))?;

	// A database can exist without the properties table: `create` writes the
	// schema before the properties row, and a crash in between leaves exactly
	// that. Treat it as "no wallet" rather than as an error.
	let has_table: i64 = conn.query_row(
		"SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'bark_properties'",
		[],
		|row| row.get(0),
	).context("failed to inspect database schema")?;
	if has_table == 0 {
		return Ok(None);
	}

	let row = conn.query_row(
		"SELECT network, fingerprint FROM bark_properties LIMIT 1",
		[],
		|row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
	).optional().context("failed to read wallet properties")?;

	let Some((network, fingerprint)) = row else {
		return Ok(None);
	};
	let network = bitcoin::Network::from_str(&network)
		.with_context(|| format!("wallet properties hold an unknown network {:?}", network))?;

	Ok(Some(DatadirInfo {
		db_file: db_path.to_string_lossy().into_owned(),
		network: network.into(),
		fingerprint,
	}))
}


/// Open a SQLite database connection.
///
/// # Arguments
///
/// * `datadir_path` - The directory containing the wallet data, already resolved
///   by [`resolve_datadir`]
///
/// # Returns
///
/// An `Arc<SqliteClient>` that can be shared across multiple wallet instances.
pub fn open_sqlite_db(datadir_path: &Path) -> anyhow::Result<Arc<SqliteClient>> {
	// Ensure the directory exists
	std::fs::create_dir_all(datadir_path)
		.with_context(|| format!("Failed to create datadir {}", datadir_path.display(),))?;

	let db_path = match existing_db_path(datadir_path)? {
		Some(path) => {
			if path.ends_with(LEGACY_DB_FILE) {
				warn!("You're using the old default filename bark.sqlite for your SQLite DB, \
					while the new default is db.sqlite. You might want to rename your file.");
			}
			path
		},
		None => datadir_path.join(DEFAULT_DB_FILE),
	};

	// Open new connection
	info!("[DB] Opening new connection for {}", db_path.display());
	let db = Arc::new(
		SqliteClient::open(&db_path)
			.with_context(|| format!("Failed to open database at {}", db_path.display(),))?,
	);

	Ok(db)
}

#[cfg(test)]
mod tests {
	use super::*;

	fn tmp_datadir(name: &str) -> PathBuf {
		let dir = std::env::temp_dir().join(format!(
			"bark-ffi-datadir-{}-{}", name, std::process::id(),
		));
		let _ = std::fs::remove_dir_all(&dir);
		std::fs::create_dir_all(&dir).unwrap();
		dir
	}

	fn write_properties(db: &Path, network: &str, fingerprint: &str) {
		let conn = rusqlite::Connection::open(db).unwrap();
		conn.execute_batch(
			"CREATE TABLE bark_properties (
				id TEXT PRIMARY KEY,
				network TEXT NOT NULL,
				fingerprint TEXT NOT NULL
			);",
		).unwrap();
		conn.execute(
			"INSERT INTO bark_properties (id, network, fingerprint) VALUES ('wallet', ?1, ?2)",
			[network, fingerprint],
		).unwrap();
	}

	#[test]
	fn missing_datadir_is_not_a_wallet() {
		let dir = tmp_datadir("missing");
		let nested = dir.join("does-not-exist");
		assert!(!wallet_exists(nested.to_string_lossy().into_owned()).unwrap());
		// Probing must not create anything.
		assert!(!nested.exists());
	}

	#[test]
	fn empty_datadir_is_not_a_wallet() {
		let dir = tmp_datadir("empty");
		assert!(!wallet_exists(dir.to_string_lossy().into_owned()).unwrap());
		assert!(std::fs::read_dir(&dir).unwrap().next().is_none(), "probe created a file");
	}

	#[cfg(unix)]
	#[test]
	fn an_unreadable_datadir_is_an_error_not_a_missing_wallet() {
		use std::os::unix::fs::PermissionsExt;

		let dir = tmp_datadir("unreadable");
		write_properties(&dir.join(DEFAULT_DB_FILE), "signet", "deadbeef");
		std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o000)).unwrap();
		// Permissions do not stop root, which then just sees the wallet.
		let enforced = std::fs::metadata(dir.join(DEFAULT_DB_FILE)).is_err();
		let result = wallet_exists(dir.to_string_lossy().into_owned());
		std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();

		if enforced {
			assert!(result.is_err(), "an unreadable datadir was reported as {:?}", result);
		}
	}

	#[test]
	fn database_without_properties_is_not_a_wallet() {
		let dir = tmp_datadir("no-props");
		rusqlite::Connection::open(dir.join(DEFAULT_DB_FILE)).unwrap()
			.execute_batch("CREATE TABLE unrelated (x INTEGER);").unwrap();
		assert!(!wallet_exists(dir.to_string_lossy().into_owned()).unwrap());
	}

	#[test]
	fn initialized_wallet_reports_network_and_fingerprint() {
		let dir = tmp_datadir("init");
		write_properties(&dir.join(DEFAULT_DB_FILE), "signet", "deadbeef");
		let info = read_datadir_info(dir.to_string_lossy().into_owned()).unwrap().unwrap();
		assert!(matches!(info.network, Network::Signet));
		assert_eq!(info.fingerprint, "deadbeef");
		assert!(info.db_file.ends_with(DEFAULT_DB_FILE));
		assert!(wallet_exists(dir.to_string_lossy().into_owned()).unwrap());
	}

	#[test]
	fn legacy_filename_is_honoured() {
		let dir = tmp_datadir("legacy");
		write_properties(&dir.join(LEGACY_DB_FILE), "bitcoin", "cafebabe");
		let info = read_datadir_info(dir.to_string_lossy().into_owned()).unwrap().unwrap();
		assert!(matches!(info.network, Network::Bitcoin));
		assert!(info.db_file.ends_with(LEGACY_DB_FILE));
	}

	/// A `db.sqlite` that is not a file must not send inspection to the legacy
	/// database while an open would still pick `db.sqlite`.
	#[test]
	fn a_db_file_that_is_not_a_file_is_an_error_for_inspection_and_open() {
		let dir = tmp_datadir("db-is-dir");
		std::fs::create_dir(dir.join(DEFAULT_DB_FILE)).unwrap();
		write_properties(&dir.join(LEGACY_DB_FILE), "signet", "deadbeef");

		let err = read_datadir_info(dir.to_string_lossy().into_owned()).unwrap_err();
		assert!(err.message().contains("is not a file"), "{}", err.message());
		let err = open_sqlite_db(&dir).err().expect("opened a datadir whose db.sqlite is a directory");
		assert!(err.to_string().contains("is not a file"), "{:#}", err);
	}

	#[test]
	fn plain_datadir_paths_are_unchanged() {
		for path in [
			"bark",
			"relative/bark",
			"/data/user/0/com.example/files/bark",
			"/path with spaces/%20literal",
			"bark:1",
			r"C:\Users\satoshi\bark",
			"C:/Users/satoshi/bark",
			r"\\server\share\bark",
			"",
		] {
			assert_eq!(resolve_datadir(path).unwrap(), PathBuf::from(path), "{}", path);
		}
	}

	#[test]
	fn file_uri_datadir_resolves_to_its_path() {
		let dir = tmp_datadir("uri dir");
		let uri = url::Url::from_directory_path(&dir).unwrap();
		assert!(uri.as_str().contains("%20"), "{}", uri);
		assert_eq!(resolve_datadir(uri.as_str()).unwrap(), dir);

		// Without the trailing slash Expo puts on directories.
		let uri = url::Url::from_file_path(&dir).unwrap();
		assert_eq!(resolve_datadir(uri.as_str()).unwrap(), dir);
	}

	#[cfg(unix)]
	#[test]
	fn expo_style_file_uri_is_decoded() {
		assert_eq!(
			resolve_datadir("file:///var/mobile/Library/Application%20Support/bark%23%3F/").unwrap(),
			PathBuf::from("/var/mobile/Library/Application Support/bark#?/"),
		);
		assert_eq!(
			resolve_datadir("FILE://localhost/data/user/0/com.example/files/bark").unwrap(),
			PathBuf::from("/data/user/0/com.example/files/bark"),
		);
		assert!(resolve_datadir("file://server/share/bark").is_err());
	}

	#[test]
	fn other_uri_schemes_are_rejected() {
		for uri in [
			"content://com.android.externalstorage.documents/tree/primary%3Abark",
			"https://example.com/bark",
			"foo:/bark",
			"x://wallet",
		] {
			let err = resolve_datadir(uri).unwrap_err().to_string();
			assert!(err.contains("unsupported datadir URI scheme"), "{}: {}", uri, err);
		}
	}

	#[test]
	fn file_uri_with_query_or_fragment_is_rejected() {
		for uri in ["file:///tmp/my#wallet", "file:///tmp/my?wallet"] {
			assert!(resolve_datadir(uri).is_err(), "{}", uri);
		}
	}

	#[test]
	fn wallet_found_by_path_is_found_by_file_uri() {
		let dir = tmp_datadir("uri wallet");
		write_properties(&dir.join(DEFAULT_DB_FILE), "signet", "deadbeef");
		let uri = url::Url::from_directory_path(&dir).unwrap().to_string();
		assert!(wallet_exists(uri.clone()).unwrap());
		let info = read_datadir_info(uri).unwrap().unwrap();
		assert_eq!(info.fingerprint, "deadbeef");
		assert_eq!(PathBuf::from(info.db_file), dir.join(DEFAULT_DB_FILE));
	}

	#[test]
	fn unreadable_database_is_an_error_not_absent() {
		let dir = tmp_datadir("corrupt");
		std::fs::write(dir.join(DEFAULT_DB_FILE), b"this is not a sqlite file").unwrap();
		assert!(wallet_exists(dir.to_string_lossy().into_owned()).is_err());
	}
}
