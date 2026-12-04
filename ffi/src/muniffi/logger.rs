//! Foreign-callback bridge into the `log` crate.
//!
//! Foreign code (Dart/Swift/Kotlin/React Native) implements [`BarkLogger`]
//! and registers the implementation via [`set_logger`]. All `log::info!` /
//! `warn!` / etc. calls in this crate (and in `bark`/`ark`) are then forwarded
//! to the foreign callback.
//!
//! The bridge is installed into `log` once per process, but the logger behind
//! it can be replaced ([`set_logger`] again) or removed ([`clear_logger`]).
//! React Native needs both: a JS reload replaces the JS runtime while the
//! process, and this library's state, live on.

use std::sync::{Arc, Mutex, PoisonError, RwLock};

use log::LevelFilter;
use once_cell::sync::OnceCell;

use crate::error::Error;
use crate::types::LogLevel;

/// Foreign-implemented sink for log records.
///
/// IMPORTANT: implementations must not call back into bark APIs that
/// themselves emit log records, or the foreign runtime may stack-overflow
/// or deadlock.
#[uniffi::export(with_foreign)]
pub trait BarkLogger: Send + Sync {
	fn log(&self, level: LogLevel, target: String, message: String);
}

struct Bridge;

static BRIDGE: Bridge = Bridge;

/// Whether the first `set_logger` call managed to install [`BRIDGE`] as the
/// `log` crate's logger. `log` accepts a single logger per process, so later
/// calls reuse this outcome.
static INSTALLED: OnceCell<bool> = OnceCell::new();

/// The logger records are forwarded to. `None` until `set_logger` and after
/// `clear_logger`.
static SINK: RwLock<Option<Arc<dyn BarkLogger>>> = RwLock::new(None);

/// Held while `set_logger` or `clear_logger` changes the logger and the level,
/// so each call applies both as one change. Never held during a foreign call.
static UPDATE: Mutex<()> = Mutex::new(());

impl log::Log for Bridge {
	fn enabled(&self, metadata: &log::Metadata) -> bool {
		metadata.level() <= log::max_level()
	}

	fn log(&self, record: &log::Record) {
		if !self.enabled(record.metadata()) {
			return;
		}
		// Cloned out so the lock isn't held during the foreign call: the call
		// can block until the foreign runtime runs it (React Native runs it on
		// the JS thread), and that thread may be waiting for the lock in
		// `set_logger` or `clear_logger`.
		let sink = SINK.read().unwrap_or_else(PoisonError::into_inner).clone();
		let Some(sink) = sink else {
			return;
		};
		sink.log(
			record.level().into(),
			record.target().to_string(),
			format!("{}", record.args()),
		);
	}

	fn flush(&self) {}
}

/// Swap the current logger for `sink`.
fn replace_sink(sink: Option<Arc<dyn BarkLogger>>) {
	let previous = std::mem::replace(
		&mut *SINK.write().unwrap_or_else(PoisonError::into_inner),
		sink,
	);
	// Leaked on purpose. After a React Native JS reload, the previous logger
	// belongs to a JS runtime that no longer exists. Dropping it would free its
	// handle in the new runtime, which numbers handles from scratch and has
	// likely given the same number to the logger being installed.
	std::mem::forget(previous);
}

/// Send bark's log records at or above `max_level` to `logger`.
///
/// Calling this again replaces the current logger and level. The replaced
/// logger is never released. `clear_logger` turns logging off.
///
/// Errors if another logger for Rust's `log` crate was installed in this
/// process before the first call.
#[uniffi::export]
pub fn set_logger(
	logger: Arc<dyn BarkLogger>,
	max_level: LogLevel,
) -> Result<(), Error> {
	if !*INSTALLED.get_or_init(|| log::set_logger(&BRIDGE).is_ok()) {
		return Err(Error::from("could not set logger"));
	}
	let _update = UPDATE.lock().unwrap_or_else(PoisonError::into_inner);
	// Swap the logger before raising the level, so records the new level lets
	// through never reach the old logger.
	replace_sink(Some(logger));
	log::set_max_level(max_level.into());
	Ok(())
}

/// Turn logging off and detach the current logger, which is never released.
///
/// React Native calls this when its JS runtime starts, so a logger left by a
/// runtime that was reloaded is never called.
///
/// When another logger for Rust's `log` crate was installed first, its level
/// is left as it is: `set_logger` never took over logging.
#[uniffi::export]
pub fn clear_logger() {
	let _update = UPDATE.lock().unwrap_or_else(PoisonError::into_inner);
	if INSTALLED.get() == Some(&true) {
		log::set_max_level(LevelFilter::Off);
	}
	replace_sink(None);
}

#[cfg(test)]
mod tests {
	use std::sync::Mutex;

	use super::*;

	/// Keeps the messages logged from this module, ignoring records other
	/// tests emit while the process-wide logger is set.
	#[derive(Default)]
	struct Recorder(Mutex<Vec<String>>);

	impl BarkLogger for Recorder {
		fn log(&self, _level: LogLevel, target: String, message: String) {
			if target == module_path!() {
				self.0.lock().unwrap().push(message);
			}
		}
	}

	impl Recorder {
		fn messages(&self) -> Vec<String> {
			self.0.lock().unwrap().clone()
		}
	}

	// One test: the `log` logger and max level are process-wide.
	#[test]
	fn set_logger_replaces_and_clear_logger_detaches() {
		let first = Arc::new(Recorder::default());
		let second = Arc::new(Recorder::default());

		set_logger(first.clone(), LogLevel::Info).unwrap();
		log::info!("to first");
		log::debug!("below first's level");

		set_logger(second.clone(), LogLevel::Warn).unwrap();
		log::info!("below second's level");
		log::warn!("to second");

		clear_logger();
		log::error!("after clear");

		assert_eq!(first.messages(), ["to first"]);
		assert_eq!(second.messages(), ["to second"]);
	}
}
