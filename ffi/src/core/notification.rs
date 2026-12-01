use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use futures_util::StreamExt;
use tokio::sync::oneshot;

use crate::error::Error;
use crate::types::WalletNotification;

/// Pull-based notification handle exposed over FFI.
///
/// Obtain via `Wallet::notifications()`. Call `next_notification()` in a loop
/// to receive events. Call `cancel_next_notification_wait()` to unblock a
/// pending wait without destroying the underlying stream.
///
/// Each call to `Wallet::notifications()` creates an independent stream backed
/// by a new broadcast receiver — existing holders are unaffected.
///
/// This holder is intended for a single consumer loop. A call to
/// `next_notification()` while another is pending on the same holder returns
/// an error, not `None`: the stream has not ended.
#[cfg_attr(feature = "uniffi", derive(uniffi::Object))]
pub struct NotificationHolder {
	/// The bark notification stream. Held in a tokio Mutex because we need to
	/// hold it across the `.await` point inside `next_notification()`.
	stream: tokio::sync::Mutex<bark::NotificationStream>,

	/// Sender half of the per-wait cancellation one-shot channel.
	/// Replaced on every `next_notification()` call, so cancellation is scoped
	/// to exactly one wait cycle. A std Mutex suffices here because
	/// `cancel_next_notification_wait()` is synchronous and never held across
	/// an await point.
	cancel: Mutex<Option<oneshot::Sender<()>>>,

	/// Guards against concurrent `next_notification()` calls on the same holder.
	/// Reset via a RAII guard so it is always cleared even if the async body panics.
	wait_in_progress: AtomicBool,
}

/// Ends a wait when dropped, also when the wait future is dropped or panics:
/// clears its cancel sender, then releases `wait_in_progress`.
struct WaitGuard<'a>(&'a NotificationHolder);

impl Drop for WaitGuard<'_> {
	fn drop(&mut self) {
		*self.0.cancel.lock().unwrap_or_else(|e| e.into_inner()) = None;
		self.0.wait_in_progress.store(false, Ordering::Release);
	}
}

impl NotificationHolder {
	pub(crate) fn new(wallet: &bark::Wallet) -> Arc<Self> {
		Arc::new(Self {
			stream: tokio::sync::Mutex::new(wallet.subscribe_notifications()),
			cancel: Mutex::new(None),
			wait_in_progress: AtomicBool::new(false),
		})
	}

	/// Whether a wait has registered its cancel sender.
	#[cfg(test)]
	pub(crate) fn has_pending_wait(&self) -> bool {
		self.cancel.lock().unwrap().is_some()
	}
}

#[cfg_attr(feature = "uniffi", uniffi::export(async_runtime = "tokio"))]
impl NotificationHolder {
	/// Wait for the next wallet notification.
	///
	/// Returns `None` when:
	/// - `cancel_next_notification_wait()` was called while this was pending
	///   (cancellation only affects the current wait; the stream lives on)
	/// - The wallet's notification source was shut down permanently
	///
	/// Returns an error if called concurrently on the same holder.
	///
	/// After a cancellation this method can be called again normally — the
	/// underlying `NotificationStream` is preserved in `self.stream` and a
	/// fresh per-wait cancel channel is created on every entry.
	pub async fn next_notification(
		self: Arc<Self>,
	) -> Result<Option<WalletNotification>, Error> {
		// Enforce single-consumer: reject concurrent calls with an explicit error.
		if self
			.wait_in_progress
			.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
			.is_err()
		{
			return Err("next_notification() called concurrently on the same holder".into());
		}

		// Clears the cancel slot and resets wait_in_progress on every exit.
		let _guard = WaitGuard(&self);

		// Create a fresh one-shot cancel channel for this specific wait cycle.
		// Once consumed — either by cancellation or by next_notification
		// returning — it is discarded. The next call creates a new channel.
		let (tx, rx) = oneshot::channel::<()>();
		{
			let mut cancel = self.cancel.lock().unwrap();
			debug_assert!(cancel.is_none(), "cancel slot should be empty on entry");
			*cancel = Some(tx);
		}

		let result = {
			let mut stream = self.stream.lock().await;
			tokio::select! {
				// Normal case: a notification arrived on the stream.
				notification = stream.next() => {
					notification.map(WalletNotification::from)
				}
				// Cancellation case: cancel_next_notification_wait() sent on
				// `tx`. The stream itself is completely unaffected — only this
				// wait is interrupted. The next call to next_notification()
				// acquires the lock again and waits from where the stream left off.
				_ = rx => None,
			}
		};

		Ok(result)
	}

	/// Cancel the currently pending `next_notification()` wait.
	///
	/// Causes a blocked `next_notification()` to return `None`.
	/// Has no effect if no wait is currently active.
	///
	/// This does NOT destroy the underlying `NotificationStream`; a subsequent
	/// call to `next_notification()` will work normally and wait for new events.
	pub fn cancel_next_notification_wait(&self) {
		if let Some(tx) = self.cancel.lock().unwrap().take() {
			let _ = tx.send(());
		}
	}
}
