use std::sync::{Arc, Mutex, MutexGuard};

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

	/// The one wait this holder allows. A std Mutex suffices because it is
	/// never held across an await point.
	wait: Mutex<WaitSlot>,
}

/// The state of a holder's single wait. Admission and the cancel sender
/// change under one lock, so an admitted wait always has a sender that
/// `cancel_next_notification_wait()` can reach.
#[derive(Default)]
struct WaitSlot {
	/// A `next_notification()` call is in progress.
	active: bool,
	/// Ends the active wait. A fresh one-shot channel per wait, so a cancel
	/// only affects the wait it was sent to.
	cancel: Option<oneshot::Sender<()>>,
}

/// Ends a wait when dropped, also when the wait future is dropped or panics:
/// clears its cancel sender and releases the slot.
struct WaitGuard<'a>(&'a NotificationHolder);

impl Drop for WaitGuard<'_> {
	fn drop(&mut self) {
		*self.0.wait_slot() = WaitSlot::default();
	}
}

impl NotificationHolder {
	pub(crate) fn new(wallet: &bark::Wallet) -> Arc<Self> {
		Arc::new(Self {
			stream: tokio::sync::Mutex::new(wallet.subscribe_notifications()),
			wait: Mutex::new(WaitSlot::default()),
		})
	}

	/// The wait slot, also after a panic poisoned its lock: the slot holds no
	/// invariant a panic can break.
	fn wait_slot(&self) -> MutexGuard<'_, WaitSlot> {
		self.wait.lock().unwrap_or_else(|e| e.into_inner())
	}

	/// Whether a wait has registered its cancel sender.
	#[cfg(test)]
	pub(crate) fn has_pending_wait(&self) -> bool {
		self.wait_slot().cancel.is_some()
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
		// Admit this wait and register its cancel sender in one step, so a
		// cancel either comes before admission or reaches this wait.
		let (tx, rx) = oneshot::channel::<()>();
		{
			let mut slot = self.wait_slot();
			if slot.active {
				return Err("next_notification() called concurrently on the same holder".into());
			}
			*slot = WaitSlot { active: true, cancel: Some(tx) };
		}
		let _guard = WaitGuard(&self);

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
		if let Some(tx) = self.wait_slot().cancel.take() {
			let _ = tx.send(());
		}
	}
}
