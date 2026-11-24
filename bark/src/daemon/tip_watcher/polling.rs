//! Poll the tip at intervals.

use std::sync::Arc;
use std::time::Duration;

use futures::FutureExt;
use log::warn;

use bark_runtime::CancellationToken;

use super::shared::SharedTip;
use super::source::TipSource;

pub(super) struct PollingTipWatcher<S: TipSource> {
	pub source: Arc<S>,
	pub tip: Arc<SharedTip>,
	pub poll_interval: Duration,
	/// How long a refreshed tip stays fresh.
	pub fresh_for: Duration,
	pub shutdown: CancellationToken,
}

impl<S: TipSource> PollingTipWatcher<S> {
	pub async fn run(self) {
		let Self {
			source,
			tip,
			poll_interval,
			fresh_for,
			shutdown,
		} = self;
		loop {
			futures::select! {
				_ = bark_runtime::sleep(poll_interval).fuse() => {},
				_ = shutdown.cancelled().fuse() => break,
			}
			if let Err(e) = tip.refresh(fresh_for, || source.tip_ref()).await {
				warn!("tip watcher failed to fetch tip: {e:#}");
			}
		}
	}
}
