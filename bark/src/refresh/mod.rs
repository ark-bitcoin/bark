//! Scheduled delegated refreshes.
//!
//! The wallet keeps a delegated refresh scheduled for every spendable VTXO,
//! before its expiry, so an offline wallet still gets its VTXOs refreshed.
//! An online wallet refreshes them first, in the must-refresh window, as
//! [crate::Config::auto_refresh_strategy] says.
//!
//! The [planner] decides what the server must hold, and
//! [Wallet::flush_refresh_schedule] submits it. The schedule is the set of
//! pending delegated round states, so the next flush repairs a crash between
//! a submission and its cleanup.
//!
//! `RefreshManager::mark_dirty` bumps a generation counter when the refresh
//! inputs change: a VTXO is stored spendable or released from a lock, which
//! every round that ends does with its inputs. A flush is due when the
//! generation or the tip moved. The host drives [Wallet::run_refresh_manager],
//! or flushes at startup and calls [Wallet::shutdown_refresh_manager] before
//! it stops.

pub mod planner;

pub use planner::{
	PlannedParticipation, PendingParticipation, PlanVtxo, PlannerConfig, RefreshRequest,
	RefreshSchedule, WalletSnapshot, plan,
};

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{bail, Context};
use bitcoin::Amount;
use futures::FutureExt;
use log::{debug, error, info, trace, warn};
use tokio::sync::{self, watch};

use ark::{ArkInfo, VtxoId};
use ark::tree::signed::UnlockHash;
use bitcoin_ext::BlockHeight;
use server_rpc::MAX_NB_ROUND_PARTICIPATION_INPUTS;

use crate::{AutoRefreshStrategy, Wallet};
use crate::daemon::tip_watcher::TipSubscription;
use crate::lock_manager::LockGuard;
use crate::movement::MovementStatus;
use crate::persist::models::{RoundStateId, StoredRoundState, Unlocked};
use crate::round::{RoundFlowState, RoundStatus};
use crate::subsystem::RoundMovement;
use crate::utils::{in_flight_vtxos_from_error, rejected_vtxos_from_error};
use crate::vtxo::{FilterVtxos, RefreshStrategy};

/// The error of a refresh while the server has disabled round participation.
pub(crate) const ROUNDS_DISABLED: &str = "the server has disabled round participation";

/// How long a flush waits for the schedule lock another process holds.
const REFRESH_SCHEDULE_LOCK_TIMEOUT: Duration = Duration::from_secs(30);

/// The refresh [Wallet::maintenance_refresh] made, as
/// [crate::Config::auto_refresh_strategy] says.
#[derive(Debug, Clone)]
pub enum MaintenanceRefresh {
	/// The wallet joined a round and signed the refresh itself. Holds the
	/// status the round ended in.
	SelfSigned(RoundStatus),
	/// The wallet submitted a delegated refresh for the next round. Holds its
	/// round state.
	Delegated(RoundStateId),
}

/// A planned participation that did not get submitted.
#[derive(Debug)]
pub struct Refusal {
	pub inputs: Vec<VtxoId>,
	/// The height it was planned at; `None` for the next round.
	pub height: Option<BlockHeight>,
	pub error: anyhow::Error,
}

/// The most plan-and-submit passes of one flush.
const MAX_FLUSH_PASSES: usize = 8;

/// The most participations one pass submits, which bounds how long it
/// holds the schedule lock.
const MAX_SUBMISSIONS_PER_PASS: usize = 16;

/// The in-memory side of the refresh schedule. It tracks whether a flush is
/// due, runs one automatic flush at a time and publishes the reports. A
/// restart costs one flush.
pub struct RefreshManager {
	/// Bumped by [RefreshManager::mark_dirty].
	generation: watch::Sender<u64>,
	/// The generation and tip of the last successful flush; `None` before
	/// the first.
	flushed: Mutex<Option<(u64, BlockHeight)>>,
	/// Held while an automatic flush runs.
	running: sync::Mutex<()>,
	/// The unlock hash and height of each scheduled participation whose
	/// status the server reported within its margin.
	margin_checked: Mutex<HashMap<UnlockHash, BlockHeight>>,
	reports: watch::Sender<Option<Arc<FlushReport>>>,
}

impl RefreshManager {
	pub(crate) fn new() -> Self {
		Self {
			generation: watch::Sender::new(0),
			flushed: Mutex::new(None),
			running: sync::Mutex::new(()),
			margin_checked: Mutex::new(HashMap::new()),
			reports: watch::Sender::new(None),
		}
	}

	/// Note a change to the refresh inputs, which makes a flush due.
	pub(crate) fn mark_dirty(&self) {
		self.generation.send_modify(|g| *g = g.wrapping_add(1));
	}

	/// The number of changes to the refresh inputs noted so far.
	pub fn generation(&self) -> u64 {
		*self.generation.borrow()
	}

	/// Changes whenever the refresh inputs do.
	pub fn subscribe_changes(&self) -> watch::Receiver<u64> {
		self.generation.subscribe()
	}

	/// The report of the latest flush by the run loop, at shutdown or by
	/// [Wallet::flush_refresh_schedule_if_due].
	pub fn reports(&self) -> watch::Receiver<Option<Arc<FlushReport>>> {
		self.reports.subscribe()
	}

	/// Whether a flush is due at this tip: the refresh inputs changed or the
	/// tip moved since the last flush.
	pub fn flush_due(&self, tip: BlockHeight) -> bool {
		*self.flushed.lock().expect("poisoned") != Some((self.generation(), tip))
	}

	/// Note a successful flush that started at `started_generation` and
	/// `tip`. A flush notes no change itself, so a change noted while it ran
	/// leaves the next flush due.
	fn finish_flush(&self, started_generation: u64, tip: BlockHeight) {
		*self.flushed.lock().expect("poisoned") = Some((started_generation, tip));
	}

	/// Whether the server already reported the status of a scheduled
	/// participation within its margin. In memory only.
	pub(crate) fn margin_checked(&self, unlock_hash: UnlockHash) -> bool {
		self.margin_checked.lock().expect("poisoned").contains_key(&unlock_hash)
	}

	/// Note that the server reported the status of the participation
	/// scheduled at `height`. Forget the ones whose height the tip reached:
	/// every sync checks those.
	pub(crate) fn record_margin_check(
		&self,
		unlock_hash: UnlockHash,
		height: BlockHeight,
		tip: BlockHeight,
	) {
		let mut checked = self.margin_checked.lock().expect("poisoned");
		checked.retain(|_, h| *h > tip);
		checked.insert(unlock_hash, height);
	}
}

/// What a flush did.
#[derive(Debug, Default)]
pub struct FlushReport {
	/// The round states of the participations submitted.
	pub submitted: Vec<RoundStateId>,
	/// The round states removed because a submission replaced them.
	pub replaced: Vec<RoundStateId>,
	/// The participations refused because a round already holds one of
	/// their inputs; the next flush tries them again.
	pub deferred: Vec<Refusal>,
	/// The inputs the server reported unusable, with the height of their
	/// participation. This flush drops them.
	pub excluded: Vec<(VtxoId, Option<BlockHeight>)>,
	/// The participations that failed for any other reason.
	pub failed: Vec<Refusal>,
	/// The scheduled participations still pending
	/// [crate::Config::vtxo_refresh_schedule_grace] blocks past their height.
	/// You exit their VTXOs.
	pub stale: Vec<RoundStateId>,
	/// The pending participations the plan left unaccounted for. Empty
	/// unless the planner has a bug.
	pub uncovered: Vec<RoundStateId>,
	/// The VTXOs over the server's amount limit for one participation. No
	/// refresh can take them, and you exit them.
	pub unrefreshable: Vec<VtxoId>,
	/// The replaced round states that failed to be removed; the next flush
	/// removes them.
	pub cleanup_failed: Vec<(RoundStateId, anyhow::Error)>,
	/// The server disabled round participation, so nothing was scheduled.
	pub rounds_disabled: bool,
	/// Whether the flush stopped at its pass limit with work left.
	pub pass_limit_reached: bool,
}

impl Wallet {
	/// The in-memory side of the refresh schedule.
	pub fn refresh_manager(&self) -> &RefreshManager {
		&self.inner.refresh
	}

	/// Take the cross-process refresh schedule lock. A flush holds it, and
	/// so does an interactive refresh from planning its inputs until it
	/// registers them.
	pub(crate) async fn lock_refresh_schedule(&self) -> anyhow::Result<Box<dyn LockGuard>> {
		self.inner.lock_manager.lock(
			&format!("{}.refresh_schedule", self.fingerprint()),
			REFRESH_SCHEDULE_LOCK_TIMEOUT,
		).await.with_context(|| format!(
			"timed out waiting for the refresh schedule lock (wallet {})", self.fingerprint(),
		))
	}

	/// The planner settings this wallet runs with, given the server's
	/// limits.
	pub(crate) fn planner_config(&self, ark_info: &ArkInfo) -> PlannerConfig {
		let cfg = self.config();
		PlannerConfig {
			expiry_threshold: cfg.vtxo_refresh_expiry_threshold,
			schedule_margin: cfg.vtxo_refresh_schedule_margin,
			freeze: cfg.vtxo_refresh_schedule_freeze(),
			grace: cfg.vtxo_refresh_schedule_grace,
			participation_delta: cfg.vtxo_refresh_participation_delta,
			max_inputs: ark_info.max_round_participation_inputs
				.unwrap_or(MAX_NB_ROUND_PARTICIPATION_INPUTS),
			max_amount: match (ark_info.max_vtxo_amount, ark_info.max_round_amount) {
				(Some(a), Some(b)) => Some(a.min(b)),
				(a, b) => a.or(b),
			},
			exit_margin: cfg.vtxo_exit_margin,
		}
	}

	/// What the wallet holds and what the server has pending, for the
	/// planner. It leaves out the VTXOs in `excluded`, the inputs of a
	/// registered interactive participation, and the VTXOs queued for exit
	/// that `requested` does not name, which stay spendable until their exit
	/// is broadcast.
	pub(crate) async fn refresh_snapshot(
		&self,
		excluded: &HashSet<VtxoId>,
		requested: &[VtxoId],
	) -> anyhow::Result<WalletSnapshot> {
		let (_, ark_info) = self.require_server().await?;
		let tip = self.inner.chain.tip().await?;
		let fee_rate = self.inner.chain.fee_rates().await.fast;
		let round_states = self.pending_round_states().await?;
		let mut left_out = excluded.clone();
		left_out.extend(self.inner.exit.get_exit_vtxo_ids().await.into_iter()
			.filter(|id| !requested.contains(id)));
		left_out.extend(round_states.iter()
			.filter(|s| matches!(s.state().flow,
				RoundFlowState::InteractivePending | RoundFlowState::InteractiveOngoing { .. },
			))
			.flat_map(|s| s.state().participation().inputs.iter().map(|v| v.id())));
		let spendable = self.spendable_vtxos().await?;

		let mut must = spendable.clone();
		RefreshStrategy::must_refresh(self, tip, fee_rate).filter_vtxos(&mut must).await?;
		let must = must.iter().map(|v| v.id()).collect::<HashSet<_>>();
		let mut should = spendable.clone();
		RefreshStrategy::should_refresh_exclusive(self, tip, fee_rate)
			.filter_vtxos(&mut should).await?;
		let should = should.iter().map(|v| v.id()).collect::<HashSet<_>>();

		let vtxos = spendable.iter()
			.filter(|v| !left_out.contains(&v.id()))
			.map(|v| PlanVtxo {
				id: v.id(),
				expiry: v.expiry_height(),
				amount: v.amount(),
				must_refresh: must.contains(&v.id()),
				should_refresh: should.contains(&v.id()),
			})
			.collect();

		let mut pending = Vec::new();
		for stored in round_states {
			let RoundFlowState::NonInteractivePending { scheduled_height, .. } = stored.state().flow
			else {
				continue;
			};
			let participation = stored.state().participation();
			let gone = self.gone_vtxos(&participation.inputs).await?;
			pending.push(PendingParticipation {
				state_id: stored.id(),
				inputs: participation.inputs.iter().map(|v| v.id()).collect(),
				height: scheduled_height,
				dropped: !gone.is_empty() && gone.len() < participation.inputs.len(),
				cosigner_strategy: participation.cosigner_strategy.clone(),
			});
		}

		Ok(WalletSnapshot {
			vtxos,
			pending,
			tip,
			cfg: self.planner_config(&ark_info),
			cosigner_strategy: self.inner.config.cosigner_strategy.clone(),
		})
	}

	/// Make the server hold the scheduled refreshes the planner wants.
	///
	/// Submits each participation the plan has no pending state for, drops
	/// the local record of the ones it replaced, and plans again until
	/// nothing is left. A refused or failed participation waits for the next
	/// flush. An input the server reports unusable is dropped for this flush.
	///
	/// Each pass runs under the cross-process schedule lock, and a flush
	/// waits for any other flush in this process.
	pub async fn flush_refresh_schedule(&self) -> anyhow::Result<FlushReport> {
		let _running = self.inner.refresh.running.lock().await;
		self.flush_refresh_schedule_with(None).await
	}

	/// [Wallet::flush_refresh_schedule] when the refresh inputs changed or
	/// the chain tip moved since the last flush; `None` otherwise.
	///
	/// A call waits for the running flush, then flushes for as long as a
	/// flush is due. The report goes to [RefreshManager::reports].
	pub async fn flush_refresh_schedule_if_due(&self) -> anyhow::Result<Option<Arc<FlushReport>>> {
		let mgr = &self.inner.refresh;
		let _running = mgr.running.lock().await;
		let mut last = None;
		loop {
			let tip = self.inner.chain.tip().await?;
			if !mgr.flush_due(tip) {
				break;
			}
			let report = Arc::new(self.flush_refresh_schedule_with(None).await?);
			mgr.reports.send_replace(Some(report.clone()));
			last = Some(report);
		}
		Ok(last)
	}

	/// [Wallet::flush_refresh_schedule_if_due], then, with the delegated
	/// [AutoRefreshStrategy], a delegated refresh for the next round of the
	/// VTXOs that must be refreshed, if any. The daemon runs this.
	///
	/// The delegated refresh does not wait for a flush to be due: a plain
	/// flush, such as the one [Wallet::sync] ends with, may have taken this
	/// tip already. A VTXO a next-round refresh holds is not due again.
	pub(crate) async fn flush_refresh_schedule_and_maintain_if_due(
		&self,
	) -> anyhow::Result<Option<Arc<FlushReport>>> {
		let last = self.flush_refresh_schedule_if_due().await?;
		if self.config().auto_refresh_strategy != AutoRefreshStrategy::Delegated
			|| self.get_vtxos_to_refresh().await?.is_empty()
		{
			return Ok(last);
		}

		let request = RefreshRequest::Delegated { vtxos: Vec::new() };
		let mgr = &self.inner.refresh;
		let _running = mgr.running.lock().await;
		let report = Arc::new(self.flush_refresh_schedule_with(Some(&request)).await?);
		mgr.reports.send_replace(Some(report.clone()));
		Ok(Some(report))
	}

	/// Keep the refresh schedule up to date until `tip` stops: flush now,
	/// then on each change to the refresh inputs and each new block. The
	/// host drives this future: the wallet spawns nothing and uses no timer.
	/// Errors are logged, and the next change or block tries again.
	pub async fn run_refresh_manager(&self, mut tip: TipSubscription) {
		let mut changes = self.inner.refresh.subscribe_changes();
		loop {
			if let Err(e) = self.flush_refresh_schedule_if_due().await {
				warn!("Error updating the scheduled refreshes: {:#}", e);
			}
			futures::select! {
				changed = changes.changed().fuse() => if changed.is_err() { break },
				changed = tip.changed().fuse() => if changed.is_err() { break },
			}
		}
	}

	/// Flush the refresh schedule a last time, due or not, before the host
	/// stops. The report goes to [RefreshManager::reports].
	pub async fn shutdown_refresh_manager(&self) -> anyhow::Result<Arc<FlushReport>> {
		let _running = self.inner.refresh.running.lock().await;
		let report = Arc::new(self.flush_refresh_schedule_with(None).await?);
		self.inner.refresh.reports.send_replace(Some(report.clone()));
		Ok(report)
	}

	/// The VTXOs an interactive refresh of `vtxos` takes along: those and the
	/// ones that must be refreshed, plus, if that set is not empty, the ones
	/// that should be refreshed. The extra VTXOs leave out the inputs of a
	/// scheduled refresh the server may be running by now, and stop at what
	/// one participation holds.
	///
	/// The requested VTXOs must be spendable, and are all taken, even past
	/// that limit; [Wallet::vtxos_within_participation_limits] picks the ones
	/// that fit. It is an error to request any while the server has disabled
	/// round participation. This only plans: [Wallet::join_next_round_refresh]
	/// also registers the refresh, under the schedule lock.
	pub async fn interactive_refresh_set(&self, vtxos: Vec<VtxoId>) -> anyhow::Result<Vec<VtxoId>> {
		self.check_inputs_spendable(&vtxos).await?;
		let snapshot = self.refresh_snapshot(&HashSet::new(), &vtxos).await?;
		let named = !vtxos.is_empty();
		let request = RefreshRequest::Interactive { vtxos };
		let schedule = plan(&snapshot, Some(&request));
		if named && schedule.rounds_disabled {
			bail!(ROUNDS_DISABLED);
		}
		Ok(schedule.immediate)
	}

	/// The soonest expiring of the spendable `vtxos` that fit the server's
	/// input and amount limits for one round participation. A VTXO over the
	/// amount limit on its own is left out. It is an error to ask for any
	/// while the server has disabled round participation.
	pub async fn vtxos_within_participation_limits(
		&self,
		vtxos: Vec<VtxoId>,
	) -> anyhow::Result<Vec<VtxoId>> {
		let (_, ark_info) = self.require_server().await?;
		let cfg = self.planner_config(&ark_info);
		if !vtxos.is_empty() && cfg.rounds_disabled() {
			bail!(ROUNDS_DISABLED);
		}
		let wanted = vtxos.into_iter().collect::<HashSet<_>>();
		let mut candidates = self.spendable_vtxos().await?.into_iter()
			.filter(|v| wanted.contains(&v.id()))
			.collect::<Vec<_>>();
		candidates.sort_by_key(|v| (v.expiry_height(), v.id()));
		let candidates = candidates.iter().map(|v| (v.id(), v.amount()));
		Ok(planner::fill_within_caps(&cfg, 0, Amount::ZERO, candidates))
	}

	/// Submit a delegated refresh of `vtxos`, for the next round or at
	/// `height`, and bring the rest of the schedule up to date.
	///
	/// For the next round, the VTXOs that must be refreshed come along, plus,
	/// if that set is not empty, the ones that should be refreshed. At a
	/// height, a VTXO already scheduled earlier keeps its schedule. Without
	/// `vtxos`, only what is due goes to the next round, and unusable inputs
	/// are dropped. With them, the submission stands or fails as a whole.
	///
	/// Returns the pending round states that hold the requested VTXOs, or
	/// the submitted ones if none were requested. It is an error if a
	/// requested VTXO ends up in none.
	pub async fn request_delegated_refresh(
		&self,
		vtxos: Vec<VtxoId>,
		height: Option<BlockHeight>,
	) -> anyhow::Result<Vec<StoredRoundState<Unlocked>>> {
		self.check_inputs_spendable(&vtxos).await?;
		if !vtxos.is_empty() {
			let (_, ark_info) = self.require_server().await?;
			if self.planner_config(&ark_info).rounds_disabled() {
				bail!(ROUNDS_DISABLED);
			}
		}
		let request = match height {
			Some(height) => RefreshRequest::Scheduled { vtxos, height },
			None => RefreshRequest::Delegated { vtxos },
		};
		let _running = self.inner.refresh.running.lock().await;
		let mut report = self.flush_refresh_schedule_with(Some(&request)).await?;

		let pending = self.pending_round_states().await?.into_iter()
			.filter(|s| matches!(s.state().flow, RoundFlowState::NonInteractivePending { .. }))
			.collect::<Vec<_>>();
		let holds = |s: &StoredRoundState<Unlocked>, id: &VtxoId| {
			s.state().participation().inputs.iter().any(|v| v.id() == *id)
		};

		// Without VTXOs, report only the next-round submissions.
		if request.vtxos().is_empty() {
			let next_round = pending.into_iter()
				.filter(|s| report.submitted.contains(&s.id()))
				.filter(|s| s.state().scheduled_height().is_none())
				.collect::<Vec<_>>();
			if next_round.is_empty() {
				if let Some(i) = report.failed.iter().position(|r| r.height.is_none()) {
					return Err(report.failed.swap_remove(i).error);
				}
				let excluded = report.excluded.iter()
					.filter(|(_, height)| height.is_none())
					.map(|(id, _)| *id)
					.collect::<Vec<_>>();
				if !excluded.is_empty() {
					warn!("no VTXOs to refresh after exclusions: {:?}", excluded);
					bail!("no VTXOs to refresh after excluding: {:?}", excluded);
				}
			}
			return Ok(next_round);
		}

		// Report the requested submission, even if an earlier participation
		// still holds its VTXOs.
		let own = |inputs: &[VtxoId]| request.vtxos().iter().any(|id| inputs.contains(id));
		if let Some(i) = report.failed.iter().position(|r| own(&r.inputs)) {
			let refusal = report.failed.swap_remove(i);
			return Err(refusal.error.context(format!("failed to refresh VTXOs {:?}", refusal.inputs)));
		}
		if let Some(i) = report.deferred.iter().position(|r| own(&r.inputs)) {
			let refusal = report.deferred.swap_remove(i);
			return Err(refusal.error.context(format!("a round already holds inputs of the \
				requested refresh of {:?}", refusal.inputs)));
		}
		let missing = request.vtxos().iter()
			.filter(|id| !pending.iter().any(|s| holds(s, id)))
			.collect::<Vec<_>>();
		if !missing.is_empty() {
			bail!("VTXOs {:?} did not get a delegated refresh", missing);
		}
		let held = pending.into_iter()
			.filter(|s| request.vtxos().iter().any(|id| holds(s, id)))
			.collect::<Vec<_>>();
		// A requested VTXO already scheduled no later than asked stays in the
		// round state that held it.
		for state in held.iter().filter(|s| !report.submitted.contains(&s.id())) {
			let kept = request.vtxos().iter().filter(|id| holds(state, id)).collect::<Vec<_>>();
			let at = match state.state().scheduled_height() {
				Some(height) => format!("height {}", height),
				None => "the next round".to_owned(),
			};
			trace!("Refresh request left VTXOs {:?} in round state {}, scheduled at {}",
				kept, state.id(), at,
			);
		}
		Ok(held)
	}

	/// [Wallet::flush_refresh_schedule], with a request on top of what the
	/// wallet holds. A participation with a requested VTXO stands or fails as
	/// a whole: no unusable input is dropped from it.
	pub(crate) async fn flush_refresh_schedule_with(
		&self,
		request: Option<&RefreshRequest>,
	) -> anyhow::Result<FlushReport> {
		// Changes made while we run are picked up by the next flush.
		let started_generation = self.inner.refresh.generation();
		let started_tip = self.inner.chain.tip().await?;

		let mut report = FlushReport::default();
		let mut excluded = HashSet::new();
		let mut left_alone = HashSet::<VtxoId>::new();
		let mut submitted_inputs = HashSet::<VtxoId>::new();
		let mut done = false;
		for pass in 0..MAX_FLUSH_PASSES {
			// Held per pass, so a waiting interactive refresh can register
			// its inputs between passes.
			let _guard = self.lock_refresh_schedule().await?;
			let requested = request.map(|r| r.vtxos()).unwrap_or_default();
			let snapshot = self.refresh_snapshot(&excluded, requested).await?;
			if pass == 0 {
				report.stale = snapshot.pending.iter()
					.filter(|p| snapshot.is_stale(p.height))
					.map(|p| p.state_id)
					.collect();
				if !report.stale.is_empty() {
					warn!("Scheduled refreshes {:?} are past their height and the grace period \
						without the server running them; exit their VTXOs", report.stale,
					);
				}
			}
			// A VTXO this flush submitted leaves the request, so the next pass
			// does not open its participation again.
			let narrowed = request.map(|r| {
				let vtxos = r.vtxos().iter()
					.filter(|id| !submitted_inputs.contains(id))
					.copied()
					.collect();
				match r {
					RefreshRequest::Interactive { .. } => RefreshRequest::Interactive { vtxos },
					RefreshRequest::Delegated { .. } => RefreshRequest::Delegated { vtxos },
					RefreshRequest::Scheduled { height, .. } => {
						RefreshRequest::Scheduled { vtxos, height: *height }
					},
				}
			});
			let schedule = plan(&snapshot, narrowed.as_ref());
			if pass == 0 && schedule.rounds_disabled {
				warn!("The server disabled round participation; no refresh is scheduled");
				report.rounds_disabled = true;
			}
			if pass == 0 && !schedule.unrefreshable.is_empty() {
				warn!("VTXOs {:?} are worth more than the server lets one refresh hold; \
					exit them", schedule.unrefreshable,
				);
				report.unrefreshable = schedule.unrefreshable.clone();
			}
			let uncovered = schedule.uncovered(&snapshot);
			if !uncovered.is_empty() {
				error!("Refresh plan leaves pending delegated participations unaccounted \
					for: {:?}", uncovered,
				);
				report.uncovered.extend(uncovered.into_iter()
					.filter(|id| !report.uncovered.contains(id)).collect::<Vec<_>>());
			}
			self.remove_overlapped_pending(&schedule, &mut report).await;

			let mut todo = schedule.participations.iter()
				.filter(|p| p.is_new())
				.filter(|p| !p.inputs.iter().any(|id| left_alone.contains(id)))
				.collect::<Vec<_>>();
			// What the caller asked for goes first, then the next round.
			todo.sort_by_key(|p| {
				(!p.inputs.iter().any(|id| requested.contains(id)), p.height.is_some())
			});
			let capped = todo.len() > MAX_SUBMISSIONS_PER_PASS;
			todo.truncate(MAX_SUBMISSIONS_PER_PASS);
			if todo.is_empty() {
				trace!("Refresh schedule flushed after {} pass(es)", pass);
				done = true;
				break;
			}

			let mut progressed = false;
			for planned in todo {
				match self.submit_planned_participation(planned).await {
					Ok(id) => {
						report.submitted.push(id);
						submitted_inputs.extend(planned.inputs.iter().copied());
						progressed = true;
						for old in planned.supersedes.iter() {
							self.remove_replaced_state(*old, &mut report).await;
						}
					},
					Err(e) => {
						let explicit = request.is_some_and(|r| {
							r.vtxos().iter().any(|id| planned.inputs.contains(id))
						});
						// Only the participation's own inputs can be unusable in it.
						let rejected = rejected_vtxos_from_error(&e).into_iter()
							.filter(|id| planned.inputs.contains(id))
							.collect::<Vec<_>>();
						if !rejected.is_empty() && !explicit {
							warn!("Server rejected {} unusable input(s) of a scheduled \
								refresh ({:?}); scheduling the rest", rejected.len(), rejected,
							);
							report.excluded.extend(rejected.iter().map(|id| (*id, planned.height)));
							excluded.extend(rejected);
							progressed = true;
							continue;
						}
						let in_flight = in_flight_vtxos_from_error(&e);
						if !in_flight.is_empty() {
							info!("A round holds input(s) {:?} of a scheduled refresh; \
								leaving it for the next flush", in_flight,
							);
							left_alone.extend(planned.inputs.iter().copied());
							report.deferred.push(Refusal {
								inputs: planned.inputs.clone(), height: planned.height, error: e,
							});
							continue;
						}
						warn!("Failed to submit a scheduled refresh of {} VTXO(s): {:#}",
							planned.inputs.len(), e,
						);
						left_alone.extend(planned.inputs.iter().copied());
						report.failed.push(Refusal {
							inputs: planned.inputs.clone(), height: planned.height, error: e,
						});
					},
				}
			}
			// A refused participation is left alone, so the next pass tries the
			// ones this pass did not reach.
			if !progressed && !capped {
				done = true;
				break;
			}
		}
		if !done {
			warn!("Refresh schedule flush stopped after {} passes with work left", MAX_FLUSH_PASSES);
			report.pass_limit_reached = true;
		}

		self.inner.refresh.finish_flush(started_generation, started_tip);
		Ok(report)
	}

	/// Submit one planned participation to the server, with its own cosigner
	/// strategy: a resubmission keeps the one it was first submitted with,
	/// also after the configured one changed. This checks again that the
	/// inputs are spendable.
	async fn submit_planned_participation(
		&self,
		planned: &PlannedParticipation,
	) -> anyhow::Result<RoundStateId> {
		let mut participation = self.inner_build_refresh_participation(
			planned.inputs.iter().copied(), planned.height,
		).await?.context("a scheduled refresh needs at least one input")?;
		participation.cosigner_strategy = planned.cosigner_strategy.clone();
		match planned.height {
			Some(h) => debug!("Scheduling a delegated refresh of {} VTXO(s) at height {}",
				planned.inputs.len(), h),
			None => debug!("Submitting a delegated refresh of {} VTXO(s) for the next round",
				planned.inputs.len()),
		}
		// A scheduled refresh gets its movement once the server has run it.
		// A refresh for the next round is an action taken now.
		let movement = planned.height.is_none().then_some(RoundMovement::Refresh);
		let state = self.submit_delegated_participation(participation, movement, planned.height)
			.await?;
		Ok(state.id())
	}

	/// Drop the local record of a pending delegated participation that a new
	/// submission over one of its inputs replaced. Its movement ends canceled.
	///
	/// Returns whether there was a pending delegated state to remove.
	async fn remove_superseded_round_state(&self, id: RoundStateId) -> anyhow::Result<bool> {
		let state = match self.lock_wait_round_state(id).await? {
			Some(s) => s,
			None => return Ok(false),
		};
		if !matches!(state.state().flow, RoundFlowState::NonInteractivePending { .. }) {
			warn!("Round state #{} was replaced by a new submission but is {}; leaving it",
				id, state.state().flow_kind(),
			);
			return Ok(false);
		}
		if let Some(movement_id) = state.state().movement_id {
			self.inner.movements.finish_movement(movement_id, MovementStatus::Canceled).await
				.context("failed to cancel the movement of a replaced participation")?;
		}
		self.inner.db.remove_round_state(&state).await
			.context("failed to remove a replaced round state")?;
		debug!("Removed round state #{}, replaced by a new submission", id);
		Ok(true)
	}

	/// [Wallet::remove_superseded_round_state], with the outcome recorded in
	/// `report`.
	async fn remove_replaced_state(&self, id: RoundStateId, report: &mut FlushReport) {
		match self.remove_superseded_round_state(id).await {
			Ok(true) => report.replaced.push(id),
			Ok(false) => {},
			Err(e) => {
				warn!("Failed to remove replaced round state #{}: {:#}", id, e);
				report.cleanup_failed.push((id, e));
			},
		}
	}

	/// Drop the pending delegated states the plan found overlapped. A crash
	/// between a resubmission and its cleanup leaves both states pending, and
	/// the planner gives every shared input to the later one.
	async fn remove_overlapped_pending(&self, schedule: &RefreshSchedule, report: &mut FlushReport) {
		for id in schedule.overlapped.iter().copied() {
			info!("Pending delegated participation #{} was replaced by a later submission \
				over its inputs; removing it", id,
			);
			self.remove_replaced_state(id, report).await;
		}
	}
}

#[cfg(test)]
mod test {
	use super::*;

	use bitcoin::hashes::Hash;

	#[cfg_attr(not(target_arch = "wasm32"), test)]
	#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
	fn a_change_noted_during_a_flush_leaves_the_next_one_due() {
		let mgr = RefreshManager::new();
		let tip = BlockHeight::new(100);
		assert!(mgr.flush_due(tip), "the first flush is due");

		let started = mgr.generation();
		mgr.finish_flush(started, tip);
		assert!(!mgr.flush_due(tip));
		assert!(mgr.flush_due(BlockHeight::new(101)), "a new block makes one due");

		let started = mgr.generation();
		mgr.mark_dirty();
		mgr.finish_flush(started, tip);
		assert!(mgr.flush_due(tip));
	}

	#[cfg_attr(not(target_arch = "wasm32"), test)]
	#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
	fn a_margin_check_is_forgotten_once_the_tip_reaches_its_height() {
		let mgr = RefreshManager::new();
		let early = UnlockHash::from_byte_array([1; 32]);
		let late = UnlockHash::from_byte_array([2; 32]);
		assert!(!mgr.margin_checked(early), "not asked yet");

		mgr.record_margin_check(early, BlockHeight::new(110), BlockHeight::new(100));
		assert!(mgr.margin_checked(early));

		// At tip 110 the early one is checked on every sync anyway.
		mgr.record_margin_check(late, BlockHeight::new(120), BlockHeight::new(110));
		assert!(!mgr.margin_checked(early));
		assert!(mgr.margin_checked(late));
	}
}
