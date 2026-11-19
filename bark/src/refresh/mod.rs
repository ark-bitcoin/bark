//! Scheduled delegated refreshes.
//!
//! The wallet keeps a delegated refresh scheduled for every spendable VTXO,
//! before its expiry, so an offline wallet still gets its VTXOs refreshed.
//! An online wallet refreshes them itself first, in the must-refresh window.
//!
//! The [planner] decides what the server must hold; it is pure and tested
//! on its own. [Wallet::flush_refresh_schedule] makes the server hold it: it
//! submits the participations the planner wants and drops the local record
//! of the ones they replace. The schedule itself is not stored anywhere: it
//! is the set of pending delegated round states, so a crash between a
//! submission and its cleanup is repaired by the next flush.

pub mod planner;

pub use planner::{
	PlannedParticipation, PendingParticipation, PlanVtxo, PlannerConfig, RefreshRequest,
	RefreshSchedule, WalletSnapshot, plan,
};

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::Duration;

use anyhow::{bail, Context};
use bitcoin::Amount;
use log::{debug, error, info, trace, warn};
use tokio::sync::{self, watch};

use ark::{ArkInfo, VtxoId};
use bitcoin_ext::BlockHeight;
use server_rpc::MAX_NB_ROUND_PARTICIPATION_INPUTS;

use crate::Wallet;
use crate::lock_manager::LockGuard;
use crate::movement::MovementStatus;
use crate::persist::models::{RoundStateId, StoredRoundState, Unlocked};
use crate::round::RoundFlowState;
use crate::subsystem::RoundMovement;
use crate::utils::{in_flight_vtxos_from_error, rejected_vtxos_from_error};
use crate::vtxo::{FilterVtxos, RefreshStrategy};

/// The error of a refresh while the server has disabled round participation.
pub(crate) const ROUNDS_DISABLED: &str = "the server has disabled round participation";

/// How long a flush waits for the schedule lock another process holds.
const REFRESH_SCHEDULE_LOCK_TIMEOUT: Duration = Duration::from_secs(30);

/// A flush re-plans after acting, since a submission changes what is
/// pending; this bounds the passes.
const MAX_FLUSH_PASSES: usize = 8;

/// The in-memory side of the refresh schedule: whether something changed
/// since the last flush. The schedule itself lives in the pending delegated
/// round states.
pub struct RefreshManager {
	needs_flush: AtomicBool,
	/// The chain tip the last flush ran at; zero before the first.
	last_flush_tip: AtomicU32,
}

impl RefreshManager {
	/// A fresh manager wants a flush: whatever the wallet holds may not be
	/// scheduled yet.
	pub(crate) fn new() -> Self {
		Self {
			needs_flush: AtomicBool::new(true),
			last_flush_tip: AtomicU32::new(0),
		}
	}

	/// Note that the next flush has work: a VTXO was stored, or a pending
	/// delegated participation went away.
	pub fn mark_dirty(&self) {
		self.needs_flush.store(true, Ordering::Relaxed);
	}

	/// Whether something changed since the last flush.
	pub fn needs_flush(&self) -> bool {
		self.needs_flush.load(Ordering::Relaxed)
	}

	/// Whether a flush is due at this tip: something changed, or the tip
	/// moved, which can make a deferred participation submittable.
	pub fn flush_due(&self, tip: BlockHeight) -> bool {
		self.needs_flush() || self.last_flush_tip.load(Ordering::Relaxed) != tip.to_u32()
	}

	fn start_flush(&self, tip: BlockHeight) {
		self.needs_flush.store(false, Ordering::Relaxed);
		self.last_flush_tip.store(tip.to_u32(), Ordering::Relaxed);
	}
}

/// What a flush did.
#[derive(Debug, Default)]
pub struct FlushReport {
	/// The round states of the participations submitted.
	pub submitted: Vec<RoundStateId>,
	/// The round states removed because a submission replaced them.
	pub replaced: Vec<RoundStateId>,
	/// The participations the server refused because a round already holds one of
	/// their inputs, with the rejection; the next flush tries them again.
	pub deferred: Vec<(Vec<VtxoId>, anyhow::Error)>,
	/// The inputs the server reported unusable, dropped for this flush.
	pub excluded: Vec<VtxoId>,
	/// The participations that failed to be submitted for any other reason, with
	/// the error.
	pub failed: Vec<(Vec<VtxoId>, anyhow::Error)>,
}

impl FlushReport {
	/// Whether every participation the planner wanted got submitted.
	pub fn is_complete(&self) -> bool {
		self.deferred.is_empty() && self.failed.is_empty()
	}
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

		let pending = round_states.into_iter()
			.filter_map(|stored| match stored.state().flow {
				RoundFlowState::NonInteractivePending { scheduled_height, .. } => {
					Some(PendingParticipation {
						state_id: stored.id(),
						inputs: stored.state().participation().inputs.iter()
							.map(|v| v.id()).collect(),
						height: scheduled_height,
					})
				},
				_ => None,
			})
			.collect();

		Ok(WalletSnapshot { vtxos, pending, tip, cfg: self.planner_config(&ark_info) })
	}

	/// Make the server hold the scheduled refreshes the planner wants.
	///
	/// Submits each participation the plan has no pending state for, drops
	/// the local record of the ones it replaced, and plans again until
	/// nothing is left. A refused or failed participation waits for the next
	/// flush. An input the server reports unusable is dropped for this flush.
	///
	/// Only one flush runs at a time per wallet, across processes.
	pub async fn flush_refresh_schedule(&self) -> anyhow::Result<FlushReport> {
		self.flush_refresh_schedule_with(None).await
	}

	/// [Wallet::flush_refresh_schedule] when something changed since the
	/// last flush or the chain tip moved; `None` otherwise.
	pub async fn flush_refresh_schedule_if_due(&self) -> anyhow::Result<Option<FlushReport>> {
		let tip = self.inner.chain.tip().await?;
		if !self.inner.refresh.flush_due(tip) {
			return Ok(None);
		}
		Ok(Some(self.flush_refresh_schedule().await?))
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
		let mut report = self.flush_refresh_schedule_with(Some(&request)).await?;

		let pending = self.pending_round_states().await?.into_iter()
			.filter(|s| matches!(s.state().flow, RoundFlowState::NonInteractivePending { .. }))
			.collect::<Vec<_>>();
		let holds = |s: &StoredRoundState<Unlocked>, id: &VtxoId| {
			s.state().participation().inputs.iter().any(|v| v.id() == *id)
		};

		if request.vtxos().is_empty() {
			if report.submitted.is_empty() {
				if let Some((_, e)) = report.failed.pop() {
					return Err(e);
				}
				if !report.excluded.is_empty() {
					warn!("no VTXOs to refresh after exclusions: {:?}", report.excluded);
					bail!("no VTXOs to refresh after excluding: {:?}", report.excluded);
				}
			}
			return Ok(pending.into_iter().filter(|s| report.submitted.contains(&s.id())).collect());
		}

		// The submission the request asked for is what the caller hears
		// about, even when an earlier participation still holds the VTXOs.
		let own = |inputs: &[VtxoId]| request.vtxos().iter().any(|id| inputs.contains(id));
		if let Some(i) = report.failed.iter().position(|(inputs, _)| own(inputs)) {
			let (inputs, e) = report.failed.swap_remove(i);
			return Err(e.context(format!("failed to refresh VTXOs {:?}", inputs)));
		}
		if let Some(i) = report.deferred.iter().position(|(inputs, _)| own(inputs)) {
			let (inputs, e) = report.deferred.swap_remove(i);
			return Err(e.context(format!("a round already holds inputs of the requested \
				refresh of {:?}", inputs)));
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
		let _guard = self.lock_refresh_schedule().await?;
		// Changes made while we run are picked up by the next flush.
		self.inner.refresh.start_flush(self.inner.chain.tip().await?);

		let mut report = FlushReport::default();
		let mut excluded = HashSet::new();
		let mut left_alone = HashSet::<VtxoId>::new();
		for pass in 0..MAX_FLUSH_PASSES {
			let requested = request.map(|r| r.vtxos()).unwrap_or_default();
			let snapshot = self.refresh_snapshot(&excluded, requested).await?;
			let schedule = plan(&snapshot, request);
			let uncovered = schedule.uncovered(&snapshot);
			if !uncovered.is_empty() {
				error!("Refresh plan leaves pending delegated participations unaccounted \
					for: {:?}", uncovered,
				);
			}
			self.remove_overlapped_pending(&snapshot, &schedule, &mut report).await;

			let todo = schedule.participations.iter()
				.filter(|b| b.is_new())
				.filter(|b| !b.inputs.iter().any(|id| left_alone.contains(id)))
				.collect::<Vec<_>>();
			if todo.is_empty() {
				trace!("Refresh schedule flushed after {} pass(es)", pass);
				break;
			}

			let mut progressed = false;
			for planned in todo {
				match self.submit_planned_participation(planned).await {
					Ok(id) => {
						report.submitted.push(id);
						progressed = true;
						for old in planned.supersedes.iter() {
							match self.remove_superseded_round_state(*old).await {
								Ok(true) => report.replaced.push(*old),
								Ok(false) => {},
								Err(e) => warn!("Failed to remove round state #{} replaced by \
									#{}: {:#}", old, id, e,
								),
							}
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
							report.excluded.extend(rejected.iter().copied());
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
							report.deferred.push((planned.inputs.clone(), e));
							continue;
						}
						warn!("Failed to submit a scheduled refresh of {} VTXO(s): {:#}",
							planned.inputs.len(), e,
						);
						left_alone.extend(planned.inputs.iter().copied());
						report.failed.push((planned.inputs.clone(), e));
					},
				}
			}
			if !progressed {
				break;
			}
		}

		Ok(report)
	}

	/// Submit one planned participation to the server. This checks again
	/// that the inputs are spendable.
	async fn submit_planned_participation(
		&self,
		planned: &PlannedParticipation,
	) -> anyhow::Result<RoundStateId> {
		let participation = self.inner_build_refresh_participation(
			planned.inputs.iter().copied(), planned.height,
		).await?.context("a scheduled refresh needs at least one input")?;
		match planned.height {
			Some(h) => debug!("Scheduling a delegated refresh of {} VTXO(s) at height {}",
				planned.inputs.len(), h),
			None => debug!("Submitting a delegated refresh of {} VTXO(s) for the next round",
				planned.inputs.len()),
		}
		// A scheduled refresh gets its movement once the server has run it.
		// A refresh for the next round is an action taken now.
		let movement = planned.height.is_none().then_some(RoundMovement::Refresh);
		let state = self.join_delegated_round(participation, movement, planned.height).await?;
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

	/// Drop pending delegated states a later submission fully covers: after
	/// a crash between a resubmission and its cleanup, both the old and the
	/// new state are pending while the server only holds the new one. The
	/// planner gives every shared input to the later state, so an older one
	/// with nothing left is gone on the server.
	async fn remove_overlapped_pending(
		&self,
		snapshot: &WalletSnapshot,
		schedule: &RefreshSchedule,
		report: &mut FlushReport,
	) {
		let spendable = snapshot.vtxos.iter().map(|v| v.id).collect::<HashSet<_>>();
		let covered = schedule.participations.iter()
			.flat_map(|b| b.matches.iter().chain(b.supersedes.iter()))
			.copied()
			.collect::<HashSet<_>>();
		for pending in snapshot.pending.iter() {
			if covered.contains(&pending.state_id) || snapshot.is_frozen(pending.height) {
				continue;
			}
			let live = pending.inputs.iter()
				.filter(|id| spendable.contains(id))
				.collect::<Vec<_>>();
			if live.is_empty() {
				continue;
			}
			let overlapped = live.iter().all(|id| snapshot.pending.iter().any(|other| {
				other.state_id.0 > pending.state_id.0 && other.inputs.contains(id)
			}));
			if !overlapped {
				continue;
			}
			info!("Pending delegated participation #{} was replaced by a later submission \
				over all its inputs; removing it", pending.state_id,
			);
			match self.remove_superseded_round_state(pending.state_id).await {
				Ok(true) => report.replaced.push(pending.state_id),
				Ok(false) => {},
				Err(e) => warn!("Failed to remove overlapped round state #{}: {:#}",
					pending.state_id, e,
				),
			}
		}
	}
}

