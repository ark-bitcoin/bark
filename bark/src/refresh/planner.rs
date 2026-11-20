//! The planner of scheduled delegated refreshes.
//!
//! [plan] maps a [WalletSnapshot] to a [RefreshSchedule]: the delegated
//! participations the server must hold. It is pure, with no I/O and no clock,
//! so the wallet runs it on every sync and acts only on what differs from the
//! pending state.
//!
//! Every pending participation stands as it is, as a [PlannedParticipation]
//! that `matches` it. The VTXOs none of them holds get scheduled.
//!
//! Each planned participation has a single output, so its inputs stay under
//! the server's input cap and their sum under the most one output may hold.

use std::collections::{HashMap, HashSet};

use bitcoin::Amount;

use ark::VtxoId;
use bitcoin_ext::{BlockDelta, BlockHeight};

use crate::persist::models::RoundStateId;

/// The settings the planner works from, taken from the wallet config
/// and the server's limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlannerConfig {
	/// [crate::Config::vtxo_refresh_expiry_threshold]
	pub expiry_threshold: BlockDelta,
	/// [crate::Config::vtxo_refresh_schedule_margin]
	pub schedule_margin: BlockDelta,
	/// [crate::Config::vtxo_refresh_schedule_freeze]
	pub freeze: BlockDelta,
	/// [crate::Config::vtxo_refresh_schedule_grace]
	pub grace: BlockDelta,
	/// [crate::Config::vtxo_refresh_participation_delta]
	pub participation_delta: BlockDelta,
	/// The most inputs one scheduled participation may have.
	pub max_inputs: usize,
	/// The most the inputs of one participation may sum to, within the
	/// server's maximum VTXO and round amounts. `None` means no limit.
	pub max_amount: Option<Amount>,
	/// [crate::Config::vtxo_exit_margin]
	pub exit_margin: BlockDelta,
}

impl PlannerConfig {
	/// Whether the server disabled round participation, with a maximum
	/// round amount of zero.
	pub fn rounds_disabled(&self) -> bool {
		self.max_amount == Some(Amount::ZERO)
	}
}

/// A spendable VTXO as the planner sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlanVtxo {
	pub id: VtxoId,
	pub expiry: BlockHeight,
	pub amount: Amount,
}

/// A delegated participation the server holds, as recorded by a pending
/// round state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingParticipation {
	pub state_id: RoundStateId,
	pub inputs: Vec<VtxoId>,
	/// The height it is scheduled for; `None` for the next round.
	pub height: Option<BlockHeight>,
}

/// What the wallet holds and what the server has pending, at one chain tip.
#[derive(Debug, Clone)]
pub struct WalletSnapshot {
	pub vtxos: Vec<PlanVtxo>,
	pub pending: Vec<PendingParticipation>,
	pub tip: BlockHeight,
	pub cfg: PlannerConfig,
}

/// A delegated participation the server must hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedParticipation {
	pub inputs: Vec<VtxoId>,
	/// The height to schedule it for; `None` for the next round.
	pub height: Option<BlockHeight>,
	/// The pending participation this one already is: nothing to submit.
	pub matches: Option<RoundStateId>,
}

impl PlannedParticipation {
	/// A participation to submit.
	fn new(inputs: Vec<VtxoId>, height: Option<BlockHeight>) -> PlannedParticipation {
		PlannedParticipation { inputs, height, matches: None }
	}

	/// The participation the pending state `id` already is.
	fn matching(
		inputs: Vec<VtxoId>,
		height: Option<BlockHeight>,
		id: RoundStateId,
	) -> PlannedParticipation {
		PlannedParticipation { inputs, height, matches: Some(id) }
	}

	/// Whether this participation must be submitted to the server.
	pub fn is_new(&self) -> bool {
		self.matches.is_none()
	}
}

/// The outcome of planning: the participations the server must hold.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RefreshSchedule {
	pub participations: Vec<PlannedParticipation>,
	/// The VTXOs worth more than [PlannerConfig::max_amount] on their own,
	/// left out of the schedule.
	pub unrefreshable: Vec<VtxoId>,
	/// The server disabled rounds. Nothing is planned and the pending
	/// participations stand.
	pub rounds_disabled: bool,
}

impl WalletSnapshot {
	/// The height a VTXO is scheduled at when nothing else decides it:
	/// `schedule_margin` blocks into its must-refresh window.
	fn auto_height(&self, expiry: BlockHeight) -> BlockHeight {
		let before_expiry = self.cfg.expiry_threshold.saturating_sub(self.cfg.schedule_margin);
		expiry.saturating_sub(before_expiry)
	}

	/// The height an unassigned VTXO is scheduled at. Past its auto height, a
	/// VTXO gets the margin, capped to leave the server its grace and the
	/// wallet its exit margin. `None` if no room is left: the next round.
	fn due_height(&self, expiry: BlockHeight) -> Option<BlockHeight> {
		let auto = self.auto_height(expiry);
		if auto > self.tip {
			return Some(auto);
		}
		let latest = expiry.saturating_sub(self.cfg.exit_margin).saturating_sub(self.cfg.grace);
		let runway = (self.tip + self.cfg.schedule_margin).min(latest);
		if runway > self.tip {
			Some(runway)
		} else {
			None
		}
	}
}

/// Whether `total` fits within the amount cap of one participation.
fn within_amount(cfg: &PlannerConfig, total: Amount) -> bool {
	cfg.max_amount.is_none_or(|max| total <= max)
}

/// The sum of `amounts`, saturating rather than overflowing.
fn sum_amounts(amounts: impl IntoIterator<Item = Amount>) -> Amount {
	amounts.into_iter().fold(Amount::ZERO, |acc, a| acc.checked_add(a).unwrap_or(Amount::MAX))
}

/// The earliest and latest expiry of the VTXOs scheduled together. All
/// refresh at the height the earliest needs, so the spread is how early the
/// latest refreshes.
#[derive(Debug, Clone, Copy)]
struct Span {
	earliest: BlockHeight,
	latest: BlockHeight,
}

impl Span {
	fn at(expiry: BlockHeight) -> Span {
		Span { earliest: expiry, latest: expiry }
	}

	fn union(self, other: Span) -> Span {
		Span {
			earliest: self.earliest.min(other.earliest),
			latest: self.latest.max(other.latest),
		}
	}

	fn fits(self, delta: BlockDelta) -> bool {
		self.latest <= self.earliest + delta
	}
}

/// Unassigned VTXOs close in expiry, scheduled together.
struct Cluster {
	inputs: Vec<VtxoId>,
	height: BlockHeight,
	span: Span,
	amount: Amount,
}

/// The VTXOs no participation holds yet, sorted by how they get scheduled.
struct Unassigned {
	/// VTXOs close in expiry, scheduled together.
	clusters: Vec<Cluster>,
	/// VTXOs with no room left before their expiry, for the next round.
	due_now: Vec<VtxoId>,
}

/// The schedule as [plan] builds it. The pending participations are not in it:
/// they stay on the [Planner], unchanged.
#[derive(Default)]
struct Draft {
	/// The new participations to submit.
	fresh: Vec<PlannedParticipation>,
}

/// What [plan] reads: the snapshot, its VTXOs by id and the pending
/// participations. No step changes it.
struct Planner<'a> {
	snapshot: &'a WalletSnapshot,
	cfg: &'a PlannerConfig,
	vtxos: HashMap<VtxoId, &'a PlanVtxo>,
	/// The pending participations, which all stand as they are.
	frozen: Vec<PlannedParticipation>,
}

impl<'a> Planner<'a> {
	fn new(snapshot: &'a WalletSnapshot) -> Planner<'a> {
		let vtxos = snapshot.vtxos.iter().map(|v| (v.id, v)).collect::<HashMap<_, _>>();
		let frozen = snapshot.pending.iter()
			.map(|p| PlannedParticipation::matching(p.inputs.clone(), p.height, p.state_id))
			.collect();
		Planner { snapshot, cfg: &snapshot.cfg, vtxos, frozen }
	}

	/// Whether a VTXO is scheduled at all. A VTXO over the amount cap is
	/// left out.
	fn plannable(&self, v: &PlanVtxo) -> bool {
		within_amount(self.cfg, v.amount)
	}

	/// The inputs of the frozen participations.
	fn frozen_inputs(&self) -> HashSet<VtxoId> {
		self.frozen.iter().flat_map(|p| p.inputs.iter().copied()).collect()
	}

	/// Next-round participations for `ids`, in order, split into runs within
	/// the input and amount caps. A VTXO over the amount cap alone gets its
	/// own run.
	fn next_round(&self, ids: &[VtxoId]) -> Vec<PlannedParticipation> {
		let mut runs = Vec::<(Vec<VtxoId>, Amount)>::new();
		for id in ids {
			let a = self.vtxos[id].amount;
			match runs.last_mut() {
				Some((run, total)) if run.len() < self.cfg.max_inputs
					&& within_amount(self.cfg, sum_amounts([*total, a])) =>
				{
					run.push(*id);
					*total = sum_amounts([*total, a]);
				},
				_ => runs.push((vec![*id], a)),
			}
		}
		runs.into_iter().map(|(run, _)| PlannedParticipation::new(run, None)).collect()
	}

	/// Sort the VTXOs no participation holds yet, soonest expiry first. One
	/// with no room left goes in the next round. The others form clusters: a
	/// VTXO joins the last cluster while its expiry spread stays within the
	/// participation delta and the caps allow.
	fn unassigned(&self, draft: &Draft) -> Unassigned {
		let placed = draft.placed();
		let frozen_inputs = self.frozen_inputs();
		let mut unassigned = self.snapshot.vtxos.iter()
			.filter(|v| !placed.contains(&v.id) && !frozen_inputs.contains(&v.id))
			.filter(|v| self.plannable(v))
			.map(|v| (v.expiry, v.id))
			.collect::<Vec<_>>();
		unassigned.sort();
		let cfg = self.cfg;
		let mut clusters = Vec::<Cluster>::new();
		let mut due_now = Vec::new();
		for (expiry, id) in unassigned {
			let Some(due) = self.snapshot.due_height(expiry) else {
				due_now.push(id);
				continue;
			};
			let amount = self.vtxos[&id].amount;
			if let Some(cluster) = clusters.last_mut()
				&& cluster.span.union(Span::at(expiry)).fits(cfg.participation_delta)
				&& cluster.inputs.len() < cfg.max_inputs
				&& within_amount(cfg, sum_amounts([cluster.amount, amount]))
			{
				cluster.inputs.push(id);
				cluster.height = cluster.height.min(due);
				cluster.span = cluster.span.union(Span::at(expiry));
				cluster.amount = sum_amounts([cluster.amount, amount]);
			} else {
				clusters.push(Cluster { inputs: vec![id], height: due, span: Span::at(expiry), amount });
			}
		}
		Unassigned { clusters, due_now }
	}
}

impl Draft {
	/// The VTXOs the draft's participations hold.
	fn placed(&self) -> HashSet<VtxoId> {
		self.fresh.iter().flat_map(|p| p.inputs.iter().copied())
			.collect()
	}

	/// The schedule: the pending participations as they are, then the new ones.
	fn finish(self, planner: &Planner) -> RefreshSchedule {
		let Draft { fresh } = self;
		let mut participations = planner.frozen.clone();
		participations.extend(fresh);

		// The frozen participations stand as they are: another participation
		// holding one of their inputs would make the server drop them.
		debug_assert!({
			let frozen_inputs = planner.frozen_inputs();
			participations[planner.frozen.len()..].iter()
				.all(|p| p.inputs.iter().all(|id| !frozen_inputs.contains(id)))
		}, "a frozen participation shares an input with the schedule");

		let placed = participations.iter()
			.flat_map(|p| p.inputs.iter().copied())
			.collect::<HashSet<_>>();
		let mut unrefreshable = planner.snapshot.vtxos.iter()
			.filter(|v| !planner.plannable(v) && !placed.contains(&v.id))
			.map(|v| v.id)
			.collect::<Vec<_>>();
		unrefreshable.sort();

		RefreshSchedule { participations, unrefreshable, rounds_disabled: false }
	}
}

/// Compute the [RefreshSchedule] for a snapshot.
pub fn plan(snapshot: &WalletSnapshot) -> RefreshSchedule {
	if snapshot.cfg.rounds_disabled() {
		let participations = snapshot.pending.iter()
			.map(|p| PlannedParticipation::matching(p.inputs.clone(), p.height, p.state_id))
			.collect();
		return RefreshSchedule { participations, rounds_disabled: true, ..Default::default() };
	}
	let planner = Planner::new(snapshot);
	let mut draft = Draft::default();
	let Unassigned { clusters, due_now } = planner.unassigned(&draft);
	for cluster in clusters {
		draft.fresh.push(PlannedParticipation::new(cluster.inputs, Some(cluster.height)));
	}
	draft.fresh.extend(planner.next_round(&due_now));
	draft.finish(&planner)
}
