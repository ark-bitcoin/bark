//! The planner of scheduled delegated refreshes.
//!
//! [plan] maps a [WalletSnapshot] to a [RefreshSchedule]: the delegated
//! participations the server must hold, and the VTXOs a caller refreshes right
//! away. It is pure, with no I/O and no clock, so the wallet runs it on every
//! sync and acts only on what differs from the pending state.
//!
//! A pending participation changes only for a request naming its inputs, a
//! lost input, a VTXO joining it, a rider leaving it for an earlier one, or an
//! earlier height. It is never dropped. A changed one gets a
//! [PlannedParticipation] that `supersedes` it, and an unchanged one a
//! participation that `matches` it. One a later participation took every
//! input of is `overlapped`. Every pending participation with a spendable
//! input gets one of these three outcomes.
//!
//! Each planned participation has a single output, so its inputs stay under
//! the server's input cap and their sum under the most one output may hold.
//!
//! A VTXO only moves between participations requiring the same cosigners,
//! unless a request names it.

use std::collections::{BTreeMap, HashMap, HashSet};

use bitcoin::Amount;

use ark::VtxoId;
use ark::cosigner::CosignerStrategy;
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
	/// It meets the must-refresh criteria of
	/// [crate::vtxo::RefreshStrategy::must_refresh].
	pub must_refresh: bool,
	/// It meets the should-refresh criteria of
	/// [crate::vtxo::RefreshStrategy::should_refresh_exclusive].
	pub should_refresh: bool,
}

/// A delegated participation the server holds, as recorded by a pending
/// round state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingParticipation {
	pub state_id: RoundStateId,
	pub inputs: Vec<VtxoId>,
	/// The height it is scheduled for; `None` for the next round.
	pub height: Option<BlockHeight>,
	/// Some of its inputs, not all, are spent, exited or gone, so the server
	/// dropped it.
	pub dropped: bool,
	pub cosigner_strategy: CosignerStrategy,
}

/// What the wallet holds and what the server has pending, at one chain tip.
#[derive(Debug, Clone)]
pub struct WalletSnapshot {
	pub vtxos: Vec<PlanVtxo>,
	pub pending: Vec<PendingParticipation>,
	pub tip: BlockHeight,
	pub cfg: PlannerConfig,
	/// The strategy of a new participation: the configured one.
	pub cosigner_strategy: CosignerStrategy,
}

/// What a caller asks for: these VTXOs, refreshed this way.
///
/// The named VTXOs are taken whatever their state, even out of a
/// participation a round holds. The server then refuses the submission.
#[derive(Debug, Clone)]
pub enum RefreshRequest {
	/// The caller joins the next round itself. [RefreshSchedule::immediate]
	/// gets the VTXOs and the must-refresh ones, plus the should-refresh ones
	/// if that set is not empty, even out of a pending participation, up to
	/// the caps of one participation. The requested VTXOs are always taken.
	Interactive { vtxos: Vec<VtxoId> },
	/// Next-round delegated participations, submitted by the flush. They get
	/// the VTXOs and the must-refresh ones, plus the should-refresh ones if
	/// that set is not empty, even out of a pending participation that is not
	/// frozen.
	Delegated { vtxos: Vec<VtxoId> },
	/// A delegated participation scheduled at `height`. A VTXO already
	/// scheduled earlier keeps its schedule; a height at or below the tip
	/// means the next round.
	Scheduled { vtxos: Vec<VtxoId>, height: BlockHeight },
}

impl RefreshRequest {
	/// The VTXOs the request names.
	pub fn vtxos(&self) -> &[VtxoId] {
		match self {
			Self::Interactive { vtxos }
			| Self::Delegated { vtxos }
			| Self::Scheduled { vtxos, .. } => vtxos,
		}
	}
}

/// A delegated participation the server must hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedParticipation {
	pub inputs: Vec<VtxoId>,
	/// The height to schedule it for; `None` for the next round.
	pub height: Option<BlockHeight>,
	/// The pending participation this one already is: nothing to submit.
	pub matches: Option<RoundStateId>,
	/// The pending participations sharing an input with this one. The server
	/// drops them when it accepts this one. Two planned participations can
	/// name the same one.
	pub supersedes: Vec<RoundStateId>,
	pub cosigner_strategy: CosignerStrategy,
}

impl PlannedParticipation {
	/// The participation a pending one already is.
	fn matching(pending: &PendingParticipation) -> PlannedParticipation {
		PlannedParticipation {
			inputs: pending.inputs.clone(),
			height: pending.height,
			matches: Some(pending.state_id),
			supersedes: Vec::new(),
			cosigner_strategy: pending.cosigner_strategy.clone(),
		}
	}

	/// Whether this participation must be submitted to the server.
	pub fn is_new(&self) -> bool {
		self.matches.is_none()
	}
}

/// The outcome of planning: the participations the server must hold and
/// the VTXOs the caller refreshes right away.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RefreshSchedule {
	pub participations: Vec<PlannedParticipation>,
	/// The VTXOs an interactive request refreshes right away; empty otherwise.
	pub immediate: Vec<VtxoId>,
	/// The pending participations a later one took every spendable input
	/// of. The server already dropped them.
	pub overlapped: Vec<RoundStateId>,
	/// The VTXOs worth more than [PlannerConfig::max_amount] on their own,
	/// left out of the schedule.
	pub unrefreshable: Vec<VtxoId>,
	/// The server disabled rounds. Nothing is planned and the pending
	/// participations stand.
	pub rounds_disabled: bool,
}

impl RefreshSchedule {
	/// The pending participations with a spendable input that the schedule
	/// does not account for.
	///
	/// Always empty for a schedule from [plan]; it guards the code that acts
	/// on one.
	pub fn uncovered(&self, snapshot: &WalletSnapshot) -> Vec<RoundStateId> {
		// The caller refreshes the immediate VTXOs, so the server drops the
		// participation holding them.
		let spendable = snapshot.vtxos.iter().map(|v| v.id)
			.filter(|id| !self.immediate.contains(id))
			.collect::<HashSet<_>>();
		let covered = self.participations.iter()
			.flat_map(|p| p.matches.iter().chain(p.supersedes.iter()))
			.chain(self.overlapped.iter())
			.copied()
			.collect::<HashSet<_>>();
		snapshot.pending.iter()
			.filter(|p| p.inputs.iter().any(|id| spendable.contains(id)))
			.filter(|p| !covered.contains(&p.state_id))
			.map(|p| p.state_id)
			.collect()
	}
}

impl WalletSnapshot {
	/// Whether a participation at `height` is too close to the tip to change:
	/// a round may soon hold it, and the server refuses a resubmission over
	/// it. A next-round participation is frozen from submission.
	pub fn is_frozen(&self, height: Option<BlockHeight>) -> bool {
		match height {
			None => true,
			Some(h) => h <= self.tip + self.cfg.freeze,
		}
	}

	/// Whether a participation is stale: still pending `grace` blocks past its
	/// height. It stays frozen, and you exit its VTXOs.
	pub fn is_stale(&self, height: Option<BlockHeight>) -> bool {
		height.is_some_and(|h| h + self.cfg.grace <= self.tip)
	}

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

/// The `candidates`, in order, that fit in a participation already holding
/// `count` inputs worth `total`. A candidate over either cap is skipped.
pub(crate) fn fill_within_caps(
	cfg: &PlannerConfig,
	mut count: usize,
	mut total: Amount,
	candidates: impl IntoIterator<Item = (VtxoId, Amount)>,
) -> Vec<VtxoId> {
	let mut taken = Vec::new();
	for (id, amount) in candidates {
		let with = sum_amounts([total, amount]);
		if count >= cfg.max_inputs || !within_amount(cfg, with) {
			continue;
		}
		taken.push(id);
		count += 1;
		total = with;
	}
	taken
}

/// The sooner of two schedules, where the next round comes before any height.
fn sooner(a: Option<BlockHeight>, b: Option<BlockHeight>) -> Option<BlockHeight> {
	match (a, b) {
		(Some(a), Some(b)) => Some(a.min(b)),
		_ => None,
	}
}

/// The earliest and latest expiry of the VTXOs scheduled together, riders
/// left out. All refresh at the height the earliest needs, so the spread is
/// how early the latest refreshes.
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

/// A pending participation the planner may still change.
struct OpenParticipation {
	state_id: RoundStateId,
	inputs: Vec<VtxoId>,
	height: Option<BlockHeight>,
	span: Span,
	changed: bool,
	cosigner_strategy: CosignerStrategy,
}

/// Unassigned VTXOs close in expiry, scheduled together.
struct Cluster {
	inputs: Vec<VtxoId>,
	height: BlockHeight,
	span: Span,
	amount: Amount,
}

/// A VTXO that must or should be refreshed, placed after the others.
struct Rider {
	id: VtxoId,
	/// The height it would be scheduled at on its own.
	due: BlockHeight,
	/// The open participation holding it, by index.
	holder: Option<usize>,
}

/// The VTXOs no participation holds yet, sorted by how they get scheduled.
struct Unassigned {
	/// VTXOs close in expiry, scheduled together.
	clusters: Vec<Cluster>,
	/// VTXOs with no room left before their expiry, for the next round.
	due_now: Vec<VtxoId>,
	/// The must- and should-refresh VTXOs, placed after the others.
	riders: Vec<Rider>,
}

/// The schedule as [plan] builds it. The frozen participations are not in it:
/// they stay on the [Planner], unchanged.
#[derive(Default)]
struct Draft {
	/// The pending participations that are not frozen, with the inputs they
	/// still hold.
	open: Vec<OpenParticipation>,
	/// The pending participations a later one took every input of.
	overlapped: Vec<RoundStateId>,
	/// The VTXOs an interactive or delegated request refreshes in the next
	/// round.
	immediate: HashSet<VtxoId>,
	/// The new participations to submit.
	fresh: Vec<PlannedParticipation>,
}

/// What [plan] reads: the snapshot, its VTXOs by id, the request and the frozen
/// pending participations. No step changes it.
struct Planner<'a> {
	snapshot: &'a WalletSnapshot,
	cfg: &'a PlannerConfig,
	vtxos: HashMap<VtxoId, &'a PlanVtxo>,
	/// The latest pending participation holding each input.
	owner: HashMap<VtxoId, RoundStateId>,
	/// The spendable VTXOs the request names.
	requested: HashSet<VtxoId>,
	/// The height a scheduled request asks for, if above the tip.
	requested_height: Option<BlockHeight>,
	/// The request if it is for the next round: interactive or delegated.
	immediate_request: Option<&'a RefreshRequest>,
	/// The frozen pending participations, which stand as they are.
	frozen: Vec<PlannedParticipation>,
}

impl<'a> Planner<'a> {
	fn new(snapshot: &'a WalletSnapshot, request: Option<&'a RefreshRequest>) -> Planner<'a> {
		let vtxos = snapshot.vtxos.iter().map(|v| (v.id, v)).collect::<HashMap<_, _>>();
		// The server drops every participation sharing an input with one it
		// accepts, so an input belongs to the latest pending participation
		// holding it.
		let owner = snapshot.pending.iter()
			.flat_map(|p| p.inputs.iter().map(move |id| (*id, p.state_id)))
			.fold(HashMap::<VtxoId, RoundStateId>::new(), |mut m, (id, s)| {
				let latest = m.entry(id).or_insert(s);
				if s.0 > latest.0 {
					*latest = s;
				}
				m
			});
		let requested = request.map(|r| {
			r.vtxos().iter().copied().filter(|id| vtxos.contains_key(id)).collect::<HashSet<_>>()
		}).unwrap_or_default();
		// A height at or below the tip is due now: the next round.
		let requested_height = match request {
			Some(RefreshRequest::Scheduled { height, .. }) if *height > snapshot.tip => Some(*height),
			_ => None,
		};
		let immediate_request = request.filter(|r| !matches!(r, RefreshRequest::Scheduled { .. }));
		let planner = Planner {
			snapshot,
			cfg: &snapshot.cfg,
			vtxos,
			owner,
			requested,
			requested_height,
			immediate_request,
			frozen: Vec::new(),
		};
		let frozen = snapshot.pending.iter()
			.filter(|p| planner.is_frozen(p))
			.map(PlannedParticipation::matching)
			.collect();
		Planner { frozen, ..planner }
	}

	fn amount_of(&self, inputs: &[VtxoId]) -> Amount {
		sum_amounts(inputs.iter().map(|id| self.vtxos[id].amount))
	}

	/// Whether a VTXO is a rider: a must- or should-refresh VTXO, placed
	/// last. A requested VTXO is never a rider.
	fn is_rider(&self, v: &PlanVtxo) -> bool {
		(v.must_refresh || v.should_refresh) && !self.requested.contains(&v.id)
	}

	/// Whether a VTXO is scheduled at all. A VTXO over the amount cap is
	/// left out unless requested, so the caller sees its submission fail.
	fn plannable(&self, v: &PlanVtxo) -> bool {
		within_amount(self.cfg, v.amount) || self.requested.contains(&v.id)
	}

	/// The [Span] of `inputs`, riders left out unless there are only riders.
	fn span_of(&self, inputs: &[VtxoId]) -> Option<Span> {
		let spans = |riders: bool| inputs.iter()
			.map(|id| self.vtxos[id])
			.filter(move |v| riders || !self.is_rider(v))
			.map(|v| Span::at(v.expiry))
			.reduce(Span::union);
		spans(false).or_else(|| spans(true))
	}

	/// Whether a later pending participation shares an input with this one. The
	/// server keeps only the later one, so this one is displaced: gone on the
	/// server.
	fn displaced(&self, p: &PendingParticipation) -> bool {
		p.inputs.iter().any(|id| self.owner[id] != p.state_id)
	}

	/// Whether a pending participation is frozen: close enough to its height
	/// that a round may hold it, so it keeps all its inputs. A displaced or
	/// dropped one is gone on the server, so it is never frozen. An interactive
	/// or delegated request naming one of its inputs opens it up: the server
	/// drops it on accepting the request, so its other inputs are resubmitted.
	fn is_frozen(&self, p: &PendingParticipation) -> bool {
		self.snapshot.is_frozen(p.height) && !self.displaced(p) && !p.dropped && !(
			self.immediate_request.is_some()
				&& p.inputs.iter().any(|id| self.requested.contains(id))
		)
	}

	/// Whether an open participation keeps the inputs the request names. A
	/// scheduled request leaves them when it asks for a height no sooner than
	/// the participation's own, so the earlier schedule wins. Any other request
	/// takes them out. A pending next-round participation is frozen, unless a
	/// next-round request opened it.
	fn keeps_requested(&self, pending: &PendingParticipation) -> bool {
		match (self.immediate_request, self.requested_height, pending.height) {
			(None, Some(h), Some(current)) => h >= current,
			_ => false,
		}
	}

	/// The inputs of the frozen participations.
	fn frozen_inputs(&self) -> HashSet<VtxoId> {
		self.frozen.iter().flat_map(|p| p.inputs.iter().copied()).collect()
	}

	/// A participation to submit, replacing nothing yet, with the configured
	/// cosigner strategy.
	fn new_participation(
		&self,
		inputs: Vec<VtxoId>,
		height: Option<BlockHeight>,
	) -> PlannedParticipation {
		PlannedParticipation {
			inputs,
			height,
			matches: None,
			supersedes: Vec::new(),
			cosigner_strategy: self.snapshot.cosigner_strategy.clone(),
		}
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
		runs.into_iter().map(|(run, _)| self.new_participation(run, None)).collect()
	}

	/// Sort the VTXOs no participation holds yet, soonest expiry first. One
	/// with no room left goes in the next round, and riders are set aside. The
	/// others form clusters: a VTXO joins the last cluster while its expiry
	/// spread stays within the participation delta and the caps allow.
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
		let mut riders = Vec::new();
		for (expiry, id) in unassigned {
			let mut height = self.snapshot.due_height(expiry);
			if self.requested.contains(&id) {
				height = sooner(height, self.requested_height);
			}
			let Some(due) = height else {
				due_now.push(id);
				continue;
			};
			if self.is_rider(self.vtxos[&id]) {
				riders.push(Rider { id, due, holder: None });
				continue;
			}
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
		Unassigned { clusters, due_now, riders }
	}
}

impl Draft {
	/// The VTXOs the draft's participations and immediate set hold.
	fn placed(&self) -> HashSet<VtxoId> {
		self.open.iter().flat_map(|p| p.inputs.iter().copied())
			.chain(self.immediate.iter().copied())
			.chain(self.fresh.iter().flat_map(|p| p.inputs.iter().copied()))
			.collect()
	}

	/// Add the pending participations that are not frozen to `open`, with their
	/// spendable inputs the request does not take. Latest first, so an input
	/// two of them share goes to the later one, which the server kept. A
	/// displaced one left with no input is overlapped.
	fn keep_open(&mut self, planner: &Planner) {
		let frozen_inputs = planner.frozen_inputs();
		let mut assigned = HashSet::new();
		let mut pending_sorted = planner.snapshot.pending.iter()
			.filter(|p| !planner.is_frozen(p))
			.collect::<Vec<_>>();
		pending_sorted.sort_by_key(|p| std::cmp::Reverse(p.state_id.0));
		for pending in pending_sorted {
			let held = pending.inputs.iter().copied()
				.filter(|id| planner.vtxos.contains_key(id))
				.filter(|id| !frozen_inputs.contains(id) && !assigned.contains(id))
				.collect::<Vec<_>>();
			// An input the request takes from its latest holder is not handed
			// to an earlier one, which the server no longer holds it in.
			assigned.extend(held.iter().copied());
			let survivors = held.into_iter()
				.filter(|id| !planner.requested.contains(id) || planner.keeps_requested(pending))
				.collect::<Vec<_>>();
			if survivors.is_empty() {
				if planner.displaced(pending) {
					self.overlapped.push(pending.state_id);
				}
				continue;
			}
			let span = planner.span_of(&survivors).expect("not empty");
			self.open.push(OpenParticipation {
				state_id: pending.state_id,
				changed: survivors.len() != pending.inputs.len(),
				inputs: survivors,
				height: pending.height,
				span,
				cosigner_strategy: pending.cosigner_strategy.clone(),
			});
		}
		// Back in ascending id order, which the joins prefer on ties.
		self.open.reverse();
		self.overlapped.sort_by_key(|id| id.0);
	}

	/// For an interactive or delegated request, pick the VTXOs to refresh in
	/// the next round and take them out of the open participations.
	///
	/// They are the requested VTXOs, the must-refresh ones, and, once that set
	/// is not empty, the should-refresh ones. Inputs of frozen participations
	/// stay where they are. For a delegated request, so do the unrequested
	/// inputs of a participation requiring other cosigners. An interactive
	/// request ends up as a single participation, so the extra VTXOs are added
	/// soonest expiry first, only while the input and amount caps allow. An
	/// open participation left with no input leaves the schedule: the server
	/// drops it once the refresh spends its inputs.
	fn take_immediate(&mut self, planner: &Planner) {
		let Some(req) = planner.immediate_request else {
			return;
		};
		let frozen_inputs = planner.frozen_inputs();
		let mut immediate = planner.requested.clone();
		let interactive = matches!(req, RefreshRequest::Interactive { .. });
		// The user cosigns an interactive round, so no cosigner requirement is lost.
		let other_cosigners = self.open.iter()
			.filter(|p| !interactive && p.cosigner_strategy != planner.snapshot.cosigner_strategy)
			.flat_map(|p| p.inputs.iter().copied())
			.collect::<HashSet<_>>();
		let eligible = |v: &&PlanVtxo| {
			!frozen_inputs.contains(&v.id) && !other_cosigners.contains(&v.id)
				&& !immediate.contains(&v.id) && planner.plannable(v)
		};
		fn by_expiry(mut v: Vec<&PlanVtxo>) -> Vec<&PlanVtxo> {
			v.sort_by_key(|v| (v.expiry, v.id));
			v
		}
		let vtxos = &planner.snapshot.vtxos;
		let mut along = by_expiry(vtxos.iter().filter(|v| v.must_refresh).filter(eligible)
			.collect());
		if !immediate.is_empty() || !along.is_empty() {
			along.extend(by_expiry(vtxos.iter()
				.filter(|v| v.should_refresh && !v.must_refresh)
				.filter(eligible)
				.collect()));
		}
		let along = along.into_iter().map(|v| (v.id, v.amount));
		if interactive {
			let total = planner.amount_of(&immediate.iter().copied().collect::<Vec<_>>());
			let taken = fill_within_caps(planner.cfg, immediate.len(), total, along);
			immediate.extend(taken);
		} else {
			immediate.extend(along.map(|(id, _)| id));
		}
		for planned in self.open.iter_mut() {
			let before = planned.inputs.len();
			planned.inputs.retain(|id| !immediate.contains(id));
			if planned.inputs.len() != before {
				planned.changed = true;
				planned.span = planner.span_of(&planned.inputs).unwrap_or(planned.span);
			}
		}
		self.open.retain(|p| !p.inputs.is_empty());
		self.immediate = immediate;
	}

	/// For a delegated request, turn the immediate VTXOs into next-round
	/// participations, split at the caps. They supersede the pending
	/// participations that held their inputs. Nothing joins them later: a
	/// next-round participation is frozen from submission.
	fn delegate_next_round(&mut self, planner: &Planner) {
		if !planner.immediate_request.is_some_and(|r| matches!(r, RefreshRequest::Delegated { .. })) {
			return;
		}
		let mut next_round = self.immediate.drain().collect::<Vec<_>>();
		next_round.sort();
		self.fresh.extend(planner.next_round(&next_round));
	}

	/// Place each cluster in the smallest open participation it fits, by expiry
	/// spread and caps, and move that participation to the cluster's height if
	/// sooner. A cluster that fits none becomes a new participation. Nothing
	/// joins a next-round participation.
	fn join_clusters(&mut self, planner: &Planner, clusters: Vec<Cluster>) {
		let cfg = planner.cfg;
		for cluster in clusters {
			// A next-round participation is frozen from submission, even one a
			// request opened.
			let target = self.open.iter_mut()
				.filter(|p| p.height.is_some())
				.filter(|p| p.cosigner_strategy == planner.snapshot.cosigner_strategy)
				.filter(|p| p.inputs.len() + cluster.inputs.len() <= cfg.max_inputs)
				.filter(|p| within_amount(cfg, sum_amounts([planner.amount_of(&p.inputs), cluster.amount])))
				.filter(|p| p.span.union(cluster.span).fits(cfg.participation_delta))
				.min_by_key(|p| p.inputs.len());
			match target {
				Some(planned) => {
					planned.inputs.extend(cluster.inputs);
					planned.height = sooner(planned.height, Some(cluster.height));
					planned.span = planned.span.union(cluster.span);
					planned.changed = true;
				},
				None => {
					let fresh = planner.new_participation(cluster.inputs, Some(cluster.height));
					self.fresh.push(fresh);
				},
			}
		}
	}

	/// Place each rider in the soonest scheduled participation with room,
	/// whatever its expiry spread. A rider with none due by its own height
	/// opens one there, which later riders can join. A rider already in an open
	/// participation only moves to an earlier one requiring the same cosigners.
	fn place_riders(&mut self, planner: &Planner, mut riders: Vec<Rider>) {
		let cfg = planner.cfg;
		for (idx, held) in self.open.iter().enumerate() {
			for id in held.inputs.iter() {
				let v = planner.vtxos[id];
				if !planner.is_rider(v) {
					continue;
				}
				if let Some(due) = planner.snapshot.due_height(v.expiry) {
					riders.push(Rider { id: *id, due, holder: Some(idx) });
				}
			}
		}
		riders.sort_by_key(|r| (r.due, r.id));
		for rider in riders {
			let current = rider.holder.map(|i| self.open[i].height);
			let strategy = match rider.holder {
				Some(i) => self.open[i].cosigner_strategy.clone(),
				None => planner.snapshot.cosigner_strategy.clone(),
			};
			let amount = planner.vtxos[&rider.id].amount;
			let fits = |height: Option<BlockHeight>, inputs: &[VtxoId]| match (height, current) {
				_ if inputs.len() >= cfg.max_inputs => false,
				_ if !within_amount(cfg, sum_amounts([planner.amount_of(inputs), amount])) => false,
				// A next-round participation is frozen from submission.
				(None, _) => false,
				(Some(h), Some(Some(current))) => h < current,
				(Some(_), Some(None)) => false,
				(Some(h), None) => h <= rider.due,
			};
			// On equal heights an open participation wins over a new one.
			#[derive(PartialEq, Eq, PartialOrd, Ord)]
			enum Slot { Open(usize), Fresh(usize) }
			let in_open = self.open.iter().enumerate()
				.filter(|(i, _)| Some(*i) != rider.holder)
				.filter(|(_, p)| p.cosigner_strategy == strategy)
				.filter(|(_, p)| fits(p.height, &p.inputs))
				.map(|(i, p)| (p.height, Slot::Open(i)));
			let in_fresh = self.fresh.iter().enumerate()
				.filter(|(_, p)| p.cosigner_strategy == strategy)
				.filter(|(_, p)| fits(p.height, &p.inputs))
				.map(|(i, p)| (p.height, Slot::Fresh(i)));
			let target = in_open.chain(in_fresh).min();
			match target {
				Some((_, Slot::Open(i))) => {
					self.open[i].inputs.push(rider.id);
					self.open[i].changed = true;
				},
				Some((_, Slot::Fresh(i))) => self.fresh[i].inputs.push(rider.id),
				None if rider.holder.is_none() => {
					self.fresh.push(planner.new_participation(vec![rider.id], Some(rider.due)));
				},
				None => continue,
			}
			if let Some(holder) = rider.holder {
				let held = &mut self.open[holder];
				held.inputs.retain(|id| *id != rider.id);
				held.changed = true;
				held.span = planner.span_of(&held.inputs).unwrap_or(held.span);
			}
		}
		// A participation all its riders left is superseded by the ones they
		// joined.
		self.open.retain(|p| !p.inputs.is_empty());
	}

	/// The schedule: the frozen participations as they are, then each open one,
	/// matching its pending participation if unchanged and superseding it if
	/// changed, then the new ones. A changed or new participation supersedes
	/// every pending participation holding one of its inputs.
	fn finish(self, planner: &Planner) -> RefreshSchedule {
		let Draft { open, overlapped, immediate, fresh } = self;
		let holders = planner.snapshot.pending.iter()
			.flat_map(|p| p.inputs.iter().map(move |id| (*id, p.state_id)))
			.fold(HashMap::<VtxoId, Vec<RoundStateId>>::new(), |mut m, (id, s)| {
				m.entry(id).or_default().push(s);
				m
			});
		let supersedes_of = |inputs: &[VtxoId], own: Option<RoundStateId>| {
			inputs.iter()
				.flat_map(|id| holders.get(id).into_iter().flatten().copied())
				.chain(own)
				.map(|id| (id.0, id))
				.collect::<BTreeMap<_, _>>().into_values()
				.collect::<Vec<_>>()
		};
		let mut participations = planner.frozen.clone();
		for planned in open {
			if !planned.changed {
				participations.push(PlannedParticipation {
					inputs: planned.inputs,
					height: planned.height,
					matches: Some(planned.state_id),
					supersedes: Vec::new(),
					cosigner_strategy: planned.cosigner_strategy,
				});
				continue;
			}
			participations.push(PlannedParticipation {
				supersedes: supersedes_of(&planned.inputs, Some(planned.state_id)),
				inputs: planned.inputs,
				height: planned.height,
				matches: None,
				cosigner_strategy: planned.cosigner_strategy,
			});
		}
		for mut planned in fresh {
			planned.supersedes = supersedes_of(&planned.inputs, None);
			participations.push(planned);
		}

		// The frozen participations stand as they are: another participation
		// holding one of their inputs would make the server drop them.
		debug_assert!({
			let frozen_inputs = planner.frozen_inputs();
			let frozen_ids = planner.frozen.iter().filter_map(|p| p.matches).collect::<HashSet<_>>();
			participations[planner.frozen.len()..].iter().all(|p| {
				p.inputs.iter().all(|id| !frozen_inputs.contains(id))
					&& p.supersedes.iter().all(|id| !frozen_ids.contains(id))
			}) && immediate.iter().all(|id| !frozen_inputs.contains(id))
		}, "a frozen participation shares an input with the schedule");

		let placed = participations.iter()
			.flat_map(|p| p.inputs.iter().copied())
			.chain(immediate.iter().copied())
			.collect::<HashSet<_>>();
		let mut unrefreshable = planner.snapshot.vtxos.iter()
			.filter(|v| !planner.plannable(v) && !placed.contains(&v.id))
			.map(|v| v.id)
			.collect::<Vec<_>>();
		unrefreshable.sort();

		let mut immediate = immediate.into_iter().collect::<Vec<_>>();
		immediate.sort();
		RefreshSchedule { participations, immediate, overlapped, unrefreshable, rounds_disabled: false }
	}
}

/// Compute the [RefreshSchedule] for a snapshot and an optional request.
pub fn plan(snapshot: &WalletSnapshot, request: Option<&RefreshRequest>) -> RefreshSchedule {
	if snapshot.cfg.rounds_disabled() {
		let participations = snapshot.pending.iter()
			.map(PlannedParticipation::matching)
			.collect();
		return RefreshSchedule { participations, rounds_disabled: true, ..Default::default() };
	}
	let planner = Planner::new(snapshot, request);
	let mut draft = Draft::default();
	draft.keep_open(&planner);
	draft.take_immediate(&planner);
	draft.delegate_next_round(&planner);
	let Unassigned { clusters, due_now, riders } = planner.unassigned(&draft);
	draft.join_clusters(&planner, clusters);
	draft.fresh.extend(planner.next_round(&due_now));
	draft.place_riders(&planner, riders);
	draft.finish(&planner)
}

#[cfg(test)]
mod tests {
	use super::*;

	use bitcoin::OutPoint;
	use bitcoin::hashes::Hash;
	use bitcoin::secp256k1::{PublicKey, SecretKey};

	const TIP: u32 = 100_000;

	fn cfg() -> PlannerConfig {
		PlannerConfig {
			expiry_threshold: BlockDelta::new(216),
			schedule_margin: BlockDelta::new(72),
			freeze: BlockDelta::new(12),
			grace: BlockDelta::new(12),
			participation_delta: BlockDelta::new(144),
			max_inputs: 100,
			max_amount: None,
			exit_margin: BlockDelta::new(12),
		}
	}

	fn vid(n: u32) -> VtxoId {
		VtxoId::from(OutPoint::new(bitcoin::Txid::all_zeros(), n))
	}

	fn h(n: u32) -> BlockHeight {
		BlockHeight::new(n)
	}

	fn sat(n: u64) -> Amount {
		Amount::from_sat(n)
	}

	fn vtxo(n: u32, expiry: u32) -> PlanVtxo {
		PlanVtxo {
			id: vid(n),
			expiry: h(expiry),
			amount: sat(10_000),
			must_refresh: false,
			should_refresh: false,
		}
	}

	fn worth(mut v: PlanVtxo, amount: u64) -> PlanVtxo {
		v.amount = sat(amount);
		v
	}

	fn pending(id: u32, inputs: &[u32], height: Option<u32>) -> PendingParticipation {
		PendingParticipation {
			state_id: RoundStateId(id),
			inputs: inputs.iter().map(|n| vid(*n)).collect(),
			height: height.map(h),
			dropped: false,
			cosigner_strategy: CosignerStrategy::Unrestricted,
		}
	}

	fn require_one() -> CosignerStrategy {
		let key = SecretKey::from_slice(&[1; 32]).unwrap();
		CosignerStrategy::RequireOne { cosigner: PublicKey::from_secret_key(&ark::SECP, &key) }
	}

	/// The pending participation `p`, requiring a cosigner.
	fn requiring(mut p: PendingParticipation) -> PendingParticipation {
		p.cosigner_strategy = require_one();
		p
	}

	fn snapshot(vtxos: Vec<PlanVtxo>, pending: Vec<PendingParticipation>) -> WalletSnapshot {
		WalletSnapshot {
			vtxos,
			pending,
			tip: h(TIP),
			cfg: cfg(),
			cosigner_strategy: CosignerStrategy::Unrestricted,
		}
	}

	/// Plan, and check the schedule invariants.
	fn plan_checked(snapshot: &WalletSnapshot, request: Option<&RefreshRequest>) -> RefreshSchedule {
		let schedule = plan(snapshot, request);
		assert!(schedule.uncovered(snapshot).is_empty(),
			"pending participations left unaccounted for: {:?}", schedule.uncovered(snapshot));
		let matched = schedule.participations.iter()
			.filter_map(|p| p.matches)
			.collect::<Vec<_>>();
		let superseded = schedule.participations.iter()
			.flat_map(|p| p.supersedes.iter().copied())
			.chain(schedule.overlapped.iter().copied())
			.collect::<HashSet<_>>();
		for id in matched.iter() {
			assert_eq!(matched.iter().filter(|m| *m == id).count(), 1, "state {} matched twice", id);
			assert!(!superseded.contains(id), "state {} both matched and replaced", id);
		}
		let requested = request.map(|r| r.vtxos()).unwrap_or_default();
		let vtxos = snapshot.vtxos.iter().map(|v| (v.id, v)).collect::<HashMap<_, _>>();
		for planned in schedule.participations.iter() {
			if let Some(id) = planned.matches {
				let p = snapshot.pending.iter().find(|p| p.state_id == id).unwrap();
				assert_eq!(planned.inputs, p.inputs, "a matching participation is the pending one");
				assert_eq!(planned.height, p.height);
			} else if !planned.inputs.iter().any(|id| requested.contains(id)) {
				let total = sum_amounts(planned.inputs.iter().map(|id| vtxos[id].amount));
				assert!(within_amount(&snapshot.cfg, total), "{:?} is over the amount cap", planned);
			}
			assert!(planned.inputs.len() <= snapshot.cfg.max_inputs);
			let mut inputs = planned.inputs.clone();
			inputs.sort();
			inputs.dedup();
			assert_eq!(inputs.len(), planned.inputs.len(), "no duplicate inputs");
		}
		// A VTXO only moves between participations requiring the same cosigners,
		// unless the request names it.
		let mut owner = HashMap::<VtxoId, &PendingParticipation>::new();
		for p in snapshot.pending.iter() {
			for id in p.inputs.iter() {
				let latest = owner.entry(*id).or_insert(p);
				if p.state_id.0 > latest.state_id.0 {
					*latest = p;
				}
			}
		}
		for planned in schedule.participations.iter() {
			for id in planned.inputs.iter().filter(|id| !requested.contains(id)) {
				let from = match owner.get(id) {
					Some(p) => &p.cosigner_strategy,
					None => &snapshot.cosigner_strategy,
				};
				assert_eq!(planned.cosigner_strategy, *from, "{} moved in {:?}", id, planned);
			}
		}
		let mut all = schedule.participations.iter().flat_map(|p| p.inputs.iter()).collect::<Vec<_>>();
		all.sort();
		all.dedup();
		let n = schedule.participations.iter().map(|p| p.inputs.len()).sum::<usize>();
		assert_eq!(all.len(), n, "a VTXO is in one participation at most");
		// Every spendable VTXO has a place, unless rounds are disabled.
		if !schedule.rounds_disabled {
			let placed = all.iter().map(|id| **id)
				.chain(schedule.immediate.iter().copied())
				.chain(schedule.unrefreshable.iter().copied())
				.collect::<HashSet<_>>();
			for v in snapshot.vtxos.iter() {
				assert!(placed.contains(&v.id), "VTXO {} is left out of the schedule", v.id);
			}
		}
		schedule
	}

	fn ids(v: &[u32]) -> Vec<VtxoId> {
		v.iter().map(|n| vid(*n)).collect()
	}

	fn new_participations(s: &RefreshSchedule) -> Vec<&PlannedParticipation> {
		s.participations.iter().filter(|p| p.is_new()).collect()
	}

	/// The only participation of `s`, which holds exactly `inputs`.
	fn only_participation<'a>(s: &'a RefreshSchedule, inputs: &[u32]) -> &'a PlannedParticipation {
		assert_eq!(s.participations.len(), 1, "{:?}", s);
		let p = &s.participations[0];
		assert_eq!(p.inputs, ids(inputs));
		p
	}

	#[cfg_attr(not(target_arch = "wasm32"), test)]
	#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
	fn a_fresh_vtxo_is_scheduled_margin_blocks_into_its_must_window() {
		let s = snapshot(vec![vtxo(1, TIP + 1000)], vec![]);
		let schedule = plan_checked(&s, None);
		assert_eq!(schedule.participations.len(), 1);
		let p = &schedule.participations[0];
		assert_eq!(p.inputs, ids(&[1]));
		assert_eq!(p.height, Some(h(TIP + 1000 - 144)));
		assert!(p.is_new());
		assert!(p.supersedes.is_empty());
		assert!(schedule.immediate.is_empty());
	}

	#[cfg_attr(not(target_arch = "wasm32"), test)]
	#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
	fn vtxos_within_delta_of_the_soonest_expiry_share_a_participation() {
		let s = snapshot(vec![
			vtxo(1, TIP + 1000),
			vtxo(2, TIP + 1000 + 144),
			vtxo(3, TIP + 1000 + 145),
		], vec![]);
		let schedule = plan_checked(&s, None);
		assert_eq!(schedule.participations.len(), 2);
		assert_eq!(schedule.participations[0].inputs, ids(&[1, 2]));
		assert_eq!(schedule.participations[0].height, Some(h(TIP + 1000 - 144)),
			"the participation takes the soonest height of its members");
		assert_eq!(schedule.participations[1].inputs, ids(&[3]));
		assert_eq!(schedule.participations[1].height, Some(h(TIP + 1000 + 145 - 144)),
			"a VTXO past the delta keeps its own height");
	}

	#[cfg_attr(not(target_arch = "wasm32"), test)]
	#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
	fn a_cluster_is_capped_at_max_inputs() {
		let mut s = snapshot((0..7).map(|n| vtxo(n, TIP + 1000 + n)).collect(), vec![]);
		s.cfg.max_inputs = 3;
		let schedule = plan_checked(&s, None);
		let sizes = schedule.participations.iter().map(|p| p.inputs.len()).collect::<Vec<_>>();
		assert_eq!(sizes, vec![3, 3, 1]);
	}

	#[cfg_attr(not(target_arch = "wasm32"), test)]
	#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
	fn a_vtxo_past_its_auto_height_gets_the_margin_as_runway() {
		// Each case plans one VTXO, which gets exactly one new participation.
		// Its auto height, expiry - (216 - 72) = TIP - 10, is in the past, so
		// it is scheduled the whole margin (72) past the tip.
		let s = snapshot(vec![vtxo(1, TIP + 134)], vec![]);
		let schedule = plan_checked(&s, None);
		let p = only_participation(&schedule, &[1]);
		assert_eq!(p.height, Some(h(TIP + 72)));
		assert!(p.is_new());
		assert!(schedule.immediate.is_empty(), "a plan without request executes nothing");

		// Too close to expiry for the whole margin: the latest height that
		// still leaves the grace (12) and the exit margin (12).
		let s = snapshot(vec![vtxo(1, TIP + 50)], vec![]);
		let schedule = plan_checked(&s, None);
		let p = only_participation(&schedule, &[1]);
		assert_eq!(p.height, Some(h(TIP + 50 - 12 - 12)));

		// No room left at all: the next round.
		let s = snapshot(vec![vtxo(1, TIP + 24)], vec![]);
		let schedule = plan_checked(&s, None);
		let p = only_participation(&schedule, &[1]);
		assert_eq!(p.height, None);
	}

	#[cfg_attr(not(target_arch = "wasm32"), test)]
	#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
	fn a_vtxo_expiring_below_the_threshold_is_scheduled_before_its_expiry() {
		// Its expiry, 60, is below the threshold (216) and the margin (72).
		// The latest height that leaves the grace (12) and the exit margin
		// (12) is 36.
		let s = WalletSnapshot { tip: h(5), ..snapshot(vec![vtxo(1, 60)], vec![]) };
		let schedule = plan_checked(&s, None);
		let p = only_participation(&schedule, &[1]);
		assert_eq!(p.height, Some(h(36)));
	}

	#[cfg_attr(not(target_arch = "wasm32"), test)]
	#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
	fn vtxos_left_for_the_next_round_share_a_participation_whatever_their_expiry() {
		let mut vtxos = vec![vtxo(1, TIP - 300), vtxo(2, TIP - 100), vtxo(3, TIP + 5)];
		vtxos.iter_mut().for_each(|v| v.must_refresh = true);
		// Within the delta of the soonest, but not due before its runway.
		vtxos.push(vtxo(4, TIP + 100));
		let s = snapshot(vtxos, vec![]);
		let schedule = plan_checked(&s, None);
		assert_eq!(schedule.participations.len(), 2, "{:?}", schedule);
		let next_round = schedule.participations.iter().find(|p| p.height.is_none()).unwrap();
		assert_eq!(next_round.inputs, ids(&[1, 2, 3]));
		let scheduled = schedule.participations.iter().find(|p| p.height.is_some()).unwrap();
		assert_eq!(scheduled.inputs, ids(&[4]), "a VTXO not due yet keeps its own schedule");
		assert_eq!(scheduled.height, Some(h(TIP + 72)));

		// Split by the input cap only.
		let mut s = snapshot(vec![vtxo(1, TIP - 300), vtxo(2, TIP - 100), vtxo(3, TIP + 5)], vec![]);
		s.cfg.max_inputs = 2;
		let schedule = plan_checked(&s, None);
		let inputs = schedule.participations.iter()
			.inspect(|p| assert_eq!(p.height, None))
			.map(|p| p.inputs.clone())
			.collect::<Vec<_>>();
		assert_eq!(inputs, vec![ids(&[1, 2]), ids(&[3])]);
	}

	#[cfg_attr(not(target_arch = "wasm32"), test)]
	#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
	fn participations_are_split_at_the_amount_cap() {
		let mut s = snapshot(vec![
			worth(vtxo(1, TIP + 1000), 20_000),
			worth(vtxo(2, TIP + 1001), 20_000),
			worth(vtxo(3, TIP + 1002), 5_000),
		], vec![]);
		s.cfg.max_amount = Some(sat(30_000));
		let schedule = plan_checked(&s, None);
		let inputs = schedule.participations.iter().map(|p| p.inputs.clone()).collect::<Vec<_>>();
		assert_eq!(inputs, vec![ids(&[1]), ids(&[2, 3])]);

		// The VTXOs left for the next round too.
		let mut s = snapshot(vec![
			worth(vtxo(1, TIP - 300), 20_000),
			worth(vtxo(2, TIP - 200), 20_000),
			worth(vtxo(3, TIP - 100), 5_000),
		], vec![]);
		s.cfg.max_amount = Some(sat(30_000));
		let schedule = plan_checked(&s, None);
		let inputs = schedule.participations.iter()
			.inspect(|p| assert_eq!(p.height, None))
			.map(|p| p.inputs.clone())
			.collect::<Vec<_>>();
		assert_eq!(inputs, vec![ids(&[1]), ids(&[2, 3])]);

		// And a delegated request for the next round.
		let req = RefreshRequest::Delegated { vtxos: ids(&[1, 2, 3]) };
		let schedule = plan_checked(&s, Some(&req));
		let inputs = schedule.participations.iter().map(|p| p.inputs.clone()).collect::<Vec<_>>();
		assert_eq!(inputs, vec![ids(&[1]), ids(&[2, 3])]);
	}

	#[cfg_attr(not(target_arch = "wasm32"), test)]
	#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
	fn a_vtxo_over_the_amount_cap_is_left_out() {
		let mut s = snapshot(vec![worth(vtxo(1, TIP + 1000), 50_000), vtxo(2, TIP + 1001)], vec![]);
		s.cfg.max_amount = Some(sat(30_000));
		let schedule = plan_checked(&s, None);
		assert_eq!(schedule.unrefreshable, ids(&[1]));
		assert_eq!(schedule.participations.len(), 1);
		assert_eq!(schedule.participations[0].inputs, ids(&[2]));

		// A request naming it still takes it, so the caller hears why it fails.
		let req = RefreshRequest::Interactive { vtxos: ids(&[1]) };
		let schedule = plan_checked(&s, Some(&req));
		assert_eq!(schedule.immediate, ids(&[1]));
		assert!(schedule.unrefreshable.is_empty());
	}

	#[cfg_attr(not(target_arch = "wasm32"), test)]
	#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
	fn nothing_is_planned_while_the_server_disabled_rounds() {
		let mut must = vtxo(2, TIP + 100);
		must.must_refresh = true;
		let mut s = snapshot(vec![vtxo(1, TIP + 1000), must, vtxo(3, TIP + 1001)],
			vec![pending(7, &[1], Some(TIP + 856))]);
		s.cfg.max_amount = Some(Amount::ZERO);
		for req in [None, Some(RefreshRequest::Interactive { vtxos: ids(&[3]) })] {
			let schedule = plan_checked(&s, req.as_ref());
			assert!(schedule.rounds_disabled);
			assert!(schedule.unrefreshable.is_empty(), "nothing to exit, rounds may come back");
			assert!(schedule.immediate.is_empty());
			assert!(new_participations(&schedule).is_empty());
			assert_eq!(schedule.participations.len(), 1);
			assert_eq!(schedule.participations[0].matches, Some(RoundStateId(7)));
		}
	}

	#[cfg_attr(not(target_arch = "wasm32"), test)]
	#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
	fn a_new_vtxo_joins_a_pending_participation_within_the_delta() {
		let s = snapshot(vec![
			vtxo(1, TIP + 1000),
			vtxo(2, TIP + 1050),
		], vec![pending(7, &[1], Some(TIP + 1000 - 144))]);
		let schedule = plan_checked(&s, None);
		assert_eq!(schedule.participations.len(), 1);
		let p = &schedule.participations[0];
		assert_eq!(p.inputs, ids(&[1, 2]));
		assert_eq!(p.height, Some(h(TIP + 1000 - 144)), "the earlier schedule stands");
		assert_eq!(p.matches, None);
		assert_eq!(p.supersedes, vec![RoundStateId(7)]);
	}

	#[cfg_attr(not(target_arch = "wasm32"), test)]
	#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
	fn a_join_is_bounded_by_the_participation_anchor_not_its_latest_member() {
		// The pending participation spans the whole delta from its anchor.
		let s = snapshot(vec![
			vtxo(1, TIP + 1000),
			vtxo(2, TIP + 1000 + 144),
			vtxo(3, TIP + 1000 + 145),
		], vec![pending(7, &[1, 2], Some(TIP + 1000 - 144))]);
		let schedule = plan_checked(&s, None);
		assert_eq!(schedule.participations.len(), 2);
		assert_eq!(schedule.participations[0].matches, Some(RoundStateId(7)),
			"a VTXO past the anchor's delta would be refreshed too early");
		assert_eq!(schedule.participations[1].inputs, ids(&[3]));
	}

	#[cfg_attr(not(target_arch = "wasm32"), test)]
	#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
	fn a_join_picks_the_smallest_participation_with_room() {
		let mut s = snapshot(vec![
			vtxo(1, TIP + 1000), vtxo(2, TIP + 1001),
			vtxo(4, TIP + 1003),
			vtxo(5, TIP + 1004),
		], vec![
			pending(7, &[1, 2], Some(TIP + 1000 - 144)),
			pending(8, &[4], Some(TIP + 1003 - 144)),
		]);
		s.cfg.max_inputs = 3;
		let schedule = plan_checked(&s, None);
		let joined = schedule.participations.iter().find(|p| p.supersedes == vec![RoundStateId(8)])
			.expect("the smaller participation is superseded");
		assert_eq!(joined.inputs, ids(&[4, 5]));
		assert!(schedule.participations.iter().any(|p| p.matches == Some(RoundStateId(7))),
			"the larger participation, which has room too, is left alone");

		// One with room in inputs but not in amount is passed over.
		let mut s = snapshot(vec![
			vtxo(1, TIP + 1000), vtxo(2, TIP + 1001),
			worth(vtxo(4, TIP + 1003), 25_000),
			vtxo(5, TIP + 1004),
		], vec![
			pending(7, &[1, 2], Some(TIP + 1000 - 144)),
			pending(8, &[4], Some(TIP + 1003 - 144)),
		]);
		s.cfg.max_amount = Some(sat(30_000));
		let schedule = plan_checked(&s, None);
		let joined = new_participations(&schedule);
		assert_eq!(joined.len(), 1);
		assert_eq!(joined[0].inputs, ids(&[1, 2, 5]));
	}

	#[cfg_attr(not(target_arch = "wasm32"), test)]
	#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
	fn an_earlier_vtxo_does_not_stretch_a_participation_past_the_delta() {
		// Joining would schedule the later member 200 blocks early.
		let s = snapshot(vec![vtxo(1, TIP + 2000), vtxo(2, TIP + 2100), vtxo(3, TIP + 1900)],
			vec![pending(7, &[1, 2], Some(TIP + 1856))]);
		let schedule = plan_checked(&s, None);
		assert!(schedule.participations.iter().any(|p| p.matches == Some(RoundStateId(7))));
		let own = new_participations(&schedule);
		assert_eq!(own.len(), 1);
		assert_eq!(own[0].inputs, ids(&[3]));
	}

	#[cfg_attr(not(target_arch = "wasm32"), test)]
	#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
	fn a_frozen_participation_is_never_touched() {
		let frozen_height = TIP + 12;
		let s = snapshot(vec![
			vtxo(1, TIP + 300),
			vtxo(2, TIP + 301), // lost input 3 is not spendable anymore
			vtxo(4, TIP + 302),
		], vec![
			pending(7, &[1, 3], Some(frozen_height)),
			pending(8, &[2], None),
		]);
		let req = RefreshRequest::Scheduled { vtxos: ids(&[1, 2]), height: h(TIP + 1) };
		let schedule = plan_checked(&s, Some(&req));
		let matching = |id| schedule.participations.iter()
			.filter(|p| p.matches == Some(RoundStateId(id))).count();
		assert_eq!(matching(7), 1,
			"a frozen participation matches even with a lost input and a request over it");
		assert_eq!(matching(8), 1,
			"a next-round participation is frozen from submission");
		let fresh = new_participations(&schedule);
		assert_eq!(fresh.len(), 1, "the free VTXO opens its own participation");
		assert_eq!(fresh[0].inputs, ids(&[4]));
	}

	#[cfg_attr(not(target_arch = "wasm32"), test)]
	#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
	fn a_participation_one_block_past_the_freeze_is_still_open() {
		let s = snapshot(vec![vtxo(1, TIP + 300), vtxo(2, TIP + 301)],
			vec![pending(7, &[1], Some(TIP + 13))]);
		let schedule = plan_checked(&s, None);
		assert_eq!(schedule.participations.len(), 1);
		assert_eq!(schedule.participations[0].supersedes, vec![RoundStateId(7)]);
		assert_eq!(schedule.participations[0].inputs, ids(&[1, 2]));
	}

	#[cfg_attr(not(target_arch = "wasm32"), test)]
	#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
	fn a_vtxo_left_for_the_next_round_does_not_pull_a_scheduled_participation_along() {
		let s = snapshot(vec![vtxo(1, TIP - 50), vtxo(5, TIP + 50)],
			vec![pending(7, &[5], Some(TIP + 30))]);
		let schedule = plan_checked(&s, None);
		assert_eq!(schedule.participations.len(), 2, "{:?}", schedule);
		assert_eq!(schedule.participations[0].matches, Some(RoundStateId(7)));
		let new = new_participations(&schedule);
		assert_eq!(new.len(), 1);
		assert_eq!(new[0].inputs, ids(&[1]));
		assert_eq!(new[0].height, None);
		assert!(new[0].supersedes.is_empty());
	}

	#[cfg_attr(not(target_arch = "wasm32"), test)]
	#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
	fn a_lost_input_resubmits_the_survivors() {
		let s = snapshot(vec![vtxo(2, TIP + 1000)],
			vec![pending(7, &[1, 2], Some(TIP + 500))]);
		let schedule = plan_checked(&s, None);
		assert_eq!(schedule.participations.len(), 1);
		assert_eq!(schedule.participations[0].inputs, ids(&[2]));
		assert_eq!(schedule.participations[0].height, Some(h(TIP + 500)));
		assert_eq!(schedule.participations[0].supersedes, vec![RoundStateId(7)]);
	}

	#[cfg_attr(not(target_arch = "wasm32"), test)]
	#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
	fn a_resubmitted_participation_keeps_its_cosigners() {
		let s = snapshot(vec![vtxo(2, TIP + 1000)],
			vec![requiring(pending(7, &[1, 2], Some(TIP + 500)))]);
		let schedule = plan_checked(&s, None);
		let survivor = only_participation(&schedule, &[2]);
		assert_eq!(survivor.supersedes, vec![RoundStateId(7)]);
		assert_eq!(survivor.cosigner_strategy, require_one());

		let s = snapshot(vec![vtxo(1, TIP + 300), vtxo(2, TIP + 301)],
			vec![requiring(pending(7, &[1, 2], None))]);
		let req = RefreshRequest::Delegated { vtxos: ids(&[1]) };
		let schedule = plan_checked(&s, Some(&req));
		let survivor = schedule.participations.iter().find(|p| p.inputs == ids(&[2]))
			.expect("the other input is resubmitted");
		assert_eq!(survivor.supersedes, vec![RoundStateId(7)]);
		assert_eq!(survivor.cosigner_strategy, require_one());
		let requested = schedule.participations.iter().find(|p| p.inputs == ids(&[1]))
			.expect("the requested input is submitted");
		assert_eq!(requested.cosigner_strategy, CosignerStrategy::Unrestricted,
			"a request takes the configured strategy");
	}

	#[cfg_attr(not(target_arch = "wasm32"), test)]
	#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
	fn a_dropped_participation_resubmits_the_rest_even_when_frozen() {
		for height in [None, Some(TIP + 5)] {
			let mut dropped = requiring(pending(7, &[1, 2], height));
			dropped.dropped = true;
			let s = snapshot(vec![vtxo(2, TIP + 1000)], vec![dropped]);
			let schedule = plan_checked(&s, None);
			let survivor = only_participation(&schedule, &[2]);
			assert_eq!(survivor.height, height.map(h));
			assert_eq!(survivor.supersedes, vec![RoundStateId(7)]);
			assert_eq!(survivor.cosigner_strategy, require_one());
		}
	}

	#[cfg_attr(not(target_arch = "wasm32"), test)]
	#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
	fn a_vtxo_only_joins_a_participation_requiring_the_same_cosigners() {
		let s = snapshot(vec![vtxo(1, TIP + 1000), vtxo(2, TIP + 1050)],
			vec![requiring(pending(7, &[1], Some(TIP + 1000 - 144)))]);
		let schedule = plan_checked(&s, None);
		assert!(schedule.participations.iter().any(|p| p.matches == Some(RoundStateId(7))));
		let own = new_participations(&schedule);
		assert_eq!(own.len(), 1, "{:?}", schedule);
		assert_eq!(own[0].inputs, ids(&[2]));
		assert_eq!(own[0].cosigner_strategy, CosignerStrategy::Unrestricted);
		assert!(own[0].supersedes.is_empty());

		// A rider skips the soonest participation for one requiring its cosigners.
		let mut rider = vtxo(3, TIP + 9000);
		rider.should_refresh = true;
		let s = snapshot(vec![vtxo(1, TIP + 1000), vtxo(2, TIP + 3000), rider], vec![
			requiring(pending(7, &[1], Some(TIP + 856))),
			pending(8, &[2], Some(TIP + 2856)),
		]);
		let schedule = plan_checked(&s, None);
		let joined = new_participations(&schedule);
		assert_eq!(joined.len(), 1, "{:?}", schedule);
		assert_eq!(joined[0].inputs, ids(&[2, 3]));
		assert_eq!(joined[0].supersedes, vec![RoundStateId(8)]);

		// And a held rider stays.
		let mut rider = vtxo(2, TIP + 3000);
		rider.should_refresh = true;
		let s = snapshot(vec![vtxo(1, TIP + 1000), rider, vtxo(3, TIP + 3001)], vec![
			pending(7, &[1], Some(TIP + 856)),
			requiring(pending(8, &[2, 3], Some(TIP + 2856))),
		]);
		let schedule = plan_checked(&s, None);
		assert!(new_participations(&schedule).is_empty(), "{:?}", schedule);
	}

	#[cfg_attr(not(target_arch = "wasm32"), test)]
	#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
	fn a_delegated_request_leaves_the_vtxos_of_other_cosigners() {
		let mut v2 = vtxo(2, TIP + 1000);
		v2.must_refresh = true;
		let s = snapshot(vec![vtxo(1, TIP + 999), v2],
			vec![requiring(pending(7, &[2], Some(TIP + 500)))]);
		let req = RefreshRequest::Delegated { vtxos: ids(&[1]) };
		let schedule = plan_checked(&s, Some(&req));
		let next_round = schedule.participations.iter().find(|p| p.height.is_none())
			.expect("a next-round participation");
		assert_eq!(next_round.inputs, ids(&[1]));
		assert!(schedule.participations.iter().any(|p| p.matches == Some(RoundStateId(7))));

		// The user cosigns an interactive round.
		let req = RefreshRequest::Interactive { vtxos: ids(&[1]) };
		let schedule = plan_checked(&s, Some(&req));
		assert_eq!(schedule.immediate, ids(&[1, 2]));
	}

	#[cfg_attr(not(target_arch = "wasm32"), test)]
	#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
	fn a_participation_with_no_spendable_input_left_needs_nothing() {
		let s = snapshot(vec![], vec![pending(7, &[1], Some(TIP + 500))]);
		let schedule = plan_checked(&s, None);
		assert!(schedule.participations.is_empty());
	}

	#[cfg_attr(not(target_arch = "wasm32"), test)]
	#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
	fn two_live_participations_over_one_input_leave_it_with_the_later_one() {
		let s = snapshot(vec![vtxo(1, TIP + 1000), vtxo(2, TIP + 1001)], vec![
			pending(7, &[1, 2], Some(TIP + 500)),
			pending(9, &[1], Some(TIP + 500)),
		]);
		let schedule = plan_checked(&s, None);
		let later = schedule.participations.iter().find(|p| p.matches == Some(RoundStateId(9)))
			.expect("the later submission is the one the server kept");
		assert_eq!(later.inputs, ids(&[1]));
		let survivor = schedule.participations.iter().find(|p| p.supersedes.contains(&RoundStateId(7)))
			.expect("the earlier one is resubmitted without the shared input");
		assert_eq!(survivor.inputs, ids(&[2]));
		assert_eq!(survivor.supersedes, vec![RoundStateId(7)],
			"the later participation does not hold the survivor, so it is not superseded");
	}

	#[cfg_attr(not(target_arch = "wasm32"), test)]
	#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
	fn a_participation_a_later_one_took_every_input_of_is_overlapped() {
		let vtxos = vec![vtxo(1, TIP + 1000), vtxo(2, TIP + 1001), vtxo(3, TIP + 1002)];
		for (earlier, later) in [
			(Some(TIP + 500), Some(TIP + 500)),
			(Some(TIP + 500), Some(TIP + 5)),
			(Some(TIP + 5), Some(TIP + 500)),
		] {
			let s = snapshot(vtxos.clone(), vec![
				pending(7, &[1], earlier),
				pending(9, &[1, 2], later),
				pending(10, &[3], Some(TIP + 600)),
			]);
			let schedule = plan_checked(&s, None);
			assert_eq!(schedule.overlapped, vec![RoundStateId(7)], "{:?} {:?}", earlier, later);
			assert!(schedule.participations.iter().any(|p| p.matches == Some(RoundStateId(9))));
			assert!(new_participations(&schedule).is_empty(), "{:?}", schedule);
		}

		// A frozen one sharing only some inputs is gone on the server too, so
		// the rest is resubmitted.
		let s = snapshot(vtxos, vec![
			pending(7, &[1, 3], Some(TIP + 5)),
			pending(9, &[1, 2], Some(TIP + 500)),
		]);
		let schedule = plan_checked(&s, None);
		assert!(schedule.overlapped.is_empty());
		let rest = new_participations(&schedule);
		assert_eq!(rest.len(), 1);
		assert_eq!(rest[0].inputs, ids(&[3]));
		assert_eq!(rest[0].height, Some(h(TIP + 5)));
		assert_eq!(rest[0].supersedes, vec![RoundStateId(7)]);
	}

	#[cfg_attr(not(target_arch = "wasm32"), test)]
	#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
	fn a_participation_goes_stale_grace_blocks_past_its_height() {
		let s = snapshot(vec![], vec![]);
		assert!(!s.is_stale(None));
		assert!(!s.is_stale(Some(h(TIP - 11))));
		assert!(s.is_stale(Some(h(TIP - 12))));
		assert!(s.is_frozen(Some(h(TIP - 12))), "a stale participation stays frozen");
	}

	#[cfg_attr(not(target_arch = "wasm32"), test)]
	#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
	fn a_rider_in_the_soonest_participation_stays() {
		let mut v1 = vtxo(1, TIP + 1000);
		v1.must_refresh = true;
		let mut v2 = vtxo(2, TIP + 1001);
		v2.should_refresh = true;
		let s = snapshot(vec![v1, v2], vec![pending(7, &[1, 2], Some(TIP + 500))]);
		let schedule = plan_checked(&s, None);
		assert_eq!(schedule.participations.len(), 1);
		assert_eq!(schedule.participations[0].matches, Some(RoundStateId(7)));
		assert!(schedule.immediate.is_empty());
	}

	#[cfg_attr(not(target_arch = "wasm32"), test)]
	#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
	fn a_rider_joins_the_soonest_participation_whatever_its_expiry() {
		let mut rider = vtxo(3, TIP + 9000);
		rider.should_refresh = true;
		let s = snapshot(vec![vtxo(1, TIP + 1000), vtxo(2, TIP + 3000), rider], vec![
			pending(7, &[1], Some(TIP + 856)),
			pending(8, &[2], Some(TIP + 2856)),
		]);
		let schedule = plan_checked(&s, None);
		let joined = new_participations(&schedule);
		assert_eq!(joined.len(), 1);
		assert_eq!(joined[0].inputs, ids(&[1, 3]));
		assert_eq!(joined[0].height, Some(h(TIP + 856)), "a rider does not move the height");
		assert_eq!(joined[0].supersedes, vec![RoundStateId(7)]);
	}

	#[cfg_attr(not(target_arch = "wasm32"), test)]
	#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
	fn a_held_rider_only_moves_earlier() {
		let mut rider = vtxo(2, TIP + 3000);
		rider.should_refresh = true;
		let s = snapshot(vec![vtxo(1, TIP + 1000), rider, vtxo(3, TIP + 3001)], vec![
			pending(7, &[1], Some(TIP + 856)),
			pending(8, &[2, 3], Some(TIP + 2856)),
		]);
		let schedule = plan_checked(&s, None);
		let joined = schedule.participations.iter().find(|p| p.inputs.contains(&vid(2)))
			.expect("the rider is scheduled");
		assert_eq!(joined.inputs, ids(&[1, 2]));
		assert_eq!(joined.height, Some(h(TIP + 856)));
		assert_eq!(joined.supersedes, vec![RoundStateId(7), RoundStateId(8)]);
		let left = schedule.participations.iter().find(|p| p.inputs == ids(&[3]))
			.expect("the participation it left is resubmitted");
		assert_eq!(left.height, Some(h(TIP + 2856)));
		assert_eq!(left.supersedes, vec![RoundStateId(8)],
			"either submission makes the server drop the participation the rider left");
		let superseded = schedule.participations.iter()
			.flat_map(|p| p.supersedes.iter().copied()).collect::<HashSet<_>>();
		assert_eq!(superseded, [RoundStateId(7), RoundStateId(8)].into());

		// A rider in the soonest participation has nowhere earlier to go.
		let mut rider = vtxo(1, TIP + 1000);
		rider.must_refresh = true;
		let s = snapshot(vec![rider, vtxo(2, TIP + 3000)], vec![
			pending(7, &[1], Some(TIP + 856)),
			pending(8, &[2], Some(TIP + 2856)),
		]);
		let schedule = plan_checked(&s, None);
		assert!(new_participations(&schedule).is_empty());
	}

	#[cfg_attr(not(target_arch = "wasm32"), test)]
	#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
	fn a_rider_due_before_every_participation_opens_its_own() {
		let mut r1 = vtxo(2, TIP + 300);
		r1.must_refresh = true;
		let mut r2 = vtxo(3, TIP + 9000);
		r2.should_refresh = true;
		let s = snapshot(vec![vtxo(1, TIP + 1000), r1, r2],
			vec![pending(7, &[1], Some(TIP + 856))]);
		let schedule = plan_checked(&s, None);
		let own = new_participations(&schedule);
		assert_eq!(own.len(), 1);
		assert_eq!(own[0].inputs, ids(&[2, 3]), "the next rider joins the new soonest one");
		assert_eq!(own[0].height, Some(h(TIP + 300 - 144)));
		assert!(schedule.participations.iter().any(|p| p.matches == Some(RoundStateId(7))));
	}

	#[cfg_attr(not(target_arch = "wasm32"), test)]
	#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
	fn riders_skip_a_frozen_or_full_participation() {
		let mut rider = vtxo(3, TIP + 9000);
		rider.should_refresh = true;
		let mut s = snapshot(vec![vtxo(1, TIP + 300), vtxo(2, TIP + 1000), rider], vec![
			pending(7, &[1], Some(TIP + 5)), // frozen
			pending(8, &[2], Some(TIP + 856)),
		]);
		let schedule = plan_checked(&s, None);
		let joined = new_participations(&schedule);
		assert_eq!(joined.len(), 1);
		assert_eq!(joined[0].inputs, ids(&[2, 3]));

		s.cfg.max_inputs = 1;
		let schedule = plan_checked(&s, None);
		let own = new_participations(&schedule);
		assert_eq!(own.len(), 1);
		assert_eq!(own[0].inputs, ids(&[3]));
		assert_eq!(own[0].height, Some(h(TIP + 9000 - 144)));
	}

	#[cfg_attr(not(target_arch = "wasm32"), test)]
	#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
	fn participations_group_split_and_take_riders_by_expiry() {
		// Mainnet, tip 1000: A (2000), B (2100) and C (5000) arrive together.
		let tip = 1000;
		let mut s = snapshot(vec![vtxo(1, 2000), vtxo(2, 2100), vtxo(3, 5000)], vec![]);
		s.tip = h(tip);
		let first = plan_checked(&s, None);
		let heights = first.participations.iter()
			.map(|p| (p.inputs.clone(), p.height)).collect::<Vec<_>>();
		assert_eq!(heights, vec![(ids(&[1, 2]), Some(h(1856))), (ids(&[3]), Some(h(4856)))]);

		// D (2050) joins {A, B}; E (1900) would spread 200 and opens its own;
		// F (9000), should-refresh, rides the soonest: {E}.
		let mut f = vtxo(6, 9000);
		f.should_refresh = true;
		s.vtxos.extend([vtxo(4, 2050), vtxo(5, 1900), f]);
		s.pending = vec![pending(1, &[1, 2], Some(1856)), pending(2, &[3], Some(4856))];
		let second = plan_checked(&s, None);
		let with = |id| second.participations.iter().find(|p| p.inputs.contains(&vid(id)))
			.map(|p| (p.inputs.clone(), p.height)).expect("scheduled");
		assert_eq!(with(4), (ids(&[1, 2, 4]), Some(h(1856))));
		assert_eq!(with(5), (ids(&[5, 6]), Some(h(1756))));
		assert_eq!(with(3), (ids(&[3]), Some(h(4856))));

		// C, once should-refresh, moves to {E, F} too.
		s.vtxos.iter_mut().filter(|v| v.id == vid(3)).for_each(|v| v.should_refresh = true);
		s.pending = vec![
			pending(1, &[1, 2, 4], Some(1856)),
			pending(2, &[3], Some(4856)),
			pending(3, &[5, 6], Some(1756)),
		];
		let third = plan_checked(&s, None);
		let joined = new_participations(&third);
		assert_eq!(joined.len(), 1);
		assert_eq!(joined[0].inputs, ids(&[5, 6, 3]));
		assert_eq!(joined[0].height, Some(h(1756)));
	}

	#[cfg_attr(not(target_arch = "wasm32"), test)]
	#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
	fn a_request_moves_a_participation_earlier_but_never_later() {
		let s = snapshot(vec![vtxo(1, TIP + 1000)],
			vec![pending(7, &[1], Some(TIP + 500))]);

		let earlier = RefreshRequest::Scheduled { vtxos: ids(&[1]), height: h(TIP + 400) };
		let schedule = plan_checked(&s, Some(&earlier));
		assert_eq!(schedule.participations.len(), 1);
		assert_eq!(schedule.participations[0].height, Some(h(TIP + 400)));
		assert_eq!(schedule.participations[0].supersedes, vec![RoundStateId(7)]);

		let later = RefreshRequest::Scheduled { vtxos: ids(&[1]), height: h(TIP + 600) };
		let schedule = plan_checked(&s, Some(&later));
		assert_eq!(schedule.participations.len(), 1);
		assert_eq!(schedule.participations[0].matches, Some(RoundStateId(7)), "soonest wins");
	}

	#[cfg_attr(not(target_arch = "wasm32"), test)]
	#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
	fn a_request_does_not_keep_an_input_in_a_displaced_participation() {
		// The server holds 1 in the later state 9, at the later height.
		let s = snapshot(vec![vtxo(1, TIP + 1000)], vec![
			pending(7, &[1], Some(TIP + 100)),
			pending(9, &[1], Some(TIP + 500)),
		]);
		let request = RefreshRequest::Scheduled { vtxos: ids(&[1]), height: h(TIP + 200) };
		let schedule = plan_checked(&s, Some(&request));
		let p = only_participation(&schedule, &[1]);
		assert_eq!(p.matches, None, "the earlier schedule of 1 is gone on the server");
		assert_eq!(p.height, Some(h(TIP + 200)));
	}

	#[cfg_attr(not(target_arch = "wasm32"), test)]
	#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
	fn a_requested_height_at_the_tip_means_the_next_round() {
		let s = snapshot(vec![vtxo(1, TIP + 1000)], vec![]);
		let req = RefreshRequest::Scheduled { vtxos: ids(&[1]), height: h(TIP) };
		let schedule = plan_checked(&s, Some(&req));
		let p = only_participation(&schedule, &[1]);
		assert_eq!(p.height, None);
		assert!(schedule.immediate.is_empty(), "a scheduled request executes nothing");
	}

	#[cfg_attr(not(target_arch = "wasm32"), test)]
	#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
	fn an_immediate_request_takes_must_and_should_along() {
		let mut v2 = vtxo(2, TIP + 1000);
		v2.must_refresh = true;
		let mut v3 = vtxo(3, TIP + 1001);
		v3.should_refresh = true;
		let mut v4 = vtxo(4, TIP + 1002);
		v4.should_refresh = true;
		let s = snapshot(vec![vtxo(1, TIP + 999), v2, v3, v4, vtxo(5, TIP + 2000)], vec![
			pending(7, &[2], Some(TIP + 500)),
			pending(8, &[4], Some(TIP + 5)), // frozen
		]);

		// Interactive: everything, scheduled or not, except the frozen input.
		let req = RefreshRequest::Interactive { vtxos: ids(&[1]) };
		let schedule = plan_checked(&s, Some(&req));
		assert_eq!(schedule.immediate, ids(&[1, 2, 3]));
		assert!(schedule.participations.iter().any(|p| p.matches == Some(RoundStateId(8))));
		assert!(!schedule.participations.iter().any(|p| p.inputs.contains(&vid(2))),
			"a VTXO refreshed right away is not scheduled");
		assert!(!schedule.participations.iter().any(|p| p.supersedes.contains(&RoundStateId(7))),
			"nothing is left of the participation the request empties");

		// Delegated: a next-round participation takes the same set and
		// supersedes the one it empties. The frozen one stays.
		let req = RefreshRequest::Delegated { vtxos: ids(&[1]) };
		let schedule = plan_checked(&s, Some(&req));
		assert!(schedule.immediate.is_empty());
		let next_round = schedule.participations.iter().find(|p| p.height.is_none())
			.expect("a next-round participation");
		assert_eq!(next_round.inputs, ids(&[1, 2, 3]));
		assert_eq!(next_round.supersedes, vec![RoundStateId(7)]);
		assert!(schedule.participations.iter().any(|p| p.matches == Some(RoundStateId(8))));

		// An empty request, as delegated maintenance sends, still takes the
		// must VTXO out of its participation.
		let req = RefreshRequest::Delegated { vtxos: vec![] };
		let schedule = plan_checked(&s, Some(&req));
		let next_round = schedule.participations.iter().find(|p| p.height.is_none())
			.expect("a next-round participation");
		assert_eq!(next_round.inputs, ids(&[2, 3]));

		let req = RefreshRequest::Delegated { vtxos: ids(&[2]) };
		let schedule = plan_checked(&s, Some(&req));
		let next_round = schedule.participations.iter().find(|p| p.height.is_none())
			.expect("a next-round participation");
		assert_eq!(next_round.inputs, ids(&[2, 3]));
		assert_eq!(next_round.supersedes, vec![RoundStateId(7)],
			"the participation the request empties is replaced by the next-round one");
	}

	#[cfg_attr(not(target_arch = "wasm32"), test)]
	#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
	fn should_refresh_alone_triggers_nothing() {
		let mut v1 = vtxo(1, TIP + 1000);
		v1.should_refresh = true;
		let s = snapshot(vec![v1], vec![]);
		let req = RefreshRequest::Interactive { vtxos: vec![] };
		let schedule = plan_checked(&s, Some(&req));
		assert!(schedule.immediate.is_empty());
		assert_eq!(schedule.participations.len(), 1, "it is scheduled like any other");
	}

	#[cfg_attr(not(target_arch = "wasm32"), test)]
	#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
	fn a_next_round_request_opens_up_the_frozen_participation_it_names() {
		let s = snapshot(vec![vtxo(4, TIP + 300), vtxo(6, TIP + 301)],
			vec![pending(8, &[4, 6], Some(TIP + 5))]);

		let req = RefreshRequest::Interactive { vtxos: ids(&[4]) };
		let schedule = plan_checked(&s, Some(&req));
		assert_eq!(schedule.immediate, ids(&[4]));
		assert_eq!(schedule.participations.len(), 1);
		assert_eq!(schedule.participations[0].inputs, ids(&[6]), "the other input is resubmitted");
		assert_eq!(schedule.participations[0].supersedes, vec![RoundStateId(8)]);

		let req = RefreshRequest::Delegated { vtxos: ids(&[4]) };
		let schedule = plan_checked(&s, Some(&req));
		assert_eq!(schedule.participations.len(), 2, "{:?}", schedule);
		assert!(schedule.immediate.is_empty(), "a delegated request executes nothing");
		let next_round = schedule.participations.iter().find(|p| p.height.is_none())
			.expect("a next-round participation");
		assert_eq!(next_round.inputs, ids(&[4]));
		let rest = schedule.participations.iter().find(|p| p.inputs == ids(&[6]))
			.expect("the other input is resubmitted");
		assert_eq!(rest.supersedes, vec![RoundStateId(8)]);

		// A scheduled request leaves a frozen participation alone.
		let req = RefreshRequest::Scheduled { vtxos: ids(&[4]), height: h(TIP + 100) };
		let schedule = plan_checked(&s, Some(&req));
		assert_eq!(schedule.participations.len(), 1);
		assert_eq!(schedule.participations[0].matches, Some(RoundStateId(8)));
	}

	#[cfg_attr(not(target_arch = "wasm32"), test)]
	#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
	fn a_cluster_does_not_join_an_opened_next_round_participation() {
		let s = snapshot(vec![vtxo(4, TIP + 300), vtxo(6, TIP + 301), vtxo(9, TIP + 350)],
			vec![pending(8, &[4, 6], None)]);
		let req = RefreshRequest::Delegated { vtxos: ids(&[4]) };
		let schedule = plan_checked(&s, Some(&req));
		let with_9 = schedule.participations.iter().find(|p| p.inputs.contains(&vid(9)))
			.expect("scheduled");
		assert_eq!(with_9.inputs, ids(&[9]));
		assert_eq!(with_9.height, Some(h(TIP + 350 - 144)));
	}

	#[cfg_attr(not(target_arch = "wasm32"), test)]
	#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
	fn an_interactive_request_takes_vtxos_along_up_to_the_caps() {
		let mut v2 = vtxo(2, TIP + 300);
		v2.must_refresh = true;
		let mut v3 = vtxo(3, TIP + 200);
		v3.must_refresh = true;
		let mut v4 = vtxo(4, TIP + 5000);
		v4.should_refresh = true;
		let mut s = snapshot(vec![vtxo(1, TIP + 1000), v2, v3, v4], vec![]);
		s.cfg.max_amount = Some(sat(25_000));
		let req = RefreshRequest::Interactive { vtxos: ids(&[1]) };
		let schedule = plan_checked(&s, Some(&req));
		assert_eq!(schedule.immediate, ids(&[1, 3]), "the soonest expiry goes first");
		for id in [2, 4] {
			assert!(schedule.participations.iter().any(|p| p.inputs.contains(&vid(id))),
				"VTXO {} that did not fit is scheduled", id);
		}

		s.cfg.max_amount = None;
		s.cfg.max_inputs = 2;
		let schedule = plan_checked(&s, Some(&req));
		assert_eq!(schedule.immediate, ids(&[1, 3]));
	}

	#[cfg_attr(not(target_arch = "wasm32"), test)]
	#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
	fn a_schedule_is_a_fixpoint() {
		let s = snapshot(vec![
			vtxo(1, TIP + 1000), vtxo(2, TIP + 1050), vtxo(3, TIP + 3000), vtxo(4, TIP + 134),
		], vec![pending(7, &[1], Some(TIP + 1000 - 144))]);
		let first = plan_checked(&s, None);

		// Act on it: every new participation becomes a pending one, superseded ones go.
		let act = |s: &WalletSnapshot, schedule: &RefreshSchedule, next_id: u32| {
			let superseded = schedule.participations.iter()
				.flat_map(|p| p.supersedes.iter().copied())
				.collect::<HashSet<_>>();
			let mut pending = s.pending.iter().filter(|p| !superseded.contains(&p.state_id))
				.cloned().collect::<Vec<_>>();
			for (i, p) in schedule.participations.iter().filter(|p| p.is_new()).enumerate() {
				pending.push(PendingParticipation {
					state_id: RoundStateId(next_id + i as u32),
					inputs: p.inputs.clone(),
					height: p.height,
					dropped: false,
					cosigner_strategy: p.cosigner_strategy.clone(),
				});
			}
			WalletSnapshot { pending, ..s.clone() }
		};
		let s2 = act(&s, &first, 100);

		let second = plan_checked(&s2, None);
		assert!(second.participations.iter().all(|p| !p.is_new()), "nothing left to do: {:?}", second);

		// Nor after the tip moves.
		let mut s3 = s2.clone();
		s3.tip = h(TIP + 50);
		let third = plan_checked(&s3, None);
		assert!(third.participations.iter().all(|p| !p.is_new()), "{:?}", third);

		// Riders move to the soonest participation once, and stay there.
		s3.vtxos.iter_mut().for_each(|v| v.must_refresh = true);
		let moved = plan_checked(&s3, None);
		let s4 = act(&s3, &moved, 200);
		let fourth = plan_checked(&s4, None);
		assert!(fourth.participations.iter().all(|p| !p.is_new()), "{:?}", fourth);
	}
}
