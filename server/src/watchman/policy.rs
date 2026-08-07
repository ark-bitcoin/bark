
use bitcoin::secp256k1::PublicKey;
use bitcoin::{Amount, Transaction, Txid};

use ark::{ServerVtxo, ServerVtxoPolicy, VtxoId, VtxoPolicy};
use ark::lightning::PaymentHash;
use bitcoind_async_client::Client as BitcoindClient;
use bitcoin_ext::{fee, BlockDelta, BlockHeight, P2TR_DUST};
use server_log::slog;
use tracing::{error, warn};

use crate::bitcoind as bcd;
use crate::database::Db;
use super::{Action, Config};

/// How many blocks before a claim's deadline we start alerting that it is
/// still unconfirmed. Past the deadline the counterparty can spend the VTXO
/// too, and we are racing them.
const CLAIM_DEADLINE_ALERT_DELTA: BlockDelta = BlockDelta::new(12);

#[derive(Debug, Clone, Copy)]
struct ProgressSpec {
	next_txid: Txid,
	is_signed: bool,
}

/// We ignore transactions with dust-outputs because they are non-standard.
/// Their is no point in trying to claim them. We will only get warnings
///
/// We only do this if the input is sufficiently small so we only
/// do this on txs that are not economically relevant.`
fn is_ignorable_dust(tx: &Transaction, input_amount: Amount) -> bool {
	if input_amount >= P2TR_DUST * 2 || tx.input.len() != 1 {
		return false;
	}
	tx.output.iter().any(|o| {
		!o.script_pubkey.is_op_return()
			&& o.script_pubkey != *fee::P2A_SCRIPT
			&& o.value < o.script_pubkey.minimal_non_dust()
	})
}

struct ActionParams<T = ()> {
	vtxo_id: VtxoId,
	chain_tip_height: BlockHeight,
	//TODO(stevenroose) why option
	progress_grace_period: Option<BlockDelta>,
	expiry_height: BlockHeight,
	exit_delta: BlockDelta,
	confirmed_at: BlockHeight,
	/// Policy-specific extra database
	///
	/// Defaults to nothing (`()`).
	policy_extras: T,
}

impl ActionParams<()> {
	/// Add policy extras to the params
	fn with_policy_extras<U>(self, policy_extras: U) -> ActionParams<U> {
		ActionParams {
			vtxo_id: self.vtxo_id,
			chain_tip_height: self.chain_tip_height,
			progress_grace_period: self.progress_grace_period,
			expiry_height: self.expiry_height,
			exit_delta: self.exit_delta,
			confirmed_at: self.confirmed_at,
			policy_extras,
		}
	}
}

struct PubkeyExtra {
	/// The next transaction in the chain, if any.
	next_tx: Option<ProgressSpec>,
	/// we have the key in our db
	server_knows_key: bool,
}

struct HtlcExtra {
	/// The next transaction in the chain, if any.
	next_tx: Option<ProgressSpec>,
	/// The relative timelock of the unilateral claim clause.
	claim_exit_delta: BlockDelta,
}

struct HtlcSendExtra {
	/// The next transaction in the chain, if any.
	next_tx: Option<ProgressSpec>,
	htlc_expiry: BlockHeight,
	has_preimage: bool,
}

struct HtlcRecvExtra {
	/// The next transaction in the chain, if any.
	next_tx: Option<ProgressSpec>,
	htlc_expiry: BlockHeight,
	htlc_expiry_delta: BlockDelta,
}

/// Check if we can continue to the next tx in the chain from these params
///
/// If possible, it returns a `Wait` action until the grace period passed
/// and then a `Progress` action
fn try_progress<T>(
	params: &ActionParams<T>,
	next_tx: Option<ProgressSpec>,
	deadline: BlockHeight,
) -> Option<Action> {
	let txid = match next_tx {
		Some(s) if s.is_signed => s.next_txid,
		Some(s) /* !s.is_signed */ => {
			slog!(ProgressMissingSignature, vtxo_id: params.vtxo_id, txid: s.next_txid);
			return None;
		},
		None => return None,
	};

	if let Some(wait_blocks) = params.progress_grace_period {
		if params.chain_tip_height.checked_blocks_since(params.confirmed_at).unwrap_or(0) < wait_blocks.to_u32() {
			return Some(Action::Wait);
		}
	}

	Some(Action::Progress { txid, deadline })
}

/// Determine the action for an ServerOwned policy
///
/// We only want to sweep server owned after the expiry.
/// We do this so that we can mark connectors with the time they can
/// be swept.
fn decide_server_owned(params: &ActionParams) -> Action {
	if params.chain_tip_height >= params.expiry_height {
		Action::Sweep
	} else {
		Action::Wait
	}
}

/// Determine the action for an Expiry policy
///
/// Sweep if expired, otherwise wait
fn decide_action_expiry(params: &ActionParams) -> Action {
	if params.chain_tip_height >= params.expiry_height {
		Action::Sweep
	} else {
		Action::Wait
	}
}

/// Determine the action for an HarkForfeit policy
///
/// Always claim
fn decide_action_hark_forfeit(params: &ActionParams) -> Action {
	let deadline = params.confirmed_at + params.exit_delta;
	Action::Claim { deadline }
}

/// Determine action for Pubkey policy.
///
/// If a next tx exists, the vtxo has been spent via arkoor and we are no
/// longer the rightful owner — try to progress as watchtower for the new
/// owner, even if we still hold the ephemeral key. Otherwise, if we know
/// the key (e.g. an unspent pool vtxo whose parent tx hit the chain via a
/// sibling exit), sweep after the exit delta.
fn decide_action_pubkey(params: &ActionParams<PubkeyExtra>) -> Action {
	let after_exit_delta = params.confirmed_at + params.exit_delta;

	// Check next_tx before server_knows_key. We drop the input key when
	// arkooring out a pool vtxo, but rows arkoored before that fix
	// shipped, and any failed drop, can leave the key behind. This
	// ordering acts as defence in depth: the watchman defers to next_tx
	// as the source of ownership regardless of what keys we still hold.
	// If unsigned, wait rather than fall back to claiming.
	if params.policy_extras.next_tx.is_some() {
		return try_progress(
			params,
			params.policy_extras.next_tx,
			after_exit_delta,
		).unwrap_or(Action::Wait);
	}

	if params.policy_extras.server_knows_key
		&& params.chain_tip_height >= after_exit_delta
	{
		return Action::Sweep;
	}

	Action::Wait
}

/// Determine action for Htlc (HTLC between two users).
///
/// The server is not a party to the contract: every clause needs the key of
/// a user, so there is nothing for us to claim. But once we cosigned a claim
/// or refund, an exit of the HTLC is stale, and each party can still take
/// the output through its unilateral clause. We progress to the cosigned
/// spend before the first of those clauses opens.
fn decide_action_htlc(params: &ActionParams<HtlcExtra>) -> Action {
	// The claim party can spend after the claim exit delta and the refund
	// party no sooner than after the exit delta.
	let first_exit_delta = std::cmp::min(
		params.exit_delta, params.policy_extras.claim_exit_delta,
	);
	let deadline = params.confirmed_at + first_exit_delta;

	// If unsigned, wait: there is nothing else we can do with an HTLC.
	try_progress(params, params.policy_extras.next_tx, deadline).unwrap_or(Action::Wait)
}

/// Determine action for ServerHtlcSend (outgoing Lightning payment).
///
/// The server can claim with preimage after `exit_delta` from confirmation.
/// The user can reclaim after `htlc_expiry` AND `2*exit_delta` from confirmation.
///
/// Deadline is `max(htlc_expiry, confirmed_at + 2*exit_delta)`, as the user
/// needs both.
fn decide_action_server_htlc_send(params: &ActionParams<HtlcSendExtra>) -> Action {
	let confirmed_plus_2x = params.confirmed_at + params.exit_delta * 2;
	let deadline = std::cmp::max(params.policy_extras.htlc_expiry, confirmed_plus_2x);

	// A next tx, e.g. a revocation refund, means the HTLC is no longer ours.
	// If unsigned, wait rather than claim with a preimage of a later payment.
	if params.policy_extras.next_tx.is_some() {
		return try_progress(params, params.policy_extras.next_tx, deadline)
			.unwrap_or(Action::Wait);
	}

	if params.policy_extras.has_preimage {
		// A CSV spend can confirm at `confirmed_at + exit_delta`, so broadcast a block earlier.
		let claim_height = (params.confirmed_at + params.exit_delta).saturating_sub(BlockDelta::new(1));
		if params.chain_tip_height >= claim_height {
			return Action::Claim { deadline };
		}
	}

	Action::Wait
}

/// Determine action for ServerHtlcRecv (incoming Lightning payment).
///
/// The server can claim after `htlc_expiry` AND `exit_delta` from confirmation.
/// The user can claim with preimage after `htlc_expiry_delta + exit_delta` from confirmation.
///
/// Deadline is `confirmed_at + htlc_expiry_delta + exit_delta`.
fn decide_action_server_htlc_recv(params: &ActionParams<HtlcRecvExtra>) -> Action {
	let confirmed_plus_exit = params.confirmed_at + params.exit_delta;
	let deadline = confirmed_plus_exit + params.policy_extras.htlc_expiry_delta;

	// A next tx, e.g. the user's claim, means the HTLC is no longer ours.
	// If unsigned, wait rather than claim after the HTLC expiry.
	if params.policy_extras.next_tx.is_some() {
		return try_progress(params, params.policy_extras.next_tx, deadline)
			.unwrap_or(Action::Wait);
	}

	// A CSV spend can confirm at `confirmed_plus_exit`, so broadcast a block
	// earlier. Our claim's locktime is the tip, so the CLTV holds at the expiry.
	let claim_height = std::cmp::max(
		params.policy_extras.htlc_expiry,
		confirmed_plus_exit.saturating_sub(BlockDelta::new(1)),
	);
	if params.chain_tip_height >= claim_height {
		return Action::Claim { deadline };
	}

	Action::Wait
}

pub struct ActionContextFetcher<'a> {
	pub config: &'a Config,
	pub db: &'a Db,
	pub bitcoind: &'a BitcoindClient,
	pub chain_tip_height: BlockHeight,
}

impl ActionContextFetcher<'_> {
	pub async fn get_action(
		&self,
		vtxo: &ServerVtxo,
		confirmed_at: Option<BlockHeight>,
	) -> Action {
		let Some(confirmed_at) = confirmed_at else {
			return Action::Wait;
		};

		let params = self.build_params(vtxo, confirmed_at).await;

		let action = match vtxo.policy() {
			ServerVtxoPolicy::ServerOwned => {
				decide_server_owned(&params)
			},
			ServerVtxoPolicy::Expiry(_)
				| ServerVtxoPolicy::Checkpoint(_)
				| ServerVtxoPolicy::HarkLeaf(_)
				| ServerVtxoPolicy::HarkLeaf_v0(_)
			=> {
				// all these three are just an expiry for us, we can sweep them
				// when they expire and don't have to do anything otherwise
				decide_action_expiry(&params)
			},
			ServerVtxoPolicy::HarkForfeit(_) | ServerVtxoPolicy::HarkForfeit_v0(_) => {
				decide_action_hark_forfeit(&params)
			},
			ServerVtxoPolicy::User(VtxoPolicy::Pubkey(p)) => {
				let params = params.with_policy_extras(PubkeyExtra {
					next_tx: self.fetch_progress(vtxo).await,
					server_knows_key: self.check_server_knows_pubkey(p.user_pubkey).await,
				});

				decide_action_pubkey(&params)
			},
			ServerVtxoPolicy::User(VtxoPolicy::ServerHtlcSend(p)) => {
				let params = params.with_policy_extras(HtlcSendExtra {
					next_tx: self.fetch_progress(vtxo).await,
					htlc_expiry: p.htlc_expiry,
					has_preimage: self.check_have_payment_preimage(p.payment_hash).await,
				});
				decide_action_server_htlc_send(&params)
			},
			ServerVtxoPolicy::User(VtxoPolicy::ServerHtlcSend_v0(p)) => {
				let params = params.with_policy_extras(HtlcSendExtra {
					next_tx: self.fetch_progress(vtxo).await,
					htlc_expiry: p.htlc_expiry,
					has_preimage: self.check_have_payment_preimage(p.payment_hash).await,
				});
				decide_action_server_htlc_send(&params)
			},
			ServerVtxoPolicy::User(VtxoPolicy::ServerHtlcRecv(p)) => {
				let params = params.with_policy_extras(HtlcRecvExtra {
					next_tx: self.fetch_progress(vtxo).await,
					htlc_expiry: p.htlc_expiry,
					htlc_expiry_delta: p.htlc_expiry_delta,
				});
				decide_action_server_htlc_recv(&params)
			},
			ServerVtxoPolicy::User(VtxoPolicy::ServerHtlcRecv_v0(p)) => {
				let params = params.with_policy_extras(HtlcRecvExtra {
					next_tx: self.fetch_progress(vtxo).await,
					htlc_expiry: p.htlc_expiry,
					htlc_expiry_delta: p.htlc_expiry_delta,
				});
				decide_action_server_htlc_recv(&params)
			},
			ServerVtxoPolicy::User(VtxoPolicy::Htlc(p)) => {
				// Checkpoint outputs created by cosigned spends are swept
				// through the Checkpoint arm above.
				let params = params.with_policy_extras(HtlcExtra {
					next_tx: self.fetch_progress(vtxo).await,
					claim_exit_delta: p.claim_exit_delta,
				});
				decide_action_htlc(&params)
			},
		};

		match &action {
			Action::Progress { deadline: d, .. } if self.chain_tip_height > *d => {
				slog!(ProgressDeadlineExceeded,
					vtxo_id: vtxo.id(),
					deadline: *d,
					current_height: self.chain_tip_height,
				);
			},
			Action::Claim { deadline: d } if self.chain_tip_height > *d => {
				slog!(ClaimDeadlineExceeded,
					vtxo_id: vtxo.id(),
					deadline: *d,
					current_height: self.chain_tip_height,
				);
			},
			Action::Claim { deadline: d }
				if self.chain_tip_height >= d.saturating_sub(CLAIM_DEADLINE_ALERT_DELTA) =>
			{
				slog!(ClaimDeadlineApproaching,
					vtxo_id: vtxo.id(),
					deadline: *d,
					current_height: self.chain_tip_height,
				);
			},
			Action::Wait
				| Action::Sweep
				| Action::Progress { .. }
				| Action::Claim { .. }
			=> {},
		}

		action
	}

	async fn build_params(
		&self,
		vtxo: &ServerVtxo,
		confirmed_at: BlockHeight,
	) -> ActionParams {
		ActionParams {
			vtxo_id: vtxo.id(),
			chain_tip_height: self.chain_tip_height,
			progress_grace_period: Some(self.config.progress_grace_period),
			expiry_height: vtxo.expiry_height(),
			exit_delta: vtxo.exit_delta(),
			confirmed_at: confirmed_at,
			policy_extras: (),
		}
	}

	/// Fetch the next tx in the offchain tx chain for this VTXO and whether it is signed
	async fn fetch_progress(&self, vtxo: &ServerVtxo) -> Option<ProgressSpec> {
		let vtxo_state = self.db.read(async |t| t.get_server_vtxo_by_id(vtxo.id()).await).await
			.inspect_err(|e| warn!("DB error: {:#}", e))
			.ok()?;
		let oor_txid = vtxo_state.oor_spent_txid?;
		let vtx = self.db.read(async |t| t.get_virtual_transaction_by_txid(oor_txid).await).await
			.inspect_err(|e| warn!("DB error: {:#}", e))
			.ok()??;

		if let Some(ref tx) = vtx.signed_tx {
			if is_ignorable_dust(tx.as_ref(), vtxo.amount()) {
				slog!(ProgressIgnoredDust, vtxo_id: vtxo.id(), txid: oor_txid);
				return None;
			}
		}

		// For forfeit txs with connector inputs, we check if we should broadcast
		// the connector tx first.
		if let Some(ref tx) = vtx.signed_tx {
			let tx = tx.as_ref();
			if tx.input.len() > 1 {
				let child_txid = tx.compute_txid();

				if tx.input.len() > 2 {
					error!("progress tx with more than 2 inputs: {}", child_txid);
				}

				let parent_txid = tx.input[1].previous_output.txid;
				let status = bcd::tx_status(self.bitcoind, parent_txid).await.inspect_err(|e| {
					warn!("bitcoind rpc error fetching parent progress tx {} for {}: {:#}",
						parent_txid, child_txid, e,
					);
				}).ok()?;
				if !status.is_confirmed() {
					let vtx = self.db.read(async |t| t.get_virtual_transaction_by_txid(parent_txid).await).await
						.inspect_err(|e| warn!("DB error: {:#}", e)).ok()??;
					if vtx.signed_tx.is_none() {
						// connector txs should be signed
						error!("Progress {} depends on (connector) tx {} without signed_tx",
							child_txid, parent_txid,
						);
					}

					slog!(BroadcastingDependentTx, child_txid, parent_txid);

					return Some(ProgressSpec {
						next_txid: parent_txid,
						is_signed: vtx.signed_tx.is_some(),
					});
				}
			}
		}

		Some(ProgressSpec {
			next_txid: oor_txid,
			is_signed: vtx.signed_tx.is_some(),
		})
	}

	async fn check_have_payment_preimage(&self, payment_hash: PaymentHash) -> bool {
		// Check the htlc_settlement table (populated by the settler),
		// which is the single source of truth for preimages.
		self.db.read(async |t| t.get_htlc_settlement_by_payment_hash(payment_hash).await).await
			.inspect_err(|e| error!("DB error: {:#}", e))
			.ok().flatten()
			.is_some()
	}

	async fn check_server_knows_pubkey(&self, pk: PublicKey) -> bool {
		match self.db.read(async |t| t.fetch_ephemeral_tweak(pk).await).await {
			Ok(Some(_)) => true,
			_ => false,
		}
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use bitcoin::hashes::Hash;

	fn test_vtxo_id() -> VtxoId {
		VtxoId::from_slice(&[0; 36]).unwrap()
	}

	/// We allow the client a few blocks to complete their exit before we
	/// start competing with them by broadcasting the next tx. The server
	/// prefers that the client pays the fees for the exit.
	#[test]
	fn pubkey_waits_before_progress() {
		let params = ActionParams {
			vtxo_id: test_vtxo_id(),
			chain_tip_height: BlockHeight::new(105),
			progress_grace_period: Some(BlockDelta::new(6)),
			expiry_height: BlockHeight::new(1000),
			exit_delta: BlockDelta::new(144),
			confirmed_at: BlockHeight::new(100),
			policy_extras: PubkeyExtra {
				next_tx: None,
				server_knows_key: false,
			},
		};
		assert_eq!(decide_action_pubkey(&params), Action::Wait);
	}

	/// When progress is available and the wait period has passed,
	/// the server broadcasts the next transaction.
	#[test]
	fn pubkey_continues_after_wait_period() {
		let txid = Txid::from_byte_array([1; 32]);
		let params = ActionParams {
			vtxo_id: test_vtxo_id(),
			chain_tip_height: BlockHeight::new(106),
			progress_grace_period: Some(BlockDelta::new(6)),
			expiry_height: BlockHeight::new(1000),
			exit_delta: BlockDelta::new(144),
			confirmed_at: BlockHeight::new(100),
			policy_extras: PubkeyExtra {
				next_tx: Some(ProgressSpec { next_txid: txid, is_signed: true }),
				server_knows_key: false,
			},
		};
		// deadline = confirmed_at + exit_delta = 100 + 144 = 244
		assert_eq!(decide_action_pubkey(&params), Action::Progress { txid, deadline: BlockHeight::new(244) });
	}

	/// If no progress is available, the server waits even if the wait
	/// period has passed.
	#[test]
	fn pubkey_waits_without_progress() {
		let params = ActionParams {
			vtxo_id: test_vtxo_id(),
			chain_tip_height: BlockHeight::new(106),
			progress_grace_period: Some(BlockDelta::new(6)),
			expiry_height: BlockHeight::new(1000),
			exit_delta: BlockDelta::new(144),
			confirmed_at: BlockHeight::new(100),
			policy_extras: PubkeyExtra {
				next_tx: None,
				server_knows_key: false,
			},
		};
		assert_eq!(decide_action_pubkey(&params), Action::Wait);
	}

	/// If progress exists but the signature is missing, the server waits.
	#[test]
	fn pubkey_waits_without_signature() {
		let txid = Txid::from_byte_array([1; 32]);
		let params = ActionParams {
			vtxo_id: test_vtxo_id(),
			chain_tip_height: BlockHeight::new(106),
			progress_grace_period: Some(BlockDelta::new(6)),
			expiry_height: BlockHeight::new(1000),
			exit_delta: BlockDelta::new(144),
			confirmed_at: BlockHeight::new(100),
			policy_extras: PubkeyExtra {
				next_tx: Some(ProgressSpec { next_txid: txid, is_signed: false }),
				server_knows_key: false,
			},
		};
		assert_eq!(decide_action_pubkey(&params), Action::Wait);
	}

	/// When the server knows the key, it waits until the exit delta has passed
	/// before claiming (even without ancestry info).
	#[test]
	fn pubkey_knows_key_waits_before_exit_delta() {
		let params = ActionParams {
			vtxo_id: test_vtxo_id(),
			chain_tip_height: BlockHeight::new(243),
			progress_grace_period: Some(BlockDelta::new(6)),
			expiry_height: BlockHeight::new(1000),
			exit_delta: BlockDelta::new(144),
			confirmed_at: BlockHeight::new(100),
			policy_extras: PubkeyExtra {
				next_tx: None,
				server_knows_key: true,
			},
		};
		// after_exit_delta = confirmed_at + exit_delta = 100 + 144 = 244
		// chain_tip (243) < after_exit_delta (244), so wait
		assert_eq!(decide_action_pubkey(&params), Action::Wait);
	}

	/// When the server knows the key and the exit delta has passed, the vtxo
	/// is swept: the server owns the key directly, so nobody competes for it.
	#[test]
	fn pubkey_knows_key_sweeps_at_exit_delta() {
		let params = ActionParams {
			vtxo_id: test_vtxo_id(),
			chain_tip_height: BlockHeight::new(244),
			progress_grace_period: Some(BlockDelta::new(6)),
			expiry_height: BlockHeight::new(1000),
			exit_delta: BlockDelta::new(144),
			confirmed_at: BlockHeight::new(100),
			policy_extras: PubkeyExtra {
				next_tx: None,
				server_knows_key: true,
			},
		};
		// after_exit_delta = 100 + 144 = 244, chain_tip >= after_exit_delta
		// no deadline: server owns the key directly, no competing expiry
		assert_eq!(decide_action_pubkey(&params), Action::Sweep);
	}

	/// When the server still holds the ephemeral key (e.g. for a pool vtxo)
	/// but the vtxo has been arkoored to a user, progress wins over claim.
	/// Without this priority, the server would race the new owner and
	/// steal their funds.
	#[test]
	fn pubkey_progress_takes_priority_over_claim() {
		let txid = Txid::from_byte_array([1; 32]);
		let params = ActionParams {
			vtxo_id: test_vtxo_id(),
			chain_tip_height: BlockHeight::new(244),
			progress_grace_period: Some(BlockDelta::new(6)),
			expiry_height: BlockHeight::new(1000),
			exit_delta: BlockDelta::new(144),
			confirmed_at: BlockHeight::new(100),
			policy_extras: PubkeyExtra {
				next_tx: Some(ProgressSpec { next_txid: txid, is_signed: true }),
				server_knows_key: true,
			},
		};
		assert_eq!(decide_action_pubkey(&params), Action::Progress { txid, deadline: BlockHeight::new(244) });
	}

	/// If the next tx exists but is not signed, wait for the signature
	/// rather than claim — even if we hold the ephemeral key. Claiming
	/// here would steal from the new owner of the descendant.
	#[test]
	fn pubkey_waits_for_unsigned_next_tx_even_with_known_key() {
		let txid = Txid::from_byte_array([1; 32]);
		let params = ActionParams {
			vtxo_id: test_vtxo_id(),
			chain_tip_height: BlockHeight::new(300),
			progress_grace_period: Some(BlockDelta::new(6)),
			expiry_height: BlockHeight::new(1000),
			exit_delta: BlockDelta::new(144),
			confirmed_at: BlockHeight::new(100),
			policy_extras: PubkeyExtra {
				next_tx: Some(ProgressSpec { next_txid: txid, is_signed: false }),
				server_knows_key: true,
			},
		};
		assert_eq!(decide_action_pubkey(&params), Action::Wait);
	}

	/// Progress remains the answer no matter how far past `after_exit_delta`
	/// the chain tip has advanced. Pre-fix, `server_knows_key` would have
	/// flipped this to `Claim` once `chain_tip >= after_exit_delta`.
	#[test]
	fn pubkey_progresses_well_past_exit_delta_when_arkoored() {
		let txid = Txid::from_byte_array([2; 32]);
		let params = ActionParams {
			vtxo_id: test_vtxo_id(),
			chain_tip_height: BlockHeight::new(900),
			progress_grace_period: Some(BlockDelta::new(6)),
			expiry_height: BlockHeight::new(1000),
			exit_delta: BlockDelta::new(144),
			confirmed_at: BlockHeight::new(100),
			policy_extras: PubkeyExtra {
				next_tx: Some(ProgressSpec { next_txid: txid, is_signed: true }),
				server_knows_key: true,
			},
		};
		// after_exit_delta = 244; tip is at 900, well past it. Still progress.
		assert_eq!(decide_action_pubkey(&params), Action::Progress { txid, deadline: BlockHeight::new(244) });
	}

	/// Even when the server doesn't know the key, a signed `next_tx` whose
	/// grace period has elapsed should be progressed past `after_exit_delta`.
	/// This locks down the watchtower path independently of the key flag.
	#[test]
	fn pubkey_progresses_post_exit_delta_without_key() {
		let txid = Txid::from_byte_array([3; 32]);
		let params = ActionParams {
			vtxo_id: test_vtxo_id(),
			chain_tip_height: BlockHeight::new(500),
			progress_grace_period: Some(BlockDelta::new(6)),
			expiry_height: BlockHeight::new(1000),
			exit_delta: BlockDelta::new(144),
			confirmed_at: BlockHeight::new(100),
			policy_extras: PubkeyExtra {
				next_tx: Some(ProgressSpec { next_txid: txid, is_signed: true }),
				server_knows_key: false,
			},
		};
		assert_eq!(decide_action_pubkey(&params), Action::Progress { txid, deadline: BlockHeight::new(244) });
	}

	/// When the server holds the key and a signed `next_tx` is available
	/// but the grace period has not yet elapsed, the policy waits — the
	/// new owner is given a chance to broadcast first.
	#[test]
	fn pubkey_waits_for_grace_period_with_known_key() {
		let txid = Txid::from_byte_array([4; 32]);
		let params = ActionParams {
			vtxo_id: test_vtxo_id(),
			chain_tip_height: BlockHeight::new(105),
			progress_grace_period: Some(BlockDelta::new(6)),
			expiry_height: BlockHeight::new(1000),
			exit_delta: BlockDelta::new(144),
			confirmed_at: BlockHeight::new(100),
			policy_extras: PubkeyExtra {
				next_tx: Some(ProgressSpec { next_txid: txid, is_signed: true }),
				server_knows_key: true,
			},
		};
		// grace period = 6, confirmed_at = 100, tip = 105 → not elapsed.
		assert_eq!(decide_action_pubkey(&params), Action::Wait);
	}

	/// With `progress_grace_period = None`, a signed `next_tx` is progressed
	/// immediately. The known-key flag must not flip this to `Claim`.
	#[test]
	fn pubkey_progresses_immediately_without_grace_period() {
		let txid = Txid::from_byte_array([5; 32]);
		let params = ActionParams {
			vtxo_id: test_vtxo_id(),
			chain_tip_height: BlockHeight::new(100),
			progress_grace_period: None,
			expiry_height: BlockHeight::new(1000),
			exit_delta: BlockDelta::new(144),
			confirmed_at: BlockHeight::new(100),
			policy_extras: PubkeyExtra {
				next_tx: Some(ProgressSpec { next_txid: txid, is_signed: true }),
				server_knows_key: true,
			},
		};
		assert_eq!(decide_action_pubkey(&params), Action::Progress { txid, deadline: BlockHeight::new(244) });
	}

	/// A signed checkpoint tx is broadcast once the grace period passes,
	/// regardless of any bookkeeping flag.
	#[test]
	fn pubkey_progresses_on_unilateral_exit() {
		let txid = Txid::from_byte_array([1; 32]);
		let params = ActionParams {
			vtxo_id: test_vtxo_id(),
			chain_tip_height: BlockHeight::new(106),
			progress_grace_period: Some(BlockDelta::new(6)),
			expiry_height: BlockHeight::new(1000),
			exit_delta: BlockDelta::new(144),
			confirmed_at: BlockHeight::new(100),
			policy_extras: PubkeyExtra {
				next_tx: Some(ProgressSpec { next_txid: txid, is_signed: true }),
				server_knows_key: false,
			},
		};
		// deadline = confirmed_at + exit_delta = 100 + 144 = 244
		assert_eq!(decide_action_pubkey(&params), Action::Progress { txid, deadline: BlockHeight::new(244) });
	}

	/// Server waits for the safety margin before broadcasting progress,
	/// allowing the client to complete their exit first.
	#[test]
	fn htlc_send_waits_before_progress() {
		let txid = Txid::from_byte_array([1; 32]);
		let params = ActionParams {
			vtxo_id: test_vtxo_id(),
			chain_tip_height: BlockHeight::new(105),
			progress_grace_period: Some(BlockDelta::new(6)),
			expiry_height: BlockHeight::new(1000),
			exit_delta: BlockDelta::new(144),
			confirmed_at: BlockHeight::new(100),
			policy_extras: HtlcSendExtra {
				next_tx: Some(ProgressSpec { next_txid: txid, is_signed: true }),
				htlc_expiry: BlockHeight::new(500),
				has_preimage: false,
			},
		};
		assert_eq!(decide_action_server_htlc_send(&params), Action::Wait);
	}

	/// When progress is available and the wait period has passed,
	/// the server broadcasts the progress transaction.
	#[test]
	fn htlc_send_continues_after_wait_period() {
		let txid = Txid::from_byte_array([1; 32]);
		let mut params = ActionParams {
			vtxo_id: test_vtxo_id(),
			chain_tip_height: BlockHeight::new(106),
			progress_grace_period: Some(BlockDelta::new(6)),
			expiry_height: BlockHeight::new(1000),
			exit_delta: BlockDelta::new(144),
			confirmed_at: BlockHeight::new(100),
			policy_extras: HtlcSendExtra {
				next_tx: Some(ProgressSpec { next_txid: txid, is_signed: true }),
				htlc_expiry: BlockHeight::new(500),
				has_preimage: false,
			},
		};
		// deadline = max(htlc_expiry, confirmed_at + 2*exit_delta) = max(500, 100 + 288) = 500
		assert_eq!(decide_action_server_htlc_send(&params), Action::Progress { txid, deadline: BlockHeight::new(500) });

		// With an earlier expiry, the CSV decides: max(200, 388) = 388
		params.policy_extras.htlc_expiry = BlockHeight::new(200);
		assert_eq!(decide_action_server_htlc_send(&params), Action::Progress { txid, deadline: BlockHeight::new(388) });
	}

	/// Server has the preimage but must wait until the claim height
	/// (confirmed_at + exit_delta) before it can claim.
	#[test]
	fn htlc_send_waits_with_preimage_before_claim_height() {
		let params = ActionParams {
			vtxo_id: test_vtxo_id(),
			chain_tip_height: BlockHeight::new(242),
			progress_grace_period: Some(BlockDelta::new(6)),
			expiry_height: BlockHeight::new(1000),
			exit_delta: BlockDelta::new(144),
			confirmed_at: BlockHeight::new(100),
			policy_extras: HtlcSendExtra {
				next_tx: None,
				htlc_expiry: BlockHeight::new(500),
				has_preimage: true,
			},
		};
		// the claim can confirm at 100 + 144 = 244, so claim_height = 243
		// chain_tip (242) < claim_height (243), so wait
		assert_eq!(decide_action_server_htlc_send(&params), Action::Wait);
	}

	/// Server claims using the preimage once the claim height is reached.
	#[test]
	fn htlc_send_claims_with_preimage_at_claim_height() {
		let mut params = ActionParams {
			vtxo_id: test_vtxo_id(),
			chain_tip_height: BlockHeight::new(243),
			progress_grace_period: Some(BlockDelta::new(6)),
			expiry_height: BlockHeight::new(1000),
			exit_delta: BlockDelta::new(144),
			confirmed_at: BlockHeight::new(100),
			policy_extras: HtlcSendExtra {
				next_tx: None,
				htlc_expiry: BlockHeight::new(500),
				has_preimage: true,
			},
		};
		// claim_height = 100 + 144 - 1 = 243, chain_tip >= claim_height
		// deadline = max(500, 100 + 288) = 500
		assert_eq!(decide_action_server_htlc_send(&params), Action::Claim { deadline: BlockHeight::new(500) });

		// A revocation refund whose signature we don't have isn't ours to claim.
		let txid = Txid::from_byte_array([1; 32]);
		params.policy_extras.next_tx = Some(ProgressSpec { next_txid: txid, is_signed: false });
		assert_eq!(decide_action_server_htlc_send(&params), Action::Wait);
	}

	/// Without a preimage or progress tx, the server can only wait.
	#[test]
	fn htlc_send_waits_without_preimage_and_progress() {
		let params = ActionParams {
			vtxo_id: test_vtxo_id(),
			chain_tip_height: BlockHeight::new(300),
			progress_grace_period: Some(BlockDelta::new(6)),
			expiry_height: BlockHeight::new(1000),
			exit_delta: BlockDelta::new(144),
			confirmed_at: BlockHeight::new(100),
			policy_extras: HtlcSendExtra {
				next_tx: None,
				htlc_expiry: BlockHeight::new(500),
				has_preimage: false,
			},
		};
		assert_eq!(decide_action_server_htlc_send(&params), Action::Wait);
	}

	/// Server waits for the safety margin before broadcasting progress.
	#[test]
	fn htlc_recv_waits_before_progress() {
		let txid = Txid::from_byte_array([1; 32]);
		let params = ActionParams {
			vtxo_id: test_vtxo_id(),
			chain_tip_height: BlockHeight::new(105),
			progress_grace_period: Some(BlockDelta::new(6)),
			expiry_height: BlockHeight::new(1000),
			exit_delta: BlockDelta::new(144),
			confirmed_at: BlockHeight::new(100),
			policy_extras: HtlcRecvExtra {
				next_tx: Some(ProgressSpec { next_txid: txid, is_signed: true }),
				htlc_expiry: BlockHeight::new(500),
				htlc_expiry_delta: BlockDelta::new(40),
			},
		};
		assert_eq!(decide_action_server_htlc_recv(&params), Action::Wait);
	}

	/// When progress is available and the wait period has passed,
	/// the server broadcasts the progress transaction.
	#[test]
	fn htlc_recv_continues_after_wait_period() {
		let txid = Txid::from_byte_array([1; 32]);
		let params = ActionParams {
			vtxo_id: test_vtxo_id(),
			chain_tip_height: BlockHeight::new(106),
			progress_grace_period: Some(BlockDelta::new(6)),
			expiry_height: BlockHeight::new(1000),
			exit_delta: BlockDelta::new(144),
			confirmed_at: BlockHeight::new(100),
			policy_extras: HtlcRecvExtra {
				next_tx: Some(ProgressSpec { next_txid: txid, is_signed: true }),
				htlc_expiry: BlockHeight::new(500),
				htlc_expiry_delta: BlockDelta::new(40),
			},
		};
		// deadline = confirmed_at + htlc_expiry_delta + exit_delta = 100 + 40 + 144 = 284
		assert_eq!(
			decide_action_server_htlc_recv(&params),
			Action::Progress { txid, deadline: BlockHeight::new(284) },
		);
	}

	/// Server must wait until the claim height before it can claim.
	/// claim_height = max(htlc_expiry, confirmed_at + exit_delta - 1)
	#[test]
	fn htlc_recv_waits_before_claim_height() {
		let mut params = ActionParams {
			vtxo_id: test_vtxo_id(),
			chain_tip_height: BlockHeight::new(499),
			progress_grace_period: Some(BlockDelta::new(6)),
			expiry_height: BlockHeight::new(1000),
			exit_delta: BlockDelta::new(144),
			confirmed_at: BlockHeight::new(100),
			policy_extras: HtlcRecvExtra {
				next_tx: None,
				htlc_expiry: BlockHeight::new(500),
				htlc_expiry_delta: BlockDelta::new(40),
			},
		};
		// claim_height = max(500, 100 + 144 - 1) = max(500, 243) = 500
		// chain_tip (499) < claim_height (500), so wait
		assert_eq!(decide_action_server_htlc_recv(&params), Action::Wait);

		// With an earlier expiry, the CSV decides: claim_height = 243
		params.policy_extras.htlc_expiry = BlockHeight::new(200);
		params.chain_tip_height = BlockHeight::new(242);
		assert_eq!(decide_action_server_htlc_recv(&params), Action::Wait);
	}

	/// Server claims once the claim height is reached.
	#[test]
	fn htlc_recv_claims_at_claim_height() {
		let mut params = ActionParams {
			vtxo_id: test_vtxo_id(),
			chain_tip_height: BlockHeight::new(500),
			progress_grace_period: Some(BlockDelta::new(6)),
			expiry_height: BlockHeight::new(1000),
			exit_delta: BlockDelta::new(144),
			confirmed_at: BlockHeight::new(100),
			policy_extras: HtlcRecvExtra {
				next_tx: None,
				htlc_expiry: BlockHeight::new(500),
				htlc_expiry_delta: BlockDelta::new(40),
			},
		};
		// claim_height = max(500, 243) = 500, chain_tip >= claim_height
		// deadline = 100 + 40 + 144 = 284
		assert_eq!(decide_action_server_htlc_recv(&params), Action::Claim { deadline: BlockHeight::new(284) });

		// With an earlier expiry, the CSV decides: the claim can confirm at
		// 100 + 144 = 244, so claim_height = 243
		params.policy_extras.htlc_expiry = BlockHeight::new(200);
		params.chain_tip_height = BlockHeight::new(243);
		assert_eq!(decide_action_server_htlc_recv(&params), Action::Claim { deadline: BlockHeight::new(284) });

		// A user claim whose signature we don't have isn't ours to claim.
		let txid = Txid::from_byte_array([1; 32]);
		params.policy_extras.next_tx = Some(ProgressSpec { next_txid: txid, is_signed: false });
		assert_eq!(decide_action_server_htlc_recv(&params), Action::Wait);
	}

	fn htlc_params(
		chain_tip_height: u32,
		claim_exit_delta: u16,
		next_tx: Option<ProgressSpec>,
	) -> ActionParams<HtlcExtra> {
		ActionParams {
			vtxo_id: test_vtxo_id(),
			chain_tip_height: BlockHeight::new(chain_tip_height),
			progress_grace_period: Some(BlockDelta::new(6)),
			expiry_height: BlockHeight::new(1000),
			exit_delta: BlockDelta::new(144),
			confirmed_at: BlockHeight::new(100),
			policy_extras: HtlcExtra {
				next_tx,
				claim_exit_delta: BlockDelta::new(claim_exit_delta),
			},
		}
	}

	/// The server holds no key that can take an HTLC that nobody spent, so
	/// it never does anything with it, also after the exit delta.
	#[test]
	fn htlc_unspent_waits() {
		assert_eq!(decide_action_htlc(&htlc_params(105, 144, None)), Action::Wait);
		assert_eq!(decide_action_htlc(&htlc_params(900, 144, None)), Action::Wait);
	}

	/// A cosigned claim or refund is broadcast once the grace period has
	/// passed, before the first unilateral clause of the HTLC opens.
	#[test]
	fn htlc_progresses_cosigned_spend() {
		let txid = Txid::from_byte_array([1; 32]);
		let next_tx = || Some(ProgressSpec { next_txid: txid, is_signed: true });

		assert_eq!(decide_action_htlc(&htlc_params(105, 144, next_tx())), Action::Wait);
		assert_eq!(
			decide_action_htlc(&htlc_params(106, 144, next_tx())),
			Action::Progress { txid, deadline: BlockHeight::new(244) },
		);
		// A claim exit delta below the exit delta opens the claim clause first.
		assert_eq!(
			decide_action_htlc(&htlc_params(106, 20, next_tx())),
			Action::Progress { txid, deadline: BlockHeight::new(120) },
		);
		// A longer one does not move the deadline: the refund clause opens first.
		assert_eq!(
			decide_action_htlc(&htlc_params(106, 300, next_tx())),
			Action::Progress { txid, deadline: BlockHeight::new(244) },
		);
	}

	/// A spend that the client never registered has no signed tx to broadcast.
	#[test]
	fn htlc_waits_for_unsigned_spend() {
		let txid = Txid::from_byte_array([1; 32]);
		let next_tx = Some(ProgressSpec { next_txid: txid, is_signed: false });
		assert_eq!(decide_action_htlc(&htlc_params(200, 144, next_tx)), Action::Wait);
	}

	fn p2tr_spk() -> bitcoin::ScriptBuf {
		bitcoin::ScriptBuf::from_hex(
			"51201234123412341234123412341234123412341234123412341234123412341234",
		).unwrap()
	}

	fn tx_with_outputs(nb_inputs: usize, outputs: Vec<bitcoin::TxOut>) -> Transaction {
		Transaction {
			version: bitcoin::transaction::Version(3),
			lock_time: bitcoin::absolute::LockTime::ZERO,
			input: vec![Default::default(); nb_inputs],
			output: outputs,
		}
	}

	/// A tx with a sub-dust P2TR output and a sub-660-sat input is ignorable.
	#[test]
	fn ignorable_dust_sub_dust_output_small_input() {
		let tx = tx_with_outputs(1, vec![
			bitcoin::TxOut { value: Amount::from_sat(308), script_pubkey: p2tr_spk() },
			bitcoin::TxOut { value: Amount::from_sat(340), script_pubkey: p2tr_spk() },
			bitcoin_ext::fee::fee_anchor(),
		]);
		assert!(is_ignorable_dust(&tx, Amount::from_sat(648)));
	}

	/// A tx funded by 660 sats or more is never ignored, even with a
	/// sub-dust output.
	#[test]
	fn ignorable_dust_input_at_threshold_kept() {
		let tx = tx_with_outputs(1, vec![
			bitcoin::TxOut { value: Amount::from_sat(308), script_pubkey: p2tr_spk() },
			bitcoin_ext::fee::fee_anchor(),
		]);
		assert!(!is_ignorable_dust(&tx, Amount::from_sat(660)));
	}

	/// A 330-sat P2TR output is not dust and the 0-value anchor is exempt
	/// from the dust check, so the tx can be relayed and is never ignored.
	#[test]
	fn ignorable_dust_relayable_tx_kept() {
		let tx = tx_with_outputs(1, vec![
			bitcoin::TxOut { value: Amount::from_sat(330), script_pubkey: p2tr_spk() },
			bitcoin_ext::fee::fee_anchor(),
		]);
		assert!(!is_ignorable_dust(&tx, Amount::from_sat(648)));
	}

	/// With more than one input the vtxo amount doesn't bound the total
	/// input value, so the tx is never ignored.
	#[test]
	fn ignorable_dust_multi_input_kept() {
		let tx = tx_with_outputs(2, vec![
			bitcoin::TxOut { value: Amount::from_sat(308), script_pubkey: p2tr_spk() },
			bitcoin_ext::fee::fee_anchor(),
		]);
		assert!(!is_ignorable_dust(&tx, Amount::from_sat(648)));
	}
}
