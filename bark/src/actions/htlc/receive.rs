//! HTLC receive wallet action: the claimer side of an HTLC between two users.
//!
//! Claims HTLC VTXOs (see [ark::vtxo::HtlcVtxoPolicy]) with the preimage into
//! a pubkey VTXO of this wallet. Identity and immutable parameters live on
//! [HtlcReceive] as top-level fields; the mutable bit is the [Progress] enum.
//!
//! The claim reveals the preimage to the server, and the claimer cannot know
//! whether a request that failed reached the server. So the action never
//! drops an HTLC that it started to claim: it asks the server again until the
//! server co-signs, and it registers the HTLC VTXOs for emergency exit when
//! the time for that runs out.

use anyhow::Context;
use bitcoin::{Amount, SignedAmount};
use log::{debug, error, info, warn};

use ark::VtxoId;
use ark::lightning::Preimage;

use crate::Wallet;
use crate::actions::{
	Advance, AdvanceError, IntoAdvanceResult, WalletAction, WalletActionCheckpoint,
	WalletActionId, or_retry,
};
use crate::actions::arkoor_send::new_action_id;
use crate::actions::htlc::{
	HtlcSpendPath, cosign_htlc_spend, exit_window_closes, fetch_spent_htlc_vtxos,
	start_htlc_exit,
};
use crate::htlc::{movement_kind, movement_metadata};
use crate::movement::{MovementId, MovementStatus};
use crate::movement::update::MovementUpdate;
use crate::subsystem::Subsystem;

/// The claim of an HTLC in progress, persisted as a single checkpoint row and
/// driven across crashes by the executor.
///
/// Everything that determines the transactions is fixed before the first
/// server call, so a step that runs again sends the server the exact request
/// it co-signed before.
///
/// The action does not hold the HTLC VTXOs: they keep their lock without a
/// holder, so they never become spendable when the action ends.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HtlcReceive {
	// Immutable state:
	pub id: WalletActionId,
	pub preimage: Preimage,
	/// Index of the wallet key that receives the bitcoin.
	pub dest_key_index: u32,

	// Mutable state:
	/// The HTLC VTXOs that are left to claim. The action drops the ones that
	/// the payer took back before the claim.
	pub htlc_vtxo_ids: Vec<VtxoId>,
	pub progress: Progress,
}

impl HtlcReceive {
	pub fn id(&self) -> WalletActionId {
		self.id.clone()
	}

	fn claim_path(&self) -> HtlcSpendPath {
		HtlcSpendPath::Claim { preimage: self.preimage }
	}
}

/// The phases of an HTLC receive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Progress {
	/// The preimage and the HTLC VTXOs are stored. This step asks the server
	/// to co-sign the claim.
	Claiming,
	/// The server did not co-sign the claim in time. This step registers the
	/// HTLC VTXOs for emergency exit.
	Exiting,
}

#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
impl WalletAction for HtlcReceive {
	fn id(&self) -> WalletActionId { HtlcReceive::id(self) }

	fn from_checkpoint(checkpoint: WalletActionCheckpoint) -> Option<Self> {
		checkpoint.into_htlc_receive()
	}

	async fn advance(self, wallet: &Wallet) -> Result<Advance<Self>, AdvanceError> {
		let movement_id = pending_movement(wallet, &self).await?;
		match self.progress {
			Progress::Claiming => {
				let claimed_vtxos = cosign_htlc_spend(
					wallet, &self.htlc_vtxo_ids, self.claim_path(), self.dest_key_index,
				).await?;
				// The server has co-signed by now, so from here on only retry.
				wallet.store_spendable_vtxos(&claimed_vtxos).await.retry()?;
				wallet.mark_vtxos_as_spent(&self.htlc_vtxo_ids).await.retry()?;

				let claimed = claimed_vtxos.iter().map(|v| v.amount()).sum::<Amount>();
				let update = MovementUpdate::new()
					.effective_balance(claimed.to_signed()
						.context("claimed amount out-of-range").retry()?)
					.produced_vtxos(&claimed_vtxos);
				finish_movement(wallet, movement_id, MovementStatus::Successful, update).await?;
				info!("Claimed HTLC VTXOs {:?} into {:?}",
					self.htlc_vtxo_ids, claimed_vtxos.iter().map(|v| v.id()).collect::<Vec<_>>(),
				);
			},
			Progress::Exiting => {
				warn!("The server did not co-sign the claim of HTLC VTXOs {:?} in time, \
					registering them for emergency exit", self.htlc_vtxo_ids,
				);
				start_htlc_exit(wallet, &self.htlc_vtxo_ids).await.retry()?;
				// The movement keeps its balance: the movement of the exit
				// takes the amount out again.
				let update = MovementUpdate::new().exited_vtxos(&self.htlc_vtxo_ids);
				finish_movement(wallet, movement_id, MovementStatus::Failed, update).await?;
			},
		}
		Ok(Advance::Done)
	}

	/// Nothing: an HTLC VTXO is in no balance field.
	fn pending_balance_vtxo_ids(&self) -> Vec<VtxoId> {
		Vec::new()
	}

	/// The step failed transiently and runs again later, unless the time for
	/// an emergency exit runs out.
	async fn on_retry(self, wallet: &Wallet, error: anyhow::Error) -> Advance<Self> {
		if self.progress != Progress::Claiming {
			return Advance::Retry { state: self, error };
		}
		match exit_window_closes(wallet, &self.htlc_vtxo_ids, &self.claim_path()).await {
			Ok(true) => Advance::Next(HtlcReceive { progress: Progress::Exiting, ..self }),
			Ok(false) => Advance::Retry { state: self, error },
			Err(e) => {
				debug!("Could not check the exit window of HTLC receive {}: {:#}", self.id, e);
				Advance::Retry { state: self, error }
			},
		}
	}

	/// The server rejected the claim or our own state is inconsistent.
	///
	/// The claim only ends here when the payer took the refund of every HTLC
	/// VTXO. In every other case the server may know the preimage, so the
	/// action stays alive.
	async fn on_abort(self, wallet: &Wallet, error: anyhow::Error) -> Advance<Self> {
		if self.progress != Progress::Claiming {
			// The exit is all that is left to try.
			return Advance::Retry { state: self, error };
		}
		error!("Claim of HTLC receive {} rejected: {:?}", self.id, error);

		// The claim is ours to take, so every spend the server reports is a
		// refund.
		let refunded = or_retry!(self, fetch_spent_htlc_vtxos(
			wallet, &self.htlc_vtxo_ids, &self.claim_path(),
		).await);
		if !refunded.is_empty() {
			or_retry!(self, wallet.mark_vtxos_as_spent(&refunded).await);
			let unclaimed = self.htlc_vtxo_ids.iter().copied()
				.filter(|id| !refunded.contains(id))
				.collect::<Vec<_>>();

			if unclaimed.is_empty() {
				let update = MovementUpdate::new().effective_balance(SignedAmount::ZERO);
				let movement_id = or_retry!(self, pending_movement(wallet, &self).await);
				or_retry!(self, finish_movement(
					wallet, movement_id, MovementStatus::Failed, update,
				).await);
				return Advance::Failed(error.context("the payer took the refund of the htlc"));
			}
			// Claim what the payer left.
			return Advance::Next(HtlcReceive { htlc_vtxo_ids: unclaimed, ..self });
		}

		let exit = or_retry!(self, exit_window_closes(
			wallet, &self.htlc_vtxo_ids, &self.claim_path(),
		).await);
		if exit {
			Advance::Next(HtlcReceive { progress: Progress::Exiting, ..self })
		} else {
			Advance::Park { state: self, wake_after: None, error: Some(error) }
		}
	}
}

/// Build a fresh [HtlcReceive] in [Progress::Claiming].
///
/// The caller checked the HTLC VTXOs and stores them, with the preimage,
/// before the action runs.
pub(crate) async fn start_htlc_receive(
	wallet: &Wallet,
	htlc_vtxo_ids: Vec<VtxoId>,
	preimage: Preimage,
) -> anyhow::Result<HtlcReceive> {
	let (_, dest_key_index) = wallet.derive_store_next_keypair().await
		.context("failed to derive htlc claim destination keypair")?;

	Ok(HtlcReceive {
		id: new_action_id(),
		preimage,
		dest_key_index,
		htlc_vtxo_ids,
		progress: Progress::Claiming,
	})
}

/// The movement of the receive. It exists from the first step and stays
/// pending until the claim ends.
async fn pending_movement(
	wallet: &Wallet,
	receive: &HtlcReceive,
) -> Result<MovementId, AdvanceError> {
	let htlc_vtxos = wallet.inner.db.get_full_vtxos(&receive.htlc_vtxo_ids).await
		.context("failed to load htlc vtxos").retry()?;
	let amount = htlc_vtxos.iter().map(|v| v.amount()).sum::<Amount>();

	// Only applies when this call creates the movement.
	let initial_update = MovementUpdate::new()
		.intended_and_effective_balance(amount.to_signed()
			.context("amount out-of-range").abort()?)
		.consumed_vtxos(&receive.htlc_vtxo_ids)
		.metadata(movement_metadata(
			receive.preimage.compute_payment_hash(), &receive.htlc_vtxo_ids,
		));
	wallet.inner.movements.get_or_create_movement_with_action(
		Subsystem::HTLC,
		movement_kind::RECEIVE,
		&receive.id,
		initial_update,
	).await.context("failed to create htlc receive movement").retry()
}

/// Finish the movement, unless a previous run of the step did so already.
///
/// Finishing the movement again would write its update and completion times
/// again and send another notification.
async fn finish_movement(
	wallet: &Wallet,
	movement_id: MovementId,
	status: MovementStatus,
	update: MovementUpdate,
) -> Result<(), AdvanceError> {
	let movement = wallet.inner.db.get_movement_by_id(movement_id).await
		.context("failed to load htlc receive movement").retry()?;
	if movement.status == MovementStatus::Pending {
		wallet.inner.movements.finish_movement_with_update(movement_id, status, update).await
			.context("failed to finish htlc receive movement").retry()?;
	}
	Ok(())
}

#[cfg(test)]
mod test {
	use super::*;

	#[test]
	fn checkpoint_roundtrip() {
		for progress in [Progress::Claiming, Progress::Exiting] {
			let receive = HtlcReceive {
				id: new_action_id(),
				preimage: Preimage::from([7u8; 32]),
				dest_key_index: 3,
				htlc_vtxo_ids: vec![],
				progress,
			};
			let json = serde_json::to_value(&receive).unwrap();
			assert_eq!(serde_json::from_value::<HtlcReceive>(json).unwrap(), receive);
		}
	}
}
