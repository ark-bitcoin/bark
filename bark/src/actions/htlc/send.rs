//! HTLC send wallet action: the payer side of an HTLC between two users.
//!
//! Creates the HTLC (see [ark::vtxo::HtlcVtxoPolicy]) from spendable VTXOs and
//! then stays alive until the HTLC is settled: the claimer claims it, or the
//! HTLC expires and the action takes the refund. Identity and immutable
//! parameters live on [HtlcSend] as top-level fields; the mutable bit is the
//! [Progress] enum.

use anyhow::Context;
use bitcoin::Amount;
use bitcoin::secp256k1::PublicKey;
use log::{debug, error, info, warn};

use ark::{Vtxo, VtxoId, VtxoPolicy};
use ark::arkoor::ArkoorDestination;
use ark::lightning::{PaymentHash, Preimage};
use ark::vtxo::Full;
use ark::vtxo::policy::check_block_height;
use bitcoin_ext::{BlockDelta, BlockHeight};
use server_rpc::protos;

use crate::Wallet;
use crate::actions::{
	Advance, AdvanceError, IntoAdvanceResult, RetryUnlessRejected, WalletAction,
	WalletActionCheckpoint, WalletActionId, or_retry,
};
use crate::actions::arkoor_send::new_action_id;
use crate::actions::htlc::{
	HtlcSpendPath, cosign_htlc_spend, exit_window_closes, fetch_spent_htlc_vtxos,
	start_htlc_exit,
};
use crate::arkoor::split_change_amount;
use crate::htlc::{movement_kind, movement_metadata};
use crate::movement::{MovementId, MovementStatus};
use crate::movement::update::MovementUpdate;
use crate::subsystem::Subsystem;
use crate::vtxo::VtxoLockHolder;

/// The HTLC that a payer created, persisted as a single checkpoint row and
/// driven across crashes by the executor.
///
/// Everything that determines the transactions is fixed before the first
/// server call, so a step that runs again sends the server the exact request
/// it co-signed before.
///
/// The action does not hold the HTLC VTXOs: they keep their lock without a
/// holder, so they never become spendable when the action ends.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HtlcSend {
	// Immutable state:
	pub id: WalletActionId,
	#[serde(with = "bitcoin::amount::serde::as_sat")]
	pub amount: Amount,
	pub claim_pubkey: PublicKey,
	/// A key of this wallet.
	pub refund_pubkey: PublicKey,
	pub payment_hash: PaymentHash,
	pub htlc_expiry: BlockHeight,
	/// The delay of the emergency exit of the claimer.
	pub claim_exit_delta: BlockDelta,
	pub input_vtxo_ids: Vec<VtxoId>,
	pub change_key_index: u32,
	/// Change piece amounts fixed at start.
	#[serde(with = "crate::utils::serde::amount_vec_sat")]
	pub change_pieces: Vec<Amount>,
	/// Index of the wallet key that receives the refund.
	pub refund_dest_key_index: u32,

	// Mutable state:
	pub progress: Progress,
}

impl HtlcSend {
	pub fn id(&self) -> WalletActionId {
		self.id.clone()
	}

	/// The policy of the HTLC VTXOs this action creates.
	pub fn policy(&self) -> anyhow::Result<VtxoPolicy> {
		VtxoPolicy::new_htlc(
			self.claim_pubkey, self.refund_pubkey, self.payment_hash, self.htlc_expiry,
			self.claim_exit_delta,
		).context("invalid htlc")
	}

	/// The HTLC VTXOs, once the wallet stored them.
	pub fn htlc(&self) -> Option<&Htlc> {
		match &self.progress {
			Progress::Cosigning | Progress::Registration { .. } | Progress::Storing { .. } => None,
			Progress::AwaitingSettlement(htlc) => Some(htlc),
			Progress::Refunding { htlc, .. } => Some(htlc),
			Progress::Exiting { htlc, .. } => Some(htlc),
		}
	}
}

/// The HTLC VTXOs of an [HtlcSend], with the movement they belong to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Htlc {
	pub movement_id: MovementId,
	pub vtxo_ids: Vec<VtxoId>,
}

/// The phases of an HTLC send.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Progress {
	/// The inputs are selected and the keys are reserved. This step locks the
	/// inputs before it asks the server to co-sign.
	Cosigning,
	/// The server co-signed and the movement is recorded. The signed VTXO
	/// transactions are not registered with the server yet.
	Registration {
		movement_id: MovementId,
		#[serde(with = "ark::encode::serde::vec")]
		signed_htlc_vtxos: Vec<Vtxo<Full>>,
		#[serde(with = "ark::encode::serde::vec")]
		signed_change_vtxos: Vec<Vtxo<Full>>,
	},
	/// The wallet state is not updated yet.
	Storing {
		movement_id: MovementId,
		#[serde(with = "ark::encode::serde::vec")]
		signed_htlc_vtxos: Vec<Vtxo<Full>>,
		#[serde(with = "ark::encode::serde::vec")]
		signed_change_vtxos: Vec<Vtxo<Full>>,
	},
	/// The HTLC is live. The action waits here until the claimer claims the
	/// HTLC or the HTLC expires.
	AwaitingSettlement(Htlc),
	/// The HTLC expired and the claimer did not claim the given HTLC VTXOs.
	/// This step takes them back through the refund clause.
	Refunding {
		htlc: Htlc,
		refund_vtxo_ids: Vec<VtxoId>,
	},
	/// The server did not co-sign the refund in time. This step registers the
	/// given HTLC VTXOs for emergency exit.
	Exiting {
		htlc: Htlc,
		exit_vtxo_ids: Vec<VtxoId>,
	},
}

#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
impl WalletAction for HtlcSend {
	fn id(&self) -> WalletActionId { HtlcSend::id(self) }

	fn from_checkpoint(checkpoint: WalletActionCheckpoint) -> Option<Self> {
		checkpoint.into_htlc_send()
	}

	async fn advance(self, wallet: &Wallet) -> Result<Advance<Self>, AdvanceError> {
		let new_progress = match self.progress.clone() {
			Progress::Cosigning => run_cosign(wallet, &self).await?,
			Progress::Registration { movement_id, signed_htlc_vtxos, signed_change_vtxos } => {
				let vtxos = signed_htlc_vtxos.iter().chain(&signed_change_vtxos);
				wallet.register_vtxo_transactions_with_server(vtxos).await
					.retry_unless_rejected()?;
				Progress::Storing { movement_id, signed_htlc_vtxos, signed_change_vtxos }
			},
			Progress::Storing { movement_id, signed_htlc_vtxos, signed_change_vtxos } => {
				store(wallet, &self, movement_id, &signed_htlc_vtxos, &signed_change_vtxos).await?;
				info!("Created HTLC VTXOs {:?} for {} (payment hash {}, expiry {})",
					signed_htlc_vtxos.iter().map(|v| v.id()).collect::<Vec<_>>(),
					self.amount, self.payment_hash, self.htlc_expiry,
				);
				Progress::AwaitingSettlement(Htlc {
					movement_id,
					vtxo_ids: signed_htlc_vtxos.iter().map(|v| v.id()).collect(),
				})
			},
			Progress::AwaitingSettlement(htlc) => {
				return check_settlement(wallet, self, htlc).await;
			},
			Progress::Refunding { htlc, refund_vtxo_ids } => {
				let refund_vtxos = cosign_htlc_spend(
					wallet, &refund_vtxo_ids, HtlcSpendPath::Refund, self.refund_dest_key_index,
				).await?;
				// The server has co-signed by now, so from here on only retry.
				wallet.store_spendable_vtxos(&refund_vtxos).await.retry()?;
				finish_unclaimed(wallet, self.payment_hash, &htlc, TakenBack::Refunded {
					htlc_vtxo_ids: &refund_vtxo_ids,
					refund_vtxos: &refund_vtxos,
				}).await?;
				info!("Refunded HTLC VTXOs {:?} into {:?} (payment hash {})",
					refund_vtxo_ids,
					refund_vtxos.iter().map(|v| v.id()).collect::<Vec<_>>(),
					self.payment_hash,
				);
				return Ok(Advance::Done);
			},
			Progress::Exiting { htlc, exit_vtxo_ids } => {
				warn!("The server did not co-sign the refund of HTLC VTXOs {:?} in time, \
					registering them for emergency exit", exit_vtxo_ids,
				);
				start_htlc_exit(wallet, &exit_vtxo_ids).await.retry()?;
				finish_unclaimed(wallet, self.payment_hash, &htlc, TakenBack::Exited {
					htlc_vtxo_ids: &exit_vtxo_ids,
				}).await?;
				return Ok(Advance::Done);
			},
		};

		Ok(Advance::Next(HtlcSend { progress: new_progress, ..self }))
	}

	/// The inputs. They stay locked, and the change is not stored, until the
	/// wallet stores the HTLC VTXOs, which spends the inputs and releases the
	/// change. An HTLC VTXO is in no balance field.
	fn pending_balance_vtxo_ids(&self) -> Vec<VtxoId> {
		match self.progress {
			Progress::Cosigning | Progress::Registration { .. } | Progress::Storing { .. } => {
				self.input_vtxo_ids.clone()
			},
			Progress::AwaitingSettlement(_) | Progress::Refunding { .. }
				| Progress::Exiting { .. } => Vec::new(),
		}
	}

	/// The step failed transiently and runs again later.
	///
	/// When the server stays out of reach until the HTLC VTXOs are about to
	/// expire, the emergency exit is the only way left to take them back.
	async fn on_retry(self, wallet: &Wallet, error: anyhow::Error) -> Advance<Self> {
		let (htlc, unclaimed) = match &self.progress {
			Progress::AwaitingSettlement(htlc) => (htlc, &htlc.vtxo_ids),
			Progress::Refunding { htlc, refund_vtxo_ids } => (htlc, refund_vtxo_ids),
			_ => return Advance::Retry { state: self, error },
		};
		match exit_window_closes(wallet, unclaimed, &HtlcSpendPath::Refund).await {
			Ok(true) => {
				let progress = Progress::Exiting {
					htlc: htlc.clone(),
					exit_vtxo_ids: unclaimed.clone(),
				};
				return Advance::Next(HtlcSend { progress, ..self });
			},
			Ok(false) => {},
			Err(e) => {
				debug!("Could not check the exit window of HTLC send {}: {:#}", self.id, e);
			},
		}
		match self.progress {
			// The action only waits here, so it looks again on the next sync.
			// A caller that waits for the HTLC to be live must not wait for
			// this look to succeed.
			Progress::AwaitingSettlement(_) => {
				Advance::Park { state: self, wake_after: None, error: Some(error) }
			},
			_ => Advance::Retry { state: self, error },
		}
	}

	/// The step cannot be completed as-is: the server rejected the request
	/// or our own state is inconsistent.
	async fn on_abort(self, wallet: &Wallet, error: anyhow::Error) -> Advance<Self> {
		match self.progress.clone() {
			// Nothing happened server-side, so the inputs go back to spendable
			// when the executor tears the action down.
			Progress::Cosigning => {
				error!("HTLC send {} rejected during cosign: {:?}", self.id, error);
				Advance::Failed(error)
			},
			// The cosign already spent the inputs server-side. Without the
			// registration the server does not co-sign a spend of the outputs,
			// but the signed transaction chain we hold still allows an
			// emergency exit, so the outputs go in the wallet anyway.
			Progress::Registration { movement_id, signed_htlc_vtxos, signed_change_vtxos } => {
				error!("HTLC send {} rejected during registration: {:?}", self.id, error);
				Advance::Next(HtlcSend {
					progress: Progress::Storing {
						movement_id, signed_htlc_vtxos, signed_change_vtxos,
					},
					..self
				})
			},
			// Only touches local state. The HTLC exists, so the action must
			// not end here.
			Progress::Storing { .. } => Advance::Retry { state: self, error },
			Progress::AwaitingSettlement(_) => {
				Advance::Park { state: self, wake_after: None, error: Some(error) }
			},
			// The server did not co-sign the refund. The claimer may have
			// claimed in the meantime, so look at the HTLC again later, unless
			// the HTLC VTXOs are about to expire.
			Progress::Refunding { htlc, refund_vtxo_ids } => {
				error!("Refund of HTLC send {} rejected: {:?}", self.id, error);
				let exit = or_retry!(self, exit_window_closes(
					wallet, &refund_vtxo_ids, &HtlcSpendPath::Refund,
				).await);
				// An HTLC VTXO that the claimer claimed is not ours to exit.
				let claimed = or_retry!(self, fetch_spent_htlc_vtxos(
					wallet, &refund_vtxo_ids, &HtlcSpendPath::Refund,
				).await);
				let exit_vtxo_ids = refund_vtxo_ids.into_iter()
					.filter(|id| !claimed.contains(id))
					.collect::<Vec<_>>();
				if exit && !exit_vtxo_ids.is_empty() {
					let progress = Progress::Exiting { htlc, exit_vtxo_ids };
					Advance::Next(HtlcSend { progress, ..self })
				} else {
					Advance::Park {
						state: HtlcSend { progress: Progress::AwaitingSettlement(htlc), ..self },
						wake_after: None,
						error: Some(error),
					}
				}
			},
			// The exit is all that is left to try.
			Progress::Exiting { .. } => Advance::Retry { state: self, error },
		}
	}
}

/// Build a fresh [HtlcSend] in [Progress::Cosigning].
pub(crate) async fn start_htlc_send(
	wallet: &Wallet,
	amount: Amount,
	claim_pubkey: PublicKey,
	payment_hash: PaymentHash,
	htlc_expiry: BlockHeight,
) -> anyhow::Result<HtlcSend> {
	let (_, ark_info) = wallet.require_server().await?;
	ensure!(amount > Amount::ZERO, "cannot create an HTLC of zero value");

	let tip = wallet.inner.chain.tip().await?;
	if htlc_expiry <= tip {
		bail!("htlc expiry {} is not past the chain tip {}", htlc_expiry, tip);
	}
	// An expiry outside the policy bounds panics the clause builders later.
	check_block_height(htlc_expiry).context("invalid htlc expiry")?;

	// The server refuses an HTLC that outlives one of the VTXOs that fund it,
	// so only select VTXOs that expire at or after the HTLC expiry.
	let inputs = wallet.spend_input_selection().await?
		.expires_after(htlc_expiry.saturating_sub(BlockDelta::new(1)))
		.select(wallet.spendable_vtxos().await?, amount)
		.with_context(|| format!(
			"can't fund the htlc from vtxos with an ark expiry of at least the htlc expiry {}",
			htlc_expiry,
		))?;
	let total_input = inputs.iter().map(|v| v.amount()).sum::<Amount>();
	let change = total_input.checked_sub(amount)
		.context("selected inputs don't cover amount")?;

	let (refund_keypair, _) = wallet.derive_store_next_keypair().await
		.context("failed to derive htlc refund keypair")?;
	let (_, change_key_index) = wallet.derive_store_next_keypair().await
		.context("failed to derive htlc change keypair")?;
	let (_, refund_dest_key_index) = wallet.derive_store_next_keypair().await
		.context("failed to derive htlc refund destination keypair")?;

	Ok(HtlcSend {
		id: new_action_id(),
		amount,
		claim_pubkey,
		refund_pubkey: refund_keypair.public_key(),
		payment_hash,
		htlc_expiry,
		// The policy takes any delay, but for now every HTLC gets the exit
		// delta of the server, which is also the least the server accepts.
		claim_exit_delta: ark_info.vtxo_exit_delta,
		input_vtxo_ids: inputs.iter().map(|v| v.id()).collect(),
		change_key_index,
		change_pieces: split_change_amount(
			change, amount, wallet.config().change_vtxo_split_factor,
		),
		refund_dest_key_index,
		progress: Progress::Cosigning,
	})
}

/// Cosigning -> Registration. Locks the inputs, co-signs the arkoor with
/// the server and records the movement.
async fn run_cosign(wallet: &Wallet, send: &HtlcSend) -> Result<Progress, AdvanceError> {
	// Lock the inputs under the action. A step that runs again finds them
	// locked by this action already, which counts as success. An input that
	// another operation took in the meantime fails the lock, and with it the
	// send. Lock before anything that can retry, so the inputs stay
	// reserved while the step waits for the server.
	wallet.lock_vtxos(
		&send.input_vtxo_ids,
		Some(VtxoLockHolder::Action { id: send.id.clone() }),
	).await.abort()?;
	let inputs = wallet.inner.db.get_wallet_vtxos(&send.input_vtxo_ids).await
		.context("failed to load htlc send inputs").retry()?;

	let change_keypair = wallet.peek_keypair(send.change_key_index).await
		.with_context(|| format!(
			"action {}: stored change_key_index {} not in keystore",
			send.id, send.change_key_index,
		)).retry()?;

	let dest = ArkoorDestination {
		total_amount: send.amount,
		policy: send.policy().abort()?,
	};
	let neg_amount = -send.amount.to_signed().context("amount out-of-range").abort()?;

	let arkoor = wallet.create_checkpointed_arkoor_with_vtxos(
		dest, inputs, change_keypair, Some(send.change_pieces.clone()),
	).await.retry_unless_rejected()?;

	// The movement stays pending for as long as the HTLC is live.
	let initial_update = MovementUpdate::new()
		.intended_and_effective_balance(neg_amount)
		.consumed_vtxos(&arkoor.inputs)
		.metadata(movement_metadata(send.payment_hash, &arkoor.created));

	// The server has co-signed by now, so from here on only retry: the cosign
	// replays with the same keys and `abort` would release inputs the server
	// considers spent.
	let movement_id = wallet.inner.movements.get_or_create_movement_with_action(
		Subsystem::HTLC,
		movement_kind::SEND,
		&send.id,
		initial_update,
	).await.context("failed to create htlc send movement").retry()?;

	Ok(Progress::Registration {
		movement_id,
		signed_htlc_vtxos: arkoor.created,
		signed_change_vtxos: arkoor.change,
	})
}

/// Storing -> AwaitingSettlement. Updates the wallet state. All steps are
/// idempotent.
async fn store(
	wallet: &Wallet,
	send: &HtlcSend,
	movement_id: MovementId,
	signed_htlc_vtxos: &[Vtxo<Full>],
	signed_change_vtxos: &[Vtxo<Full>],
) -> Result<(), AdvanceError> {
	wallet.mark_vtxos_as_spent(&send.input_vtxo_ids).await.retry()?;
	wallet.store_spendable_vtxos(signed_change_vtxos).await.retry()?;
	// The HTLC VTXO never enters the spendable set: it is only spendable
	// through the clauses of the HTLC. The action does not hold it either, so
	// it stays locked when the action ends.
	wallet.store_locked_vtxos(signed_htlc_vtxos, None).await.retry()?;

	wallet.inner.movements.update_movement(
		movement_id,
		MovementUpdate::new().produced_vtxos(signed_change_vtxos),
	).await.context("failed to record htlc send change on movement").retry()?;

	Ok(())
}

/// Ask the server for the preimage of the given payment hash.
///
/// The server knows the preimage from the moment that the claimer reveals it
/// to claim an HTLC.
async fn fetch_preimage(
	wallet: &Wallet,
	payment_hash: PaymentHash,
) -> anyhow::Result<Option<Preimage>> {
	let (mut srv, _) = wallet.require_server().await?;
	let response = srv.client.check_htlc_settlement(protos::CheckHtlcSettlementRequest {
		payment_hash: payment_hash.to_vec(),
	}).await.context("failed to ask the server for the htlc preimage")?.into_inner();

	let Some(bytes) = response.payment_preimage else { return Ok(None) };
	let preimage = Preimage::try_from(bytes)
		.context("server returned an invalid htlc preimage")?;
	ensure!(preimage.compute_payment_hash() == payment_hash,
		"server returned a preimage that does not match payment hash {}", payment_hash,
	);
	Ok(Some(preimage))
}

/// AwaitingSettlement. Looks at what happened to the HTLC:
/// - the claimer claimed it: the movement succeeds with the preimage;
/// - it expired: go on to take the refund;
/// - nothing yet: wait.
async fn check_settlement(
	wallet: &Wallet,
	send: HtlcSend,
	htlc: Htlc,
) -> Result<Advance<HtlcSend>, AdvanceError> {
	// The refund is ours to take, so every spend the server reports is a
	// claim.
	let claimed = fetch_spent_htlc_vtxos(wallet, &htlc.vtxo_ids, &HtlcSpendPath::Refund).await
		.context("failed to ask the server for the state of the htlc vtxos").retry()?;
	let unclaimed = htlc.vtxo_ids.iter().copied()
		.filter(|id| !claimed.contains(id))
		.collect::<Vec<_>>();

	if unclaimed.is_empty() {
		// The claimer pays for the HTLC with the preimage, so the HTLC only
		// counts as settled once we have it.
		let preimage = fetch_preimage(wallet, send.payment_hash).await.retry()?;
		let Some(preimage) = preimage else {
			warn!("The server reports HTLC VTXOs {:?} as spent but does not know the preimage \
				of payment hash {}", htlc.vtxo_ids, send.payment_hash,
			);
			return Ok(Advance::Park { state: send, wake_after: None, error: None });
		};

		store_preimage(wallet, send.payment_hash, preimage).await?;
		wallet.mark_vtxos_as_spent(&htlc.vtxo_ids).await.retry()?;
		finish_movement(
			wallet, htlc.movement_id, MovementStatus::Successful,
			MovementUpdate::new().metadata(preimage_metadata(preimage)),
		).await?;
		info!("HTLC VTXOs {:?} were claimed (payment hash {})", htlc.vtxo_ids, send.payment_hash);
		return Ok(Advance::Done);
	}

	// The server refuses the refund up to and including the expiry height.
	let tip = wallet.inner.chain.tip().await.retry()?;
	if tip > send.htlc_expiry {
		let progress = Progress::Refunding { htlc, refund_vtxo_ids: unclaimed };
		return Ok(Advance::Next(HtlcSend { progress, ..send }));
	}

	Ok(Advance::Park { state: send, wake_after: None, error: None })
}

/// How the payer took back the HTLC VTXOs that the claimer did not claim.
enum TakenBack<'a> {
	/// Through the refund clause, into the given refund VTXOs.
	Refunded { htlc_vtxo_ids: &'a [VtxoId], refund_vtxos: &'a [Vtxo<Full>] },
	/// The HTLC VTXOs are registered for emergency exit.
	Exited { htlc_vtxo_ids: &'a [VtxoId] },
}

/// Finish the movement of an HTLC that the claimer did not claim.
///
/// The movement fails without a change in balance. The claimer can claim
/// some of the HTLC VTXOs and leave the others. Then the movement succeeds
/// for the amount that the claimer claimed.
async fn finish_unclaimed(
	wallet: &Wallet,
	payment_hash: PaymentHash,
	htlc: &Htlc,
	taken_back: TakenBack<'_>,
) -> Result<(), AdvanceError> {
	let (unclaimed, update) = match taken_back {
		TakenBack::Refunded { htlc_vtxo_ids, refund_vtxos } => {
			wallet.mark_vtxos_as_spent(htlc_vtxo_ids).await.retry()?;
			(htlc_vtxo_ids, MovementUpdate::new().produced_vtxos(refund_vtxos))
		},
		// An HTLC VTXO in emergency exit is not spent: the exit still needs it.
		TakenBack::Exited { htlc_vtxo_ids } => {
			(htlc_vtxo_ids, MovementUpdate::new().exited_vtxos(htlc_vtxo_ids))
		},
	};

	let claimed = htlc.vtxo_ids.iter().copied()
		.filter(|id| !unclaimed.contains(id))
		.collect::<Vec<_>>();
	wallet.mark_vtxos_as_spent(&claimed).await.retry()?;
	let claimed_amount = wallet.inner.db.get_full_vtxos(&claimed).await
		.context("failed to load claimed htlc vtxos").retry()?
		.iter().map(|v| v.amount()).sum::<Amount>();

	let mut update = update.effective_balance(
		-claimed_amount.to_signed().context("claimed amount out-of-range").retry()?,
	);
	let status = if claimed.is_empty() {
		MovementStatus::Failed
	} else {
		// A preimage that we cannot get now does not hold up the refund.
		match fetch_preimage(wallet, payment_hash).await {
			Ok(Some(preimage)) => {
				store_preimage(wallet, payment_hash, preimage).await?;
				update = update.metadata(preimage_metadata(preimage));
			},
			Ok(None) => warn!("The server does not know the preimage of payment hash {}",
				payment_hash,
			),
			Err(e) => warn!("Could not get the preimage of payment hash {}: {:#}",
				payment_hash, e,
			),
		}
		MovementStatus::Successful
	};
	finish_movement(wallet, htlc.movement_id, status, update).await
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
		.context("failed to load htlc send movement").retry()?;
	if movement.status == MovementStatus::Pending {
		wallet.inner.movements.finish_movement_with_update(movement_id, status, update).await
			.context("failed to finish htlc send movement").retry()?;
	}
	Ok(())
}

/// Keep the preimage that the payer paid for, so that
/// [Wallet::htlc_preimage] returns it after the action ended.
async fn store_preimage(
	wallet: &Wallet,
	payment_hash: PaymentHash,
	preimage: Preimage,
) -> Result<(), AdvanceError> {
	wallet.inner.db.store_htlc_preimage(payment_hash, preimage).await
		.context("failed to store htlc preimage").retry()
}

fn preimage_metadata(preimage: Preimage) -> [(String, serde_json::Value); 1] {
	[(
		"preimage".into(),
		serde_json::to_value(preimage).expect("payment preimage can serde"),
	)]
}

#[cfg(test)]
mod test {
	use super::*;

	use std::str::FromStr;

	#[test]
	fn checkpoint_roundtrip() {
		let pubkey = PublicKey::from_str(
			"02c7ef7d49b365974cd219f7036753e1544a3cdd2120eb7247dd8a94ef91cf1e49",
		).unwrap();
		let send = HtlcSend {
			id: new_action_id(),
			amount: Amount::from_sat(10_000),
			claim_pubkey: pubkey,
			refund_pubkey: pubkey,
			payment_hash: PaymentHash::from([7u8; 32]),
			htlc_expiry: BlockHeight::new(100_000),
			claim_exit_delta: BlockDelta::new(144),
			input_vtxo_ids: vec![],
			change_key_index: 3,
			change_pieces: vec![Amount::from_sat(5_000), Amount::from_sat(5_000)],
			refund_dest_key_index: 4,
			progress: Progress::Cosigning,
		};
		let json = serde_json::to_value(&send).unwrap();
		assert_eq!(serde_json::from_value::<HtlcSend>(json).unwrap(), send);
	}
}
