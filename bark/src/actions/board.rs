//! Board wallet action, for boards cosigned through the board service.
//!
//! [crate::Wallet::board_psbt] cosigns the board and builds its vtxo. This
//! action takes over from there:
//!
//! - `Broadcasting`: store the vtxo locked, broadcast the funding tx if we hold
//!   its signatures, and wait until it is on the network.
//! - `Registering`: register the board with the server on every drive until the
//!   server created the vtxo, which it does once it trusts the funding tx. Then
//!   unlock the vtxo and finish the movement.
//!
//! A board whose funding input is spent by a confirmed conflicting tx fails.
//! A board near expiry without a vtxo at the server starts an exit.

use anyhow::Context;
use bitcoin::{SignedAmount, Transaction};
use log::{error, info, warn};

use ark::board::BoardRegisterAttestation;
use ark::vtxo::VtxoId;
use bitcoin_ext::TxStatus;
use server_rpc::protos;

use crate::Wallet;
use crate::actions::{
	Advance, AdvanceError, IntoAdvanceResult, WalletAction, WalletActionCheckpoint, WalletActionId,
};
use crate::actions::board_legacy::psbt_is_finalized;
use crate::chain::BroadcastError;
use crate::exit::ExitError;
use crate::movement::MovementStatus;
use crate::movement::update::MovementUpdate;
use crate::persist::models::StoredBoard;
use crate::vtxo::{VtxoLockHolder, VtxoState, VtxoStateKind};

/// An in-flight board. The board itself is in the board table under `id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Board {
	pub id: WalletActionId,
	pub vtxo_id: VtxoId,
	pub progress: Progress,
}

/// The phases of an in-flight board.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Progress {
	/// The vtxo isn't stored yet and the funding tx isn't on the network yet.
	Broadcasting,
	/// The funding tx is on the network. Register the board until the server
	/// created the vtxo.
	Registering {
		last_park_error: Option<String>,
	},
}

impl Board {
	pub fn id(&self) -> WalletActionId {
		self.id.clone()
	}

	fn park(self, progress: Progress) -> Advance<Board> {
		Advance::Park { state: Board { progress, ..self }, wake_after: None, error: None }
	}
}

/// The funding transaction, but only if we hold the signatures for it.
fn to_broadcast(stored: &StoredBoard) -> anyhow::Result<Option<Transaction>> {
	if !psbt_is_finalized(&stored.funding_psbt) {
		return Ok(None);
	}
	// `extract_tx` fee-checks, so it needs each input's value; a stored proposal
	// always carries `witness_utxo`.
	let tx = stored.funding_psbt.clone().extract_tx().context("failed to extract board funding tx")?;
	// The exit tx spends the cosigned txid; a signed tx with another txid funds nothing it can spend.
	ensure!(tx.compute_txid() == stored.funding_psbt.unsigned_tx.compute_txid(),
		"signed board funding tx has another txid than the cosigned one",
	);
	Ok(Some(tx))
}

#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
impl WalletAction for Board {
	fn id(&self) -> WalletActionId { Board::id(self) }

	fn from_checkpoint(checkpoint: WalletActionCheckpoint) -> Option<Self> {
		checkpoint.into_board()
	}

	async fn advance(self, wallet: &Wallet) -> Result<Advance<Self>, AdvanceError> {
		let stored = wallet.inner.db.get_board(&self.id).await.retry()?
			.context("board is missing from the board table").abort()?;
		match self.progress {
			Progress::Broadcasting => advance_broadcasting(wallet, self, &stored).await,
			Progress::Registering { .. } => advance_registering(wallet, self, &stored).await,
		}
	}

	/// The board vtxo once its funding transaction has been seen on the
	/// network; nothing has moved before that.
	fn pending_balance_vtxo_ids(&self) -> Vec<VtxoId> {
		match &self.progress {
			Progress::Broadcasting => Vec::new(),
			Progress::Registering { .. } => vec![self.vtxo_id],
		}
	}

	/// The funding tx may already be on-chain, so we never fail-and-release.
	/// Park with the reason and try again on the next drive.
	async fn on_abort(self, _wallet: &Wallet, error: anyhow::Error) -> Advance<Self> {
		let reason = Some(format!("{:#}", error));
		let progress = match self.progress {
			Progress::Broadcasting => Progress::Broadcasting,
			Progress::Registering { .. } => Progress::Registering { last_park_error: reason },
		};
		Advance::Park {
			state: Board { progress, ..self },
			wake_after: None,
			error: Some(error),
		}
	}
}

/// Store the vtxo locked under the board's movement and get the funding tx onto
/// the network if we hold its signatures.
async fn advance_broadcasting(
	wallet: &Wallet,
	board: Board,
	stored: &StoredBoard,
) -> Result<Advance<Board>, AdvanceError> {
	let params = stored.params().check().context("invalid stored board").abort()?;
	let signed_vtxo = params.build_vtxo(stored.exit_sig)
		.context("invalid stored exit signature").abort()?;
	// The server doesn't know this vtxo yet, so skip the recovery-mailbox post
	// `store_locked_vtxos` would do.
	wallet.store_vtxos(
		[&signed_vtxo],
		&VtxoState::Locked { holder: Some(VtxoLockHolder::Action { id: board.id.clone() }) },
	).await.retry()?;

	let funding_txid = stored.funding_psbt.unsigned_tx.compute_txid();
	// A failed lookup must not read as absent: past the deadline that fails the board.
	let funding_status = wallet.inner.chain.tx_status(funding_txid).await.retry()?;
	if matches!(funding_status, TxStatus::Mempool | TxStatus::Confirmed(_)) {
		record_funding_tx(wallet, stored).await.retry()?;
		return Ok(Advance::Next(Board {
			progress: Progress::Registering { last_park_error: None },
			..board
		}));
	}

	// Publishing now would let the funding tx confirm when an exit can't come
	// back before the server can sweep it.
	if past_board_funding_deadline(wallet, stored).await? {
		let reason = "its funding tx wasn't on the network before the board funding deadline";
		return fail_board(wallet, &board, stored, reason).await;
	}

	match funding_conflict(wallet, stored).await? {
		FundingConflict::Fatal => on_conflict(wallet, board, stored, Progress::Broadcasting).await,
		FundingConflict::None => {
			info!("Board {} funding tx broadcasted", board.id);
			record_funding_tx(wallet, stored).await.retry()?;
			Ok(Advance::Next(Board {
				progress: Progress::Registering { last_park_error: None },
				..board
			}))
		},
		FundingConflict::Undecided(reason) => {
			info!("Board {} funding tx not on the network yet: {}", board.id, reason);
			Ok(board.park(Progress::Broadcasting))
		},
	}
}

/// Register the board with the server, and finish it once the server created
/// its vtxo. Registering again is harmless.
async fn advance_registering(
	wallet: &Wallet,
	board: Board,
	stored: &StoredBoard,
) -> Result<Advance<Board>, AdvanceError> {
	if let Some(advance) = check_funding(wallet, &board, stored).await? {
		return Ok(advance);
	}

	let trust = match register(wallet, stored).await {
		Ok(trust) => trust,
		Err(e) => {
			let reason = format!("{:#}", e);
			warn!("Failed to register board {}: {}", board.id, reason);
			return Ok(board.park(Progress::Registering { last_park_error: Some(reason) }));
		},
	};
	if !trust.trusted {
		let reason = match trust.expected_trust_height {
			Some(height) => format!("the server expects to trust the board at height {}", height),
			None => "waiting for the funding tx to confirm".to_string(),
		};
		return Ok(board.park(Progress::Registering { last_park_error: Some(reason) }));
	}

	// An exit started near expiry must stop before the vtxo is spendable again.
	match wallet.exit_mgr().cancel_exit(board.vtxo_id).await {
		Ok(()) | Err(ExitError::NotExiting { .. }) => {},
		Err(e) => {
			let reason = format!("the board vtxo is being exited: {}", e);
			return Ok(board.park(Progress::Registering { last_park_error: Some(reason) }));
		},
	}

	// Finish before the unlock: a retry must not find the vtxo already spent by the user.
	wallet.inner.movements.finish_movement(stored.movement_id, MovementStatus::Successful).await
		.context("failed to finalize board movement").retry()?;

	// Release only our own lock.
	wallet.unlock_vtxos(
		[board.vtxo_id], Some(VtxoLockHolder::Action { id: board.id.clone() }),
	).await.retry()?;

	// Post vtxo ID for recovery (non-critical, just log errors).
	if let Err(e) = wallet.post_recovery_vtxo_ids([board.vtxo_id]).await {
		error!("Failed to post recovery vtxo ID to server: {:#}", e);
	}
	info!("Board {} completed", board.vtxo_id);
	Ok(Advance::Done)
}

/// Send the board to the server's board service.
async fn register(
	wallet: &Wallet,
	stored: &StoredBoard,
) -> anyhow::Result<protos::board_server::RegisterBoardResponse> {
	let (mut srv, ark_info) = wallet.require_server().await?;
	let (_, user_keypair) = wallet.pubkey_keypair(&stored.user_pubkey).await?
		.context("board user key is not from this wallet")?;

	let params = stored.params();
	let utxo = params.clone().check().context("invalid stored board")?.utxo();
	let blinded_mailbox_id = wallet.mailbox_identifier()
		.to_blinded(ark_info.mailbox_pubkey, &user_keypair)
		.context("failed to blind the mailbox id")?;
	let signed_funding_tx = match to_broadcast(stored)? {
		Some(tx) => tx,
		// Another party signed it, so take it from the network.
		None => wallet.inner.chain.get_tx(&utxo.txid).await?
			.context("board funding tx not found on the network")?,
	};
	let resp = srv.board_client.register_board(protos::board_server::RegisterBoardRequest {
		board: Some((&params).into()),
		exit_sig: stored.exit_sig.serialize().to_vec(),
		cosign_attestation: stored.cosign_attestation.clone(),
		blinded_mailbox_id: <[u8; 33]>::from(blinded_mailbox_id).to_vec(),
		register_attestation: BoardRegisterAttestation::new(utxo, blinded_mailbox_id, &user_keypair)
			.signature().serialize().to_vec(),
		signed_funding_tx: bitcoin::consensus::serialize(&signed_funding_tx),
	}).await.context("error registering board with the Ark server")?;
	Ok(resp.into_inner())
}

/// The on-chain checks of a board that is on the network: tear it down if its
/// vtxo exited or its funding was double-spent, and start an exit near expiry.
///
/// Returns the advance that ends the board, if any.
async fn check_funding(
	wallet: &Wallet,
	board: &Board,
	stored: &StoredBoard,
) -> Result<Option<Advance<Board>>, AdvanceError> {
	let vtxo = wallet.get_vtxo_by_id(board.vtxo_id).await.retry()?;

	if vtxo.state.kind() == VtxoStateKind::Exited {
		wallet.inner.movements.finish_movement(stored.movement_id, MovementStatus::Failed).await
			.context("failed to finalize exited board movement").retry()?;
		return Ok(Some(Advance::Done));
	}

	// A previous drive marked the vtxo spent after a double-spend, but didn't
	// finish the teardown.
	if vtxo.state.kind() == VtxoStateKind::Spent {
		wallet.inner.movements.finish_movement_with_update(
			stored.movement_id, MovementStatus::Failed,
			MovementUpdate::new().effective_balance(SignedAmount::ZERO),
		).await.context("failed to finalize double-spent board movement").retry()?;
		return Ok(Some(Advance::Done));
	}

	// Dropped from the mempool: probe for a confirmed conflicting spend.
	let funding_txid = stored.funding_psbt.unsigned_tx.compute_txid();
	if let Ok(TxStatus::NotFound) = wallet.inner.chain.tx_status(funding_txid).await {
		if let FundingConflict::Fatal = funding_conflict(wallet, stored).await? {
			let progress = Progress::Registering {
				last_park_error: Some("a confirmed tx spends a funding input".to_string()),
			};
			return on_conflict(wallet, board.clone(), stored, progress).await.map(Some);
		}
	}

	// Near expiry without a vtxo at the server: start an exit so the funds come
	// back on-chain. The board stays, so the server can still create the vtxo
	// while the exit is abortable.
	if past_board_funding_deadline(wallet, stored).await? {
		if !wallet.exit_mgr().is_exiting(vtxo.id()).await {
			warn!("Board {} expired before the server created its vtxo, marking it for exit",
				board.id,
			);
			wallet.inner.exit.start_exit_for_vtxos(&[vtxo.vtxo.clone()]).await.retry()?;
		}
		// Record unconditionally (idempotent): a crash after
		// `start_exit_for_vtxos` would otherwise never record the exit.
		wallet.inner.movements.update_movement(
			stored.movement_id, MovementUpdate::new().exited_vtxo(board.vtxo_id),
		).await.context("failed to record board exit on movement").retry()?;
	}

	Ok(None)
}

/// Store the funding tx in the onchain wallet now that it is on the network,
/// so the wallet doesn't hand its inputs to the next transaction.
async fn record_funding_tx(wallet: &Wallet, stored: &StoredBoard) -> anyhow::Result<()> {
	let Some(onchain) = wallet.inner.onchain.as_ref() else { return Ok(()) };
	if let Some(tx) = to_broadcast(stored)? {
		onchain.write().await.register_tx(&tx).await
			.context("failed to store the board funding tx in the onchain wallet")?;
	}
	Ok(())
}

/// How the board funding tx fares while it isn't on the network.
enum FundingConflict {
	/// Nothing conflicts: the re-broadcast probe put the funding tx into the
	/// mempool.
	None,
	/// The funding tx may still confirm. Carries the park reason.
	Undecided(String),
	/// A confirmed tx other than the funding tx spends a funding input.
	Fatal,
}

/// Classify the board funding tx while it isn't in the mempool or a block.
///
/// A confirmed spend of a funding input is also what the funding tx itself
/// looks like once it confirmed, so a conflict is only fatal while the funding
/// tx is still not found after the probes.
async fn funding_conflict(
	wallet: &Wallet,
	stored: &StoredBoard,
) -> Result<FundingConflict, AdvanceError> {
	let conflict = probe_funding_conflict(wallet, stored).await?;
	if !matches!(conflict, FundingConflict::Fatal) {
		return Ok(conflict);
	}
	let funding_txid = stored.funding_psbt.unsigned_tx.compute_txid();
	match wallet.inner.chain.refresh_tx_status(funding_txid).await {
		Ok(TxStatus::NotFound) => Ok(FundingConflict::Fatal),
		Ok(TxStatus::Mempool) | Ok(TxStatus::Confirmed(_)) => Ok(FundingConflict::None),
		Err(e) => Ok(FundingConflict::Undecided(format!(
			"failed to recheck the status of funding tx {}: {:#}", funding_txid, e,
		))),
	}
}

/// See the legacy board action for the reasoning behind each probe.
async fn probe_funding_conflict(
	wallet: &Wallet,
	stored: &StoredBoard,
) -> Result<FundingConflict, AdvanceError> {
	for input in &stored.funding_psbt.unsigned_tx.input {
		let parent = input.previous_output.txid;
		match wallet.inner.chain.tx_status(parent).await {
			Ok(TxStatus::Confirmed(_)) => {
				match wallet.inner.chain.outpoint_spent_confirmed(input.previous_output).await {
					Ok(true) => return Ok(FundingConflict::Fatal),
					Ok(false) => {},
					Err(e) => return Ok(FundingConflict::Undecided(format!(
						"failed to check funding input parent tx {} for a confirmed spend: {:#}",
						parent, e,
					))),
				}
			},
			Ok(TxStatus::Mempool) => {},
			Ok(TxStatus::NotFound) => return Ok(FundingConflict::Undecided(format!(
				"funding input parent tx {} not yet visible on chain", parent,
			))),
			Err(e) => return Ok(FundingConflict::Undecided(format!(
				"failed to fetch status of funding input parent tx {}: {:#}", parent, e,
			))),
		}
	}

	let Some(tx) = to_broadcast(stored).abort()? else {
		return Ok(FundingConflict::Undecided("awaiting external funding broadcast".into()));
	};
	match wallet.inner.chain.broadcast_package(std::slice::from_ref(&tx)).await {
		Ok(()) | Err(BroadcastError::AlreadyKnown) => Ok(FundingConflict::None),
		Err(BroadcastError::MissingOrSpentInputs) => Ok(FundingConflict::Fatal),
		Err(e) => Ok(FundingConflict::Undecided(
			format!("funding tx re-broadcast rejected: {}", e),
		)),
	}
}

/// A confirmed tx spends a funding input. A reorg can undo that, so the board
/// only fails once it expired: from then on the server can sweep the funding
/// output anyway.
async fn on_conflict(
	wallet: &Wallet,
	board: Board,
	stored: &StoredBoard,
	progress: Progress,
) -> Result<Advance<Board>, AdvanceError> {
	let tip = wallet.inner.chain.tip().await.retry()?;
	if tip >= stored.expiry_height {
		let reason = "a confirmed tx spends one of its funding inputs";
		return fail_board(wallet, &board, stored, reason).await;
	}
	warn!("A confirmed tx spends a funding input of board {}, it fails at height {} unless a reorg \
		undoes that", board.id, stored.expiry_height);
	Ok(board.park(progress))
}

/// Whether an exit started now can no longer confirm before the server can sweep
/// the funding output at expiry.
async fn past_board_funding_deadline(wallet: &Wallet, stored: &StoredBoard) -> Result<bool, AdvanceError> {
	let tip = wallet.inner.chain.tip().await.retry()?;
	// A tip so high the margin overflows is past any expiry.
	let margin = wallet.config().vtxo_exit_margin;
	Ok(tip.checked_add(margin).map_or(true, |h| stored.expiry_height <= h))
}

/// Fail a board that can no longer get its vtxo: mark the vtxo spent and fail
/// the movement.
async fn fail_board(
	wallet: &Wallet,
	board: &Board,
	stored: &StoredBoard,
	reason: &str,
) -> Result<Advance<Board>, AdvanceError> {
	warn!("Failing board {}: {}", board.id, reason);
	wallet.inner.db.update_vtxo_state_checked(
		board.vtxo_id, VtxoState::Spent, &[VtxoStateKind::Locked, VtxoStateKind::Spent],
	).await.context("failed to mark double-spent board vtxo as spent").retry()?;
	wallet.inner.movements.finish_movement_with_update(
		stored.movement_id, MovementStatus::Failed,
		MovementUpdate::new().effective_balance(SignedAmount::ZERO),
	).await.context("failed to finalize double-spent board movement").retry()?;
	Ok(Advance::Done)
}
