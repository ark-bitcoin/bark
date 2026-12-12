//! HTLCs between two users.
//!
//! An HTLC VTXO (see [ark::vtxo::HtlcVtxoPolicy]) is an HTLC between two
//! users with the Ark server as a neutral co-signer. The two users are:
//! - the payer, who pays for the preimage: the payer creates the HTLC and
//!   takes the bitcoin back after the HTLC expiry if nobody claims it;
//! - the claimer, who knows the preimage and reveals it to claim the bitcoin.
//!
//! This is a building block for higher-level protocols like atomic swaps,
//! where the counterparty is not the Ark server.
//!
//! This module holds the [Wallet] methods for these HTLCs. A typical flow:
//! - the payer creates the HTLC with [Wallet::create_htlc] and hands the
//!   HTLC VTXOs to the claimer out-of-band (HTLC VTXOs have no single owner
//!   key, so they cannot go through the pubkey-keyed mailbox);
//! - the claimer claims them with [Wallet::claim_htlc];
//! - the wallet of the payer notices the claim on its next [Wallet::sync]
//!   and stores the preimage that it gets from the server, which
//!   [Wallet::htlc_preimage] then returns;
//! - if the claimer does not claim, the wallet of the payer takes the refund
//!   on the first [Wallet::sync] after the HTLC expiry.
//!
//! Each side is a wallet action (see [crate::actions::htlc]) that stores its
//! progress and stays alive until the HTLC is settled. A call that is
//! interrupted resumes on the next [Wallet::sync] with the request the server
//! already co-signed.
//!
//! Each side has one movement of the `bark.htlc` subsystem:
//! - the payer has a `send` movement. It is pending while the HTLC is live. It
//!   succeeds when the claimer claims the HTLC, and it fails without a change
//!   in balance when the payer takes the refund;
//! - the claimer has a `receive` movement. It succeeds with the claim, and it
//!   fails when the payer took the refund first.
//!
//! When the server does not co-sign a claim or a refund in time, the wallet
//! registers the HTLC VTXOs for emergency exit: the claimer exits with the
//! preimage before the HTLC expiry, the payer after the HTLC expiry.
//!
//! HTLC VTXOs are stored [VtxoState::Locked] without a holder, so they
//! never enter the spendable set and cannot be picked up by generic sends,
//! refreshes or rounds.
//!
//! NOTE: A wallet restored from its seed phrase does not find its HTLCs
//! again. An HTLC VTXO has no single owner key, so neither the recovery of
//! the wallet nor the one of the server looks for it. The claimer can claim
//! again with the HTLC VTXOs from the payer. The bitcoin of an HTLC that the
//! payer loses stays in the Ark until the server sweeps it at the expiry of
//! the VTXO.

use anyhow::Context;
use bitcoin::Amount;
use bitcoin::secp256k1::PublicKey;
use log::warn;

use ark::Vtxo;
use ark::lightning::{PaymentHash, Preimage};
use ark::util::IteratorExt;
use ark::vtxo::{Full, VtxoPolicyKind, VtxoRef};
use bitcoin_ext::BlockHeight;

use crate::{Wallet, WalletVtxo, VtxoStateKind};
use crate::actions::{DriveMode, WalletActionId};
use crate::actions::htlc::receive::{HtlcReceive, start_htlc_receive};
use crate::actions::htlc::send::{HtlcSend, start_htlc_send};
use crate::movement::{Movement, MovementStatus};

/// The movement kinds used by the HTLC subsystem.
pub(crate) mod movement_kind {
	/// The movement of the payer.
	pub const SEND: &str = "send";
	/// The movement of the claimer.
	pub const RECEIVE: &str = "receive";
}

/// The metadata of an HTLC movement.
///
/// The HTLC VTXOs are not in the produced VTXOs of the movement, like the
/// HTLC VTXOs of a lightning payment.
pub(crate) fn movement_metadata(
	payment_hash: PaymentHash,
	htlc_vtxos: impl IntoIterator<Item = impl VtxoRef>,
) -> [(String, serde_json::Value); 2] {
	let htlc_vtxos = htlc_vtxos.into_iter().map(|v| v.vtxo_id()).collect::<Vec<_>>();
	[
		(
			"payment_hash".into(),
			serde_json::to_value(payment_hash).expect("payment hash can serde"),
		),
		(
			"htlc_vtxos".into(),
			serde_json::to_value(&htlc_vtxos).expect("vtxo ids can serde"),
		),
	]
}

impl Wallet {
	/// The preimage of the given payment hash, if the wallet knows it.
	///
	/// The claimer of an HTLC knows the preimage from the
	/// [Wallet::claim_htlc] call. The payer gets it from the server on the
	/// [Wallet::sync] that notices the claim, so for the payer this returns
	/// the preimage once the `send` movement of the HTLC is successful.
	///
	/// Also returns the preimage of a lightning receive of this wallet.
	pub async fn htlc_preimage(
		&self,
		payment_hash: PaymentHash,
	) -> anyhow::Result<Option<Preimage>> {
		if let Some(preimage) = self.inner.db.get_htlc_preimage(payment_hash).await? {
			return Ok(Some(preimage));
		}
		self.lightning_receive_preimage(payment_hash).await
	}

	/// Create an HTLC of the given amount as its payer.
	///
	/// The given claim public key is the key of the claimer. A fresh key of
	/// ours takes the refund. Returns the HTLC VTXOs, which must all be
	/// handed to the claimer out-of-band.
	///
	/// The HTLC gets one HTLC VTXO for each of our VTXOs that funds it. They
	/// have the same policy and add up to the amount, so the claimer claims
	/// them in a single [Wallet::claim_htlc] call.
	///
	/// The `send` movement of the HTLC is pending when this call returns.
	/// From here on [Wallet::sync] settles the HTLC:
	/// - when the claimer claimed it, the movement succeeds and
	///   [Wallet::htlc_preimage] returns the preimage, which is also in the
	///   `preimage` metadata of the movement;
	/// - after the HTLC expiry, the wallet takes the refund and the movement
	///   fails without a change in balance.
	///
	/// If this call is interrupted after the server co-signed, the next
	/// [Wallet::sync] finishes the HTLC. Find it with [Wallet::htlc_vtxos]
	/// then.
	pub async fn create_htlc(
		&self,
		amount: Amount,
		claim_pubkey: PublicKey,
		payment_hash: PaymentHash,
		htlc_expiry: BlockHeight,
	) -> anyhow::Result<Vec<Vtxo<Full>>> {
		let action = start_htlc_send(
			self, amount, claim_pubkey, payment_hash, htlc_expiry,
		).await?;
		let action_id = action.id();

		// Lock the action before its checkpoint exists. Otherwise a wallet sync
		// can pick up the checkpoint and drive it, and this call would skip
		// driving and return before the HTLC exists.
		let mut checkpoint = self.try_lock_action::<HtlcSend>(&action_id).await?
			.context("htlc send already in progress")?;

		// Persist the action before driving it, so a crash between this point
		// and `drive_checkpoint` leaves a checkpoint to resume from. The first
		// step locks the inputs, so no vtxo is ever locked without a checkpoint
		// row.
		checkpoint.create(self, action).await?;

		// The action parks once the HTLC is live. It then looks whether the
		// HTLC is settled, and a failure of that look is no failure of the
		// create.
		let result = self.drive_checkpoint(checkpoint, DriveMode::UntilDone).await;
		let send = self.inner.db.get_wallet_action_checkpoint(&action_id).await?
			.and_then(|cp| cp.into_htlc_send());
		match send.as_ref().and_then(|s| s.htlc()) {
			Some(htlc) => self.get_full_vtxos(&htlc.vtxo_ids).await,
			None => Err(result.err().unwrap_or_else(|| {
				anyhow!("htlc send {} ended without an htlc", action_id)
			})),
		}
	}

	/// All HTLC VTXOs tracked by the wallet that are not spent yet.
	pub async fn htlc_vtxos(&self) -> anyhow::Result<Vec<WalletVtxo>> {
		Ok(self.inner.db.get_all_vtxos().await?
			.into_iter()
			.filter(|v| v.vtxo.policy().policy_type() == VtxoPolicyKind::Htlc)
			.filter(|v| v.state.kind() != VtxoStateKind::Spent)
			.collect())
	}

	/// Claim the given HTLC VTXOs as their claimer, by revealing the preimage
	/// through the co-signed claim clause.
	///
	/// The HTLC VTXOs are the ones that the payer got from
	/// [Wallet::create_htlc]. They must all belong to the same HTLC.
	///
	/// Returns the resulting spendable VTXOs. The `receive` movement of the
	/// HTLC succeeds with them.
	///
	/// The claim fails when the payer took the refund first. In every other
	/// case the wallet does not give up on an HTLC once this call stored it:
	/// the server may know the preimage from then on. An error means that
	/// the claim is still pending. [Wallet::sync] tries it again, and so does
	/// another call with the same HTLC VTXOs. When the server does not
	/// co-sign in time for the HTLC expiry, the wallet registers the HTLC
	/// VTXOs for emergency exit and the movement fails.
	pub async fn claim_htlc(
		&self,
		htlc_vtxos: &[Vtxo<Full>],
		preimage: Preimage,
	) -> anyhow::Result<Vec<Vtxo<Full>>> {
		ensure!(!htlc_vtxos.is_empty(), "no htlc vtxos to claim");
		let payment_hash = preimage.compute_payment_hash();

		// The server co-signs the HTLC VTXOs of one HTLC at a time.
		let policy = htlc_vtxos.iter().all_same(|v| v.policy().clone())
			.context("the htlc vtxos don't belong to the same htlc")?;
		let policy = policy.as_htlc().context("vtxo is not an htlc vtxo")?;
		ensure!(policy.payment_hash == payment_hash,
			"preimage doesn't match the htlc payment hash",
		);
		ensure!(self.pubkey_keypair(&policy.claim_pubkey).await?.is_some(),
			"the claim key {} of the htlc is not ours", policy.claim_pubkey,
		);

		// The payer picks the claim exit delta. A long one leaves us no time
		// to claim without the server before the HTLC expires.
		let ark_info = self.require_ark_info().await?;
		ensure!(policy.claim_exit_delta <= ark_info.vtxo_exit_delta,
			"htlc has a claim exit delta of {} blocks, above the {} of the server",
			policy.claim_exit_delta, ark_info.vtxo_exit_delta,
		);

		for vtxo in htlc_vtxos {
			// The validation below only proves that the server key in the
			// vtxo co-signed it, and the payer picks that key.
			ensure!(vtxo.server_pubkey() == ark_info.server_pubkey,
				"htlc vtxo {} commits to a foreign server pubkey {}",
				vtxo.id(), vtxo.server_pubkey(),
			);
			self.validate_vtxo(vtxo).await.context("invalid htlc vtxo")?;
		}
		let htlc_vtxo_ids = htlc_vtxos.iter().map(|v| v.id()).collect::<Vec<_>>();

		// Persist the preimage before anything else: it is what makes the
		// HTLC ours, with or without server cooperation.
		self.inner.db.store_htlc_preimage(payment_hash, preimage).await?;

		// A claim that an earlier call started is still alive: go on with it.
		let pending = self.pending_htlc_receives().await?.into_iter()
			.find(|r| r.htlc_vtxo_ids.iter().any(|id| htlc_vtxo_ids.contains(id)));
		let (action_id, new_action) = match pending {
			Some(receive) => (receive.id(), None),
			None => {
				for vtxo in htlc_vtxos {
					match self.inner.db.get_wallet_vtxo(vtxo.id()).await? {
						Some(v) if v.state.kind() == VtxoStateKind::Spent => {
							bail!("htlc vtxo {} is already spent", vtxo.id());
						},
						// An earlier claim gave up on the server.
						Some(_) if self.inner.exit.is_exiting(vtxo.id()).await => {
							bail!("htlc vtxo {} is in emergency exit", vtxo.id());
						},
						// We are the payer too, or an earlier call stopped
						// before it stored its action.
						Some(_) => {},
						None => self.store_locked_vtxos([vtxo], None).await?,
					}
				}
				let action = start_htlc_receive(self, htlc_vtxo_ids, preimage).await?;
				(action.id(), Some(action))
			},
		};

		// Lock the action before its checkpoint exists and persist it before
		// driving it, like [Wallet::create_htlc].
		let mut checkpoint = self.try_lock_action::<HtlcReceive>(&action_id).await?
			.context("htlc claim already in progress")?;
		if let Some(action) = new_action {
			checkpoint.create(self, action).await?;
		}

		self.drive_checkpoint(checkpoint, DriveMode::UntilDone).await?;

		let movement = self.htlc_action_movement(&action_id).await?;
		if movement.status != MovementStatus::Successful {
			bail!("the server did not co-sign the htlc claim in time, \
				the htlc vtxos are registered for emergency exit");
		}
		self.get_full_vtxos(&movement.output_vtxos).await
	}

	/// The movement of the HTLC action with the given id.
	///
	/// The checkpoint is deleted once the action is done, but the movement
	/// keeps its action index.
	async fn htlc_action_movement(
		&self,
		action_id: &WalletActionId,
	) -> anyhow::Result<Movement> {
		let movement_id = self.inner.db.get_movement_id_by_action(action_id).await?
			.with_context(|| format!("htlc action {} has no movement", action_id))?;
		self.inner.db.get_movement_by_id(movement_id).await
	}

	/// Returns the checkpoint of every HTLC that we created as its payer and
	/// that is not settled yet.
	pub async fn pending_htlc_sends(&self) -> anyhow::Result<Vec<HtlcSend>> {
		Ok(self.inner.db.get_all_wallet_action_checkpoints().await?
			.into_iter()
			.filter_map(|cp| cp.into_htlc_send())
			.collect())
	}

	/// Returns the checkpoint of every HTLC claim in progress.
	pub async fn pending_htlc_receives(&self) -> anyhow::Result<Vec<HtlcReceive>> {
		Ok(self.inner.db.get_all_wallet_action_checkpoints().await?
			.into_iter()
			.filter_map(|cp| cp.into_htlc_receive())
			.collect())
	}

	/// Drives every pending HTLC send and receive until it waits, a step
	/// fails or it finishes.
	///
	/// This is where the payer notices that the claimer claimed an HTLC, and
	/// where the payer takes the refund of an HTLC that expired.
	///
	/// An error on one of them is logged and does not stop the others.
	/// It skips any that another caller is already driving.
	pub async fn sync_pending_htlcs(&self) -> anyhow::Result<()> {
		// The receives go first, because an HTLC claim has a deadline.
		for receive in self.pending_htlc_receives().await? {
			let id = receive.id();
			if let Err(e) = self.drive_action::<HtlcReceive>(&id, DriveMode::UntilParkOrDone).await {
				warn!("Failed to sync htlc receive {}: {:#}", id, e);
			}
		}
		for send in self.pending_htlc_sends().await? {
			let id = send.id();
			if let Err(e) = self.drive_action::<HtlcSend>(&id, DriveMode::UntilParkOrDone).await {
				warn!("Failed to sync htlc send {}: {:#}", id, e);
			}
		}
		Ok(())
	}
}
