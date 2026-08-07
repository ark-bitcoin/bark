
pub extern crate ark;

pub extern crate bip39;
pub extern crate lightning_invoice;
pub extern crate lnurl as lnurllib;

use std::collections::HashSet;
use std::ops::ControlFlow;
use std::sync::{Arc, Weak};

use anyhow::Context;
use bark_runtime::Instant;
use ark::tree::signed::UnlockHash;
use bitcoin::hashes::Hash;
use bitcoin::hex::DisplayHex;
use bitcoin::secp256k1::Keypair;
use futures::{FutureExt, Stream, StreamExt};
use log::{debug, error, info, trace, warn};
use tokio_util::sync::CancellationToken;


use ark::{ProtocolEncoding, Vtxo, VtxoId, VtxoPolicy};
use ark::lightning::{PaymentHash, Preimage};
use ark::mailbox::{MailboxAuthorization, MailboxIdentifier};
use ark::vtxo::Full;
use server_rpc::{protos, MAX_NB_MAILBOX_RECOVERY_IDS};
use server_rpc::protos::mailbox_server::MailboxMessage;

use crate::{Wallet, WalletInner, SUBSCRIBE_REQUEST_TIMEOUT};
use crate::actions::DriveMode;
use crate::actions::arkoor_receive::ArkoorReceive;
use crate::actions::board::Board;
use crate::actions::lightning::pay::{ln_pay_action_id, LightningSend, Progress};
use crate::utils::ReconnectBackoff;

/// Key for the lock that serializes the arkoor receive dedup within a wallet.
///
/// Several consumers of one wallet process the same mailbox messages: the
/// daemon's always-on stream ([`Wallet::subscribe_process_mailbox_messages`])
/// runs alongside the startup / periodic `sync()` (which calls
/// [`Wallet::sync_mailbox`]), and a REST deployment can fire concurrent
/// `/sync` and `/sync/mailbox` requests. The server hands each consumer the
/// same messages from its checkpoint, so without serialization the
/// peek-then-create dedup in arkoor processing races: every consumer that wins
/// the check before the others create the receive starts its own receive,
/// double-counting it.
///
/// Holding this lock across that check-then-create (in
/// [`Wallet::process_received_arkoor_package`]) makes it atomic across
/// consumers. Once one consumer has created the receive, the rest see its
/// VTXOs in a pending receive or in the wallet and skip them.
pub(crate) const MAILBOX_PROCESSING_LOCK_KEY: &str = "mailbox.processing";

/// How long a consumer waits for the arkoor dedup lock before giving up.
///
/// The critical section is a couple of server round trips plus local DB
/// writes, normally well under a second. On timeout we error rather than block, handled like any other
/// arkoor processing error: this message's
/// checkpoint isn't advanced and processing halts (see
/// [`Wallet::process_mailbox_message`]) so a later message can't bury it. A
/// timeout only happens if a holder is stuck for the full duration; normally
/// waiters acquire the lock and dedup as usual.
pub(crate) const MAILBOX_PROCESSING_LOCK_TIMEOUT: std::time::Duration =
	std::time::Duration::from_secs(30);

/// How long the handler of a lightning send notification waits for a drive
/// of the send to release the lock of the send. Other mailbox messages wait
/// meanwhile, so keep it short.
const LIGHTNING_SEND_LOCK_TIMEOUT: std::time::Duration =
	std::time::Duration::from_secs(10);

/// How long the handler of an arkoor package waits for a drive of its receive
/// to release the lock of the receive.
const ARKOOR_RECEIVE_LOCK_TIMEOUT: std::time::Duration =
	std::time::Duration::from_secs(10);

impl Wallet {
	/// Get the keypair used for the server mailbox
	pub fn mailbox_keypair(&self) -> Keypair {
		self.inner.seed.to_mailbox_keypair()
	}

	/// Get the keypair used for the server recovery mailbox
	pub fn recovery_mailbox_keypair(&self) -> Keypair {
		self.inner.seed.to_recovery_mailbox_keypair()
	}

	/// Get this wallet's server mailbox ID
	pub fn mailbox_identifier(&self) -> MailboxIdentifier {
		let mailbox_kp = self.mailbox_keypair();
		MailboxIdentifier::from_pubkey(mailbox_kp.public_key())
	}

	/// Get this wallet's server recovery mailbox ID
	pub fn recovery_mailbox_identifier(&self) -> MailboxIdentifier {
		let mailbox_kp = self.recovery_mailbox_keypair();
		MailboxIdentifier::from_pubkey(mailbox_kp.public_key())
	}

	/// Create a mailbox authorization that is valid until the given expiry time
	///
	/// This authorization can be used by third parties to lookup your mailbox
	/// with the Ark server.
	pub fn mailbox_authorization(
		&self,
		authorization_expiry: jiff::Timestamp,
	) -> MailboxAuthorization {
		MailboxAuthorization::new(&self.mailbox_keypair(), authorization_expiry)
	}

	/// Subscribe to mailbox message stream.
	///
	/// If `since` is `None`, the stream will start from the last checkpoint stored in the database.
	///
	/// Returns a stream of mailbox messages.
	pub async fn subscribe_mailbox_messages(
		&self,
		since_checkpoint: Option<u64>,
	) -> anyhow::Result<impl Stream<Item = anyhow::Result<MailboxMessage>> + Unpin + use<>> {
		let (mut srv, _) = self.require_server().await?;

		let checkpoint = if let Some(since) = since_checkpoint {
			since
		} else {
			self.get_mailbox_checkpoint().await?
		};

		// we just need a short authorization for the stream initialization
		let expiry = jiff::Timestamp::now() + std::time::Duration::from_secs(10);
		let auth = self.mailbox_authorization(expiry);
		let mailbox_id = auth.mailbox();

		let mut req = tonic::IntoRequest::into_request(protos::mailbox_server::MailboxRequest {
			mailbox_id: mailbox_id.serialize(),
			authorization: Some(auth.serialize()),
			checkpoint: checkpoint,
		});
		req.set_timeout(SUBSCRIBE_REQUEST_TIMEOUT);
		trace!("Requesting mailbox stream from checkpoint {}", checkpoint);

		let stream = srv.mailbox_client.subscribe_mailbox(req).await?.into_inner().map(|m| {
			let m = m.context("received error on mailbox message stream")?;
			Ok::<_, anyhow::Error>(m)
		});

		Ok(stream)
	}

	/// Similar to [Wallet::subscribe_mailbox_messages] but it will also process each mailbox
	/// message indefinitely. This method won't stop until the given `shutdown` `CancellationToken`
	/// is triggered.
	///
	/// If `since_checkpoint` is `None`, the stream will start from the last checkpoint stored in
	/// the database.
	///
	/// Returns only once the stream is closed.
	pub async fn subscribe_process_mailbox_messages(
		&self,
		since_checkpoint: Option<u64>,
		shutdown: CancellationToken,
	) -> anyhow::Result<()> {
		Wallet::subscribe_process_mailbox_messages_weak(
			Arc::downgrade(&self.inner), since_checkpoint, shutdown, &mut None,
		).await
	}

	/// The body of [Wallet::subscribe_process_mailbox_messages], holding the
	/// wallet only weakly.
	///
	/// The subscription is always-on, so this future must not own a strong
	/// wallet reference across its lifetime: the daemon relies on the wallet's
	/// strong count reaching zero — running [crate::WalletInner]'s drop glue —
	/// to learn that it should shut down. The weak reference is therefore only
	/// upgraded for one unit of work at a time (a resubscribe or a single
	/// message); between messages this future owns just the gRPC stream.
	///
	/// Returns cleanly when the wallet is dropped, like on shutdown.
	///
	/// `opened_at` is set to the time the latest stream was opened, so the
	/// caller can tell a stream that ran for a while from a subscribe
	/// request that hung until it timed out.
	pub(crate) async fn subscribe_process_mailbox_messages_weak(
		wallet: Weak<WalletInner>,
		since_checkpoint: Option<u64>,
		shutdown: CancellationToken,
		opened_at: &mut Option<Instant>,
	) -> anyhow::Result<()> {
		let upgrade = || wallet.upgrade().map(|inner| Wallet { inner });

		// Count consecutive reconnects that made no progress. A delivered
		// message resets it (the connection is healthy); enough failures in a
		// row means the server is unreachable, so we bail and let the daemon
		// mark itself disconnected and back off a full sync interval.
		let mut reconnect_count = 0;
		const MAX_RECONNECT_ATTEMPTS: usize = 5;
		let mut backoff = ReconnectBackoff::new();

		loop {
			let mut stream = {
				let Some(wallet) = upgrade() else { return Ok(()) };
				wallet.subscribe_mailbox_messages(since_checkpoint).await?
			};
			*opened_at = Some(Instant::now());
			trace!("Connected to mailbox stream with server");

			'stream: loop {
				futures::select! {
					message = stream.next().fuse() => {
						match message {
							Some(Ok(message)) => {
								// A delivered message proves the connection is
								// healthy, so stop counting reconnects as failures.
								reconnect_count = 0;
								let Some(wallet) = upgrade() else { return Ok(()) };
								if wallet.process_mailbox_message(message).await.is_break() {
									// A message failed without advancing its
									// checkpoint. Stop consuming this stream and
									// resubscribe from the unadvanced checkpoint
									// so it's redelivered before a later message
									// can bury it. We deliberately do NOT reset
									// the backoff here: if the same message keeps
									// failing, the growing delay keeps this from
									// becoming a tight redeliver loop.
									trace!("Halting mailbox stream after unadvanced message; resubscribing");
									break 'stream;
								}
								// Progress made: reconnect promptly next time.
								backoff.reset();
							},
							// A tonic h2 stream reset is almost always a
							// proxy- or server-side idle timeout rather than
							// a real failure; resubscribe quietly. Unlike before
							// we count it toward the reconnect cap, so a server
							// that keeps resetting us is treated as unreachable
							// rather than triggering an unbounded resubscribe.
							Some(Err(e)) if crate::utils::is_h2_stream_error(&e) => {
								reconnect_count += 1;
								trace!("Mailbox stream reset by server, reconnecting: {e:#}");
								break 'stream;
							},
							Some(Err(e)) => {
								return Err(e).context("error on mailbox message stream");
							},
							None => {
								reconnect_count += 1;
								warn!("Mailbox stream dropped by server, reconnecting");
								break 'stream;
							},
						}
					},
					_ = shutdown.cancelled().fuse() => {
						info!("Shutdown signal received! Shutting mailbox messages process...");
						return Ok(());
					},
				}
			}

			// Reached only by breaking out of 'stream to resubscribe.
			if reconnect_count >= MAX_RECONNECT_ATTEMPTS {
				bail!("Mailbox stream dropped by server, giving up to retry later");
			}

			// Back off before resubscribing so a fast-closing or rate-limited
			// stream can't become a tight reconnect loop that floods the server
			// with opened-then-reset streams.
			futures::select! {
				_ = backoff.wait().fuse() => {},
				_ = shutdown.cancelled().fuse() => {
					info!("Shutdown signal received! Shutting mailbox messages process...");
					return Ok(());
				},
			}
		}
	}

	/// Sync with the mailbox on the Ark server and process new messages: received arkoor VTXOs,
	/// round results, and Lightning payment updates.
	///
	/// If a message cannot be processed yet, the sync stops at that message and returns `Ok`.
	/// The next sync retries it from the same checkpoint.
	pub async fn sync_mailbox(&self) -> anyhow::Result<()> {
		let (mut srv, _) = self.require_server().await?;

		// we should be able to do all our syncing in 10 minutes
		let expiry = jiff::Timestamp::now() + std::time::Duration::from_secs(10 * 60);
		let auth = self.mailbox_authorization(expiry);
		let mailbox_id = auth.mailbox();

		loop {
			let checkpoint = self.get_mailbox_checkpoint().await?;
			let mailbox_req = protos::mailbox_server::MailboxRequest {
				mailbox_id: mailbox_id.serialize(),
				authorization: Some(auth.serialize()),
				checkpoint,
			};

			let mailbox_resp = srv.mailbox_client.read_mailbox(mailbox_req).await
				.context("error fetching mailbox")?.into_inner();
			debug!("Ark server has {} mailbox messages for us", mailbox_resp.messages.len());

			for mailbox_msg in mailbox_resp.messages {
				if self.process_mailbox_message(mailbox_msg).await.is_break() {
					// A message failed without advancing its checkpoint. Stop
					// so we don't advance past it; the next sync retries from
					// the same checkpoint.
					return Ok(());
				}
			}

			if !mailbox_resp.have_more {
				break;
			}
		}

		Ok(())
	}

	/// Deserializes the VTXOs of an arkoor package, logging and skipping the
	/// ones that do not deserialize. The receive action validates the rest.
	fn deserialize_arkoor_vtxos(raw_vtxos: &[Vec<u8>]) -> Vec<Vtxo<Full>> {
		raw_vtxos.iter().filter_map(|bytes| match Vtxo::<Full>::deserialize(bytes) {
			Ok(vtxo) => Some(vtxo),
			Err(e) => {
				error!("Failed to deserialize arkoor VTXO: {}: {}", bytes.as_hex(), e);
				None
			},
		}).collect()
	}

	/// Process a single mailbox message and report whether the caller should
	/// keep consuming the mailbox.
	///
	/// Returns [`ControlFlow::Break`] when a message failed to process on a
	/// transient error and its checkpoint was therefore not advanced. Because
	/// checkpoints are monotonic, the caller must stop before a later message
	/// stores a higher checkpoint and buries the unprocessed one; the next
	/// sync/resubscribe re-fetches from the unadvanced checkpoint and retries.
	pub(crate) async fn process_mailbox_message(
		&self,
		mailbox_msg: MailboxMessage,
	) -> ControlFlow<()> {
		use protos::mailbox_server::mailbox_message::Message;

		// Each arm returns whether the checkpoint should advance. Arkoor
		// and round participation return false on a transient processing
		// error so the server redelivers and we retry, and arkoor also while
		// a recovery from seed has yet to read the package; their handlers
		// absorb invalid server data, since retrying can't fix that.
		// Every other arm advances regardless, either because the work is
		// idempotent and re-done on every wallet sync, or because the
		// message is informational/ignored.
		let advance = match mailbox_msg.message {
			Some(Message::Arkoor(msg)) => {
				match self.process_received_arkoor_package(msg.vtxos).await {
					Ok(true) => true,
					Ok(false) => {
						debug!("Leaving an arkoor package to the recovery from seed in progress");
						false
					},
					Err(e) => {
						error!("Error processing received arkoor package: {:#}", e);
						false
					}
				}
			}
			Some(Message::RoundParticipationCompleted(msg)) => {
				match self.handle_round_participation_completed(msg).await {
					Ok(()) => true,
					Err(e) => {
						error!("Error handling round participation completed \
							message: {:#}", e,
						);
						false
					}
				}
			},
			Some(Message::IncomingLightningPayment(msg)) => {
				if let Err(e) = self.handle_lightning_receive_notification(msg).await {
					error!("Error handling lightning receive notification: {:#}", e);
				}
				true
			},
			Some(Message::RecoveryVtxoIds(_)) => {
				trace!("Received recovery VTXO IDs, ignoring");
				true
			}
			Some(Message::BoardVtxoCreated(msg)) => {
				if let Err(e) = self.handle_board_vtxo_created(msg).await {
					error!("Error handling board vtxo created notification: {:#}", e);
				}
				true
			}
			Some(Message::LightningSendFinished(msg)) => {
				if let Err(e) = self.handle_lightning_send_finished(msg).await {
					error!("Error handling lightning send finished notification: {:#}", e);
				}
				true
			}
			None => {
				warn!("Received unknown mailbox message kind at checkpoint {}; bark may need to be upgraded",
					mailbox_msg.checkpoint);
				true
			}
		};

		if advance {
			if let Err(e) = self.store_mailbox_checkpoint(mailbox_msg.checkpoint).await {
				error!("Error storing mailbox checkpoint: {:#}", e);
			}
			ControlFlow::Continue(())
		} else {
			// The message didn't process and its checkpoint wasn't
			// advanced. Stop here so a later message can't store a higher
			// checkpoint and bury it.
			ControlFlow::Break(())
		}
	}

	/// Start an arkoor receive for the VTXOs of a received arkoor package the
	/// wallet doesn't hold yet, and drive it.
	///
	/// Returns `false` when the package is left to the recovery from seed in
	/// progress, see [`Wallet::recovery_reads_regular_mailbox`].
	async fn process_received_arkoor_package(
		&self,
		raw_vtxos: Vec<Vec<u8>>,
	) -> anyhow::Result<bool> {
		let mut vtxos = Self::deserialize_arkoor_vtxos(&raw_vtxos);

		// HTLC vtxos have no single owner key: they can't be attributed to
		// us by pubkey and must be handed over through the contract
		// protocol (see crate::htlc), not the mailbox. The server refuses
		// to accept them into mailboxes too.
		vtxos.retain(|v| {
			let ret = match v.policy() {
				VtxoPolicy::Pubkey(_) => true,
				VtxoPolicy::ServerHtlcSend(_) | VtxoPolicy::ServerHtlcSend_v0(_) => true,
				VtxoPolicy::ServerHtlcRecv(_) | VtxoPolicy::ServerHtlcRecv_v0(_) => true,
				VtxoPolicy::Htlc(_) => false,
			};
			if !ret {
				warn!("Ignoring VTXO with policy {} received over mailbox", v.policy_type());
			}
			ret
		});

		// Serialize the receive dedup across all consumers of this wallet's
		// mailbox so two of them can't both start a receive for the same
		// package, and so a consumer that finds a package being received
		// returns only once its first drive ended. See
		// MAILBOX_PROCESSING_LOCK_KEY. On lock failure we
		// return like any other arkoor processing error, leaving this
		// message's checkpoint unadvanced.
		let _guard = self.inner.lock_manager.lock(
			MAILBOX_PROCESSING_LOCK_KEY, MAILBOX_PROCESSING_LOCK_TIMEOUT,
		).await.context("failed to acquire mailbox processing lock")?;

		// A package the recovery has yet to read could hold a spent VTXO. The
		// recovery stores it with the server's word, and the package is
		// redelivered.
		if self.recovery_reads_regular_mailbox().await? {
			return Ok(false);
		}

		// Everything works off of a deduplicated set. This is important to avoid accounting
		// mistakes in the movement and crediting VTXOs we already marked as spent.
		let receiving = self.pending_arkoor_receives().await?.iter()
			.flat_map(|r| r.vtxo_ids().collect::<Vec<_>>())
			.collect::<HashSet<_>>();
		let mut new_vtxos = Vec::<Vtxo<Full>>::with_capacity(vtxos.len());
		for vtxo in vtxos {
			// Skip if the VTXO is already in the wallet, already being received or is in the VTXO
			// list multiple times.
			let vtxo_id = vtxo.id();
			if new_vtxos.iter().any(|v| v.id() == vtxo_id) {
				debug!("Ignoring duplicate VTXO {} in arkoor package", vtxo_id);
			} else if receiving.contains(&vtxo_id) {
				debug!("Ignoring VTXO {} in arkoor package, it is being received", vtxo_id);
			} else if self.inner.db.get_wallet_vtxo(vtxo_id).await?.is_some() {
				debug!("Ignoring already-known VTXO {} in arkoor package", vtxo_id);
			} else {
				trace!("Received VTXO {} for {} in arkoor package", vtxo_id, vtxo.amount());
				new_vtxos.push(vtxo);
			}
		}
		if new_vtxos.is_empty() {
			return Ok(true);
		}

		// Once its checkpoint is stored, the receive no longer needs this message: a wallet sync
		// drives it to the end.
		let action = ArkoorReceive::new(new_vtxos)?;
		let id = action.id();
		let mut checkpoint = self.lock_action::<ArkoorReceive>(&id, ARKOOR_RECEIVE_LOCK_TIMEOUT).await
			.context("failed to lock arkoor receive")?;
		if checkpoint.get().is_none() {
			checkpoint.create(self, action).await?;
		}
		if let Err(e) = self.drive_checkpoint(checkpoint, DriveMode::UntilParkOrDone).await {
			warn!("Arkoor receive {} did not finish, leaving it to the next sync: {:#}", id, e);
		}
		Ok(true)
	}

	/// Handle a mailbox notice that a delegated round participation completed.
	///
	/// Only returns an error when the recovery failed on something transient,
	/// so the caller can leave the checkpoint unadvanced and retry on
	/// redelivery. Invalid message content is logged and dropped.
	async fn handle_round_participation_completed(
		&self,
		msg: protos::mailbox_server::RoundParticipationCompleted,
	) -> anyhow::Result<()> {
		match UnlockHash::from_slice(&msg.unlock_hash) {
			Ok(unlock_hash) => {
				info!("Server informed that round participation is ready, \
					unlock_hash: {}", unlock_hash,
				);
				self.recover_delegated_participation(unlock_hash).await.with_context(||
					format!("error recovering delegated round participation {}", unlock_hash),
				)?;
			},
			Err(e) => warn!("Received round participation completed message \
				with invalid unlock hash: {}", e,
			),
		}
		if let Err(e) = self.sync_pending_rounds().await {
			error!("Error syncing pending rounds: {:#}", e);
		}
		Ok(())
	}

	/// Handle a lightning receive notification from the mailbox.
	///
	/// This is a signal that the server has received a lightning payment for us
	/// and we should come online to claim it.
	async fn handle_lightning_receive_notification(
		&self,
		notif: protos::mailbox_server::IncomingLightningPaymentMessage,
	) -> anyhow::Result<()> {
		let payment_hash = PaymentHash::try_from(notif.payment_hash)
			.context("invalid payment hash in lightning receive notification")?;

		debug!("Lightning receive notification: payment_hash={}", payment_hash);

		match self.try_claim_lightning_receive(payment_hash, false).await {
			Ok(_) => info!("Lightning receive claimed via mailbox notification for {}", payment_hash),
			Err(e) => error!("Failed to claim lightning receive for {}: {:#}", payment_hash, e),
		}

		Ok(())
	}

	/// Handle a board vtxo created notification from the mailbox.
	///
	/// The server created the vtxo of one of our boards, so we drive the
	/// board to completion. Sync does the same for a missed notification.
	///
	/// Without a board in progress, the board was registered by a wallet on
	/// the same seed, so we recover the vtxo from the server.
	async fn handle_board_vtxo_created(
		&self,
		msg: protos::mailbox_server::BoardVtxoCreatedMessage,
	) -> anyhow::Result<()> {
		let vtxo_id = VtxoId::from_slice(&msg.vtxo_id)
			.context("invalid vtxo id in board vtxo created notification")?;
		let board = self.boards_in_progress().await?.into_iter()
			.find(|b| b.vtxo_id == vtxo_id);
		let Some(board) = board else {
			let report = self.recover_vtxos([vtxo_id], None).await
				.context("failed to recover the board vtxo")?;
			debug!("Recovered board vtxo {} without a board in progress: {:?}", vtxo_id, report);
			return Ok(());
		};
		self.drive_action::<Board>(&board.id(), DriveMode::UntilParkOrDone).await
	}

	/// Handle a lightning send finished notification from the mailbox.
	///
	/// This notification indicates that the server has completed processing
	/// a lightning payment we initiated, either successfully or with failure.
	async fn handle_lightning_send_finished(
		&self,
		notif: protos::mailbox_server::LightningSendFinishedMessage,
	) -> anyhow::Result<()> {
		let payment_hash = PaymentHash::try_from(notif.payment_hash)
			.context("invalid payment hash in lightning send finished notification")?;

		let known_preimage = notif.preimage
			.and_then(|bytes| Preimage::try_from(bytes).ok());

		if known_preimage.is_some() {
			debug!("Lightning send finished notification (success): payment_hash={}", payment_hash);
		} else {
			debug!("Lightning send finished notification (failed): payment_hash={}", payment_hash);
		}

		// Take the lock that every driver of the send takes, so that no drive
		// holds a copy of a checkpoint we remove here. A drive that holds the
		// lock now has often polled the server just before the payment
		// finished and is about to park, so wait for it. If it keeps the lock
		// longer, the periodic sync of the daemon drives the send later.
		//
		// Errors are logged but not propagated: we always advance the
		// mailbox checkpoint to avoid re-processing the same
		// notification on the next poll.
		let action_id = ln_pay_action_id(payment_hash);
		let checkpoint = match self.lock_action::<LightningSend>(&action_id, LIGHTNING_SEND_LOCK_TIMEOUT).await {
			Ok(checkpoint) => checkpoint,
			Err(e) => {
				info!("Could not read lightning send {} under its lock, leaving it to the next sync: {:#}", payment_hash, e);
				return Ok(());
			},
		};

		let (progress, paid) = match (
			checkpoint.get().map(|send| send.progress.clone()),
			self.is_invoice_paid(payment_hash).await,
		) {
			(Some(progress), Ok(paid)) => (progress, paid),
			(None, Ok(true)) => {
				debug!("Lightning send {} already settled; ignoring notification", payment_hash);
				return Ok(());
			},
			(None, Ok(false)) => {
				warn!("Lightning send finished notification for unknown payment hash {}", payment_hash);
				return Ok(());
			},
			(_, Err(e)) => {
				error!("Failed to look up lightning send {}: {:#}", payment_hash, e);
				return Ok(());
			},
		};

		let result = match (progress, known_preimage) {
			// A settlement stopped half-way. The drive finishes it from the
			// stored preimage.
			_ if paid => {
				self.drive_checkpoint(checkpoint, DriveMode::UntilParkOrDone).await
			},
			(Progress::PaymentInitiated(htlcs), Some(preimage)) => {
				self.settle_lightning_send_with_preimage(checkpoint, htlcs, preimage).await
			},
			(Progress::PaymentInitiated(_), None) => {
				self.drive_checkpoint(checkpoint, DriveMode::UntilParkOrDone).await
			},
			_ => {
				debug!("Lightning send finished notification for {} but checkpoint is not PaymentInitiated; ignoring", payment_hash);
				Ok(())
			},
		};
		match result {
			Ok(()) => info!("Processed lightning send finished for {}", payment_hash),
			Err(e) => error!("Failed to process lightning send finished for {}: {:#}", payment_hash, e),
		}

		Ok(())
	}

	/// Post vtxo IDs to the server's recovery mailbox
	pub async fn post_recovery_vtxo_ids(
		&self,
		vtxo_ids: impl IntoIterator<Item = VtxoId>,
	) -> anyhow::Result<()> {
		let vtxo_ids = vtxo_ids.into_iter().map(|id| id.to_bytes().to_vec()).collect::<Vec<_>>();
		if vtxo_ids.is_empty() {
			return Ok(());
		}
		let nb_vtxos = vtxo_ids.len();

		// Prove ownership of the recovery mailbox; short validity is enough as
		// it's consumed by this single request.
		let expiry = jiff::Timestamp::now() + std::time::Duration::from_secs(60);
		let auth = MailboxAuthorization::new(&self.recovery_mailbox_keypair(), expiry);
		let mailbox_id = self.recovery_mailbox_identifier().serialize();

		let (mut srv, _) = self.require_server().await?;
		for chunk in vtxo_ids.chunks(MAX_NB_MAILBOX_RECOVERY_IDS) {
			let req = protos::mailbox_server::PostRecoveryVtxoIdsRequest {
				mailbox_id: mailbox_id.clone(),
				vtxo_ids: chunk.to_vec(),
				authorization: Some(auth.serialize()),
			};

			srv.mailbox_client.post_recovery_vtxo_ids(req).await
				.context("error posting recovery vtxo IDs to server")?;
		}

		debug!("Posted {} recovery vtxo IDs to server", nb_vtxos);
		Ok(())
	}

	/// Return the stored mailbox checkpoint — the tip position the wallet
	/// has consumed up to. [`Self::sync_mailbox`] can stop before the server's
	/// latest tip, so this value can be lower than that tip after a sync.
	pub async fn get_mailbox_checkpoint(&self) -> anyhow::Result<u64> {
		Ok(self.inner.db.get_mailbox_checkpoint().await?)
	}

	async fn store_mailbox_checkpoint(&self, checkpoint: u64) -> anyhow::Result<()> {
		Ok(self.inner.db.store_mailbox_checkpoint(checkpoint).await?)
	}
}
