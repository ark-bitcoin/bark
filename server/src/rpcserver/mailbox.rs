use std::pin::Pin;
use bitcoin::hashes::Hash;
use bitcoin_ext::AmountExt;
use futures::Stream;
use futures::StreamExt;
use server_rpc::{MAX_NB_MAILBOX_ARKOOR_VTXOS, MAX_NB_MAILBOX_RECOVERY_IDS};
use tracing::{error, warn};
use ark::{ProtocolEncoding, Vtxo, VtxoId};
use ark::vtxo::Full;
use ark::vtxo::policy::VtxoPolicyKind;
use ark::mailbox::{BlindedMailboxIdentifier, MailboxAuthorization, MailboxIdentifier, MailboxType};
use server_rpc::{self as rpc, protos, RequestExt, TryFromBytes};
use server_rpc::pver::PROTOCOL_VERSION_SCRIPT_ARKOOR;

use crate::database::{Checkpoint, MailboxEntry, MailboxPayload};
use crate::rpcserver::{StatusContext, ToStatus, ToStatusResult};
use crate::rpcserver::macros::badarg;

/// Bail with `invalid_argument` if the authorization is expired, logging the
/// timing details so we can attribute failures to clock skew.
fn check_auth_not_expired(auth: &MailboxAuthorization) -> Result<(), tonic::Status> {
	if auth.is_expired() {
		let now = jiff::Timestamp::now();
		let expiry = auth.expiry();
		slog!(MailboxAuthorizationExpired,
			expiry,
			now,
			late_by_secs: expiry.duration_until(now).as_secs(),
		);
		return crate::error::badarg!("mailbox authorization expired").to_status();
	}
	Ok(())
}

/// Refuse a mailbox entry that a client on protocol version `pver` cannot
/// decode.
///
/// A client from before [PROTOCOL_VERSION_SCRIPT_ARKOOR] fails to decode a
/// VTXO with a script arkoor transition in its genesis and would drop the
/// payment. The error keeps its checkpoint in place instead, so it reads
/// the entry once it is updated.
fn check_entry_supported(entry: &MailboxEntry, pver: u64) -> Result<(), tonic::Status> {
	if pver >= PROTOCOL_VERSION_SCRIPT_ARKOOR {
		return Ok(());
	}
	if let MailboxPayload::Arkoor { vtxos } = &entry.payload {
		if vtxos.iter().any(|v| v.has_script_arkoor_genesis()) {
			return crate::error::badarg!("Your client version is too old, you need to update \
				in order to be able to receive the payments in your mailbox.").to_status();
		}
	}
	Ok(())
}

#[allow(deprecated)]
fn new_mailbox_msg(entry: MailboxEntry) -> protos::mailbox_server::MailboxMessage {
	match entry.payload {
		MailboxPayload::Arkoor { vtxos } => {
			protos::mailbox_server::MailboxMessage {
				message: Some(protos::mailbox_server::mailbox_message::Message::Arkoor(
					protos::mailbox_server::ArkoorMessage {
						vtxos: vtxos.into_iter().map(|v| v.serialize()).collect(),
					}
				)),
				checkpoint: entry.checkpoint.into(),
			}
		},
		MailboxPayload::RoundParticipationCompleted { unlock_hash } => {
			protos::mailbox_server::MailboxMessage {
				message: Some(protos::mailbox_server::mailbox_message::Message::RoundParticipationCompleted(
					protos::mailbox_server::RoundParticipationCompleted {
						unlock_hash: unlock_hash.as_byte_array().to_vec(),
						// compat for <= v0.1.1
						payment_hashes: vec![unlock_hash.as_byte_array().to_vec()],
					}
				)),
				checkpoint: entry.checkpoint.into(),
			}
		},
		MailboxPayload::LightningReceive { payment_hash, amount } => {
			protos::mailbox_server::MailboxMessage {
				message: Some(protos::mailbox_server::mailbox_message::Message::IncomingLightningPayment(
					protos::mailbox_server::IncomingLightningPaymentMessage {
						payment_hash: payment_hash.to_vec(),
						amount_msat: amount.to_msat(),
					}
				)),
				checkpoint: entry.checkpoint.into(),
			}
		},
		MailboxPayload::RecoveryVtxoIds { vtxo_ids } => {
			protos::mailbox_server::MailboxMessage {
				message: Some(protos::mailbox_server::mailbox_message::Message::RecoveryVtxoIds(
					protos::mailbox_server::RecoveryVtxoIdsMessage {
						vtxo_ids: vtxo_ids.into_iter().map(|v| v.to_bytes().to_vec()).collect(),
					}
				)),
				checkpoint: entry.checkpoint.into(),
			}
		},
		MailboxPayload::BoardVtxoCreated { vtxo_id } => {
			protos::mailbox_server::MailboxMessage {
				message: Some(protos::mailbox_server::mailbox_message::Message::BoardVtxoCreated(
					protos::mailbox_server::BoardVtxoCreatedMessage {
						vtxo_id: vtxo_id.to_bytes().to_vec(),
					}
				)),
				checkpoint: entry.checkpoint.into(),
			}
		},
		MailboxPayload::LightningSendFinished { payment_hash, preimage, failure } => {
			protos::mailbox_server::MailboxMessage {
				message: Some(protos::mailbox_server::mailbox_message::Message::LightningSendFinished(
					protos::mailbox_server::LightningSendFinishedMessage {
						payment_hash: payment_hash.to_vec(),
						preimage: preimage.map(|p| p.leak_ref().to_vec()),
						failure: failure.map(|f| protos::LightningPaymentFailure {
							reason: protos::LightningFailureReason::from(f).into(),
						}),
					}
				)),
				checkpoint: entry.checkpoint.into(),
			}
		},
	}
}

#[async_trait]
impl rpc::server::MailboxService for crate::Server {
	#[tracing::instrument(skip(self, req))]
	async fn post_arkoor_message(
		&self,
		req: tonic::Request<protos::mailbox_server::PostArkoorMessageRequest>,
	) -> Result<tonic::Response<protos::core::Empty>, tonic::Status> {
		let req = req.into_inner();

		if req.vtxos.len() > MAX_NB_MAILBOX_ARKOOR_VTXOS {
			self::badarg!("too many vtxos, max is {}", MAX_NB_MAILBOX_ARKOOR_VTXOS);
		}

		let vtxos: Vec<Vtxo> = req.vtxos.into_iter()
			.map(|v| Vtxo::from_bytes(v))
			.collect::<Result<Vec<Vtxo<Full>>, _>>()?;
		if vtxos.is_empty() {
			self::badarg!("no vtxos provided");
		}

		// Only final, self-custodial payment vtxos belong in an arkoor mailbox.
		// The legit arkoor-send and lightning-receive delivery paths only ever
		// post Pubkey vtxos. An HTLC (or any other server-contract) vtxo dressed
		// up as a payment lets a malicious sender hand a recipient a coin they
		// can never spend (the server refuses HTLC vtxos as spend inputs) while
		// the sender unwinds the value over Lightning, so refuse it here.
		for vtxo in &vtxos {
			let kind = vtxo.policy().policy_type();
			if kind != VtxoPolicyKind::Pubkey {
				self::badarg!("vtxo {} is not a final payment vtxo (policy: {}); \
					only pubkey vtxos may be delivered to an arkoor mailbox",
					vtxo.id(), kind,
				);
			}
		}

		let blinded_mailbox_id = BlindedMailboxIdentifier::from_bytes(&req.blinded_id.as_slice())?;
		// should all have same pubkey
		let Some(vtxo_pubkey) = vtxos[0].user_pubkey() else {
			self::badarg!("VTXO {} has unsupported policy", vtxos[0].id());
		};
		if !vtxos.iter().skip(1).all(|v| v.user_pubkey() == Some(vtxo_pubkey)) {
			self::badarg!("all vtxos should share VTXO pubkey when mailbox is provided");
		}

		// The blinded id is peer-controlled. An attacker that submits a
		// blinded point equal to the ECDH tweak forces the sum to the
		// point at infinity, which libsecp256k1 rejects. Reject as an
		// invalid argument instead of panicking the request task.
		let unblind = self.unblind_mailbox_id(blinded_mailbox_id, vtxo_pubkey);
		let mailbox_id = if let Ok(id) = unblind {
			id
		} else {
			self::badarg!("invalid blinded mailbox id");
		};

		// This endpoint is unauthenticated (senders aren't the recipient), so
		// only accept vtxos the server itself cosigned: unknown ids are
		// rejected before they can take up mailbox space. The pubkey check
		// stops a known id from being posted with doctored content that would
		// route it into a mailbox its owner doesn't watch.
		let vtxo_ids = vtxos.iter().map(|v| v.id()).collect::<Vec<_>>();
		let stored = self.db.read(async |t| t.get_user_vtxos_by_id(&vtxo_ids).await)
			.await.to_status()?;
		for stored in &stored {
			if stored.vtxo.user_pubkey() != Some(vtxo_pubkey) {
				self::badarg!("vtxo {} doesn't belong to the provided vtxo pubkey", stored.vtxo_id);
			}
		}

		let checkpoint = self.db.write(async |t| {
			t.store_vtxos_in_mailbox(
				MailboxType::ArkoorReceive,
				mailbox_id,
				vtxos.as_slice(),
			).await
		}).await.to_status()?;

		// `None` means every posted vtxo was already in the mailbox. A duplicate
		// post is a no-op, so there's no new checkpoint to notify subscribers of.
		if let Some(checkpoint) = checkpoint {
			self.mailbox_manager.notify(mailbox_id, checkpoint);
		}

		Ok(tonic::Response::new(protos::core::Empty{}))
	}

	#[tracing::instrument(skip(self, req), fields(
		checkpoint = req.get_ref().checkpoint
	))]
	async fn read_mailbox(
		&self,
		req: tonic::Request<protos::mailbox_server::MailboxRequest>,
	) -> Result<tonic::Response<protos::mailbox_server::MailboxMessages>, tonic::Status> {
		// A client that sends no protocol version counts as the oldest one.
		let pver = req.try_pver()?.unwrap_or(0);
		let req = req.into_inner();

		let mailbox_id = MailboxIdentifier::deserialize(req.mailbox_id.as_slice())
			.badarg("invalid mailbox id")?;
		self.refuse_server_pubkey(mailbox_id.as_pubkey())?;
		let auth_bytes = req.authorization.badarg("mailbox authorization required")?;
		let auth = MailboxAuthorization::deserialize(auth_bytes.as_slice())
			.badarg("invalid mailbox authorization")?;
		if auth.mailbox() != mailbox_id {
			self::badarg!("authorization doesn't match mailbox id");
		}
		check_auth_not_expired(&auth)?;
		if !auth.verify() {
			self::badarg!("invalid mailbox authorization signature");
		}
		let limit = self.config.max_read_mailbox_items;
		let entries_by_checkpoint = self.db.read(async |t| {
			t.get_mailbox_messages(mailbox_id, req.checkpoint, limit).await
		}).await.to_status()?;
		for entry in &entries_by_checkpoint {
			check_entry_supported(entry, pver)?;
		}

		let response = protos::mailbox_server::MailboxMessages {
			have_more: entries_by_checkpoint.len() >= limit,
			messages: entries_by_checkpoint.into_iter().map(new_mailbox_msg).collect(),
		};

		Ok(tonic::Response::new(response))
	}

	type SubscribeMailboxStream = Pin<Box<
		dyn Stream<Item = Result<protos::mailbox_server::MailboxMessage, tonic::Status>> + Send + 'static
	>>;

	// Concurrency of open SubscribeMailbox streams is bounded upstream by
	// the reverse proxy in front of captaind. Don't add a server-side
	// limit here.
	#[tracing::instrument(skip(self, req), fields(
		checkpoint = req.get_ref().checkpoint
	))]
	async fn subscribe_mailbox(
		&self,
		req: tonic::Request<protos::mailbox_server::MailboxRequest>,
	) -> Result<tonic::Response<Self::SubscribeMailboxStream>, tonic::Status> {
		// A client that sends no protocol version counts as the oldest one.
		let pver = req.try_pver()?.unwrap_or(0);
		let req = req.into_inner();

		let mailbox_id = MailboxIdentifier::deserialize(req.mailbox_id.as_slice())
			.badarg("invalid mailbox id")?;
		self.refuse_server_pubkey(mailbox_id.as_pubkey())?;
		let auth_bytes = req.authorization.badarg("mailbox authorization required")?;
		let auth = MailboxAuthorization::deserialize(auth_bytes.as_slice())
			.badarg("invalid mailbox authorization")?;
		if auth.mailbox() != mailbox_id {
			self::badarg!("authorization doesn't match mailbox id");
		}
		check_auth_not_expired(&auth)?;
		if !auth.verify() {
			self::badarg!("invalid mailbox authorization signature");
		}

		let db = self.db.clone();
		let starting_checkpoint = Checkpoint::from(req.checkpoint.max(0));
		let ret_limit = self.config.max_read_mailbox_items;

		// Start listening for updates on the tip of the mailbox.
		// Marking the first value as changed makes `changed()` return
		// immediately so the loop starts with a catch-up fetch.
		let mut mailbox_tip_rx = self.mailbox_manager.subscribe(mailbox_id, 0);
		mailbox_tip_rx.mark_changed();

		let stream = async_stream::try_stream! {
			let mut processed_cp = starting_checkpoint;
			// NB: Always run the first fetch against the database; only use the
			// watch value to skip wakeups that carry nothing new.
			let mut first_fetch = true;

			loop {
				if mailbox_tip_rx.changed().await.is_err() {
					error!("Mailbox sender dropped for mailbox id {}", mailbox_id);
					Err(anyhow!("internal mailbox stream closed").to_status())?;
				}

				let new_cp = *mailbox_tip_rx.borrow_and_update();
				if !first_fetch && new_cp <= processed_cp {
					continue;
				}
				first_fetch = false;

				'fetching:
				loop {
					match db.read(async |tx| { tx.get_mailbox_messages(mailbox_id, processed_cp, ret_limit).await }).await {
						Ok(entries) => {
							let done = entries.len() < ret_limit;
							for entry in entries {
								check_entry_supported(&entry, pver)?;
								let cp = entry.checkpoint;
								let msg = new_mailbox_msg(entry.clone());
								yield msg;
								processed_cp = cp;
							}
							if done {
								break 'fetching;
							}
						}
						Err(err) => {
							warn!("Failed to read mailbox from DB: {err:#}");
							Err(err.to_status())?;
						}
					}
				}
			}
		};

		let mgr = self.rtmgr.clone();
		let stream = stream.take_until(async move { mgr.shutdown_signal().await });

		Ok(tonic::Response::new(Box::pin(stream)))
	}

	#[tracing::instrument(skip(self, req))]
	async fn post_recovery_vtxo_ids(
		&self,
		req: tonic::Request<protos::mailbox_server::PostRecoveryVtxoIdsRequest>,
	) -> Result<tonic::Response<protos::core::Empty>, tonic::Status> {
		let req = req.into_inner();

		if req.vtxo_ids.len() > MAX_NB_MAILBOX_RECOVERY_IDS {
			self::badarg!("too many VTXOs, max is {}", MAX_NB_MAILBOX_RECOVERY_IDS);
		}

		let vtxo_ids = req.vtxo_ids.into_iter()
			.map(|v| VtxoId::from_bytes(v))
			.collect::<Result<Vec<_>, _>>()?;
		if vtxo_ids.is_empty() {
			self::badarg!("no VTXO IDs provided");
		}

		let mailbox_id = MailboxIdentifier::deserialize(req.mailbox_id.as_slice())
			.badarg("invalid mailbox id")?;
		self.refuse_server_pubkey(mailbox_id.as_pubkey())?;

		let auth_bytes = req.authorization.badarg("mailbox authorization required")?;
		let auth = MailboxAuthorization::deserialize(auth_bytes.as_slice())
			.badarg("invalid mailbox authorization")?;
		if auth.mailbox() != mailbox_id {
			self::badarg!("authorization doesn't match mailbox id");
		}
		check_auth_not_expired(&auth)?;
		if !auth.verify() {
			self::badarg!("invalid mailbox authorization signature");
		}

		let checkpoint = self.db.write(async |t| {
			t.store_vtxo_ids_in_mailbox(
				MailboxType::RecoveryVtxoId,
				mailbox_id,
				vtxo_ids.as_slice(),
			).await
		}).await.to_status()?;

		if let Some(checkpoint) = checkpoint {
			self.mailbox_manager.notify(mailbox_id, checkpoint);
		}

		Ok(tonic::Response::new(protos::core::Empty{}))
	}

}
