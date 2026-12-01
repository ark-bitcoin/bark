use std::collections::BTreeSet;

use anyhow::Context;
use bitcoin::{Amount, OutPoint, Transaction};
use bitcoin::hashes::{sha256t_hash_newtype, Hash, HashEngine};
use bitcoin::secp256k1::{rand, schnorr, Keypair, Message, PublicKey};
use server_rpc::{MAX_BOARD_COSIGN_ATTESTATION_SIZE, MAX_NB_BOARD_FUNDING_INPUTS};
use tracing::info;

use ark::board::{
	BoardPolicy, BoardRegisterAttestation, ServerCosignSession, UncheckedBoardParams,
};
use ark::mailbox::BlindedMailboxIdentifier;
use ark::musig;
use bitcoin_ext::BlockHeight;
use bitcoin_ext::rpc::json::GetBlockHeaderResult;
use bitcoin_ext::rpc::BitcoinAsyncRpcExt;

use crate::SECP;
use crate::bitcoind as bcd;
use crate::database::board::{self, BoardRegistration, BoardTrust};
use crate::error::{unavailable, ContextExt};
use crate::telemetry;

sha256t_hash_newtype! {
	struct CosignAttestationTag = hash_str("ark/board/cosign-attestation");

	/// BIP340 tagged hash of a cosign attestation message.
	struct CosignAttestationHash(_);
}

/// The server's statement that it cosigned the board on a funding outpoint.
///
/// A signature with the server key under a tag only boards use, so the
/// client can't make one and a signature from arkoor or a round can't pass
/// as one. The client holds it as opaque bytes.
struct CosignAttestation {
	signature: schnorr::Signature,
}

impl CosignAttestation {
	fn message(funding_outpoint: OutPoint) -> Message {
		let mut engine = CosignAttestationHash::engine();
		engine.input(&funding_outpoint.txid.to_byte_array());
		engine.input(&funding_outpoint.vout.to_le_bytes());
		Message::from_digest(CosignAttestationHash::from_engine(engine).to_byte_array())
	}

	fn new(funding_outpoint: OutPoint, server_key: &Keypair) -> CosignAttestation {
		let msg = Self::message(funding_outpoint);
		let signature = SECP.sign_schnorr_with_aux_rand(&msg, server_key, &rand::random());
		CosignAttestation { signature }
	}

	fn serialize(&self) -> Vec<u8> {
		self.signature.serialize().to_vec()
	}

	fn verify(
		bytes: &[u8],
		funding_outpoint: OutPoint,
		server_pubkey: PublicKey,
	) -> anyhow::Result<()> {
		if bytes.len() > MAX_BOARD_COSIGN_ATTESTATION_SIZE {
			return badarg!("cosign attestation is larger than {} bytes",
				MAX_BOARD_COSIGN_ATTESTATION_SIZE,
			);
		}
		let signature = schnorr::Signature::from_slice(bytes)
			.badarg("invalid cosign attestation")?;
		let msg = Self::message(funding_outpoint);
		SECP.verify_schnorr(&signature, &msg, &server_pubkey.x_only_public_key().0)
			.badarg("invalid cosign attestation")?;
		Ok(())
	}
}

/// What the server returns from a successful board cosign.
pub struct BoardCosign {
	pub exit_sig: schnorr::Signature,
	pub attestation: Vec<u8>,
}

impl crate::Server {
	/// The terms the server cosigns boards under right now.
	pub(crate) fn board_policy(&self) -> BoardPolicy {
		let max_amount = match (self.config.max_board_amount, self.config.max_vtxo_amount) {
			(Some(board), Some(vtxo)) => Some(board.min(vtxo)),
			(board, vtxo) => board.or(vtxo),
		};
		BoardPolicy {
			fees: self.config.fees.board.clone(),
			min_amount: self.config.min_board_amount,
			max_amount,
			max_lifetime: self.config.vtxo_lifetime,
			exit_delta: self.config.vtxo_exit_delta,
		}
	}

	/// Start a board: make an ephemeral server key and its nonce.
	///
	/// Returns the ephemeral server pubkey and the public nonce.
	pub fn start_board_cosign_session(&self) -> anyhow::Result<(PublicKey, musig::PublicNonce)> {
		let mut sessions = self.board_cosign_sessions.lock();
		sessions.remove_older(self.config.board_cosign_session_timeout);
		telemetry::set_board_cosign_sessions(sessions.len(), self.config.max_board_cosign_sessions);
		if sessions.len() >= self.config.max_board_cosign_sessions {
			return unavailable!("too many boards in progress, try again later");
		}

		let session = ServerCosignSession::new(self.server_key.leak_ref(), self.board_policy());
		let ephemeral_server_pubkey = session.ephemeral_server_pubkey();
		let pub_nonce = session.pub_nonce();
		sessions.insert(ephemeral_server_pubkey, session);
		telemetry::set_board_cosign_sessions(sessions.len(), self.config.max_board_cosign_sessions);
		Ok((ephemeral_server_pubkey, pub_nonce))
	}

	/// Cosign the exit tx of a board and attest to its funding outpoint.
	#[tracing::instrument(skip(self, params, user_pub_nonce, user_partial_sig))]
	pub async fn cosign_board(
		&self,
		params: UncheckedBoardParams,
		user_pub_nonce: musig::PublicNonce,
		user_partial_sig: musig::PartialSignature,
	) -> anyhow::Result<BoardCosign> {
		// Take the session out first, so a refused request uses it up too.
		let session = {
			let mut sessions = self.board_cosign_sessions.lock();
			sessions.remove_older(self.config.board_cosign_session_timeout);
			let session = sessions.remove(&params.ephemeral_server_pubkey);
			telemetry::set_board_cosign_sessions(sessions.len(), self.config.max_board_cosign_sessions);
			session
		};
		let session = session.badarg("no board cosign session for this ephemeral server pubkey")?;

		let params = params.check().badarg("invalid board")?;
		self.check_board_funding_inputs(params.unsigned_funding_tx()).await?;
		self.check_board_blocklist(params.unsigned_funding_tx(), params.utxo()).await?;

		let tip = self.chain_tip().height;
		let exit_sig = params.server_cosign(session, tip, &user_pub_nonce, &user_partial_sig)
			.badarg("board cosign refused")?;
		let attestation = CosignAttestation::new(params.utxo(), self.server_key.leak_ref());

		info!("Cosigned board for utxo {}", params.utxo());
		Ok(BoardCosign { exit_sig, attestation: attestation.serialize() })
	}

	/// Store a cosigned board and return whether the server trusts it. watchmand
	/// creates its vtxo once it trusts the funding tx.
	#[tracing::instrument(skip_all)]
	pub async fn register_board(
		&self,
		params: UncheckedBoardParams,
		exit_sig: schnorr::Signature,
		cosign_attestation: Vec<u8>,
		blinded_mailbox_id: BlindedMailboxIdentifier,
		register_attestation: BoardRegisterAttestation,
		signed_funding_tx: Transaction,
	) -> anyhow::Result<BoardTrust> {
		// Disabled boards also refuse the boards cosigned before.
		if self.board_policy().max_amount == Some(Amount::ZERO) {
			return badarg!("boards are disabled");
		}

		let params = params.check().badarg("invalid board")?;
		let utxo = params.utxo();
		if signed_funding_tx.input.iter().any(|i| i.witness.is_empty() && i.script_sig.is_empty()) {
			return badarg!("funding tx is not signed");
		}

		CosignAttestation::verify(&cosign_attestation, utxo, self.server_pubkey)?;
		params.build_server_vtxos(exit_sig, blinded_mailbox_id, &register_attestation)
			.badarg("invalid board registration")?;

		// A retry of a registered board needs no bitcoind lookups.
		if let Some(trust) = self.db.read(async |t| board::get_board_trust(t, utxo).await).await? {
			return Ok(trust);
		}

		let mut tx_info = bcd::custom_get_raw_transaction_info(&self.bitcoind, utxo.txid, None).await
			.with_context(|| format!("failed to fetch funding tx {}", utxo.txid))?;
		if tx_info.is_none() {
			self.check_board_blocklist(&signed_funding_tx, utxo).await?;
			// A failed submit is not an error: the lookup below decides.
			if let Err(e) = bcd::broadcast_tx(&self.bitcoind, &signed_funding_tx).await {
				info!("Failed to submit board funding tx {}: {}", utxo.txid, e);
			}
			tx_info = bcd::custom_get_raw_transaction_info(&self.bitcoind, utxo.txid, None).await
				.with_context(|| format!("failed to fetch funding tx {}", utxo.txid))?;
		}
		let tx_info = tx_info.badarg("board funding tx not found")?;

		// Short of confirmations is retryable: the client tries again later.
		let confirmations = usize::try_from(tx_info.confirmations.unwrap_or(0))
			.context("board funding tx confirmations overflow")?;
		if confirmations < self.config.board_register_confirmations {
			bail!("board funding tx has {confirmations} confirmations, the server needs {}",
				self.config.board_register_confirmations,
			);
		}

		// bitcoind leaves an output that a mempool tx spends out of gettxout
		// when the mempool is included.
		let is_spent = self.bitcoind.try_get_tx_out(utxo, true).await
			.context("failed to check board utxo spend status")?
			.is_none();
		if is_spent {
			return badarg!("board funding output is already spent");
		}

		let funding_tx = bitcoin::consensus::deserialize::<Transaction>(&tx_info.hex)
			.context("failed to deserialize funding transaction")?;
		self.check_board_blocklist(&funding_tx, utxo).await?;

		let unblinded_mailbox_id = self.unblind_mailbox_id(blinded_mailbox_id, params.user_pubkey())
			.badarg("invalid blinded mailbox id")?;
		let registration = BoardRegistration {
			params: &params,
			exit_sig,
			cosign_attestation,
			blinded_mailbox_id,
			unblinded_mailbox_id,
			register_attestation,
			trust_confirmations: self.config.board_trust_confirmations,
		};
		let inserted = self.db.write(async |t| board::insert_board(t, &registration).await).await?;
		if inserted {
			info!("Registered board for utxo {}", utxo);
		}

		let funding_height = match tx_info.blockhash {
			Some(hash) => {
				let header: GetBlockHeaderResult = self.bitcoind.call_raw(
					"getblockheader", &[bcd::json_arg(hash)?, true.into()],
				).await?;
				Some(BlockHeight::new(u32::try_from(header.height).context("funding height overflow")?))
			},
			None => None,
		};
		let trust_confirmations = u32::try_from(self.config.board_trust_confirmations)
			.context("board_trust_confirmations overflow")?;
		Ok(BoardTrust::pending(funding_height, trust_confirmations))
	}

	/// The funding tx of a board must spend real onchain outputs.
	async fn check_board_funding_inputs(&self, funding_tx: &Transaction) -> anyhow::Result<()> {
		if funding_tx.input.len() > MAX_NB_BOARD_FUNDING_INPUTS {
			return badarg!("invalid funding tx: too many inputs (max is {})",
				MAX_NB_BOARD_FUNDING_INPUTS,
			);
		}

		let input_txids = funding_tx.input.iter()
			.map(|i| i.previous_output.txid)
			.collect::<BTreeSet<_>>();
		for txid in input_txids {
			if !bcd::tx_is_known(&self.bitcoind, txid).await? {
				return badarg!("invalid funding tx: unknown input tx {}", txid);
			}
		}
		Ok(())
	}

	async fn check_board_blocklist(
		&self,
		funding_tx: &Transaction,
		utxo: OutPoint,
	) -> anyhow::Result<()> {
		let Some(ref list) = self.bitcoin_address_blocklist else {
			return Ok(());
		};
		let res = list.check_tx(funding_tx).await;
		if !res.is_ok() {
			if let Some(addr) = res.violating_address() {
				let amount = usize::try_from(utxo.vout).ok()
					.and_then(|i| funding_tx.output.get(i))
					.map(|o| o.value)
					.unwrap_or_default();
				slog!(BoardAttemptBlockedAddress, vtxo: None, amount: amount,
					address: addr.as_unchecked().clone(),
				);
			}
			res.into_user_result().context("address blocklist check failed")?;
		}
		Ok(())
	}
}

#[cfg(test)]
mod test {
	use std::str::FromStr;

	use super::*;

	#[test]
	fn cosign_attestation_message_is_stable() {
		let outpoint = OutPoint::from_str(
			"8c4b87af4ce8456bbd682859959ba64b95d5425d761a367f4f20b8ffccb1bde0:1",
		).unwrap();

		assert_eq!(
			CosignAttestation::message(outpoint).to_string(),
			"45f5382f3578a5b347da3ddc07fef85a9519ef24720234ce7e9b823ce1fd17d2",
		);
	}

	#[test]
	fn cosign_attestation_verifies_for_its_outpoint() {
		let server_key = Keypair::from_str("1fb316e653eec61de11c6b794636d230379509389215df1ceb520b65313e5426").unwrap();
		let outpoint = OutPoint::from_str(
			"8c4b87af4ce8456bbd682859959ba64b95d5425d761a367f4f20b8ffccb1bde0:1",
		).unwrap();

		let bytes = CosignAttestation::new(outpoint, &server_key).serialize();

		CosignAttestation::verify(&bytes, outpoint, server_key.public_key()).unwrap();
	}

	#[test]
	fn cosign_attestation_refuses_another_outpoint() {
		let server_key = Keypair::from_str("1fb316e653eec61de11c6b794636d230379509389215df1ceb520b65313e5426").unwrap();
		let outpoint = OutPoint::from_str(
			"8c4b87af4ce8456bbd682859959ba64b95d5425d761a367f4f20b8ffccb1bde0:1",
		).unwrap();
		let other_outpoint = OutPoint::from_str(
			"8c4b87af4ce8456bbd682859959ba64b95d5425d761a367f4f20b8ffccb1bde0:2",
		).unwrap();

		let bytes = CosignAttestation::new(outpoint, &server_key).serialize();

		assert!(CosignAttestation::verify(&bytes, other_outpoint, server_key.public_key()).is_err());
	}

	#[test]
	fn cosign_attestation_refuses_a_signature_by_another_key() {
		let server_key = Keypair::from_str("1fb316e653eec61de11c6b794636d230379509389215df1ceb520b65313e5426").unwrap();
		let attacker_key = Keypair::from_str("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb").unwrap();
		let outpoint = OutPoint::from_str(
			"8c4b87af4ce8456bbd682859959ba64b95d5425d761a367f4f20b8ffccb1bde0:1",
		).unwrap();

		let bytes = CosignAttestation::new(outpoint, &attacker_key).serialize();

		assert!(CosignAttestation::verify(&bytes, outpoint, server_key.public_key()).is_err());
	}

	#[test]
	fn cosign_attestation_refuses_more_than_the_max_size() {
		let server_key = Keypair::from_str("1fb316e653eec61de11c6b794636d230379509389215df1ceb520b65313e5426").unwrap();
		let outpoint = OutPoint::from_str(
			"8c4b87af4ce8456bbd682859959ba64b95d5425d761a367f4f20b8ffccb1bde0:1",
		).unwrap();

		let mut bytes = CosignAttestation::new(outpoint, &server_key).serialize();
		bytes.resize(MAX_BOARD_COSIGN_ATTESTATION_SIZE + 1, 0);

		assert!(CosignAttestation::verify(&bytes, outpoint, server_key.public_key()).is_err());
	}
}
