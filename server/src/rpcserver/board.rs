use bitcoin::Transaction;
use bitcoin::secp256k1::schnorr;
use server_rpc::{self as rpc, protos, TryFromBytes};

use ark::board::BoardRegisterAttestation;
use ark::mailbox::BlindedMailboxIdentifier;
use ark::musig;

use crate::rpcserver::ToStatusResult;

#[async_trait]
impl rpc::server::BoardService for crate::Server {
	#[tracing::instrument(skip(self, _req))]
	async fn start_cosign_session(
		&self,
		_req: tonic::Request<protos::core::Empty>,
	) -> Result<tonic::Response<protos::board_server::StartCosignSessionResponse>, tonic::Status> {
		let (ephemeral_server_pubkey, pub_nonce) = self.start_board_cosign_session().to_status()?;

		Ok(tonic::Response::new(protos::board_server::StartCosignSessionResponse {
			ephemeral_server_pubkey: ephemeral_server_pubkey.serialize().to_vec(),
			ephemeral_server_pub_nonce: pub_nonce.serialize().to_vec(),
		}))
	}

	#[tracing::instrument(skip(self, req))]
	async fn cosign_board(
		&self,
		req: tonic::Request<protos::board_server::CosignBoardRequest>,
	) -> Result<tonic::Response<protos::board_server::CosignBoardResponse>, tonic::Status> {
		let req = req.into_inner();

		let unsigned_funding_tx = Transaction::from_bytes(&req.unsigned_funding_tx)?;
		let params = req.board.ok_or_else(|| tonic::Status::invalid_argument("missing board"))?
			.into_unchecked(self.server_pubkey, unsigned_funding_tx)?;
		let user_pub_nonce = musig::PublicNonce::from_bytes(&req.user_pub_nonce)?;
		let user_partial_sig = musig::PartialSignature::from_bytes(&req.user_partial_sig)?;

		let cosign = self.cosign_board(params, user_pub_nonce, user_partial_sig).await.to_status()?;

		Ok(tonic::Response::new(protos::board_server::CosignBoardResponse {
			exit_sig: cosign.exit_sig.serialize().to_vec(),
			cosign_attestation: cosign.attestation,
		}))
	}

	/// Idempotent: registering the same board again succeeds.
	#[tracing::instrument(skip(self, req))]
	async fn register_board(
		&self,
		req: tonic::Request<protos::board_server::RegisterBoardRequest>,
	) -> Result<tonic::Response<protos::board_server::RegisterBoardResponse>, tonic::Status> {
		let req = req.into_inner();

		let signed_funding_tx = Transaction::from_bytes(&req.signed_funding_tx)?;
		let params = req.board.ok_or_else(|| tonic::Status::invalid_argument("missing board"))?
			.into_unchecked(self.server_pubkey, without_witnesses(&signed_funding_tx))?;
		let exit_sig = schnorr::Signature::from_bytes(&req.exit_sig)?;
		let blinded_mailbox_id = BlindedMailboxIdentifier::from_bytes(&req.blinded_mailbox_id)?;
		let register_attestation = BoardRegisterAttestation::from_bytes(&req.register_attestation)?;

		let trust = self.register_board(
			params, exit_sig, req.cosign_attestation, blinded_mailbox_id, register_attestation,
			signed_funding_tx,
		).await.to_status()?;

		Ok(tonic::Response::new(protos::board_server::RegisterBoardResponse {
			trusted: trust.trusted,
			expected_trust_height: trust.expected_trust_height.map(u32::from),
		}))
	}
}

/// The funding tx as the user cosigned it, before it signed the inputs.
fn without_witnesses(tx: &Transaction) -> Transaction {
	let mut tx = tx.clone();
	for input in &mut tx.input {
		input.witness.clear();
	}
	tx
}
