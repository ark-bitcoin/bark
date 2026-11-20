//! A board through the board service takes three gRPC calls:
//!
//! - `start_cosign_session`: the server makes an ephemeral server key and a nonce.
//! - `cosign_board`: the client sends the board and the unsigned funding tx with
//!   its partial signature. The server returns the exit signature and attests
//!   to the funding outpoint.
//! - `register_board`: once the funding tx is out, the client registers the
//!   board and names the mailbox for its notification.

use std::collections::HashMap;

use bitcoin::{Address, Amount, Network, Transaction};
use bitcoin::secp256k1::{Keypair, rand::thread_rng};
use bitcoincore_rpc::RpcApi;
use server::database::Db;
use server::database::board;
use server_rpc::{protos, TryFromBytes};

use ark::SECP;
use ark::board::{
	funding_script_pubkey, BoardRegisterAttestation, UncheckedBoardParams,
};
use ark::fees::{BoardFees, PpmFeeRate};
use ark::mailbox::{BlindedMailboxIdentifier, MailboxIdentifier};
use ark::musig;

use bitcoin_ext::BlockHeight;

use ark_testing::{sat, TestContext};

#[tokio::test]
async fn board_service_cosigns_once_and_registers() {
	let ctx = TestContext::new("server/board_service_cosigns_once_and_registers").await;
	// Share the bitcoind, so txs reach the server without waiting for relay.
	let srv = ctx.captaind("server").bitcoind(ctx.bitcoind_arc()).no_vtxo_pool().cfg(|cfg| {
		cfg.min_board_amount = Amount::ZERO;
		cfg.fees.board = BoardFees {
			min_fee: Amount::ZERO,
			base_fee: sat(1_000),
			ppm: PpmFeeRate(0),
		};
		cfg.max_board_cosign_sessions = 3;
	}).create().await;
	let info = srv.ark_info().await;
	let mut rpc = srv.get_board_public_rpc().await;
	let client = ctx.bitcoind().sync_client();

	let tip = async || BlockHeight::new(u32::try_from(ctx.bitcoind().get_block_count().await).unwrap());
	// The unchecked params of a board of 100_000 sat, with a funding tx that the
	// wallet of bitcoind funds but doesn't sign.
	let new_board = |user: &Keypair, ephemeral_server_pubkey, expiry| {
		let script = funding_script_pubkey(
			user.public_key(), info.server_pubkey, ephemeral_server_pubkey, expiry,
		);
		let address = Address::from_script(&script, Network::Regtest).unwrap();
		let outputs = HashMap::from([(address.to_string(), sat(101_000))]);
		let raw_tx = client.create_raw_transaction_hex(&[], &outputs, None, None).unwrap();
		let funded = client.fund_raw_transaction(&*raw_tx, None, None).unwrap();
		let unsigned_funding_tx: Transaction = bitcoin::consensus::deserialize(&funded.hex).unwrap();
		let funding_vout = unsigned_funding_tx.output.iter()
			.position(|o| o.script_pubkey == script).unwrap();
		UncheckedBoardParams {
			user_pubkey: user.public_key(),
			server_pubkey: info.server_pubkey,
			ephemeral_server_pubkey,
			expiry_height: expiry,
			exit_delta: info.vtxo_exit_delta,
			vtxo_amount: sat(100_000),
			unsigned_funding_tx,
			funding_vout: u32::try_from(funding_vout).unwrap(),
		}
	};
	let prepare = async |rpc: &mut server_rpc::board::BoardServiceClient<_>| {
		let resp = rpc.start_cosign_session(protos::Empty {}).await.unwrap().into_inner();
		let ephemeral_server_pubkey = bitcoin::secp256k1::PublicKey::from_bytes(&resp.ephemeral_server_pubkey)
			.unwrap();
		let pub_nonce = musig::PublicNonce::from_bytes(&resp.ephemeral_server_pub_nonce).unwrap();
		(ephemeral_server_pubkey, pub_nonce)
	};
	let cosign_request = |unchecked: &UncheckedBoardParams, user: &Keypair, server_nonce| {
		let params = unchecked.clone().check().unwrap();
		let (user_pub_nonce, user_partial_sig) = params.user_sign(user, &server_nonce).unwrap();
		protos::board_server::CosignBoardRequest {
			board: Some(unchecked.into()),
			unsigned_funding_tx: bitcoin::consensus::serialize(&unchecked.unsigned_funding_tx),
			user_pub_nonce: user_pub_nonce.serialize().to_vec(),
			user_partial_sig: user_partial_sig.serialize().to_vec(),
		}
	};

	// Cosign a board: the exit signature builds a valid vtxo
	let user = Keypair::new(&SECP, &mut thread_rng());
	let expiry = tip().await + info.vtxo_lifetime;
	let (ephemeral_server_pubkey, server_nonce) = prepare(&mut rpc).await;
	let unchecked = new_board(&user, ephemeral_server_pubkey, expiry);
	let params = unchecked.clone().check().unwrap();
	let request = cosign_request(&unchecked, &user, server_nonce);
	let resp = rpc.cosign_board(request.clone()).await.unwrap().into_inner();
	let exit_sig = bitcoin::secp256k1::schnorr::Signature::from_bytes(&resp.exit_sig).unwrap();
	let vtxo = params.build_vtxo(exit_sig).unwrap();
	vtxo.validate(params.unsigned_funding_tx()).unwrap();

	// The session is used up: the same request is refused
	let err = rpc.cosign_board(request).await.unwrap_err();
	assert_eq!(err.code(), tonic::Code::InvalidArgument, "{err}");
	assert!(err.message().contains("no board cosign session"), "{err}");

	// Registering before the funding tx is out is refused
	let signed_funding_tx = client.sign_raw_transaction_with_wallet(params.unsigned_funding_tx(), None, None)
		.unwrap().transaction().unwrap();
	let mailbox_id = MailboxIdentifier::from_pubkey(Keypair::new(&SECP, &mut thread_rng()).public_key());
	let blinded_mailbox_id = BlindedMailboxIdentifier::new(mailbox_id, info.mailbox_pubkey, &user).unwrap();
	let register_request = protos::board_server::RegisterBoardRequest {
		board: Some((&unchecked).into()),
		signed_funding_tx: bitcoin::consensus::serialize(&signed_funding_tx),
		exit_sig: exit_sig.serialize().to_vec(),
		cosign_attestation: resp.cosign_attestation.clone(),
		blinded_mailbox_id: <[u8; 33]>::from(blinded_mailbox_id).to_vec(),
		register_attestation: BoardRegisterAttestation::new(params.utxo(), blinded_mailbox_id, &user)
			.signature().serialize().to_vec(),
	};
	let err = rpc.register_board(register_request.clone()).await.unwrap_err();
	assert!(err.message().contains("funding tx not found"), "{err}");

	// Broadcast the funding tx
	assert_eq!(signed_funding_tx.compute_txid(), params.utxo().txid);
	client.send_raw_transaction(&signed_funding_tx).unwrap();
	srv.bitcoind().await_transaction(params.utxo().txid).await;

	// A register attestation for another mailbox is refused
	let other_mailbox_id = BlindedMailboxIdentifier::new(
		MailboxIdentifier::from_pubkey(Keypair::new(&SECP, &mut thread_rng()).public_key()),
		info.mailbox_pubkey, &user,
	).unwrap();
	let err = rpc.register_board(protos::board_server::RegisterBoardRequest {
		blinded_mailbox_id: <[u8; 33]>::from(other_mailbox_id).to_vec(),
		..register_request.clone()
	}).await.unwrap_err();
	assert_eq!(err.code(), tonic::Code::InvalidArgument, "{err}");

	// Register from the mempool, and once more as a retry
	rpc.register_board(register_request.clone()).await.unwrap();
	rpc.register_board(register_request).await.unwrap();

	// The server stores the board
	let db = Db::connect(&srv.config().postgres).await.unwrap();
	assert!(db.read(async |t| board::board_exists(t, params.utxo()).await).await.unwrap());

	// A signed funding tx is refused
	let user = Keypair::new(&SECP, &mut thread_rng());
	let (ephemeral_server_pubkey, server_nonce) = prepare(&mut rpc).await;
	let unchecked = new_board(&user, ephemeral_server_pubkey, expiry);
	let mut request = cosign_request(&unchecked, &user, server_nonce);
	let signed = client.sign_raw_transaction_with_wallet(&unchecked.unsigned_funding_tx, None, None)
		.unwrap().transaction().unwrap();
	request.unsigned_funding_tx = bitcoin::consensus::serialize(&signed);
	let err = rpc.cosign_board(request).await.unwrap_err();
	assert_eq!(err.code(), tonic::Code::InvalidArgument, "{err}");
	assert!(err.message().contains("signed"), "{err}");

	// A full server refuses new sessions
	for _ in 0..3 {
		prepare(&mut rpc).await;
	}
	let err = rpc.start_cosign_session(protos::Empty {}).await.unwrap_err();
	assert_eq!(err.code(), tonic::Code::Unavailable, "{err}");
}
