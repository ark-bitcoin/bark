//! A board through the board service takes three gRPC calls:
//!
//! - `start_cosign_session`: the server makes an ephemeral server key and a nonce.
//! - `cosign_board`: the client sends the board and the unsigned funding tx with
//!   its partial signature. The server returns the exit signature and attests
//!   to the funding outpoint.
//! - `register_board`: once the funding tx is in the mempool, the client
//!   registers the board and names the mailbox for its notification.
//!
//! watchmand creates the vtxo once the funding tx has the server's trust depth.

use std::collections::HashMap;
use std::str::FromStr;

use bitcoin::{absolute, transaction, Address, Amount, Network, OutPoint, ScriptBuf, Sequence};
use bitcoin::{Transaction, TxIn, TxOut, Txid, Witness};
use bitcoin::secp256k1::{schnorr, Keypair, PublicKey, rand::thread_rng};
use bitcoincore_rpc::RpcApi;
use bitcoincore_rpc::json::CreateRawTransactionInput;
use server_log::BoardAttemptBlockedAddress;
use server_rpc::{protos, TryFromBytes};

use ark::{ProtocolEncoding, Vtxo, SECP};
use ark::vtxo::Full;
use ark::board::{
	funding_script_pubkey, BoardRegisterAttestation, UncheckedBoardParams,
};
use ark::fees::{BoardFees, PpmFeeRate};
use ark::mailbox::{BlindedMailboxIdentifier, MailboxAuthorization, MailboxIdentifier};
use ark::musig;

use bitcoin_ext::{BlockDelta, BlockHeight};

use ark_testing::{sat, TestContext};

#[tokio::test]
async fn board_service_validates_requests_and_creates_vtxos() {
	let ctx = TestContext::new("server/board_service_validates_requests_and_creates_vtxos").await;
	let blocklist_path = ctx.datadir.join("blocklist.txt");
	tokio::fs::write(&blocklist_path, "").await.unwrap();
	// Share the bitcoind, so txs reach the server without waiting for relay.
	let cfg_blocklist_path = blocklist_path.clone();
	let srv = ctx.captaind("server").bitcoind(ctx.bitcoind_arc()).no_vtxo_pool().watchmand().cfg(move |cfg| {
		cfg.bitcoin_address_blocklist = Some(cfg_blocklist_path);
		cfg.min_board_amount = Amount::ZERO;
		cfg.max_board_amount = Some(sat(500_000));
		// A flat 1_000 sat, so a funding output of 101_000 sat makes a vtxo of 100_000 sat.
		cfg.fees.board = BoardFees {
			min_fee: Amount::ZERO,
			base_fee: sat(1_000),
			ppm: PpmFeeRate(0),
		};
		cfg.max_board_cosign_sessions = 3;
	}).create().await;
	let info = srv.ark_info().await;
	let mut rpc = srv.get_board_public_rpc().await;
	let mut ark_rpc = srv.get_public_rpc().await;
	let client = ctx.bitcoind().sync_client();
	let trust = u32::try_from(srv.config().board_trust_confirmations).unwrap();

	let tip = async || BlockHeight::new(u32::try_from(ctx.bitcoind().get_block_count().await).unwrap());
	// Mines `n` blocks and waits until watchmand has seen them.
	let generate = async |n: u32| {
		ctx.bitcoind().generate(n).await;
		srv.watchmand().wait_for_sync_height(tip().await).await;
	};
	// Adds the address of `script` to the blocklist.
	let block = async |script: &ScriptBuf| {
		let address = Address::from_script(script, Network::Regtest).unwrap();
		let mut blocklist = tokio::fs::read_to_string(&blocklist_path).await.unwrap();
		blocklist.push_str(&format!("{address}\n"));
		tokio::fs::write(&blocklist_path, blocklist).await.unwrap();
		srv.get_blocklist_rpc().await.reload_blocklist(protos::Empty {}).await.unwrap();
		address
	};
	// Starts a board cosign session. Returns the ephemeral server pubkey and the server nonce.
	let prepare = async || {
		let resp = srv.get_board_public_rpc().await.start_cosign_session(protos::Empty {}).await?.into_inner();
		let ephemeral_server_pubkey = PublicKey::from_bytes(&resp.ephemeral_server_pubkey).unwrap();
		let pub_nonce = musig::PublicNonce::from_bytes(&resp.ephemeral_server_pub_nonce).unwrap();
		Ok::<_, tonic::Status>((ephemeral_server_pubkey, pub_nonce))
	};
	// An unsigned funding tx that pays `value` to `script`, funded by the wallet of bitcoind.
	let fund = |script: &ScriptBuf, value: Amount| {
		let address = Address::from_script(script, Network::Regtest).unwrap();
		let outputs = HashMap::from([(address.to_string(), value)]);
		let raw_tx = client.create_raw_transaction_hex(&[], &outputs, None, None).unwrap();
		let funded = client.fund_raw_transaction(&*raw_tx, None, None).unwrap();
		bitcoin::consensus::deserialize::<Transaction>(&funded.hex).unwrap()
	};
	// An unsigned funding tx that pays 101_000 sat to `script` from a new utxo
	// of `source`. The rest of the utxo goes to fees.
	//
	// `source` may be blocked later, so the wallet never spends the utxo
	// elsewhere.
	let fund_from = async |source: &Address, script: &ScriptBuf| {
		let source_txid = ctx.bitcoind().fund_addr(source, sat(110_000)).await;
		let source_tx = ctx.bitcoind().await_transaction(source_txid).await;
		let source_vout = source_tx.output.iter()
			.position(|o| o.script_pubkey == source.script_pubkey()).unwrap();
		let input = CreateRawTransactionInput {
			txid: source_txid,
			vout: u32::try_from(source_vout).unwrap(),
			sequence: None,
		};
		client.lock_unspent(&[OutPoint::new(input.txid, input.vout)]).unwrap();
		let address = Address::from_script(script, Network::Regtest).unwrap();
		let outputs = HashMap::from([(address.to_string(), sat(101_000))]);
		client.create_raw_transaction(&[input], &outputs, None, None).unwrap()
	};
	// The board params of a vtxo of `vtxo_amount` on the output of
	// `unsigned_funding_tx` that pays to the funding script.
	let board_params = |
		user: &Keypair,
		ephemeral_server_pubkey: PublicKey,
		expiry: BlockHeight,
		vtxo_amount: Amount,
		unsigned_funding_tx: Transaction,
	| {
		let script = funding_script_pubkey(user.public_key(), info.server_pubkey, ephemeral_server_pubkey, expiry);
		let funding_vout = unsigned_funding_tx.output.iter()
			.position(|o| o.script_pubkey == script).unwrap();
		UncheckedBoardParams {
			user_pubkey: user.public_key(),
			server_pubkey: info.server_pubkey,
			ephemeral_server_pubkey,
			expiry_height: expiry,
			exit_delta: info.vtxo_exit_delta,
			vtxo_amount,
			unsigned_funding_tx,
			funding_vout: u32::try_from(funding_vout).unwrap(),
		}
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
	// Prepares a session and asks a cosign of a vtxo of `vtxo_amount` on a
	// funding output of `funding_value`.
	let try_cosign = async |
		user: &Keypair,
		expiry: BlockHeight,
		exit_delta: BlockDelta,
		vtxo_amount: Amount,
		funding_value: Amount,
	| {
		let (ephemeral_server_pubkey, server_nonce) = prepare().await.unwrap();
		let script = funding_script_pubkey(user.public_key(), info.server_pubkey, ephemeral_server_pubkey, expiry);
		let unchecked = UncheckedBoardParams {
			exit_delta,
			..board_params(user, ephemeral_server_pubkey, expiry, vtxo_amount, fund(&script, funding_value))
		};
		let request = cosign_request(&unchecked, user, server_nonce);
		let resp = srv.get_board_public_rpc().await.cosign_board(request).await?.into_inner();
		Ok::<_, tonic::Status>((unchecked, resp))
	};
	// Cosigns a board of 100_000 sat that expires after the vtxo lifetime.
	let cosign = async |user: &Keypair| {
		let expiry = tip().await + info.vtxo_lifetime;
		try_cosign(user, expiry, info.vtxo_exit_delta, sat(100_000), sat(101_000)).await.unwrap()
	};
	// Signs the funding tx with the wallet of bitcoind and broadcasts it.
	let send_funding_tx = async |unchecked: &UncheckedBoardParams| {
		let signed = client.sign_raw_transaction_with_wallet(&unchecked.unsigned_funding_tx, None, None)
			.unwrap().transaction().unwrap();
		let txid = client.send_raw_transaction(&signed).unwrap();
		ctx.bitcoind().await_transaction(txid).await;
		txid
	};
	// The register request of a board, with its notification sent to `mailbox_id`.
	let register_request = |
		unchecked: &UncheckedBoardParams,
		user: &Keypair,
		resp: &protos::board_server::CosignBoardResponse,
		mailbox_id: MailboxIdentifier,
	| {
		let utxo = unchecked.clone().check().unwrap().utxo();
		// The wallet can't sign a funding tx whose inputs are spent, so take a sent one from the node.
		let signed = client.get_raw_transaction(&utxo.txid, None).unwrap_or_else(|_| {
			client.sign_raw_transaction_with_wallet(&unchecked.unsigned_funding_tx, None, None)
				.unwrap().transaction().unwrap()
		});
		let blinded_mailbox_id = BlindedMailboxIdentifier::new(mailbox_id, info.mailbox_pubkey, user).unwrap();
		protos::board_server::RegisterBoardRequest {
			board: Some(unchecked.into()),
			signed_funding_tx: bitcoin::consensus::serialize(&signed),
			exit_sig: resp.exit_sig.clone(),
			cosign_attestation: resp.cosign_attestation.clone(),
			blinded_mailbox_id: <[u8; 33]>::from(blinded_mailbox_id).to_vec(),
			register_attestation: BoardRegisterAttestation::new(utxo, blinded_mailbox_id, user)
				.signature().serialize().to_vec(),
		}
	};
	// The vtxo that a cosigned board creates.
	let board_vtxo = |unchecked: &UncheckedBoardParams, resp: &protos::board_server::CosignBoardResponse| {
		let exit_sig = schnorr::Signature::from_bytes(&resp.exit_sig).unwrap();
		unchecked.clone().check().unwrap().build_vtxo(exit_sig).unwrap()
	};
	let vtxo_request = |vtxo: &Vtxo<Full>| protos::GetVtxoRequest { vtxo_id: vtxo.id().to_bytes().to_vec() };
	let mailbox_id = MailboxIdentifier::from_pubkey(Keypair::new(&SECP, &mut thread_rng()).public_key());

	// Board a utxo and register it
	Box::pin(async {
		let user = Keypair::new(&SECP, &mut thread_rng());
		let expiry = tip().await + info.vtxo_lifetime;
		let delta = info.vtxo_exit_delta;

		// Over max_board_amount
		let err = try_cosign(&user, expiry, delta, sat(500_001), sat(501_001)).await.unwrap_err();
		assert_eq!(err.code(), tonic::Code::InvalidArgument, "{err}");
		assert!(err.message().contains("above the maximum"), "{err}");

		// Pays 500 sat of fee, the server needs 1_000 sat
		let err = try_cosign(&user, expiry, delta, sat(100_000), sat(100_500)).await.unwrap_err();
		assert_eq!(err.code(), tonic::Code::InvalidArgument, "{err}");
		assert!(err.message().contains("below the required fee"), "{err}");

		// Expires twice the vtxo lifetime after the tip
		let err = try_cosign(&user, expiry + info.vtxo_lifetime, delta, sat(100_000), sat(101_000)).await.unwrap_err();
		assert_eq!(err.code(), tonic::Code::InvalidArgument, "{err}");
		assert!(err.message().contains("lifetime"), "{err}");

		// Uses another exit delta than the server
		let err = try_cosign(&user, expiry, delta + BlockDelta::from(1u16), sat(100_000), sat(101_000)).await.unwrap_err();
		assert_eq!(err.code(), tonic::Code::InvalidArgument, "{err}");
		assert!(err.message().contains("exit delta"), "{err}");

		// Sends a signed funding tx
		let (ephemeral_server_pubkey, server_nonce) = prepare().await.unwrap();
		let script = funding_script_pubkey(user.public_key(), info.server_pubkey, ephemeral_server_pubkey, expiry);
		let unchecked = board_params(&user, ephemeral_server_pubkey, expiry, sat(100_000), fund(&script, sat(101_000)));
		let mut request = cosign_request(&unchecked, &user, server_nonce);
		let signed = client.sign_raw_transaction_with_wallet(&unchecked.unsigned_funding_tx, None, None)
			.unwrap().transaction().unwrap();
		request.unsigned_funding_tx = bitcoin::consensus::serialize(&signed);
		let err = rpc.cosign_board(request).await.unwrap_err();
		assert_eq!(err.code(), tonic::Code::InvalidArgument, "{err}");
		assert!(err.message().contains("signed"), "{err}");

		// The server cosigns a valid board once
		let (ephemeral_server_pubkey, server_nonce) = prepare().await.unwrap();
		let script = funding_script_pubkey(user.public_key(), info.server_pubkey, ephemeral_server_pubkey, expiry);
		let unchecked = board_params(&user, ephemeral_server_pubkey, expiry, sat(100_000), fund(&script, sat(101_000)));
		let params = unchecked.clone().check().unwrap();
		let request = cosign_request(&unchecked, &user, server_nonce);
		let resp = rpc.cosign_board(request.clone()).await.unwrap().into_inner();
		let vtxo = board_vtxo(&unchecked, &resp);
		vtxo.validate(params.unsigned_funding_tx()).unwrap();
		let err = rpc.cosign_board(request).await.unwrap_err();
		assert_eq!(err.code(), tonic::Code::InvalidArgument, "{err}");
		assert!(err.message().contains("no board cosign session"), "{err}");

		let mailbox_key = Keypair::new(&SECP, &mut thread_rng());
		let mailbox_id = MailboxIdentifier::from_pubkey(mailbox_key.public_key());
		let register = register_request(&unchecked, &user, &resp, mailbox_id);
		send_funding_tx(&unchecked).await;

		// A register attestation for another mailbox is refused
		let other = register_request(&unchecked, &user, &resp, MailboxIdentifier::from_pubkey(
			Keypair::new(&SECP, &mut thread_rng()).public_key(),
		));
		let err = rpc.register_board(protos::board_server::RegisterBoardRequest {
			blinded_mailbox_id: other.blinded_mailbox_id,
			..register.clone()
		}).await.unwrap_err();
		assert_eq!(err.code(), tonic::Code::InvalidArgument, "{err}");

		// A cosign attestation that the server didn't sign is refused
		let err = rpc.register_board(protos::board_server::RegisterBoardRequest {
			cosign_attestation: register.register_attestation.clone(),
			..register.clone()
		}).await.unwrap_err();
		assert_eq!(err.code(), tonic::Code::InvalidArgument, "{err}");
		assert!(err.message().contains("invalid cosign attestation"), "{err}");

		// An unsigned funding tx is refused
		let err = rpc.register_board(protos::board_server::RegisterBoardRequest {
			signed_funding_tx: bitcoin::consensus::serialize(&unchecked.unsigned_funding_tx),
			..register.clone()
		}).await.unwrap_err();
		assert_eq!(err.code(), tonic::Code::InvalidArgument, "{err}");
		assert!(err.message().contains("funding tx is not signed"), "{err}");

		// The board registers while its funding tx is in the mempool. A client
		// that lost the first response registers again.
		let first = rpc.register_board(register.clone()).await.unwrap().into_inner();
		assert!(!first.trusted);
		assert_eq!(first.expected_trust_height, None);
		rpc.register_board(register.clone()).await.unwrap();

		// One block short of the trust depth, the board has no vtxo yet
		generate(trust - 1).await;
		ark_rpc.get_vtxo(vtxo_request(&vtxo)).await.unwrap_err();

		// At the trust depth, watchmand creates the vtxo, and captaind pushes the
		// announcement to the mailbox's subscribers
		let mut subscription = srv.get_mailbox_public_rpc().await.subscribe_mailbox(
			protos::mailbox_server::MailboxRequest {
				mailbox_id: mailbox_id.serialize(),
				authorization: Some(MailboxAuthorization::new(
					&mailbox_key, jiff::Timestamp::now() + std::time::Duration::from_secs(300),
				).serialize().to_vec()),
				checkpoint: 0,
			},
		).await.unwrap().into_inner();
		generate(1).await;
		let stored = ark_rpc.get_vtxo(vtxo_request(&vtxo)).await.unwrap().into_inner().vtxo;
		assert_eq!(Vtxo::<Full>::deserialize(&stored).unwrap().id(), vtxo.id());
		let message = tokio::time::timeout(std::time::Duration::from_secs(10), subscription.message())
			.await.expect("no mailbox message pushed").unwrap().unwrap();
		let Some(protos::mailbox_server::mailbox_message::Message::BoardVtxoCreated(created)) = message.message else {
			panic!("expected a board vtxo created message, got {:?}", message.message);
		};
		assert_eq!(created.vtxo_id, vtxo.id().to_bytes().to_vec());

		// Registering a trusted board says so
		assert!(rpc.register_board(register).await.unwrap().into_inner().trusted);
	}).await;

	// Register a board whose funding tx isn't on the network: the server submits it
	Box::pin(async {
		let user = Keypair::new(&SECP, &mut thread_rng());
		let (unchecked, resp) = cosign(&user).await;
		rpc.register_board(register_request(&unchecked, &user, &resp, mailbox_id)).await.unwrap();
		let txid = unchecked.unsigned_funding_tx.compute_txid();
		assert!(client.get_raw_mempool().unwrap().contains(&txid));
	}).await;

	// Register a board after its funding tx confirmed
	Box::pin(async {
		let user = Keypair::new(&SECP, &mut thread_rng());
		let (unchecked, resp) = cosign(&user).await;
		send_funding_tx(&unchecked).await;
		generate(1).await;

		// The server expects to trust it once the funding tx has the trust depth
		let funding_height = u32::from(tip().await);
		let registered = rpc.register_board(register_request(&unchecked, &user, &resp, mailbox_id))
			.await.unwrap().into_inner();
		assert!(!registered.trusted);
		assert_eq!(registered.expected_trust_height, Some(funding_height + trust - 1));
		generate(trust - 1).await;
		ark_rpc.get_vtxo(vtxo_request(&board_vtxo(&unchecked, &resp))).await.unwrap();
	}).await;

	// The server only cosigns a funding tx whose inputs spend txs that bitcoind knows
	Box::pin(async {
		let user = Keypair::new(&SECP, &mut thread_rng());
		let expiry = tip().await + info.vtxo_lifetime;
		// Asks a cosign of a board on a funding tx that spends `inputs`. The
		// server never broadcasts the funding tx, so it needn't be signed.
		let cosign_spending = async |inputs: &[OutPoint]| {
			let (ephemeral_server_pubkey, server_nonce) = prepare().await.unwrap();
			let script = funding_script_pubkey(user.public_key(), info.server_pubkey, ephemeral_server_pubkey, expiry);
			let funding_tx = Transaction {
				version: transaction::Version::TWO,
				lock_time: absolute::LockTime::ZERO,
				input: inputs.iter().map(|p| TxIn {
					previous_output: *p,
					script_sig: ScriptBuf::new(),
					sequence: Sequence::ZERO,
					witness: Witness::new(),
				}).collect(),
				output: vec![TxOut { value: sat(101_000), script_pubkey: script }],
			};
			let unchecked = board_params(&user, ephemeral_server_pubkey, expiry, sat(100_000), funding_tx);
			srv.get_board_public_rpc().await.cosign_board(cosign_request(&unchecked, &user, server_nonce)).await
		};

		// Spends a tx that bitcoind has never seen
		let unknown = Txid::from_str("0000000000000000000000000000000000000000000000000000000000000001").unwrap();
		let err = cosign_spending(&[OutPoint::new(unknown, 0)]).await.unwrap_err();
		assert_eq!(err.code(), tonic::Code::InvalidArgument, "{err}");
		assert!(err.message().contains(&format!("unknown input tx {unknown}")), "{err}");

		// Spends a tx that is still in the mempool, which the server accepts
		let address = ctx.bitcoind().get_new_address();
		let input_txid = ctx.bitcoind().fund_addr(&address, sat(200_000)).await;
		let input_tx = ctx.bitcoind().await_transaction(input_txid).await;
		let input_vout = input_tx.output.iter()
			.position(|o| o.script_pubkey == address.script_pubkey()).unwrap();
		cosign_spending(&[OutPoint::new(input_txid, u32::try_from(input_vout).unwrap())]).await.unwrap();
	}).await;

	// Exit a board before the server trusts it
	Box::pin(async {
		let user = Keypair::new(&SECP, &mut thread_rng());
		let (registered, registered_resp) = cosign(&user).await;
		send_funding_tx(&registered).await;
		let (unregistered, unregistered_resp) = cosign(&user).await;
		send_funding_tx(&unregistered).await;
		rpc.register_board(register_request(&registered, &user, &registered_resp, mailbox_id))
			.await.unwrap();
		generate(1).await;

		// The exit txs spend the board utxos
		let registered_vtxo = board_vtxo(&registered, &registered_resp);
		ctx.broadcast_cpfp(&registered_vtxo.transactions().next().unwrap().tx).await;
		let unregistered_vtxo = board_vtxo(&unregistered, &unregistered_resp);
		ctx.broadcast_cpfp(&unregistered_vtxo.transactions().next().unwrap().tx).await;

		// A board whose exit tx is in the mempool doesn't register
		let err = rpc.register_board(register_request(&unregistered, &user, &unregistered_resp, mailbox_id))
			.await.unwrap_err();
		assert_eq!(err.code(), tonic::Code::InvalidArgument, "{err}");
		assert!(err.message().contains("already spent"), "{err}");

		// A registered board whose exit confirmed never gets its vtxo
		generate(trust).await;
		ark_rpc.get_vtxo(vtxo_request(&registered_vtxo)).await.unwrap_err();
	}).await;

	// The funding tx of a board is reorged out before the server trusts it
	Box::pin(async {
		let user = Keypair::new(&SECP, &mut thread_rng());
		let (unchecked, resp) = cosign(&user).await;
		let funding_txid = send_funding_tx(&unchecked).await;
		rpc.register_board(register_request(&unchecked, &user, &resp, mailbox_id)).await.unwrap();
		generate(1).await;
		let vtxo = board_vtxo(&unchecked, &resp);

		// Empty blocks replace the funding block, so the funding tx goes back to
		// the mempool. The daemons are stopped meanwhile: they refuse a bitcoind
		// tip that goes backward.
		srv.watchmand().stop().await.unwrap();
		srv.stop().await.unwrap();
		let funding_block = client.get_best_block_hash().unwrap();
		client.invalidate_block(&funding_block).unwrap();
		for _ in 0..trust {
			ctx.mine(Vec::<&Transaction>::new()).await;
		}
		srv.start().await.unwrap();
		srv.watchmand().start().await.unwrap();
		// A restart reserves new ports, so connect again.
		rpc = srv.get_board_public_rpc().await;
		ark_rpc = srv.get_public_rpc().await;
		srv.watchmand().wait_for_sync_height(tip().await).await;
		assert!(client.get_raw_mempool().unwrap().contains(&funding_txid));
		ark_rpc.get_vtxo(vtxo_request(&vtxo)).await.unwrap_err();

		// Once the funding tx confirms again, the board gets its vtxo at the trust depth
		generate(trust).await;
		ark_rpc.get_vtxo(vtxo_request(&vtxo)).await.unwrap();
	}).await;

	// Board with a funding tx that pays to a blocked address
	Box::pin(async {
		let user = Keypair::new(&SECP, &mut thread_rng());
		let expiry = tip().await + info.vtxo_lifetime;
		let (ephemeral_server_pubkey, server_nonce) = prepare().await.unwrap();
		let script = funding_script_pubkey(user.public_key(), info.server_pubkey, ephemeral_server_pubkey, expiry);
		let unchecked = board_params(&user, ephemeral_server_pubkey, expiry, sat(100_000), fund(&script, sat(101_000)));
		let blocked_addr = block(&script).await;

		let mut blocked = srv.subscribe_log::<BoardAttemptBlockedAddress>();
		let err = rpc.cosign_board(cosign_request(&unchecked, &user, server_nonce)).await.unwrap_err();
		assert_eq!(err.code(), tonic::Code::InvalidArgument, "{err}");
		assert!(err.message().contains("blocked"), "{err}");
		let log = blocked.recv().await.unwrap();
		assert_eq!(log.address.assume_checked(), blocked_addr);
		assert_eq!(log.vtxo, None);
		assert_eq!(log.amount, sat(101_000));
	}).await;

	// Board with a funding tx that spends from a blocked address
	Box::pin(async {
		let source = ctx.bitcoind().get_new_address();
		let user = Keypair::new(&SECP, &mut thread_rng());
		let expiry = tip().await + info.vtxo_lifetime;

		// A board cosigned before its source address is blocked
		let (ephemeral_server_pubkey, server_nonce) = prepare().await.unwrap();
		let script = funding_script_pubkey(user.public_key(), info.server_pubkey, ephemeral_server_pubkey, expiry);
		let unchecked = board_params(&user, ephemeral_server_pubkey, expiry, sat(100_000), fund_from(&source, &script).await);
		let resp = rpc.cosign_board(cosign_request(&unchecked, &user, server_nonce)).await.unwrap().into_inner();
		send_funding_tx(&unchecked).await;

		block(&source.script_pubkey()).await;
		let mut blocked = srv.subscribe_log::<BoardAttemptBlockedAddress>();

		// The board is refused at registration
		let err = rpc.register_board(register_request(&unchecked, &user, &resp, mailbox_id))
			.await.unwrap_err();
		assert_eq!(err.code(), tonic::Code::InvalidArgument, "{err}");
		assert!(err.message().contains("blocked"), "{err}");
		let log = blocked.recv().await.unwrap();
		assert_eq!(log.address.assume_checked(), source);

		// A new board from the blocked address is refused at cosign
		let (ephemeral_server_pubkey, server_nonce) = prepare().await.unwrap();
		let script = funding_script_pubkey(user.public_key(), info.server_pubkey, ephemeral_server_pubkey, expiry);
		let unchecked = board_params(&user, ephemeral_server_pubkey, expiry, sat(100_000), fund_from(&source, &script).await);
		let err = rpc.cosign_board(cosign_request(&unchecked, &user, server_nonce)).await.unwrap_err();
		assert_eq!(err.code(), tonic::Code::InvalidArgument, "{err}");
		assert!(err.message().contains("blocked"), "{err}");
		let log = blocked.recv().await.unwrap();
		assert_eq!(log.address.assume_checked(), source);
		assert_eq!(log.vtxo, None);
		assert_eq!(log.amount, sat(101_000));
	}).await;

	// Register a board cosigned before the server raised its fee
	Box::pin(async {
		let user = Keypair::new(&SECP, &mut thread_rng());
		let (unchecked, resp) = cosign(&user).await;

		srv.stop().await.unwrap();
		srv.config_mut().fees.board.base_fee = sat(2_000);
		srv.start().await.unwrap();
		// A restart reserves new ports, so connect again.
		rpc = srv.get_board_public_rpc().await;
		ark_rpc = srv.get_public_rpc().await;

		// The server signed the old fee, so the board registers and gets its vtxo
		send_funding_tx(&unchecked).await;
		rpc.register_board(register_request(&unchecked, &user, &resp, mailbox_id)).await.unwrap();
		generate(trust).await;
		ark_rpc.get_vtxo(vtxo_request(&board_vtxo(&unchecked, &resp))).await.unwrap();

		// A new board at the old fee is refused
		let expiry = tip().await + info.vtxo_lifetime;
		let err = try_cosign(&user, expiry, info.vtxo_exit_delta, sat(100_000), sat(101_000))
			.await.unwrap_err();
		assert_eq!(err.code(), tonic::Code::InvalidArgument, "{err}");
		assert!(err.message().contains("below the required fee"), "{err}");
	}).await;

	// A max_board_amount of zero disables boards entirely
	Box::pin(async {
		// The fee is 2_000 sat since the restart above.
		let user = Keypair::new(&SECP, &mut thread_rng());
		let expiry = tip().await + info.vtxo_lifetime;
		let (unchecked, resp) = try_cosign(&user, expiry, info.vtxo_exit_delta, sat(100_000), sat(102_000))
			.await.unwrap();

		srv.stop().await.unwrap();
		srv.config_mut().max_board_amount = Some(Amount::ZERO);
		srv.start().await.unwrap();
		rpc = srv.get_board_public_rpc().await;

		// The cosign is refused
		let err = try_cosign(&user, expiry, info.vtxo_exit_delta, sat(100_000), sat(102_000))
			.await.unwrap_err();
		assert_eq!(err.code(), tonic::Code::InvalidArgument, "{err}");
		assert!(err.message().contains("boards are disabled"), "{err}");

		// The registration of the board cosigned before is refused
		send_funding_tx(&unchecked).await;
		let err = rpc.register_board(register_request(&unchecked, &user, &resp, mailbox_id))
			.await.unwrap_err();
		assert_eq!(err.code(), tonic::Code::InvalidArgument, "{err}");
		assert!(err.message().contains("boards are disabled"), "{err}");
	}).await;

	// A full server refuses new sessions
	let max_sessions = srv.config().max_board_cosign_sessions;
	for _ in 0..max_sessions {
		prepare().await.unwrap();
	}
	let err = prepare().await.unwrap_err();
	assert_eq!(err.code(), tonic::Code::Unavailable, "{err}");
}
