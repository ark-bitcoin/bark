mod ban;
mod blocklist;
mod board;
mod board_legacy;
mod block_index;
mod cosigners;
mod forfeit;
mod lightning;
mod mailbox;
mod nursery;
mod offboard;
mod postgres;
mod postgres_migrations;
mod recovery;
mod registration;
mod round_status_privacy;
mod settler;
mod watchman;

use std::iter;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;
use bitcoin::hashes::Hash;
use bitcoin::hex::FromHex;
use bitcoin::{absolute, transaction, Amount, Network, OutPoint, Transaction, Txid};
use bitcoin::secp256k1::{Keypair, PublicKey, rand::thread_rng};
use bitcoin_ext::{BlockDelta, BlockHeight, P2TR_DUST_SAT};
use futures::future::join_all;
use futures::{Stream, StreamExt, TryStreamExt};
use log::{debug, info, trace};
use tokio::sync::{mpsc, Mutex, Semaphore};

use ark::{
	musig, ProtocolEncoding, SignedVtxoRequest, Vtxo, VtxoId, VtxoPolicy, VtxoRequest, SECP
};
use ark::arkoor::ArkoorDestination;
use ark::arkoor::package::ArkoorPackageBuilder;
use ark::attestations::{ArkoorCosignAttestation, DelegatedRoundParticipationAttestation};
use ark::attestations::VtxoStatusAttestation;
use ark::mailbox::{MailboxAuthorization, MailboxIdentifier};
use ark::rounds::{Challenge, RoundAttemptAttestation, RoundEvent, RoundSeq};
use ark::test_util::dummy::{DummyTestVtxoSpec, DUMMY_USER_KEY};
use ark::tree::Tree;
use ark::tree::signed::builder::SignedTreeBuilder;
use ark::tree::signed::{LeafVtxoCosignContext, LeafVtxoCosignRequest, UnlockPreimage};
use ark::vtxo::Full;
use bark::Wallet;
use bark_json::primitives::WalletVtxoInfo;
use server::database::Db;
use server::secret::Secret;
use server_log::{FullRound, RoundError, RoundFinished, RoundStarted, RoundUserVtxoAlreadyRegistered};
use server_rpc::protos::{self};

use ark_testing::{btc, is_bark_version, require_bark_version, sat, secs, Captaind, TestContext};
use ark_testing::constants::{BOARD_CONFIRMATIONS, ROUND_CONFIRMATIONS};
use ark_testing::constants::bitcoind::{BITCOINRPC_TEST_PASSWORD, BITCOINRPC_TEST_USER};
use ark_testing::daemon::captaind::{self, ArkClient};
use ark_testing::util::{wait_timeout, FutureExt, ToAltString};

use ark_testing::exit::complete_exit;
use server_rpc::protos::mailbox_server::mailbox_message::Message;

lazy_static::lazy_static! {
	static ref RANDOM_PK: PublicKey = "02c7ef7d49b365974cd219f7036753e1544a3cdd2120eb7247dd8a94ef91cf1e49".parse().unwrap();
}

#[tokio::test]
async fn check_captaind_version() {
	let output = Captaind::base_cmd().arg("--version").output().await
		.expect("Failed to spawn process and capture output");

	let stdout = String::from_utf8(output.stdout).expect("Output is valid utf-8");
	let mut parts = stdout.split(' ');
	assert_eq!(parts.next().unwrap(), "captaind");
	let version_str = parts.next().unwrap().trim();
	semver::Version::parse(&version_str).unwrap();
}

#[tokio::test]
async fn get_vtxo() {
	let ctx = TestContext::new("server/get_vtxo").await;
	let srv = ctx.captaind("server").funded(btc(10)).create().await;
	let bark = ctx.bark("bark", &srv).funded(sat(1_000_000)).create().await;

	bark.board(sat(100_000)).await;
	ctx.generate_blocks(BOARD_CONFIRMATIONS).await;
	bark.sync().await;

	let vtxo_ids = bark.vtxo_ids().await;
	assert_eq!(vtxo_ids.len(), 1);
	let vtxo_id = vtxo_ids[0];

	let mut rpc = srv.get_public_rpc().await;

	// Fetch the vtxo
	let resp = rpc.get_vtxo(protos::GetVtxoRequest {
		vtxo_id: vtxo_id.to_bytes().to_vec(),
	}).await.unwrap().into_inner();

	let vtxo = <Vtxo<Full>>::deserialize(&resp.vtxo).expect("valid vtxo");
	assert_eq!(vtxo.id(), vtxo_id);
	assert_eq!(vtxo.amount(), sat(100_000));

	// Not-found case
	let err = rpc.get_vtxo(protos::GetVtxoRequest {
		vtxo_id: vec![0u8; 36],
	}).await.unwrap_err();
	assert_eq!(err.code(), tonic::Code::NotFound);
}

#[tokio::test]
async fn get_vtxo_status() {
	let ctx = TestContext::new("server/get_vtxo_status").await;
	let srv = ctx.captaind("server").funded(btc(10)).create().await;
	let bark = ctx.bark("bark", &srv).funded(sat(1_000_000)).create().await;

	bark.board(sat(100_000)).await;
	ctx.generate_blocks(BOARD_CONFIRMATIONS).await;
	bark.sync().await;

	// Grab the boarded vtxo together with the keypair that controls it, so
	// we can sign a status attestation the way a real client would.
	let client = bark.client().await;
	let bare_vtxo = client.vtxos().await.unwrap().into_iter().next().unwrap().vtxo;
	let vtxo_id = bare_vtxo.id();
	let vtxo_keypair = client.pubkey_keypair(&bare_vtxo.user_pubkey().unwrap()).await
		.unwrap().expect("known vtxo keypair").1;

	let mut rpc = srv.get_public_rpc().await;

	// Valid vtxo + valid attestation: a freshly boarded vtxo is spendable.
	let attestation = VtxoStatusAttestation::new(vtxo_id, &vtxo_keypair);
	let resp = rpc.get_vtxo_status(protos::GetVtxoStatusRequest {
		vtxo_id: vtxo_id.to_bytes().to_vec(),
		attestation: attestation.serialize(),
	}).await.unwrap().into_inner();
	assert_eq!(resp.spend_state, protos::VtxoSpendState::Spendable as i32);

	// Valid vtxo + invalid attestation (signed by a key that doesn't own the
	// vtxo): the server rejects it as a bad argument.
	let wrong_keypair = Keypair::new(&SECP, &mut thread_rng());
	let bad_attestation = VtxoStatusAttestation::new(vtxo_id, &wrong_keypair);
	let err = rpc.get_vtxo_status(protos::GetVtxoStatusRequest {
		vtxo_id: vtxo_id.to_bytes().to_vec(),
		attestation: bad_attestation.serialize(),
	}).await.unwrap_err();
	assert_eq!(err.code(), tonic::Code::InvalidArgument);

	// Non-existent vtxo: not found (the lookup fails before the attestation
	// is even checked).
	let err = rpc.get_vtxo_status(protos::GetVtxoStatusRequest {
		vtxo_id: vec![0u8; 36],
		attestation: attestation.serialize(),
	}).await.unwrap_err();
	assert_eq!(err.code(), tonic::Code::NotFound);
}

#[tokio::test]
async fn get_vtxos_by_ids() {
	let ctx = TestContext::new("server/get_vtxos_by_ids").await;
	let srv = ctx.captaind("server").funded(btc(10)).create().await;
	let bark = ctx.bark("bark", &srv).funded(sat(1_000_000)).create().await;

	bark.board(sat(100_000)).await;
	bark.board(sat(200_000)).await;
	ctx.generate_blocks(BOARD_CONFIRMATIONS).await;
	bark.sync().await;

	let mut vtxo_ids = bark.vtxo_ids().await;
	assert_eq!(vtxo_ids.len(), 2);
	// Request in reverse order to check the response keeps the request order.
	vtxo_ids.reverse();

	let mut rpc = srv.get_public_rpc().await;

	let resp = rpc.get_vtxos_by_ids(protos::GetVtxosByIdsRequest {
		vtxo_ids: vtxo_ids.iter().map(|id| id.to_bytes().to_vec()).collect(),
	}).await.unwrap().into_inner();
	let ids = resp.vtxos.iter()
		.map(|b| <Vtxo<Full>>::deserialize(b).expect("valid vtxo").id())
		.collect::<Vec<_>>();
	assert_eq!(ids, vtxo_ids);

	// An empty request succeeds with an empty response.
	let resp = rpc.get_vtxos_by_ids(protos::GetVtxosByIdsRequest {
		vtxo_ids: vec![],
	}).await.unwrap().into_inner();
	assert!(resp.vtxos.is_empty());
	assert!(resp.missing_vtxo_ids.is_empty());

	// A duplicate id returns the same vtxo twice.
	let resp = rpc.get_vtxos_by_ids(protos::GetVtxosByIdsRequest {
		vtxo_ids: vec![vtxo_ids[0].to_bytes().to_vec(); 2],
	}).await.unwrap().into_inner();
	let ids = resp.vtxos.iter()
		.map(|b| <Vtxo<Full>>::deserialize(b).expect("valid vtxo").id())
		.collect::<Vec<_>>();
	assert_eq!(ids, vec![vtxo_ids[0]; 2]);

	// An unknown id is skipped and reported; the known ones are still served.
	let unknown = VtxoId::from_slice(&[0u8; 36]).unwrap();
	let resp = rpc.get_vtxos_by_ids(protos::GetVtxosByIdsRequest {
		vtxo_ids: vec![
			unknown.to_bytes().to_vec(),
			vtxo_ids[0].to_bytes().to_vec(),
			unknown.to_bytes().to_vec(),
			vtxo_ids[1].to_bytes().to_vec(),
		],
	}).await.unwrap().into_inner();
	let ids = resp.vtxos.iter()
		.map(|b| <Vtxo<Full>>::deserialize(b).expect("valid vtxo").id())
		.collect::<Vec<_>>();
	assert_eq!(ids, vtxo_ids);
	assert_eq!(resp.missing_vtxo_ids, vec![unknown.to_bytes().to_vec()]);

	// Over the cap is rejected before any lookup.
	let err = rpc.get_vtxos_by_ids(protos::GetVtxosByIdsRequest {
		vtxo_ids: vec![vec![0u8; 36]; server_rpc::MAX_NB_VTXO_IDS + 1],
	}).await.unwrap_err();
	assert_eq!(err.code(), tonic::Code::InvalidArgument);
}

#[tokio::test]
async fn get_vtxos_status_by_ids() {
	let ctx = TestContext::new("server/get_vtxos_status_by_ids").await;
	let srv = ctx.captaind("server").funded(btc(10)).create().await;
	let bark = ctx.bark("bark", &srv).funded(sat(1_000_000)).create().await;

	bark.board(sat(100_000)).await;
	bark.board(sat(200_000)).await;
	ctx.generate_blocks(BOARD_CONFIRMATIONS).await;
	bark.sync().await;

	// Grab the vtxos with the keypairs that control them, to sign the
	// attestations the way a real client would.
	let client = bark.client().await;
	let mut vtxos = client.vtxos().await.unwrap().into_iter()
		.map(|v| v.vtxo).collect::<Vec<_>>();
	assert_eq!(vtxos.len(), 2);
	// Request in reverse order to check the response keeps the request order.
	vtxos.reverse();
	let mut queries = Vec::new();
	for vtxo in &vtxos {
		let keypair = client.pubkey_keypair(&vtxo.user_pubkey().unwrap()).await
			.unwrap().expect("known vtxo keypair").1;
		queries.push(protos::VtxoStatusQuery {
			vtxo_id: vtxo.id().to_bytes().to_vec(),
			attestation: VtxoStatusAttestation::new(vtxo.id(), &keypair).serialize(),
		});
	}

	let mut rpc = srv.get_public_rpc().await;

	// Valid vtxos + valid attestations: freshly boarded vtxos are spendable.
	let resp = rpc.get_vtxos_status_by_ids(protos::GetVtxosStatusByIdsRequest {
		vtxos: queries.clone(),
	}).await.unwrap().into_inner();
	let ids = resp.vtxos.iter().map(|v| v.vtxo_id.clone()).collect::<Vec<_>>();
	let expected = vtxos.iter().map(|v| v.id().to_bytes().to_vec()).collect::<Vec<_>>();
	assert_eq!(ids, expected);
	assert!(resp.vtxos.iter()
		.all(|v| v.spend_state == protos::VtxoSpendState::Spendable as i32));

	// An empty request succeeds with an empty response.
	let resp = rpc.get_vtxos_status_by_ids(protos::GetVtxosStatusByIdsRequest {
		vtxos: vec![],
	}).await.unwrap().into_inner();
	assert!(resp.vtxos.is_empty());
	assert!(resp.missing_vtxo_ids.is_empty());

	// A duplicate id returns the same status twice.
	let resp = rpc.get_vtxos_status_by_ids(protos::GetVtxosStatusByIdsRequest {
		vtxos: vec![queries[0].clone(); 2],
	}).await.unwrap().into_inner();
	assert_eq!(resp.vtxos.len(), 2);
	assert!(resp.vtxos.iter().all(|v| v.vtxo_id == queries[0].vtxo_id));
	assert!(resp.vtxos.iter()
		.all(|v| v.spend_state == protos::VtxoSpendState::Spendable as i32));

	// One attestation signed by a key that doesn't own its vtxo fails the
	// whole request.
	let wrong_keypair = Keypair::new(&SECP, &mut thread_rng());
	let mut bad = queries.clone();
	bad[1].attestation = VtxoStatusAttestation::new(vtxos[1].id(), &wrong_keypair).serialize();
	let err = rpc.get_vtxos_status_by_ids(protos::GetVtxosStatusByIdsRequest {
		vtxos: bad,
	}).await.unwrap_err();
	assert_eq!(err.code(), tonic::Code::InvalidArgument);

	// An unknown id is skipped and reported; the known ones are still served.
	let mut unknown = queries[0].clone();
	unknown.vtxo_id = vec![0u8; 36];
	let resp = rpc.get_vtxos_status_by_ids(protos::GetVtxosStatusByIdsRequest {
		vtxos: vec![unknown.clone(), queries[0].clone(), unknown.clone(), queries[1].clone()],
	}).await.unwrap().into_inner();
	let ids = resp.vtxos.iter().map(|v| v.vtxo_id.clone()).collect::<Vec<_>>();
	assert_eq!(ids, expected);
	assert_eq!(resp.missing_vtxo_ids, vec![unknown.vtxo_id]);

	// Over the cap is rejected before any lookup.
	let err = rpc.get_vtxos_status_by_ids(protos::GetVtxosStatusByIdsRequest {
		vtxos: vec![queries[0].clone(); server_rpc::MAX_NB_VTXO_IDS + 1],
	}).await.unwrap_err();
	assert_eq!(err.code(), tonic::Code::InvalidArgument);
}

#[tokio::test]
async fn integration() {
	let ctx = TestContext::new("server/integration").await;
	let srv = ctx.captaind("server").create().await;

	// Add integration "third".
	let stdout = srv.integration_cmd(&["add", "third"]).await;
	let number = stdout.parse::<i64>().expect("Failed to convert stdout to i64");
	assert_ne!(number, 0);

	// Generate integration API key for "third" with 1 open token count and a 1-hour activity.
	let stdout = srv.integration_cmd(&["generate-api-key", "third", "third_api_key", "1h"]).await;
	let mut parts = stdout.split(' ');
	let response = parts.next().unwrap().trim();
	assert_eq!(response, "API");
	let api_key = parts.last().unwrap().trim();

	// Disable integration API Key for "third".
	let stdout = srv.integration_cmd(&["disable-api-key", "third", "third_api_key"]).await;
	let mut parts = stdout.split(' ');
	assert_eq!(parts.next().unwrap(), "Deleted");

	// Add integration API Key filters for "third".
	let stdout = srv.integration_cmd(&["update-api-key-filters", "third", "third_api_key", "--ip", "127.0.0.1", "--dns", "localhost"]).await;
	let number = stdout.parse::<i64>().expect("Failed to convert stdout to i64");
	assert_ne!(number, 0);

	// Add integration `single-use-board` token configuration for "third" with 1 open token count and a 60 seconds activity.
	let stdout = srv.integration_cmd(&["configure-token-type", "third", "single-use-board", "1", "60"]).await;
	let number = stdout.parse::<i64>().expect("Failed to convert stdout to i64");
	assert_ne!(number, 0);

	// Generate integration token of type single-use-board for "third" with a 60 seconds activity.
	let stdout = srv.integration_cmd(&["generate-token", "third", "single-use-board", "--integration-api-key", api_key]).await;
	let mut parts = stdout.split(' ');
	assert_eq!(parts.next().unwrap(), "Token:");
	let token = parts.next().unwrap().trim();
	trace!("Token: {}", token);

	// Add integration token filters for "third".
	let stdout = srv.integration_cmd(&["update-token-filters", "third", token, "--integration-api-key", api_key, "--ip", "127.0.0.1", "--dns", "localhost"]).await;
	let number = stdout.parse::<i64>().expect("Failed to convert stdout to i64");
	assert_ne!(number, 0);

	// Update integration token status for "third".
	let stdout = srv.integration_cmd(&["update-token-status", "third", token, "abused", "--integration-api-key", api_key]).await;
	let number = stdout.parse::<i64>().expect("Failed to convert stdout to i64");
	assert_ne!(number, 0);

	// Remove integration "third".
	let stdout = srv.integration_cmd(&["remove", "third"]).await;
	let mut parts = stdout.split(' ');
	assert_eq!(parts.next().unwrap(), "Deleted");
}

#[tokio::test]
async fn integration_preserves_operator_abuse_classification() {
	let ctx = TestContext::new("server/integration_preserves_operator_abuse_classification").await;
	let srv = ctx.captaind("server").create().await;

	srv.integration_cmd(&["add", "abuse-status"]).await;
	let stdout = srv.integration_cmd(&[
		"generate-api-key", "abuse-status", "integrator", "1h",
	]).await;
	let api_key = stdout.split_whitespace().last().unwrap().to_string();
	srv.integration_cmd(&[
		"configure-token-type", "abuse-status", "single-use-board", "1", "3600",
	]).await;

	let channel = tonic::transport::Channel::from_shared(srv.integration_url()).unwrap()
		.connect().await.unwrap();
	let mut client = protos::intman::integration_service_client::IntegrationServiceClient::new(channel);
	let mut issued = client.get_tokens(protos::intman::TokensRequest {
		api_key: api_key.clone(),
		r#type: protos::intman::TokenType::SingleUseBoard.into(),
		count: Some(1),
	}).await.unwrap().into_inner().tokens;
	assert_eq!(issued.len(), 1);
	let token = issued.pop().unwrap().token;

	// The operator flags the token through the CLI.
	srv.integration_cmd(&["update-token-status", "abuse-status", &token, "abused"]).await;

	// The integrator can't move the token out of abused, directly or through used.
	for status in [
		protos::intman::TokenStatus::Disabled,
		protos::intman::TokenStatus::Used,
		protos::intman::TokenStatus::Disabled,
	] {
		let err = client.update_token(protos::intman::UpdateTokenRequest {
			api_key: api_key.clone(),
			token: token.clone(),
			status: status.into(),
		}).await.unwrap_err();
		assert_eq!(err.code(), tonic::Code::InvalidArgument, "{:?}: {}", status, err.message());
	}

	let info = client.get_token_info(protos::intman::TokenInfoRequest {
		api_key,
		token,
	}).await.unwrap().into_inner();
	assert_eq!(info.status, protos::intman::TokenStatus::Abused as i32);

	// The built-in CLI key is public, so it can't touch tokens over RPC, not
	// even the captaind tokens the CLI created with it.
	srv.integration_cmd(&["configure-token-type", "captaind", "single-use-board", "1", "60"]).await;
	let stdout = srv.integration_cmd(&["generate-token", "captaind", "single-use-board"]).await;
	let cli_token = stdout.split_whitespace().last().unwrap().to_string();
	let cli_key = server::CAPTAIND_CLI_API_KEY.to_string();
	let err = client.update_token(protos::intman::UpdateTokenRequest {
		api_key: cli_key.clone(),
		token: cli_token.clone(),
		status: protos::intman::TokenStatus::Abused.into(),
	}).await.unwrap_err();
	assert_eq!(err.code(), tonic::Code::InvalidArgument, "{}", err.message());
	let err = client.get_token_info(protos::intman::TokenInfoRequest {
		api_key: cli_key,
		token: cli_token,
	}).await.unwrap_err();
	assert_eq!(err.code(), tonic::Code::InvalidArgument, "{}", err.message());
}

#[tokio::test]
async fn integration_token_quota_is_atomic() {
	// Regression test for a TOCTOU race between the quota check and token
	// insert in Server::get_integration_tokens. Two concurrent callers that
	// both observed open_count < maximum_open_tokens could both insert,
	// exceeding the operator-configured quota.
	let ctx = TestContext::new("server/integration_token_quota_is_atomic").await;
	let srv = ctx.captaind("server").create().await;

	srv.integration_cmd(&["add", "quota-race"]).await;
	let stdout = srv.integration_cmd(&[
		"generate-api-key", "quota-race", "racing-key", "1h",
	]).await;
	let api_key = stdout.split_whitespace().last().unwrap().to_string();
	srv.integration_cmd(&[
		"configure-token-type", "quota-race", "single-use-board", "1", "60",
	]).await;

	let channel = tonic::transport::Channel::from_shared(srv.integration_url()).unwrap()
		.connect().await.unwrap();
	let client = protos::intman::integration_service_client::IntegrationServiceClient::new(channel);
	let barrier = Arc::new(tokio::sync::Barrier::new(32));

	let requests = (0..32).map(|_| {
		let mut client = client.clone();
		let barrier = barrier.clone();
		let api_key = api_key.clone();
		async move {
			barrier.wait().await;
			client.get_tokens(protos::intman::TokensRequest {
				api_key,
				r#type: protos::intman::TokenType::SingleUseBoard.into(),
				count: Some(1),
			}).await
		}
	});

	let issued = join_all(requests).await.into_iter()
		.filter_map(Result::ok)
		.map(|response| response.into_inner().tokens.len())
		.sum::<usize>();

	assert_eq!(issued, 1, "concurrent requests exceeded the configured token quota");
}

#[tokio::test]
async fn bitcoind_auth_connection() {
	let ctx = TestContext::new("server/bitcoind_auth_connection").await;

	let srv = ctx.captaind("server").cfg(|cfg| {
		cfg.bitcoind.cookie = None;
		cfg.bitcoind.rpc_user = Some(BITCOINRPC_TEST_USER.to_string());
		cfg.bitcoind.rpc_pass = Some(Secret::new(BITCOINRPC_TEST_PASSWORD.to_string()));
	}).create().await;
	ctx.fund_captaind(&srv, sat(1_000_000)).await;

	assert_eq!(srv.wallet_status().await.total().to_sat(), 1_000_000);
}

#[tokio::test]
async fn bitcoind_cookie_connection() {
	let ctx = TestContext::new("server/bitcoind_cookie_connection").await;
	let srv = ctx.captaind("server").funded(btc(0.01)).create().await;
	assert_eq!(srv.wallet_status().await.total().to_sat(), 1_000_000);
}

#[tokio::test]
async fn round_started_log_can_be_captured() {
	let ctx = TestContext::new("server/round_started_log_can_be_captured").await;
	let srv = ctx.captaind("server").create().await;

	let mut last_log_seq = RoundSeq::new(0);

	let mut log_stream = srv.subscribe_log::<RoundStarted>();
	srv.trigger_round().await;
	while let Some(l) = log_stream.recv().await {
		last_log_seq = l.round_seq;
		info!("Captured log: Round started at {}", l.round_seq);
		break;
	}

	let (l, _) = tokio::join!(
		srv.wait_for_log::<RoundStarted>(),
		srv.trigger_round(),
	);
	info!("Captured log: Round started with round_num {}", l.round_seq);
	assert_ne!(last_log_seq, l.round_seq);

	// make sure we only capture the log once.
	assert!(srv.wait_for_log::<RoundStarted>().try_fast().await.is_err());
}

#[tokio::test]
async fn fund_captaind() {
	let ctx = TestContext::new("server/fund_captaind").await;
	let srv = ctx.captaind("server").create().await;

	// Query the wallet balance of the server
	assert_eq!(srv.wallet_status().await.total().to_sat(), 0);

	// Fund the server
	ctx.fund_captaind(&srv, btc(10)).await;
	ctx.generate_blocks(1).await;

	// Confirm that the balance is updated
	assert!(srv.wallet_status().await.total().to_sat() > 0);
}

#[tokio::test]
async fn cant_spend_untrusted() {
	require_bark_version!(> "0.5.0");

	let ctx = TestContext::new("server/cant_spend_untrusted").await;

	const NEED_CONFS: u32 = 2;

	// Use a long round interval to disable automatic rounds, then trigger manually
	let srv = ctx.captaind("server").cfg(|cfg| {
		cfg.min_trusted_confs = NEED_CONFS as u32;
		cfg.round_interval = Duration::from_secs(3600);
	}).create().await;

	let bark = ctx.bark("bark", &srv).funded(sat(1_000_000)).create().await;

	bark.board(sat(200_000)).await;
	ctx.generate_blocks(BOARD_CONFIRMATIONS).await;

	assert_eq!(srv.wallet_status().await.total().to_sat(), 0);

	// fund server without confirming
	let addr = srv.get_rounds_funding_address().await;
	ctx.bitcoind().fund_addr(addr, btc(10)).await;
	assert_eq!(srv.wallet_status().await.total().to_sat(), 0);

	let mut log_round_err = srv.subscribe_log::<RoundError>();

	// The round will fail with "Insufficient funds" because the server's
	// 10 BTC funding is unconfirmed and needs NEED_CONFS confirmations.

	let (bark_err, srv_err, _) = tokio::join!(
		async { bark.try_refresh_all_with_retries(0).await.unwrap_err() },
		async { log_round_err.recv().wait_millis(30_000).await.unwrap().error },
		srv.trigger_round(),
	);
	debug!("First refresh failed: {:#}", bark_err);
	trace!("Bark VTXOs: {:#?}", bark.vtxos().await);

	assert!(srv_err.contains("Insufficient funds"), "err: {srv_err}");

	// then confirm the money and it should work
	ctx.generate_blocks(NEED_CONFS).await;
	assert_ne!(srv.wallet_status().await.rounds.total_balance, sat(0));

	// board new funds cuz old funds could be stuck
	bark.board(sat(200_000)).await;
	ctx.generate_blocks(BOARD_CONFIRMATIONS).await;
	bark.offchain_balance().await;

	let (_, _) = tokio::join!(
		bark.refresh_all_no_retry(),
		srv.trigger_round(),
	);

	ctx.generate_blocks(ROUND_CONFIRMATIONS).await;

	// and the unconfirmed change should be able to be used for a second round
	tokio::time::sleep(Duration::from_millis(2000)).await;

	let (_, _) = tokio::join!(
		bark.refresh_all_no_retry(),
		srv.trigger_round(),
	);
}

#[tokio::test]
async fn restart_key_stability() {
	//! Test to ensure that the server key stays stable accross loads
	//! but gives new on-chain addresses.

	let ctx = TestContext::new("server/restart_key_stability").await;
	let bitcoind = ctx.bitcoind_arc();
	let srv = ctx.captaind("server").bitcoind(bitcoind).create().await;

	let server_key1 = srv.ark_info().await.server_pubkey;
	let addr1 = srv.wallet_status().await.rounds.address.require_network(Network::Regtest).unwrap();

	// Fund the server's addr
	ctx.bitcoind().fund_addr(&addr1, btc(1)).await;
	ctx.generate_blocks(1).await;

	// Stop and restart the same daemon. The postgres DB and datadir are
	// preserved, so persisted wallet state carries over.
	srv.stop().await.unwrap();
	srv.start().await.unwrap();

	let server_key2 = srv.ark_info().await.server_pubkey;
	let addr2 = srv.wallet_status().await.rounds.address.require_network(Network::Regtest).unwrap();

	assert_eq!(server_key1, server_key2);
	assert_ne!(addr1, addr2);
}

#[tokio::test]
async fn max_vtxo_amount() {
	require_bark_version!(> "0.5.0");

	let ctx = TestContext::new("server/max_vtxo_amount").await;
	let srv = ctx.captaind("server").cfg(|cfg| {
		cfg.max_vtxo_amount = Some(Amount::from_sat(500_000));
	}).create().await;
	ctx.fund_captaind(&srv, Amount::from_int_btc(10)).await;
	// Enough for both boards plus the refused one, whose funding tx also spends
	// from this wallet even though no VTXO ever comes out of it.
	let mut bark1 = ctx.bark("bark1", &srv).funded(Amount::from_sat(2_500_000)).create().await;

	let cfg_max_amount = bark1.ark_info().await.max_vtxo_amount.unwrap();

	// Confirm each board before making the next one: the second board's funding
	// tx spends the first one's change, and the server refuses a funding tx
	// whose input txs it doesn't know yet.
	bark1.board_and_confirm_and_register(&ctx, Amount::from_sat(500_000)).await;
	bark1.board_and_confirm_and_register(&ctx, Amount::from_sat(500_000)).await;

	// A board over the limit is refused.
	//
	// NB this has to come after the boards above: the cosign is requested before
	// the funding tx is broadcast, so a refused board leaves that tx in bark's
	// wallet unbroadcast. A later board would spend its change and be refused
	// for having an input tx the server doesn't know, not for the amount.
	let err = bark1.try_board(Amount::from_sat(600_000)).await.unwrap_err().to_alt_string();
	assert!(err.contains(
		&format!("is above the maximum {}", cfg_max_amount)
	), "err: {err}");

	// A refresh over the limit is refused by the wallet before it submits.
	bark1.set_timeout(srv.max_round_delay());
	let (res, _) = tokio::join!(
		bark1.try_refresh_all_no_retry(),
		srv.trigger_round(),
	);
	let err = res.unwrap_err().to_alt_string();
	assert!(err.contains(
		&format!("exceeds the server's maximum VTXO amount of {}", cfg_max_amount),
	), "err: {err}");

	// but we can offboard the entire amount!
	bark1.unset_timeout();
	// Settle the pool before the offboard, else it can be funded from an
	// unconfirmed pool issuance tx.
	srv.wait_for_vtxopool(&ctx).await;
	let address = ctx.bitcoind().get_new_address();
	bark1.offboard_all(address.clone()).await;
	ctx.generate_blocks(ROUND_CONFIRMATIONS).await;
	bark1.maintain().await;
	let balance = ctx.bitcoind().get_received_by_address(&address);
	// The two boarded VTXOs (1_000_000 sat) minus the offboard fees.
	assert_eq!(balance, Amount::from_sat(999_146));
}

#[tokio::test]
async fn max_round_amount() {
	let ctx = TestContext::new("server/max_round_amount").await;
	let srv = ctx.captaind("server").funded(btc(10)).cfg(|cfg| {
		cfg.max_round_amount = Some(sat(100_000));
	}).create().await;
	let bark1 = ctx.bark("bark1", &srv).funded(sat(1_000_000)).create().await;

	bark1.board(sat(400_000)).await;
	ctx.generate_blocks(BOARD_CONFIRMATIONS).await;

	// The refresh exceeds the limit in the server's info, so the wallet
	// refuses it before submitting.
	let spendable = bark1.spendable_balance().await;
	let (res, _) = tokio::join!(
		bark1.try_refresh_all_no_retry(),
		srv.trigger_round(),
	);
	let err = res.unwrap_err().to_alt_string();
	assert!(err.contains("exceeds the server's maximum round amount of 0.00100000 BTC"), "err: {err}");

	// A refused round must leave its registered vtxos spendable.
	bark1.assert_unchanged_after_refusal(spendable).await;

	// A delegated refresh is refused the same way, before submission.
	let err = bark1.try_refresh_all_delegated_no_sync().await.unwrap_err().to_alt_string();
	assert!(err.contains("exceeds the server's maximum round amount of 0.00100000 BTC"), "err: {err}");
	bark1.assert_unchanged_after_refusal(spendable).await;

	// zero disables round participation entirely
	srv.stop().await.unwrap();
	srv.config_mut().max_round_amount = Some(Amount::ZERO);
	srv.start().await.unwrap();
	// A restart reserves new ports, so bark has to be re-pointed at the server.
	bark1.set_ark_url(&srv).await;

	let (res, _) = tokio::join!(
		bark1.try_refresh_all_no_retry(),
		srv.trigger_round(),
	);
	// The wallet refuses before submitting.
	let err = res.unwrap_err().to_alt_string();
	assert!(err.contains("the server has disabled round participation"), "err: {err}");
	bark1.assert_unchanged_after_refusal(spendable).await;
}

#[tokio::test]
async fn max_vtxo_exit_depth() {
	let ctx = TestContext::new("server/max_vtxo_exit_depth").await;

	// Board VTXOs start at exit depth 1. Each OOR adds +2 (checkpoint + arkoor).
	// Full-balance self-sends leave no change, so the wallet holds a single VTXO
	// chain: depth 1 + 2k after k sends. The fifth send spends depth 9 (allowed)
	// into depth 11, so the sixth send's input meets the maximum of 10.
	let srv = ctx.captaind("server").cfg(|cfg| {
		cfg.max_vtxo_exit_depth = 10;
	}).create().await;
	ctx.fund_captaind(&srv, btc(10)).await;

	// The wallet itself skips inputs that meet the server's advertised depth
	// limit, so to exercise the server-side check we proxy the server and
	// advertise a higher limit, making bark submit the over-depth cosign
	// request.
	#[derive(Clone)]
	struct Proxy;
	#[async_trait::async_trait]
	impl captaind::proxy::ArkRpcProxy for Proxy {
		async fn get_ark_info(
			&self, upstream: &mut ArkClient, req: protos::Empty,
		) -> Result<protos::ArkInfo, tonic::Status> {
			let mut info = upstream.get_ark_info(req).await?.into_inner();
			info.max_vtxo_exit_depth = 100;
			Ok(info)
		}
	}
	let proxy = srv.start_proxy_with_mailbox(Proxy, ()).await;

	let bark1 = ctx.bark("bark1", &proxy.address).funded(sat(1_000_000)).create().await;

	bark1.board_and_confirm_and_register(&ctx, sat(800_000)).await;

	for _ in 0..5 {
		bark1.send_oor(&bark1.address().await, sat(800_000)).await;
	}

	// Sixth OOR should fail: its input VTXO has exit depth 11 which
	// meets the server maximum.
	let err = bark1.try_send_oor(&bark1.address().await, sat(800_000), true).await
		.unwrap_err().to_alt_string();
	assert!(
		err.contains("exit depth"),
		"expected exit depth rejection, got: {err}",
	);
}

#[tokio::test]
async fn round_accepts_extra_nonces() {
	let ctx = TestContext::new("server/round_accepts_extra_nonces").await;
	let srv = ctx.captaind("server").funded(btc(10)).create().await;

	// The client believes the server wants more nonces than it does.
	#[derive(Clone)]
	struct Proxy;
	#[async_trait::async_trait]
	impl captaind::proxy::ArkRpcProxy for Proxy {
		async fn get_ark_info(
			&self, upstream: &mut ArkClient, req: protos::Empty,
		) -> Result<protos::ArkInfo, tonic::Status> {
			let mut info = upstream.get_ark_info(req).await?.into_inner();
			info.nb_round_nonces += 2;
			Ok(info)
		}
	}
	let proxy = srv.start_proxy_with_mailbox(Proxy, ()).await;

	let bark = ctx.bark("bark", &proxy.address).funded(sat(1_000_000)).create().await;
	bark.board_and_confirm_and_register(&ctx, sat(800_000)).await;

	let mut log_round_finished = srv.subscribe_log::<RoundFinished>();
	ctx.refresh_all(&srv, &[&bark]).await;
	log_round_finished.recv().wait(Duration::from_secs(30)).await
		.expect("timed out waiting for round to finish");
}

#[tokio::test]
async fn wallet_skips_vtxos_at_exit_depth_limit() {
	let ctx = TestContext::new("server/wallet_skips_vtxos_at_exit_depth_limit").await;

	let srv = ctx.captaind("server").cfg(|cfg| {
		cfg.max_vtxo_exit_depth = 10;
	}).create().await;
	ctx.fund_captaind(&srv, btc(10)).await;

	let bark1 = ctx.bark("bark1", &srv).funded(sat(1_000_000)).create().await;

	bark1.board_and_confirm_and_register(&ctx, sat(800_000)).await;

	// Full-balance self-sends build a single chain: depth 11 after 5 sends.
	for _ in 0..5 {
		bark1.send_oor(&bark1.address().await, sat(800_000)).await;
	}

	// The wallet's only VTXO now meets the server's depth limit. Input
	// selection skips VTXOs the server would reject, so the send fails
	// as insufficient funds instead of a doomed cosign request.
	let err = bark1.try_send_oor(&bark1.address().await, sat(800_000), true).await
		.unwrap_err().to_alt_string();
	assert!(
		err.contains("Insufficient money"),
		"expected insufficient money, got: {err}",
	);
}

#[tokio::test]
async fn send_onchain_skips_vtxos_at_exit_depth_limit() {
	require_bark_version!(> "0.6.1");

	let ctx = TestContext::new("server/send_onchain_skips_vtxos_at_exit_depth_limit").await;

	let srv = ctx.captaind("server").cfg(|cfg| {
		cfg.max_vtxo_exit_depth = 10;
	}).create().await;
	ctx.fund_captaind(&srv, btc(10)).await;

	let bark1 = ctx.bark("bark1", &srv).funded(sat(1_000_000)).create().await;
	let bark2 = ctx.bark("bark2", &srv).create().await;

	bark1.board_and_confirm_and_register(&ctx, sat(800_000)).await;

	// Full-balance self-sends build a single chain: depth 11 after 5 sends.
	for _ in 0..5 {
		bark1.send_oor(&bark1.address().await, sat(800_000)).await;
	}

	// The wallet's only VTXO now meets the server's depth limit. Send-onchain
	// runs an arkoor split whose inputs the server would reject, so input
	// selection skips them and the send fails as insufficient funds instead
	// of a doomed cosign request.
	let addr = bark2.get_onchain_address().await;
	bark1.sync().await;
	// The estimate skips the same VTXO instead of quoting an input the send refuses.
	let estimate = bark1.estimate_send_onchain_fee(&addr, sat(500_000)).await;
	assert!(estimate.vtxos_spent.is_empty(), "{:?}", estimate.vtxos_spent);

	let err = bark1.try_send_onchain(&addr, sat(500_000)).await
		.unwrap_err().to_alt_string();
	assert!(
		err.contains("Insufficient money"),
		"expected insufficient money, got: {err}",
	);
}

#[tokio::test]
async fn change_split_avoids_exit_depth_limit() {
	let ctx = TestContext::new("server/change_split_avoids_exit_depth_limit").await;

	// Change is split in two on every send, so each payment leaves a shallower
	// change sibling behind instead of deepening a single chain. All ten sends
	// succeed, where a single change chain would hit the depth limit at the
	// sixth send.
	let srv = ctx.captaind("server").cfg(|cfg| {
		cfg.max_vtxo_exit_depth = 10;
	}).create().await;
	ctx.fund_captaind(&srv, btc(10)).await;

	let bark1 = ctx.bark("bark1", &srv).funded(sat(1_500_000)).create().await;
	let bark2 = ctx.bark("bark2", &srv).funded(sat(5_000)).create().await;

	bark1.board_and_confirm_and_register(&ctx, sat(1_000_000)).await;

	for _ in 0..10 {
		bark1.send_oor(&bark2.address().await, sat(10_000)).await;
	}

	// VTXOs that have reached the depth limit, change and received ones
	// alike, need a refresh before they can be sent again.
	let checks = [(&bark1, 900_000, 727_500, 172_500), (&bark2, 100_000, 60_000, 40_000)];
	for (bark, total, spendable, needs_refresh) in checks {
		let balance = bark.offchain_balance().await;
		if is_bark_version!(> "0.7.1") {
			assert_eq!(spendable, balance.spendable.to_sat(), "{balance:?}");
			assert_eq!(needs_refresh, balance.needs_refresh.to_sat(), "{balance:?}");
		} else {
			assert_eq!(total, balance.spendable.to_sat(), "{balance:?}");
		}
	}
}

#[tokio::test]
async fn restart_fresh_server() {
	let ctx = TestContext::new("server/restart_fresh_server").await;
	let srv = ctx.captaind("server").create_unregistered().await;
	srv.stop().await.unwrap();
	srv.start().await.unwrap();
}

#[tokio::test]
async fn restart_funded_server() {
	let ctx = TestContext::new("server/restart_funded_server").await;
	let srv = ctx.captaind("server").funded(btc(10)).create_unregistered().await;
	srv.stop().await.unwrap();
	srv.start().await.unwrap();
}

#[tokio::test]
async fn restart_custom_cfg_server() {
	let ctx = TestContext::new("server/restart_custom_cfg_server").await;
	let srv = ctx.captaind("server").cfg(|cfg| {
		cfg.vtxo_exit_delta = BlockDelta::new(24);
	}).create_unregistered().await;
	srv.stop().await.unwrap();
	srv.start().await.unwrap();
}

#[tokio::test]
async fn restart_server_with_payments() {
	require_bark_version!(> "0.5.0");

	let ctx = TestContext::new("server/restart_server_with_payments").await;
	let srv = ctx.captaind("server").funded(btc(10)).create().await;
	let bark1 = ctx.bark("bark1", &srv).create().await;
	let bark2 = ctx.bark("bark2", &srv).create().await;
	ctx.fund_bark(&bark1, sat(1_000_000)).await;
	ctx.fund_bark(&bark2, sat(1_000_000)).await;

	bark2.board(sat(800_000)).await;
	bark1.board(sat(200_000)).await;
	ctx.generate_blocks(BOARD_CONFIRMATIONS).await;
	ctx.refresh_all(&srv, &[&bark1]).await;
	ctx.generate_blocks(ROUND_CONFIRMATIONS).await;

	bark2.send_oor(&bark1.address().await, sat(330_000)).await;
	ctx.refresh_all(&srv, &[&bark2]).await;
	ctx.generate_blocks(ROUND_CONFIRMATIONS).await;

	bark1.send_oor(&bark2.address().await, sat(350_000)).await;
	srv.stop().await.unwrap();
	srv.start().await.unwrap();
}

#[tokio::test]
async fn full_round() {
	require_bark_version!(> "0.5.0");

	let ctx = TestContext::new("server/full_round").await;
	let srv = ctx.captaind("server").cfg(|cfg| {
		cfg.round_interval = Duration::from_millis(100_000_000);
		cfg.round_submit_time = Duration::from_millis(15_000);
		cfg.round_sign_time = Duration::from_millis(10_000);
		cfg.nb_round_nonces = 2;
		cfg.max_round_participation_outputs = 16;
		cfg.min_board_amount = sat(0);
	}).create().await;
	ctx.fund_captaind(&srv, btc(10)).await;

	// based on nb_round_nonces
	const MAX_OUTPUTS: usize = 16; // 4**cfg.nb_round_nonces
	assert_eq!(MAX_OUTPUTS, Tree::max_leaves_for_depth(srv.config().nb_round_nonces));
	const NB_BARKS: usize = 17;
	assert!(NB_BARKS > MAX_OUTPUTS);

	// Since we can have 16 outputs, we will create 17 barks with 1 output each.

	ctx.generate_blocks(1).await;
	let barks = join_all((1..=NB_BARKS).map(|i| {
		let name = format!("bark{}", i);
		ctx.bark(name, &srv).funded(sat(40_000)).create()
	})).await;
	ctx.generate_blocks(1).await;

	// board their funds
	futures::future::join_all(barks.iter().map(|bark| async {
		bark.board(sat(1_000)).await;
	})).await;
	ctx.generate_blocks(BOARD_CONFIRMATIONS).await;
	futures::future::join_all(barks.iter().map(|bark| async {
		bark.sync().await;
	})).await;
	ctx.generate_blocks(1).await;

	let (tx, mut rx) = mpsc::unbounded_channel();

	type RoundEventStream = Box<
		dyn Stream<Item = Result<protos::RoundEvent, tonic::Status>> + Unpin + Send
	>;

	/// This proxy will keep track of how many times `submit payment` has been called.
	/// Once it reaches MAX_OUTPUTS, it asserts the next one fails.
	/// Once that happened succesfully, it fullfils the result channel.
	///
	/// It also releases one `subscriptions` permit for every round event
	/// subscription established with the server.
	#[derive(Clone)]
	struct Proxy {
		nb_payments: Arc<Mutex<usize>>,
		last_payment_err: Arc<mpsc::UnboundedSender<tonic::Status>>,
		subscriptions: Arc<Semaphore>,
	}
	#[async_trait::async_trait]
	impl captaind::proxy::ArkRpcProxy for Proxy {
		async fn subscribe_rounds(
			&self, upstream: &mut ArkClient, req: protos::Empty,
		) -> Result<RoundEventStream, tonic::Status> {
			let stream = upstream.subscribe_rounds(req).await?.into_inner();
			self.subscriptions.add_permits(1);
			Ok(Box::new(stream))
		}

		async fn submit_payment(
			&self, upstream: &mut ArkClient, req: protos::SubmitPaymentRequest,
		) -> Result<protos::SubmitPaymentResponse, tonic::Status> {
			let mut lock = self.nb_payments.lock().await;
			let res = upstream.submit_payment(req).await;
			// the last bark should fail being registered
			let ret = if *lock == NB_BARKS-1 {
				let err = res.expect_err("must error at max");
				trace!("proxy: NOK: {}", err);
				self.last_payment_err.send(err.clone()).unwrap();
				Err(err)
			} else {
				trace!("proxy: OK (nb={})", *lock);
				res.map(|r| r.into_inner())
			};
			*lock += 1;
			ret
		}
	}

	let subscriptions = Arc::new(Semaphore::new(0));
	let proxy = Proxy {
		nb_payments: Arc::new(Mutex::new(0)),
		last_payment_err: Arc::new(tx),
		subscriptions: subscriptions.clone(),
	};
	let proxy = srv.start_proxy_no_mailbox(proxy).await;
	futures::future::join_all(barks.iter().map(|bark| bark.set_ark_url(&proxy))).await;

	let mut log_full = srv.subscribe_log::<FullRound>();
	let mut log_started = srv.subscribe_log::<RoundStarted>();
	let subs = subscriptions.clone();
	tokio::spawn(async move {
		futures::future::join_all(barks.iter().map(|bark| async {
			// The last bark fails only after the round has started; a bark
			// failing before that never subscribes, so close the semaphore.
			if bark.try_refresh_all_no_retry().await.is_err() {
				subs.close();
			}
		})).await;
	});

	// Only trigger the round once every bark is subscribed: the round
	// leaves its submit phase as soon as it fills up, and a late bark
	// would wait forever for a next round.
	let _ = subscriptions.acquire_many(NB_BARKS as u32).await
		.expect("a bark failed before all barks were subscribed");
	srv.trigger_round().await;

	let full = log_full.recv().await.unwrap();
	assert_eq!(full.max_output_vtxos, MAX_OUTPUTS);

	// then we wait for the error to happen
	let err = rx.recv().wait_millis(30_000).await.unwrap().to_alt_string();
	assert!(err.contains("Message arrived late or round was full"), "err: {err}");

	// the bark that didn't fit doesn't have to wait for the round interval
	log_started.recv().wait(wait_timeout()).await.expect("the full round started");
	log_started.recv().wait(wait_timeout()).await
		.expect("the next round starts right after a full one");
}

/// Oversized cosign packages are refused before the server reads any input.
#[tokio::test]
async fn arkoor_caps_inputs_before_loading_vtxos() {
	let ctx = TestContext::new("server/arkoor_caps_inputs_before_loading_vtxos").await;
	let srv = ctx.captaind("server").no_vtxo_pool().create().await;
	let mut rpc = srv.get_public_rpc().await;

	let (_, input) = DummyTestVtxoSpec::default().build();
	let client = ArkoorPackageBuilder::new_claim_all(
		[input], VtxoPolicy::new_pubkey(DUMMY_USER_KEY.public_key()),
	).unwrap().generate_user_nonces(&[*DUMMY_USER_KEY]).unwrap();
	let mut sample: protos::ArkoorPackageCosignRequest = client.cosign_request().into();
	let part = sample.parts.remove(0);
	let parts = (0..=server_rpc::MAX_NB_VTXO_IDS).map(|i| {
		let mut p = part.clone();
		let id = VtxoId::from(OutPoint::new(Txid::all_zeros(), i as u32));
		p.input_vtxo_id = id.to_bytes().to_vec();
		p
	}).collect::<Vec<_>>();

	// with the vtxo table locked, any lookup of the inputs would hang
	let db = Db::connect(&srv.config().postgres).await.unwrap();
	let mut conn = db.raw_conn().await.unwrap();
	let tx = conn.transaction().await.unwrap();
	tx.batch_execute("LOCK TABLE vtxo IN ACCESS EXCLUSIVE MODE").await.unwrap();

	let arkoor = tokio::time::timeout(secs(3), rpc.request_arkoor_cosign(
		protos::ArkoorPackageCosignRequest { parts: parts.clone() },
	)).await;
	let ln_send = tokio::time::timeout(secs(3), rpc.request_lightning_pay_htlc_cosign(
		protos::LightningPayHtlcCosignRequest { parts },
	)).await;
	tx.rollback().await.unwrap();

	for res in [arkoor, ln_send] {
		let err = res.expect("refused before reading any vtxo").unwrap_err();
		assert_eq!(err.code(), tonic::Code::InvalidArgument, "{err}");
		assert!(err.message().contains("too many parts"), "{err}");
	}
}

/// The server does not co-sign a checkpoint tx with a dust output. It can not
/// relay that tx to stop an emergency exit of the input.
#[tokio::test]
async fn arkoor_rejects_dust_on_checkpoint_tx() {
	let ctx = TestContext::new("server/arkoor_rejects_dust_on_checkpoint_tx").await;
	let srv = ctx.captaind("server").funded(btc(10)).create().await;
	let bark1 = ctx.bark("bark1", &srv).funded(sat(1_000_000)).create().await;
	let bark2 = ctx.bark("bark2", &srv).create().await;
	bark1.board_and_confirm_and_register(&ctx, sat(800_000)).await;

	// bark2 gets a small VTXO that is not dust
	let dust = sat(P2TR_DUST_SAT - 1);
	bark1.send_oor(&bark2.address().await, dust * 4).await;
	assert_eq!(bark2.spendable_balance().await, dust * 4);

	let bark2_client = bark2.client().await;
	let bare_vtxo = bark2_client.vtxos().await
		.unwrap().into_iter().next().unwrap().vtxo;
	let vtxo_keypair = bark2_client.pubkey_keypair(&bare_vtxo.user_pubkey().unwrap()).await
		.unwrap().unwrap().1;
	let vtxo = bark2_client.get_full_vtxo(bare_vtxo.id()).await.unwrap();

	// It spends the VTXO to four dust outputs. All of them are isolated.
	let outputs = vec![
		ArkoorDestination {
			total_amount: dust,
			policy: VtxoPolicy::new_pubkey(*RANDOM_PK),
		}; 4
	];
	let isolated = protos::ArkoorPackageCosignRequest::from(
		ArkoorPackageBuilder::new([vtxo], outputs).unwrap()
			.generate_user_nonces(&[vtxo_keypair]).unwrap()
			.cosign_request(),
	);
	assert!(isolated.parts[0].outputs.is_empty());
	assert_eq!(isolated.parts[0].isolated_outputs.len(), 4);

	// An old wallet puts the dust outputs on the checkpoint tx.
	let mut on_checkpoint = isolated.clone();
	let part = &mut on_checkpoint.parts[0];
	part.outputs = part.isolated_outputs.drain(..).collect();

	let mut rpc = srv.get_public_rpc().await;
	let err = rpc.request_arkoor_cosign(on_checkpoint).await.unwrap_err();
	assert_eq!(err.code(), tonic::Code::InvalidArgument, "{err}");
	assert!(err.message().contains("below the dust threshold"), "{err}");
	assert!(err.message().contains("upgrade your wallet and retry"), "{err}");

	rpc.request_arkoor_cosign(isolated).await.expect("the isolated dust outputs are accepted");
}

#[tokio::test]
async fn double_spend_arkoor() {
	let ctx = TestContext::new("server/double_spend_arkoor").await;
	let srv = ctx.captaind("server").funded(btc(10)).create().await;

	// Instantiate bark
	let bark = ctx.bark("bark".to_string(), &srv).funded(sat(1_000_000)).create().await;
	bark.board(sat(800_000)).await;
	ctx.generate_blocks(BOARD_CONFIRMATIONS).await;

	let bark_client = bark.client().await;
	bark_client.maintenance().await.unwrap();

	// Let's try to construct a few conflicting arkoor transactions. Listings
	// return bare wallet vtxos; hydrate to full so the arkoor builder has
	// the genesis chain.
	let bare_vtxo = bark_client.vtxos().await
		.unwrap().into_iter().next().unwrap().vtxo;
	let vtxo_keypair = bark_client.pubkey_keypair(&bare_vtxo.user_pubkey().unwrap()).await
		.unwrap().unwrap().1;
	let vtxo = bark_client.get_full_vtxo(bare_vtxo.id()).await.unwrap();

	let pk1 = bark_client.derive_store_next_keypair().await.unwrap().0.public_key();
	let pk2 = bark_client.derive_store_next_keypair().await.unwrap().0.public_key();

	let builder1 = ArkoorPackageBuilder::new_single_output(
		[vtxo.clone()],
		ArkoorDestination {
			total_amount: sat(100_000),
			policy: VtxoPolicy::new_pubkey(*RANDOM_PK),
		},
		VtxoPolicy::new_pubkey(pk1),
	).unwrap();
	let builder2 = ArkoorPackageBuilder::new_single_output(
		[vtxo.clone()],
		ArkoorDestination {
			total_amount: sat(200_000), // other amount
			policy: VtxoPolicy::new_pubkey(*RANDOM_PK),
		},
		VtxoPolicy::new_pubkey(pk1),
	).unwrap();
	let builder3 = ArkoorPackageBuilder::new_single_output(
		[vtxo.clone()],
		ArkoorDestination {
			total_amount: sat(100_000),
			policy: VtxoPolicy::new_pubkey(*RANDOM_PK),
		},
		VtxoPolicy::new_pubkey(pk2), // other change pk
	).unwrap();

	// And the corresponding requests to the server
	let sign_cosign_request = |builder: ArkoorPackageBuilder<_>| {
		let cosign_request = builder
			.generate_user_nonces(&[vtxo_keypair]).unwrap()
			.cosign_request();
		protos::ArkoorPackageCosignRequest::from(cosign_request)
	};

	let req1 = sign_cosign_request(builder1);
	let req2 = sign_cosign_request(builder2);
	let req3 = sign_cosign_request(builder3);

	// Create 3 rpc-clients so we can send 3 requests in paralel
	let mut rpc1 = srv.get_public_rpc().await;
	let mut rpc2 = srv.get_public_rpc().await;
	let mut rpc3 = srv.get_public_rpc().await;

	let (r1, r2, r3)  = tokio::join!(
		rpc1.request_arkoor_cosign(req1.clone()),
		rpc2.request_arkoor_cosign(req2.clone()),
		rpc3.request_arkoor_cosign(req3.clone()),
	);

	let succeeded = match (r1, r2, r3) {
		(Ok(_), Err(_), Err(_)) => 1,
		(Err(_), Ok(_), Err(_)) => 2,
		(Err(_), Err(_), Ok(_)) => 3,
		(a, b, c) => panic!("Only one request should succeed {:?}, {:?}, {:?}", a, b, c),
	};

	// Make the same set of requests again, this time in sequence to avoid the flux lock
	// We want idempotency
	let r1 = rpc1.request_arkoor_cosign(req1.clone()).await;
	let r2 = rpc2.request_arkoor_cosign(req2.clone()).await;
	let r3 = rpc3.request_arkoor_cosign(req3.clone()).await;

	match (r1, r2, r3) {
		(Ok(_), Err(_), Err(_)) => assert_eq!(succeeded, 1, "Different requests succeeded"),
		(Err(_), Ok(_), Err(_)) => assert_eq!(succeeded, 2, "Different requests succeeded"),
		(Err(_), Err(_), Ok(_)) => assert_eq!(succeeded, 3, "Different requests succeeded"),
		(a, b, c) => panic!("Only one request should succeed {:?}, {:?}, {:?}", a, b, c),
	}
}

/// The server refuses to cosign an arkoor whose input vtxo has expired.
///
/// The request is built by hand: bark itself no longer selects expired vtxos
/// as arkoor inputs, so `send_oor` cannot reach this server check.
#[tokio::test]
async fn reject_expired_arkoor_cosign() {
	let ctx = TestContext::new("server/reject_expired_arkoor_cosign").await;
	let srv = ctx.captaind("server").funded(btc(10)).create().await;

	let bark = ctx.bark("bark".to_string(), &srv).funded(sat(1_000_000)).create().await;
	bark.board(sat(800_000)).await;
	ctx.generate_blocks(BOARD_CONFIRMATIONS).await;

	let bark_client = bark.client().await;
	bark_client.maintenance().await.unwrap();

	let bare_vtxo = bark_client.vtxos().await
		.unwrap().into_iter().next().unwrap().vtxo;
	let vtxo_keypair = bark_client.pubkey_keypair(&bare_vtxo.user_pubkey().unwrap()).await
		.unwrap().unwrap().1;
	let vtxo = bark_client.get_full_vtxo(bare_vtxo.id()).await.unwrap();
	let change_pk = bark_client.derive_store_next_keypair().await.unwrap().0.public_key();

	let builder = ArkoorPackageBuilder::new_single_output(
		[vtxo.clone()],
		ArkoorDestination {
			total_amount: sat(100_000),
			policy: VtxoPolicy::new_pubkey(*RANDOM_PK),
		},
		VtxoPolicy::new_pubkey(change_pk),
	).unwrap();
	let cosign_request = protos::ArkoorPackageCosignRequest::from(
		builder.generate_user_nonces(&[vtxo_keypair]).unwrap().cosign_request(),
	);

	// Let the vtxo expire before the server sees the request.
	let height = ctx.generate_blocks(srv.config().vtxo_lifetime.to_u32() + 1).await;
	srv.bitcoind().wait_for_blockheight(height).await;

	let mut rpc = srv.get_public_rpc().await;
	let err = rpc.request_arkoor_cosign(cosign_request).await.unwrap_err();
	assert!(err.message().contains("expired"), "unexpected error: {}", err.message());
}

/// A client that lost the response to an arkoor cosign request sends the same
/// request again. The server marked the input as spent the first time, so it
/// must cosign again even when the input has expired since.
#[tokio::test]
async fn arkoor_cosign_is_replayed_after_input_expiry() {
	let ctx = TestContext::new("server/arkoor_cosign_is_replayed_after_input_expiry").await;
	let srv = ctx.captaind("server").funded(btc(10)).create().await;
	let mut rpc = srv.get_public_rpc().await;

	// The wallet only provides the vtxo and its key; the test talks to the server itself.
	let bark = ctx.bark("bark", &srv).funded(sat(500_000)).create().await;
	let input_ids = bark.board_and_confirm_and_register(&ctx, sat(100_000)).await;
	let client = bark.client().await;
	let input = client.get_full_vtxo(input_ids[0]).await.unwrap();
	let key = client.get_vtxo_key(&input).await.unwrap();

	let cosign = async |rpc: &mut ArkClient| {
		let policy = VtxoPolicy::new_pubkey(*RANDOM_PK);
		let builder = ArkoorPackageBuilder::new_claim_all([input.clone()], policy)
			.unwrap().generate_user_nonces(&[key]).unwrap();
		rpc.request_arkoor_cosign(
			protos::ArkoorPackageCosignRequest::from(builder.cosign_request()),
		).await
	};
	cosign(&mut rpc).await.expect("the first request is cosigned");

	let height = ctx.generate_blocks(srv.config().vtxo_lifetime.to_u32() + 1).await;
	srv.wait_for_sync_height(height).await;

	cosign(&mut rpc).await.expect("the repeated request is cosigned again");
}

/// A request that spends the same input into another HTLC is not a replay of
/// the request the server cosigned, whatever the server compares to tell.
#[tokio::test]
async fn arkoor_cosign_replay_with_other_htlc_output_is_refused() {
	let ctx = TestContext::new(
		"server/arkoor_cosign_replay_with_other_htlc_output_is_refused",
	).await;
	let srv = ctx.captaind("server").funded(btc(10)).create().await;
	let mut rpc = srv.get_public_rpc().await;

	// The wallet only provides the vtxo and its key; the test talks to the server itself.
	let bark = ctx.bark("bark", &srv).funded(sat(500_000)).create().await;
	let input_ids = bark.board_and_confirm_and_register(&ctx, sat(100_000)).await;
	let client = bark.client().await;
	let input = client.get_full_vtxo(input_ids[0]).await.unwrap();
	let key = client.get_vtxo_key(&input).await.unwrap();

	let tip = BlockHeight::new(ctx.bitcoind().get_block_count().await as u32);
	let payment_hash = ark::lightning::Preimage::random().compute_payment_hash();
	let cosign = async |rpc: &mut ArkClient, htlc_expiry: BlockHeight| {
		let policy = VtxoPolicy::new_htlc(
			*RANDOM_PK, key.public_key(), payment_hash, htlc_expiry, input.exit_delta(),
		).unwrap();
		let builder = ArkoorPackageBuilder::new_claim_all([input.clone()], policy)
			.unwrap().generate_user_nonces(&[key]).unwrap();
		rpc.request_arkoor_cosign(
			protos::ArkoorPackageCosignRequest::from(builder.cosign_request()),
		).await
	};

	let htlc_expiry = tip + BlockDelta::new(10);
	cosign(&mut rpc, htlc_expiry).await.expect("the first request is cosigned");

	// The same input and amount, but an HTLC that the server would never cosign.
	cosign(&mut rpc, tip).await.expect_err("an HTLC that expired already is refused");
	// Nor one that it would cosign for an input that is not spent yet.
	cosign(&mut rpc, htlc_expiry + BlockDelta::new(1)).await
		.expect_err("another HTLC for a spent input is refused");

	cosign(&mut rpc, htlc_expiry).await.expect("the first request is cosigned again");
}

/// A client that lost the response to an arkoor cosign request with an HTLC
/// output sends the same request again. The server marked the inputs as spent
/// the first time, so it must cosign again even when the HTLC has expired
/// since.
#[tokio::test]
async fn arkoor_cosign_with_htlc_output_is_replayed_after_htlc_expiry() {
	let ctx = TestContext::new(
		"server/arkoor_cosign_with_htlc_output_is_replayed_after_htlc_expiry",
	).await;
	let srv = ctx.captaind("server").funded(btc(10)).create().await;
	let mut rpc = srv.get_public_rpc().await;

	// The wallet only provides the vtxos and their keys; the test talks to the server itself.
	let bark = ctx.bark("bark", &srv).funded(sat(500_000)).create().await;
	let lost_ids = bark.board_and_confirm_and_register(&ctx, sat(100_000)).await;
	let fresh_ids = bark.board_and_confirm_and_register(&ctx, sat(100_000)).await;
	let client = bark.client().await;
	let lost_input = client.get_full_vtxo(lost_ids[0]).await.unwrap();
	let lost_key = client.get_vtxo_key(&lost_input).await.unwrap();
	let fresh_input = client.get_full_vtxo(fresh_ids[0]).await.unwrap();
	let fresh_key = client.get_vtxo_key(&fresh_input).await.unwrap();

	let tip = BlockHeight::new(ctx.bitcoind().get_block_count().await as u32);
	let htlc_expiry = tip + BlockDelta::new(2);
	let payment_hash = ark::lightning::Preimage::random().compute_payment_hash();
	let policy = VtxoPolicy::new_htlc(
		*RANDOM_PK, lost_key.public_key(), payment_hash, htlc_expiry, lost_input.exit_delta(),
	).unwrap();

	// The first response never reaches the client.
	let builder = ArkoorPackageBuilder::new_claim_all([lost_input.clone()], policy.clone())
		.unwrap().generate_user_nonces(&[lost_key]).unwrap();
	rpc.request_arkoor_cosign(protos::ArkoorPackageCosignRequest::from(builder.cosign_request()))
		.await.expect("the first request is cosigned");

	let tip = ctx.generate_blocks(3).await;
	srv.wait_for_sync_height(tip).await;

	// A request with this expiry that the server never cosigned is too late now.
	let builder = ArkoorPackageBuilder::new_claim_all([fresh_input], policy.clone())
		.unwrap().generate_user_nonces(&[fresh_key]).unwrap();
	let status = rpc.request_arkoor_cosign(
		protos::ArkoorPackageCosignRequest::from(builder.cosign_request()),
	).await.expect_err("a new request with an expired htlc is refused");
	assert!(status.message().contains("not past the chain tip"), "unexpected error: {status:?}");

	// The client sends the lost request again, with new nonces like bark does.
	let builder = ArkoorPackageBuilder::new_claim_all([lost_input], policy)
		.unwrap().generate_user_nonces(&[lost_key]).unwrap();
	let response = rpc.request_arkoor_cosign(
		protos::ArkoorPackageCosignRequest::from(builder.cosign_request()),
	).await.expect("the repeated request is cosigned again").into_inner();

	// The client now holds the HTLC, so it can take its money back.
	let response = ark::arkoor::package::ArkoorPackageCosignResponse::try_from(response).unwrap();
	let htlcs = builder.user_cosign(&[lost_key], response).unwrap().build_signed_vtxos();
	client.register_vtxo_transactions_with_server(&htlcs).await.unwrap();
	let refund_policy = VtxoPolicy::new_pubkey(lost_key.public_key());
	let builder = ArkoorPackageBuilder::new_htlc_refund(htlcs, refund_policy)
		.unwrap().generate_user_nonces(&[lost_key]).unwrap();
	rpc.request_htlc_refund_cosign(
		protos::ArkoorPackageCosignRequest::from(builder.cosign_request()),
	).await.expect("the HTLC can be refunded");
}

/// A claim or refund is exempt from the exit depth limit, because it ends a
/// contract. One that creates a new HTLC is not: that HTLC can be spent the
/// same way again, so such a chain would never have to stop.
#[tokio::test]
async fn htlc_spend_into_htlc_respects_exit_depth_limit() {
	let ctx = TestContext::new("server/htlc_spend_into_htlc_respects_exit_depth_limit").await;
	// A board vtxo is below this limit, the HTLC made from it is not.
	let srv = ctx.captaind("server").funded(btc(10)).cfg(|cfg| {
		cfg.max_vtxo_exit_depth = 2;
	}).create().await;
	let mut rpc = srv.get_public_rpc().await;

	// The wallet only provides the vtxo and its key; the test talks to the server itself.
	let bark = ctx.bark("bark", &srv).funded(sat(500_000)).create().await;
	let input_ids = bark.board_and_confirm_and_register(&ctx, sat(100_000)).await;
	let client = bark.client().await;
	let input = client.get_full_vtxo(input_ids[0]).await.unwrap();
	let key = client.get_vtxo_key(&input).await.unwrap();

	// Both parties of the contract are the same key.
	let tip = BlockHeight::new(ctx.bitcoind().get_block_count().await as u32);
	let preimage = ark::lightning::Preimage::random();
	let policy = VtxoPolicy::new_htlc(
		key.public_key(), key.public_key(), preimage.compute_payment_hash(),
		tip + BlockDelta::new(10), input.exit_delta(),
	).unwrap();

	let builder = ArkoorPackageBuilder::new_claim_all([input], policy.clone())
		.unwrap().generate_user_nonces(&[key]).unwrap();
	let response = rpc.request_arkoor_cosign(
		protos::ArkoorPackageCosignRequest::from(builder.cosign_request()),
	).await.expect("the htlc is cosigned").into_inner();
	let response = ark::arkoor::package::ArkoorPackageCosignResponse::try_from(response).unwrap();
	let htlcs = builder.user_cosign(&[key], response).unwrap().build_signed_vtxos();
	client.register_vtxo_transactions_with_server(&htlcs).await.unwrap();
	assert!(htlcs[0].exit_depth() >= srv.config().max_vtxo_exit_depth);

	let claim = async |rpc: &mut ArkClient, output: VtxoPolicy| {
		let builder = ArkoorPackageBuilder::new_htlc_claim(htlcs.clone(), output, preimage)
			.unwrap().generate_user_nonces(&[key]).unwrap();
		rpc.request_htlc_claim_cosign(protos::HtlcClaimCosignRequest {
			parts: protos::ArkoorPackageCosignRequest::from(builder.cosign_request()).parts,
			payment_preimage: preimage.to_vec(),
		}).await
	};

	let settlement = async |rpc: &mut ArkClient| {
		rpc.check_htlc_settlement(protos::CheckHtlcSettlementRequest {
			payment_hash: preimage.compute_payment_hash().to_vec(),
		}).await.expect("settlement check").into_inner().payment_preimage
	};

	let status = claim(&mut rpc, policy).await
		.expect_err("a claim into a new HTLC above the depth limit is refused");
	assert_eq!(status.code(), tonic::Code::InvalidArgument, "unexpected error: {status:?}");
	assert!(status.message().contains("exit depth"), "unexpected error: {status:?}");
	// The server does not hand out the preimage of a claim that it refused.
	assert_eq!(settlement(&mut rpc).await, None);

	claim(&mut rpc, VtxoPolicy::new_pubkey(key.public_key())).await
		.expect("a claim that ends the contract is exempt from the depth limit");
	// The payer of the HTLC gets the preimage from the server.
	assert_eq!(settlement(&mut rpc).await, Some(preimage.to_vec()));
}

/// The HTLC claim and refund RPCs replay a request like the generic arkoor
/// cosign does: a refund into a new HTLC is cosigned again after that HTLC
/// expired.
#[tokio::test]
async fn htlc_refund_into_htlc_is_replayed_after_htlc_expiry() {
	let ctx = TestContext::new("server/htlc_refund_into_htlc_is_replayed_after_htlc_expiry").await;
	let srv = ctx.captaind("server").funded(btc(10)).create().await;
	let mut rpc = srv.get_public_rpc().await;

	// The wallet only provides the vtxo and its key; the test talks to the server itself.
	let bark = ctx.bark("bark", &srv).funded(sat(500_000)).create().await;
	let input_ids = bark.board_and_confirm_and_register(&ctx, sat(100_000)).await;
	let client = bark.client().await;
	let input = client.get_full_vtxo(input_ids[0]).await.unwrap();
	let key = client.get_vtxo_key(&input).await.unwrap();

	let payment_hash = ark::lightning::Preimage::random().compute_payment_hash();
	let htlc_policy = |htlc_expiry: BlockHeight| VtxoPolicy::new_htlc(
		*RANDOM_PK, key.public_key(), payment_hash, htlc_expiry, input.exit_delta(),
	).unwrap();

	let tip = BlockHeight::new(ctx.bitcoind().get_block_count().await as u32);
	let builder = ArkoorPackageBuilder::new_claim_all(
		[input.clone()], htlc_policy(tip + BlockDelta::new(2)),
	).unwrap().generate_user_nonces(&[key]).unwrap();
	let response = rpc.request_arkoor_cosign(
		protos::ArkoorPackageCosignRequest::from(builder.cosign_request()),
	).await.expect("the htlc is cosigned").into_inner();
	let response = ark::arkoor::package::ArkoorPackageCosignResponse::try_from(response).unwrap();
	let htlcs = builder.user_cosign(&[key], response).unwrap().build_signed_vtxos();
	client.register_vtxo_transactions_with_server(&htlcs).await.unwrap();

	let tip = ctx.generate_blocks(3).await;
	srv.wait_for_sync_height(tip).await;

	// The refund goes into a new HTLC, and its response never reaches the client.
	let next_policy = htlc_policy(tip + BlockDelta::new(2));
	let refund = async |rpc: &mut ArkClient| {
		let builder = ArkoorPackageBuilder::new_htlc_refund(htlcs.clone(), next_policy.clone())
			.unwrap().generate_user_nonces(&[key]).unwrap();
		rpc.request_htlc_refund_cosign(
			protos::ArkoorPackageCosignRequest::from(builder.cosign_request()),
		).await
	};
	refund(&mut rpc).await.expect("the first refund is cosigned");

	let tip = ctx.generate_blocks(3).await;
	srv.wait_for_sync_height(tip).await;

	refund(&mut rpc).await.expect("the repeated refund is cosigned again");
}

/// The HTLC claim and refund RPCs cosign one contract at a time. A request
/// that mixes contracts is a bad request, so the client knows not to retry it.
#[tokio::test]
async fn htlc_refund_of_different_contracts_is_rejected() {
	let ctx = TestContext::new("server/htlc_refund_of_different_contracts_is_rejected").await;
	let srv = ctx.captaind("server").funded(btc(10)).create().await;
	let mut rpc = srv.get_public_rpc().await;

	// The wallet only provides the vtxos and their keys; the test talks to the server itself.
	let bark = ctx.bark("bark", &srv).funded(sat(500_000)).create().await;
	let mut input_ids = bark.board_and_confirm_and_register(&ctx, sat(100_000)).await;
	input_ids.extend(bark.board_and_confirm_and_register(&ctx, sat(100_000)).await);
	let client = bark.client().await;

	let tip = BlockHeight::new(ctx.bitcoind().get_block_count().await as u32);
	let htlc_expiry = tip + BlockDelta::new(2);

	// Two contracts that differ in their payment hash.
	let mut htlcs = Vec::new();
	let mut keys = Vec::new();
	for input_id in input_ids {
		let input = client.get_full_vtxo(input_id).await.unwrap();
		let key = client.get_vtxo_key(&input).await.unwrap();
		let payment_hash = ark::lightning::Preimage::random().compute_payment_hash();
		let policy = VtxoPolicy::new_htlc(
			*RANDOM_PK, key.public_key(), payment_hash, htlc_expiry, input.exit_delta(),
		).unwrap();

		let builder = ArkoorPackageBuilder::new_claim_all([input], policy)
			.unwrap().generate_user_nonces(&[key]).unwrap();
		let response = rpc.request_arkoor_cosign(
			protos::ArkoorPackageCosignRequest::from(builder.cosign_request()),
		).await.expect("the htlc is cosigned").into_inner();
		let response = ark::arkoor::package::ArkoorPackageCosignResponse::try_from(response).unwrap();
		let htlc = builder.user_cosign(&[key], response).unwrap().build_signed_vtxos();
		client.register_vtxo_transactions_with_server(&htlc).await.unwrap();
		htlcs.extend(htlc);
		keys.push(key);
	}

	let tip = ctx.generate_blocks(3).await;
	srv.wait_for_sync_height(tip).await;

	let refund_policy = VtxoPolicy::new_pubkey(keys[0].public_key());
	let builder = ArkoorPackageBuilder::new_htlc_refund(htlcs, refund_policy)
		.unwrap().generate_user_nonces(&keys).unwrap();
	let status = rpc.request_htlc_refund_cosign(
		protos::ArkoorPackageCosignRequest::from(builder.cosign_request()),
	).await.expect_err("a refund of two contracts in one request is refused");
	assert_eq!(status.code(), tonic::Code::InvalidArgument, "unexpected error: {status:?}");
	assert!(status.message().contains("same policy"), "unexpected error: {status:?}");
}

/// The claim exit delta of an HTLC is the time the server has to answer an
/// exit of an HTLC that was already spent, so the server sets a minimum.
#[tokio::test]
async fn htlc_output_with_short_claim_exit_delta_is_rejected() {
	let ctx = TestContext::new(
		"server/htlc_output_with_short_claim_exit_delta_is_rejected",
	).await;
	let srv = ctx.captaind("server").funded(btc(10)).create().await;
	let mut rpc = srv.get_public_rpc().await;

	// The wallet only provides the vtxo and its key; the test talks to the server itself.
	let bark = ctx.bark("bark", &srv).funded(sat(500_000)).create().await;
	let input_ids = bark.board_and_confirm_and_register(&ctx, sat(100_000)).await;
	let client = bark.client().await;
	let input = client.get_full_vtxo(input_ids[0]).await.unwrap();
	let key = client.get_vtxo_key(&input).await.unwrap();

	let tip = BlockHeight::new(ctx.bitcoind().get_block_count().await as u32);
	let htlc_expiry = tip + BlockDelta::new(10);
	let payment_hash = ark::lightning::Preimage::random().compute_payment_hash();
	let min_delta = srv.config().vtxo_exit_delta;
	let cosign = async |rpc: &mut ArkClient, claim_exit_delta: BlockDelta| {
		let policy = VtxoPolicy::new_htlc(
			*RANDOM_PK, key.public_key(), payment_hash, htlc_expiry, claim_exit_delta,
		).unwrap();
		let builder = ArkoorPackageBuilder::new_claim_all([input.clone()], policy)
			.unwrap().generate_user_nonces(&[key]).unwrap();
		rpc.request_arkoor_cosign(
			protos::ArkoorPackageCosignRequest::from(builder.cosign_request()),
		).await
	};

	let status = cosign(&mut rpc, min_delta.checked_sub(BlockDelta::new(1)).unwrap()).await
		.expect_err("a claim exit delta below the minimum is refused");
	assert_eq!(status.code(), tonic::Code::InvalidArgument, "unexpected error: {status:?}");
	assert!(status.message().contains("claim exit delta"), "unexpected error: {status:?}");

	cosign(&mut rpc, min_delta).await.expect("the minimum claim exit delta is cosigned");
}

#[tokio::test]
async fn double_spend_round() {
	require_bark_version!(> "0.5.0");

	let ctx = TestContext::new("server/double_spend_round").await;

	let srv = ctx.captaind("server").funded(btc(10)).create().await;
	let bark = ctx.bark("bark".to_string(), &srv).funded(sat(1_000_000)).create().await;
	bark.board(sat(800_000)).await;
	ctx.generate_blocks(BOARD_CONFIRMATIONS).await;

	let bark_client = bark.client().await;
	let [vtxo] = bark.vtxos().await.try_into().unwrap();

	/// This proxy submits every round payment twice. The second copy spends
	/// the same input under another cosign key, with an attestation of its
	/// own so that it gets past the attestation check.
	#[derive(Clone)]
	struct Proxy {
		vtxo: WalletVtxoInfo,
		wallet: Wallet,
		challenge: Arc<Mutex<Option<Challenge>>>,
	}
	#[async_trait::async_trait]
	impl captaind::proxy::ArkRpcProxy for Proxy {
		async fn subscribe_rounds(
			&self, upstream: &mut ArkClient, req: protos::Empty,
		) -> Result<Box<
			dyn Stream<Item = Result<protos::RoundEvent, tonic::Status>> + Unpin + Send + 'static
		>, tonic::Status> {
			let stream = upstream.subscribe_rounds(req).await?.into_inner();

			let shared = self.challenge.clone();

			let s = stream.inspect_ok(move |event| {
				if let Some(protos::round_event::Event::Attempt(m)) = &event.event {
					let challenge = Challenge::new(m.round_attempt_challenge.clone().try_into().unwrap());
					shared.try_lock().unwrap().replace(challenge);
				}
			});

			Ok(Box::new(s))
		}

		async fn submit_payment(
			&self, upstream: &mut ArkClient, mut req: protos::SubmitPaymentRequest,
		) -> Result<protos::SubmitPaymentResponse, tonic::Status> {
			let (mut c1, mut c2) = (upstream.clone(), upstream.clone());
			let res1 = c1.submit_payment(req.clone()).await;

			// avoid duplicate cosign key error
			req.vtxo_requests[0].cosign_pubkey = Vec::<u8>::from_hex(
				"028d887bb64dfea78040e7f94284245ea4468c003105d207f9b82cf8d6a66a9064",
			).unwrap();
			let vtxo_requests = req.vtxo_requests.iter().map(|r| {
				SignedVtxoRequest {
					vtxo: r.vtxo.clone().unwrap().try_into().unwrap(),
					cosign_pubkey: PublicKey::from_slice(&r.cosign_pubkey).unwrap(),
					nonces: vec![],
				}
			}).collect::<Vec<_>>();
			let (_, keypair) = self.wallet.pubkey_keypair(&self.vtxo.user_pubkey.unwrap()).await.unwrap().unwrap();
			let challenge = *self.challenge.lock().await.as_ref().unwrap();
			req.input_vtxos[0].attestation = RoundAttemptAttestation::new(
				challenge, self.vtxo.id, &vtxo_requests, &keypair,
			).serialize();
			let res2 = c2.submit_payment(req).await;

			assert!(res1.is_ok(), "first submission failed: {:?}", res1.as_ref().err());
			let err = res2.unwrap_err();
			assert!(err.message().contains(
				&format!("vtxo {} already registered", self.vtxo.id),
			), "err: {err}");
			Ok(res1.unwrap().into_inner())
		}
	}

	let proxy = Proxy {
		vtxo: vtxo.clone(),
		wallet: bark_client,
		challenge: Arc::new(Mutex::new(None)),
	};
	let proxy = srv.start_proxy_no_mailbox(proxy).await;
	bark.set_ark_url(&proxy.address).await;

	let mut l = srv.subscribe_log::<RoundUserVtxoAlreadyRegistered>();
	tokio::join!(
		srv.trigger_round(),
		bark.refresh_all(),
	);
	l.recv().wait_millis(2500).await;
}

#[tokio::test]
async fn test_participate_round_wrong_step() {
	require_bark_version!(> "0.5.0");

	let ctx = TestContext::new("server/test_participate_round_wrong_step").await;

	let srv = ctx.captaind("server").funded(btc(10)).create().await;
	let mut bark = ctx.bark("bark".to_string(), &srv).funded(sat(1_000_000)).create().await;
	bark.board(Amount::from_sat(800_000)).await;
	ctx.generate_blocks(BOARD_CONFIRMATIONS).await;

	/// This proxy will send a `provide_vtxo_signatures` req instead of `submit_payment` one
	#[derive(Clone)]
	struct ProxyA;
	#[async_trait::async_trait]
	impl captaind::proxy::ArkRpcProxy for ProxyA {
		async fn submit_payment(
			&self, upstream: &mut ArkClient, _req: protos::SubmitPaymentRequest,
		) -> Result<protos::SubmitPaymentResponse, tonic::Status> {
			upstream.provide_vtxo_signatures(protos::VtxoSignaturesRequest {
				pubkey: RANDOM_PK.serialize().to_vec(), signatures: vec![]
			}).await?;
			Ok(protos::SubmitPaymentResponse {
				unlock_hash: rand::random::<[u8; 32]>().to_vec(),
			})
		}
	}

	let proxy = srv.start_proxy_no_mailbox(ProxyA).await;
	bark.set_ark_url(&proxy).await;
	let (err, _) = tokio::join!(
		async { bark.try_refresh_all_no_retry().await.unwrap_err().to_alt_string() },
		srv.trigger_round(),
	);
	assert!(err.contains("current step is payment registration"), "err: {err}");

	/// This proxy will send a `submit_payment` req instead of `provide_vtxo_signatures` one
	#[derive(Clone)]
	struct ProxyB;
	#[async_trait::async_trait]
	impl captaind::proxy::ArkRpcProxy for ProxyB {
		async fn provide_vtxo_signatures(
			&self, upstream: &mut ArkClient, _req: protos::VtxoSignaturesRequest,
		) -> Result<protos::Empty, tonic::Status> {
			upstream.submit_payment(protos::SubmitPaymentRequest {
				input_vtxos: vec![],
				vtxo_requests: vec![],
				#[allow(deprecated)]
				offboard_requests: vec![],
				unblinded_mailbox_id: None,
			}).await?;
			Ok(protos::Empty{})
		}
	}

	let proxy = srv.start_proxy_no_mailbox(ProxyB).await;
	bark.set_timeout(srv.max_round_delay());
	bark.set_ark_url(&proxy).await;
	let (err, _) = tokio::join!(
		async { bark.try_refresh_all_no_retry().await.expect_err("refresh should fail").to_alt_string() },
		srv.trigger_round(),
	);
	assert!(err.contains("Message arrived late or round was full."), "err: {err}");
}

#[tokio::test]
async fn bad_round_input() {
	require_bark_version!(> "0.5.0");

	let ctx = TestContext::new("server/bad_round_input").await;
	let srv = ctx.captaind("server").cfg(|cfg| {
		cfg.round_interval = Duration::from_secs(10000000);
		cfg.round_submit_time = Duration::from_secs(30);
	}).create().await;
	let bark = ctx.bark("bark", &srv).funded(btc(1)).create().await;
	bark.board_and_confirm_and_register(&ctx, btc(0.5)).await;
	let [vtxo] = bark.client().await.spendable_vtxos().await
		.unwrap().try_into().unwrap();

	let ark_info = srv.ark_info().await;
	let mut rpc = srv.get_public_rpc().await;
	let mut stream = rpc.subscribe_rounds(protos::Empty {}).await.unwrap().into_inner();
	srv.trigger_round().await;
	let challenge = loop {
		match stream.next().await.unwrap().unwrap() {
			protos::RoundEvent { event: Some(event) } => match event {
				protos::round_event::Event::Attempt(a) => {
					break Challenge::new(a.round_attempt_challenge.try_into().unwrap());
				},
				_ => {},
			},
			_ => panic!("unexpected msg"),
		}
	};

	// build some legit params
	let key = Keypair::new(&SECP, &mut bitcoin::secp256k1::rand::thread_rng());
	let key2 = Keypair::new(&SECP, &mut bitcoin::secp256k1::rand::thread_rng());
	let vtxo_req = SignedVtxoRequest {
		vtxo: VtxoRequest {
			amount: Amount::from_sat(1000),
			policy: VtxoPolicy::new_pubkey(key.public_key()),
		},
		cosign_pubkey: key2.public_key(),
		nonces: vec![],
	};

	let input = protos::InputVtxo {
		vtxo_id: vtxo.id().to_bytes().to_vec(),
		attestation: RoundAttemptAttestation::new(
			challenge, vtxo.id(), &[vtxo_req.clone()], &key,
		).serialize(),
	};

	// let's fire some bad attempts

	info!("no inputs");
	let err = rpc.submit_payment(protos::SubmitPaymentRequest {
		input_vtxos: vec![],
		vtxo_requests: vec![protos::SignedVtxoRequest {
			vtxo: Some(protos::VtxoRequest {
				amount: vtxo_req.vtxo.amount.to_sat(),
				policy: vtxo_req.vtxo.policy.serialize(),
			}),
			cosign_pubkey: vtxo_req.cosign_pubkey.serialize().to_vec(),
			public_nonces: iter::repeat({
				let (_sec, pb) = musig::nonce_pair(&key);
				pb.serialize().to_vec()
			}).take(ark_info.nb_round_nonces as usize).collect(),
		}],
		#[allow(deprecated)]
		offboard_requests: vec![],
		unblinded_mailbox_id: None,
	}).ready().await.unwrap_err();
	assert_eq!(err.code(), tonic::Code::InvalidArgument, "[{}]: {}", err.code(), err.message());
	let err = rpc.submit_payment(protos::SubmitPaymentRequest {
		input_vtxos: vec![],
		vtxo_requests: vec![],
		#[allow(deprecated)]
		offboard_requests: vec![],
		unblinded_mailbox_id: None,
	}).ready().await.unwrap_err();
	assert_eq!(err.code(), tonic::Code::InvalidArgument, "[{}]: {}", err.code(), err.message());

	info!("no outputs");
	let err = rpc.submit_payment(protos::SubmitPaymentRequest {
		input_vtxos: vec![input.clone()],
		vtxo_requests: vec![],
		#[allow(deprecated)]
		offboard_requests: vec![],
		unblinded_mailbox_id: None,
	}).ready().await.unwrap_err();
	assert_eq!(err.code(), tonic::Code::InvalidArgument, "[{}]: {}", err.code(), err.message());
	assert!(err.message().contains("invalid request: no outputs"),
		"[{}]: {}", err.code(), err.message(),
	);

	info!("too many inputs");
	let err = rpc.submit_payment(protos::SubmitPaymentRequest {
		input_vtxos: vec![input.clone(); server_rpc::MAX_NB_ROUND_PARTICIPATION_INPUTS + 1],
		vtxo_requests: vec![],
		#[allow(deprecated)]
		offboard_requests: vec![],
		unblinded_mailbox_id: None,
	}).ready().await.unwrap_err();
	assert_eq!(err.code(), tonic::Code::InvalidArgument, "[{}]: {}", err.code(), err.message());
	assert!(err.message().contains("too many inputs"), "[{}]: {}", err.code(), err.message());

	info!("too many delegated inputs");
	let err = rpc.submit_round_participation(protos::RoundParticipationRequest {
		input_vtxos: vec![input.clone(); server_rpc::MAX_NB_ROUND_PARTICIPATION_INPUTS + 1],
		vtxo_requests: vec![protos::VtxoRequest {
			amount: vtxo_req.vtxo.amount.to_sat(),
			policy: vtxo_req.vtxo.policy.serialize(),
		}],
		unblinded_mailbox_id: None,
		scheduled_height: None,
		cosigner_strategy: None,
	}).ready().await.unwrap_err();
	assert_eq!(err.code(), tonic::Code::InvalidArgument, "[{}]: {}", err.code(), err.message());
	assert!(err.message().contains("too many inputs"), "[{}]: {}", err.code(), err.message());

	info!("unknown input");
	let fake_vtxo = VtxoId::from_slice(&rand::random::<[u8; 36]>()[..]).unwrap();
	let fake_input = protos::InputVtxo {
		vtxo_id: fake_vtxo.to_bytes().to_vec(),
		attestation: RoundAttemptAttestation::new(
			challenge, vtxo.id(), &[vtxo_req.clone()], &key,
		).serialize(),
	};
	let err = rpc.submit_payment(protos::SubmitPaymentRequest {
		input_vtxos: vec![fake_input],
		vtxo_requests: vec![protos::SignedVtxoRequest {
			vtxo: Some(protos::VtxoRequest {
				amount: vtxo_req.vtxo.amount.to_sat(),
				policy: vtxo_req.vtxo.policy.serialize(),
			}),
			cosign_pubkey: vtxo_req.cosign_pubkey.serialize().to_vec(),
			public_nonces: iter::repeat({
				let (_sec, pb) = musig::nonce_pair(&key);
				pb.serialize().to_vec()
			}).take(ark_info.nb_round_nonces as usize).collect(),
		}],
		#[allow(deprecated)]
		offboard_requests: vec![],
		unblinded_mailbox_id: None,
	}).ready().await.unwrap_err();
	assert_eq!(err.code(), tonic::Code::NotFound, "[{}]: {}", err.code(), err.message());
	assert_eq!(err.metadata().get("identifiers").unwrap().to_str().unwrap(), fake_vtxo.to_string());

	info!("unusable input with someone else's attestation");
	let db_client = ctx.postgres_manager().database_client(Some(&srv.config().postgres.name)).await;
	db_client.execute(
		"UPDATE vtxo SET banned_until_height = 1000000, updated_at = NOW() WHERE vtxo_id = $1",
		&[&vtxo.id().to_string()],
	).await.unwrap();
	let err = rpc.submit_payment(protos::SubmitPaymentRequest {
		input_vtxos: vec![input.clone()],
		vtxo_requests: vec![protos::SignedVtxoRequest {
			vtxo: Some(protos::VtxoRequest {
				amount: vtxo_req.vtxo.amount.to_sat(),
				policy: vtxo_req.vtxo.policy.serialize(),
			}),
			cosign_pubkey: vtxo_req.cosign_pubkey.serialize().to_vec(),
			public_nonces: iter::repeat({
				let (_sec, pb) = musig::nonce_pair(&key);
				pb.serialize().to_vec()
			}).take(ark_info.nb_round_nonces as usize).collect(),
		}],
		#[allow(deprecated)]
		offboard_requests: vec![],
		unblinded_mailbox_id: None,
	}).ready().await.unwrap_err();
	// the state of the input is only told to its owner
	assert!(err.message().contains("attestation is invalid"), "[{}]: {}", err.code(), err.message());
	assert!(err.metadata().get("identifiers").is_none(), "[{}]: {}", err.code(), err.message());
}

#[tokio::test]
async fn delegated_round_refuses_invalid_attestation() {
	let ctx = TestContext::new("server/delegated_round_refuses_invalid_attestation").await;
	let srv = ctx.captaind("server").cfg(|cfg| {
		cfg.round_interval = Duration::from_secs(10000000);
	}).create().await;
	let bark = ctx.bark("bark", &srv).funded(btc(1)).create().await;
	bark.board_and_confirm_and_register(&ctx, btc(0.5)).await;
	let wallet = bark.client().await;
	let [vtxo] = wallet.spendable_vtxos().await.unwrap().try_into().unwrap();
	let (_, vtxo_key) = wallet.pubkey_keypair(&vtxo.user_pubkey().unwrap()).await
		.unwrap().unwrap();

	let outputs = [VtxoRequest {
		amount: vtxo.amount(),
		policy: VtxoPolicy::new_pubkey(vtxo_key.public_key()),
	}];
	let request = |attestation: DelegatedRoundParticipationAttestation| {
		protos::RoundParticipationRequest {
			input_vtxos: vec![protos::InputVtxo {
				vtxo_id: vtxo.id().to_bytes().to_vec(),
				attestation: attestation.serialize(),
			}],
			vtxo_requests: outputs.iter().map(protos::VtxoRequest::from).collect(),
			unblinded_mailbox_id: None,
			scheduled_height: None,
			cosigner_strategy: None,
		}
	};
	let mut rpc = srv.get_public_rpc().await;

	info!("attestation from a key that does not own the input");
	let other_key = Keypair::new(&SECP, &mut thread_rng());
	let err = rpc.submit_round_participation(request(
		DelegatedRoundParticipationAttestation::new(vtxo.id(), &outputs, &other_key),
	)).await.unwrap_err();
	assert_eq!(err.code(), tonic::Code::InvalidArgument, "[{}]: {}", err.code(), err.message());
	assert!(
		err.message().contains(&format!("attestation for vtxo {} failed", vtxo.id())),
		"[{}]: {}", err.code(), err.message(),
	);

	info!("attestation from the owner for other outputs");
	let other_outputs = [VtxoRequest {
		amount: vtxo.amount(),
		policy: VtxoPolicy::new_pubkey(other_key.public_key()),
	}];
	let err = rpc.submit_round_participation(request(
		DelegatedRoundParticipationAttestation::new(vtxo.id(), &other_outputs, &vtxo_key),
	)).await.unwrap_err();
	assert_eq!(err.code(), tonic::Code::InvalidArgument, "[{}]: {}", err.code(), err.message());
	assert!(
		err.message().contains(&format!("attestation for vtxo {} failed", vtxo.id())),
		"[{}]: {}", err.code(), err.message(),
	);

	info!("attestation from the owner for these outputs");
	rpc.submit_round_participation(request(
		DelegatedRoundParticipationAttestation::new(vtxo.id(), &outputs, &vtxo_key),
	)).await.unwrap();
}

#[tokio::test]
async fn reject_dust_vtxo_request() {
	require_bark_version!(> "0.5.0");

	let ctx = TestContext::new("server/reject_dust_vtxo_request").await;
	let srv = ctx.captaind("server").create().await;

	let mut bark = ctx.bark("bark", &srv).funded(sat(1_000_000)).create().await;

	bark.board_all_and_confirm_and_register(&ctx).await;

	let bark_client = bark.client().await;

	let [vtxo] = bark.vtxos().await.try_into().unwrap();

	#[derive(Clone)]
	struct Proxy {
		vtxo: WalletVtxoInfo,
		wallet: Wallet,
		challenge:  Arc<Mutex<Option<Challenge>>>
	}
	#[async_trait::async_trait]
	impl captaind::proxy::ArkRpcProxy for Proxy {
		async fn subscribe_rounds(
			&self, upstream: &mut ArkClient, req: protos::Empty,
		) -> Result<Box<
			dyn Stream<Item = Result<protos::RoundEvent, tonic::Status>> + Unpin + Send + 'static
		>, tonic::Status> {
			let stream = upstream.subscribe_rounds(req).await?.into_inner();

			let shared = self.challenge.clone();

			let s = stream.inspect_ok(move |event| {
				if let Some(protos::round_event::Event::Attempt(m)) = &event.event {
					let challenge = Challenge::new(m.round_attempt_challenge.clone().try_into().unwrap());
					shared.try_lock().unwrap().replace(challenge);
				}
			});

			Ok(Box::new(s))
		}

		// Proxy alters the request to make it vtxo request subdust but correctly signed
		async fn submit_payment(
			&self, upstream: &mut ArkClient, mut req: protos::SubmitPaymentRequest,
		) -> Result<protos::SubmitPaymentResponse, tonic::Status> {
			req.vtxo_requests[0].vtxo.as_mut().unwrap().amount = P2TR_DUST_SAT - 1;

			let vtxo_requests = req.vtxo_requests.iter().map(|r| {
				SignedVtxoRequest {
					vtxo: r.vtxo.clone().unwrap().try_into().unwrap(),
					cosign_pubkey: PublicKey::from_slice(&r.cosign_pubkey).unwrap(),
					nonces: vec![],
				}
			}).collect::<Vec<_>>();

			// Spending input boarded with first derivation
			let (_, keypair) = self.wallet.pubkey_keypair(&self.vtxo.user_pubkey.unwrap()).await.unwrap().unwrap();

			let challenge = *self.challenge.lock().await.as_ref().unwrap();
			req.input_vtxos.get_mut(0).unwrap().attestation = RoundAttemptAttestation::new(
				challenge, self.vtxo.id, &vtxo_requests, &keypair,
			).serialize();

			Ok(upstream.submit_payment(req).await?.into_inner())
		}
	}

	let proxy = Proxy {
		vtxo: vtxo.clone(),
		wallet: bark_client,
		challenge: Arc::new(Mutex::new(None)),
	};
	let proxy = srv.start_proxy_no_mailbox(proxy).await;

	bark.set_ark_url(&proxy.address).await;

	bark.set_timeout(srv.max_round_delay());
	let (err, _) = tokio::join!(
		async { bark.try_refresh_all_no_retry().await.unwrap_err() },
		srv.trigger_round(),
	);
	assert!(err.to_alt_string().contains(
		"bad user input: vtxo amount must be at least 0.00000330 BTC",
	), "err: {err:#}");
}

#[tokio::test]
async fn run_two_captainds() {
	let ctx = TestContext::new("server/run_two_captainds").await;
	let _srv1 = ctx.captaind("server1").create().await;
	let _srv2 = ctx.captaind("server2").create().await;
}

#[tokio::test]
async fn captaind_config_change(){
	require_bark_version!(> "0.5.0");

	let ctx = TestContext::new("server/captaind_config_change").await;
	let srv = ctx.captaind("server").cfg(|cfg| {
		cfg.vtxo_exit_delta = BlockDelta::new(12);
	}).create().await;
	ctx.fund_captaind(&srv, btc(10)).await;
	let bark1 = ctx.bark("bark1", &srv).create().await;
	let bark2 = ctx.bark("bark2", &srv).create().await;
	ctx.fund_bark(&bark1, sat(1_000_000)).await;
	ctx.fund_bark(&bark2, sat(1_000_000)).await;

	bark2.board(sat(800_000)).await;
	bark1.board(sat(200_000)).await;
	ctx.generate_blocks(BOARD_CONFIRMATIONS).await;
	ctx.refresh_all(&srv, &[&bark1]).await;
	ctx.generate_blocks(ROUND_CONFIRMATIONS).await;

	srv.stop().await.unwrap();

	srv.config_mut().vtxo_exit_delta = BlockDelta::new(24);
	srv.config_mut().round_interval = Duration::from_secs(3600);

	srv.start().await.unwrap();

	bark1.set_ark_url(&srv).await;
	bark2.set_ark_url(&srv).await;

	// old vtxos still have the same exit_delta

	let vtxos1 = bark1.vtxos().await;
	let vtxos2 = bark2.vtxos().await;
	assert_eq!(vtxos1[0].exit_delta, BlockDelta::new(12));
	assert_eq!(vtxos2[0].exit_delta, BlockDelta::new(12));
	assert_eq!(srv.config().vtxo_exit_delta, BlockDelta::new(24));

	// transactions still work

	bark2.send_oor(&bark1.address().await, sat(330_000)).await;
	ctx.refresh_all(&srv, &[&bark1]).await;
	ctx.generate_blocks(ROUND_CONFIRMATIONS).await;
	bark1.send_oor(&bark2.address().await, sat(350_000)).await;

	assert_eq!(bark1.spendable_balance().await, sat(180_000));
	assert_eq!(bark2.spendable_balance().await, sat(820_000));

	// new vtxo should have new exit_delta
	let new_vtxo = bark1.vtxos().await;
	assert_eq!(new_vtxo[0].exit_delta, BlockDelta::new(24));
}

#[tokio::test]
async fn test_ephemeral_keys() {
	let ctx = TestContext::new("server/test_ephemeral_keys").await;
	let srv = ctx.new_server_with_cfg("server", None, |_| { }).await;
	let db = srv.database();

	let pubkey = srv.generate_ephemeral_cosign_key(secs(60)).await.unwrap().public_key();
	assert_eq!(srv.get_ephemeral_cosign_key(pubkey).await.unwrap().public_key(), pubkey);
	assert_eq!(srv.drop_ephemeral_cosign_key(pubkey).await.unwrap().public_key(), pubkey);
	assert!(db.read(async |t| t.fetch_ephemeral_tweak(pubkey).await).await.unwrap().is_none());
	assert!(db.write(async |t| t.drop_ephemeral_tweak(pubkey).await).await.unwrap().is_none());

	// let's expire one
	let pubkey = srv.generate_ephemeral_cosign_key(secs(1)).await.unwrap().public_key();
	assert_eq!(srv.get_ephemeral_cosign_key(pubkey).await.unwrap().public_key(), pubkey);
	tokio::time::sleep(Duration::from_millis(1500)).await;
	// to trigger the cleanup
	let _ = srv.generate_ephemeral_cosign_key(secs(1)).await.unwrap().public_key();
	assert!(db.read(async |t| t.fetch_ephemeral_tweak(pubkey).await).await.unwrap().is_none());
	assert!(db.write(async |t| t.drop_ephemeral_tweak(pubkey).await).await.unwrap().is_none());
}

#[tokio::test]
async fn test_cosign_vtxo_tree() {
	let ctx = TestContext::new("server/test_cosign_vtxo_tree").await;
	let srv = ctx.new_server_with_cfg("server", None, |_| { }).await;

	let expiry = BlockHeight::new(100_000);
	let exit_delta = srv.ark_info().vtxo_exit_delta;

	let vtxo_key = Keypair::from_str("b44d09e86c02df6b57b6e92ac1c63b72c8781d5ed90d6f42073e4f47945d9e0d").unwrap();
	let policy = VtxoPolicy::new_pubkey(vtxo_key.public_key());
	let vtxos = (1..5).map(|i| VtxoRequest {
		amount: Amount::from_sat(1000 * i),
		policy: policy.clone(),
	}).collect::<Vec<_>>();

	let user_cosign_key = Keypair::from_str("5255d132d6ec7d4fc2a41c8f0018bb14343489ddd0344025cc60c7aa2b3fda6a").unwrap();
	let user_cosign_pubkey = user_cosign_key.public_key();
	let unlock_preimge = rand::random::<UnlockPreimage>();

	let server_pubkey = srv.server_pubkey();
	let server_cosign_pubkey = srv.generate_ephemeral_cosign_key(secs(60)).await.unwrap().public_key();

	let builder = SignedTreeBuilder::new(
		vtxos.iter().cloned(), user_cosign_pubkey, unlock_preimge, expiry, server_pubkey,
		server_cosign_pubkey, exit_delta,
	).unwrap();

	let funding_tx = Transaction {
		version: transaction::Version::TWO,
		lock_time: absolute::LockTime::ZERO,
		input: vec![],
		output: vec![builder.funding_txout()],
	};
	let utxo = OutPoint::new(funding_tx.compute_txid(), 0);
	let builder = builder.set_utxo(utxo).generate_user_nonces(&user_cosign_key);
	let user_pub_nonces = builder.user_pub_nonces().to_vec();

	let cosign = srv.cosign_vtxo_tree(
		vtxos.iter().cloned(), user_cosign_pubkey, unlock_preimge, server_cosign_pubkey, expiry,
		utxo, user_pub_nonces,
	).await.unwrap();

	builder.verify_cosign_response(&cosign).unwrap();
	let tree = builder.build_tree(&cosign, &user_cosign_key).unwrap();

	let mut vtxos = tree.into_cached_tree().output_vtxos().collect::<Vec<_>>();
	for vtxo in vtxos.iter_mut() {
		let (ctx, req) = LeafVtxoCosignContext::new(vtxo, &funding_tx, &vtxo_key).unwrap();
		let resp = srv.cosign_hashlocked_leaf(&req, vtxo, &funding_tx).unwrap();
		assert!(ctx.finalize(vtxo, resp));
	}

}

#[tokio::test]
async fn leaf_cosign_refuses_non_hark_vtxo() {
	let ctx = TestContext::new("server/leaf_cosign_refuses_non_hark_vtxo").await;
	let srv = ctx.captaind("server").funded(btc(10)).create().await;

	let bark = ctx.bark("bark", &srv).funded(sat(1_000_000)).create().await;
	let bark2 = ctx.bark("bark2", &srv).create().await;

	bark.board(sat(800_000)).await;
	ctx.generate_blocks(BOARD_CONFIRMATIONS).await;
	ctx.refresh_all(&srv, &[&bark]).await;
	ctx.generate_blocks(ROUND_CONFIRMATIONS).await;

	// an arkoor send leaves a change VTXO whose chain anchor is the round
	// funding tx, but whose last genesis transition is not hash-locked
	bark.send_oor(bark2.address().await, sat(100_000)).await;
	let vtxo_id = bark.vtxo_ids().await[0];

	let key = Keypair::new(&SECP, &mut thread_rng());
	let (_sec_nonce, pub_nonce) = musig::nonce_pair(&key);
	let req = LeafVtxoCosignRequest { vtxo_id, pub_nonce };

	let mut rpc = srv.get_public_rpc().await;
	let err = rpc.request_leaf_vtxo_cosign(protos::LeafVtxoCosignRequest::from(req)).await
		.expect_err("leaf cosign of a non-hArk VTXO should be refused");
	assert_eq!(err.code(), tonic::Code::InvalidArgument, "unexpected error: {err:?}");
	assert!(err.message().contains("not a hArk leaf"), "unexpected message: {}", err.message());
}

#[tokio::test]
async fn should_refuse_oor_with_invalid_attestation() {
	let ctx = TestContext::new("server/should_refuse_oor_with_invalid_attestation").await;
	let srv = ctx.captaind("server").create().await;

	let bark = ctx.bark("bark", &srv).funded(sat(1_000_000)).create().await;
	let bark2 = ctx.bark("bark2", &srv).create().await;

	bark.board(sat(800_000)).await;
	ctx.generate_blocks(BOARD_CONFIRMATIONS).await;

	// Proxy that tampers with per-part ownership proofs
	#[derive(Clone)]
	struct TamperOwnershipProofs;
	#[async_trait::async_trait]
	impl captaind::proxy::ArkRpcProxy for TamperOwnershipProofs {
		async fn request_arkoor_cosign(
			&self, upstream: &mut ArkClient, mut req: protos::ArkoorPackageCosignRequest,
		) -> Result<protos::ArkoorPackageCosignResponse, tonic::Status> {
			for part in req.parts.iter_mut() {
				let wrong_key = Keypair::new(&SECP, &mut thread_rng());
				let vtxo_id = VtxoId::from_slice(&part.input_vtxo_id).unwrap();
				let outputs = part.outputs.iter()
					.map(|o| ArkoorDestination::try_from(o.clone()).unwrap())
					.collect::<Vec<_>>();
				part.attestation = ArkoorCosignAttestation::new(
					vtxo_id,
					&outputs.iter().collect::<Vec<_>>(),
					&wrong_key,
				).serialize().to_vec();
			}
			Ok(upstream.request_arkoor_cosign(req).await?.into_inner())
		}
	}

	let addr = bark2.address().await;

	// Wrong-key signature should be rejected
	let proxy = srv.start_proxy_no_mailbox(TamperOwnershipProofs).await;
	bark.set_ark_url(&proxy.address).await;

	let err = bark.try_send_oor(&addr, sat(100_000), true).await
		.expect_err("Server should refuse oor with wrong-key attestation").to_alt_string();
	assert!(err.contains("Invalid attestation"), "err: {err}");
}

#[tokio::test]
async fn should_refuse_ln_pay_with_invalid_attestation() {
	require_bark_version!(> "0.5.0");

	let ctx = TestContext::new("server/should_refuse_ln_pay_with_invalid_attestation").await;

	let lightningd = ctx.lightningd("lightningd").create().await;
	let srv = ctx.captaind("server").lightningd(&lightningd).create().await;

	let bark = ctx.bark("bark", &srv).funded(sat(1_000_000)).create().await;

	bark.board(sat(800_000)).await;
	ctx.generate_blocks(BOARD_CONFIRMATIONS).await;

	// Proxy that tampers with per-part ownership proofs
	#[derive(Clone)]
	struct TamperOwnershipProofs;
	#[async_trait::async_trait]
	impl captaind::proxy::ArkRpcProxy for TamperOwnershipProofs {
		async fn request_lightning_pay_htlc_cosign(
			&self, upstream: &mut ArkClient, mut req: protos::LightningPayHtlcCosignRequest,
		) -> Result<protos::ArkoorPackageCosignResponse, tonic::Status> {
			for part in req.parts.iter_mut() {
				let wrong_key = Keypair::new(&SECP, &mut thread_rng());
				let vtxo_id = VtxoId::from_slice(&part.input_vtxo_id).unwrap();
				let outputs = part.outputs.iter()
					.map(|o| ArkoorDestination::try_from(o.clone()).unwrap())
					.collect::<Vec<_>>();
				part.attestation = ArkoorCosignAttestation::new(
					vtxo_id,
					&outputs.iter().collect::<Vec<_>>(),
					&wrong_key,
				).serialize().to_vec();
			}
			Ok(upstream.request_lightning_pay_htlc_cosign(req).await?.into_inner())
		}
	}

	// Wrong-key signature should be rejected
	let proxy = srv.start_proxy_no_mailbox(TamperOwnershipProofs).await;
	bark.set_ark_url(&proxy.address).await;

	let invoice = lightningd.invoice(Some(sat(100_000)), "test invoice", "test").await;

	let err = bark.try_pay_lightning(&invoice, None, false).await
		.expect_err("Server should refuse ln pay with wrong-key attestation").to_alt_string();
	assert!(err.contains("Invalid attestation"), "err: {err}");
}

#[tokio::test]
async fn should_refuse_oor_input_vtxo_that_is_being_exited() {
	let ctx = TestContext::new("server/should_refuse_oor_input_vtxo_that_is_being_exited").await;
	// the watchmand marks the exited vtxo, which makes the server refuse it
	let srv = ctx.captaind("server").watchmand().create().await;

	let bark = ctx.bark("bark", &srv).funded(sat(1_000_000)).create().await;
	let bark2 = ctx.bark("bark2", &srv).create().await;


	bark.board(sat(400_000)).await;
	bark.board(sat(400_000)).await;
	ctx.generate_blocks(BOARD_CONFIRMATIONS).await;

	// We created 2 vtxos, exit A so wallet will be able to spend B. But then we tweak the request to try spending A.
	let [vtxo_a, _vtxo_b] = bark.vtxos().await.try_into().unwrap();

	bark.start_exit_vtxos(&[vtxo_a.id]).await;
	complete_exit(&ctx, &bark).await;

	bark.claim_all_exits(bark.get_onchain_address().await).await;
	ctx.generate_blocks(1).await;

	assert_eq!(bark.onchain_balance().await, sat(596_429));

	#[derive(Clone)]
	struct Proxy(Wallet, WalletVtxoInfo);
	#[async_trait::async_trait]
	impl captaind::proxy::ArkRpcProxy for Proxy {
		async fn request_arkoor_cosign(
			&self, upstream: &mut ArkClient, mut req: protos::ArkoorPackageCosignRequest,
		) -> Result<protos::ArkoorPackageCosignResponse, tonic::Status> {
			let (_, keypair) = self.0.pubkey_keypair(&self.1.user_pubkey.unwrap()).await.unwrap().unwrap();

			let outputs = req.parts[0].outputs.iter()
				.chain(&req.parts[0].isolated_outputs)
				.map(|o| ArkoorDestination::try_from(o.clone()).unwrap())
				.collect::<Vec<_>>();
			let output_refs = outputs.iter().collect::<Vec<_>>();

			let sig = ArkoorCosignAttestation::new(self.1.id, &output_refs, &keypair);

			req.parts[0].input_vtxo_id = self.1.id.to_bytes().to_vec();
			req.parts[0].attestation = sig.serialize().to_vec();
			Ok(upstream.request_arkoor_cosign(req).await?.into_inner())
		}
	}

	let proxy = srv.start_proxy_no_mailbox(
		Proxy(bark.client().await, vtxo_a.clone())
	).await;

	bark.set_ark_url(&proxy.address).await;

	let err = bark.try_send_oor(&bark2.address().await, sat(100_000), false).await
		.expect_err("Server should refuse oor").to_alt_string();
	assert!(err.contains(
		&format!("bad user input: vtxo {} has exited onchain", vtxo_a.id)
	), "err: {err}");
}

#[tokio::test]
async fn mailbox_post_and_process_with_auth() {
	let ctx = TestContext::new("server/mailbox_post_and_process_with_auth").await;
	let srv = ctx.captaind("server").create().await;

	let bark = ctx.bark("bark", &srv).funded(sat(1_000_000)).create().await;

	let _board = bark.board(sat(400_000)).await;
	ctx.generate_blocks(BOARD_CONFIRMATIONS).await;

	let bark2 = ctx.bark("bark2", &srv).create().await;
	let bark2_mailbox_kp = bark2.client().await.mailbox_keypair();

	let mut mb_rpc = srv.get_mailbox_public_rpc().await;

	let mailbox_id = MailboxIdentifier::from_pubkey(bark2_mailbox_kp.public_key());
	let unblinded_id = mailbox_id.serialize();
	let expiry_ok = jiff::Timestamp::now() + Duration::from_secs(60);
	let mailbox_auth = MailboxAuthorization::new(&bark2_mailbox_kp, expiry_ok);
	let authorization = Some(mailbox_auth.serialize().to_vec());

	let read_mailbox = protos::mailbox_server::MailboxRequest {
		authorization,
		mailbox_id: unblinded_id.clone(),
		checkpoint: 0,
	};

	// First, we check that everything is ok with correct authorization
	trace!("reading empty mailbox");
	let mailbox_msgs = mb_rpc.read_mailbox(read_mailbox.clone()).await.unwrap().into_inner();
	assert_eq!(mailbox_msgs.messages.len(), 0);

	trace!("starting subscribe mailbox");
	let mut stream = mb_rpc.subscribe_mailbox(read_mailbox.clone()).await.unwrap().into_inner();

	let addr = bark2.address().await;
	// Send arkoor package to mailbox
	let sent_amount = sat(100_000);
	bark.send_oor(addr, sent_amount).await;

	let mut read_vtxo = None::<Vtxo<Full, VtxoPolicy>>;

	trace!("reading mailbox");
	let mailbox_msgs = mb_rpc.read_mailbox(read_mailbox).await.unwrap().into_inner();
	assert_eq!(mailbox_msgs.messages.len(), 1);
	match mailbox_msgs.messages[0].message.as_ref().unwrap() {
		Message::Arkoor(arkoor) => {
			assert_eq!(arkoor.vtxos.len(), 1);
			let vtxo = Vtxo::<Full, VtxoPolicy>::deserialize(&arkoor.vtxos[0]).unwrap();
			assert_eq!(vtxo.amount(), sent_amount);
			let _ = read_vtxo.insert(vtxo);
		},
		_ => panic!("unexpected message type"),
	}

	// Now we check that the server rejects requests with incorrect authorization
	let invalid_as_mailbox_kp = bark2.client().await.derive_store_next_keypair().await
		.expect("derive keypair").0;
	let invalid_mailbox_auth = MailboxAuthorization::new(&invalid_as_mailbox_kp, expiry_ok);
	let invalid_authorization = Some(invalid_mailbox_auth.serialize().to_vec());

	let incorrect_read_mailbox = protos::mailbox_server::MailboxRequest {
		authorization: invalid_authorization,
		mailbox_id: unblinded_id.clone(),
		checkpoint: 0,
	};

	trace!("reading mailbox incorrect authorization");
	let err = mb_rpc.read_mailbox(incorrect_read_mailbox.clone()).await.unwrap_err().to_alt_string();
	assert!(err.contains("bad user input: authorization doesn't match mailbox id"), "err: {err}");

	trace!("subscribing mailbox incorrect authorization");
	let err = mb_rpc.subscribe_mailbox(incorrect_read_mailbox).await.unwrap_err().to_alt_string();
	assert!(err.contains("bad user input: authorization doesn't match mailbox id"), "err: {err}");

	// Now we check that the server rejects requests with expired authorization
	let expiry_expired = jiff::Timestamp::now() - Duration::from_secs(60);
	let expired_mailbox_auth = MailboxAuthorization::new(&bark2_mailbox_kp, expiry_expired);
	let expired_authorization = Some(expired_mailbox_auth.serialize().to_vec());

	let expired_read_mailbox = protos::mailbox_server::MailboxRequest {
		mailbox_id: unblinded_id.clone(),
		authorization: expired_authorization.clone(),
		checkpoint: 0,
	};

	trace!("reading mailbox expired authorization");
	let err = mb_rpc.read_mailbox(expired_read_mailbox.clone()).await.unwrap_err().to_alt_string();
	assert!(err.contains("bad user input: mailbox authorization expired"), "err: {err}");

	trace!("subscribing mailbox expired authorization");
	let err = mb_rpc.subscribe_mailbox(expired_read_mailbox).await.unwrap_err().to_alt_string();
	assert!(err.contains("bad user input: mailbox authorization expired"), "err: {err}");

	// Now we check that the server rejects requests with no authorization
	let no_auth_read_mailbox = protos::mailbox_server::MailboxRequest {
		mailbox_id: unblinded_id.clone(),
		authorization: None,
		checkpoint: 0,
	};

	trace!("reading mailbox without authorization");
	let err = mb_rpc.read_mailbox(no_auth_read_mailbox.clone()).await.unwrap_err().to_alt_string();
	assert!(err.contains("bad user input: mailbox authorization required"), "err: {err}");

	trace!("subscribing mailbox without authorization");
	let err = mb_rpc.subscribe_mailbox(no_auth_read_mailbox).await.unwrap_err().to_alt_string();
	assert!(err.contains("bad user input: mailbox authorization required"), "err: {err}");

	trace!("processing mailbox");
	loop {
		match stream.next().await.unwrap().unwrap() {
			protos::mailbox_server::MailboxMessage { checkpoint, message, .. } => {
				match message.as_ref().unwrap() {
					Message::Arkoor(arkoor_msg) => {
						assert_eq!(arkoor_msg.vtxos.len(), 1);
						let vtxo = Vtxo::<Full, VtxoPolicy>::deserialize(&arkoor_msg.vtxos[0]).unwrap();
						assert_eq!(read_vtxo.unwrap(), vtxo);
						assert_ne!(checkpoint, 0);
						return
					},
					_ => panic!("unexpected message type"),
				}
			},
		}
	}
}

#[tokio::test]
async fn should_refuse_round_input_vtxo_that_is_being_exited() {
	require_bark_version!(> "0.5.0");

	let ctx = TestContext::new("server/should_refuse_round_input_vtxo_that_is_being_exited").await;

	trace!("Start lightningd-1");
	let lightningd = ctx.lightningd("lightningd-1").create().await;

	// the watchmand marks the exited vtxo, which makes the server refuse it
	let srv = ctx.captaind("server").lightningd(&lightningd).watchmand().create().await;

	let mut bark = ctx.bark("bark", &srv).funded(sat(1_000_000)).create().await;

	bark.board(sat(400_000)).await;
	ctx.generate_blocks(BOARD_CONFIRMATIONS).await;
	bark.board(sat(400_000)).await;
	ctx.generate_blocks(BOARD_CONFIRMATIONS).await;

	// We created 2 vtxos, exit A so wallet will be able to spend B. But then we tweak the request to try spending A.
	let [vtxo_a, _vtxo_b] = bark.vtxos().await.try_into().unwrap();

	bark.start_exit_vtxos(&[vtxo_a.id]).await;
	complete_exit(&ctx, &bark).await;

	bark.claim_all_exits(bark.get_onchain_address().await).await;
	ctx.generate_blocks(1).await;

	assert_eq!(bark.onchain_balance().await, sat(596_429));

	#[derive(Clone)]
	struct Proxy {
		pub wallet: Wallet,
		pub challenge: Arc<Mutex<Option<Challenge>>>,
		pub vtxo: WalletVtxoInfo
	}
	#[async_trait::async_trait]
	impl captaind::proxy::ArkRpcProxy for Proxy {
		async fn subscribe_rounds(
			&self, upstream: &mut ArkClient, req: protos::Empty,
		) -> Result<Box<
			dyn Stream<Item = Result<protos::RoundEvent, tonic::Status>> + Unpin + Send + 'static
		>, tonic::Status> {
			let shared = self.challenge.clone();
			let stream = upstream.subscribe_rounds(req).await?.into_inner()
				.inspect_ok(move |event| {
					if let Some(protos::round_event::Event::Attempt(m)) = &event.event {
						let challenge = Challenge::new(m.round_attempt_challenge.clone().try_into().unwrap());
						shared.try_lock().unwrap().replace(challenge);
					}
				});

			Ok(Box::new(stream))
		}

		async fn submit_payment(
			&self, upstream: &mut ArkClient, mut req: protos::SubmitPaymentRequest,
		) -> Result<protos::SubmitPaymentResponse, tonic::Status> {
			// Spending input boarded with first derivation
			let (_, keypair) = self.wallet.pubkey_keypair(&self.vtxo.user_pubkey.unwrap()).await.unwrap().unwrap();

			let vtxo_requests = req.vtxo_requests.iter().map(|r| {
				SignedVtxoRequest {
					vtxo: r.vtxo.clone().unwrap().try_into().unwrap(),
					cosign_pubkey: PublicKey::from_slice(&r.cosign_pubkey).unwrap(),
					nonces: vec![],
				}
			}).collect::<Vec<_>>();

			let challenge = *self.challenge.lock().await.as_ref().unwrap();
			let attestation = RoundAttemptAttestation::new(
				challenge, self.vtxo.id, &vtxo_requests, &keypair,
			);

			*req.input_vtxos.get_mut(0).unwrap() = protos::InputVtxo {
				vtxo_id: self.vtxo.id.to_bytes().to_vec(),
				attestation: attestation.serialize(),
			};

			Ok(upstream.submit_payment(req).await?.into_inner())
		}
	}

	let proxy = Proxy {
		wallet: bark.client().await,
		challenge: Arc::new(Mutex::new(None)),
		vtxo: vtxo_a.clone(),
	};
	let proxy = srv.start_proxy_no_mailbox(proxy).await;

	bark.set_ark_url(&proxy.address).await;
	bark.set_timeout(srv.max_round_delay());

	let (err, _) = tokio::join!(
		async { bark.try_refresh_all_no_retry().await.unwrap_err().to_alt_string() },
		srv.trigger_round(),
	);
	// The server refuses a vtxo that is already exited
	assert!(
		err.contains("not spendable") && err.contains(&vtxo_a.id.to_string()),
		"err: {err:#}",
	);
}

#[tokio::test]
async fn empty_round_does_not_replay_stale_attempt() {
	//! Test that stale Attempt events from empty rounds are not replayed.
	//!
	//! When a round starts, the server broadcasts an Attempt event and stores
	//! it as last_round_event. If no clients join and the round times out
	//! (empty round), this Attempt becomes stale. Without clearing it, new
	//! subscribers would receive this stale event and try to join a round
	//! that no longer exists.
	//!
	//! This test verifies that:
	//! 1. After an empty round times out, last_round_event is cleared
	//! 2. New subscribers don't receive the stale Attempt
	//! 3. When a fresh round starts, subscribers receive the new Attempt

	let ctx = TestContext::new("server/empty_round_does_not_replay_stale_attempt").await;
	let srv = ctx.captaind("server").cfg(|cfg| {
		cfg.round_interval = Duration::from_secs(3600);
		cfg.round_submit_time = Duration::from_millis(500); // Short signup window
	}).create().await;

	// Now subscribe to round events via gRPC - after the empty round finished.
	// At this point, last_round_event should be cleared.
	let mut rpc = srv.get_public_rpc().await;
	let mut stream = rpc.subscribe_rounds(protos::Empty {}).await.unwrap().into_inner();

	// Verify we don't immediately get a stale Attempt.
	// Use try_fast() - should timeout because no event is pending.
	assert!(stream.next().try_fast().await.is_err(), "should not receive stale Attempt");

	// Trigger a new round
	srv.trigger_round().await;

	// Now we should receive the fresh Attempt
	let event = stream.next().wait(Duration::from_secs(5)).await.unwrap().unwrap();
	assert!(matches!(event.event, Some(protos::round_event::Event::Attempt(_))));
}

#[tokio::test]
async fn grpc_health_check() {
	let ctx = TestContext::new("server/grpc_health_check").await;
	let srv = ctx.captaind("server").create().await;

	let mut health_client = srv.get_health_rpc().await;

	// Check overall server health (empty service name = overall health)
	let req = tonic_health::pb::HealthCheckRequest { service: String::new() };
	let resp = health_client.check(req).await.expect("health check failed");
	assert_eq!(
		resp.into_inner().status,
		tonic_health::pb::health_check_response::ServingStatus::Serving as i32,
	);
}

#[tokio::test]
async fn scheduled_height_must_not_poison_round_loading() {
	let ctx = TestContext::new("server/scheduled_height_round_loading").await;
	let srv = ctx.captaind("server").cfg(|cfg| {
		// Run the coordinator's database read in this test, not the daemon.
		cfg.round_interval = Duration::from_secs(10_000_000);
		cfg.fees.refresh.base_fee = Amount::ZERO;
		cfg.max_round_participation_outputs = 4;
	}).create().await;
	let db = Db::connect(&srv.config().postgres).await.unwrap();

	// No vtxo or signature is needed: with no inputs and outputs nothing is checked,
	// and u32::MAX would be stored as -1 in the INTEGER column.
	let err = srv.get_public_rpc().await.submit_round_participation(
		protos::RoundParticipationRequest {
			input_vtxos: vec![],
			vtxo_requests: vec![],
			unblinded_mailbox_id: None,
			scheduled_height: Some(u32::MAX),
			cosigner_strategy: None,
		},
	).await.unwrap_err();
	assert_eq!(err.code(), tonic::Code::InvalidArgument, "{}", err.message());

	// The same read the round coordinator does at the start of each round.
	let pending = db.read(async |t| {
		t.get_all_pending_round_participations(BlockHeight::ZERO).await
	}).await.expect("a public request must not poison round loading");
	assert!(pending.is_empty());

	// A participation over the limit is refused before it is stored.
	let outputs = (0..5).map(|_| VtxoRequest {
		policy: VtxoPolicy::new_pubkey(Keypair::new(&SECP, &mut thread_rng()).public_key()),
		amount: sat(1_000),
	}).collect::<Vec<_>>();
	let input_id = VtxoId::from(bitcoin::OutPoint::new(bitcoin::Txid::from_byte_array([1; 32]), 0));
	let attestation = DelegatedRoundParticipationAttestation::new(
		input_id, &outputs, &Keypair::new(&SECP, &mut thread_rng()),
	);
	let err = srv.get_public_rpc().await.submit_round_participation(
		protos::RoundParticipationRequest {
			input_vtxos: vec![protos::InputVtxo {
				vtxo_id: input_id.to_bytes().to_vec(),
				attestation: attestation.serialize(),
			}],
			vtxo_requests: outputs.iter().map(protos::VtxoRequest::from).collect(),
			unblinded_mailbox_id: None,
			scheduled_height: None,
			cosigner_strategy: None,
		},
	).await.unwrap_err();
	assert_eq!(err.code(), tonic::Code::InvalidArgument, "{}", err.message());
	assert!(err.message().contains("too many outputs"), "{}", err.message());
}

#[tokio::test]
async fn confirmed_exit_during_signing_does_not_stop_round_coordinator() {
	let ctx = TestContext::new("server/confirmed_exit_during_round_signing").await;
	let srv = ctx.captaind("server").watchmand().cfg(|cfg| {
		cfg.round_interval = Duration::from_secs(3600);
		cfg.round_submit_time = Duration::from_secs(2);
		cfg.round_sign_time = Duration::from_secs(60);
		cfg.nb_round_nonces = 1;
	}).funded(btc(1)).create().await;
	let bark = ctx.bark("participant", &srv).funded(sat(200_000)).create().await;
	bark.board_and_confirm_and_register(&ctx, sat(100_000)).await;
	let input_id = bark.vtxo_ids().await[0];
	let input = bark.raw_vtxo(input_id).await;
	let wallet = bark.client().await;
	let (_, input_key) = wallet.pubkey_keypair(&input.user_pubkey().unwrap()).await
		.unwrap().expect("participant owns the input");
	let db = Db::connect(&srv.config().postgres.clone()).await.unwrap();

	let mut rpc = srv.get_public_rpc().await;
	let mut admin = srv.get_round_rpc().await;
	let mut events = rpc.subscribe_rounds(protos::Empty {}).await.unwrap().into_inner();
	srv.trigger_round().await;
	let challenge = tokio::time::timeout(Duration::from_secs(10), async {
		loop {
			let event = RoundEvent::try_from(events.next().await.unwrap().unwrap()).unwrap();
			if let RoundEvent::Attempt(attempt) = event {
				break attempt.challenge;
			}
		}
	}).await.expect("round starts");

	let cosign_key = Keypair::new(&SECP, &mut thread_rng());
	let (secret_nonce, public_nonce) = musig::nonce_pair(&cosign_key);
	let request = SignedVtxoRequest {
		vtxo: VtxoRequest {
			policy: VtxoPolicy::new_pubkey(input.user_pubkey().unwrap()),
			amount: sat(90_000),
		},
		cosign_pubkey: cosign_key.public_key(),
		nonces: vec![public_nonce],
	};
	let attestation = RoundAttemptAttestation::new(
		challenge, input_id, &[request.clone()], &input_key,
	);
	rpc.submit_payment(protos::SubmitPaymentRequest {
		input_vtxos: vec![protos::InputVtxo {
			vtxo_id: input_id.to_bytes().to_vec(),
			attestation: attestation.serialize(),
		}],
		vtxo_requests: vec![request.into()],
		#[allow(deprecated)]
		offboard_requests: vec![],
		unblinded_mailbox_id: None,
	}).await.expect("unexited input is accepted");

	let proposal = tokio::time::timeout(Duration::from_secs(10), async {
		loop {
			let event = RoundEvent::try_from(events.next().await.unwrap().unwrap()).unwrap();
			if let RoundEvent::VtxoProposal(proposal) = event {
				break proposal;
			}
		}
	}).await.expect("participant reaches the signing phase");
	let leaf_idx = proposal.vtxos_spec.vtxos.iter()
		.position(|v| v.cosign_pubkey == Some(cosign_key.public_key())).unwrap();
	let tree_point = OutPoint::new(
		proposal.unsigned_round_tx.compute_txid(),
		ark::rounds::ROUND_TX_VTXO_TREE_VOUT,
	);
	let tree = proposal.vtxos_spec.into_unsigned_tree(tree_point);
	let signatures = tree.cosign_branch(
		&proposal.cosign_agg_nonces, leaf_idx, &cosign_key, vec![secret_nonce],
	).unwrap();

	// The owner can publish its signed exit without the server, so confirm it
	// before handing over the round signatures.
	let exit_tx = input.transactions().next().expect("board exit").tx;
	let child_txid = ctx.broadcast_cpfp(&exit_tx).await;
	srv.bitcoind().await_transaction(child_txid).await;
	let height = ctx.generate_blocks(1).await;
	srv.watchmand().wait_for_sync_height(height).await;
	let state = db.read(async |t| t.get_user_vtxo_by_id(input_id).await).await.unwrap();
	assert_eq!(state.confirmed_height, Some(height));

	rpc.provide_vtxo_signatures(protos::VtxoSignaturesRequest {
		pubkey: cosign_key.public_key().serialize().to_vec(),
		signatures: signatures.iter().map(|s| s.serialize().to_vec()).collect(),
	}).await.expect("valid signatures are accepted");

	tokio::time::timeout(Duration::from_secs(10), async {
		loop {
			let event = events.next().await.expect("round failure event").unwrap();
			match RoundEvent::try_from(event).unwrap() {
				RoundEvent::Failed(_) => break,
				RoundEvent::Finished(_) => panic!("exited input must not fund a round"),
				_ => {},
			}
		}
	}).await.expect("invalidated round is rejected");
	let state = db.read(async |t| t.get_user_vtxo_by_id(input_id).await).await.unwrap();
	assert!(state.spent_in_round.is_none(), "failed round must roll back");

	// The coordinator must still be able to start another round.
	let _ = admin.trigger_round(protos::Empty {}).await;
	let next_attempt = tokio::time::timeout(Duration::from_secs(5), async {
		while let Some(Ok(event)) = events.next().await {
			if matches!(RoundEvent::try_from(event), Ok(RoundEvent::Attempt(_))) {
				return true;
			}
		}
		false
	}).await.unwrap_or(false);
	assert!(next_attempt, "a participant's exit must not terminate the round coordinator");
}
