use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use ark::{ProtocolEncoding, VtxoId, SECP};
use ark::cosigner::CosignerStrategy;
use bitcoin::secp256k1::{Keypair, PublicKey, rand};
use server::config::Cosigners;
use server_log::RoundFinished;
use server_rpc::protos;
use server_rpc::pver::PROTOCOL_VERSION_COSIGNER_STRATEGY;

use bark::{BarkNetwork, OpenWalletArgs, WalletSeed};
use bark::persist::BarkPersister;
use bark::persist::sqlite::SqliteClient;
use bark::vtxo::VtxoLockHolder;

use ark_testing::{btc, sat, TestContext};
use ark_testing::constants::ROUND_CONFIRMATIONS;
use ark_testing::daemon::captaind::{ArkClient, Captaind};
use ark_testing::daemon::captaind::proxy::ArkRpcProxy;
use ark_testing::daemon::cosignerd::Registryd;
use ark_testing::http_proxy::{
	HttpProxyHandler, HttpRequest, HttpResponse, HttpUpstream, Method, StatusCode,
};
use ark_testing::util::{poll_interval, wait_timeout, FutureExt};

fn cosigners_config(registry: &Registryd, cosigners: Vec<PublicKey>) -> Cosigners {
	Cosigners {
		registry_url: registry.url(),
		pubkeys: cosigners,
		request_timeout: Duration::from_secs(10),
		session_open_timeout: Duration::from_secs(10),
		min_retry_delay: Duration::ZERO,
		max_retry_delay: Duration::ZERO,
		allow_insecure: true,
	}
}

/// Refuses to open sessions while the flag is set, like a cosigner that is down.
struct RefuseSessions(Arc<AtomicBool>);

#[async_trait::async_trait]
impl HttpProxyHandler for RefuseSessions {
	async fn handle(&self, upstream: &HttpUpstream, req: HttpRequest) -> HttpResponse {
		let opens_session = req.method == Method::POST && req.path == "/api/v1/session";
		if opens_session && self.0.load(Ordering::SeqCst) {
			let error = serde_json::json!({ "message": "down" });
			return HttpResponse::json(StatusCode::SERVICE_UNAVAILABLE, &error);
		}
		upstream.send(req).await
	}
}

async fn pending_participations(srv: &Captaind) -> i64 {
	let db = server::database::Db::connect(&srv.config().postgres).await.unwrap();
	db.read(async |t| {
		let row = t.query_one(
			"SELECT count(*) FROM round_participation WHERE round_id IS NULL", &[],
		).await?;
		Ok(row.get::<_, i64>(0))
	}).await.unwrap()
}

async fn stored_cosigner_strategies(srv: &Captaind) -> Vec<Option<String>> {
	let db = server::database::Db::connect(&srv.config().postgres).await.unwrap();
	db.read(async |t| {
		let rows = t.query("SELECT cosigner_strategy FROM round_participation", &[]).await?;
		Ok(rows.iter().map(|r| r.get::<_, Option<String>>(0)).collect())
	}).await.unwrap()
}

/// The cosigner strategy of the pending participation holding `vtxo`.
async fn pending_strategy_of(srv: &Captaind, vtxo: VtxoId) -> Option<String> {
	let db = server::database::Db::connect(&srv.config().postgres).await.unwrap();
	let id = vtxo.to_string();
	db.read(async |t| {
		let row = t.query_one(
			"SELECT p.cosigner_strategy FROM round_participation p \
			JOIN round_part_input i ON i.participation_id = p.id \
			WHERE i.vtxo_id = $1 AND p.round_id IS NULL", &[&id],
		).await?;
		Ok(row.get::<_, Option<String>>(0))
	}).await.unwrap()
}

/// Opens the SDK wallet `name` again with `cfg`, like a restart after a
/// config change.
async fn reopen(ctx: &TestContext, name: &str, cfg: bark::Config) -> bark::Wallet {
	let datadir = ctx.datadir.join(name);
	let mnemonic = std::fs::read_to_string(datadir.join("mnemonic")).unwrap();
	let mnemonic = bip39::Mnemonic::parse(mnemonic.trim()).unwrap();
	let network = BarkNetwork::Regtest.as_bitcoin();
	let seed = WalletSeed::new_from_mnemonic(network, &mnemonic);
	let db = SqliteClient::open(datadir.join("db.sqlite")).unwrap();
	bark::Wallet::open(network, seed, cfg, OpenWalletArgs {
		persister: Some(Arc::new(db) as Arc<dyn BarkPersister>),
		create_if_not_exists: false,
		..Default::default()
	}).await.unwrap()
}

/// Syncs until no pending round state holds any of `inputs`, or gives up.
///
/// Pending round states don't run out: the wallet schedules a refresh for its
/// new VTXOs.
async fn sync_until_participation_done(wallet: &bark::Wallet, inputs: &[VtxoId]) -> bool {
	for _ in 0..30 {
		wallet.chain().invalidate_caches().await;
		wallet.sync().await;
		let states = wallet.pending_round_states().await.expect("round states");
		let holds_input = states.iter().any(|s| {
			s.state().participation().inputs.iter().any(|v| inputs.contains(&v.id()))
		});
		if !holds_input {
			return true;
		}
		tokio::time::sleep(poll_interval()).await;
	}
	false
}

/// A wallet that names a cosigner hands the server its strategy with its
/// delegated refresh, which sits out the rounds the cosigner can't sign and
/// goes into the first one it signs.
#[tokio::test]
async fn delegated_refresh_waits_for_its_cosigner() {
	let ctx = TestContext::new("bark_sdk/delegated_refresh_waits_for_its_cosigner").await;
	let registry = ctx.registryd("registry").await;
	let down = Arc::new(AtomicBool::new(true));
	let cosignerd = ctx.cosignerd("cosigner")
		.proxy(RefuseSessions(down.clone()))
		.create().await;
	registry.register(&cosignerd).await;
	let cfg = cosigners_config(&registry, vec![cosignerd.pubkey()]);
	let srv = ctx.captaind("server").funded(btc(10)).cfg(move |c| {
		c.cosigners = Some(cfg);
		c.round_interval = Duration::from_secs(3600);
	}).create().await;

	let cosigner = cosignerd.pubkey();
	let trusting = ctx.bark_sdk("trusting", &srv)
		.cfg(move |c| {
			c.daemon.manual_sync = true;
			c.cosigner_strategy = CosignerStrategy::RequireOne { cosigner };
		})
		.boarded(sat(800_000))
		.create().await;
	let ids = trusting.spendable_vtxos().await.unwrap().into_iter()
		.map(|v| v.id())
		.collect::<Vec<_>>();
	trusting.refresh_vtxos_delegated(ids.clone()).await
		.expect("submit the delegated participation")
		.expect("a participation was submitted");
	let strategy = CosignerStrategy::RequireOne { cosigner };
	assert_eq!(stored_cosigner_strategies(&srv).await, vec![Some(strategy.serialize_hex())]);

	let other = ctx.bark_sdk("other", &srv)
		.cfg(|c| c.daemon.manual_sync = true)
		.boarded(sat(800_000))
		.create().await;
	let other_ids = other.spendable_vtxos().await.unwrap().into_iter()
		.map(|v| v.id())
		.collect::<Vec<_>>();
	other.refresh_vtxos_delegated(other_ids).await
		.expect("submit the delegated participation")
		.expect("a participation was submitted");

	let mut log_finished = srv.subscribe_log::<RoundFinished>();
	srv.trigger_round().await;
	let finished = log_finished.recv().wait(wait_timeout()).await.unwrap();
	assert_eq!(finished.nb_input_vtxos, 1, "only the other participation goes in");
	assert_eq!(pending_participations(&srv).await, 1);
	ctx.await_transaction(finished.txid).await;
	ctx.generate_blocks(ROUND_CONFIRMATIONS).await;

	down.store(false, Ordering::SeqCst);
	srv.trigger_round().await;
	let finished = log_finished.recv().wait(wait_timeout()).await.unwrap();
	assert_eq!(finished.nb_input_vtxos, 1);
	assert_eq!(pending_participations(&srv).await, 0);
	ctx.await_transaction(finished.txid).await;
	ctx.generate_blocks(ROUND_CONFIRMATIONS).await;
	assert!(sync_until_participation_done(&trusting, &ids).await, "the refresh didn't finish");
	let new_ids = trusting.spendable_vtxos().await.unwrap().into_iter()
		.map(|v| v.id())
		.collect::<Vec<_>>();
	assert_eq!(new_ids.len(), ids.len());
	assert!(new_ids.iter().all(|id| !ids.contains(id)), "{ids:?} -> {new_ids:?}");
}

/// A server that doesn't work with the cosigner refuses the refresh up front.
#[tokio::test]
async fn cosigner_unknown_to_server() {
	let ctx = TestContext::new("bark_sdk/cosigner_unknown_to_server").await;
	let registry = ctx.registryd("registry").await;
	let cosignerd = ctx.cosignerd("cosigner").create().await;
	let cfg = cosigners_config(&registry, vec![]);
	let srv = ctx.captaind("server").funded(btc(10))
		.cfg(move |c| c.cosigners = Some(cfg))
		.create().await;

	let cosigner = cosignerd.pubkey();
	let wallet = ctx.bark_sdk("bark", &srv)
		.cfg(move |c| {
			c.daemon.manual_sync = true;
			c.cosigner_strategy = CosignerStrategy::RequireOne { cosigner };
		})
		.boarded(sat(800_000))
		.create().await;
	let ids = wallet.spendable_vtxos().await.unwrap().into_iter()
		.map(|v| v.id())
		.collect::<Vec<_>>();
	let err = match wallet.refresh_vtxos_delegated(ids).await {
		Ok(_) => panic!("the server accepted a cosigner it doesn't work with"),
		Err(e) => e,
	};
	assert!(format!("{:#}", err).contains("can't meet cosigner strategy"), "{:#}", err);
	assert_eq!(wallet.spendable_vtxos().await.unwrap().len(), 1, "the input stays spendable");
}

/// A delegated participation keeps the cosigner strategy its caller set, also
/// when the wallet resubmits part of it, and one that differs from the
/// wallet's configured strategy is refused.
#[tokio::test]
async fn caller_cosigner_strategy_is_kept() {
	let ctx = TestContext::new("bark_sdk/caller_cosigner_strategy_is_kept").await;
	let registry = ctx.registryd("registry").await;
	let cosignerd = ctx.cosignerd("cosigner").create().await;
	registry.register(&cosignerd).await;
	let cfg = cosigners_config(&registry, vec![cosignerd.pubkey()]);
	let srv = ctx.captaind("server").funded(btc(10))
		.cfg(move |c| c.cosigners = Some(cfg))
		.create().await;
	let cosigner = cosignerd.pubkey();
	let strategy = CosignerStrategy::RequireOne { cosigner };

	let unconfigured = ctx.bark_sdk("unconfigured", &srv)
		.cfg(|c| c.daemon.manual_sync = true)
		.boarded(sat(400_000))
		.boarded(sat(400_000))
		.create().await;
	let vtxos = unconfigured.spendable_vtxos().await.unwrap();
	let [kept, taken] = [vtxos[0].id(), vtxos[1].id()];
	let mut part = unconfigured.build_refresh_participation(vtxos).await.unwrap().unwrap();
	part.cosigner_strategy = strategy.clone();
	unconfigured.join_next_round_delegated(part, None).await
		.expect("submit the delegated participation");
	assert_eq!(stored_cosigner_strategies(&srv).await, vec![Some(strategy.serialize_hex())]);

	// A refresh of one input makes the wallet resubmit the other.
	unconfigured.refresh_vtxos_delegated([taken]).await.expect("refresh one input");
	assert_eq!(pending_strategy_of(&srv, kept).await, Some(strategy.serialize_hex()));
	let unrestricted = Some(CosignerStrategy::Unrestricted.serialize_hex());
	assert_eq!(pending_strategy_of(&srv, taken).await, unrestricted);

	let configured = ctx.bark_sdk("configured", &srv)
		.cfg(move |c| {
			c.daemon.manual_sync = true;
			c.cosigner_strategy = CosignerStrategy::RequireOne { cosigner };
		})
		.boarded(sat(800_000))
		.create().await;
	let vtxos = configured.spendable_vtxos().await.unwrap();
	let mut part = configured.build_refresh_participation(vtxos).await.unwrap().unwrap();
	let other = Keypair::new(&SECP, &mut rand::thread_rng()).public_key();
	part.cosigner_strategy = CosignerStrategy::RequireOne { cosigner: other };
	let err = match configured.join_next_round_delegated(part, None).await {
		Ok(_) => panic!("a strategy that differs from the configured one was submitted"),
		Err(e) => e,
	};
	assert!(format!("{:#}", err).contains("differs from the configured one"), "{:#}", err);
	let refused = Some(CosignerStrategy::RequireOne { cosigner: other }.serialize_hex());
	assert!(!stored_cosigner_strategies(&srv).await.contains(&refused), "it reached the server");
}

/// Spending an input of a participation that requires a cosigner makes the
/// wallet resubmit the rest with that cosigner, not the configured strategy.
#[tokio::test]
async fn spending_an_input_keeps_the_cosigners_of_the_rest() {
	let ctx = TestContext::new("bark_sdk/spending_an_input_keeps_the_cosigners_of_the_rest").await;
	let registry = ctx.registryd("registry").await;
	let cosignerd = ctx.cosignerd("cosigner").create().await;
	registry.register(&cosignerd).await;
	let cfg = cosigners_config(&registry, vec![cosignerd.pubkey()]);
	let srv = ctx.captaind("server").funded(btc(10))
		.cfg(move |c| c.cosigners = Some(cfg))
		.create().await;
	let strategy = CosignerStrategy::RequireOne { cosigner: cosignerd.pubkey() };

	let wallet = ctx.bark_sdk("bark", &srv)
		.cfg(|c| c.daemon.manual_sync = true)
		.boarded(sat(400_000))
		.boarded(sat(400_000))
		.create().await;
	let vtxos = wallet.spendable_vtxos().await.unwrap();
	let [spent, kept] = [vtxos[0].id(), vtxos[1].id()];
	let mut part = wallet.build_refresh_participation(vtxos).await.unwrap().unwrap();
	part.cosigner_strategy = strategy.clone();
	wallet.join_next_round_delegated(part, None).await
		.expect("submit the delegated participation");

	// Spend one input like every spend path does: lock, mark spent, sync.
	let holder = VtxoLockHolder::Action { id: "other-op-test-action".to_string() };
	wallet.lock_vtxos(vec![spent], Some(holder)).await.unwrap();
	wallet.mark_vtxos_as_spent(vec![spent]).await.unwrap();
	wallet.sync().await;

	assert_eq!(pending_strategy_of(&srv, kept).await, Some(strategy.serialize_hex()));
	let states = wallet.pending_round_states().await.unwrap();
	let holding = |id: VtxoId| states.iter()
		.filter(|s| s.state().participation().inputs.iter().any(|v| v.id() == id))
		.collect::<Vec<_>>();
	assert!(holding(spent).is_empty(), "the participation with the spent input is gone");
	let [state] = holding(kept)[..] else { panic!("one round state holds {kept}") };
	assert_eq!(state.state().participation().cosigner_strategy, strategy);
}

/// A participation the wallet resubmits keeps the cosigners it was first
/// submitted with, also after the configured strategy changed, and waits for
/// a round they sign.
#[tokio::test]
async fn resubmission_keeps_its_cosigners() {
	let ctx = TestContext::new("bark_sdk/resubmission_keeps_its_cosigners").await;
	let registry = ctx.registryd("registry").await;
	let down = Arc::new(AtomicBool::new(false));
	let first = ctx.cosignerd("first").proxy(RefuseSessions(down.clone())).create().await;
	let second = ctx.cosignerd("second").create().await;
	registry.register(&first).await;
	registry.register(&second).await;
	let cfg = cosigners_config(&registry, vec![first.pubkey(), second.pubkey()]);
	let srv = ctx.captaind("server").funded(btc(10)).cfg(move |c| {
		c.cosigners = Some(cfg);
		c.round_interval = Duration::from_secs(3600);
	}).create().await;
	let unrestricted = Some(CosignerStrategy::Unrestricted.serialize_hex());
	let require_first = CosignerStrategy::RequireOne { cosigner: first.pubkey() };
	let require_second = CosignerStrategy::RequireOne { cosigner: second.pubkey() };

	let wallet = ctx.bark_sdk("bark", &srv)
		.cfg(|c| c.daemon.manual_sync = true)
		.boarded(sat(200_000))
		.boarded(sat(200_000))
		.boarded(sat(200_000))
		.boarded(sat(200_000))
		.create().await;
	let ids = wallet.spendable_vtxos().await.unwrap().iter()
		.map(|v| v.id())
		.collect::<Vec<_>>();

	// One pair is refreshed without a cosigner, the other with the first one.
	wallet.refresh_vtxos_delegated(ids[..2].to_vec()).await
		.expect("submit the unrestricted participation")
		.expect("a participation was submitted");
	let mut cfg = wallet.config().clone();
	cfg.cosigner_strategy = require_first.clone();
	drop(wallet);
	let wallet = reopen(&ctx, "bark", cfg).await;
	wallet.refresh_vtxos_delegated(ids[2..].to_vec()).await
		.expect("submit the participation requiring the first cosigner")
		.expect("a participation was submitted");
	assert_eq!(pending_strategy_of(&srv, ids[0]).await, unrestricted);
	assert_eq!(pending_strategy_of(&srv, ids[2]).await, Some(require_first.serialize_hex()));

	// After a switch to the second cosigner, a refresh of one VTXO of each pair
	// takes the second one, and the wallet resubmits the other VTXOs as they were.
	let mut cfg = wallet.config().clone();
	cfg.cosigner_strategy = require_second.clone();
	drop(wallet);
	let wallet = reopen(&ctx, "bark", cfg).await;
	wallet.refresh_vtxos_delegated([ids[1], ids[3]]).await
		.expect("refresh one VTXO of each pair")
		.expect("a participation was submitted");
	let second_hex = Some(require_second.serialize_hex());
	assert_eq!(pending_strategy_of(&srv, ids[1]).await, second_hex);
	assert_eq!(pending_strategy_of(&srv, ids[3]).await, second_hex);
	assert_eq!(pending_strategy_of(&srv, ids[0]).await, unrestricted);
	assert_eq!(pending_strategy_of(&srv, ids[2]).await, Some(require_first.serialize_hex()));
	assert_eq!(pending_participations(&srv).await, 3);

	down.store(true, Ordering::SeqCst);
	let mut log_finished = srv.subscribe_log::<RoundFinished>();
	srv.trigger_round().await;
	let finished = log_finished.recv().wait(wait_timeout()).await.unwrap();
	assert_eq!(finished.nb_input_vtxos, 3, "all but the VTXO requiring the first cosigner go in");
	assert_eq!(pending_participations(&srv).await, 1);
	assert_eq!(pending_strategy_of(&srv, ids[2]).await, Some(require_first.serialize_hex()));
	ctx.await_transaction(finished.txid).await;
	ctx.generate_blocks(ROUND_CONFIRMATIONS).await;

	down.store(false, Ordering::SeqCst);
	srv.trigger_round().await;
	let finished = log_finished.recv().wait(wait_timeout()).await.unwrap();
	assert_eq!(finished.nb_input_vtxos, 1);
	assert_eq!(pending_participations(&srv).await, 0);
	ctx.await_transaction(finished.txid).await;
	ctx.generate_blocks(ROUND_CONFIRMATIONS).await;
	assert!(sync_until_participation_done(&wallet, &ids).await, "the refreshes didn't finish");
	let new_ids = wallet.spendable_vtxos().await.unwrap().into_iter()
		.map(|v| v.id())
		.collect::<Vec<_>>();
	assert_eq!(new_ids.len(), 3, "one output per participation: {new_ids:?}");
	assert!(new_ids.iter().all(|id| !ids.contains(id)), "{ids:?} -> {new_ids:?}");
}

/// Reports the protocol versions of a server below cosigner strategies once
/// the flag is set, like a server rolled back after the wallet connected.
#[derive(Clone)]
struct Downgrade(Arc<AtomicBool>);

#[async_trait::async_trait]
impl ArkRpcProxy for Downgrade {
	async fn handshake(
		&self, upstream: &mut ArkClient, req: protos::HandshakeRequest,
	) -> Result<protos::HandshakeResponse, tonic::Status> {
		let mut resp = upstream.handshake(req).await?.into_inner();
		if self.0.load(Ordering::SeqCst) {
			resp.max_protocol_version = PROTOCOL_VERSION_COSIGNER_STRATEGY - 1;
		}
		Ok(resp)
	}
}

/// A server that took the place of the one the wallet connected to, and
/// would drop a cosigner strategy, gets no participation that needs one. A
/// participation without one still goes there.
#[tokio::test]
async fn strategy_not_sent_to_downgraded_server() {
	let ctx = TestContext::new("bark_sdk/strategy_not_sent_to_downgraded_server").await;
	let registry = ctx.registryd("registry").await;
	let cosignerd = ctx.cosignerd("cosigner").create().await;
	registry.register(&cosignerd).await;
	let cfg = cosigners_config(&registry, vec![cosignerd.pubkey()]);
	let srv = ctx.captaind("server").funded(btc(10))
		.cfg(move |c| c.cosigners = Some(cfg))
		.create().await;
	let downgraded = Arc::new(AtomicBool::new(false));
	let proxy = srv.start_proxy_no_mailbox(Downgrade(downgraded.clone())).await;

	let cosigner = cosignerd.pubkey();
	let wallet = ctx.bark_sdk("bark", &proxy)
		.cfg(move |c| {
			c.daemon.manual_sync = true;
			c.cosigner_strategy = CosignerStrategy::RequireOne { cosigner };
		})
		.boarded(sat(800_000))
		.create().await;
	let unrestricted = ctx.bark_sdk("unrestricted", &proxy)
		.cfg(|c| c.daemon.manual_sync = true)
		.boarded(sat(800_000))
		.create().await;
	let before = stored_cosigner_strategies(&srv).await;

	downgraded.store(true, Ordering::SeqCst);
	let ids = wallet.spendable_vtxos().await.unwrap().into_iter()
		.map(|v| v.id())
		.collect::<Vec<_>>();
	let err = match wallet.refresh_vtxos_delegated(ids).await {
		Ok(_) => panic!("the strategy went to a server that would drop it"),
		Err(e) => e,
	};
	assert!(format!("{:#}", err).contains("doesn't support cosigner strategies"), "{:#}", err);
	assert_eq!(stored_cosigner_strategies(&srv).await, before, "nothing reached the server");

	let ids = unrestricted.spendable_vtxos().await.unwrap().into_iter()
		.map(|v| v.id())
		.collect::<Vec<_>>();
	unrestricted.refresh_vtxos_delegated(ids).await.expect("refresh without a strategy");
	let sent = Some(CosignerStrategy::Unrestricted.serialize_hex());
	assert!(stored_cosigner_strategies(&srv).await.contains(&sent), "the server knows");
}
