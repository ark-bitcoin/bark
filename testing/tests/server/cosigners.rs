use std::collections::HashMap;
use std::future;
use std::sync::{Arc, OnceLock};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bitcoin::secp256k1::{Keypair, PublicKey, rand};
use tokio::sync::watch;

use ark::{musig, ProtocolEncoding, SECP};
use ark::cosigner::CosignerStrategy;
use ark::tree::signed::VtxoTreeSpec;
use bark::round::RoundStatus;
use server::config::Cosigners;
use server::database::Db;
use server_log::{
	DelegatedParticipationWaitsForCosigners, RoundFinished, CosignerFailed,
	CosignerSigned,
};
use server_rpc::protos;
use snot_protocol::protocol::{SessionCreated, StateName};
use snot_protocol::secp;
use snot_registry_client::models::CosignerPage;

use ark_testing::{btc, sat, Captaind, TestContext};
use ark_testing::daemon::captaind::ArkClient;
use ark_testing::daemon::captaind::proxy::{ArkRpcProxy, ArkRpcProxyServer};
use ark_testing::daemon::cosignerd::Registryd;
use ark_testing::http_proxy::{
	HeaderMap, HttpProxy, HttpProxyHandler, HttpRequest, HttpResponse, HttpUpstream, Method,
	StatusCode,
};
use ark_testing::util::{wait_timeout, FutureExt};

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

/// Requires a cosigner for every delegated participation, like a wallet
/// that trusts it.
#[derive(Clone)]
struct NameCosignerProxy(bitcoin::secp256k1::PublicKey);

#[async_trait::async_trait]
impl ArkRpcProxy for NameCosignerProxy {
	async fn submit_round_participation(
		&self, upstream: &mut ArkClient, mut req: protos::RoundParticipationRequest,
	) -> Result<protos::RoundParticipationResponse, tonic::Status> {
		let strategy = CosignerStrategy::RequireOne { cosigner: self.0 };
		req.cosigner_strategy = Some(strategy.serialize());
		Ok(upstream.submit_round_participation(req).await?.into_inner())
	}
}

async fn naming_proxy(
	srv: &Captaind,
	cosigner: bitcoin::secp256k1::PublicKey,
) -> ArkRpcProxyServer {
	srv.start_proxy_no_mailbox(NameCosignerProxy(cosigner)).await
}

async fn pending_participations(srv: &Captaind) -> i64 {
	let db = Db::connect(&srv.config().postgres).await.unwrap();
	db.read(async |t| {
		let row = t.query_one(
			"SELECT count(*) FROM round_participation WHERE round_id IS NULL", &[],
		).await?;
		Ok(row.get::<_, i64>(0))
	}).await.unwrap()
}

async fn banned_vtxos(srv: &Captaind) -> i64 {
	let db = Db::connect(&srv.config().postgres).await.unwrap();
	db.read(async |t| {
		let row = t.query_one(
			"SELECT count(*) FROM vtxo WHERE banned_until_height IS NOT NULL", &[],
		).await?;
		Ok(row.get::<_, i64>(0))
	}).await.unwrap()
}

async fn next_proposal_spec(
	events: &mut tonic::Streaming<protos::RoundEvent>,
) -> (usize, VtxoTreeSpec) {
	loop {
		let event = events.message().await.unwrap().expect("event stream closed");
		if let Some(protos::round_event::Event::VtxoProposal(p)) = event.event {
			break (p.attempt_seq as usize, VtxoTreeSpec::deserialize(&p.vtxos_spec).unwrap());
		}
	}
}

/// Submits a delegated refresh of all the wallet's VTXOs.
async fn refresh_all_delegated(wallet: &bark::Wallet) {
	let ids = wallet.spendable_vtxos().await.unwrap().into_iter()
		.map(|v| v.id())
		.collect::<Vec<_>>();
	wallet.refresh_vtxos_delegated(ids).await
		.expect("submit the delegated participation")
		.expect("a participation was submitted");
}

/// What a cosigner behind a proxy does wrong.
enum Fault {
	/// Changes every answer to a request for a session.
	Session(Box<dyn Fn(&mut SessionCreated) + Send + Sync>),
	/// Answers a request for a session with the session key of another cosigner.
	CopySessionKey(watch::Receiver<Option<secp::PublicKey>>),
	/// Answers a request for a session with this many bytes.
	LongSession(usize),
	/// Never answers a request for a session.
	NoSession,
	/// Never answers a cosign request.
	NoCosign,
	/// Fails cosign requests while the flag is set.
	FailCosign(Arc<AtomicBool>),
	/// Doesn't answer cosign requests while the flag is set.
	SilentCosign(Arc<AtomicBool>),
}

impl Fault {
	fn session(edit: impl Fn(&mut SessionCreated) + Send + Sync + 'static) -> Fault {
		Fault::Session(Box::new(edit))
	}

	fn fail_cosign() -> Fault {
		Fault::FailCosign(Arc::new(AtomicBool::new(true)))
	}
}

#[async_trait::async_trait]
impl HttpProxyHandler for Fault {
	async fn handle(&self, upstream: &HttpUpstream, req: HttpRequest) -> HttpResponse {
		let opens_session = req.method == Method::POST && req.path == "/api/v1/session";
		let cosigns = req.method == Method::POST && req.path.ends_with("/cosign");
		match self {
			Fault::NoSession if opens_session => future::pending::<()>().await,
			Fault::NoCosign if cosigns => future::pending::<()>().await,
			Fault::SilentCosign(silent) if cosigns && silent.load(Ordering::SeqCst) => {
				future::pending::<()>().await
			},
			Fault::LongSession(len) if opens_session => {
				let body = vec![b' '; *len].into();
				return HttpResponse { status: StatusCode::OK, headers: HeaderMap::new(), body };
			},
			Fault::FailCosign(failing) if cosigns && failing.load(Ordering::SeqCst) => {
				let error = serde_json::json!({ "message": "out of order" });
				return HttpResponse::json(StatusCode::INTERNAL_SERVER_ERROR, &error);
			},
			_ => {},
		}

		let mut resp = upstream.send(req).await;
		match self {
			Fault::Session(edit) if opens_session => resp.edit_json(edit),
			Fault::CopySessionKey(key) if opens_session => {
				let key = *key.clone().wait_for(|k| k.is_some()).await.unwrap();
				resp.edit_json(|s: &mut SessionCreated| s.session_pubkey = key.unwrap());
			},
			_ => {},
		}
		resp
	}
}

/// What a registry behind a proxy says about a cosigner.
enum RegistryLie {
	/// Lists the cosigner at this domain.
	Domain(String),
	/// Answers the lookup with this many bytes.
	LongAnswer(usize),
}

/// A registry that lies about the cosigners with these pubkeys.
struct LyingRegistry(Vec<(PublicKey, RegistryLie)>);

#[async_trait::async_trait]
impl HttpProxyHandler for LyingRegistry {
	async fn handle(&self, upstream: &HttpUpstream, req: HttpRequest) -> HttpResponse {
		// a lookup has the pubkey in its query
		let lie = self.0.iter()
			.find(|(pubkey, _)| req.path.contains(&pubkey.to_string()))
			.map(|(_, lie)| lie);
		let mut resp = upstream.send(req).await;
		match lie {
			Some(RegistryLie::Domain(domain)) => resp.edit_json(|page: &mut CosignerPage| {
				for cosigner in &mut page.cosigners {
					cosigner.domain = domain.clone();
				}
			}),
			Some(RegistryLie::LongAnswer(len)) => resp.body = vec![b' '; *len].into(),
			None => {},
		}
		resp
	}
}

/// A registry that answers nothing while the flag is set.
struct RegistryOutage(Arc<AtomicBool>);

#[async_trait::async_trait]
impl HttpProxyHandler for RegistryOutage {
	async fn handle(&self, upstream: &HttpUpstream, req: HttpRequest) -> HttpResponse {
		if self.0.load(Ordering::SeqCst) {
			future::pending::<()>().await;
		}
		upstream.send(req).await
	}
}

#[tokio::test]
async fn captaind_checks_cosigners_at_startup() {
	let ctx = TestContext::new("server/captaind_checks_cosigners_at_startup").await;
	let registry = ctx.registryd("registry").await;
	let open = ctx.cosignerd("open").create().await;
	registry.register(&open).await;
	let small = ctx.cosignerd("small").cfg(|c| c.max_nonces = 21844).create().await;
	registry.register(&small).await;
	let narrow = ctx.cosignerd("narrow")
		.cfg(|c| c.max_cosign_body_bytes = 16 * 1024 * 1024)
		.create().await;
	registry.register(&narrow).await;
	let stranger = Keypair::new(&SECP, &mut rand::thread_rng()).public_key();
	let closed = ctx.cosignerd("closed").coordinator(stranger).create().await;
	registry.register(&closed).await;
	let unregistered = ctx.cosignerd("unregistered").create().await;

	let cfg = cosigners_config(&registry, vec![
		open.pubkey(), small.pubkey(), narrow.pubkey(), closed.pubkey(), unregistered.pubkey(),
	]);
	let srv = ctx.captaind("server").cfg(move |c| c.cosigners = Some(cfg)).create().await;

	let checks = srv.wait_for_cosigner_checks(5).await;

	assert_eq!(checks.ready.len(), 1);
	assert_eq!(checks.ready[0].pubkey, open.pubkey());
	assert_eq!(checks.ready[0].domain, open.domain());
	let reason = |pubkey| {
		checks.unavailable.iter().find(|l| l.pubkey == pubkey).unwrap().error.clone()
	};
	// a round of 4^8 outputs
	let reason_small = reason(small.pubkey());
	assert!(reason_small.contains("allows 21844 nonces per session, a full round needs 21845"),
		"{}", reason_small,
	);
	let reason_narrow = reason(narrow.pubkey());
	assert!(reason_narrow.contains("allows cosign requests of 16777216 bytes, a full round needs"),
		"{}", reason_narrow,
	);
	assert!(reason(closed.pubkey()).contains("not allowed by this cosigner"),
		"{}", reason(closed.pubkey()),
	);
	assert!(reason(unregistered.pubkey()).contains("not in the registry"),
		"{}", reason(unregistered.pubkey()),
	);
}

#[tokio::test]
async fn restarted_captaind_reports_only_its_own_cosigner_checks() {
	let ctx = TestContext::new("server/restarted_captaind_cosigner_checks").await;
	let registry = ctx.registryd("registry").await;
	let cosignerd = ctx.cosignerd("cosigner").create().await;
	registry.register(&cosignerd).await;
	let cfg = cosigners_config(&registry, vec![cosignerd.pubkey()]);
	let srv = ctx.captaind("server").cfg(move |c| c.cosigners = Some(cfg)).create().await;
	assert_eq!(srv.wait_for_cosigner_checks(1).await.ready.len(), 1);

	srv.stop().await.unwrap();
	cosignerd.stop().await.unwrap();
	srv.start().await.unwrap();

	let checks = srv.wait_for_cosigner_checks(1).await;
	assert!(checks.ready.is_empty(), "the first start's check: {:?}", checks.ready);
	assert_eq!(checks.unavailable.len(), 1);
}

#[tokio::test]
async fn round_signed_with_named_cosigner() {
	let ctx = TestContext::new("server/round_signed_with_named_cosigner").await;
	let registry = ctx.registryd("registry").await;
	let cosignerd = ctx.cosignerd("cosigner").create().await;
	registry.register(&cosignerd).await;
	let cfg = cosigners_config(&registry, vec![cosignerd.pubkey()]);
	let srv = ctx.captaind("server").funded(btc(10))
		.cfg(move |c| c.cosigners = Some(cfg))
		.create().await;
	let interactive = ctx.bark_sdk("interactive", &srv)
		.cfg(|c| c.daemon.manual_sync = true)
		.boarded(sat(800_000))
		.create().await;
	let proxy = naming_proxy(&srv, cosignerd.pubkey()).await;
	let delegated = ctx.bark_sdk("delegated", &proxy)
		.cfg(|c| c.daemon.manual_sync = true)
		.boarded(sat(800_000))
		.create().await;
	let id = interactive.spendable_vtxos().await.unwrap()[0].id();

	let mut rpc = srv.get_public_rpc().await;
	let mut events = rpc.subscribe_rounds(protos::Empty {}).await.unwrap().into_inner();

	// The cosigner signs a round nobody names it in.
	let (res, _) = tokio::join!(
		interactive.refresh_vtxos(vec![id]),
		async {
			tokio::time::sleep(Duration::from_secs(2)).await;
			srv.trigger_round().await;
		},
	);
	let status = res.expect("the interactive refresh succeeds");
	assert!(matches!(status, Some(RoundStatus::Unconfirmed { .. })), "{:?}", status);
	let (_, spec) = next_proposal_spec(&mut events).wait(wait_timeout()).await;
	assert_eq!(spec.global_cosign_pubkeys.len(), 2, "the server's key and the cosigner's");

	let ids = delegated.spendable_vtxos().await.unwrap().into_iter()
		.map(|v| v.id())
		.collect::<Vec<_>>();
	delegated.refresh_vtxos_delegated(ids).await
		.expect("submit the delegated participation")
		.expect("a participation was submitted");
	let mut log_signed = srv.subscribe_log::<CosignerSigned>();
	let mut log_finished = srv.subscribe_log::<RoundFinished>();
	srv.trigger_round().await;

	let signed = log_signed.recv().wait(wait_timeout()).await.unwrap();
	assert_eq!(signed.cosigner, cosignerd.pubkey());
	log_finished.recv().wait(wait_timeout()).await.unwrap();
	let (_, spec) = next_proposal_spec(&mut events).wait(wait_timeout()).await;
	assert_eq!(spec.global_cosign_pubkeys.len(), 2, "the server's key and the cosigner's");
	let session = cosignerd.session_status(spec.global_cosign_pubkeys[1]).await;
	assert_eq!(session.state, StateName::Signed, "the cosigner's key is its signed session");
}

#[tokio::test]
async fn unknown_cosigner_is_refused() {
	let ctx = TestContext::new("server/unknown_cosigner_is_refused").await;
	let registry = ctx.registryd("registry").await;
	let cfg = cosigners_config(&registry, vec![]);
	let srv = ctx.captaind("server").funded(btc(10))
		.cfg(move |c| c.cosigners = Some(cfg))
		.create().await;
	let stranger = Keypair::new(&SECP, &mut rand::thread_rng()).public_key();
	let proxy = naming_proxy(&srv, stranger).await;
	let wallet = ctx.bark_sdk("bark", &proxy)
		.cfg(|c| c.daemon.manual_sync = true)
		.boarded(sat(800_000))
		.create().await;

	let ids = wallet.spendable_vtxos().await.unwrap().into_iter()
		.map(|v| v.id())
		.collect::<Vec<_>>();
	let err = match wallet.refresh_vtxos_delegated(ids).await {
		Ok(_) => panic!("the server accepted an unknown cosigner"),
		Err(e) => e,
	};
	assert!(format!("{:#}", err).contains("can't meet cosigner strategy"), "{:#}", err);
}

/// A cosigner that fails to sign is left out of the next attempt, and so are
/// the participations that named it. They wait for a later round.
#[tokio::test]
async fn round_drops_failing_cosigner() {
	let ctx = TestContext::new("server/round_drops_failing_cosigner").await;
	let registry = ctx.registryd("registry").await;
	let good = ctx.cosignerd("good").create().await;
	registry.register(&good).await;
	let bad = ctx.cosignerd("bad").proxy(Fault::fail_cosign()).create().await;
	registry.register(&bad).await;
	let cfg = cosigners_config(&registry, vec![good.pubkey(), bad.pubkey()]);
	let srv = ctx.captaind("server").funded(btc(10)).cfg(move |c| {
		c.cosigners = Some(cfg);
		c.round_interval = Duration::from_secs(3600);
	}).create().await;

	for (name, cosigner) in [("trusts-good", good.pubkey()), ("trusts-bad", bad.pubkey())] {
		let proxy = naming_proxy(&srv, cosigner).await;
		let wallet = ctx.bark_sdk(name, &proxy)
			.cfg(|c| c.daemon.manual_sync = true)
			.boarded(sat(800_000))
			.create().await;
		let ids = wallet.spendable_vtxos().await.unwrap().into_iter()
			.map(|v| v.id())
			.collect::<Vec<_>>();
		wallet.refresh_vtxos_delegated(ids).await
			.expect("submit the delegated participation")
			.expect("a participation was submitted");
	}

	let mut log_failed = srv.subscribe_log::<CosignerFailed>();
	let mut log_waits = srv.subscribe_log::<DelegatedParticipationWaitsForCosigners>();
	let mut log_finished = srv.subscribe_log::<RoundFinished>();
	srv.trigger_round().await;

	let failed = log_failed.recv().wait(wait_timeout()).await.unwrap();
	assert_eq!(failed.cosigner, bad.pubkey());
	assert!(failed.error.contains("500"), "{}", failed.error);
	let waits = log_waits.recv().wait(wait_timeout()).await.unwrap();
	assert_eq!(waits.strategy, CosignerStrategy::RequireOne { cosigner: bad.pubkey() });
	let finished = log_finished.recv().wait(wait_timeout()).await.unwrap();
	assert_eq!(finished.attempt_seq, failed.attempt_seq + 1);
	assert_eq!(finished.nb_input_vtxos, 1);
	assert_eq!(pending_participations(&srv).await, 1, "the bad cosigner's participation waits");
}

/// The cosigners of a round are fixed as it starts. A cosigner whose retry
/// delay passes during the round doesn't join a later attempt.
#[tokio::test]
async fn cosigner_out_at_round_start_stays_out_of_the_round() {
	let ctx = TestContext::new("server/cosigner_out_at_round_start_stays_out_of_the_round").await;
	let registry = ctx.registryd("registry").await;
	let a_failing = Arc::new(AtomicBool::new(true));
	let a = ctx.cosignerd("a").proxy(Fault::FailCosign(a_failing.clone())).create().await;
	registry.register(&a).await;
	let b_silent = Arc::new(AtomicBool::new(false));
	let b = ctx.cosignerd("b").proxy(Fault::SilentCosign(b_silent.clone())).create().await;
	registry.register(&b).await;
	// Round 2 must start within a's retry delay after round 1, even on a
	// slow machine, so the delay is long and the test is slow.
	let retry_delay = Duration::from_secs(60);
	// longer than a's retry delay, so it passes while b keeps an attempt waiting
	let sign_time = retry_delay + Duration::from_secs(10);
	let mut cfg = cosigners_config(&registry, vec![a.pubkey(), b.pubkey()]);
	cfg.min_retry_delay = retry_delay;
	cfg.max_retry_delay = retry_delay;
	// b's cosign request must not give up before the signing time is out
	cfg.request_timeout = sign_time + Duration::from_secs(10);
	let srv = ctx.captaind("server").funded(btc(10)).cfg(move |c| {
		c.cosigners = Some(cfg);
		c.round_interval = Duration::from_secs(3600);
		c.round_sign_time = sign_time;
	}).create().await;
	let wallet1 = ctx.bark_sdk("bark1", &srv)
		.cfg(|c| c.daemon.manual_sync = true)
		.boarded(sat(800_000))
		.create().await;
	let wallet2 = ctx.bark_sdk("bark2", &srv)
		.cfg(|c| c.daemon.manual_sync = true)
		.boarded(sat(800_000))
		.create().await;

	// a fails the first round, which leaves it out for its retry delay
	refresh_all_delegated(&wallet1).await;
	let mut log_failed = srv.subscribe_log::<CosignerFailed>();
	let mut log_finished = srv.subscribe_log::<RoundFinished>();
	srv.trigger_round().await;
	let failed = log_failed.recv().wait(wait_timeout()).await.unwrap();
	assert_eq!(failed.cosigner, a.pubkey());
	log_finished.recv().wait(wait_timeout()).await.unwrap();
	a_failing.store(false, Ordering::SeqCst);

	// b doesn't answer, so the second round's first attempt waits out the
	// signing time, and a's retry delay passes
	b_silent.store(true, Ordering::SeqCst);
	refresh_all_delegated(&wallet2).await;
	let mut rpc = srv.get_public_rpc().await;
	let mut events = rpc.subscribe_rounds(protos::Empty {}).await.unwrap().into_inner();
	let mut log_signed = srv.subscribe_log::<CosignerSigned>();
	srv.trigger_round().await;

	let (attempt_seq, spec) = next_proposal_spec(&mut events).wait(wait_timeout()).await;
	assert_eq!(attempt_seq, 0);
	// a's retry delay may pass before the first sessions open, but not
	// before the round started
	assert_eq!(spec.global_cosign_pubkeys.len(), 2, "the server's key and b's: a is left out");
	let (attempt_seq, spec) = next_proposal_spec(&mut events)
		.wait(sign_time + wait_timeout()).await;
	assert_eq!(attempt_seq, 1);
	assert_eq!(spec.global_cosign_pubkeys.len(), 1, "only the server's key: a doesn't join");

	let failed = log_failed.recv().wait(wait_timeout()).await.unwrap();
	assert_eq!(failed.cosigner, b.pubkey());
	let finished = log_finished.recv().wait(wait_timeout()).await.unwrap();
	assert_eq!(finished.attempt_seq, 1);
	assert!(log_signed.try_recv().is_err(), "no cosigner signed the second round");
}

/// The session of a cosigner that failed to sign is ended when the attempt
/// restarts, so its key doesn't wait out the session ttl. A session that
/// signed stays signed.
#[tokio::test]
async fn restart_ends_unsigned_cosigner_session() {
	let ctx = TestContext::new("server/cosigner_abort").await;
	let registry = ctx.registryd("reg").await;
	let good = ctx.cosignerd("good").create().await;
	registry.register(&good).await;
	let bad = ctx.cosignerd("bad").proxy(Fault::fail_cosign()).create().await;
	registry.register(&bad).await;
	let cfg = cosigners_config(&registry, vec![good.pubkey(), bad.pubkey()]);
	let srv = ctx.captaind("srv").funded(btc(10)).cfg(move |c| {
		c.cosigners = Some(cfg);
		c.round_interval = Duration::from_secs(3600);
	}).create().await;
	let wallet = ctx.bark_sdk("bark", &srv)
		.cfg(|c| c.daemon.manual_sync = true)
		.boarded(sat(800_000))
		.create().await;
	refresh_all_delegated(&wallet).await;

	let mut rpc = srv.get_public_rpc().await;
	let mut events = rpc.subscribe_rounds(protos::Empty {}).await.unwrap().into_inner();
	let mut log_finished = srv.subscribe_log::<RoundFinished>();
	srv.trigger_round().await;

	let (attempt_seq, spec) = next_proposal_spec(&mut events).wait(wait_timeout()).await;
	let finished = log_finished.recv().wait(wait_timeout()).await.unwrap();
	assert_eq!(finished.attempt_seq, attempt_seq + 1, "the attempt restarted");
	// the server's key, then the sessions in the order of the configured cosigners
	let [_, good_session, bad_session] = spec.global_cosign_pubkeys[..] else {
		panic!("expected the server's key and both cosigners'");
	};
	async {
		while bad.has_session(bad_session).await {
			tokio::time::sleep(Duration::from_millis(100)).await;
		}
	}.wait(wait_timeout()).await;
	assert_eq!(good.session_status(good_session).await.state, StateName::Signed);
}

/// A cosigner that failed to sign is left out of the next round, which then
/// takes one attempt.
#[tokio::test]
async fn failing_cosigner_is_left_out_of_later_rounds() {
	let ctx = TestContext::new("server/failing_cosigner_is_left_out_of_later_rounds").await;
	let registry = ctx.registryd("registry").await;
	let good = ctx.cosignerd("good").create().await;
	registry.register(&good).await;
	let bad = ctx.cosignerd("bad").proxy(Fault::fail_cosign()).create().await;
	registry.register(&bad).await;
	let mut cfg = cosigners_config(&registry, vec![good.pubkey(), bad.pubkey()]);
	cfg.min_retry_delay = Duration::from_secs(3600);
	cfg.max_retry_delay = Duration::from_secs(3600);
	let srv = ctx.captaind("server").funded(btc(10)).cfg(move |c| {
		c.cosigners = Some(cfg);
		c.round_interval = Duration::from_secs(3600);
	}).create().await;

	let proxy = naming_proxy(&srv, good.pubkey()).await;
	let mut wallets = Vec::new();
	for name in ["first", "second"] {
		wallets.push(ctx.bark_sdk(name, &proxy)
			.cfg(|c| c.daemon.manual_sync = true)
			.boarded(sat(800_000))
			.create().await);
	}

	let mut log_failed = srv.subscribe_log::<CosignerFailed>();
	let mut log_finished = srv.subscribe_log::<RoundFinished>();
	let mut rpc = srv.get_public_rpc().await;
	for (round, wallet) in wallets.iter().enumerate() {
		let ids = wallet.spendable_vtxos().await.unwrap().into_iter()
			.map(|v| v.id())
			.collect::<Vec<_>>();
		wallet.refresh_vtxos_delegated(ids).await
			.expect("submit the delegated participation")
			.expect("a participation was submitted");
		let mut events = rpc.subscribe_rounds(protos::Empty {}).await.unwrap().into_inner();
		srv.trigger_round().await;

		let (attempt_seq, spec) = next_proposal_spec(&mut events).wait(wait_timeout()).await;
		let finished = log_finished.recv().wait(wait_timeout()).await.unwrap();
		assert_eq!(finished.nb_input_vtxos, 1);
		if round == 0 {
			let failed = log_failed.recv().wait(wait_timeout()).await.unwrap();
			assert_eq!(failed.cosigner, bad.pubkey());
			assert_eq!(spec.global_cosign_pubkeys.len(), 3, "the server's key and both cosigners'");
			assert_eq!(finished.attempt_seq, attempt_seq + 1);
		} else {
			assert!(log_failed.try_recv().is_err(), "the bad cosigner was asked again");
			assert_eq!(spec.global_cosign_pubkeys.len(), 2, "the server's key and the good one's");
			assert_eq!(finished.attempt_seq, attempt_seq);
		}
	}
}

/// A cosigner that can't open a session costs no attempt; the participations
/// that name it wait for a later round.
#[tokio::test]
async fn cosigner_session_failure_leaves_participants_pending() {
	let ctx = TestContext::new("server/cosigner_session_failure_leaves_participants_pending").await;
	let registry = ctx.registryd("registry").await;
	let stranger = Keypair::new(&SECP, &mut rand::thread_rng()).public_key();
	let closed = ctx.cosignerd("closed").coordinator(stranger).create().await;
	registry.register(&closed).await;
	let cfg = cosigners_config(&registry, vec![closed.pubkey()]);
	let srv = ctx.captaind("server").funded(btc(10)).cfg(move |c| {
		c.cosigners = Some(cfg);
		c.round_interval = Duration::from_secs(3600);
	}).create().await;

	let proxy = naming_proxy(&srv, closed.pubkey()).await;
	let trusting = ctx.bark_sdk("trusting", &proxy)
		.cfg(|c| c.daemon.manual_sync = true)
		.boarded(sat(800_000))
		.create().await;
	let ids = trusting.spendable_vtxos().await.unwrap().into_iter()
		.map(|v| v.id())
		.collect::<Vec<_>>();
	trusting.refresh_vtxos_delegated(ids).await
		.expect("submit the delegated participation")
		.expect("a participation was submitted");
	let other = ctx.bark_sdk("other", &srv)
		.cfg(|c| c.daemon.manual_sync = true)
		.boarded(sat(800_000))
		.create().await;
	let ids = other.spendable_vtxos().await.unwrap().into_iter()
		.map(|v| v.id())
		.collect::<Vec<_>>();
	other.refresh_vtxos_delegated(ids).await
		.expect("submit the delegated participation")
		.expect("a participation was submitted");

	let mut rpc = srv.get_public_rpc().await;
	let mut events = rpc.subscribe_rounds(protos::Empty {}).await.unwrap().into_inner();
	let mut log_failed = srv.subscribe_log::<CosignerFailed>();
	let mut log_waits = srv.subscribe_log::<DelegatedParticipationWaitsForCosigners>();
	let mut log_finished = srv.subscribe_log::<RoundFinished>();
	srv.trigger_round().await;

	let failed = log_failed.recv().wait(wait_timeout()).await.unwrap();
	assert_eq!(failed.cosigner, closed.pubkey());
	assert!(failed.error.contains("failed to open a session"), "{}", failed.error);
	let waits = log_waits.recv().wait(wait_timeout()).await.unwrap();
	assert_eq!(waits.attempt_seq, failed.attempt_seq);
	let finished = log_finished.recv().wait(wait_timeout()).await.unwrap();
	assert_eq!(finished.attempt_seq, failed.attempt_seq, "no restart");
	assert_eq!(finished.nb_input_vtxos, 1);
	let (attempt_seq, spec) = next_proposal_spec(&mut events).wait(wait_timeout()).await;
	assert_eq!(attempt_seq, finished.attempt_seq);
	assert_eq!(spec.global_cosign_pubkeys.len(), 1);
	assert_eq!(pending_participations(&srv).await, 1);
}

/// A cosigner whose session the round can't use is left out of the attempt,
/// which goes on without it.
#[tokio::test]
async fn round_skips_cosigners_with_bad_sessions() {
	let ctx = TestContext::new("server/round_skips_cosigners_with_bad_sessions").await;
	let registry = ctx.registryd("registry").await;
	let (good_session_key, copied_session_key) = watch::channel(None);
	let good = ctx.cosignerd("good")
		.proxy(Fault::session(move |s| {
			good_session_key.send_replace(Some(s.session_pubkey));
		}))
		.create().await;
	registry.register(&good).await;

	let server_key = Arc::new(OnceLock::new());
	let session_key = server_key.clone();
	// the tree of this round takes one nonce
	let faults = [
		(
			"srv-key",
			Fault::session(move |s| s.session_pubkey = *session_key.get().unwrap()),
			"is already a cosign pubkey of the tree",
		),
		(
			"copy-key",
			Fault::CopySessionKey(copied_session_key),
			"is already a cosign pubkey of the tree",
		),
		(
			"no-nonce",
			Fault::session(|s| {
				s.nonces.pop();
			}),
			"sent 0 nonces, asked for 1",
		),
		("long", Fault::LongSession(16 * 1024 * 1024), "is longer than"),
		("silent", Fault::NoSession, "no session within"),
	];
	let mut bad = Vec::new();
	let mut errors = HashMap::new();
	for (name, fault, error) in faults {
		let cosigner = ctx.cosignerd(name).proxy(fault).create().await;
		registry.register(&cosigner).await;
		errors.insert(cosigner.pubkey(), error);
		bad.push(cosigner);
	}

	// the good cosigner goes first, so the copy of its session key is the repeat
	let cosigners = [&good].into_iter().chain(&bad).map(|c| c.pubkey()).collect();
	let mut cfg = cosigners_config(&registry, cosigners);
	cfg.session_open_timeout = Duration::from_secs(5);
	let srv = ctx.captaind("server").funded(btc(10))
		.cfg(move |c| c.cosigners = Some(cfg))
		.create().await;
	server_key.set(musig::pubkey_to(srv.ark_info().await.server_pubkey)).unwrap();
	let proxy = naming_proxy(&srv, good.pubkey()).await;
	let wallet = ctx.bark_sdk("bark", &proxy)
		.cfg(|c| c.daemon.manual_sync = true)
		.boarded(sat(800_000))
		.create().await;
	refresh_all_delegated(&wallet).await;

	let mut rpc = srv.get_public_rpc().await;
	let mut events = rpc.subscribe_rounds(protos::Empty {}).await.unwrap().into_inner();
	let mut log_failed = srv.subscribe_log::<CosignerFailed>();
	let mut log_finished = srv.subscribe_log::<RoundFinished>();
	srv.trigger_round().await;

	let (attempt, spec) = next_proposal_spec(&mut events).wait(wait_timeout()).await;
	assert_eq!(spec.global_cosign_pubkeys.len(), 2, "the server's key and the good cosigner's");
	for _ in 0..bad.len() {
		let failed = log_failed.recv().wait(wait_timeout()).await.unwrap();
		let error = errors.remove(&failed.cosigner).expect("a bad cosigner fails once");
		assert_eq!(failed.attempt_seq, attempt);
		assert!(failed.error.contains("failed to open a session"), "{}", failed.error);
		assert!(failed.error.contains(error), "{}, expected {}", failed.error, error);
	}
	let finished = log_finished.recv().wait(wait_timeout()).await.unwrap();
	assert_eq!(finished.attempt_seq, attempt, "no restart");
	assert_eq!(finished.nb_input_vtxos, 1);
}

/// A cosigner that doesn't answer in the signing time costs an attempt, but
/// not the place of a participant that signed in time.
#[tokio::test]
async fn silent_cosigner_costs_no_participant() {
	let ctx = TestContext::new("server/silent_cosigner_costs_no_participant").await;
	let registry = ctx.registryd("registry").await;
	let silent = ctx.cosignerd("silent").proxy(Fault::NoCosign).create().await;
	registry.register(&silent).await;
	let cfg = cosigners_config(&registry, vec![silent.pubkey()]);
	let srv = ctx.captaind("server").funded(btc(10))
		.cfg(move |c| c.cosigners = Some(cfg))
		.create().await;
	let wallet = ctx.bark_sdk("bark", &srv)
		.cfg(|c| c.daemon.manual_sync = true)
		.boarded(sat(800_000))
		.create().await;
	let id = wallet.spendable_vtxos().await.unwrap()[0].id();

	let mut log_failed = srv.subscribe_log::<CosignerFailed>();
	let mut log_finished = srv.subscribe_log::<RoundFinished>();
	let (res, _) = tokio::join!(
		wallet.refresh_vtxos(vec![id]),
		async {
			tokio::time::sleep(Duration::from_secs(2)).await;
			srv.trigger_round().await;
		},
	);
	let status = res.expect("the interactive refresh succeeds");
	assert!(matches!(status, Some(RoundStatus::Unconfirmed { .. })), "{:?}", status);

	let failed = log_failed.recv().wait(wait_timeout()).await.unwrap();
	assert_eq!(failed.cosigner, silent.pubkey());
	assert!(failed.error.contains("no answer within the signing time"), "{}", failed.error);
	let finished = log_finished.recv().wait(wait_timeout()).await.unwrap();
	assert_eq!(finished.attempt_seq, failed.attempt_seq + 1);
	assert_eq!(finished.nb_input_vtxos, 1);
	assert_eq!(banned_vtxos(&srv).await, 0);
}

/// A cosigner that failed is asked again once its retry delay has passed. The
/// participation that waited for it then gets its round.
#[tokio::test]
async fn cosigner_is_used_again_after_retry_delay() {
	let ctx = TestContext::new("server/cosigner_is_used_again_after_retry_delay").await;
	let registry = ctx.registryd("registry").await;
	let failing = Arc::new(AtomicBool::new(true));
	let cosignerd = ctx.cosignerd("cosigner")
		.proxy(Fault::FailCosign(failing.clone()))
		.create().await;
	registry.register(&cosignerd).await;
	let mut cfg = cosigners_config(&registry, vec![cosignerd.pubkey()]);
	cfg.min_retry_delay = Duration::from_secs(3);
	cfg.max_retry_delay = Duration::from_secs(3);
	let srv = ctx.captaind("server").funded(btc(10))
		.cfg(move |c| c.cosigners = Some(cfg))
		.create().await;
	let proxy = naming_proxy(&srv, cosignerd.pubkey()).await;
	let wallet = ctx.bark_sdk("bark", &proxy)
		.cfg(|c| c.daemon.manual_sync = true)
		.boarded(sat(800_000))
		.create().await;
	refresh_all_delegated(&wallet).await;

	let mut log_failed = srv.subscribe_log::<CosignerFailed>();
	let mut log_waits = srv.subscribe_log::<DelegatedParticipationWaitsForCosigners>();
	let mut log_signed = srv.subscribe_log::<CosignerSigned>();
	let mut log_finished = srv.subscribe_log::<RoundFinished>();
	srv.trigger_round().await;
	let failed = log_failed.recv().wait(wait_timeout()).await.unwrap();
	assert!(failed.error.contains("500"), "{}", failed.error);
	let waits = log_waits.recv().wait(wait_timeout()).await.unwrap();
	assert_eq!(waits.attempt_seq, failed.attempt_seq + 1);
	assert_eq!(pending_participations(&srv).await, 1);

	failing.store(false, Ordering::SeqCst);
	tokio::time::sleep(Duration::from_secs(4)).await;
	srv.trigger_round().await;
	let signed = log_signed.recv().wait(wait_timeout()).await.unwrap();
	assert_eq!(signed.cosigner, cosignerd.pubkey());
	let finished = log_finished.recv().wait(wait_timeout()).await.unwrap();
	assert_eq!(finished.nb_input_vtxos, 1);
	assert_eq!(pending_participations(&srv).await, 0);
}

/// A cosigner the server found stays in use while the registry doesn't
/// answer, also once a failure made the server verify it again.
#[tokio::test]
async fn verified_cosigner_needs_no_registry() {
	let ctx = TestContext::new("server/verified_cosigner_needs_no_registry").await;
	let registry = ctx.registryd("registry").await;
	let failing = Arc::new(AtomicBool::new(true));
	let cosignerd = ctx.cosignerd("cosigner")
		.proxy(Fault::FailCosign(failing.clone()))
		.create().await;
	registry.register(&cosignerd).await;
	let outage = Arc::new(AtomicBool::new(false));
	let registry_proxy = HttpProxy::start(Arc::new(RegistryOutage(outage.clone()))).await;
	registry_proxy.set_upstream(registry.url());

	let mut cfg = cosigners_config(&registry, vec![cosignerd.pubkey()]);
	cfg.registry_url = registry_proxy.url();
	let srv = ctx.captaind("server").funded(btc(10)).cfg(move |c| {
		c.cosigners = Some(cfg);
		c.round_interval = Duration::from_secs(3600);
	}).create().await;
	assert_eq!(srv.wait_for_cosigner_checks(1).await.ready.len(), 1);
	outage.store(true, Ordering::SeqCst);

	let proxy = naming_proxy(&srv, cosignerd.pubkey()).await;
	let wallet = ctx.bark_sdk("bark", &proxy)
		.cfg(|c| c.daemon.manual_sync = true)
		.boarded(sat(800_000))
		.create().await;
	refresh_all_delegated(&wallet).await;

	let mut log_failed = srv.subscribe_log::<CosignerFailed>();
	let mut log_waits = srv.subscribe_log::<DelegatedParticipationWaitsForCosigners>();
	let mut log_signed = srv.subscribe_log::<CosignerSigned>();
	let mut log_finished = srv.subscribe_log::<RoundFinished>();
	srv.trigger_round().await;
	// after this failure the server verifies the cosigner anew
	let failed = log_failed.recv().wait(wait_timeout()).await.unwrap();
	assert!(failed.error.contains("500"), "{}", failed.error);
	log_waits.recv().wait(wait_timeout()).await.unwrap();
	assert_eq!(pending_participations(&srv).await, 1);

	failing.store(false, Ordering::SeqCst);
	srv.trigger_round().await;
	let signed = log_signed.recv().wait(wait_timeout()).await.unwrap();
	assert_eq!(signed.cosigner, cosignerd.pubkey());
	let finished = log_finished.recv().wait(wait_timeout()).await.unwrap();
	assert_eq!(finished.nb_input_vtxos, 1);
	assert_eq!(pending_participations(&srv).await, 0);
}

/// The registry only says where to look for a cosigner. Whatever it says, a
/// host that can't prove the cosigner's identity key under its own name is
/// not used.
#[tokio::test]
async fn captaind_takes_no_registry_at_its_word() {
	let ctx = TestContext::new("server/captaind_takes_no_registry_at_its_word").await;
	let registry = ctx.registryd("registry").await;
	let mut cosigners = Vec::new();
	for name in ["honest", "moved", "relayed", "with-path", "long-answer"] {
		let cosigner = ctx.cosignerd(name).create().await;
		registry.register(&cosigner).await;
		cosigners.push(cosigner);
	}
	let [honest, moved, relayed, with_path, long_answer] = &cosigners[..] else { unreachable!() };

	// passes everything on to the cosigner, which signs for its own domain only
	let relay = HttpProxy::start(Arc::new(())).await;
	relay.set_upstream(relayed.url());
	let lying_registry = HttpProxy::start(Arc::new(LyingRegistry(vec![
		(moved.pubkey(), RegistryLie::Domain(honest.domain())),
		(relayed.pubkey(), RegistryLie::Domain(relay.domain())),
		(with_path.pubkey(), RegistryLie::Domain(format!("{}/api", with_path.domain()))),
		(long_answer.pubkey(), RegistryLie::LongAnswer(100_000)),
	]))).await;
	lying_registry.set_upstream(registry.url());

	let mut cfg = cosigners_config(&registry, cosigners.iter().map(|c| c.pubkey()).collect());
	cfg.registry_url = lying_registry.url();
	let srv = ctx.captaind("server").cfg(move |c| c.cosigners = Some(cfg)).create().await;

	let checks = srv.wait_for_cosigner_checks(cosigners.len()).await;
	assert_eq!(checks.ready.len(), 1);
	assert_eq!(checks.ready[0].pubkey, honest.pubkey());
	for (cosigner, error) in [
		(moved, "doesn't hold the identity key"),
		(relayed, "doesn't hold the identity key"),
		(with_path, "not a normalized host name"),
		(long_answer, "is longer than"),
	] {
		let reason = &checks.unavailable.iter()
			.find(|l| l.pubkey == cosigner.pubkey())
			.unwrap_or_else(|| panic!("{} is in use", cosigner.name()))
			.error;
		assert!(reason.contains(error), "{}: {}, expected {}", cosigner.name(), reason, error);
	}
}
