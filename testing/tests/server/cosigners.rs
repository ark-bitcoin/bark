use std::future;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bitcoin::secp256k1::{Keypair, PublicKey, rand};

use ark::{ProtocolEncoding, SECP};
use ark::tree::signed::VtxoTreeSpec;
use bark::round::RoundStatus;
use server::config::Cosigners;
use server::database::Db;
use server_log::{RoundFinished, CosignerFailed, CosignerSigned};
use server_rpc::protos;
use snot_protocol::protocol::StateName;
use snot_registry_client::models::CosignerPage;

use ark_testing::{btc, sat, Captaind, TestContext};
use ark_testing::daemon::cosignerd::Registryd;
use ark_testing::http_proxy::{
	HttpProxy, HttpProxyHandler, HttpRequest, HttpResponse, HttpUpstream, Method, StatusCode,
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
	/// Never answers a cosign request.
	NoCosign,
	/// Fails cosign requests while the flag is set.
	FailCosign(Arc<AtomicBool>),
	/// Doesn't answer cosign requests while the flag is set.
	SilentCosign(Arc<AtomicBool>),
}

impl Fault {
	fn fail_cosign() -> Fault {
		Fault::FailCosign(Arc::new(AtomicBool::new(true)))
	}
}

#[async_trait::async_trait]
impl HttpProxyHandler for Fault {
	async fn handle(&self, upstream: &HttpUpstream, req: HttpRequest) -> HttpResponse {
		let cosigns = req.method == Method::POST && req.path.ends_with("/cosign");
		match self {
			Fault::NoCosign if cosigns => future::pending::<()>().await,
			Fault::SilentCosign(silent) if cosigns && silent.load(Ordering::SeqCst) => {
				future::pending::<()>().await
			},
			Fault::FailCosign(failing) if cosigns && failing.load(Ordering::SeqCst) => {
				let error = serde_json::json!({ "message": "out of order" });
				return HttpResponse::json(StatusCode::INTERNAL_SERVER_ERROR, &error);
			},
			_ => {},
		}
		upstream.send(req).await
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
async fn round_signed_with_cosigner() {
	let ctx = TestContext::new("server/round_signed_with_cosigner").await;
	let registry = ctx.registryd("registry").await;
	let cosignerd = ctx.cosignerd("cosigner").create().await;
	registry.register(&cosignerd).await;
	let cfg = cosigners_config(&registry, vec![cosignerd.pubkey()]);
	let srv = ctx.captaind("server").funded(btc(10))
		.cfg(move |c| c.cosigners = Some(cfg))
		.create().await;

	let wallet = ctx.bark_sdk("bark", &srv)
		.cfg(|c| c.daemon.manual_sync = true)
		.boarded(sat(800_000))
		.create().await;
	let id = wallet.spendable_vtxos().await.unwrap()[0].id();

	let mut rpc = srv.get_public_rpc().await;
	let mut events = rpc.subscribe_rounds(protos::Empty {}).await.unwrap().into_inner();
	let mut log_signed = srv.subscribe_log::<CosignerSigned>();
	let (res, _) = tokio::join!(
		wallet.refresh_vtxos(vec![id]),
		async {
			tokio::time::sleep(Duration::from_secs(2)).await;
			srv.trigger_round().await;
		},
	);
	let status = res.expect("the interactive refresh succeeds");
	assert!(matches!(status, Some(RoundStatus::Unconfirmed { .. })), "{:?}", status);

	let signed = log_signed.recv().wait(wait_timeout()).await.unwrap();
	assert_eq!(signed.cosigner, cosignerd.pubkey());
	let spec = loop {
		let event = events.message().await.unwrap().expect("event stream closed");
		if let Some(protos::round_event::Event::VtxoProposal(p)) = event.event {
			break VtxoTreeSpec::deserialize(&p.vtxos_spec).unwrap();
		}
	};
	assert_eq!(spec.global_cosign_pubkeys.len(), 2, "the server's key and the cosigner's");
	let session = cosignerd.session_status(spec.global_cosign_pubkeys[1]).await;
	assert_eq!(session.state, StateName::Signed, "the cosigner's key is its signed session");
}

/// A cosigner that fails to sign is left out of the next attempt.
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

	let wallet = ctx.bark_sdk("bark", &srv)
		.cfg(|c| c.daemon.manual_sync = true)
		.boarded(sat(800_000))
		.create().await;
	let ids = wallet.spendable_vtxos().await.unwrap().into_iter()
		.map(|v| v.id())
		.collect::<Vec<_>>();
	wallet.refresh_vtxos_delegated(ids).await
		.expect("submit the delegated participation")
		.expect("a participation was submitted");

	let mut log_failed = srv.subscribe_log::<CosignerFailed>();
	let mut log_signed = srv.subscribe_log::<CosignerSigned>();
	let mut log_finished = srv.subscribe_log::<RoundFinished>();
	srv.trigger_round().await;

	let failed = log_failed.recv().wait(wait_timeout()).await.unwrap();
	assert_eq!(failed.cosigner, bad.pubkey());
	assert!(failed.error.contains("500"), "{}", failed.error);
	let finished = log_finished.recv().wait(wait_timeout()).await.unwrap();
	assert_eq!(finished.attempt_seq, failed.attempt_seq + 1);
	let signed = log_signed.recv().wait(wait_timeout()).await.unwrap();
	assert_eq!(signed.cosigner, good.pubkey());
	assert!(log_failed.try_recv().is_err(), "the failed cosigner is not asked again");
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

	let (attempt_seq, spec) = next_proposal_spec(&mut events).await;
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
