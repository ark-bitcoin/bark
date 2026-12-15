use std::sync::Arc;
use std::time::Duration;

use bitcoin::secp256k1::{Keypair, PublicKey, rand};

use ark::SECP;
use server::config::Cosigners;
use snot_registry_client::models::CosignerPage;

use ark_testing::TestContext;
use ark_testing::daemon::cosignerd::Registryd;
use ark_testing::http_proxy::{
	HttpProxy, HttpProxyHandler, HttpRequest, HttpResponse, HttpUpstream,
};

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
	let stranger = Keypair::new(&SECP, &mut rand::thread_rng()).public_key();
	let closed = ctx.cosignerd("closed").coordinator(stranger).create().await;
	registry.register(&closed).await;
	let unregistered = ctx.cosignerd("unregistered").create().await;

	let cfg = cosigners_config(&registry,
		vec![open.pubkey(), small.pubkey(), closed.pubkey(), unregistered.pubkey()],
	);
	let srv = ctx.captaind("server").cfg(move |c| c.cosigners = Some(cfg)).create().await;

	let checks = srv.wait_for_cosigner_checks(4).await;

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
