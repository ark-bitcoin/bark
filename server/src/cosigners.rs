//! A client for cosigners, each running cosignerd.
//!
//! The server finds a cosigner's domain in the registry. It signs every
//! request to a cosigner with the server key, so a cosigner can serve only
//! the servers it lists as coordinators.

use std::cmp;
use std::collections::HashMap;
use std::{fmt, mem};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Context;
use bitcoin::secp256k1::{rand, Keypair, PublicKey};
use futures::future::{self, Either};
use http::Extensions;
use reqwest::{Request, Response, StatusCode};
use reqwest_middleware::{ClientWithMiddleware, Middleware, Next};

use ark::musig::{self, AggregatedNonce};
use ark::tree::Tree;
use ark::tree::signed::UnsignedVtxoTree;
use snot_cosignerd_client::apis::{self as cosignerd, identity_api, session_api};
use snot_cosignerd_client::coordinator::CoordinatorAuth;
use snot_protocol::challenge::{Challenge, ChallengeRequest};
use snot_protocol::protocol::{
	CosignRequest, CosignResponse, CreateSession, ErrorResponse, SessionCreated, SigSpec,
	SighashType, Tweak,
};
use snot_protocol::secp;
use snot_protocol::sighash::Spend;
use snot_registry_client::apis::{self as registry, default_api};

use crate::config;

/// How long a verified cosigner is used before it is verified again.
const VERIFIED_TTL: Duration = Duration::from_secs(10 * 60);

/// How much of a registry's or cosigner's own words goes into an error.
const MAX_QUOTE_CHARS: usize = 200;

/// A client's own error is shorter, unless it repeats what a registry or
/// cosigner sent.
const MAX_CLIENT_ERROR_BYTES: usize = 1000;

/// The registry answers a lookup by public key with at most one cosigner.
const MAX_REGISTRY_RESPONSE_BYTES: usize = 64 * 1024;

/// Room in a cosigner's answer for what doesn't grow with the round, like
/// its limits or an error.
const COSIGNER_RESPONSE_BASE_BYTES: usize = 64 * 1024;

/// More than a cosigner's answer takes per signature it is asked for: a
/// nonce or a partial signature, as hex in JSON.
const COSIGNER_RESPONSE_BYTES_PER_SIG: usize = 512;

/// More than a cosign request takes per signature without the cosign
/// pubkeys: the transaction, its prevout, the tweak and the aggregate nonce.
const COSIGN_REQUEST_BYTES_PER_SIG: usize = 1024;

/// A cosign pubkey in a cosign request: hex in quotes, and a comma.
const COSIGN_REQUEST_BYTES_PER_PUBKEY: usize = 69;

/// The registry, which lists the domain of each cosigner.
struct Registry {
	api: registry::configuration::Configuration,
}

impl Registry {
	/// The registry's health flag is ignored, [Cosigners::verify] asks the
	/// cosigner itself.
	async fn domain_of(&self, pubkey: PublicKey) -> anyhow::Result<String> {
		let pk = pubkey.to_string();
		let page = default_api::list_cosigners(&self.api, None, Some(&pk), None, None).await
			.map_err(registry_error)
			.with_context(|| format!("registry lookup at {} failed", self.api.base_path))?;
		let entry = page.cosigners.into_iter()
			.find(|c| musig::pubkey_from(c.pubkey) == pubkey)
			.with_context(|| format!("cosigner {} is not in the registry", pubkey))?;
		check_domain(&entry.domain)
			.with_context(|| format!("the registry's domain of cosigner {}", pubkey))?;
		Ok(entry.domain)
	}
}

/// The response's body, if it is at most `max_bytes` long.
async fn read_body(resp: &mut Response, max_bytes: usize) -> anyhow::Result<Vec<u8>> {
	let too_long = || anyhow!("the answer is longer than {} bytes", max_bytes);
	if resp.content_length().is_some_and(|len| len > max_bytes as u64) {
		return Err(too_long());
	}
	let mut body = Vec::new();
	while let Some(chunk) = resp.chunk().await? {
		if chunk.len() > max_bytes - body.len() {
			return Err(too_long());
		}
		body.extend_from_slice(&chunk);
	}
	Ok(body)
}

/// Refuses an answer longer than `max_bytes`. The generated clients read an
/// answer of any length.
struct MaxResponseBody {
	max_bytes: usize,
}

#[async_trait::async_trait]
impl Middleware for MaxResponseBody {
	async fn handle(
		&self,
		req: Request,
		extensions: &mut Extensions,
		next: Next<'_>,
	) -> reqwest_middleware::Result<Response> {
		let mut resp = next.run(req, extensions).await?;
		let body = read_body(&mut resp, self.max_bytes).await?;
		let mut ret = http::Response::new(body);
		*ret.status_mut() = resp.status();
		*ret.version_mut() = resp.version();
		*ret.headers_mut() = mem::take(resp.headers_mut());
		Ok(ret.into())
	}
}

/// A cosigner that holds its identity key and serves this server.
pub struct Cosigner {
	pub pubkey: PublicKey,
	pub domain: String,
	api: cosignerd::configuration::Configuration,
}

impl Cosigner {
	/// The caller checks the session it got, and ends one it can't use.
	pub async fn open_session(&self, nb_nonces: usize) -> anyhow::Result<SessionCreated> {
		let req = CreateSession { nb_nonces };
		session_api::create_session(&self.api, Some(req)).await
			.map_err(cosigner_error)
			.with_context(|| format!("cosigner at {}", self.domain))
	}

	/// Ends a session that won't sign, so the cosigner deletes its key now
	/// rather than at the end of its session ttl. A signed session keeps its
	/// answer.
	pub async fn abort(&self, session: secp::PublicKey) -> anyhow::Result<()> {
		session_api::abort(&self.api, &session.to_string()).await
			.map_err(cosigner_error)
			.with_context(|| format!("cosigner at {}", self.domain))
	}

	pub async fn cosign(
		&self,
		session: secp::PublicKey,
		req: &CosignRequest,
	) -> anyhow::Result<CosignResponse> {
		let resp = session_api::cosign(&self.api, &session.to_string(), req.clone()).await
			.map_err(cosigner_error)
			.with_context(|| format!("cosigner at {}", self.domain))?;
		if resp.partial_sigs.len() != req.sigs.len() {
			bail!("cosigner at {} sent {} partial signatures, asked for {}",
				self.domain, resp.partial_sigs.len(), req.sigs.len(),
			);
		}
		Ok(resp)
	}
}

/// A cosigner's failures in a row, and when rounds use it again.
struct Failures {
	count: u32,
	retry_at: Instant,
}

/// The cosigners this server works with.
pub struct Cosigners {
	registry: Registry,
	/// Signs every request with the server key.
	http: ClientWithMiddleware,
	scheme: &'static str,
	pubkeys: Vec<PublicKey>,
	/// What signing the largest round tree takes.
	full_round_nonces: usize,
	full_round_request_bytes: usize,
	session_open_timeout: Duration,
	min_retry_delay: Duration,
	max_retry_delay: Duration,
	verified: parking_lot::Mutex<HashMap<PublicKey, (Arc<Cosigner>, Instant)>>,
	/// Where each cosigner last proved its identity key.
	domains: parking_lot::Mutex<HashMap<PublicKey, String>>,
	failures: parking_lot::Mutex<HashMap<PublicKey, Failures>>,
}

impl Cosigners {
	/// `nb_round_nonces` is the depth of the largest round tree.
	pub fn new(
		cfg: &config::Cosigners,
		server_key: &Keypair,
		nb_round_nonces: usize,
	) -> anyhow::Result<Cosigners> {
		let max_outputs = Tree::max_leaves_for_depth(nb_round_nonces);
		let full_round_nonces = Tree::nb_nodes_for_leaves(max_outputs) - max_outputs;
		let full_round_request_bytes =
			full_round_request_bytes(nb_round_nonces, cfg.pubkeys.len());
		let max_response_bytes = full_round_nonces.saturating_add(1)
			.saturating_mul(COSIGNER_RESPONSE_BYTES_PER_SIG)
			.saturating_add(COSIGNER_RESPONSE_BASE_BYTES);

		let provider = Arc::new(rustls::crypto::ring::default_provider());
		let roots = rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
		let tls = rustls::ClientConfig::builder_with_provider(provider)
			.with_safe_default_protocol_versions()
			.context("rustls has no safe protocol versions")?
			.with_root_certificates(roots)
			.with_no_client_auth();
		let http = reqwest::Client::builder()
			.tls_backend_preconfigured(tls)
			.timeout(cfg.request_timeout)
			.redirect(reqwest::redirect::Policy::none())
			.build()
			.context("failed to build the cosigner http client")?;

		// A struct literal: the generated default builds a client that panics
		// without a process-wide rustls provider. The registry gets a client of
		// its own, with its own size limit and no coordinator signature.
		let registry = Registry {
			api: registry::configuration::Configuration {
				base_path: cfg.registry_url.trim_end_matches('/').to_owned(),
				user_agent: None,
				client: reqwest_middleware::ClientBuilder::new(http.clone())
					.with(MaxResponseBody { max_bytes: MAX_REGISTRY_RESPONSE_BYTES })
					.build(),
				basic_auth: None,
				oauth_access_token: None,
				bearer_access_token: None,
				api_key: None,
			},
		};
		let http = reqwest_middleware::ClientBuilder::new(http)
			.with(MaxResponseBody { max_bytes: max_response_bytes })
			.with(CoordinatorAuth::new(musig::keypair_to(server_key)))
			.build();

		Ok(Cosigners {
			registry,
			http,
			scheme: if cfg.allow_insecure { "http" } else { "https" },
			pubkeys: cfg.pubkeys.clone(),
			full_round_nonces,
			full_round_request_bytes,
			session_open_timeout: cfg.session_open_timeout,
			min_retry_delay: cfg.min_retry_delay,
			max_retry_delay: cfg.max_retry_delay,
			verified: parking_lot::Mutex::new(HashMap::new()),
			domains: parking_lot::Mutex::new(HashMap::new()),
			failures: parking_lot::Mutex::new(HashMap::new()),
		})
	}

	pub fn pubkeys(&self) -> &[PublicKey] {
		&self.pubkeys
	}

	/// The cosigners that rounds don't leave out after a failure.
	pub fn usable(&self) -> Vec<PublicKey> {
		let now = Instant::now();
		let failures = self.failures.lock();
		self.pubkeys.iter()
			.filter(|pk| failures.get(pk).is_none_or(|f| f.retry_at <= now))
			.copied()
			.collect()
	}

	pub fn is_configured(&self, pubkey: &PublicKey) -> bool {
		self.pubkeys.contains(pubkey)
	}

	/// Finds the cosigner and checks that it holds its identity key and
	/// serves this server, up to a full round.
	///
	/// The cosigner is also looked for where it last proved its key, so a
	/// registry that is down or lies can't take a cosigner out of rounds
	/// once the server found it.
	pub async fn verify(&self, pubkey: PublicKey) -> anyhow::Result<Cosigner> {
		let known = self.domains.lock().get(&pubkey).cloned();
		let Some(known) = known else {
			let domain = self.registry.domain_of(pubkey).await?;
			return self.verify_at(pubkey, &domain).await;
		};

		// Side by side: a host that is gone or a registry that is down may
		// take longer to fail than a round waits for a session.
		let at_known = self.verify_at(pubkey, &known);
		let elsewhere = async {
			let domain = self.registry.domain_of(pubkey).await?;
			if domain == known {
				return Ok(None);
			}
			self.verify_at(pubkey, &domain).await.map(Some)
		};
		tokio::pin!(at_known, elsewhere);
		let (at_known, elsewhere) = match future::select(at_known, elsewhere).await {
			Either::Left((Ok(c), _)) | Either::Right((Ok(Some(c)), _)) => return Ok(c),
			Either::Left((res, elsewhere)) => (res, elsewhere.await),
			Either::Right((res, at_known)) => (at_known.await, res),
		};
		match (at_known, elsewhere) {
			(Ok(c), _) | (_, Ok(Some(c))) => Ok(c),
			(Err(e), Ok(None)) => Err(e),
			(Err(e), Err(elsewhere)) => bail!("{:#}; not found elsewhere: {:#}", e, elsewhere),
		}
	}

	async fn verify_at(&self, pubkey: PublicKey, domain: &str) -> anyhow::Result<Cosigner> {
		// A struct literal: the generated default builds a client that panics
		// without a process-wide rustls provider.
		let api = cosignerd::configuration::Configuration {
			base_path: format!("{}://{}", self.scheme, domain),
			user_agent: None,
			client: self.http.clone(),
			basic_auth: None,
			oauth_access_token: None,
			bearer_access_token: None,
			api_key: None,
		};
		// Neither the registry's word nor the host's own proves who answers
		// there, now or later. The signature covers the domain, so another
		// host can't get it from the cosigner.
		let challenge = Challenge(rand::random());
		let answer = identity_api::challenge(&api, ChallengeRequest { challenge }).await
			.map_err(cosigner_error)
			.with_context(|| format!("cosigner at {}", domain))?;
		if !answer.verify(&musig::pubkey_to(pubkey), domain, challenge) {
			bail!("the host at {} doesn't hold the identity key of cosigner {}", domain, pubkey);
		}
		let limits = session_api::limits(&api).await
			.map_err(cosigner_error)
			.with_context(|| format!("cosigner at {}", domain))?;
		// A round names its cosigners before it knows how large it gets.
		if limits.max_nonces < self.full_round_nonces {
			bail!("cosigner at {} allows {} nonces per session, a full round needs {}",
				domain, limits.max_nonces, self.full_round_nonces,
			);
		}
		if limits.max_cosign_body_bytes < self.full_round_request_bytes {
			bail!("cosigner at {} allows cosign requests of {} bytes, a full round needs {}",
				domain, limits.max_cosign_body_bytes, self.full_round_request_bytes,
			);
		}
		self.domains.lock().insert(pubkey, domain.to_owned());
		Ok(Cosigner { pubkey, domain: domain.to_owned(), api })
	}

	/// The cosigner, verified at most [VERIFIED_TTL] ago.
	pub async fn get(&self, pubkey: PublicKey) -> anyhow::Result<Arc<Cosigner>> {
		if let Some((cosigner, at)) = self.verified.lock().get(&pubkey) {
			if at.elapsed() < VERIFIED_TTL {
				return Ok(cosigner.clone());
			}
		}
		let cosigner = Arc::new(self.verify(pubkey).await?);
		self.verified.lock().insert(pubkey, (cosigner.clone(), Instant::now()));
		Ok(cosigner)
	}

	/// Opens a session at the cosigner, which is verified first if that was
	/// not done recently.
	///
	/// A round attempt waits for this, so all of it has one time limit.
	pub async fn open_session(
		&self,
		pubkey: PublicKey,
		nb_nonces: usize,
	) -> anyhow::Result<(Arc<Cosigner>, SessionCreated)> {
		let open = async {
			let cosigner = self.get(pubkey).await?;
			let session = cosigner.open_session(nb_nonces).await?;
			Ok((cosigner, session))
		};
		match tokio::time::timeout(self.session_open_timeout, open).await {
			Ok(res) => res,
			// A session the cosigner opens after this can't be ended: its key
			// never arrives. It holds the key until its session ttl runs out.
			Err(_) => bail!("no session within {:?}", self.session_open_timeout),
		}
	}

	fn retry_delay(&self, failures: u32) -> Duration {
		let factor = 1_u32.checked_shl(failures.saturating_sub(1)).unwrap_or(u32::MAX);
		cmp::min(self.min_retry_delay.saturating_mul(factor), self.max_retry_delay)
	}

	/// The cosigner failed to open a session or to sign. Rounds leave it out
	/// for a while and it is verified again on its next use.
	pub fn failed(&self, pubkey: PublicKey) {
		self.verified.lock().remove(&pubkey);
		let now = Instant::now();
		let mut failures = self.failures.lock();
		let f = failures.entry(pubkey).or_insert(Failures { count: 0, retry_at: now });
		f.count = f.count.saturating_add(1);
		f.retry_at = now + self.retry_delay(f.count);
	}

	/// The cosigner signed a round attempt.
	pub fn signed(&self, pubkey: PublicKey) {
		self.failures.lock().remove(&pubkey);
	}

	/// Verifies every configured cosigner and logs whether it can be used.
	pub async fn verify_all(&self) {
		let verified = futures::future::join_all(self.pubkeys.iter().map(|pk| self.get(*pk))).await;
		for (pubkey, res) in self.pubkeys.iter().zip(verified) {
			match res {
				Ok(cosigner) => {
					slog!(CosignerReady, pubkey: *pubkey, domain: cosigner.domain.clone());
				},
				Err(e) => {
					slog!(CosignerUnavailable, pubkey: *pubkey, error: format!("{:#}", e));
				},
			}
		}
	}
}

/// A request to sign every internal node of the tree as a global cosigner.
///
/// The aggregate nonces are expected for all internal nodes, ordered from
/// leaves to root.
pub fn cosign_request(tree: &UnsignedVtxoTree, agg_nonces: &[AggregatedNonce]) -> CosignRequest {
	let mut transactions = Vec::with_capacity(tree.nb_internal_nodes());
	let mut sigs = Vec::with_capacity(tree.nb_internal_nodes());
	for (idx, (node, agg_nonce)) in tree.internal_node_cosign_data().zip(agg_nonces).enumerate() {
		transactions.push(node.tx.clone());
		sigs.push(SigSpec {
			tx_index: idx,
			input_index: 0,
			prevouts: vec![node.prevout],
			sighash_type: SighashType::Default,
			spend: Spend::Key,
			tweak: Tweak::Bip341 { merkle_root: node.merkle_root },
			pubkeys: node.pubkeys.into_iter().map(musig::pubkey_to).collect(),
			agg_nonce: *agg_nonce,
		});
	}
	CosignRequest { transactions, sigs }
}

/// No request to sign a round of this server is longer than this.
///
/// A signature names the cosign pubkeys of all leaves below its node, so
/// every level of the tree names each leaf once. It also names the global
/// cosign pubkeys: the server's and one per cosigner.
fn full_round_request_bytes(nb_round_nonces: usize, nb_cosigners: usize) -> usize {
	let max_outputs = Tree::max_leaves_for_depth(nb_round_nonces);
	let nb_sigs = Tree::nb_nodes_for_leaves(max_outputs) - max_outputs;
	let nb_global_pubkeys = nb_cosigners.saturating_add(1);
	let per_sig = COSIGN_REQUEST_BYTES_PER_PUBKEY.saturating_mul(nb_global_pubkeys)
		.saturating_add(COSIGN_REQUEST_BYTES_PER_SIG);
	let leaf_pubkeys = COSIGN_REQUEST_BYTES_PER_PUBKEY.saturating_mul(nb_round_nonces)
		.saturating_mul(max_outputs);
	nb_sigs.saturating_mul(per_sig).saturating_add(leaf_pubkeys)
}

/// The domain goes into the URL of every request to the cosigner, so it
/// must be a host name with an optional port, in the one spelling that the
/// cosigner signs.
fn check_domain(domain: &str) -> anyhow::Result<()> {
	match snot_protocol::domain::normalize(domain) {
		Ok(normalized) if normalized == domain => Ok(()),
		_ => bail!("not a normalized host name: {}", quote(domain)),
	}
}

/// The start of what a registry or cosigner sent, safe to log.
fn quote(remote: &str) -> String {
	format!("{:?}", remote.chars().take(MAX_QUOTE_CHARS).collect::<String>())
}

/// The generated clients parse an error answer per status; this keeps its message.
fn answer_error(status: StatusCode, content: &str) -> anyhow::Error {
	match serde_json::from_str::<ErrorResponse>(content) {
		Ok(err) => anyhow!("answered {}: {}", status, quote(&err.message)),
		Err(_) => anyhow!("answered {}", status),
	}
}

fn cosigner_error<T>(e: cosignerd::Error<T>) -> anyhow::Error
where
	T: fmt::Debug + Send + Sync + 'static,
{
	match e {
		cosignerd::Error::ResponseError(r) => answer_error(r.status, &r.content),
		e => client_error(e.into()),
	}
}

fn registry_error<T>(e: registry::Error<T>) -> anyhow::Error
where
	T: fmt::Debug + Send + Sync + 'static,
{
	match e {
		registry::Error::ResponseError(r) => answer_error(r.status, &r.content),
		e => client_error(e.into()),
	}
}

/// A client's own error can repeat what the other side sent: the answer that
/// serde could not decode, the names in a TLS certificate. Only the start of
/// such an error is kept.
fn client_error(e: anyhow::Error) -> anyhow::Error {
	let text = format!("{:#}", e);
	if text.len() <= MAX_CLIENT_ERROR_BYTES && !text.contains(char::is_control) {
		return e;
	}
	anyhow!("{}", quote(&text))
}

#[cfg(test)]
mod test {
	use std::sync::atomic::{AtomicUsize, Ordering};

	use tokio::io::{AsyncReadExt, AsyncWriteExt};
	use tokio::net::TcpListener;

	use bitcoin::{Amount, OutPoint};
	use bitcoin::hashes::{sha256, Hash};
	use bitcoin_ext::{BlockDelta, BlockHeight};

	use ark::{VtxoPolicy, VtxoRequest, SECP};
	use ark::tree::signed::{VtxoLeafSpec, VtxoTreeSpec};
	use snot_protocol::challenge::ChallengeResponse;
	use snot_protocol::protocol::SessionLimits;

	use super::*;

	fn new_key() -> Keypair {
		Keypair::new(&SECP, &mut rand::thread_rng())
	}

	fn config(min_retry_delay: Duration, max_retry_delay: Duration) -> config::Cosigners {
		config::Cosigners {
			registry_url: "https://registry.example.com".into(),
			pubkeys: vec![new_key().public_key(), new_key().public_key()],
			request_timeout: Duration::from_secs(30),
			session_open_timeout: Duration::from_secs(1),
			min_retry_delay,
			max_retry_delay,
			allow_insecure: false,
		}
	}

	fn cosigners(min_retry_delay: Duration, max_retry_delay: Duration) -> Cosigners {
		Cosigners::new(&config(min_retry_delay, max_retry_delay), &new_key(), 8).unwrap()
	}

	/// Answers every request with a body that never ends.
	async fn endless_server() -> String {
		let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
		let url = format!("http://{}", listener.local_addr().unwrap());
		tokio::spawn(async move {
			loop {
				let (mut conn, _) = listener.accept().await.unwrap();
				tokio::spawn(async move {
					let _ = conn.read(&mut [0; 4096]).await;
					let head = "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\
						transfer-encoding: chunked\r\n\r\n";
					let _ = conn.write_all(head.as_bytes()).await;
					let chunk = format!("1000\r\n{}\r\n", " ".repeat(0x1000));
					while conn.write_all(chunk.as_bytes()).await.is_ok() {}
				});
			}
		});
		url
	}

	/// How a fake host answers.
	#[derive(Clone, Copy)]
	enum Host {
		Up,
		OutOfOrder,
		/// Takes requests and never answers them.
		Silent,
	}

	/// A plain http server. `answer` gets the server's own domain, the
	/// request line and the body, and gives the status and the JSON that a
	/// host that is up sends.
	async fn serve(
		answer: impl Fn(&str, &str, &[u8]) -> (u16, String) + Send + Sync + 'static,
	) -> (String, Arc<parking_lot::Mutex<Host>>) {
		let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
		let domain = listener.local_addr().unwrap().to_string();
		let host = Arc::new(parking_lot::Mutex::new(Host::Up));
		let answer = Arc::new(answer);
		let (own_domain, own_host) = (domain.clone(), host.clone());
		tokio::spawn(async move {
			loop {
				let (mut conn, _) = listener.accept().await.unwrap();
				let (answer, domain, host) = (answer.clone(), own_domain.clone(), own_host.clone());
				tokio::spawn(async move {
					let mut req = Vec::new();
					let mut buf = [0; 4096];
					let body_start = loop {
						if let Some(end) = req.windows(4).position(|w| w == b"\r\n\r\n") {
							break end + 4;
						}
						match conn.read(&mut buf).await {
							Ok(n) if n > 0 => req.extend_from_slice(&buf[..n]),
							_ => return,
						}
					};
					let head = String::from_utf8_lossy(&req[..body_start]).to_lowercase();
					let body_len = head.lines()
						.find_map(|l| l.strip_prefix("content-length:"))
						.map(|len| len.trim().parse::<usize>().unwrap())
						.unwrap_or(0);
					while req.len() < body_start + body_len {
						match conn.read(&mut buf).await {
							Ok(n) if n > 0 => req.extend_from_slice(&buf[..n]),
							_ => return,
						}
					}

					let line = String::from_utf8_lossy(&req).lines().next().unwrap().to_owned();
					let up = answer(&domain, &line, &req[body_start..]);
					let host = *host.lock();
					let (status, body) = match host {
						Host::Up => up,
						Host::OutOfOrder => (500, r#"{"message":"out of order"}"#.to_owned()),
						Host::Silent => return std::future::pending().await,
					};
					let resp = format!(
						"HTTP/1.1 {} -\r\ncontent-type: application/json\r\n\
						content-length: {}\r\nconnection: close\r\n\r\n{}",
						status, body.len(), body,
					);
					let _ = conn.write_all(resp.as_bytes()).await;
				});
			}
		});
		(domain, host)
	}

	/// A host that proves the identity key.
	struct FakeCosigner {
		domain: String,
		host: Arc<parking_lot::Mutex<Host>>,
		challenges: Arc<AtomicUsize>,
	}

	async fn fake_cosigner(identity: &Keypair) -> FakeCosigner {
		let identity = musig::keypair_to(identity);
		let challenges = Arc::new(AtomicUsize::new(0));
		let nb_challenges = challenges.clone();
		let (domain, host) = serve(move |domain, line, body| {
			if line.starts_with("POST /api/v1/challenge ") {
				nb_challenges.fetch_add(1, Ordering::SeqCst);
				let req = serde_json::from_slice::<ChallengeRequest>(body).unwrap();
				let resp = ChallengeResponse::sign(&identity, domain, req.challenge);
				(200, serde_json::to_string(&resp).unwrap())
			} else if line.starts_with("GET /api/v1/limits ") {
				let limits = SessionLimits {
					session_ttl_secs: 60,
					max_nonces: 1024,
					max_cosign_body_bytes: 1024 * 1024,
				};
				(200, serde_json::to_string(&limits).unwrap())
			} else {
				(404, "{}".into())
			}
		}).await;
		FakeCosigner { domain, host, challenges }
	}

	/// A registry that lists every cosigner at `domain`.
	struct FakeRegistry {
		url: String,
		host: Arc<parking_lot::Mutex<Host>>,
		domain: Arc<parking_lot::Mutex<String>>,
	}

	async fn fake_registry(domain: &str) -> FakeRegistry {
		let domain = Arc::new(parking_lot::Mutex::new(domain.to_owned()));
		let listed = domain.clone();
		let (own_domain, host) = serve(move |_, line, _| {
			let Some(query) = line.strip_prefix("GET /api/v1/cosigner?pubkey=") else {
				return (404, "{}".into());
			};
			let pubkey = query.split(' ').next().unwrap();
			let now = "2026-01-01T00:00:00Z";
			(200, serde_json::json!({
				"cosigners": [{
					"pubkey": pubkey, "domain": *listed.lock(),
					"registered_at": now, "updated_at": now,
					"healthy": null, "checked_at": null,
				}],
				"next_cursor": null,
			}).to_string())
		}).await;
		FakeRegistry { url: format!("http://{}", own_domain), host, domain }
	}

	/// The cosigners of a server that works with `identity` only.
	fn cosigners_at(registry: &FakeRegistry, identity: &Keypair) -> Cosigners {
		let mut cfg = config(Duration::ZERO, Duration::ZERO);
		cfg.registry_url = registry.url.clone();
		cfg.pubkeys = vec![identity.public_key()];
		cfg.allow_insecure = true;
		// a tree of four outputs, which the fake cosigner's limits allow
		Cosigners::new(&cfg, &new_key(), 1).unwrap()
	}

	/// Far less than the request timeout, which a wait for a silent host takes.
	async fn in_time<T>(fut: impl Future<Output = T>) -> T {
		tokio::time::timeout(Duration::from_secs(5), fut).await.expect("waited for a silent host")
	}

	#[tokio::test]
	async fn verified_cosigner_needs_no_registry() {
		let identity = new_key();
		let pubkey = identity.public_key();
		let cosigner = fake_cosigner(&identity).await;
		let registry = fake_registry(&cosigner.domain).await;
		let cosigners = cosigners_at(&registry, &identity);
		assert_eq!(cosigners.verify(pubkey).await.unwrap().domain, cosigner.domain);

		for down in [Host::OutOfOrder, Host::Silent] {
			*registry.host.lock() = down;
			assert_eq!(in_time(cosigners.verify(pubkey)).await.unwrap().domain, cosigner.domain);

			// a failure doesn't make the server forget where the cosigner is
			cosigners.failed(pubkey);
			assert_eq!(in_time(cosigners.get(pubkey)).await.unwrap().domain, cosigner.domain);
		}
	}

	#[tokio::test]
	async fn moved_cosigner_is_found_through_the_registry() {
		let identity = new_key();
		let pubkey = identity.public_key();
		for gone in [Host::OutOfOrder, Host::Silent] {
			let old = fake_cosigner(&identity).await;
			let new = fake_cosigner(&identity).await;
			let registry = fake_registry(&old.domain).await;
			let cosigners = cosigners_at(&registry, &identity);
			assert_eq!(cosigners.verify(pubkey).await.unwrap().domain, old.domain);

			*old.host.lock() = gone;
			*registry.domain.lock() = new.domain.clone();
			assert_eq!(in_time(cosigners.verify(pubkey)).await.unwrap().domain, new.domain);

			// from then on it is looked for at its new domain
			*registry.host.lock() = Host::OutOfOrder;
			let old_challenges = old.challenges.load(Ordering::SeqCst);
			assert_eq!(cosigners.verify(pubkey).await.unwrap().domain, new.domain);
			assert_eq!(old.challenges.load(Ordering::SeqCst), old_challenges);
		}
	}

	#[tokio::test]
	async fn lying_registry_moves_no_verified_cosigner() {
		let identity = new_key();
		let pubkey = identity.public_key();
		let cosigner = fake_cosigner(&identity).await;
		let impostor = fake_cosigner(&new_key()).await;
		let registry = fake_registry(&cosigner.domain).await;
		let cosigners = cosigners_at(&registry, &identity);
		cosigners.verify(pubkey).await.unwrap();

		*registry.domain.lock() = impostor.domain.clone();
		assert_eq!(cosigners.verify(pubkey).await.unwrap().domain, cosigner.domain);

		// not while the cosigner is out of order either
		*cosigner.host.lock() = Host::OutOfOrder;
		let err = format!("{:#}", cosigners.verify(pubkey).await.err().unwrap());
		assert!(err.contains("answered 500"), "{}", err);
		assert!(err.contains("doesn't hold the identity key"), "{}", err);
		*cosigner.host.lock() = Host::Up;
		*registry.host.lock() = Host::OutOfOrder;
		assert_eq!(cosigners.verify(pubkey).await.unwrap().domain, cosigner.domain);
	}

	#[tokio::test]
	async fn cosigner_that_is_gone_is_not_found() {
		let identity = new_key();
		let pubkey = identity.public_key();
		let cosigner = fake_cosigner(&identity).await;
		let registry = fake_registry(&cosigner.domain).await;
		let cosigners = cosigners_at(&registry, &identity);
		cosigners.verify(pubkey).await.unwrap();
		assert_eq!(cosigner.challenges.load(Ordering::SeqCst), 1);

		// the registry lists it where it was, which is asked once
		*cosigner.host.lock() = Host::OutOfOrder;
		let err = format!("{:#}", cosigners.verify(pubkey).await.err().unwrap());
		assert!(err.contains("answered 500") && !err.contains("elsewhere"), "{}", err);
		assert_eq!(cosigner.challenges.load(Ordering::SeqCst), 2);

		*registry.host.lock() = Host::OutOfOrder;
		let err = format!("{:#}", cosigners.verify(pubkey).await.err().unwrap());
		assert!(err.contains("answered 500") && err.contains("not found elsewhere"), "{}", err);
		assert!(err.contains("registry lookup"), "{}", err);

		// a cosigner the server never found needs the registry
		let stranger = new_key().public_key();
		let err = format!("{:#}", cosigners.verify(stranger).await.err().unwrap());
		assert!(err.contains("registry lookup") && !err.contains("elsewhere"), "{}", err);
	}

	#[tokio::test]
	async fn undecodable_answers_are_not_repeated() {
		// a string where an object belongs, which serde repeats in its error
		let (junk, _) = serve(|_, _, _| (200, format!("{:?}", "a".repeat(50_000)))).await;
		let identity = new_key();

		let cosigners = cosigners_at(&fake_registry(&junk).await, &identity);
		let err = format!("{:#}", cosigners.verify(identity.public_key()).await.err().unwrap());
		assert!(err.contains("cosigner at") && err.contains("invalid type"), "{}", err);
		assert!(err.len() < MAX_QUOTE_CHARS + 100, "{}", err.len());

		let mut cfg = config(Duration::ZERO, Duration::ZERO);
		cfg.registry_url = format!("http://{}", junk);
		let cosigners = Cosigners::new(&cfg, &new_key(), 1).unwrap();
		let lookup = cosigners.registry.domain_of(cosigners.pubkeys()[0]).await;
		let err = format!("{:#}", lookup.unwrap_err());
		assert!(err.contains("registry lookup") && err.contains("invalid type"), "{}", err);
		assert!(err.len() < MAX_QUOTE_CHARS + 100, "{}", err.len());
	}

	#[tokio::test]
	async fn endless_answers_are_cut_off() {
		let mut cfg = config(Duration::ZERO, Duration::ZERO);
		cfg.registry_url = endless_server().await;
		// a tree of four outputs, so a cosigner's answer is small
		let cosigners = Cosigners::new(&cfg, &new_key(), 1).unwrap();

		let lookup = cosigners.registry.domain_of(cosigners.pubkeys()[0]);
		let err = tokio::time::timeout(Duration::from_secs(10), lookup).await
			.expect("the registry's answer is cut off").unwrap_err();
		assert!(format!("{:#}", err).contains("is longer than"), "{:#}", err);

		let request = cosigners.http.get(&cfg.registry_url).send();
		let err = tokio::time::timeout(Duration::from_secs(10), request).await
			.expect("the cosigner's answer is cut off").unwrap_err();
		assert!(format!("{:#}", err).contains("is longer than"), "{:#}", err);
	}

	#[test]
	fn full_round_request_is_within_its_size_bound() {
		let nb_cosigners = 2;
		for nb_round_nonces in 1..=3 {
			// every output is an interactive one, of a round that moves all bitcoin
			let nb_outputs = Tree::max_leaves_for_depth(nb_round_nonces);
			let vtxos = (0..nb_outputs).map(|i| VtxoLeafSpec {
				vtxo: VtxoRequest {
					amount: Amount::MAX_MONEY / nb_outputs as u64,
					policy: VtxoPolicy::new_pubkey(new_key().public_key()),
				},
				cosign_pubkey: Some(new_key().public_key()),
				unlock_hash: sha256::Hash::hash(&i.to_be_bytes()),
			}).collect();
			let global_cosign_pubkeys = (0..=nb_cosigners)
				.map(|_| new_key().public_key())
				.collect();
			let spec = VtxoTreeSpec::new(
				vtxos, new_key().public_key(), BlockHeight::new(101_000), BlockDelta::new(2016),
				global_cosign_pubkeys,
			).unwrap();
			let tree = spec.into_unsigned_tree(OutPoint::null());
			let agg_nonce = musig::nonce_agg(&[&musig::nonce_pair(&new_key()).1]);
			let agg_nonces = vec![agg_nonce; tree.nb_internal_nodes()];

			let request = serde_json::to_vec(&cosign_request(&tree, &agg_nonces)).unwrap();
			let bound = full_round_request_bytes(nb_round_nonces, nb_cosigners);
			assert!(request.len() <= bound, "{} > {}", request.len(), bound);
			// a bound far above it would refuse cosigners for nothing
			assert!(request.len() > bound / 10 * 9, "{} is far below {}", request.len(), bound);
		}
	}

	#[test]
	fn failed_cosigner_is_left_out_until_its_retry_delay_passed() {
		let cosigners = cosigners(Duration::from_secs(60), Duration::from_secs(600));
		let (a, b) = (cosigners.pubkeys()[0], cosigners.pubkeys()[1]);
		assert_eq!(cosigners.usable(), vec![a, b]);

		cosigners.failed(a);
		cosigners.failed(a);
		assert_eq!(cosigners.usable(), vec![b]);
		assert_eq!(cosigners.failures.lock()[&a].count, 2);

		cosigners.signed(a);
		assert_eq!(cosigners.usable(), vec![a, b]);

		assert_eq!(cosigners.retry_delay(1), Duration::from_secs(60));
		assert_eq!(cosigners.retry_delay(2), Duration::from_secs(120));
		assert_eq!(cosigners.retry_delay(4), Duration::from_secs(480));
		assert_eq!(cosigners.retry_delay(5), Duration::from_secs(600));
		assert_eq!(cosigners.retry_delay(u32::MAX), Duration::from_secs(600));
	}

	#[test]
	fn domain_is_a_normalized_host_name() {
		for good in ["cosigner.example.org", "cosigner.example.org:8443", "127.0.0.1:3600"] {
			check_domain(good).unwrap();
		}
		for bad in [
			"", "Cosigner.example.org", "cosigner.example.org:443", " cosigner.example.org",
			"cosigner.example.org/api", "cosigner.example.org?x=1", "cosigner.example.org#x",
			"user@cosigner.example.org", "user:pw@cosigner.example.org", "[::1]:3600",
			"https://cosigner.example.org", "cosigner.example.org:0", "127.1", "a\nb",
		] {
			check_domain(bad).expect_err(bad);
		}

		let long = "a".repeat(10_000);
		let err = check_domain(&long).unwrap_err().to_string();
		assert!(err.len() < MAX_QUOTE_CHARS + 100, "{}", err.len());
	}

	#[test]
	fn failed_cosigner_stays_in_use_without_retry_delay() {
		let cosigners = cosigners(Duration::ZERO, Duration::ZERO);
		let (a, b) = (cosigners.pubkeys()[0], cosigners.pubkeys()[1]);
		cosigners.failed(a);
		assert_eq!(cosigners.usable(), vec![a, b]);
	}
}
