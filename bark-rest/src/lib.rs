
#[macro_use]
extern crate anyhow;

pub mod api;
pub mod auth;
pub mod config;
pub mod error;
#[cfg(feature = "web-ui")]
pub mod web;
#[cfg(feature = "swagger-ui")]
mod swagger;

mod notifications;

pub use crate::config::Config;
use crate::notifications::NotificationManager;
pub use axum::http;

use crate::auth::AuthToken;
use crate::error::{ErrorResponse, unprocessable};

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::Arc;

use anyhow::Context;
use axum::routing::get;
use log::{error, warn, info};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use axum::http::{header, Method, HeaderValue};
use tower_http::cors::CorsLayer;
use utoipa::{Modify, OpenApi};
use utoipa::openapi::{Content, Ref, ResponseBuilder};
use utoipa::openapi::security::{HttpAuthScheme, HttpBuilder, SecurityScheme};
use utoipa_axum::router::OpenApiRouter;

use bark::Wallet;
use bark::onchain::OnchainWalletTrait;
use bark_json::web::CreateWalletRequest;

pub type BoxFuture<T> =
	Pin<Box<dyn Future<Output = T> + Send + 'static>>;

pub type OnWalletCreate = dyn Fn(CreateWalletRequest)
	-> BoxFuture<anyhow::Result<Wallet>> + Send + Sync;

pub type OnWalletDelete = dyn Fn()
	-> BoxFuture<anyhow::Result<()>> + Send + Sync;

/// A hook that returns the wallet's BIP-39 mnemonic phrase.
pub type OnGetMnemonic = dyn Fn()
	-> BoxFuture<anyhow::Result<String>> + Send + Sync;

/// Management of Nostr Wallet Connect connections.
///
/// Implemented by barkd, which owns the running services. bark-rest only
/// exposes them over HTTP and holds no NWC state of its own.
#[cfg(feature = "nwc")]
pub trait NwcApi: Send + Sync + 'static {
	fn create(&self, req: bark_json::web::NwcConnectionRequest)
		-> BoxFuture<anyhow::Result<bark_json::web::NwcConnectionResponse>>;

	fn list(&self) -> BoxFuture<anyhow::Result<bark_json::web::NwcConnectionListResponse>>;

	/// Returns whether there was a connection to revoke.
	fn revoke(&self, client_pubkey: &str) -> BoxFuture<anyhow::Result<bool>>;

	fn relays(&self) -> BoxFuture<anyhow::Result<bark_json::web::NwcRelaysResponse>>;

	/// Serve NWC on one more relay. Returns the relays afterwards.
	fn add_relay(&self, relay: String)
		-> BoxFuture<anyhow::Result<bark_json::web::NwcRelaysResponse>>;

	/// Stop serving NWC on a relay. Returns the relays afterwards.
	fn remove_relay(&self, relay: String)
		-> BoxFuture<anyhow::Result<bark_json::web::NwcRelaysResponse>>;
}

const CRATE_VERSION : &'static str = env!("CARGO_PKG_VERSION");

// NB please keep below 1000 chars for crates.io publish
const API_DESCRIPTION: &str = "\
A simple REST API for barkd, a wallet daemon for integrating bitcoin payments into your app over HTTP. Supports self-custodial Lightning, Ark, and on-chain out of the box.

barkd is a long-running daemon best suited for always-on or high-connectivity environments like nodes, servers, desktops, and point-of-sale terminals.

All endpoints return JSON. Amounts are denominated in satoshis.";

#[derive(OpenApi)]
#[openapi(
	paths(
		ping,
	),
	nest(
		(path = "/api/v1/boards", api = api::v1::boards::BoardsApiDoc),
		(path = "/api/v1/exits", api = api::v1::exits::ExitsApiDoc),
		(path = "/api/v1/fees", api = api::v1::fees::FeesApiDoc),
		(path = "/api/v1/history", api = api::v1::history::HistoryApiDoc),
		(path = "/api/v1/htlcs", api = api::v1::htlcs::HtlcsApiDoc),
		(path = "/api/v1/lightning", api = api::v1::lightning::LightningApiDoc),
		(path = "/api/v1/message", api = api::v1::message::MessageApiDoc),
		(path = "/api/v1/onchain", api = api::v1::onchain::OnchainApiDoc),
		(path = "/api/v1/wallet", api = api::v1::wallet::WalletApiDoc),
		(path = "/api/v1/bitcoin", api = api::v1::bitcoin::BitcoinApiDoc),
		(path = "/api/v1/notifications", api = api::v1::notifications::NotificationsApiDoc),
	),
	info(
		title = "barkd REST API",
		version = CRATE_VERSION,
		description = API_DESCRIPTION,
	),
	components(schemas(
		error::UnauthorizedError,
	)),
	security(
		("bearer" = []),
	),
	modifiers(&BearerSecurity),
)]
pub struct ApiDoc;

/// The API this build serves.
///
/// Feature-gated sections are nested here rather than in [ApiDoc]'s `nest`
/// list, because entries inside the derive attribute cannot be conditioned on
/// a feature.
pub fn api_doc() -> utoipa::openapi::OpenApi {
	let mut doc = ApiDoc::openapi();

	#[cfg(feature = "nwc")]
	{
		doc = doc.nest("/api/v1/nwc", api::v1::nwc::NwcApiDoc::openapi());
	}

	// Must run last, so that it also sees the operations nested above.
	UnauthorizedResponse.modify(&mut doc);

	doc
}

struct BearerSecurity;

impl Modify for BearerSecurity {
	fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
		let components = openapi.components.get_or_insert_with(Default::default);
		components.add_security_scheme(
			"bearer",
			SecurityScheme::Http(
				HttpBuilder::new()
					.scheme(HttpAuthScheme::Bearer)
					.bearer_format("AuthToken")
					.description(Some("Base64url-encoded auth token"))
					.build(),
			),
		);
	}
}

/// The name of the reusable 401 response in the OpenAPI components.
const UNAUTHORIZED_RESPONSE: &str = "Unauthorized";

/// Adds a 401 response to every operation that requires the auth token.
///
/// The auth check is not in the endpoint handlers, so their annotations do
/// not list the 401. An operation with its own `security` attribute, such as
/// `/ping`, overrides the global bearer scheme and is skipped.
struct UnauthorizedResponse;

impl Modify for UnauthorizedResponse {
	fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
		let components = openapi.components.get_or_insert_with(Default::default);
		components.responses.insert(
			UNAUTHORIZED_RESPONSE.into(),
			ResponseBuilder::new()
				.description("Missing or invalid auth token")
				.content(
					"application/json",
					Content::new(Some(Ref::from_schema_name("UnauthorizedError"))),
				)
				.build()
				.into(),
		);

		for item in openapi.paths.paths.values_mut() {
			let operations = [
				&mut item.get, &mut item.put, &mut item.post, &mut item.delete,
				&mut item.options, &mut item.head, &mut item.patch, &mut item.trace,
			];

			for operation in operations.into_iter().flatten() {
				if operation.security.is_some() {
					continue;
				}

				operation.responses.responses.entry("401".into())
					.or_insert_with(|| Ref::from_response_name(UNAUTHORIZED_RESPONSE).into());
			}
		}
	}
}

fn cors_layer(config: &Config) -> CorsLayer {
	if config.allowed_origins.is_empty() {
		return CorsLayer::new(); // deny all cross-origin
	}

	// Origins are validated at config construction time.
	let origins: Vec<HeaderValue> = config.allowed_origins.iter()
		.map(|o| o.parse().expect("pre-validated"))
		.collect();

	CorsLayer::new()
		.allow_origin(origins)
		.allow_methods([Method::GET, Method::POST, Method::DELETE])
		.allow_headers([header::CONTENT_TYPE, header::AUTHORIZATION])
}

async fn shutdown_signal(shutdown: CancellationToken) {
	shutdown.cancelled().await;
}

/// A server that serves a REST API for the bark [Wallet]
pub struct RestServer {
	shutdown: CancellationToken,
	jh: JoinHandle<()>,
}

#[derive(Clone)]
pub struct ServerWallet {
	wallet: Wallet,
	notification_mngr: NotificationManager,
}

impl ServerWallet {
	pub fn new(wallet: Wallet, shutdown: CancellationToken) -> Self {
		Self {
			wallet: wallet.clone(),
			notification_mngr: NotificationManager::start(wallet, shutdown),
		}
	}

	/// Stop the wallet's background tasks, waking any request waiting on them.
	pub fn stop(&self) {
		self.notification_mngr.stop();
		self.wallet.stop_daemon();
	}

	/// Stop the wallet's background tasks and wait until they have finished.
	pub async fn stop_wait(&self) -> anyhow::Result<()> {
		let notification_res = self.notification_mngr.stop_wait().await;
		let wallet_res = self.wallet.stop_daemon_wait().await;

		notification_res?;
		wallet_res
	}
}

impl std::ops::Deref for ServerWallet {
	type Target = Wallet;

	fn deref(&self) -> &Self::Target {
		&self.wallet
	}
}

/// Shared state held by the REST server.
///
/// Construct via [`ServerState::builder`].
///
/// The handlers share the state as an [Arc], so the fields themselves don't
/// need to be individually shareable.
pub struct ServerState {
	wallet: parking_lot::RwLock<Option<ServerWallet>>,
	shutdown: CancellationToken,
	auth_token: Option<AuthToken>,

	/// A hook to be called when a wallet is created, returning a
	/// [Wallet] to be added to the server state
	on_wallet_create: Option<Box<OnWalletCreate>>,
	/// A hook to be called when a wallet is deleted,
	///in addition to removing the wallet from the server state
	on_wallet_delete: Option<Box<OnWalletDelete>>,
	/// A hook to be called to retrieve the wallet's mnemonic phrase.
	/// When `None`, the mnemonic endpoint responds with 404.
	on_get_mnemonic: Option<Box<OnGetMnemonic>>,

	/// Manages NWC connections. `None` when the host serves no NWC.
	#[cfg(feature = "nwc")]
	nwc: Option<Arc<dyn NwcApi>>,

	/// Serializes wallet creation and deletion.
	///
	/// A delete takes the wallet out of [Self::wallet] before it stops the
	/// background tasks and wipes the files. Without this lock a concurrent
	/// create would see the empty state and build a wallet whose files the
	/// wipe then removes.
	wallet_lifecycle: tokio::sync::Mutex<()>,

	/// A map of websocket tickets to their creation time
	///
	/// Note: this map is only stored in memory and not persisted
	/// to the database, any server restart will clear the map.
	websocket_tickets: tokio::sync::RwLock<HashMap<String, jiff::Timestamp>>,

	#[cfg(feature = "web-ui")]
	pub(crate) web: Option<web::WebConfig>,
}

/// Builder for [`ServerState`].
///
/// ```ignore
/// let state = ServerState::builder()
///     .wallet(server_wallet)
///     .auth_token(token)
///     .on_wallet_create(create_hook)
///     .build();
/// ```
pub struct ServerStateBuilder {
	wallet: Option<Wallet>,
	auth_token: Option<AuthToken>,
	on_wallet_create: Option<Box<OnWalletCreate>>,
	on_wallet_delete: Option<Box<OnWalletDelete>>,
	#[cfg(feature = "nwc")]
	nwc: Option<Arc<dyn NwcApi>>,
	on_get_mnemonic: Option<Box<OnGetMnemonic>>,
	#[cfg(feature = "web-ui")]
	web: Option<web::WebConfig>,
}

impl ServerStateBuilder {
	pub fn new() -> Self {
		Self {
			wallet: None,
			auth_token: None,
			on_wallet_create: None,
			on_wallet_delete: None,
			#[cfg(feature = "nwc")]
			nwc: None,
			on_get_mnemonic: None,
			#[cfg(feature = "web-ui")]
			web: None,
		}
	}

	pub fn wallet(mut self, wallet: impl Into<Option<Wallet>>) -> Self {
		self.wallet = wallet.into();
		self
	}

	pub fn auth_token(mut self, token: impl Into<Option<AuthToken>>) -> Self {
		self.auth_token = token.into();
		self
	}

	pub fn on_wallet_create(mut self, hook: impl Into<Option<Box<OnWalletCreate>>>) -> Self {
		self.on_wallet_create = hook.into();
		self
	}

	#[cfg(feature = "nwc")]
	pub fn nwc(mut self, nwc: impl Into<Option<Arc<dyn NwcApi>>>) -> Self {
		self.nwc = nwc.into();
		self
	}

	pub fn on_wallet_delete(mut self, hook: impl Into<Option<Box<OnWalletDelete>>>) -> Self {
		self.on_wallet_delete = hook.into();
		self
	}

	pub fn on_get_mnemonic(mut self, hook: impl Into<Option<Box<OnGetMnemonic>>>) -> Self {
		self.on_get_mnemonic = hook.into();
		self
	}

	#[cfg(feature = "web-ui")]
	pub fn web(mut self, web: impl Into<Option<web::WebConfig>>) -> Self {
		self.web = web.into();
		self
	}

	pub fn build(self, shutdown: CancellationToken) -> ServerState {
		let wallet_opt = match &self.wallet {
			Some(wallet) => Some(ServerWallet::new(wallet.clone(), shutdown.clone())),
			None => None,
		};
		ServerState {
			wallet: parking_lot::RwLock::new(wallet_opt),
			shutdown: shutdown,
			auth_token: self.auth_token,
			on_wallet_create: self.on_wallet_create,
			on_wallet_delete: self.on_wallet_delete,
			on_get_mnemonic: self.on_get_mnemonic,
			#[cfg(feature = "nwc")]
			nwc: self.nwc,
			wallet_lifecycle: tokio::sync::Mutex::new(()),
			websocket_tickets: tokio::sync::RwLock::new(HashMap::new()),
			#[cfg(feature = "web-ui")]
			web: self.web,
		}
	}
}

impl Default for ServerStateBuilder {
	fn default() -> Self {
		Self::new()
	}
}

impl ServerState {
	pub fn builder() -> ServerStateBuilder {
		ServerStateBuilder::new()
	}

	/// The host's NWC implementation, or a 404 when it supplied none.
	///
	/// A host can compile these routes in without wiring an [NwcApi] behind
	/// them, so the endpoint has to be able to say it is not there. 404 rather
	/// than an error about configuration, because from the caller's side the
	/// endpoint genuinely does not exist on this daemon, the same way the
	/// mnemonic endpoint answers while it is disabled. The remedy depends on
	/// the host, so the message does not guess at one.
	#[cfg(feature = "nwc")]
	pub fn require_nwc(&self) -> Result<Arc<dyn NwcApi>, ErrorResponse> {
		let Some(nwc) = self.nwc.as_ref() else {
			crate::error::not_found!(Vec::<String>::new(), "NWC endpoints are disabled");
		};
		Ok(Arc::clone(nwc))
	}

	pub fn require_wallet(&self) -> Result<Wallet, ErrorResponse> {
		let wallet_opt = self.wallet.read();
		let Some(wallet) = wallet_opt.as_ref() else {
			unprocessable!("No wallet set");
		};
		Ok(wallet.wallet.clone())
	}

	pub fn require_onchain(&self) -> Result<Arc<tokio::sync::RwLock<dyn OnchainWalletTrait>>, ErrorResponse> {
		let onchain_opt = self.require_wallet()?.onchain();
		let Some(onchain) = onchain_opt.as_ref() else {
			unprocessable!("No onchain wallet configured");
		};
		Ok(onchain.clone())
	}

	pub fn require_notifications(&self) -> Result<NotificationManager, ErrorResponse> {
		let wallet_opt = self.wallet.read();
		let Some(wallet) = wallet_opt.as_ref() else {
			unprocessable!("No wallet set");
		};
		Ok(wallet.notification_mngr.clone())
	}

	pub fn auth_token(&self) -> Option<&AuthToken> {
		self.auth_token.as_ref()
	}
}

impl RestServer {
	/// Start a new [RestServer] with the given config and [ServerState].
	///
	/// Build the state via [`ServerState::builder`]. The state is shared with
	/// the request handlers through the [Arc], so the caller can keep a handle
	/// on it.
	pub async fn start(
		config: &Config,
		state: Arc<ServerState>,
		shutdown: CancellationToken,
	) -> anyhow::Result<Self> {
		let (router, _api) = OpenApiRouter::with_openapi(api_doc())
			.split_for_parts();

		let socket_addr = config.socket_addr();

		if state.auth_token().is_none() {
			warn!("No auth token configured: bearer token authentication is disabled");
		}

		let router = router
			.route("/ping", get(ping))
			.nest("/api/v1", api::v1::router(&state));

		#[cfg(feature = "swagger-ui")]
		let router = {
			log::info!("Swagger UI is hosted on http://{}/swagger-ui", socket_addr);
			router.merge(swagger::router(_api.clone()))
		};

		#[cfg(feature = "web-ui")]
		let (router, web_ui_attached) = web::attach_web_routes(router, &state);

		#[cfg(not(feature = "web-ui"))]
		let (router, web_ui_attached) = (router.fallback(error::route_not_found), false);

		let listener = tokio::net::TcpListener::bind(socket_addr).await
			.context("Failed to bind to address")?;

		log::info!("Server starting on http://{}", socket_addr);

		if web_ui_attached {
			if let Some(token) = state.auth_token() {
				log::info!("The web-ui is available at http://{}/?auth_token={}",
					socket_addr, token.encode(),
				);
			} else {
				log::info!("The web-ui is available at http://{}/", socket_addr);
			}
		}

		// then finish running the server
		let router = router
			.layer(cors_layer(config))
			.layer(axum::middleware::from_fn(error::log_errors))
			.with_state(state);

		let shutdown2 = shutdown.clone();
		let jh = tokio::spawn(async move {
			if let Err(e) = axum::serve(listener, router.into_make_service())
				.with_graceful_shutdown(shutdown_signal(shutdown2)).await
			{
				error!("Error running server: {:#}", e);
			} else {
				info!("Server stopped running");
			}
		});

		Ok(RestServer { shutdown, jh })
	}

	/// Stop the REST server
	pub fn stop(&self) {
		self.shutdown.cancel();
	}

	/// Stop the REST server and wait for it to shut down
	pub async fn stop_wait(self) -> anyhow::Result<()> {
		self.stop();
		self.jh.await?;
		Ok(())
	}
}

#[utoipa::path(
	get,
	path = "/ping",
	summary = "Ping",
	security(()),
	extensions(
		("x-hidden" = json!(true))
	),
	responses(
		(status = 200, description = "Returns pong")
	)
)]
pub async fn ping() -> &'static str { "pong" }
