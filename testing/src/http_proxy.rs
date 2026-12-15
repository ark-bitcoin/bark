//! An HTTP proxy that lets a test decide what a daemon's peer answers.

use std::sync::Arc;

use axum::Router;
use axum::body::{self, Bytes};
use axum::extract::{Request, State};
use axum::http::{header, HeaderValue};
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use serde::de::DeserializeOwned;
use tokio::net::TcpListener;

pub use axum::http::{HeaderMap, Method, StatusCode};

use crate::ports::pick_port;

/// A request that reached an [HttpProxy].
pub struct HttpRequest {
	pub method: Method,
	/// With the query.
	pub path: String,
	pub headers: HeaderMap,
	pub body: Bytes,
}

/// An answer of an [HttpProxy].
pub struct HttpResponse {
	pub status: StatusCode,
	pub headers: HeaderMap,
	pub body: Bytes,
}

impl HttpResponse {
	pub fn json(status: StatusCode, body: &impl Serialize) -> HttpResponse {
		let mut headers = HeaderMap::new();
		headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
		let body = serde_json::to_vec(body).expect("answer is not JSON").into();
		HttpResponse { status, headers, body }
	}

	/// Changes a JSON answer. An error answer stays as it is.
	pub fn edit_json<T: DeserializeOwned + Serialize>(&mut self, edit: impl FnOnce(&mut T)) {
		if !self.status.is_success() {
			return;
		}
		let mut value = serde_json::from_slice(&self.body).expect("unexpected upstream answer");
		edit(&mut value);
		self.body = serde_json::to_vec(&value).expect("answer is not JSON").into();
	}
}

/// Where an [HttpProxy] sends requests on.
pub struct HttpUpstream {
	client: reqwest::Client,
	url: parking_lot::RwLock<Option<String>>,
}

impl HttpUpstream {
	/// The upstream's own answer to the request.
	pub async fn send(&self, req: HttpRequest) -> HttpResponse {
		let url = self.url.read().clone().expect("the proxy has no upstream yet");
		let mut headers = req.headers;
		// the client sets its own
		for name in [header::HOST, header::CONTENT_LENGTH, header::CONNECTION] {
			headers.remove(name);
		}
		let resp = self.client.request(req.method, format!("{}{}", url, req.path))
			.headers(headers)
			.body(req.body)
			.send().await;
		let resp = match resp {
			Ok(r) => r,
			Err(e) => {
				let headers = HeaderMap::new();
				let body = e.to_string().into();
				return HttpResponse { status: StatusCode::BAD_GATEWAY, headers, body };
			},
		};

		let status = resp.status();
		let mut headers = HeaderMap::new();
		if let Some(content_type) = resp.headers().get(header::CONTENT_TYPE) {
			headers.insert(header::CONTENT_TYPE, content_type.clone());
		}
		let body = resp.bytes().await.expect("the upstream cut its answer off");
		HttpResponse { status, headers, body }
	}
}

/// Decides the answer to every request. Without any method of its own, a
/// handler passes on what the upstream answers.
#[async_trait]
pub trait HttpProxyHandler: Send + Sync + 'static {
	async fn handle(&self, upstream: &HttpUpstream, req: HttpRequest) -> HttpResponse {
		upstream.send(req).await
	}
}

impl HttpProxyHandler for () {}

type ProxyState = (Arc<dyn HttpProxyHandler>, Arc<HttpUpstream>);

pub struct HttpProxy {
	port: u16,
	upstream: Arc<HttpUpstream>,
}

impl HttpProxy {
	/// Starts a proxy, which needs an upstream before its first request.
	pub async fn start(handler: Arc<dyn HttpProxyHandler>) -> HttpProxy {
		let port = pick_port();
		let listener = TcpListener::bind(("127.0.0.1", port)).await
			.expect("failed to bind the http proxy");
		let upstream = Arc::new(HttpUpstream {
			client: reqwest::Client::new(),
			url: parking_lot::RwLock::new(None),
		});
		let state: ProxyState = (handler, upstream.clone());
		let app = Router::new().fallback(proxy).with_state(state);
		tokio::spawn(async move {
			axum::serve(listener, app).await.expect("http proxy failed");
		});
		HttpProxy { port, upstream }
	}

	/// The host and port, without a scheme.
	pub fn domain(&self) -> String {
		format!("127.0.0.1:{}", self.port)
	}

	pub fn url(&self) -> String {
		format!("http://{}", self.domain())
	}

	pub fn set_upstream(&self, url: impl Into<String>) {
		*self.upstream.url.write() = Some(url.into());
	}
}

async fn proxy(State((handler, upstream)): State<ProxyState>, req: Request) -> Response {
	let (parts, body) = req.into_parts();
	let path = parts.uri.path_and_query().map(|p| p.as_str().to_owned()).unwrap_or_default();
	let body = body::to_bytes(body, usize::MAX).await.expect("the request was cut off");
	let req = HttpRequest { method: parts.method, path, headers: parts.headers, body };
	let resp = handler.handle(&upstream, req).await;
	(resp.status, resp.headers, resp.body).into_response()
}
