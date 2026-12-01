//! The gRPC that watchmand calls.
//!
//! It is unauthenticated. Bind it to a local address and never expose it to
//! the public internet.

use std::sync::Arc;

use ark::ProtocolEncoding;
use ark::mailbox::MailboxIdentifier;
use server_rpc::{self as rpc, protos};
use tonic_tracing_opentelemetry::middleware::server::OtelGrpcLayer;
use tracing::info;

use crate::Server;
use crate::database::Checkpoint;
use crate::rpcserver::{middleware, DEFAULT_HTTP2_MAX_PENDING_ACCEPT_RESET_STREAMS};

#[async_trait]
impl rpc::server::InternalService for Server {
	async fn notify_mailbox(
		&self,
		req: tonic::Request<protos::internal_server::NotifyMailboxRequest>,
	) -> Result<tonic::Response<protos::core::Empty>, tonic::Status> {
		let req = req.into_inner();
		let mailbox_id = MailboxIdentifier::deserialize(&req.mailbox_id)
			.map_err(|_| tonic::Status::invalid_argument("invalid mailbox id"))?;
		self.mailbox_manager.notify(mailbox_id, Checkpoint::from(req.checkpoint));
		Ok(tonic::Response::new(protos::core::Empty {}))
	}
}

pub async fn run_rpc_server(srv: Arc<Server>) -> anyhow::Result<()> {
	let _worker = srv.rtmgr.spawn_critical("InternalRpcServer");

	let addr = srv.config.rpc.internal_address.expect("shouldn't call this method otherwise");
	info!("Starting internal gRPC service on address {}", addr);

	let routes = tonic::service::Routes::default()
		.add_service(rpc::server::InternalServiceServer::from_arc(srv.clone()));

	tonic::transport::Server::builder()
		.http2_max_pending_accept_reset_streams(Some(DEFAULT_HTTP2_MAX_PENDING_ACCEPT_RESET_STREAMS))
		.layer(OtelGrpcLayer::default())
		.layer(middleware::TelemetryMetricsLayer)
		.add_routes(routes)
		.serve_with_shutdown(addr, srv.rtmgr.shutdown_signal()).await?;

	info!("Terminated internal gRPC service on address {}", addr);

	Ok(())
}
