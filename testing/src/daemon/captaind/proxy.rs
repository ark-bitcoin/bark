
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, RwLock};

use tokio_stream::Stream;
use server_rpc::{self as rpc, protos};

use crate::daemon::captaind::{ArkClient, BoardClient, MailboxClient};
use crate::ports::pick_port;
use crate::util::{poll_interval, FutureExt};

/// Trait used to easily implement Ark proxy interfaces.
#[async_trait]
pub trait ArkRpcProxy: Send + Sync + Clone + 'static {
	/// Called for every incoming request before forwarding to the handler.
	/// Override to inspect request metadata (e.g. HTTP headers like `authorization`).
	async fn on_request(&self, _metadata: &tonic::metadata::MetadataMap) -> Result<(), tonic::Status> {
		Ok(())
	}

	async fn handshake(&self, upstream: &mut ArkClient, req: protos::HandshakeRequest) -> Result<protos::HandshakeResponse, tonic::Status> {
		Ok(upstream.handshake(req).await?.into_inner())
	}

	async fn get_ark_info(&self, upstream: &mut ArkClient, req: protos::Empty) -> Result<protos::ArkInfo, tonic::Status> {
		Ok(upstream.get_ark_info(req).await?.into_inner())
	}

	async fn get_offboard_fee_rate(&self, upstream: &mut ArkClient, req: protos::Empty) -> Result<protos::OffboardFeeRateResponse, tonic::Status> {
		Ok(upstream.get_offboard_fee_rate(req).await?.into_inner())
	}

	async fn get_vtxo(&self, upstream: &mut ArkClient, req: protos::GetVtxoRequest) -> Result<protos::GetVtxoResponse, tonic::Status> {
		Ok(upstream.get_vtxo(req).await?.into_inner())
	}

	async fn get_vtxo_status(&self, upstream: &mut ArkClient, req: protos::GetVtxoStatusRequest) -> Result<protos::GetVtxoStatusResponse, tonic::Status> {
		Ok(upstream.get_vtxo_status(req).await?.into_inner())
	}

	async fn get_vtxos_by_ids(&self, upstream: &mut ArkClient, req: protos::GetVtxosByIdsRequest) -> Result<protos::GetVtxosByIdsResponse, tonic::Status> {
		Ok(upstream.get_vtxos_by_ids(req).await?.into_inner())
	}

	async fn get_vtxos_status_by_ids(&self, upstream: &mut ArkClient, req: protos::GetVtxosStatusByIdsRequest) -> Result<protos::GetVtxosStatusByIdsResponse, tonic::Status> {
		Ok(upstream.get_vtxos_status_by_ids(req).await?.into_inner())
	}

	async fn recover_vtxos_by_xpub(&self, upstream: &mut ArkClient, req: protos::RecoverVtxosByXpubRequest) -> Result<protos::RecoverVtxosByXpubResponse, tonic::Status> {
		Ok(upstream.recover_vtxos_by_xpub(req).await?.into_inner())
	}

	#[allow(deprecated)]
	async fn request_board_cosign(&self, upstream: &mut ArkClient, req: protos::BoardCosignRequest) -> Result<protos::BoardCosignResponse, tonic::Status> {
		Ok(upstream.request_board_cosign(req).await?.into_inner())
	}

	#[allow(deprecated)]
	async fn register_board_vtxo(&self, upstream: &mut ArkClient, req: protos::BoardVtxoRequest) -> Result<protos::Empty, tonic::Status> {
		Ok(upstream.register_board_vtxo(req).await?.into_inner())
	}

	async fn register_vtxo_transactions(&self, upstream: &mut ArkClient, req: protos::RegisterVtxoTransactionsRequest) -> Result<protos::Empty, tonic::Status> {
		Ok(upstream.register_vtxo_transactions(req).await?.into_inner())
	}

	#[allow(deprecated)]
	async fn register_vtxos(&self, upstream: &mut ArkClient, req: protos::RegisterVtxoTransactionsRequest) -> Result<protos::Empty, tonic::Status> {
		Ok(upstream.register_vtxos(req).await?.into_inner())
	}

	async fn request_arkoor_cosign(&self, upstream: &mut ArkClient, req: protos::ArkoorPackageCosignRequest) -> Result<protos::ArkoorPackageCosignResponse, tonic::Status> {
		Ok(upstream.request_arkoor_cosign(req).await?.into_inner())
	}

	async fn request_lightning_pay_htlc_cosign(&self, upstream: &mut ArkClient, req: protos::LightningPayHtlcCosignRequest) -> Result<protos::ArkoorPackageCosignResponse, tonic::Status> {
		Ok(upstream.request_lightning_pay_htlc_cosign(req).await?.into_inner())
	}

	async fn request_htlc_claim_cosign(&self, upstream: &mut ArkClient, req: protos::HtlcClaimCosignRequest) -> Result<protos::ArkoorPackageCosignResponse, tonic::Status> {
		Ok(upstream.request_htlc_claim_cosign(req).await?.into_inner())
	}

	async fn request_htlc_refund_cosign(&self, upstream: &mut ArkClient, req: protos::ArkoorPackageCosignRequest) -> Result<protos::ArkoorPackageCosignResponse, tonic::Status> {
		Ok(upstream.request_htlc_refund_cosign(req).await?.into_inner())
	}

	async fn check_htlc_settlement(&self, upstream: &mut ArkClient, req: protos::CheckHtlcSettlementRequest) -> Result<protos::CheckHtlcSettlementResponse, tonic::Status> {
		Ok(upstream.check_htlc_settlement(req).await?.into_inner())
	}

	async fn initiate_lightning_payment(&self, upstream: &mut ArkClient, req: protos::InitiateLightningPaymentRequest) -> Result<protos::Empty, tonic::Status> {
		#[allow(deprecated)]
		Ok(upstream.initiate_lightning_payment(req).await?.into_inner())
	}

	async fn check_lightning_payment(&self, upstream: &mut ArkClient, req: protos::CheckLightningPaymentRequest) -> Result<protos::LightningPaymentStatus, tonic::Status> {
		Ok(upstream.check_lightning_payment(req).await?.into_inner())
	}

	async fn request_lightning_pay_htlc_revocation(&self, upstream: &mut ArkClient, req: protos::ArkoorPackageCosignRequest) -> Result<protos::ArkoorPackageCosignResponse, tonic::Status> {
		Ok(upstream.request_lightning_pay_htlc_revocation(req).await?.into_inner())
	}

	async fn fetch_bolt12_invoice(&self, upstream: &mut ArkClient, req: protos::FetchBolt12InvoiceRequest) -> Result<protos::FetchBolt12InvoiceResponse, tonic::Status> {
		Ok(upstream.fetch_bolt12_invoice(req).await?.into_inner())
	}

	async fn start_lightning_receive(
		&self,
		upstream: &mut ArkClient,
		req: protos::StartLightningReceiveRequest,
	) -> Result<protos::StartLightningReceiveResponse, tonic::Status> {
		Ok(upstream.start_lightning_receive(req).await?.into_inner())
	}

	async fn cancel_lightning_receive(
		&self,
		upstream: &mut ArkClient,
		req: protos::CancelLightningReceiveRequest,
	) -> Result<protos::Empty, tonic::Status> {
		Ok(upstream.cancel_lightning_receive(req).await?.into_inner())
	}

	async fn check_lightning_receive(
		&self,
		upstream: &mut ArkClient,
		req: protos::CheckLightningReceiveRequest,
	) -> Result<protos::CheckLightningReceiveResponse, tonic::Status> {
		Ok(upstream.check_lightning_receive(req).await?.into_inner())
	}

	async fn prepare_lightning_receive_claim(&self, upstream: &mut ArkClient, req: protos::PrepareLightningReceiveClaimRequest) -> Result<protos::PrepareLightningReceiveClaimResponse, tonic::Status> {
		Ok(upstream.prepare_lightning_receive_claim(req).await?.into_inner())
	}

	async fn claim_lightning_receive(&self, upstream: &mut ArkClient, req: protos::ClaimLightningReceiveRequest) -> Result<protos::ArkoorPackageCosignResponse, tonic::Status> {
		Ok(upstream.claim_lightning_receive(req).await?.into_inner())
	}

	async fn next_round_time(&self, upstream: &mut ArkClient, req: protos::Empty) -> Result<protos::NextRoundTimeResponse, tonic::Status> {
		Ok(upstream.next_round_time(req).await?.into_inner())
	}

	async fn subscribe_rounds(&self, upstream: &mut ArkClient, req: protos::Empty) -> Result<Box<
		dyn Stream<Item = Result<protos::RoundEvent, tonic::Status>> + Unpin + Send + 'static
	>, tonic::Status> {
		Ok(Box::new(upstream.subscribe_rounds(req).await?.into_inner()))
	}

	async fn last_round_event(&self, upstream: &mut ArkClient, req: protos::Empty) -> Result<protos::RoundEvent, tonic::Status> {
		Ok(upstream.last_round_event(req).await?.into_inner())
	}

	async fn submit_payment(&self, upstream: &mut ArkClient, req: protos::SubmitPaymentRequest) -> Result<protos::SubmitPaymentResponse, tonic::Status> {
		Ok(upstream.submit_payment(req).await?.into_inner())
	}

	async fn provide_vtxo_signatures(&self, upstream: &mut ArkClient, req: protos::VtxoSignaturesRequest) -> Result<protos::Empty, tonic::Status> {
		Ok(upstream.provide_vtxo_signatures(req).await?.into_inner())
	}

	async fn submit_round_participation(&self, upstream: &mut ArkClient, req: protos::RoundParticipationRequest) -> Result<protos::RoundParticipationResponse, tonic::Status> {
		Ok(upstream.submit_round_participation(req).await?.into_inner())
	}

	async fn round_participation_status(&self, upstream: &mut ArkClient, req: protos::RoundParticipationStatusRequest) -> Result<protos::RoundParticipationStatusResponse, tonic::Status> {
		Ok(upstream.round_participation_status(req).await?.into_inner())
	}

	async fn request_leaf_vtxo_cosign(&self, upstream: &mut ArkClient, req: protos::LeafVtxoCosignRequest) -> Result<protos::LeafVtxoCosignResponse, tonic::Status> {
		Ok(upstream.request_leaf_vtxo_cosign(req).await?.into_inner())
	}

	async fn request_forfeit_nonces(&self, upstream: &mut ArkClient, req: protos::ForfeitNoncesRequest) -> Result<protos::ForfeitNoncesResponse, tonic::Status> {
		Ok(upstream.request_forfeit_nonces(req).await?.into_inner())
	}

	async fn forfeit_vtxos(&self, upstream: &mut ArkClient, req: protos::ForfeitVtxosRequest) -> Result<protos::ForfeitVtxosResponse, tonic::Status> {
		Ok(upstream.forfeit_vtxos(req).await?.into_inner())
	}

	async fn prepare_offboard(&self, upstream: &mut ArkClient, req: protos::PrepareOffboardRequest) -> Result<protos::PrepareOffboardResponse, tonic::Status> {
		Ok(upstream.prepare_offboard(req).await?.into_inner())
	}

	async fn finish_offboard(&self, upstream: &mut ArkClient, req: protos::FinishOffboardRequest) -> Result<protos::FinishOffboardResponse, tonic::Status> {
		Ok(upstream.finish_offboard(req).await?.into_inner())
	}
}

impl ArkRpcProxy for () {}

pub struct ArkRpcProxyServer {
	pub stop: tokio::sync::oneshot::Sender<()>,
	pub address: String,
	ark_upstream: Arc<RwLock<ArkClient>>,
	mailbox_upstream: Arc<RwLock<MailboxClient>>,
	board_upstream: Arc<RwLock<BoardClient>>,
}

impl ArkRpcProxyServer {
	/// Point the ark proxy at a new upstream client, e.g. after the
	/// server restarted on fresh ports.
	pub fn set_ark_upstream(&self, client: ArkClient) {
		*self.ark_upstream.write().unwrap() = client;
	}

	/// Point the mailbox proxy at a new upstream client, e.g. after the
	/// server restarted on fresh ports.
	pub fn set_mailbox_upstream(&self, client: MailboxClient) {
		*self.mailbox_upstream.write().unwrap() = client;
	}

	/// Point the board proxy at a new upstream client, e.g. after the
	/// server restarted on fresh ports.
	pub fn set_board_upstream(&self, client: BoardClient) {
		*self.board_upstream.write().unwrap() = client;
	}
}

/// Builds an [ArkRpcProxyServer]. Every service passes its calls through to
/// the server, unless the test sets its own proxy for it.
pub struct ArkRpcProxyServerBuilder<A = (), M = (), B = ()> {
	ark: (A, ArkClient),
	mailbox: (M, MailboxClient),
	board: (B, BoardClient),
}

impl ArkRpcProxyServerBuilder {
	pub fn new(ark: ArkClient, mailbox: MailboxClient, board: BoardClient) -> Self {
		ArkRpcProxyServerBuilder {
			ark: ((), ark),
			mailbox: ((), mailbox),
			board: ((), board),
		}
	}
}

impl<A: ArkRpcProxy, M: MailboxRpcProxy, B: BoardRpcProxy> ArkRpcProxyServerBuilder<A, M, B> {
	pub fn ark<T: ArkRpcProxy>(self, proxy: T) -> ArkRpcProxyServerBuilder<T, M, B> {
		ArkRpcProxyServerBuilder { ark: (proxy, self.ark.1), mailbox: self.mailbox, board: self.board }
	}

	pub fn mailbox<T: MailboxRpcProxy>(self, proxy: T) -> ArkRpcProxyServerBuilder<A, T, B> {
		ArkRpcProxyServerBuilder { ark: self.ark, mailbox: (proxy, self.mailbox.1), board: self.board }
	}

	pub fn board<T: BoardRpcProxy>(self, proxy: T) -> ArkRpcProxyServerBuilder<A, M, T> {
		ArkRpcProxyServerBuilder { ark: self.ark, mailbox: self.mailbox, board: (proxy, self.board.1) }
	}

	/// Run the proxy server.
	pub async fn start(self) -> ArkRpcProxyServer {
		let (ark, mailbox, board) = (self.ark, self.mailbox, self.board);
		let ark_upstream = Arc::new(RwLock::new(ark.1));
		let mailbox_upstream = Arc::new(RwLock::new(mailbox.1));
		let board_upstream = Arc::new(RwLock::new(board.1));
		loop {
			let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();
			let stop_rx = futures::FutureExt::map(stop_rx, |_| ());

			let port = pick_port();
			let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), port);
			let ark_server = rpc::server::ArkServiceServer::new(ArkRpcProxyWrapper {
				proxy: ark.0.clone(),
				upstream: ark_upstream.clone(),
			});

			let mailbox_server = rpc::server::MailboxServiceServer::new(MailboxRpcProxyWrapper {
				proxy: mailbox.0.clone(),
				upstream: mailbox_upstream.clone(),
			});

			let board_server = rpc::server::BoardServiceServer::new(BoardRpcProxyWrapper {
				proxy: board.0.clone(),
				upstream: board_upstream.clone(),
			});

			// The serve_with_shutdown call stays running if the port number
			// is accepted, but returns immediatelly if it's not.
			// So we have to ignore the port usage error and then check if
			// the future yields fast.
			let server_res = tokio::spawn(async move {
				// Allow bursts of client cancellations without h2 killing the
				// connection; see HTTP2_MAX_PENDING_ACCEPT_RESET_STREAMS in
				// captaind's rpcserver module for the full rationale.
				let ret = tonic::transport::Server::builder()
					.http2_max_pending_accept_reset_streams(Some(1000))
					.add_service(ark_server)
					.add_service(mailbox_server)
					.add_service(board_server)
					.serve_with_shutdown(addr, stop_rx).await;
				if let Err(ref e) = ret {
					if let Some(e) = std::error::Error::source(&e) {
						if let Some(e) = e.downcast_ref::<io::Error>() {
							if e.kind() == io::ErrorKind::AddrInUse {
								return;
							}
						}
					}
				}
				ret.expect("rpc proxy server stopped with error");
			});
			if server_res.try_fast().await.is_ok() {
				continue;
			}

			// try to connect
			let addr = format!("http://{}", addr);
			loop {
				if rpc::ArkServiceClient::connect(addr.clone()).await.is_ok() {
					break
				}
				tokio::time::sleep(poll_interval()).await;
			};

			return ArkRpcProxyServer {
				stop: stop_tx,
				address: addr,
				ark_upstream,
				mailbox_upstream,
				board_upstream,
			};
		}
	}
}

/// A wrapper struct around a proxy implementation to run a tonic server.
struct ArkRpcProxyWrapper<T: ArkRpcProxy> {
	proxy: T,
	upstream: Arc<RwLock<ArkClient>>,
}

impl<T: ArkRpcProxy> ArkRpcProxyWrapper<T> {
	fn upstream_client(&self) -> ArkClient {
		self.upstream.read().unwrap().clone()
	}
}

#[async_trait]
impl<T: ArkRpcProxy> rpc::server::ArkService for ArkRpcProxyWrapper<T> {
	async fn handshake(
		&self, req: tonic::Request<protos::HandshakeRequest>,
	) -> Result<tonic::Response<protos::HandshakeResponse>, tonic::Status> {
		Ok(tonic::Response::new(ArkRpcProxy::handshake(&self.proxy, &mut self.upstream_client(), req.into_inner()).await?))
	}

	async fn get_ark_info(
		&self, req: tonic::Request<protos::Empty>,
	) -> Result<tonic::Response<protos::ArkInfo>, tonic::Status> {
		self.proxy.on_request(req.metadata()).await?;
		Ok(tonic::Response::new(ArkRpcProxy::get_ark_info(&self.proxy, &mut self.upstream_client(), req.into_inner()).await?))
	}

	async fn get_offboard_fee_rate(
		&self, req: tonic::Request<protos::Empty>,
	) -> Result<tonic::Response<protos::OffboardFeeRateResponse>, tonic::Status> {
		self.proxy.on_request(req.metadata()).await?;
		Ok(tonic::Response::new(ArkRpcProxy::get_offboard_fee_rate(&self.proxy, &mut self.upstream_client(), req.into_inner()).await?))
	}

	async fn get_vtxo(
		&self, req: tonic::Request<protos::GetVtxoRequest>,
	) -> Result<tonic::Response<protos::GetVtxoResponse>, tonic::Status> {
		self.proxy.on_request(req.metadata()).await?;
		Ok(tonic::Response::new(ArkRpcProxy::get_vtxo(&self.proxy, &mut self.upstream_client(), req.into_inner()).await?))
	}

	async fn recover_vtxos_by_xpub(
		&self, req: tonic::Request<protos::RecoverVtxosByXpubRequest>,
	) -> Result<tonic::Response<protos::RecoverVtxosByXpubResponse>, tonic::Status> {
		self.proxy.on_request(req.metadata()).await?;
		Ok(tonic::Response::new(ArkRpcProxy::recover_vtxos_by_xpub(&self.proxy, &mut self.upstream_client(), req.into_inner()).await?))
	}

	async fn get_vtxo_status(
		&self, req: tonic::Request<protos::GetVtxoStatusRequest>,
	) -> Result<tonic::Response<protos::GetVtxoStatusResponse>, tonic::Status> {
		self.proxy.on_request(req.metadata()).await?;
		Ok(tonic::Response::new(ArkRpcProxy::get_vtxo_status(&self.proxy, &mut self.upstream_client(), req.into_inner()).await?))
	}

	async fn get_vtxos_by_ids(
		&self, req: tonic::Request<protos::GetVtxosByIdsRequest>,
	) -> Result<tonic::Response<protos::GetVtxosByIdsResponse>, tonic::Status> {
		self.proxy.on_request(req.metadata()).await?;
		Ok(tonic::Response::new(ArkRpcProxy::get_vtxos_by_ids(&self.proxy, &mut self.upstream_client(), req.into_inner()).await?))
	}

	async fn get_vtxos_status_by_ids(
		&self, req: tonic::Request<protos::GetVtxosStatusByIdsRequest>,
	) -> Result<tonic::Response<protos::GetVtxosStatusByIdsResponse>, tonic::Status> {
		self.proxy.on_request(req.metadata()).await?;
		Ok(tonic::Response::new(ArkRpcProxy::get_vtxos_status_by_ids(&self.proxy, &mut self.upstream_client(), req.into_inner()).await?))
	}

	async fn request_board_cosign(
		&self, req: tonic::Request<protos::BoardCosignRequest>,
	) -> Result<tonic::Response<protos::BoardCosignResponse>, tonic::Status> {
		self.proxy.on_request(req.metadata()).await?;
		Ok(tonic::Response::new(ArkRpcProxy::request_board_cosign(&self.proxy, &mut self.upstream_client(), req.into_inner()).await?))
	}

	async fn register_board_vtxo(
		&self, req: tonic::Request<protos::BoardVtxoRequest>,
	) -> Result<tonic::Response<protos::Empty>, tonic::Status> {
		self.proxy.on_request(req.metadata()).await?;
		Ok(tonic::Response::new(ArkRpcProxy::register_board_vtxo(&self.proxy, &mut self.upstream_client(), req.into_inner()).await?))
	}

	async fn register_vtxo_transactions(
		&self, req: tonic::Request<protos::RegisterVtxoTransactionsRequest>,
	) -> Result<tonic::Response<protos::Empty>, tonic::Status> {
		self.proxy.on_request(req.metadata()).await?;
		Ok(tonic::Response::new(ArkRpcProxy::register_vtxo_transactions(&self.proxy, &mut self.upstream_client(), req.into_inner()).await?))
	}

	#[allow(deprecated)]
	async fn register_vtxos(
		&self, req: tonic::Request<protos::RegisterVtxoTransactionsRequest>,
	) -> Result<tonic::Response<protos::Empty>, tonic::Status> {
		self.proxy.on_request(req.metadata()).await?;
		Ok(tonic::Response::new(ArkRpcProxy::register_vtxos(&self.proxy, &mut self.upstream_client(), req.into_inner()).await?))
	}

	async fn request_arkoor_cosign(
		&self, req: tonic::Request<protos::ArkoorPackageCosignRequest>,
	) -> Result<tonic::Response<protos::ArkoorPackageCosignResponse>, tonic::Status> {
		self.proxy.on_request(req.metadata()).await?;
		Ok(tonic::Response::new(ArkRpcProxy::request_arkoor_cosign(&self.proxy, &mut self.upstream_client(), req.into_inner()).await?))
	}

	async fn request_htlc_claim_cosign(
		&self, req: tonic::Request<protos::HtlcClaimCosignRequest>,
	) -> Result<tonic::Response<protos::ArkoorPackageCosignResponse>, tonic::Status> {
		self.proxy.on_request(req.metadata()).await?;
		Ok(tonic::Response::new(ArkRpcProxy::request_htlc_claim_cosign(&self.proxy, &mut self.upstream_client(), req.into_inner()).await?))
	}

	async fn request_htlc_refund_cosign(
		&self, req: tonic::Request<protos::ArkoorPackageCosignRequest>,
	) -> Result<tonic::Response<protos::ArkoorPackageCosignResponse>, tonic::Status> {
		self.proxy.on_request(req.metadata()).await?;
		Ok(tonic::Response::new(ArkRpcProxy::request_htlc_refund_cosign(&self.proxy, &mut self.upstream_client(), req.into_inner()).await?))
	}

	async fn check_htlc_settlement(
		&self, req: tonic::Request<protos::CheckHtlcSettlementRequest>,
	) -> Result<tonic::Response<protos::CheckHtlcSettlementResponse>, tonic::Status> {
		self.proxy.on_request(req.metadata()).await?;
		Ok(tonic::Response::new(ArkRpcProxy::check_htlc_settlement(&self.proxy, &mut self.upstream_client(), req.into_inner()).await?))
	}

	async fn request_lightning_pay_htlc_cosign(
		&self, req: tonic::Request<protos::LightningPayHtlcCosignRequest>,
	) -> Result<tonic::Response<protos::ArkoorPackageCosignResponse>, tonic::Status> {
		self.proxy.on_request(req.metadata()).await?;
		Ok(tonic::Response::new(ArkRpcProxy::request_lightning_pay_htlc_cosign(&self.proxy, &mut self.upstream_client(), req.into_inner()).await?))
	}

	async fn initiate_lightning_payment(
		&self, req: tonic::Request<protos::InitiateLightningPaymentRequest>,
	) -> Result<tonic::Response<protos::Empty>, tonic::Status> {
		self.proxy.on_request(req.metadata()).await?;
		#[allow(deprecated)]
		Ok(tonic::Response::new(ArkRpcProxy::initiate_lightning_payment(&self.proxy, &mut self.upstream_client(), req.into_inner()).await?))
	}

	async fn check_lightning_payment(
		&self, req: tonic::Request<protos::CheckLightningPaymentRequest>,
	) -> Result<tonic::Response<protos::LightningPaymentStatus>, tonic::Status> {
		self.proxy.on_request(req.metadata()).await?;
		#[allow(deprecated)]
		Ok(tonic::Response::new(ArkRpcProxy::check_lightning_payment(&self.proxy, &mut self.upstream_client(), req.into_inner()).await?))
	}

	async fn request_lightning_pay_htlc_revocation(
		&self, req: tonic::Request<protos::ArkoorPackageCosignRequest>,
	) -> Result<tonic::Response<protos::ArkoorPackageCosignResponse>, tonic::Status> {
		self.proxy.on_request(req.metadata()).await?;
		Ok(tonic::Response::new(ArkRpcProxy::request_lightning_pay_htlc_revocation(&self.proxy, &mut self.upstream_client(), req.into_inner()).await?))
	}

	async fn fetch_bolt12_invoice(
		&self, req: tonic::Request<protos::FetchBolt12InvoiceRequest>,
	) -> Result<tonic::Response<protos::FetchBolt12InvoiceResponse>, tonic::Status> {
		self.proxy.on_request(req.metadata()).await?;
		Ok(tonic::Response::new(ArkRpcProxy::fetch_bolt12_invoice(&self.proxy, &mut self.upstream_client(), req.into_inner()).await?))
	}

	async fn start_lightning_receive(
		&self,
		req: tonic::Request<protos::StartLightningReceiveRequest>,
	) -> Result<tonic::Response<protos::StartLightningReceiveResponse>, tonic::Status> {
		self.proxy.on_request(req.metadata()).await?;
		Ok(tonic::Response::new(ArkRpcProxy::start_lightning_receive(&self.proxy, &mut self.upstream_client(), req.into_inner()).await?))
	}

	async fn cancel_lightning_receive(
		&self,
		req: tonic::Request<protos::CancelLightningReceiveRequest>,
	) -> Result<tonic::Response<protos::Empty>, tonic::Status> {
		self.proxy.on_request(req.metadata()).await?;
		Ok(tonic::Response::new(ArkRpcProxy::cancel_lightning_receive(&self.proxy, &mut self.upstream_client(), req.into_inner()).await?))
	}

	async fn check_lightning_receive(
		&self,
		req: tonic::Request<protos::CheckLightningReceiveRequest>,
	) -> Result<tonic::Response<protos::CheckLightningReceiveResponse>, tonic::Status> {
		self.proxy.on_request(req.metadata()).await?;
		Ok(tonic::Response::new(ArkRpcProxy::check_lightning_receive(&self.proxy, &mut self.upstream_client(), req.into_inner()).await?))
	}

	async fn prepare_lightning_receive_claim(
		&self, req: tonic::Request<protos::PrepareLightningReceiveClaimRequest>,
	) -> Result<tonic::Response<protos::PrepareLightningReceiveClaimResponse>, tonic::Status> {
		self.proxy.on_request(req.metadata()).await?;
		Ok(tonic::Response::new(ArkRpcProxy::prepare_lightning_receive_claim(&self.proxy, &mut self.upstream_client(), req.into_inner()).await?))
	}

	async fn claim_lightning_receive(
		&self, req: tonic::Request<protos::ClaimLightningReceiveRequest>,
	) -> Result<tonic::Response<protos::ArkoorPackageCosignResponse>, tonic::Status> {
		self.proxy.on_request(req.metadata()).await?;
		Ok(tonic::Response::new(ArkRpcProxy::claim_lightning_receive(&self.proxy, &mut self.upstream_client(), req.into_inner()).await?))
	}

	async fn next_round_time(
		&self, req: tonic::Request<protos::Empty>,
	) -> Result<tonic::Response<protos::NextRoundTimeResponse>, tonic::Status> {
		self.proxy.on_request(req.metadata()).await?;
		Ok(tonic::Response::new(ArkRpcProxy::next_round_time(&self.proxy, &mut self.upstream_client(), req.into_inner()).await?))
	}

	type SubscribeRoundsStream = Box<
		dyn Stream<Item = Result<protos::RoundEvent, tonic::Status>> + Unpin + Send + 'static
	>;

	async fn subscribe_rounds(
		&self, req: tonic::Request<protos::Empty>,
	) -> Result<tonic::Response<Self::SubscribeRoundsStream>, tonic::Status> {
		self.proxy.on_request(req.metadata()).await?;
		Ok(tonic::Response::new(ArkRpcProxy::subscribe_rounds(&self.proxy, &mut self.upstream_client(), req.into_inner()).await?))
	}

	async fn last_round_event(
		&self, req: tonic::Request<protos::Empty>,
	) -> Result<tonic::Response<protos::RoundEvent>, tonic::Status> {
		self.proxy.on_request(req.metadata()).await?;
		Ok(tonic::Response::new(ArkRpcProxy::last_round_event(&self.proxy, &mut self.upstream_client(), req.into_inner()).await?))
	}

	async fn submit_payment(
		&self, req: tonic::Request<protos::SubmitPaymentRequest>,
	) -> Result<tonic::Response<protos::SubmitPaymentResponse>, tonic::Status> {
		self.proxy.on_request(req.metadata()).await?;
		Ok(tonic::Response::new(ArkRpcProxy::submit_payment(&self.proxy, &mut self.upstream_client(), req.into_inner()).await?))
	}

	async fn provide_vtxo_signatures(
		&self, req: tonic::Request<protos::VtxoSignaturesRequest>,
	) -> Result<tonic::Response<protos::Empty>, tonic::Status> {
		self.proxy.on_request(req.metadata()).await?;
		Ok(tonic::Response::new(ArkRpcProxy::provide_vtxo_signatures(&self.proxy, &mut self.upstream_client(), req.into_inner()).await?))
	}

	async fn submit_round_participation(
		&self,
		req: tonic::Request<protos::RoundParticipationRequest>,
	) -> Result<tonic::Response<protos::RoundParticipationResponse>, tonic::Status> {
		self.proxy.on_request(req.metadata()).await?;
		Ok(tonic::Response::new(ArkRpcProxy::submit_round_participation(&self.proxy, &mut self.upstream_client(), req.into_inner()).await?))
	}

	async fn round_participation_status(
		&self,
		req: tonic::Request<protos::RoundParticipationStatusRequest>,
	) -> Result<tonic::Response<protos::RoundParticipationStatusResponse>, tonic::Status> {
		self.proxy.on_request(req.metadata()).await?;
		Ok(tonic::Response::new(ArkRpcProxy::round_participation_status(&self.proxy, &mut self.upstream_client(), req.into_inner()).await?))
	}

	async fn request_leaf_vtxo_cosign(
		&self,
		req: tonic::Request<protos::LeafVtxoCosignRequest>,
	) -> Result<tonic::Response<protos::LeafVtxoCosignResponse>, tonic::Status> {
		self.proxy.on_request(req.metadata()).await?;
		Ok(tonic::Response::new(ArkRpcProxy::request_leaf_vtxo_cosign(&self.proxy, &mut self.upstream_client(), req.into_inner()).await?))
	}

	async fn request_forfeit_nonces(
		&self,
		req: tonic::Request<protos::ForfeitNoncesRequest>,
	) -> Result<tonic::Response<protos::ForfeitNoncesResponse>, tonic::Status> {
		self.proxy.on_request(req.metadata()).await?;
		Ok(tonic::Response::new(ArkRpcProxy::request_forfeit_nonces(&self.proxy, &mut self.upstream_client(), req.into_inner()).await?))
	}

	async fn forfeit_vtxos(
		&self,
		req: tonic::Request<protos::ForfeitVtxosRequest>,
	) -> Result<tonic::Response<protos::ForfeitVtxosResponse>, tonic::Status> {
		self.proxy.on_request(req.metadata()).await?;
		Ok(tonic::Response::new(ArkRpcProxy::forfeit_vtxos(&self.proxy, &mut self.upstream_client(), req.into_inner()).await?))
	}

	async fn prepare_offboard(
		&self,
		req: tonic::Request<protos::PrepareOffboardRequest>,
	) -> Result<tonic::Response<protos::PrepareOffboardResponse>, tonic::Status> {
		self.proxy.on_request(req.metadata()).await?;
		Ok(tonic::Response::new(ArkRpcProxy::prepare_offboard(&self.proxy, &mut self.upstream_client(), req.into_inner()).await?))
	}

	async fn finish_offboard(
		&self,
		req: tonic::Request<protos::FinishOffboardRequest>,
	) -> Result<tonic::Response<protos::FinishOffboardResponse>, tonic::Status> {
		self.proxy.on_request(req.metadata()).await?;
		Ok(tonic::Response::new(ArkRpcProxy::finish_offboard(&self.proxy, &mut self.upstream_client(), req.into_inner()).await?))
	}
}

/// Trait used to easily implement mailbox proxy interfaces.
#[async_trait]
pub trait MailboxRpcProxy: Send + Sync + Clone + 'static {
	/// Called for every incoming request before forwarding to the handler.
	/// Override to inspect request metadata (e.g. HTTP headers like `authorization`).
	async fn on_request(&self, _metadata: &tonic::metadata::MetadataMap) -> Result<(), tonic::Status> {
		Ok(())
	}

	async fn post_arkoor_message(&self, upstream: &mut MailboxClient, req: protos::mailbox_server::PostArkoorMessageRequest) -> Result<protos::core::Empty, tonic::Status> {
		Ok(upstream.post_arkoor_message(req).await?.into_inner())
	}

	async fn read_mailbox(&self, upstream: &mut MailboxClient, req: protos::mailbox_server::MailboxRequest) -> Result<protos::mailbox_server::MailboxMessages, tonic::Status> {
		Ok(upstream.read_mailbox(req).await?.into_inner())
	}

	async fn subscribe_mailbox(&self, upstream: &mut MailboxClient, req: protos::mailbox_server::MailboxRequest) -> Result<Box<
		dyn Stream<Item = Result<protos::mailbox_server::MailboxMessage, tonic::Status>> + Unpin + Send + 'static
	>, tonic::Status> {
		Ok(Box::new(upstream.subscribe_mailbox(req).await?.into_inner()))
	}

	async fn post_recovery_vtxo_ids(&self, upstream: &mut MailboxClient, req: protos::mailbox_server::PostRecoveryVtxoIdsRequest) -> Result<protos::core::Empty, tonic::Status> {
		Ok(upstream.post_recovery_vtxo_ids(req).await?.into_inner())
	}
}

/// A wrapper struct around a proxy implementation to run a tonic server.
struct MailboxRpcProxyWrapper<T: MailboxRpcProxy> {
	proxy: T,
	upstream: Arc<RwLock<MailboxClient>>,
}

impl<T: MailboxRpcProxy> MailboxRpcProxyWrapper<T> {
	fn upstream_client(&self) -> MailboxClient {
		self.upstream.read().unwrap().clone()
	}
}

#[async_trait]
impl<T: MailboxRpcProxy> rpc::server::MailboxService for MailboxRpcProxyWrapper<T> {
	async fn post_arkoor_message(
		&self, req: tonic::Request<protos::mailbox_server::PostArkoorMessageRequest>,
	) -> Result<tonic::Response<protos::core::Empty>, tonic::Status> {
		self.proxy.on_request(req.metadata()).await?;
		Ok(tonic::Response::new(MailboxRpcProxy::post_arkoor_message(&self.proxy, &mut self.upstream_client(), req.into_inner()).await?))
	}

	async fn read_mailbox(
		&self, req: tonic::Request<protos::mailbox_server::MailboxRequest>,
	) -> Result<tonic::Response<protos::mailbox_server::MailboxMessages>, tonic::Status> {
		self.proxy.on_request(req.metadata()).await?;
		Ok(tonic::Response::new(MailboxRpcProxy::read_mailbox(&self.proxy, &mut self.upstream_client(), req.into_inner()).await?))
	}

	type SubscribeMailboxStream = Box<
		dyn Stream<Item = Result<protos::mailbox_server::MailboxMessage, tonic::Status>> + Unpin + Send + 'static
	>;

	async fn subscribe_mailbox(
		&self, req: tonic::Request<protos::mailbox_server::MailboxRequest>,
	) -> Result<tonic::Response<Self::SubscribeMailboxStream>, tonic::Status> {
		self.proxy.on_request(req.metadata()).await?;
		Ok(tonic::Response::new(MailboxRpcProxy::subscribe_mailbox(&self.proxy, &mut self.upstream_client(), req.into_inner()).await?))
	}

	async fn post_recovery_vtxo_ids(
		&self, req: tonic::Request<protos::mailbox_server::PostRecoveryVtxoIdsRequest>,
	) -> Result<tonic::Response<protos::core::Empty>, tonic::Status> {
		self.proxy.on_request(req.metadata()).await?;
		Ok(tonic::Response::new(MailboxRpcProxy::post_recovery_vtxo_ids(&self.proxy, &mut self.upstream_client(), req.into_inner()).await?))
	}
}

impl MailboxRpcProxy for () {}

/// Trait used to easily implement board proxy interfaces.
#[async_trait]
pub trait BoardRpcProxy: Send + Sync + Clone + 'static {
	/// Called for every incoming request before forwarding to the handler.
	/// Override to inspect request metadata (e.g. HTTP headers like `authorization`).
	async fn on_request(&self, _metadata: &tonic::metadata::MetadataMap) -> Result<(), tonic::Status> {
		Ok(())
	}

	async fn start_cosign_session(&self, upstream: &mut BoardClient, req: protos::Empty) -> Result<protos::board_server::StartCosignSessionResponse, tonic::Status> {
		Ok(upstream.start_cosign_session(req).await?.into_inner())
	}

	async fn cosign_board(&self, upstream: &mut BoardClient, req: protos::board_server::CosignBoardRequest) -> Result<protos::board_server::CosignBoardResponse, tonic::Status> {
		Ok(upstream.cosign_board(req).await?.into_inner())
	}

	async fn register_board(&self, upstream: &mut BoardClient, req: protos::board_server::RegisterBoardRequest) -> Result<protos::board_server::RegisterBoardResponse, tonic::Status> {
		Ok(upstream.register_board(req).await?.into_inner())
	}
}

/// A wrapper struct around a proxy implementation to run a tonic server.
struct BoardRpcProxyWrapper<T: BoardRpcProxy> {
	proxy: T,
	upstream: Arc<RwLock<BoardClient>>,
}

impl<T: BoardRpcProxy> BoardRpcProxyWrapper<T> {
	fn upstream_client(&self) -> BoardClient {
		self.upstream.read().unwrap().clone()
	}
}

#[async_trait]
impl<T: BoardRpcProxy> rpc::server::BoardService for BoardRpcProxyWrapper<T> {
	async fn start_cosign_session(
		&self, req: tonic::Request<protos::Empty>,
	) -> Result<tonic::Response<protos::board_server::StartCosignSessionResponse>, tonic::Status> {
		self.proxy.on_request(req.metadata()).await?;
		Ok(tonic::Response::new(BoardRpcProxy::start_cosign_session(&self.proxy, &mut self.upstream_client(), req.into_inner()).await?))
	}

	async fn cosign_board(
		&self, req: tonic::Request<protos::board_server::CosignBoardRequest>,
	) -> Result<tonic::Response<protos::board_server::CosignBoardResponse>, tonic::Status> {
		self.proxy.on_request(req.metadata()).await?;
		Ok(tonic::Response::new(BoardRpcProxy::cosign_board(&self.proxy, &mut self.upstream_client(), req.into_inner()).await?))
	}

	async fn register_board(
		&self, req: tonic::Request<protos::board_server::RegisterBoardRequest>,
	) -> Result<tonic::Response<protos::board_server::RegisterBoardResponse>, tonic::Status> {
		self.proxy.on_request(req.metadata()).await?;
		Ok(tonic::Response::new(BoardRpcProxy::register_board(&self.proxy, &mut self.upstream_client(), req.into_inner()).await?))
	}
}

impl BoardRpcProxy for () {}
