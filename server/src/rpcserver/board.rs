use server_rpc::{self as rpc, protos};

#[async_trait]
impl rpc::server::BoardService for crate::Server {
	async fn start_cosign_session(
		&self,
		_req: tonic::Request<protos::core::Empty>,
	) -> Result<tonic::Response<protos::board_server::StartCosignSessionResponse>, tonic::Status> {
		todo!()
	}

	async fn cosign_board(
		&self,
		_req: tonic::Request<protos::board_server::CosignBoardRequest>,
	) -> Result<tonic::Response<protos::board_server::CosignBoardResponse>, tonic::Status> {
		todo!()
	}

	async fn register_board(
		&self,
		_req: tonic::Request<protos::board_server::RegisterBoardRequest>,
	) -> Result<tonic::Response<protos::board_server::RegisterBoardResponse>, tonic::Status> {
		todo!()
	}
}
