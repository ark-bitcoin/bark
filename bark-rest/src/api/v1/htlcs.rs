use std::str::FromStr;
use std::sync::Arc;

use axum::extract::{Path, State};
use axum::routing::{get, post};
use axum::{debug_handler, Json, Router};
use anyhow::Context;
use bitcoin::Amount;
use bitcoin::secp256k1::PublicKey;
use utoipa::OpenApi;

use ark::{ProtocolEncoding, Vtxo};
use ark::lightning::{PaymentHash, Preimage};
use ark::vtxo::Full;
use bark_json::primitives::VtxoInfo;
use bark_json::web::HtlcVtxoInfo;

use crate::error::{self, badarg, ContextExt, HandlerResult};
use crate::ServerState;

#[derive(OpenApi)]
#[openapi(
	paths(
		claim_pubkey,
		create,
		claim,
		get_preimage,
		list_vtxos,
	),
	components(schemas(
		bark_json::web::HtlcClaimPubkeyResponse,
		bark_json::web::HtlcCreateRequest,
		bark_json::web::HtlcVtxoInfo,
		bark_json::web::HtlcClaimRequest,
		bark_json::web::HtlcPreimageResponse,
		bark_json::primitives::VtxoInfo,
	)),
	tags((name = "htlcs", description = "Create and claim HTLCs between two Ark users."))
)]
pub struct HtlcsApiDoc;

pub fn router() -> Router<Arc<ServerState>> {
	Router::new()
		.route("/claim-pubkey", post(claim_pubkey))
		.route("/create", post(create))
		.route("/claim", post(claim))
		.route("/preimages/{payment_hash}", get(get_preimage))
		.route("/vtxos", get(list_vtxos))
}

#[utoipa::path(
	post,
	path = "/claim-pubkey",
	summary = "Generate a claim public key",
	responses(
		(status = 200, description = "Returns the claim public key", body = bark_json::web::HtlcClaimPubkeyResponse),
		(status = 500, description = "Internal server error", body = error::InternalServerError)
	),
	description = "Generates a new public key of this wallet for the claimer side of an HTLC. \
		The claimer gives it to the payer, who passes it to the create endpoint. Each call \
		returns a new key.",
	tag = "htlcs"
)]
#[debug_handler]
pub async fn claim_pubkey(
	State(state): State<Arc<ServerState>>,
) -> HandlerResult<Json<bark_json::web::HtlcClaimPubkeyResponse>> {
	let wallet = state.require_wallet()?;

	let (keypair, _) = wallet.derive_store_next_keypair().await
		.context("Failed to generate claim public key")?;

	Ok(axum::Json(bark_json::web::HtlcClaimPubkeyResponse {
		claim_pubkey: keypair.public_key(),
	}))
}

#[utoipa::path(
	post,
	path = "/create",
	summary = "Create an HTLC",
	request_body = bark_json::web::HtlcCreateRequest,
	responses(
		(status = 200, description = "Returns the HTLC VTXOs", body = Vec<bark_json::web::HtlcVtxoInfo>),
		(status = 400, description = "The claim public key or the payment hash is invalid", body = error::BadRequestError),
		(status = 500, description = "Internal server error", body = error::InternalServerError)
	),
	description = "Creates an HTLC between two Ark users, with this wallet as the payer. The \
		claimer can claim the amount with the preimage of the payment hash. The response holds \
		the HTLC VTXOs: hand the `encoded` value of every one of them to the claimer. There is \
		one HTLC VTXO for each VTXO that funds the HTLC. The HTLC shows up in the history as a \
		`bark.htlc` movement of kind `send` that is pending until the HTLC is settled. The \
		background daemon settles it: when the claimer claimed the HTLC, the movement succeeds \
		and the preimage endpoint returns the preimage. After `htlc_expiry` the daemon takes the \
		refund and the movement fails without a change in balance.",
	tag = "htlcs"
)]
#[debug_handler]
pub async fn create(
	State(state): State<Arc<ServerState>>,
	Json(body): Json<bark_json::web::HtlcCreateRequest>,
) -> HandlerResult<Json<Vec<HtlcVtxoInfo>>> {
	let wallet = state.require_wallet()?;

	let amount = Amount::from_sat(body.amount_sat);
	let claim_pubkey = PublicKey::from_str(&body.claim_pubkey)
		.badarg("claim_pubkey is not a valid public key")?;
	let payment_hash = PaymentHash::from_str(&body.payment_hash)
		.badarg("payment_hash is not a valid payment hash")?;

	let htlc_vtxos = wallet.create_htlc(
		amount, claim_pubkey, payment_hash, body.htlc_expiry.into(),
	).await.context("Failed to create HTLC")?;

	Ok(axum::Json(htlc_vtxo_infos(&htlc_vtxos)?))
}

#[utoipa::path(
	post,
	path = "/claim",
	summary = "Claim an HTLC",
	request_body = bark_json::web::HtlcClaimRequest,
	responses(
		(status = 200, description = "Returns the claimed VTXOs", body = Vec<bark_json::primitives::VtxoInfo>),
		(status = 400, description = "No VTXOs provided, invalid VTXO hex, a VTXO that is not \
			an HTLC VTXO, or a preimage that does not match the payment hash", body = error::BadRequestError),
		(status = 500, description = "Internal server error", body = error::InternalServerError)
	),
	description = "Claims an HTLC as its claimer by revealing the preimage to the Ark server, \
		which co-signs the claim into spendable VTXOs of this wallet. Takes every HTLC VTXO of \
		the HTLC, as the payer got them from the create endpoint. The claim shows up in the \
		history as a `bark.htlc` movement of kind `receive`. Once the request reached the Ark \
		server, the wallet does not give up on the HTLC. If this call fails, the movement stays \
		pending and the background daemon tries the claim again; the same request can also be \
		sent again. The claim only fails when the payer took the refund first. If the Ark \
		server does not co-sign in time, the wallet starts an emergency exit of the HTLC \
		VTXOs.",
	tag = "htlcs"
)]
#[debug_handler]
pub async fn claim(
	State(state): State<Arc<ServerState>>,
	Json(body): Json<bark_json::web::HtlcClaimRequest>,
) -> HandlerResult<Json<Vec<VtxoInfo>>> {
	let wallet = state.require_wallet()?;

	if body.vtxos.is_empty() {
		badarg!("No VTXOs provided");
	}
	let htlc_vtxos = body.vtxos.iter()
		.map(|hex| Vtxo::<Full>::deserialize_hex(hex))
		.collect::<Result<Vec<_>, _>>()
		.badarg("invalid vtxo hex")?;
	let preimage = Preimage::from_str(&body.preimage)
		.badarg("preimage is not a valid preimage")?;

	let payment_hash = preimage.compute_payment_hash();
	for vtxo in &htlc_vtxos {
		let Some(htlc) = vtxo.policy().as_htlc() else {
			badarg!("VTXO {} is not an HTLC VTXO", vtxo.id());
		};
		if htlc.payment_hash != payment_hash {
			badarg!("preimage does not match the payment hash of VTXO {}", vtxo.id());
		}
	}

	let claimed = wallet.claim_htlc(&htlc_vtxos, preimage).await
		.context("Failed to claim HTLC")?;

	Ok(axum::Json(claimed.iter().map(VtxoInfo::from).collect()))
}

#[utoipa::path(
	get,
	path = "/preimages/{payment_hash}",
	summary = "Get the preimage of an HTLC",
	params(
		("payment_hash" = String, Path, description = "The payment hash of the HTLC"),
	),
	responses(
		(status = 200, description = "Returns the preimage if the wallet knows it", body = bark_json::web::HtlcPreimageResponse),
		(status = 400, description = "Bad request", body = error::BadRequestError),
		(status = 500, description = "Internal server error", body = error::InternalServerError)
	),
	description = "Returns the preimage of a payment hash, if the wallet knows it. The payer \
		of an HTLC gets the preimage from the Ark server once the claimer claimed the HTLC and \
		the background daemon noticed the claim, so for the payer `preimage` is present once the \
		`send` movement of the HTLC is successful. This is a read from the wallet's database, \
		so it does not trigger a sync.",
	tag = "htlcs"
)]
#[debug_handler]
pub async fn get_preimage(
	State(state): State<Arc<ServerState>>,
	Path(payment_hash): Path<String>,
) -> HandlerResult<Json<bark_json::web::HtlcPreimageResponse>> {
	let wallet = state.require_wallet()?;

	let payment_hash = PaymentHash::from_str(&payment_hash)
		.badarg("payment_hash is not a valid payment hash")?;

	let preimage = wallet.htlc_preimage(payment_hash).await
		.context("Failed to get HTLC preimage")?;

	Ok(axum::Json(bark_json::web::HtlcPreimageResponse { preimage }))
}

#[utoipa::path(
	get,
	path = "/vtxos",
	summary = "List HTLC VTXOs",
	responses(
		(status = 200, description = "Returns the HTLC VTXOs", body = Vec<bark_json::web::HtlcVtxoInfo>),
		(status = 500, description = "Internal server error", body = error::InternalServerError)
	),
	description = "Returns the HTLC VTXOs in the wallet that are not spent yet: the ones of \
		HTLCs that this wallet created and that are not settled, and the ones of HTLCs that \
		this wallet is still claiming.",
	tag = "htlcs"
)]
#[debug_handler]
pub async fn list_vtxos(
	State(state): State<Arc<ServerState>>,
) -> HandlerResult<Json<Vec<HtlcVtxoInfo>>> {
	let wallet = state.require_wallet()?;

	let mut htlc_vtxos = Vec::new();
	for vtxo in wallet.htlc_vtxos().await.context("Failed to get HTLC VTXOs")? {
		htlc_vtxos.push(wallet.get_full_vtxo(vtxo.id()).await
			.context("Failed to get HTLC VTXO")?);
	}

	Ok(axum::Json(htlc_vtxo_infos(&htlc_vtxos)?))
}

fn htlc_vtxo_infos(htlc_vtxos: &[Vtxo<Full>]) -> anyhow::Result<Vec<HtlcVtxoInfo>> {
	htlc_vtxos.iter()
		.map(|v| HtlcVtxoInfo::new(v)
			.with_context(|| format!("VTXO {} is not an HTLC VTXO", v.id())))
		.collect()
}
