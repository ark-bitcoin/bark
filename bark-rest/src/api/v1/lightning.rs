use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Path, State};
use axum::routing::{get, post};
use axum::{debug_handler, Json, Router};
use bitcoin::Amount;
use anyhow::Context;
use log::warn;
use utoipa::OpenApi;

use ark::lightning::{Offer, PaymentHash};
use bark::{LightningSendOptions, Wallet};
use bark::movement::MovementId;
use bark::lightning_invoice::Bolt11Invoice;
use bark::lnurllib::lightning_address::LightningAddress;
use bark::lnurllib::lnurl::LnUrl;

use crate::error::{self, badarg, ContextExt, HandlerResult};
use crate::ServerState;

#[derive(OpenApi)]
#[openapi(
	paths(
		generate_invoice,
		generate_invoice_for_address,
		get_receive_status,
		list_receive_statuses,
		cancel_receive,
		pay,
		get_send_status,
	),
	components(schemas(
		bark_json::web::LightningInvoiceRequest,
		bark_json::web::LightningInvoiceForAddressRequest,
		bark_json::cli::InvoiceInfo,
		bark_json::cli::LightningReceiveInfo,
		bark_json::web::LightningPayRequest,
		bark_json::web::LightningPayResponse,
		bark_json::cli::LightningSendInfo,
	)),
	tags((name = "lightning", description = "Create Lightning invoices and track receives."))
)]
pub struct LightningApiDoc;

pub fn router() -> Router<Arc<ServerState>> {
	Router::new()
		.route("/receives/invoice", post(generate_invoice))
		.route("/receives/invoice/for-address", post(generate_invoice_for_address))
		.route("/receives/{identifier}", get(get_receive_status).delete(cancel_receive))
		.route("/receives", get(list_receive_statuses))
		.route("/sends/{identifier}", get(get_send_status))
		.route("/pay", post(pay))
}

#[utoipa::path(
	post,
	path = "/receives/invoice",
	summary = "Create a BOLT11 invoice",
	request_body = bark_json::web::LightningInvoiceRequest,
	responses(
		(status = 200, description = "Returns the created invoice, its payment hash and expiry time", body = bark_json::cli::InvoiceInfo),
		(status = 500, description = "Internal server error", body = error::InternalServerError)
	),
	description = "Generates a new BOLT11 invoice for the specified amount via the Ark server, \
		creating a pending Lightning receive. The invoice expires after `expiry_secs` if given, \
		otherwise after the Ark server's invoice expiry, which is also the longest it accepts.",
	tag = "lightning"
)]
#[debug_handler]
pub async fn generate_invoice(
	State(state): State<Arc<ServerState>>,
	Json(body): Json<bark_json::web::LightningInvoiceRequest>,
) -> HandlerResult<Json<bark_json::cli::InvoiceInfo>> {
	let wallet = state.require_wallet()?;

	let amount = Amount::from_sat(body.amount_sat);
	let invoice = wallet.bolt11_invoice_builder()
		.amount(amount)
		.description(body.description)
		.expiry(body.expiry_secs.map(Duration::from_secs))
		.token(body.token)
		.build().await
		.context("Failed to create invoice")?;

	Ok(axum::Json(bark_json::cli::InvoiceInfo::from(&invoice)))
}

#[utoipa::path(
	post,
	path = "/receives/invoice/for-address",
	summary = "Create a BOLT11 invoice for an Ark address",
	request_body = bark_json::web::LightningInvoiceForAddressRequest,
	responses(
		(status = 200, description = "Returns the created invoice, its payment hash and expiry time", body = bark_json::cli::InvoiceInfo),
		(status = 400, description = "Bad request", body = error::BadRequestError),
		(status = 500, description = "Internal server error", body = error::InternalServerError)
	),
	description = "Generates a new BOLT11 invoice. When paid, the wallet claims the Lightning \
		receive and forwards the resulting Ark VTXO to the supplied Ark address mailbox. \
		The invoice expires after `expiry_secs` if given, otherwise after the Ark server's \
		invoice expiry, which is also the longest it accepts.",
	tag = "lightning"
)]
#[debug_handler]
pub async fn generate_invoice_for_address(
	State(state): State<Arc<ServerState>>,
	Json(body): Json<bark_json::web::LightningInvoiceForAddressRequest>,
) -> HandlerResult<Json<bark_json::cli::InvoiceInfo>> {
	let wallet = state.require_wallet()?;

	let amount = Amount::from_sat(body.amount_sat);
	let address = ark::Address::from_str(&body.address)
		.badarg("address is not a valid Ark address")?;
	wallet.validate_arkoor_address(&address).await
		.badarg("invalid arkoor address")?;
	let invoice = wallet.bolt11_invoice_builder()
		.amount(amount)
		.claim_destination(address)
		.description(body.description)
		.expiry(body.expiry_secs.map(Duration::from_secs))
		.build().await
		.context("Failed to create invoice for address")?;

	Ok(axum::Json(bark_json::cli::InvoiceInfo::from(&invoice)))
}

#[utoipa::path(
	get,
	path = "/receives/{identifier}",
	summary = "Get receive status",
	params(
		("identifier" = String, Path, description = "Payment hash, invoice string or preimage to search for"),
	),
	responses(
		(status = 200, description = "Returns the Lightning receive status", body = bark_json::cli::LightningReceiveInfo),
		(status = 400, description = "Bad request", body = error::BadRequestError),
		(status = 404, description = "Not found", body = error::NotFoundError),
		(status = 500, description = "Internal server error", body = error::InternalServerError)
	),
	description = "Returns the status of a specified Lightning receive, identified by its \
		payment hash, invoice string, or preimage. `state` tracks its progress and \
		`settled_at` records when it settled. A receive that ended without settling, \
		for example a canceled one, is no longer known and returns 404.",
	tag = "lightning"
)]
#[debug_handler]
pub async fn get_receive_status(
	State(state): State<Arc<ServerState>>,
	Path(identifier): Path<String>,
) -> HandlerResult<Json<bark_json::cli::LightningReceiveInfo>> {
	let wallet = state.require_wallet()?;

	let payment_hash = if let Ok(h) = ark::lightning::PaymentHash::from_str(&identifier) {
		h
	} else if let Ok(i) = Bolt11Invoice::from_str(&identifier) {
		i.into()
	} else if let Ok(p) = ark::lightning::Preimage::from_str(&identifier) {
		p.into()
	} else {
		badarg!("identifier is not a valid payment hash, invoice or preimage");
	};

	let state = wallet.lightning_receive_state(payment_hash).await
		.not_found([payment_hash], "Lightning receive not found")?;
	Ok(axum::Json(bark_json::cli::LightningReceiveInfo::from_state(&state)))
}

#[utoipa::path(
	get,
	path = "/sends/{identifier}",
	summary = "Get send status",
	params(
		("identifier" = String, Path, description = "Payment hash or invoice string to search for"),
	),
	responses(
		(status = 200, description = "Returns the Lightning send status", body = bark_json::cli::LightningSendInfo),
		(status = 400, description = "Bad request", body = error::BadRequestError),
		(status = 500, description = "Internal server error", body = error::InternalServerError)
	),
	description = "Returns the status of a specified outgoing Lightning payment, identified by \
		its payment hash or invoice string. The `state` field tracks the payment lifecycle \
		from `start` through `paid`; the preimage is included once the payment succeeded. \
		If the wallet does not recognize the payment hash, it will return `unknown`. \
		This is a read on the status in the db, so it does not trigger any `sync` before \
		checking the state.",
	tag = "lightning"
)]
#[debug_handler]
pub async fn get_send_status(
	State(state): State<Arc<ServerState>>,
	Path(identifier): Path<String>,
) -> HandlerResult<Json<bark_json::cli::LightningSendInfo>> {
	let wallet = state.require_wallet()?;

	let payment_hash = if let Ok(h) = ark::lightning::PaymentHash::from_str(&identifier) {
		h
	} else if let Ok(i) = Bolt11Invoice::from_str(&identifier) {
		i.into()
	} else {
		badarg!("identifier is not a valid payment hash or invoice");
	};

	let state = wallet.lightning_send_state(payment_hash).await
		.context("Failed to get lightning send status")?;
	Ok(axum::Json(bark_json::cli::LightningSendInfo::from_state(payment_hash, &state)))
}

#[utoipa::path(
	get,
	path = "/receives",
	summary = "List all pending receive statuses",
	responses(
		(status = 200, description = "Returns all pending receive statuses", body = Vec<bark_json::cli::LightningReceiveInfo>),
		(status = 500, description = "Internal server error", body = error::InternalServerError)
	),
	description = "Returns the statuses of all pending Lightning receives, ordered from oldest \
		to newest. A receive is pending until it settles, fails, is canceled, or its invoice \
		expires unpaid.",
	tag = "lightning"
)]
#[debug_handler]
pub async fn list_receive_statuses(
	State(state): State<Arc<ServerState>>,
) -> HandlerResult<Json<Vec<bark_json::cli::LightningReceiveInfo>>> {
	let wallet = state.require_wallet()?;

	let mut receives = wallet.pending_lightning_receives().await
		.context("Failed to get lightning receives")?;
	// receives are ordered from newest to oldest, so we reverse them so last terminal item is newest
	receives.reverse();

	let receives = receives.iter()
		.map(bark_json::cli::LightningReceiveInfo::from).collect::<Vec<_>>();

	Ok(axum::Json(receives))
}

#[utoipa::path(
	delete,
	path = "/receives/{identifier}",
	summary = "Cancel a pending receive",
	params(
		("identifier" = String, Path, description = "Payment hash or invoice string"),
	),
	responses(
		(status = 200, description = "Receive canceled successfully"),
		(status = 400, description = "Bad request", body = error::BadRequestError),
		(status = 404, description = "Not found", body = error::NotFoundError),
		(status = 500, description = "Internal server error", body = error::InternalServerError)
	),
	description = "Cancels a pending Lightning receive identified by its payment hash or \
		invoice string. Bark refuses the cancellation when HTLC-recv VTXOs have already been \
		granted or when the preimage has been revealed. The cancellation is local: the Ark \
		server does not cancel a hold invoice on request, so the invoice expires on its own.",
	tag = "lightning"
)]
#[debug_handler]
pub async fn cancel_receive(
	State(state): State<Arc<ServerState>>,
	Path(identifier): Path<String>,
) -> HandlerResult<()> {
	let wallet = state.require_wallet()?;

	let payment_hash = if let Ok(h) = ark::lightning::PaymentHash::from_str(&identifier) {
		h
	} else if let Ok(i) = Bolt11Invoice::from_str(&identifier) {
		i.into()
	} else {
		badarg!("identifier is not a valid payment hash or invoice");
	};

	wallet.cancel_lightning_receive(payment_hash).await
		.context("Failed to cancel lightning receive")?;

	Ok(())
}

#[utoipa::path(
	post,
	path = "/pay",
	summary = "Send a Lightning payment",
	request_body = bark_json::web::LightningPayRequest,
	responses(
		(status = 200, description = "Returns a success message, the payment hash, and \
			the ID of the movement that records the payment", body = bark_json::web::LightningPayResponse),
		(status = 400, description = "The provided destination is not a valid \
			BOLT11 invoice, BOLT12 offer, Lightning address, or LNURL", body = error::BadRequestError),
		(status = 500, description = "Internal server error", body = error::InternalServerError)
	),
	description = "Sends a payment to a Lightning destination. Accepts a BOLT11 invoice, \
		BOLT12 offer, Lightning address, or LNURL. The `amount_sat` field is required for \
		Lightning addresses and LNURL but optional for invoices and offers that already \
		encode an amount. Comments are only supported for Lightning addresses and LNURL.",
	tag = "lightning"
)]
#[debug_handler]
pub async fn pay(
	State(state): State<Arc<ServerState>>,
	Json(body): Json<bark_json::web::LightningPayRequest>,
) -> HandlerResult<Json<bark_json::web::LightningPayResponse>> {
	let wallet = state.require_wallet()?;

	let amount = body.amount_sat.map(|a| Amount::from_sat(a));
	let opts = LightningSendOptions::default()
		.retry_for(body.retry_for_secs.map(Duration::from_secs));

	let invoice = if let Ok(invoice) = Bolt11Invoice::from_str(&body.destination) {
		if body.comment.is_some() {
			badarg!("comment is not supported for BOLT-11 invoices");
		}
		wallet.pay_lightning_invoice_with(invoice, amount, opts).await?
	} else if let Ok(offer) = Offer::from_str(&body.destination) {
		if body.comment.is_some() {
			badarg!("comment is not supported for BOLT-12 offers");
		}
		wallet.pay_lightning_offer_with(offer, amount, opts).await?
	} else if let Ok(lnaddr) = LightningAddress::from_str(&body.destination) {
		let amount = amount.badarg("amount is required for Lightning addresses")?;
		wallet.pay_lightning_address_with(&lnaddr, amount, body.comment, opts).await?
	} else if let Ok(lnurl) = LnUrl::from_str(&body.destination) {
		let amount = amount.badarg("amount is required for LNURL")?;
		wallet.pay_lnurl_with(&lnurl, amount, body.comment, opts).await?
	} else {
		badarg!("argument is not a valid BOLT-11 invoice, BOLT-12 offer, Lightning address or LNURL");
	};

	let payment_hash = invoice.payment_hash();
	Ok(axum::Json(bark_json::web::LightningPayResponse {
		message: "Payment initiated successfully".to_string(),
		payment_hash: Some(payment_hash),
		movement_id: send_movement_id(&wallet, payment_hash).await,
	}))
}

/// The movement of the lightning send with the given payment hash.
///
/// Only call this after the payment has been initiated. A failed lookup is
/// logged and gives `None`, so the response still reports the payment.
pub(crate) async fn send_movement_id(
	wallet: &Wallet,
	payment_hash: PaymentHash,
) -> Option<MovementId> {
	match wallet.lightning_send_movement_id(payment_hash).await {
		Ok(Some(id)) => Some(id),
		Ok(None) => {
			warn!("Lightning send {} has no movement", payment_hash);
			None
		},
		Err(e) => {
			warn!("Failed to look up the movement of lightning send {}: {:#}", payment_hash, e);
			None
		},
	}
}
