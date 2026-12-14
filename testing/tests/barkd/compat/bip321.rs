
use std::str::FromStr;

use bark_rest_client::apis::Error;
use bark_rest_client::apis::wallet_api;
use bark_rest_client::models::{
	ParseDestinationRequest, PaymentMethod, PaymentMethodKind, PaymentOptionErrorCode,
	SendRequest,
};

use ark::lightning::{Bolt11Invoice, PaymentHash};
use ark_testing::{btc, is_bark_version, require_bark_version, sat, TestContext};

use ark_testing::barkd_helpers::wait_for_spendable;

/// An expired regtest BOLT11 invoice without an amount
const BOLT11_INVOICE: &str = "lnbcrt11p59rr6msp534kz2tahyrxl0rndcjrt8qpqvd0dynxxwfd28ea74rxjuj0tphfspp5nc0gf6vamuphaf4j49qzjvz2rg3del5907vdhncn686cj5yykvfsdqqcqzzs9qyysgqgalnpu3selnlgw8n66qmdpuqdjpqak900ru52v572742wk4mags8a8nec2unls57r5j95kkxxp4lr6wy9048uzgsvdhrz7dh498va2cq4t6qh8";

/// Verify that `POST /wallet/bip321?uppercase=true` bundles an Ark address, a
/// BOLT11 invoice, and an on-chain address into a single upper-cased URI.
#[tokio::test]
async fn bip321_uri_barkd() {
	require_bark_version!(> "0.5.0");

	let ctx = TestContext::new("barkd/bip321_uri_barkd").await;

	// A lightning-enabled server is required to mint the BOLT11 invoice.
	let lightning = ctx.new_lightning_setup("lightningd").await;
	let srv = ctx.captaind("server")
		.lightningd(&lightning.internal)
		.funded(btc(10))
		.create().await;

	let barkd = ctx.barkd("barkd1", &srv).create().await;

	let amount = sat(50_000);
	let resp = barkd.bip321_uri(Some(amount), true, None, None, true).await;

	assert!(resp.ark.is_some(), "ark address should be present");
	assert!(resp.bolt11.is_some(), "bolt11 invoice should be present when an amount is given");
	assert!(resp.onchain.is_some(), "onchain address should be present when requested");

	let uri = resp.bip321;
	assert!(uri.starts_with("BITCOIN:"), "uri should be upper-cased: {}", uri);
	assert!(uri.contains("ARK="), "uri should carry the ark destination: {}", uri);
	assert!(uri.contains("LIGHTNING="), "uri should carry the bolt11 destination: {}", uri);
	// With no label/message every component is case-insensitive, so the whole
	// URI must already equal its upper-cased form.
	assert_eq!(uri, uri.to_uppercase(), "uri should be fully upper-cased: {}", uri);
}

/// Without an amount or the on-chain flag, only an Ark address is bundled, and
/// without `uppercase` the URI is returned in its normal (lower-case) form.
#[tokio::test]
async fn bip321_uri_ark_only_barkd() {
	let ctx = TestContext::new("barkd/bip321_uri_ark_only_barkd").await;

	let srv = ctx.captaind("server").create().await;
	let barkd = ctx.barkd("barkd1", &srv).create().await;

	let resp = barkd.bip321_uri(None, false, None, None, false).await;

	assert!(resp.ark.is_some(), "ark address should always be present");
	assert!(resp.bolt11.is_none(), "no bolt11 invoice without an amount");
	assert!(resp.onchain.is_none(), "no onchain address unless requested");
	assert!(resp.bip321.starts_with("bitcoin:"), "uri should be lower-case: {}", resp.bip321);
	assert!(resp.bip321.contains("ark="), "uri should carry the ark destination: {}", resp.bip321);
}

/// `POST /wallet/send` pays a BIP 321 URI: a method kind the URI does not
/// offer is refused, the Ark address is picked over the on-chain one by
/// default, and the amount can come from the URI.
#[tokio::test]
async fn send_to_bip321_uri_barkd() {
	require_bark_version!(>= "0.8.1");

	let ctx = TestContext::new("barkd/send_to_bip321_uri_barkd").await;

	let srv = ctx.captaind("server").funded(btc(10)).create().await;
	let sender = ctx.barkd("sender", &srv).boarded(sat(1_000_000)).create().await;
	let recipient = ctx.barkd("recipient", &srv).create().await;
	let config = sender.client_config();

	let uri = recipient.bip321_uri(None, true, None, None, false).await.bip321;
	let send = |destination: &str, amount_sat, method| SendRequest {
		destination: destination.to_string(),
		amount_sat,
		comment: None,
		retry_for_secs: None,
		method,
	};

	let no_lightning = send(&uri, Some(50_000), Some(PaymentMethodKind::Lightning));
	match wallet_api::send(&config, no_lightning).await {
		Err(Error::ResponseError(rc)) => assert_eq!(rc.status, 400),
		other => panic!("expected 400 for a method the URI lacks, got {:?}", other.map(|r| r.message)),
	}

	let resp = wallet_api::send(&config, send(&uri, Some(50_000), None)).await
		.expect("sending to the URI failed");
	assert_eq!(resp.payment_hash, None, "the Ark address should be picked: {}", resp.message);
	wait_for_spendable(&recipient, sat(50_000)).await;

	// An Ark send returns the movement that records it.
	if is_bark_version!(> "0.9.1") {
		let movement_id = resp.movement_id.expect("an Ark send returns its movement");
		let history = sender.history(None, None).await;
		let movement = history.iter().find(|m| m.id == movement_id)
			.expect("the returned movement is in the history");
		assert_eq!(movement.intended_balance, -sat(50_000).to_signed().unwrap());
	}

	let uri = format!("bitcoin:?amount=0.0003&ark={}", recipient.ark_address().await);
	wallet_api::send(&config, send(&uri, None, Some(PaymentMethodKind::Ark))).await
		.expect("sending to a URI with an amount failed");
	wait_for_spendable(&recipient, sat(80_000)).await;
}

/// `POST /wallet/parse-destination` lists every payment method of a BIP 321
/// URI without paying it, marks the one `send` would pick, and refuses a
/// destination it cannot parse.
#[tokio::test]
async fn parse_destination_barkd() {
	require_bark_version!(> "0.9.0");

	let ctx = TestContext::new("barkd/parse_destination_barkd").await;

	let srv = ctx.captaind("server").create().await;
	let barkd = ctx.barkd("barkd1", &srv).create().await;
	let config = barkd.client_config();
	let parse = |destination: &str| ParseDestinationRequest {
		destination: destination.to_string(),
	};

	let resp = barkd.bip321_uri(None, true, None, None, false).await;
	let parsed = wallet_api::parse_destination(&config, parse(&resp.bip321)).await
		.expect("parsing the URI failed");
	assert_eq!(parsed.amount_sat, None);
	assert_eq!(parsed.options.len(), 2, "expected an ark and an onchain option");

	let ark = parsed.options.iter().find(|o| o.kind == Some(PaymentMethodKind::Ark))
		.expect("missing ark option");
	assert_eq!(ark.method, PaymentMethod::Ark(resp.ark.clone().unwrap()));
	assert!(ark.is_default, "ark should be the default option");
	assert!(ark.requires_amount, "a URI without amount needs one");
	assert!(!ark.supports_comment);
	assert!(ark.errors.is_empty(), "unexpected errors: {:?}", ark.errors);

	let onchain = parsed.options.iter().find(|o| o.kind == Some(PaymentMethodKind::Onchain))
		.expect("missing onchain option");
	assert_eq!(onchain.method, PaymentMethod::Bitcoin(resp.onchain.clone().unwrap()));
	assert!(!onchain.is_default, "only one option should be the default");
	assert!(onchain.errors.is_empty(), "unexpected errors: {:?}", onchain.errors);

	let uri = format!("bitcoin:?amount=0.0003&ark={}", resp.ark.unwrap());
	let parsed = wallet_api::parse_destination(&config, parse(&uri)).await
		.expect("parsing a URI with an amount failed");
	assert_eq!(parsed.amount_sat, Some(30_000));
	assert_eq!(parsed.options.len(), 1);
	assert!(!parsed.options[0].requires_amount, "the URI carries the amount");
	assert_eq!(parsed.options[0].payment_hash, None, "only an invoice has a payment hash");
	assert_eq!(parsed.options[0].expires_at, None, "only an invoice has an expiry");

	if is_bark_version!(> "0.9.1") {
		let invoice = Bolt11Invoice::from_str(BOLT11_INVOICE).unwrap();
		let parsed = wallet_api::parse_destination(&config, parse(BOLT11_INVOICE)).await
			.expect("parsing an invoice failed");
		assert_eq!(parsed.options.len(), 1);
		let option = &parsed.options[0];
		assert_eq!(option.payment_hash, Some(PaymentHash::from(&invoice)));
		let expires_at = invoice.expires_at().unwrap().as_secs() as i64;
		assert_eq!(option.expires_at, Some(jiff::Timestamp::from_second(expires_at).unwrap()));
		assert!(option.expires_at.unwrap() < jiff::Timestamp::now(),
			"the expiry isn't checked, so an expired invoice still parses");
	}

	match wallet_api::parse_destination(&config, parse("not a destination")).await {
		Err(Error::ResponseError(rc)) => assert_eq!(rc.status, 400),
		other => panic!("expected 400 for an invalid destination, got {:?}", other.is_ok()),
	}
}

/// `POST /wallet/parse-destination` reports why an option can't be paid, and
/// `is_default` skips such an option.
#[tokio::test]
async fn parse_destination_errors_barkd() {
	require_bark_version!(> "0.9.0");

	let ctx = TestContext::new("barkd/parse_destination_errors_barkd").await;

	let srv = ctx.captaind("server").create().await;
	let srv2 = ctx.captaind("server2").create().await;
	let barkd = ctx.barkd("barkd1", &srv).create().await;
	let other = ctx.barkd("barkd2", &srv2).create().await;
	let config = barkd.client_config();
	let parse = |destination: String| ParseDestinationRequest { destination };

	// An Ark address of another server can't be paid, so the on-chain
	// address becomes the default.
	let onchain = barkd.bip321_uri(None, true, None, None, false).await.onchain.unwrap();
	let uri = format!("bitcoin:?tb={}&ark={}", onchain, other.ark_address().await);
	let parsed = wallet_api::parse_destination(&config, parse(uri)).await
		.expect("parsing the URI failed");
	let ark = parsed.options.iter().find(|o| o.kind == Some(PaymentMethodKind::Ark))
		.expect("missing ark option");
	assert_eq!(ark.errors.len(), 1, "unexpected errors: {:?}", ark.errors);
	assert_eq!(ark.errors[0].code, PaymentOptionErrorCode::InvalidArkAddress);
	assert!(!ark.is_default, "an option with errors can't be the default");
	let onchain = parsed.options.iter().find(|o| o.kind == Some(PaymentMethodKind::Onchain))
		.expect("missing onchain option");
	assert!(onchain.errors.is_empty(), "unexpected errors: {:?}", onchain.errors);
	assert!(onchain.is_default, "the on-chain option should be the default");

	// A mainnet address doesn't match the regtest wallet.
	let mainnet = "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq";
	let uri = format!("bitcoin:{}?ark={}", mainnet, barkd.ark_address().await);
	let parsed = wallet_api::parse_destination(&config, parse(uri)).await
		.expect("parsing the URI failed");
	let onchain = parsed.options.iter().find(|o| o.kind == Some(PaymentMethodKind::Onchain))
		.expect("missing onchain option");
	assert_eq!(onchain.errors.len(), 1, "unexpected errors: {:?}", onchain.errors);
	assert_eq!(onchain.errors[0].code, PaymentOptionErrorCode::NetworkMismatch);
	assert!(!onchain.is_default, "an option with errors can't be the default");
	let ark = parsed.options.iter().find(|o| o.kind == Some(PaymentMethodKind::Ark))
		.expect("missing ark option");
	assert!(ark.is_default, "the ark option should be the default");
}
