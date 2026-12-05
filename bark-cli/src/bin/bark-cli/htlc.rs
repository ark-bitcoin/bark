use bitcoin::Amount;
use bitcoin::secp256k1::PublicKey;
use clap;

use ark::lightning::{PaymentHash, Preimage};
use bark_cli::util::output_json;
use bark_rest_client::apis::configuration::Configuration;
use bark_rest_client::apis::htlcs_api;
use bark_rest_client::models;
use bitcoin_ext::BlockHeight;

use crate::connect::RestResultExt;

#[derive(clap::Subcommand)]
pub enum HtlcCommand {
	/// Generate a claim public key to give to the payer of an HTLC
	///
	/// The payer needs it to create an HTLC that this wallet can claim.
	#[command()]
	ClaimPubkey,

	/// Create an HTLC as its payer and print its HTLC VTXOs
	///
	/// Hand the `encoded` value of every HTLC VTXO to the claimer. barkd
	/// settles the HTLC in the background: when the claimer claimed it, the
	/// `preimage` command returns the preimage. After the expiry height
	/// barkd takes the refund.
	#[command()]
	Create {
		/// The amount of the HTLC
		///
		/// Provided value must match format `<amount> <unit>`, where unit can be any amount denomination. Example: `250000 sats`.
		amount: Amount,
		/// The claim public key that the claimer generated with `htlc claim-pubkey`
		#[arg(long)]
		claim_pubkey: PublicKey,
		/// The payment hash of the HTLC
		#[arg(long)]
		payment_hash: PaymentHash,
		/// The block height after which the HTLC can be refunded
		#[arg(long, value_name = "HEIGHT")]
		expiry: BlockHeight,
	},

	/// Claim an HTLC as its claimer by revealing the preimage
	///
	/// Once the claim reached the Ark server, barkd does not give up on the
	/// HTLC: if this command fails, barkd tries the claim again in the
	/// background.
	#[command()]
	Claim {
		/// The preimage of the payment hash of the HTLC
		#[arg(long)]
		preimage: Preimage,
		/// The hex-encoded HTLC VTXOs of the HTLC, as printed by `htlc create`
		#[arg(required = true, value_name = "VTXO")]
		vtxos: Vec<String>,
	},

	/// Get the preimage of a payment hash, if the wallet knows it
	///
	/// The payer of an HTLC gets the preimage once the claimer claimed the
	/// HTLC.
	#[command()]
	Preimage {
		payment_hash: PaymentHash,
	},

	/// List the HTLC VTXOs in the wallet that are not spent yet
	#[command()]
	List,
}

pub async fn execute_htlc_command(
	htlc_command: HtlcCommand,
	config: &Configuration,
) -> anyhow::Result<()> {
	match htlc_command {
		HtlcCommand::ClaimPubkey => {
			let resp = htlcs_api::claim_pubkey(config).await.rest()?;
			output_json(&resp);
		},
		HtlcCommand::Create { amount, claim_pubkey, payment_hash, expiry } => {
			let req = models::HtlcCreateRequest {
				amount_sat: amount.to_sat(),
				claim_pubkey: claim_pubkey.to_string(),
				payment_hash: payment_hash.to_string(),
				htlc_expiry: expiry.into(),
			};
			let resp = htlcs_api::create(config, req).await.rest()?;
			output_json(&resp);
		},
		HtlcCommand::Claim { preimage, vtxos } => {
			let req = models::HtlcClaimRequest { vtxos, preimage: preimage.to_string() };
			let resp = htlcs_api::claim(config, req).await.rest()?;
			output_json(&resp);
		},
		HtlcCommand::Preimage { payment_hash } => {
			let resp = htlcs_api::get_preimage(config, &payment_hash.to_string()).await.rest()?;
			output_json(&resp);
		},
		HtlcCommand::List => {
			let resp = htlcs_api::list_vtxos(config).await.rest()?;
			output_json(&resp);
		},
	}

	Ok(())
}
