//! Wallet actions of an HTLC between two users.
//!
//! The payer creates the HTLC with an [send::HtlcSend] and the claimer claims
//! it with an [receive::HtlcReceive]. Both actions stay alive until the HTLC
//! is settled, so the wallet never drops an HTLC that still holds bitcoin.
//!
//! This module holds what the two actions share: the co-signed spend of HTLC
//! VTXOs through their claim or refund clause, and the emergency exit when the
//! server does not co-sign in time.

pub mod receive;
pub mod send;

use std::collections::HashSet;

use anyhow::Context;
use bitcoin::secp256k1::Keypair;
use log::error;

use ark::{Vtxo, VtxoId, VtxoPolicy};
use ark::arkoor::InputSpend;
use ark::arkoor::package::{ArkoorPackageBuilder, ArkoorPackageCosignResponse};
use ark::lightning::Preimage;
use ark::vtxo::Full;
use server_rpc::protos;
use server_rpc::protos::VtxoSpendState;

use crate::Wallet;
use crate::actions::{
	AdvanceError, AdvanceResultExt, IntoAdvanceResult, RetryUnlessRejected, abort,
};

/// The clause through which an action spends its HTLC VTXOs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HtlcSpendPath {
	/// The claim clause, which reveals the preimage.
	Claim { preimage: Preimage },
	/// The refund clause, which opens after the HTLC expiry.
	Refund,
}

impl HtlcSpendPath {
	fn input_spend(&self) -> InputSpend {
		match *self {
			Self::Claim { preimage } => InputSpend::HtlcClaim { preimage },
			Self::Refund => InputSpend::HtlcRefund,
		}
	}

	fn name(&self) -> &'static str {
		match self {
			Self::Claim { .. } => "claim",
			Self::Refund => "refund",
		}
	}
}

/// The keypairs of ours that co-sign the spend of the given HTLC VTXOs
/// through the given path, one for each VTXO.
///
/// Aborts if a VTXO is not an HTLC VTXO, if the path cannot spend it or if the
/// key of the path is not ours: none of that changes when the step runs again.
///
/// A key lookup that fails is retried instead. The step that asks for the
/// keys also runs again after the server co-signed, and an abort at that point
/// would drop the destination key that the HTLC VTXOs are spent to.
pub(crate) async fn cosign_keypairs(
	wallet: &Wallet,
	inputs: &[Vtxo<Full>],
	path: &HtlcSpendPath,
) -> Result<Vec<Keypair>, AdvanceError> {
	let input_spend = path.input_spend();
	let mut keypairs = Vec::with_capacity(inputs.len());
	for vtxo in inputs {
		if vtxo.policy().as_htlc().is_none() {
			abort!("vtxo {} is not an htlc vtxo", vtxo.id());
		}
		let pubkey = input_spend.cosign_pubkey(vtxo.policy())
			.with_context(|| format!("cannot spend htlc vtxo {}", vtxo.id())).abort()?;
		let (_, keypair) = wallet.pubkey_keypair(&pubkey).await
			.with_context(|| format!("failed to look up htlc key {}", pubkey)).retry()?
			.with_context(|| format!("htlc key {} is not ours", pubkey)).abort()?;
		keypairs.push(keypair);
	}
	Ok(keypairs)
}

/// Spend the given HTLC VTXOs through one of their co-signed clauses into a
/// pubkey VTXO of the wallet key with the given index.
///
/// Returns the signed VTXOs. The wallet state does not change.
///
/// The arguments fix everything that determines the transactions, so a call
/// that runs again sends the server the exact request it co-signed before, and
/// the server replays the co-sign.
///
/// Only aborts before the server co-signed. From there on every failure is a
/// retry, because the server considers the HTLC VTXOs spent.
pub(crate) async fn cosign_htlc_spend(
	wallet: &Wallet,
	htlc_vtxo_ids: &[VtxoId],
	path: HtlcSpendPath,
	dest_key_index: u32,
) -> Result<Vec<Vtxo<Full>>, AdvanceError> {
	let (mut srv, _) = wallet.require_server().await.retry()?;

	let inputs = wallet.inner.db.get_full_vtxos(htlc_vtxo_ids).await
		.context("failed to load htlc vtxos").retry()?;
	let keypairs = cosign_keypairs(wallet, &inputs, &path).await?;

	let dest_keypair = wallet.peek_keypair(dest_key_index).await
		.with_context(|| format!(
			"stored htlc destination key index {} not in keystore", dest_key_index,
		)).retry()?;
	let dest_policy = VtxoPolicy::new_pubkey(dest_keypair.public_key());

	// Make sure the input chains are registered so the registration of the
	// outputs finds a signed chain anchor.
	wallet.register_vtxo_transactions_with_server(&inputs).await
		.context("failed to register htlc input vtxo transactions with server")
		.retry_unless_rejected()?;

	let builder = ArkoorPackageBuilder::new_claim_all_with_spend(
		inputs, path.input_spend(), dest_policy,
	).context("failed to construct htlc spend package").abort()?
		.generate_user_nonces(&keypairs).context("invalid nb of keypairs").abort()?;

	let cosign_request = protos::ArkoorPackageCosignRequest::from(builder.cosign_request());
	let response = match path {
		HtlcSpendPath::Claim { preimage } => {
			srv.client.request_htlc_claim_cosign(protos::HtlcClaimCosignRequest {
				parts: cosign_request.parts,
				payment_preimage: preimage.to_vec(),
			}).await
		},
		HtlcSpendPath::Refund => srv.client.request_htlc_refund_cosign(cosign_request).await,
	}.retry_unless_rejected()?.into_inner();

	// The server has co-signed by now, so from here on only retry.
	let cosign_response = ArkoorPackageCosignResponse::try_from(response)
		.context("failed to parse cosign response from server").retry()?;
	let signed_vtxos = builder.user_cosign(&keypairs, cosign_response)
		.context("failed to cosign htlc spend").retry()?
		.build_signed_vtxos();

	// Without the registration the server does not co-sign a spend of the
	// outputs, but the signed transaction chain we hold still allows an
	// emergency exit, so a rejection does not stop the spend.
	match wallet.register_vtxo_transactions_with_server(&signed_vtxos).await
		.retry_unless_rejected()
	{
		Ok(()) => {},
		Err(AdvanceError::Abort(e)) => {
			error!("Server rejected the registration of the htlc {} of {:?}: {:#}",
				path.name(), htlc_vtxo_ids, e,
			);
		},
		Err(e) => return Err(e),
	}

	Ok(signed_vtxos)
}

/// Asks the server which of the given HTLC VTXOs are spent.
///
/// The key of ours for the given path proves that we are a party of the HTLC.
/// A VTXO without an answer from the server counts as not spent.
pub(crate) async fn fetch_spent_htlc_vtxos(
	wallet: &Wallet,
	htlc_vtxo_ids: &[VtxoId],
	path: &HtlcSpendPath,
) -> anyhow::Result<HashSet<VtxoId>> {
	let vtxos = wallet.inner.db.get_full_vtxos(htlc_vtxo_ids).await
		.context("failed to load htlc vtxos")?;
	let keypairs = cosign_keypairs(wallet, &vtxos, path).await.into_anyhow()?;

	let queries = vtxos.iter().zip(&keypairs).map(|(v, k)| (v.id(), k)).collect::<Vec<_>>();
	let (states, _answered) = wallet.fetch_vtxo_spend_states(&queries).await?;
	Ok(states.into_iter()
		.filter(|(_, state)| *state == VtxoSpendState::Spent)
		.map(|(id, _)| id)
		.collect())
}

/// Whether the emergency exit of one of the given HTLC VTXOs must start now
/// to spend it through the given path in time.
///
/// A claim races the payer. After the exit confirms, the claimer can spend
/// once the claim exit delta of the HTLC has passed, and from the HTLC expiry
/// the payer can spend too. A refund races the server, which can sweep the
/// VTXO once it expires.
pub(crate) async fn exit_window_closes(
	wallet: &Wallet,
	htlc_vtxo_ids: &[VtxoId],
	path: &HtlcSpendPath,
) -> anyhow::Result<bool> {
	let tip = match wallet.inner.chain.tip().await {
		Ok(tip) => tip,
		// The step may well have failed because we are offline.
		Err(_) => wallet.inner.chain.last_observed_tip().await
			.context("chain tip is unknown")?,
	};
	let exit_margin = wallet.config().vtxo_exit_margin;

	let vtxos = wallet.inner.db.get_full_vtxos(htlc_vtxo_ids).await
		.context("failed to load htlc vtxos")?;
	for vtxo in &vtxos {
		let policy = vtxo.policy().as_htlc()
			.with_context(|| format!("vtxo {} is not an htlc vtxo", vtxo.id()))?;
		let (exit_blocks, deadline) = match path {
			HtlcSpendPath::Claim { .. } => {
				(policy.claim_exit_delta + exit_margin, policy.htlc_expiry)
			},
			HtlcSpendPath::Refund => (vtxo.exit_delta() + exit_margin, vtxo.expiry_height()),
		};
		if tip + exit_blocks >= deadline {
			return Ok(true);
		}
	}
	Ok(false)
}

/// Registers the given HTLC VTXOs for emergency exit.
///
/// The exit claims a VTXO through the clause of ours: with the stored
/// preimage for the claimer, after the HTLC expiry for the payer.
pub(crate) async fn start_htlc_exit(
	wallet: &Wallet,
	htlc_vtxo_ids: &[VtxoId],
) -> anyhow::Result<Vec<Vtxo<Full>>> {
	let vtxos = wallet.inner.db.get_full_vtxos(htlc_vtxo_ids).await
		.context("failed to load htlc vtxos")?;
	let bare = vtxos.iter().map(|v| v.to_bare()).collect::<Vec<_>>();
	wallet.inner.exit.start_exit_for_vtxos(&bare).await?;
	Ok(vtxos)
}
