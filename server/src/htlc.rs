//! Cosigning of htlc vtxo spends.
//!
//! An [ark::vtxo::HtlcVtxoPolicy] vtxo is an HTLC between two users with
//! the server as a neutral cosigner. It is spent through the dedicated
//! claim and refund RPCs in this module, never through the generic arkoor
//! cosign path. The server enforces the contract conditions:
//! - the claim clause is only cosigned when shown a valid preimage;
//! - the refund clause is only cosigned after the htlc expiry.
//!
//! There is no expiry condition on the claim: after expiry, execution is
//! first-come-first-served between the claim and refund parties, both
//! with the server and unilaterally (see the policy documentation).

use std::collections::HashMap;

use anyhow::Context;
use bitcoin::Txid;

use ark::VtxoId;
use ark::arkoor::InputSpend;
use ark::arkoor::state::ServerCanCosign;
use ark::arkoor::package::{
	ArkoorPackageCosignRequest, ArkoorPackageCosignResponse, ArkoorPackageBuilder,
};
use ark::lightning::Preimage;
use ark::util::IteratorExt;
use ark::vtxo::HtlcVtxoPolicy;

use crate::arkoor::{check_htlc_outputs, ArkoorCosignRequestValidationParams};
use crate::error::ContextExt;
use crate::Server;

impl Server {
	/// Validate a cosign request spending htlc vtxos through the given
	/// input spend path, including the contract condition of the spent
	/// clause.
	///
	/// Returns the builder the server can then sign from.
	async fn validate_htlc_spend(
		&self,
		request: ArkoorPackageCosignRequest<VtxoId>,
		input_spend: InputSpend,
	) -> anyhow::Result<(ArkoorPackageBuilder<ServerCanCosign>, HtlcVtxoPolicy)> {
		let input_vtxo_ids = request.inputs().cloned().collect::<Vec<VtxoId>>();
		let input_vtxo_states = self.db.read(async |t| {
			t.get_user_vtxos_by_id(&input_vtxo_ids).await
		}).await?;

		let input_policy = input_vtxo_states.iter()
			.all_same(|v| v.vtxo.policy().clone())
			.badarg("all input vtxos must have the same policy")?
			.as_htlc()
			.badarg("input vtxo is not an htlc vtxo")?
			.clone();

		let chain_tip = self.chain_tip().height;

		// Check the contract condition of the spent clause.
		match input_spend {
			InputSpend::HtlcClaim { preimage } => {
				if preimage.compute_payment_hash() != input_policy.payment_hash {
					return badarg!("preimage doesn't match the payment hash of the inputs");
				}
				// No expiry condition: after expiry, cooperative execution
				// is first-come-first-served between claim and refund.
			},
			InputSpend::HtlcRefund => {
				if chain_tip <= input_policy.htlc_expiry {
					return badarg!(
						"htlc has not expired yet (expiry: {}, tip: {})",
						input_policy.htlc_expiry, chain_tip,
					);
				}
			},
			InputSpend::Keyspend => bail!("internal error: not an htlc spend"),
		}

		// The input spend path is implied by the RPC endpoint; setting it
		// here makes the builder verify the preimage against each input's
		// payment hash and the attestations against the acting party's key.
		let request = request.with_input_spend(input_spend);
		let request = request.set_vtxos(input_vtxo_states.iter().map(|v| v.vtxo.clone()))?;

		// Unwinding a contract into a claim-all output is exempt from the
		// depth limit, like the lightning recovery operations. A spend into
		// a new htlc is not: its output is exempt again, so a chain of such
		// spends would grow without a limit.
		let creates_htlc = request.requests.iter()
			.flat_map(|r| r.all_outputs())
			.any(|o| o.policy.as_htlc().is_some());
		let validation = ArkoorCosignRequestValidationParams {
			max_outputs_per_input: 1, // should claim all
			max_input_exit_depth: creates_htlc.then_some(self.config.max_vtxo_exit_depth),
			chain_tip: chain_tip,
			min_htlc_claim_exit_delta: self.config.vtxo_exit_delta,
		};
		let builder = self.build_limited_cosign_request(&validation, request)
			.badarg("invalid cosign request")?;

		// Check spendability with the spending txids from the builder;
		// a vtxo already spent by the same txid is an idempotent retry.
		let spend_map = builder.spend_info().collect::<HashMap<VtxoId, Txid>>();
		let mut replay = true;
		for v in &input_vtxo_states {
			let spending_txid = spend_map.get(&v.vtxo_id)
				.context("missing spend info for input vtxo")?;
			v.check_htlc_spendable_for_oor(chain_tip, *spending_txid)?;
			replay &= v.is_oor_spent_by(*spending_txid);
		}

		// As for a generic arkoor, we cosign a repeated request again even
		// when an htlc output has expired since.
		if !replay {
			check_htlc_outputs(&validation, &builder).badarg("invalid cosign request")?;
		}

		Ok((builder, input_policy))
	}

	/// Cosign the spend of htlc vtxos through their cosigned claim clause,
	/// revealing the preimage.
	pub async fn cosign_htlc_claim(
		&self,
		request: ArkoorPackageCosignRequest<VtxoId>,
		payment_preimage: Preimage,
	) -> anyhow::Result<ArkoorPackageCosignResponse> {
		let payment_hash = payment_preimage.compute_payment_hash();
		let htlc_vtxo_ids = request.inputs().cloned().collect::<Vec<_>>();
		slog!(HtlcClaimCosignRequested, payment_hash,
			htlc_vtxo_ids: htlc_vtxo_ids.clone(),
		);

		let input_spend = InputSpend::HtlcClaim { preimage: payment_preimage };
		let (builder, _policy) = self.validate_htlc_spend(request, input_spend).await?;

		// Record the preimage before cosigning. The settler is the single
		// source of truth for preimages: the watchman signer/policy will
		// find it if related vtxos end up on-chain and a hold invoice with
		// a matching payment hash gets settled. The latter is what lets a
		// third party bridge an Ark htlc to a Lightning payment.
		self.htlc_settler.settle(payment_preimage).await
			.context("could not record htlc settlement")?;

		let (builder, _) = self.cosign_oor_with_builder(builder).await?;

		slog!(HtlcClaimCosigned, payment_hash, htlc_vtxo_ids,
			new_vtxo_ids: builder.build_unsigned_vtxos().map(|v| v.id()).collect(),
		);
		Ok(builder.cosign_response())
	}

	/// Cosign the spend of htlc vtxos through their cosigned refund clause,
	/// only granted after the htlc expiry.
	pub async fn cosign_htlc_refund(
		&self,
		request: ArkoorPackageCosignRequest<VtxoId>,
	) -> anyhow::Result<ArkoorPackageCosignResponse> {
		let htlc_vtxo_ids = request.inputs().cloned().collect::<Vec<_>>();

		let (builder, policy) = self.validate_htlc_spend(request, InputSpend::HtlcRefund).await?;
		slog!(HtlcRefundCosignRequested, payment_hash: policy.payment_hash,
			htlc_vtxo_ids: htlc_vtxo_ids.clone(),
		);

		let (builder, _) = self.cosign_oor_with_builder(builder).await?;

		slog!(HtlcRefundCosigned, payment_hash: policy.payment_hash, htlc_vtxo_ids,
			new_vtxo_ids: builder.build_unsigned_vtxos().map(|v| v.id()).collect(),
		);
		Ok(builder.cosign_response())
	}
}
