use std::collections::HashMap;

use anyhow::Context;
use bitcoin::Txid;

use ark::{Vtxo, VtxoId, VtxoPolicy, ServerVtxo};
use ark::vtxo::Full;
use ark::arkoor::{ArkoorConstructionError, ArkoorSigningError};
use ark::arkoor::state::{ServerCanCosign, ServerSigned};
use ark::arkoor::package::{
	ArkoorPackageCosignRequest, ArkoorPackageCosignResponse, ArkoorPackageBuilder,
};
use bitcoin_ext::{BlockDelta, BlockHeight};

use crate::database::htlc_vtxo::{self, HtlcResolution};
use crate::database::tree::VtxoTreeUpdate;
use crate::error::ContextExt;
use crate::{check_max_amount, Server};

pub(crate) struct ArkoorCosignRequestValidationParams {
	/// maximum number of outputs from a single input
	pub max_outputs_per_input: usize,
	/// maximum allowed exit depth (genesis items) of each input VTXO;
	/// requests where any input exceeds this are rejected to prevent
	/// unbounded genesis chain growth.
	///
	/// `None` disables the check and is reserved for recovery operations
	/// (lightning receive claims and payment revocations): they unwind an
	/// existing contract into a single claim-all output, so they can't
	/// grow a chain, while refusing them would leave the vtxo with no
	/// spend path other than a unilateral exit.
	pub max_input_exit_depth: Option<u16>,
	/// the current chain tip, used to bound the expiry of htlc outputs
	pub chain_tip: BlockHeight,
	/// the least claim exit delta an htlc output can have: the time the
	/// server has to answer an exit of an htlc that was already spent
	pub min_htlc_claim_exit_delta: BlockDelta,
}

/// Check one input of a cosign request against the configured limits.
fn check_input_limits(
	params: &ArkoorCosignRequestValidationParams,
	idx: usize,
	input: &Vtxo<Full>,
	nb_outputs: usize,
) -> anyhow::Result<()> {
	if let Some(max_exit_depth) = params.max_input_exit_depth {
		let depth = input.exit_depth();
		if depth >= max_exit_depth {
			bail!(
				"input VTXO {} (#{}) exit depth {} meets or exceeds the maximum of {}; \
				 refresh the VTXO in a round before making further OOR payments",
				input.id(), idx, depth, max_exit_depth,
			);
		}
	}

	if nb_outputs > params.max_outputs_per_input {
		bail!("too many outputs for input {} (#{}) ({} > {})",
			input.id(), idx, nb_outputs, params.max_outputs_per_input,
		);
	}
	Ok(())
}

/// Check the htlc outputs of a cosign request.
///
/// An htlc output minted must have a sane expiry: past the current chain
/// tip (otherwise it is refundable on arrival) and inside the ark expiry
/// of every input, so that the contract cannot outlive the vtxo that funds
/// it.
///
/// Its claim exit delta must leave the server the time to answer an exit of
/// an htlc that was already spent.
///
/// The first condition changes with the chain tip, so this check only
/// applies to requests that the server did not cosign before.
pub(crate) fn check_htlc_outputs(
	params: &ArkoorCosignRequestValidationParams,
	builder: &ArkoorPackageBuilder<ServerCanCosign>,
) -> anyhow::Result<()> {
	// we lazily calculate min input expiry, which is our max
	let mut min_input_expiry = None;

	for (idx, b) in builder.builders.iter().enumerate() {
		for dest in b.all_outputs() {
			if let VtxoPolicy::Htlc(p) = &dest.policy {
				let max_expiry = *min_input_expiry.get_or_insert_with(|| {
					builder.builders.iter().map(|b| b.input().expiry_height()).min()
						.expect("request not empty")
				});

				if p.htlc_expiry <= params.chain_tip {
					bail!(
						"htlc output expiry {} is not past the chain tip {} for input {} (#{})",
						p.htlc_expiry, params.chain_tip, b.input().id(), idx,
					);
				}
				if p.htlc_expiry > max_expiry {
					bail!(
						"htlc output expiry {} exceeds the ark expiry {} of the inputs \
						for input {} (#{})",
						p.htlc_expiry, max_expiry, b.input().id(), idx,
					);
				}
				if p.claim_exit_delta < params.min_htlc_claim_exit_delta {
					bail!(
						"htlc output claim exit delta {} is below the minimum of {} \
						for input {} (#{})",
						p.claim_exit_delta, params.min_htlc_claim_exit_delta,
						b.input().id(), idx,
					);
				}
			}
		}
	}
	Ok(())
}

impl Server {
	/// Validate the cosign request for the given validation params
	///
	/// Returns the arkoor builder that the server can then sign from.
	pub(crate) fn validate_cosign_request(
		&self,
		params: ArkoorCosignRequestValidationParams,
		cosign_req: ArkoorPackageCosignRequest<Vtxo<Full>>,
	) -> anyhow::Result<ArkoorPackageBuilder<ServerCanCosign>> {
		let ret = self.build_limited_cosign_request(&params, cosign_req)?;
		check_htlc_outputs(&params, &ret)?;
		Ok(ret)
	}

	/// Create the arkoor builder for the cosign request after checking its
	/// inputs against the configured limits.
	///
	/// Does not check the htlc outputs, see [check_htlc_outputs].
	pub(crate) fn build_limited_cosign_request(
		&self,
		params: &ArkoorCosignRequestValidationParams,
		cosign_req: ArkoorPackageCosignRequest<Vtxo<Full>>,
	) -> anyhow::Result<ArkoorPackageBuilder<ServerCanCosign>> {
		// Before the builder, which builds a tx for every output.
		for (idx, req) in cosign_req.requests.iter().enumerate() {
			check_input_limits(params, idx, &req.input, req.all_outputs().count())?;
		}
		self.build_cosign_request(cosign_req)
	}

	/// Create the arkoor builder for the cosign request, without applying
	/// the limits of [Server::check_cosign_request_limits].
	pub(crate) fn build_cosign_request(
		&self,
		cosign_req: ArkoorPackageCosignRequest<Vtxo<Full>>,
	) -> anyhow::Result<ArkoorPackageBuilder<ServerCanCosign>> {
		// this we can check before creating the builder

		if cosign_req.requests.is_empty() {
			bail!("empty request");
		}

		// then we create the builder
		match ArkoorPackageBuilder::from_cosign_request(cosign_req) {
			Ok(ret) => Ok(ret),
			Err((idx, e)) => {
				// A wallet from before the current dust isolation rules puts
				// dust outputs on the checkpoint tx.
				let is_dust = matches!(e, ArkoorSigningError::ArkoorConstructionError(
					ArkoorConstructionError::Dust,
				));
				if is_dust {
					badarg!(
						"invalid cosign request at index #{idx}: {e}, \
						upgrade your wallet and retry",
					)
				} else {
					badarg!("invalid cosign request at index #{idx}: {e}")
				}
			}
		}
	}

	/// Check the builder of a cosign request against the configured limits.
	///
	/// These limits can change between restarts, so they only apply to
	/// requests that the server did not cosign before.
	pub(crate) fn check_cosign_request_limits(
		&self,
		params: &ArkoorCosignRequestValidationParams,
		builder: &ArkoorPackageBuilder<ServerCanCosign>,
	) -> anyhow::Result<()> {
		for (idx, b) in builder.builders.iter().enumerate() {
			check_input_limits(params, idx, b.input(), b.all_outputs().count())?;
		}
		check_htlc_outputs(params, builder)
	}

	/// Returns the signed builder along with the number of VTXO rows actually
	/// inserted by the tree update. Callers gate retry-sensitive metrics on
	/// this count: `> 0` means the inputs/outputs were freshly persisted,
	/// `0` means the update collapsed onto an existing row (idempotent retry).
	pub async fn cosign_oor_with_builder(
		&self,
		builder: ArkoorPackageBuilder<ServerCanCosign>,
	) -> anyhow::Result<(ArkoorPackageBuilder<ServerSigned>, u64)> {
		// Another request of the same client can hold an input briefly, so
		// tag the refusal for the client to retry.
		let vtxo_guard = match self.vtxos_in_flux.try_lock(builder.input_ids()) {
			Ok(guard) => guard,
			Err(e) => {
				slog!(ArkoorInputAlreadyInFlux, vtxo: e.id);
				return badarg!("some VTXO is already locked by another process: {}", e.id)
					.in_flight_inputs([e.id]);
			},
		};

		// The only cosign path that spends htlc-recv vtxos is the lightning
		// receive claim, so cosigning their spend resolves them as fulfilled.
		let claimed_htlc_recvs = builder.builders.iter()
			.filter_map(|b| match b.input().policy() {
				VtxoPolicy::ServerHtlcRecv(..) | VtxoPolicy::ServerHtlcRecv_v0(..) =>
					Some(b.input().id()),
				_ => None,
			})
			.collect::<Vec<_>>();

		// Output user vtxos go in as `unregistered`. They become spendable
		// once the sender uploads the signed transaction chain via
		// register_vtxo_transactions; until then `check_spendable` rejects
		// them. This replaces the standalone chain-registration guard.
		let update = VtxoTreeUpdate::new()
			.upsert_unsigned_tx(builder.virtual_transactions())
			.insert_oor_spent_vtxos(builder.build_unsigned_internal_vtxos())
			.insert_unregistered_vtxos(builder.build_unsigned_vtxos().map(ServerVtxo::from))
			.mark_vtxos_oor_spent(builder.input_spend_info());
		let inserted = self.db.write(async |t| {
			let inserted = t.execute_vtxo_tree_update(update).await?;
			htlc_vtxo::set_htlc_vtxo_resolutions(
				&t, &claimed_htlc_recvs, HtlcResolution::Fulfilled,
			).await?;
			Ok(inserted)
		}).await?;
		drop(vtxo_guard);

		// Only now it's safe to sign
		let builder = builder.server_cosign(self.server_key.leak_ref())
			.context("failed to sign arkoor")?;
		Ok((builder, inserted))
	}

	pub async fn cosign_oor(
		&self,
		request: ArkoorPackageCosignRequest<VtxoId>,
	) -> anyhow::Result<ArkoorPackageCosignResponse> {
		let input_vtxo_ids = request.inputs().cloned().collect::<Vec<VtxoId>>();
		let input_vtxo_states = self.db.read(async |t| t.get_user_vtxos_by_id(&input_vtxo_ids).await).await?;

		// Keep this even though check_spendable refuses htlc vtxos too: the
		// idempotent-replay branch below skips it, this check always runs.
		for v in &input_vtxo_states {
			match v.vtxo.policy() {
				VtxoPolicy::Pubkey( ..) => {},
				VtxoPolicy::ServerHtlcSend(..) | VtxoPolicy::ServerHtlcSend_v0(..) => {
					return badarg!("server htlc send vtxo not supported");
				},
				VtxoPolicy::ServerHtlcRecv( ..) | VtxoPolicy::ServerHtlcRecv_v0(..) => {
					return badarg!("server htlc recv vtxo not supported");
				},
				// htlc vtxos are spent through the dedicated claim/refund RPCs
				VtxoPolicy::Htlc( ..) => {
					return badarg!("htlc vtxo not supported");
				},
			}
		}

		let total_input_amount = input_vtxo_states.iter().map(|v| v.vtxo.amount()).sum();
		let request = request.set_vtxos(input_vtxo_states.iter().map(|v| v.vtxo.clone()))?;

		check_max_amount("arkoor send", total_input_amount, self.config.max_arkoor_amount)?;

		let chain_tip = self.chain_tip().height;
		let validation = ArkoorCosignRequestValidationParams {
			max_outputs_per_input: self.config.max_arkoor_fanout,
			max_input_exit_depth: Some(self.config.max_vtxo_exit_depth),
			chain_tip: chain_tip,
			min_htlc_claim_exit_delta: self.config.vtxo_exit_delta,
		};
		let builder = self.build_limited_cosign_request(&validation, request)
			.badarg("invalid cosign request")?;

		// Check spendability now that we have the spending txids from the
		// builder. We use check_spendable_for_oor which allows a vtxo that
		// is already OOR-spent by the same tx (idempotent retry).
		let spend_map: HashMap<VtxoId, Txid> = builder.spend_info().collect();
		let mut replay = true;
		for v in &input_vtxo_states {
			let spending_txid = spend_map.get(&v.vtxo_id)
				.context("missing spend info for input vtxo")?;
			let replayed = v.is_oor_spent_by(*spending_txid);

			// An expired vtxo can only leave the Ark through a round or an
			// offboard. Passing it on as an arkoor would hand the receiver
			// a coin it cannot exit while the server can already sweep it.
			// A spend that we cosigned before the expiry is not new.
			let expired = v.vtxo.expiry_height() <= chain_tip;
			if expired && !replayed && !self.config.allow_expired_arkoor {
				return badarg!("vtxo {} expired at height {} (tip = {})",
					v.vtxo_id, v.vtxo.expiry_height(), chain_tip,
				);
			}
			v.check_spendable_for_oor(chain_tip, *spending_txid)?;
			replay &= replayed;
		}

		// A client that lost our response sends the same request again. We
		// marked its inputs as spent the first time, so we have to cosign
		// again even when an input or an htlc output has expired since.
		// Refusing would leave the client with inputs that it can't spend
		// and no outputs.
		if !replay {
			check_htlc_outputs(&validation, &builder).badarg("invalid cosign request")?;
		}

		let (builder, inserted) = self.cosign_oor_with_builder(builder).await?;

		slog!(ArkoorCosign, input_ids: input_vtxo_ids,
			output_ids: builder.build_unsigned_vtxos().into_iter().map(|v| v.id()).collect(),
			amount: total_input_amount,
		);

		// inserted == 0 means the tree update collapsed onto rows that already
		// exist — i.e. an idempotent retry of an already-cosigned arkoor.
		// Counting again would double-count the payment metric.
		if inserted > 0 {
			let volume_sats = input_vtxo_states.iter()
				.map(|v| v.vtxo.amount().to_sat())
				.sum::<u64>();
			crate::telemetry::add_arkoor_payment(volume_sats);
		}

		Ok(builder.cosign_response())
	}
}

