use ark::VtxoId;
use ark::lightning::PaymentHash;


#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HtlcClaimCosignRequested {
	pub payment_hash: PaymentHash,
	pub htlc_vtxo_ids: Vec<VtxoId>,
}
impl_slog!(HtlcClaimCosignRequested, TRACE, "requested htlc claim cosign");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HtlcClaimCosigned {
	pub payment_hash: PaymentHash,
	pub htlc_vtxo_ids: Vec<VtxoId>,
	pub new_vtxo_ids: Vec<VtxoId>,
}
impl_slog!(HtlcClaimCosigned, INFO, "cosigned htlc claim");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HtlcRefundCosignRequested {
	pub payment_hash: PaymentHash,
	pub htlc_vtxo_ids: Vec<VtxoId>,
}
impl_slog!(HtlcRefundCosignRequested, TRACE, "requested htlc refund cosign");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HtlcRefundCosigned {
	pub payment_hash: PaymentHash,
	pub htlc_vtxo_ids: Vec<VtxoId>,
	pub new_vtxo_ids: Vec<VtxoId>,
}
impl_slog!(HtlcRefundCosigned, INFO, "cosigned htlc refund");
