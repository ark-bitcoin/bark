
use ark::vtxo::VtxoPolicyKind;
use bitcoin::address::NetworkUnchecked;
use bitcoin::{Amount, FeeRate, Txid};
use bitcoin::hashes::sha256;

use ark::VtxoId;
use bitcoin_ext::BlockHeight;


#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DuplicateSecretHash {
	pub hash: sha256::Hash,
}
impl_slog!(DuplicateSecretHash, ERROR, "preimage-hash pair duplicate");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProgressMissingSignature {
	pub vtxo_id: VtxoId,
	pub txid: Txid,
}
impl_slog!(ProgressMissingSignature, WARN, "progress transaction exists but signature is missing");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClaimDeadlineExceeded {
	pub vtxo_id: VtxoId,
	pub deadline: BlockHeight,
	pub current_height: BlockHeight,
}
impl_slog!(ClaimDeadlineExceeded, WARN, "claim deadline exceeded");

/// A VTXO we must claim is still unspent close to the deadline after which
/// the counterparty can spend it too.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClaimDeadlineApproaching {
	pub vtxo_id: VtxoId,
	pub deadline: BlockHeight,
	pub current_height: BlockHeight,
}
impl_slog!(ClaimDeadlineApproaching, ERROR, "claim still unconfirmed close to its deadline");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProgressDeadlineExceeded {
	pub vtxo_id: VtxoId,
	pub deadline: BlockHeight,
	pub current_height: BlockHeight,
}
impl_slog!(ProgressDeadlineExceeded, WARN, "progress deadline exceeded");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProgressIgnoredDust {
	pub vtxo_id: VtxoId,
	pub txid: Txid,
}
impl_slog!(ProgressIgnoredDust, TRACE, "ignoring progress tx: it has a sub-dust output so it can never be relayed, and its input is too small to matter; falling back to sweep or claim");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatchmanAddedVtxo {
	pub id: VtxoId,
}
impl_slog!(WatchmanAddedVtxo, TRACE, "added VTXO to frontier");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HtlcVtxoResolvedOnChain {
	pub vtxo_id: VtxoId,
	pub height: BlockHeight,
	pub resolution: String,
}
impl_slog!(HtlcVtxoResolvedOnChain, INFO, "htlc vtxo resolved on chain");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatchmanAddedFundingTx {
	pub txid: Txid,
	pub nb_vtxos: usize,
}
impl_slog!(WatchmanAddedFundingTx, INFO, "Added funding tx to frontier");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClaimChunkBroadcastFailure {
	pub error: String,
	pub vtxos: Vec<VtxoId>,
}
impl_slog!(ClaimChunkBroadcastFailure, WARN, "Failed to broadcast claim chunk");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClaimBroadcastFailure {
	pub error: String,
	pub vtxo_id: VtxoId,
}
impl_slog!(ClaimBroadcastFailure, WARN, "Failed to broadcast claim");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreparingVtxoClaim {
	pub vtxo_id: VtxoId,
	pub policy: VtxoPolicyKind,
	#[serde(with = "bitcoin::amount::serde::as_sat")]
	pub value: Amount,
}
impl_slog!(PreparingVtxoClaim, DEBUG, "Broadcast claim transaction");


#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClaimBroadcast {
	pub txid: Txid,
	pub vtxo_ids: Vec<VtxoId>,
	#[serde(with = "crate::serde_utils::fee_rate")]
	pub fee_rate: FeeRate,
	#[serde(with = "bitcoin::amount::serde::as_sat")]
	pub total_input_value: Amount,
	#[serde(with = "bitcoin::amount::serde::as_sat")]
	pub total_output_value: Amount,
	#[serde(with = "bitcoin::amount::serde::as_sat")]
	pub fee: Amount,
}
impl_slog!(ClaimBroadcast, INFO, "Broadcast claim transaction");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NoMoreConfirmedFunds {
	pub wallet: String,
	#[serde(with = "bitcoin::amount::serde::as_sat")]
	pub balance: Amount,
	pub address: bitcoin::Address<NetworkUnchecked>,
}
impl_slog!(NoMoreConfirmedFunds, WARN, "No more confirmed funds in wallet");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProgressCpfpFailure {
	pub vtxo_id: VtxoId,
	pub txid: Txid,
	pub error: String,
}
impl_slog!(ProgressCpfpFailure, WARN, "Failed to create CPFP for a progress tx");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BroadcastingDependentTx {
	pub child_txid: Txid,
	pub parent_txid: Txid,
}
impl_slog!(BroadcastingDependentTx, DEBUG, "Broadcasting a dependent tx for a progress tx");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProgressBroadcast {
	pub txid: Txid,
	pub cpfp_txid: Txid,
	pub vtxo_id: VtxoId,
}
impl_slog!(ProgressBroadcast, INFO, "Broadcast progress transaction with CPFP");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FrontierRepairedConfirmation {
	pub vtxo_id: VtxoId,
	pub height: BlockHeight,
}
impl_slog!(FrontierRepairedConfirmation, INFO, "Repaired missed confirmation of a frontier VTXO");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FrontierClearedConfirmation {
	pub vtxo_id: VtxoId,
	/// The stale height that was stored.
	pub height: BlockHeight,
}
impl_slog!(FrontierClearedConfirmation, WARN, "Cleared stale confirmation of a frontier VTXO whose tx is no longer confirmed");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FrontierClearedSpend {
	pub vtxo_id: VtxoId,
	pub spending_txid: Txid,
	/// The stale height that was stored.
	pub height: BlockHeight,
}
impl_slog!(FrontierClearedSpend, WARN, "Cleared stale on-chain spend of a VTXO whose spending tx is no longer confirmed");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FrontierRepairedSpend {
	pub vtxo_id: VtxoId,
	pub spending_txid: Txid,
	pub height: BlockHeight,
}
impl_slog!(FrontierRepairedSpend, INFO, "Repaired missed on-chain spend of a frontier VTXO");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FrontierRepairedVtxo {
	pub vtxo_id: VtxoId,
	pub height: BlockHeight,
}
impl_slog!(FrontierRepairedVtxo, INFO, "Repaired missing frontier VTXO");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OnchainExitDetected {
	pub vtxo_id: VtxoId,
	pub amount: Amount,
}
impl_slog!(OnchainExitDetected, INFO, "A unilateral exit put a user VTXO on-chain");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnilateralExitClaimed {
	pub vtxo_id: VtxoId,
	pub policy: VtxoPolicyKind,
	pub amount: Amount,
}
impl_slog!(UnilateralExitClaimed, INFO, "A user claimed an on-chain VTXO");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GenesisTxConfirmed {
	pub txid: Txid,
	pub height: BlockHeight,
	/// The VTXOs this tx put on-chain.
	pub vtxo_ids: Vec<VtxoId>,
}
impl_slog!(GenesisTxConfirmed, INFO, "A genesis tx confirmed and put VTXOs on-chain");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FrontierUnresolvedSpend {
	pub vtxo_id: VtxoId,
}
impl_slog!(FrontierUnresolvedSpend, WARN, "Frontier VTXO is spent on-chain but no spending tx was found");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FrontierReindexComplete {
	pub entries_checked: usize,
	pub confirmations_repaired: usize,
	pub confirmations_cleared: usize,
	pub spends_cleared: usize,
	pub spends_repaired: usize,
	pub vtxos_added: usize,
	pub funding_txs_added: usize,
	pub funding_vtxos_added: usize,
	pub unresolved_spends: usize,
	pub blocks_scanned: usize,
}
impl_slog!(FrontierReindexComplete, INFO, "Finished reindexing the frontier");
