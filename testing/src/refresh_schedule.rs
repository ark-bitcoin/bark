//! Checks that a wallet keeps a delegated refresh scheduled for every
//! spendable VTXO.

use std::collections::HashSet;

use ark::VtxoId;
use bark::refresh::FlushReport;
use bark::round::RoundFlowKind;

/// The refresh generation of `wallet`, to pass to [assert_scheduled_since].
pub fn refresh_generation(wallet: &bark::Wallet) -> u64 {
	wallet.refresh_manager().generation()
}

/// Check that `wallet` noted a change to its refresh inputs since it was at
/// `generation`, then [assert_all_scheduled].
pub async fn assert_scheduled_since(wallet: &bark::Wallet, generation: u64) {
	assert_ne!(refresh_generation(wallet), generation,
		"VTXOs became spendable without the refresh schedule noting a change");
	assert_all_scheduled(wallet).await;
}

/// Flush the refresh schedule if a flush is due, then check that every
/// spendable VTXO is an input of a pending delegated participation, or that
/// the latest flush report says why it is not.
pub async fn assert_all_scheduled(wallet: &bark::Wallet) {
	wallet.flush_refresh_schedule_if_due().await.expect("flush the refresh schedule");
	let report = wallet.refresh_manager().reports().borrow().clone()
		.expect("a flush published its report");
	let held = wallet.pending_round_states().await.expect("round states").into_iter()
		.filter(|s| s.state().flow_kind() == RoundFlowKind::DelegatedPending)
		.flat_map(|s| s.state().participation().inputs.iter().map(|v| v.id()).collect::<Vec<_>>())
		.collect::<HashSet<_>>();
	for vtxo in wallet.spendable_vtxos().await.expect("spendable vtxos") {
		assert!(held.contains(&vtxo.id()) || left_out(&report, vtxo.id()),
			"spendable VTXO {} has no scheduled refresh; latest flush: {:?}", vtxo.id(), report,
		);
	}
}

/// Whether the flush `report` names `id` among the VTXOs it left unscheduled.
fn left_out(report: &FlushReport, id: VtxoId) -> bool {
	report.rounds_disabled
		|| report.unrefreshable.contains(&id)
		|| report.excluded.iter().any(|(v, _)| *v == id)
		|| report.deferred.iter().chain(&report.failed).any(|r| r.inputs.contains(&id))
}
