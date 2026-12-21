
use anyhow::Context;
use bitcoin::FeeRate;
use log::warn;

use crate::Wallet;
use crate::exit::{Exit, ExitProgressStatus};
use crate::onchain::{CpfpError, MakeCpfpFees, DEFAULT_INCREMENTAL_RELAY_FEE};
use crate::onchain::checks;

/// Exit transactions should only be RBF'ed if the new requested fee rate
/// is strictly greater than the current package rate.
pub (crate) fn should_rbf(new_fee_rate: FeeRate, old_fee_rate: FeeRate) -> bool {
	new_fee_rate > old_fee_rate
}

impl Exit {
	/// Advance ongoing exits by one step, handling CPFP fee-bumping via the wallet's
	/// internal onchain wallet.
	///
	/// This makes progress on each exit but does not run an exit to completion — exits
	/// span many blocks (broadcasting, confirmations, CSV timelocks, claim spends), so
	/// this must be called repeatedly (e.g. once per block) until all exits reach a
	/// terminal state.
	///
	/// It calls [Exit::progress_exits], creates CPFP transactions for any exits in
	/// [crate::exit::ExitTxStatus::AwaitingCpfpBroadcast], then calls [Exit::progress_exits] again
	/// so those exits advance to [crate::exit::ExitTxStatus::AwaitingConfirmation].
	///
	/// Callers with external or hardware wallets should use [Exit::exits_needing_cpfp]
	/// and [Exit::provide_cpfp_tx] directly instead.
	///
	/// Returns an error if the wallet has no onchain wallet configured.
	pub async fn progress_exits_with_cpfp(
		&self,
		wallet: &Wallet,
		fee_rate_override: Option<FeeRate>,
	) -> anyhow::Result<Option<Vec<ExitProgressStatus>>> {
		let onchain_arc = wallet.inner.onchain.as_ref()
			.context("no onchain wallet configured; cannot progress exits")?;

		self.progress_exits(wallet).await?;

		let fee_rate = match fee_rate_override {
			Some(fr) => fr,
			None => wallet.exit_mgr().default_exit_fee_rate().await,
		};

		for req in self.exits_needing_cpfp().await {
			let fees = match req.rbf_requirement {
				None => MakeCpfpFees::Effective(fee_rate),
				Some(rbf) => {
					// Only RBF if we can improve the fee rate; equal or lower rates are rejected
					// by Bitcoin Core's RBF policy ("new feerate must be strictly greater").
					if !should_rbf(fee_rate, rbf.min_fee_rate) {
						warn!(
							"Skipping exit CPFP RBF: requested fee rate {} is not above current package rate {}",
							fee_rate, rbf.min_fee_rate,
						);
						continue;
					}
					MakeCpfpFees::Rbf {
						min_effective_fee_rate: fee_rate,
						replaced_fee: rbf.current_package_fee,
						replaced_fee_rate: rbf.min_fee_rate,
						incremental_relay_fee: DEFAULT_INCREMENTAL_RELAY_FEE,
						parent_in_mempool: true,
					}
				},
			};
			let child_tx = {
				let mut onchain = onchain_arc.write().await;
				let tx = match onchain.make_signed_p2a_cpfp(&req.exit_tx, fees).await {
					Ok(tx) => tx,
					Err(CpfpError::InsufficientConfirmedFunds { needed, available }) => {
						warn!("Insufficient funds for exit CPFP: needed {} available {}", needed, available);
						continue;
					},
					Err(e) => return Err(e.into()),
				};
				checks::check_spends_fee_anchor(&tx, &req.exit_tx)?;
				onchain.store_signed_p2a_cpfp(&tx).await?;
				tx
			};
			let exit_txid = req.exit_tx.compute_txid();
			let child_txid = child_tx.compute_txid();
			if !self.try_provide_cpfp_tx(wallet, exit_txid, child_tx).await? {
				// The network rejected the CPFP, so free its wallet inputs for the next one.
				onchain_arc.write().await.evict_tx(child_txid).await?;
			}
		}

		self.progress_exits(wallet).await
	}
}
