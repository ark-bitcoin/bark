use std::collections::BTreeSet;

use anyhow::Context;
use bitcoin::{Amount, OutPoint, Transaction};
use bitcoin::secp256k1::PublicKey;
use server_rpc::MAX_NB_BOARD_FUNDING_INPUTS;
use tracing::{info, trace};

use ark::{ProtocolEncoding, Vtxo, VtxoId};
use ark::vtxo::Full;
use ark::board::legacy::BoardBuilder;
use ark::fees::validate_and_subtract_fee;
use ark::musig::PublicNonce;
use bitcoin_ext::{BlockHeight, P2TR_DUST};
use bitcoin_ext::rpc::BitcoinAsyncRpcExt;

use crate::{check_max_amount, telemetry};
use crate::bitcoind as bcd;
use crate::database::board_legacy;
use crate::database::tree::VtxoTreeUpdate;
use crate::error::ContextExt;

impl crate::Server {
	#[tracing::instrument(skip(self))]
	pub async fn cosign_board_legacy(
		&self,
		amount: Amount,
		user_pubkey: PublicKey,
		expiry_height: BlockHeight,
		utxo: OutPoint,
		funding_tx: &Transaction,
		user_pub_nonce: PublicNonce,
	) -> anyhow::Result<ark::board::legacy::BoardCosignResponse> {
		check_max_amount("board", amount, self.config.legacy_max_board_amount())?;

		let min_amount = self.config.min_board_amount.max(P2TR_DUST);

		if amount < min_amount {
			return badarg!("board amount must be at least {}", min_amount);
		}

		if let Some(max) = self.config.max_vtxo_amount {
			if amount > max {
				return badarg!("board amount exceeds maximum vtxo amount of {max}");
			}
		}

		// Validate board fees
		let fee = self.config.fees.board.calculate(amount)
			.context("fee overflowed")?;
		validate_and_subtract_fee(amount, fee)
			.badarg("Board amount cannot support required fee")?;

		//TODO(stevenroose) make this more robust
		let tip = self.chain_tip();
		if expiry_height < tip.height {
			return badarg!("VTXO already expired: {} (tip = {})", expiry_height, tip.height);
		}
		const LIFETIME_BUFFER: u16 = 3;
		// NB compare in u32: a `requested_lifetime as u16` cast truncates, letting a
		// client request a lifetime of `n * 65536 + small` that wraps under the cap
		// and gets a VTXO whose expiry the server can't cheaply sweep.
		let requested_lifetime = expiry_height.checked_blocks_since(tip.height)
			.expect("expiry checked against tip above");
		let max_lifetime = self.config.vtxo_lifetime.to_u32() + LIFETIME_BUFFER as u32;
		if requested_lifetime > max_lifetime {
			return badarg!("requested VTXO lifetime {} is too high (server VTXO lifetime is {})",
				requested_lifetime, self.config.vtxo_lifetime,
			);
		}

		if funding_tx.input.len() > MAX_NB_BOARD_FUNDING_INPUTS {
			return badarg!("invalid funding tx: too many inputs (max is {})",
				MAX_NB_BOARD_FUNDING_INPUTS,
			);
		}

		// validate utxo against funding tx
		if utxo.vout as usize >= funding_tx.output.len() {
			return badarg!("board outpoint does not match funding tx (vout)");
		}
		if utxo.txid != funding_tx.compute_txid() {
			return badarg!("board outpoint does not match funding tx (txid)");
		}
		// The exit tx we cosign commits to `amount` as the funding output's
		// value, so a funding output paying anything else yields a board
		// that can neither be registered nor unilaterally exited.
		let funding_value = funding_tx.output[utxo.vout as usize].value;
		if funding_value != amount {
			return badarg!("board amount {} does not match funding tx output value {}",
				amount, funding_value,
			);
		}

		// validate funding tx is real
		// check that any of the inputs is a vtxo
		self.db.read(async |tx| {
			// check the funding tx itself first, obviously can't exist
			if tx.get_virtual_transaction_by_txid(utxo.txid).await?.is_some() {
				return badarg!("invalid funding tx: known as virtual tx: {}", utxo.txid);
			}
			let input_ids = funding_tx.input.iter()
				.map(|i| VtxoId::from(i.previous_output))
				.collect::<Vec<_>>();
			if let Some(vtxo_id) = tx.get_existing_vtxos_by_id(&input_ids).await?.into_keys().next() {
				return badarg!("invalid funding tx: input is a VTXO: {}", vtxo_id);
			}
			Ok(())
		}).await?;
		// check that all the inputs are known, looking up each tx once
		let input_txids = funding_tx.input.iter()
			.map(|i| i.previous_output.txid)
			.collect::<BTreeSet<_>>();
		for txid in input_txids {
			if !bcd::tx_is_known(&self.bitcoind, txid).await? {
				return badarg!("invalid funding tx: unknown input tx {}", txid);
			}
		}

		if let Some(ref list) = self.bitcoin_address_blocklist {
			let res = list.check_tx(funding_tx).await;
			if !res.is_ok() {
				if let Some(addr) = res.violating_address() {
					let amount = funding_tx.output[utxo.vout as usize].value;
					slog!(BoardAttemptBlockedAddress, vtxo: None, amount: amount,
						address: addr.as_unchecked().clone(),
					);
				}
				res.into_user_result().context("address blocklist check failed")?;
			}
		}

		let builder = BoardBuilder::new_for_cosign(
			user_pubkey,
			expiry_height,
			self.server_pubkey,
			self.config.vtxo_exit_delta,
			amount,
			fee,
			utxo,
			user_pub_nonce,
		).badarg("invalid board user pubkey")?;

		// Only an output paying the board script binds, or any public output
		// would bind a new row per user key.
		let spk = builder.funding_script_pubkey();
		if funding_tx.output[utxo.vout as usize].script_pubkey != spk {
			return badarg!("board outpoint does not pay the board script");
		}

		// Fees and the exit delta can change, so bind the output to one exit
		// before signing, or two signed exits could spend it.
		let exit_txid = builder.exit_txid();
		let bound = self.db.write(async |t| board_legacy::bind_board_exit(t, utxo, &spk, exit_txid).await).await?;
		if bound != exit_txid {
			return badarg!("board utxo {} is already cosigned for another exit tx", utxo);
		}

		info!("Cosigning board request for utxo {}", utxo);
		let resp = builder.server_cosign(self.server_key.leak_ref());

		slog!(CosignedBoard, utxo, amount, fee);

		Ok(resp)
	}

	/// Registers a board in the database.
	///
	/// This function will verify that
	/// - The funding transaction has sufficient confirmations
	/// - The VTXO is fully valid
	/// - The VTXO is actually a board (not another VTXO type)
	#[tracing::instrument(skip(self, vtxo))]
	pub async fn register_board_legacy(&self, vtxo: Vtxo<Full>) -> anyhow::Result<()> {
		check_max_amount("board", vtxo.amount(), self.config.legacy_max_board_amount())?;

		// A retry of a registered board needs no bitcoind lookups.
		if self.is_registered_board(&vtxo).await? {
			return Ok(());
		}

		let funding_txid = vtxo.chain_anchor().txid;
		let funding_vout = vtxo.chain_anchor().vout;
		let tx_info = bcd::custom_get_raw_transaction_info(&self.bitcoind, funding_txid, None).await
			.with_context(|| format!("failed to fetch funding tx {funding_txid}"))?
			.with_context(|| format!("funding tx not found: {funding_txid}"))?;

		let confirmed_hash = tx_info.blockhash
			.context("board funding tx still unconfirmed")?;
		let confirmed_header: bitcoin_ext::rpc::json::GetBlockHeaderResult =
			self.bitcoind.call_raw(
				"getblockheader", &[bcd::json_arg(confirmed_hash)?, true.into()],
			).await?;
		let confirmed_height = BlockHeight::new(confirmed_header.height as u32);

		let confirmations = tx_info.confirmations.unwrap_or(0) as usize;
		if confirmations < self.config.board_trust_confirmations {
			slog!(UnconfirmedBoardRegisterAttempt, vtxo: vtxo.id(), confirmations);
			bail!(
				"funding tx has {confirmations} confirmations, requires {}: {}",
				self.config.board_trust_confirmations, vtxo.id(),
			);
		}

		let funding_tx = bitcoin::consensus::deserialize::<Transaction>(&tx_info.hex)
			.context("failed to deserialize funding transaction")?;

		// bitcoind rpc documents that if a mempool tx spends a utxo in the utxoset,
		// if will not appear in gettxout when include_mempool is set to true
		let is_spent = self.bitcoind
			.try_get_tx_out(OutPoint::new(funding_txid, funding_vout), true).await
			.context("failed to check board utxo spend status")?
			.is_none();
		if is_spent {
			return badarg!("VTXO funding output is already spent, user exit in progress");
		}

		trace!("Funding tx {funding_txid} is sufficiently confirmed, registering board");

		// Validate the VTXO against its on-chain transaction
		vtxo.validate(&funding_tx).badarg("invalid vtxo")?;

		// Verify this is actually a board VTXO (not another type)
		let builder = BoardBuilder::new_from_vtxo(&vtxo, &funding_tx, self.server_pubkey)
			.badarg("vtxo is not a board")?;

		// Only after the cheap checks: it looks up every input.
		if let Some(ref list) = self.bitcoin_address_blocklist {
			let res = list.check_tx(&funding_tx).await;
			if !res.is_ok() {
				if let Some(addr) = res.violating_address() {
					slog!(BoardAttemptBlockedAddress, vtxo: Some(vtxo.id()), amount: vtxo.amount(),
						address: addr.as_unchecked().clone(),
					);
				}
				res.into_user_result().context("address blocklist check failed")?;
			}
		}

		// insert_spendable_vtxos uses ON CONFLICT DO NOTHING, so an idempotent
		// retry inserts zero rows. We gate the board metric on the actual
		// inserted-row count returned by execute_vtxo_tree_update, which makes
		// the fresh-vs-retry decision atomic with the write rather than
		// depending on a separate racy pre-read.
		let update = VtxoTreeUpdate::new()
			.upsert_funding_tx(&funding_tx)
			.upsert_unsigned_tx([builder.exit_txid()])
			.insert_spendable_vtxos(builder.build_server_vtxos())
			.mark_vtxos_oor_spent(builder.spend_info());
		let spk = builder.funding_script_pubkey();
		let exit_txid = builder.exit_txid();
		let inserted = self.db.write(async |t| {
			// also binds boards cosigned before outputs were bound on cosign
			let bound = board_legacy::bind_board_exit(t, vtxo.chain_anchor(), &spk, exit_txid).await?;
			if bound != exit_txid {
				return badarg!("board utxo {} is already registered with another exit tx",
					vtxo.chain_anchor(),
				);
			}
			let inserted = t.execute_vtxo_tree_update(update).await?;
			t.add_funding_vtxos_to_frontier(funding_txid, Some(confirmed_height)).await
				.context("failed to add board vtxos to frontier")?;
			Ok(inserted)
		}).await?;

		slog!(RegisteredBoard,
			onchain_utxo: vtxo.chain_anchor(),
			vtxo: vtxo.point(),
			amount: vtxo.amount(),
		);

		if inserted > 0 {
			crate::telemetry::add_board(vtxo.amount().to_sat());
			// Fee = what the user cosigned - vtxo amount, so schedule
			// drift between cosign and register can't misreport.
			let funding_value = funding_tx.output[funding_vout as usize].value;
			let user_fee_sat = funding_value.to_sat().saturating_sub(vtxo.amount().to_sat());
			telemetry::record_ark_fee(telemetry::ArkFeeOp::Board, user_fee_sat, None);
		}

		Ok(())
	}

	/// Whether `vtxo` is a registered board, encoded exactly as stored.
	///
	/// The id only commits to the vtxo's point, so the whole encoding is
	/// compared. Not the chain's txs: building the chain of an unvalidated vtxo
	/// can panic. Refuses a vtxo with a stored vtxo's id but another encoding,
	/// and a stored vtxo that is not a board.
	async fn is_registered_board(&self, vtxo: &Vtxo<Full>) -> anyhow::Result<bool> {
		let id = vtxo.id();
		let stored = self.db.read(async |t| t.get_existing_vtxos_by_id(&[id]).await).await?
			.remove(&id)
			.and_then(|s| s.try_into_user_vtxo_state().ok());
		let Some(stored) = stored else {
			return Ok(false);
		};
		if stored.vtxo.serialize() != vtxo.serialize() {
			return badarg!("vtxo {} is registered as another vtxo", id);
		}

		// A board's chain is its exit tx, bound to its funding output.
		let mut txs = stored.vtxo.transactions();
		let exit_txid = match (txs.next(), txs.next()) {
			(Some(item), None) => item.tx.compute_txid(),
			_ => return badarg!("vtxo {} is registered but is not a board", id),
		};
		let anchor = stored.vtxo.chain_anchor();
		self.db.read(async |t| board_legacy::is_board_exit(t, anchor, exit_txid).await).await
	}
}
