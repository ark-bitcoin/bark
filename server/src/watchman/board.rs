//! Creates the vtxo of a registered board once the server trusts its funding
//! tx, that is once the funding tx has the board's `trust_confirmations`.
//!
//! On every block the listener:
//!
//! - asks bitcoind once for the funding height of each new board, and stores
//!   it if the funding block is in watchmand's block table. This finds boards
//!   registered after their funding block.
//! - sets the funding height of the boards whose funding tx is in this block.
//! - selects in one query the boards that reach their trust depth at this
//!   block, have no vtxo yet, have no spent funding and haven't expired.
//! - checks with `gettxout` that the funding output of each such board is
//!   unspent at bitcoind's tip, at the stored funding height and at the trust
//!   depth. If it is, it writes in one db tx the funding tx, the
//!   signed exit tx, the board vtxos, the expiry vtxo in the frontier at the
//!   funding height, and a `BoardVtxoCreated` mailbox message. Then it tells
//!   captaind about the message, so a subscribed client gets it right away.
//! - if the funding output is gone and its tx is no longer in a known block,
//!   forgets the funding height: the tx was reorged out and the board waits
//!   until it confirms again.
//! - if the funding output is gone and its tx is in a known block, marks the
//!   funding as spent. That board never gets a vtxo.
//!
//! Every sync interval the listener also asks bitcoind about new boards and
//! trusts the boards at their trust depth at the highest block it handled. A
//! board registered after its trust depth gets its vtxo without waiting for
//! the next block. One board step runs at a time.
//!
//! On a reorg the listener forgets the funding heights above the fork of the
//! boards that have no vtxo yet.
//!
//! The listener runs next to the frontier listener, in any order for the same
//! block, and writes the board vtxos and their frontier entry to the database
//! in one tx. The order doesn't matter: a board only gets its vtxo when its
//! funding output is unspent at bitcoind's tip, which is at or past the block.
//! So neither this block nor an earlier one spent it, and the frontier sees
//! every later spend.
//!
//! A reorg forgets the funding heights of boards that have no vtxo yet. A
//! reorg can also remove the funding tx of a board that has its vtxo
//! already, if it is deeper than the board's trust depth. The vtxo stays
//! spendable in the database even if the funding tx never confirms again or
//! is double spent. The server then loses the board amount. The operator
//! sets `board_trust_confirmations` deep enough that such a reorg is not
//! expected.


use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use bitcoin::{Transaction, Txid};
use bitcoin::secp256k1::PublicKey;
use bitcoind_async_client::Client as BitcoindClient;
use tracing::{info, warn};

use ark::{ProtocolEncoding, VtxoId};
use ark::board::BoardParams;
use ark::mailbox::{MailboxIdentifier, MailboxType};
use bitcoin_ext::{BlockHeight, BlockRef};
use bitcoin_ext::rpc::BitcoinAsyncRpcExt;
use bitcoin_ext::rpc::json::{GetBlockHeaderResult, GetTxOutResult};
use server_rpc::internal::InternalServiceClient;
use server_rpc::protos;
use tonic::transport::{Channel, Endpoint};

use crate::bitcoind as bcd;
use crate::database::{block, board, BlockTable, Checkpoint, Db};
use crate::database::board::PendingBoard;
use crate::database::tree::VtxoTreeUpdate;
use crate::sync::{BlockData, ChainEventListener, RawMempool};
use crate::system::RuntimeManager;
use crate::watchman::frontier::FrontierChainListener;

#[derive(Clone)]
pub struct BoardChainListener {
	db: Db,
	bitcoind: BitcoindClient,
	server_pubkey: PublicKey,
	/// captaind's internal gRPC, to wake the clients that subscribe to a mailbox.
	captaind: Option<InternalServiceClient<Channel>>,
	/// Held for each board step, so one runs at a time.
	step: Arc<tokio::sync::Mutex<()>>,
	/// The tick holds its lock.
	frontier: FrontierChainListener,
}

impl BoardChainListener {
	pub fn new(
		db: Db,
		bitcoind: BitcoindClient,
		server_pubkey: PublicKey,
		captaind_internal_url: Option<String>,
		frontier: FrontierChainListener,
	) -> anyhow::Result<Self> {
		let captaind = captaind_internal_url.map(|url| {
			let endpoint = Endpoint::from_shared(url).context("invalid captaind_internal_url")?;
			anyhow::Ok(InternalServiceClient::new(endpoint.connect_lazy()))
		}).transpose()?;
		Ok(BoardChainListener {
			db, bitcoind, server_pubkey, captaind, frontier,
			step: Arc::new(tokio::sync::Mutex::new(())),
		})
	}

	/// Record the funding height of new boards, and of the boards funded in
	/// this block.
	///
	/// Each block, the txid match sets the height of the boards whose funding
	/// tx is in that block. It can't see a board that is registered later, so
	/// watchmand asks bitcoind once for every new board.
	///
	/// The bitcoind lookup runs before the txid match. It can't find a board
	/// funded in this block, because this block isn't in the block table yet,
	/// but the txid match right after it sets that height.
	async fn record_funding_heights(&self, block: &BlockData) -> anyhow::Result<()> {
		self.look_up_new_boards().await?;

		let height = block.block_ref.height;
		let txids = block.block.txdata.iter().map(|tx| tx.compute_txid()).collect::<Vec<_>>();
		self.db.write(async |t| board::set_board_funding_heights(t, &txids, height).await).await?;
		Ok(())
	}

	/// Ask bitcoind once for the funding height of each new board.
	async fn look_up_new_boards(&self) -> anyhow::Result<()> {
		let to_look_up = self.db.read(async |t| board::get_boards_to_look_up(t).await).await?;
		for (id, funding_outpoint) in to_look_up {
			let height = self.confirmed_height_in_block_table(funding_outpoint.txid).await?;
			self.db.write(async |t| board::record_board_funding_lookup(t, id, height).await).await?;
		}
		Ok(())
	}

	/// Trust the boards that reached their trust depth at `height`.
	async fn trust_boards_at(&self, height: BlockHeight) -> anyhow::Result<()> {
		let to_trust = self.db.read(async |t| {
			board::get_boards_to_trust(t, self.server_pubkey, height).await
		}).await?;
		for pending in to_trust {
			self.trust_board(pending).await?;
		}
		Ok(())
	}

	/// Look up new boards and trust the boards at their trust depth, at the
	/// highest block in watchmand's block table.
	async fn tick(&self) -> anyhow::Result<()> {
		// A block the frontier listener handles between the `gettxout` and the vtxo
		// write would miss a spend of the funding output.
		let _frontier = self.frontier.lock().await;
		let _step = self.step.lock().await;
		let tip = self.db.read(async |t| t.get_highest_block(BlockTable::Watchmand).await).await?;
		let Some(tip) = tip else {
			return Ok(());
		};
		self.look_up_new_boards().await?;
		self.trust_boards_at(tip.height).await
	}

	/// Run [Self::tick] every `interval` until shutdown.
	pub fn start_ticking(self, rtmgr: RuntimeManager, interval: Duration) {
		tokio::spawn(async move {
			let _worker = rtmgr.spawn_critical("BoardChainListener");
			let mut ticker = tokio::time::interval(interval);
			ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
			loop {
				tokio::select! {
					_ = ticker.tick() => {
						if let Err(e) = self.tick().await {
							warn!("Board tick failed: {:#}", e);
						}
					}
					_ = rtmgr.shutdown_signal() => break,
				}
			}
		});
	}

	/// The height of the block that confirmed `txid`, if that block is in
	/// watchmand's block table: a block of which watchmand already ran its
	/// listeners.
	async fn confirmed_height_in_block_table(&self, txid: Txid) -> anyhow::Result<Option<BlockHeight>> {
		let Some(info) = bcd::custom_get_raw_transaction_info(&self.bitcoind, txid, None).await? else {
			return Ok(None);
		};
		let Some(block_hash) = info.blockhash else {
			return Ok(None);
		};
		let block = self.db.read(async |t| {
			block::get_block_by_hash(t, BlockTable::Watchmand, block_hash).await
		}).await?;
		Ok(block.map(|b| b.height))
	}

	/// Create the vtxo of a board at its trust depth, or record that its
	/// funding was spent before it got one.
	async fn trust_board(&self, pending: PendingBoard) -> anyhow::Result<()> {
		let params = pending.params.clone().check().context("stored board is invalid")?;
		let utxo = params.utxo();

		let txout = self.bitcoind.try_get_tx_out(utxo, false).await
			.context("failed to check board funding output")?;
		let Some(txout) = txout else {
			// gettxout also finds nothing when the funding tx was reorged out.
			// Then the board waits until the funding confirms again.
			if self.confirmed_height_in_block_table(utxo.txid).await?.is_none() {
				self.db.write(async |t| board::clear_board_funding_height(t, pending.id).await)
					.await?;
				info!("Funding tx {} of board {} is no longer confirmed", utxo.txid, pending.id);
				return Ok(());
			}
			self.db.write(async |t| board::mark_board_funding_spent(t, pending.id).await).await?;
			info!("Funding output {} of board {} was spent before the server trusted it",
				utxo, pending.id,
			);
			return Ok(());
		};

		if !self.bitcoind_trusts_funding(&pending, &txout).await? {
			info!("bitcoind doesn't confirm funding tx {} of board {} at its trust depth yet",
				utxo.txid, pending.id,
			);
			return Ok(());
		}

		if self.create_board_vtxo(&pending, &params).await? {
			slog!(RegisteredBoard,
				onchain_utxo: utxo,
				vtxo: params.vtxo_id().utxo(),
				amount: params.vtxo_amount(),
			);
			crate::telemetry::add_board(params.vtxo_amount().to_sat());
			crate::telemetry::record_ark_fee(
				crate::telemetry::ArkFeeOp::Board, params.fee().to_sat(), None,
			);
		}
		Ok(())
	}

	/// Whether bitcoind confirms the funding tx at the stored funding height,
	/// with at least the board's trust confirmations.
	///
	/// gettxout reports the confirmations and its tip from one snapshot. So a
	/// reorg that watchmand hasn't handled yet can't pass this check.
	async fn bitcoind_trusts_funding(
		&self,
		pending: &PendingBoard,
		txout: &GetTxOutResult,
	) -> anyhow::Result<bool> {
		let funding_height = pending.funding_confirmed_height
			.context("board to trust without funding height")?;

		let confirmations = usize::try_from(txout.confirmations)
			.context("confirmations out of range")?;
		if confirmations < pending.trust_confirmations {
			return Ok(false);
		}

		let tip: GetBlockHeaderResult = self.bitcoind.call_raw(
			"getblockheader", &[bcd::json_arg(txout.bestblock)?, true.into()],
		).await.with_context(|| format!("failed to fetch block header {}", txout.bestblock))?;
		let tip_height = u32::try_from(tip.height).context("tip height out of range")?;
		let bitcoind_funding_height = tip_height.checked_sub(txout.confirmations)
			.and_then(|h| h.checked_add(1))
			.context("more confirmations than blocks")?;
		Ok(BlockHeight::new(bitcoind_funding_height) == funding_height)
	}

	/// Store the funding tx, the signed exit tx and the vtxos of a board, put
	/// its expiry vtxo in the frontier and post the board vtxo to its mailbox,
	/// all in one db tx. Then tell captaind about the mailbox message.
	///
	/// Returns false if the vtxo existed already.
	async fn create_board_vtxo(
		&self,
		pending: &PendingBoard,
		params: &BoardParams,
	) -> anyhow::Result<bool> {
		let funding_height = pending.funding_confirmed_height
			.context("board to trust without funding height")?;
		let utxo = params.utxo();

		let funding_tx = bcd::custom_get_raw_transaction_info(&self.bitcoind, utxo.txid, None).await
			.with_context(|| format!("failed to fetch board funding tx {}", utxo.txid))?
			.with_context(|| format!("board funding tx not found: {}", utxo.txid))?;
		let funding_tx = bitcoin::consensus::deserialize::<Transaction>(&funding_tx.hex)
			.context("failed to deserialize board funding tx")?;

		let server_vtxos = params.build_server_vtxos(
			pending.exit_sig,
			pending.blinded_mailbox_id,
			&pending.register_attestation,
		).context("stored board doesn't verify")?;
		let expiry_vtxo_id = VtxoId::from(utxo);
		let board_vtxo_id = params.vtxo_id();
		let signed_exit_tx = server_vtxos.iter()
			.find(|v| v.id() == board_vtxo_id)
			.and_then(|v| v.transactions().next())
			.map(|item| item.tx)
			.context("board has no exit tx")?;

		let update = VtxoTreeUpdate::new()
			.upsert_funding_tx(&funding_tx)
			.upsert_signed_tx([signed_exit_tx])
			.insert_spendable_vtxos(server_vtxos)
			.mark_vtxos_oor_spent(params.spend_info());
		let created = self.db.write(async |t| {
			if !board::mark_board_vtxo_created(t, pending.id).await? {
				return Ok(None);
			}
			t.execute_vtxo_tree_update(update).await?;
			t.add_vtxo_to_frontier(expiry_vtxo_id).await?;
			t.register_vtxo_confirmation(expiry_vtxo_id, funding_height).await?;
			slog!(WatchmanAddedVtxo, id: expiry_vtxo_id);
			let checkpoint = t.store_vtxo_ids_in_mailbox(
				MailboxType::BoardVtxoCreated, pending.unblinded_mailbox_id, &[board_vtxo_id],
			).await?;
			Ok(Some(checkpoint))
		}).await?;

		let Some(checkpoint) = created else {
			return Ok(false);
		};
		if let Some(checkpoint) = checkpoint {
			self.notify_mailbox(pending.unblinded_mailbox_id, checkpoint);
		}
		Ok(true)
	}

	/// Tell captaind about a new mailbox message, without waiting for it.
	///
	/// The message is in the database already, so a failure only means the
	/// client sees it on its next read instead of right away.
	fn notify_mailbox(&self, mailbox_id: MailboxIdentifier, checkpoint: Checkpoint) {
		let Some(mut client) = self.captaind.clone() else {
			return;
		};
		tokio::spawn(async move {
			let res = async {
				client.notify_mailbox(protos::internal_server::NotifyMailboxRequest {
					mailbox_id: mailbox_id.serialize(),
					checkpoint: checkpoint.into(),
				}).await?;
				anyhow::Ok(())
			}.await;
			if let Err(e) = res {
				warn!("Failed to notify captaind about a mailbox message: {:#}", e);
			}
		});
	}
}

#[async_trait::async_trait]
impl ChainEventListener for BoardChainListener {
	async fn on_block_added(&self, block: &BlockData) -> anyhow::Result<()> {
		let _step = self.step.lock().await;
		self.record_funding_heights(block).await?;
		self.trust_boards_at(block.block_ref.height).await
	}

	async fn on_reorg(&self, block_ref: BlockRef) -> anyhow::Result<()> {
		let _step = self.step.lock().await;
		self.db.write(async |t| board::clear_board_funding_heights_above(t, block_ref.height).await)
			.await
	}

	async fn on_mempool_update(&self, _mempool: &RawMempool) -> anyhow::Result<()> {
		Ok(())
	}
}
