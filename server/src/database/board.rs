//! Storage for boards registered through the board service.

use anyhow::Context;
use bitcoin::{Amount, OutPoint, Transaction, Txid};
use bitcoin::hashes::Hash;
use bitcoin::consensus::encode::{deserialize, serialize};
use bitcoin::secp256k1::{schnorr, PublicKey};
use bitcoin::secp256k1::constants::PUBLIC_KEY_SIZE;
use tokio_postgres::Row;
use tokio_postgres::types::Type;

use ark::board::{BoardParams, BoardRegisterAttestation, UncheckedBoardParams};
use ark::mailbox::{BlindedMailboxIdentifier, MailboxIdentifier};
use bitcoin_ext::{BlockDelta, BlockHeight};

use super::{PgTimestamp, Tx};

const BOARD_COLUMNS: &str = "id, funding_outpoint, unsigned_funding_tx, user_pubkey, \
	ephemeral_server_pubkey, expiry_height, exit_delta, vtxo_amount_sat, exit_sig, cosign_attestation, \
	blinded_mailbox_id, unblinded_mailbox_id, register_attestation, trust_confirmations, \
	funding_confirmed_height";

/// Everything the server stores when it accepts a board registration.
pub struct BoardRegistration<'a> {
	pub params: &'a BoardParams,
	pub exit_sig: schnorr::Signature,
	pub cosign_attestation: Vec<u8>,
	pub blinded_mailbox_id: BlindedMailboxIdentifier,
	pub unblinded_mailbox_id: MailboxIdentifier,
	pub register_attestation: BoardRegisterAttestation,
	/// Confirmations the funding tx needs before the board vtxo is created.
	pub trust_confirmations: usize,
}

/// A registered board whose vtxo doesn't exist yet.
#[derive(Debug)]
pub struct PendingBoard {
	pub id: i64,
	pub params: UncheckedBoardParams,
	pub exit_sig: schnorr::Signature,
	pub cosign_attestation: Vec<u8>,
	pub blinded_mailbox_id: BlindedMailboxIdentifier,
	pub unblinded_mailbox_id: MailboxIdentifier,
	pub register_attestation: BoardRegisterAttestation,
	pub trust_confirmations: usize,
	pub funding_confirmed_height: Option<BlockHeight>,
}

impl PendingBoard {
	fn from_row(row: &Row, server_pubkey: PublicKey) -> anyhow::Result<PendingBoard> {
		let signature = |column: &str| schnorr::Signature::from_slice(row.get(column))
			.with_context(|| format!("invalid {column}"));
		let pubkey = |column: &str| PublicKey::from_slice(row.get(column))
			.with_context(|| format!("invalid {column}"));

		let funding_outpoint: OutPoint = deserialize(row.get("funding_outpoint"))
			.context("invalid funding_outpoint")?;
		let unsigned_funding_tx: Transaction = deserialize(row.get("unsigned_funding_tx"))
			.context("invalid unsigned_funding_tx")?;
		let expiry_height = u32::try_from(row.get::<_, i32>("expiry_height"))
			.context("invalid expiry_height")?;
		let exit_delta = u16::try_from(row.get::<_, i32>("exit_delta"))
			.context("invalid exit_delta")?;
		let vtxo_amount = u64::try_from(row.get::<_, i64>("vtxo_amount_sat"))
			.context("invalid vtxo_amount_sat")?;

		Ok(PendingBoard {
			id: row.get("id"),
			params: UncheckedBoardParams {
				user_pubkey: pubkey("user_pubkey")?,
				server_pubkey,
				ephemeral_server_pubkey: pubkey("ephemeral_server_pubkey")?,
				expiry_height: BlockHeight::new(expiry_height),
				exit_delta: BlockDelta::new(exit_delta),
				vtxo_amount: Amount::from_sat(vtxo_amount),
				unsigned_funding_tx,
				funding_vout: funding_outpoint.vout,
			},
			exit_sig: signature("exit_sig")?,
			cosign_attestation: row.get("cosign_attestation"),
			blinded_mailbox_id: BlindedMailboxIdentifier::from(
				<[u8; PUBLIC_KEY_SIZE]>::try_from(row.get::<_, &[u8]>("blinded_mailbox_id"))
					.context("invalid blinded_mailbox_id")?,
			),
			unblinded_mailbox_id: MailboxIdentifier::from_pubkey(pubkey("unblinded_mailbox_id")?),
			register_attestation: BoardRegisterAttestation::from_signature(
				signature("register_attestation")?,
			),
			funding_confirmed_height: row.get::<_, Option<i32>>("funding_confirmed_height")
				.map(u32::try_from).transpose().context("invalid funding_confirmed_height")?
				.map(BlockHeight::new),
			trust_confirmations: usize::try_from(row.get::<_, i32>("trust_confirmations"))
				.context("invalid trust_confirmations")?,
		})
	}
}

/// Store a board registration.
///
/// Idempotent: returns false and leaves the stored row untouched when the
/// funding outpoint is registered already.
pub async fn insert_board(
	tx: &Tx<'_>,
	registration: &BoardRegistration<'_>,
) -> anyhow::Result<bool> {
	let params = registration.params;
	let expiry_height = i32::try_from(params.expiry_height().to_u32())
		.context("expiry_height out of range for i32")?;
	let exit_delta = i32::from(params.exit_delta().to_u16());
	let vtxo_amount = i64::try_from(params.vtxo_amount().to_sat())
		.context("vtxo_amount out of range for i64")?;
	let trust_confirmations = i32::try_from(registration.trust_confirmations)
		.context("trust_confirmations out of range for i32")?;

	let stmt = tx.prepare_typed("
		INSERT INTO board (
			funding_outpoint, unsigned_funding_tx, user_pubkey, ephemeral_server_pubkey,
			expiry_height, exit_delta, vtxo_amount_sat, exit_sig, cosign_attestation,
			blinded_mailbox_id, unblinded_mailbox_id, register_attestation, trust_confirmations,
			created_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
		ON CONFLICT (funding_outpoint) DO NOTHING
		RETURNING id
	", &[
		Type::BYTEA, Type::BYTEA, Type::BYTEA, Type::BYTEA, Type::INT4, Type::INT4, Type::INT8,
		Type::BYTEA, Type::BYTEA, Type::BYTEA, Type::BYTEA, Type::BYTEA, Type::INT4,
		Type::TIMESTAMPTZ,
	]).await?;

	let row = tx.query_opt(&stmt, &[
		&serialize(&params.utxo()),
		&serialize(params.unsigned_funding_tx()),
		&&params.user_pubkey().serialize()[..],
		&&params.ephemeral_server_pubkey().serialize()[..],
		&expiry_height,
		&exit_delta,
		&vtxo_amount,
		&&registration.exit_sig.serialize()[..],
		&registration.cosign_attestation,
		&&<[u8; PUBLIC_KEY_SIZE]>::from(registration.blinded_mailbox_id)[..],
		&&registration.unblinded_mailbox_id.as_pubkey().serialize()[..],
		&&registration.register_attestation.signature().serialize()[..],
		&trust_confirmations,
		&PgTimestamp(jiff::Timestamp::now()),
	]).await.context("failed to insert board")?;

	Ok(row.is_some())
}

/// Record the funding height of pending boards funded by one of `txids`.
///
/// Returns the number of boards updated.
pub async fn set_board_funding_heights(
	tx: &Tx<'_>,
	txids: &[Txid],
	height: BlockHeight,
) -> anyhow::Result<u64> {
	let txids = txids.iter().map(|t| t.to_byte_array().to_vec()).collect::<Vec<_>>();
	let height = i32::try_from(height.to_u32()).context("height out of range for i32")?;
	// The funding outpoint starts with the txid in its consensus encoding.
	let stmt = tx.prepare_typed("
		UPDATE board SET funding_confirmed_height = $2
		WHERE vtxo_created_at IS NULL AND funding_spent_at IS NULL
			AND funding_confirmed_height IS NULL
			AND substring(funding_outpoint FROM 1 FOR 32) = ANY($1)
	", &[Type::BYTEA_ARRAY, Type::INT4]).await?;
	tx.execute(&stmt, &[&txids, &height]).await.context("failed to set board funding heights")
}

/// Record that watchmand asked bitcoind for the funding height of a board,
/// and the height if bitcoind knew one.
pub async fn record_board_funding_lookup(
	tx: &Tx<'_>,
	id: i64,
	height: Option<BlockHeight>,
) -> anyhow::Result<()> {
	let height = height.map(|h| i32::try_from(h.to_u32())).transpose()
		.context("height out of range for i32")?;
	let stmt = tx.prepare_typed("
		UPDATE board SET funding_looked_up_at = $3,
			funding_confirmed_height = COALESCE(funding_confirmed_height, $2)
		WHERE id = $1 AND vtxo_created_at IS NULL
	", &[Type::INT8, Type::INT4, Type::TIMESTAMPTZ]).await?;
	tx.execute(&stmt, &[&id, &height, &PgTimestamp(jiff::Timestamp::now())]).await
		.context("failed to record board funding lookup")?;
	Ok(())
}

/// Forget funding heights above `height`, after a reorg.
pub async fn clear_board_funding_heights_above(
	tx: &Tx<'_>,
	height: BlockHeight,
) -> anyhow::Result<()> {
	let height = i32::try_from(height.to_u32()).context("height out of range for i32")?;
	let stmt = tx.prepare_typed("
		UPDATE board SET funding_confirmed_height = NULL
		WHERE vtxo_created_at IS NULL AND funding_spent_at IS NULL
			AND funding_confirmed_height > $1
	", &[Type::INT4]).await?;
	tx.execute(&stmt, &[&height]).await.context("failed to clear board funding heights")?;
	Ok(())
}

/// Pending boards whose funding height isn't known and that watchmand
/// hasn't asked bitcoind about yet.
///
/// Returns each board id with its funding outpoint.
pub async fn get_boards_to_look_up(tx: &Tx<'_>) -> anyhow::Result<Vec<(i64, OutPoint)>> {
	let stmt = tx.prepare_typed("
		SELECT id, funding_outpoint FROM board
		WHERE vtxo_created_at IS NULL AND funding_spent_at IS NULL
			AND funding_confirmed_height IS NULL AND funding_looked_up_at IS NULL
		ORDER BY id
	", &[]).await?;
	let rows = tx.query(&stmt, &[]).await.context("failed to get boards to look up")?;
	rows.iter().map(|row| {
		let outpoint = deserialize(row.get("funding_outpoint")).context("invalid funding_outpoint")?;
		Ok((row.get("id"), outpoint))
	}).collect()
}

/// Every pending board whose funding tx reaches its trust depth at `height`
/// and that hasn't expired.
pub async fn get_boards_to_trust(
	tx: &Tx<'_>,
	server_pubkey: PublicKey,
	height: BlockHeight,
) -> anyhow::Result<Vec<PendingBoard>> {
	let height = i32::try_from(height.to_u32()).context("height out of range for i32")?;
	let stmt = tx.prepare_typed(&format!("
		SELECT {BOARD_COLUMNS}
		FROM board
		WHERE vtxo_created_at IS NULL AND funding_spent_at IS NULL
			AND funding_confirmed_height + trust_confirmations - 1 <= $1
			AND expiry_height > $1
		ORDER BY id
	"), &[Type::INT4]).await?;
	let rows = tx.query(&stmt, &[&height]).await.context("failed to get boards to trust")?;
	rows.iter().map(|row| PendingBoard::from_row(row, server_pubkey)).collect()
}

/// Record that the funding output of a board was spent before the server
/// trusted it. The board never gets a vtxo.
pub async fn mark_board_funding_spent(tx: &Tx<'_>, id: i64) -> anyhow::Result<()> {
	let stmt = tx.prepare_typed("
		UPDATE board SET funding_spent_at = $2
		WHERE id = $1 AND vtxo_created_at IS NULL AND funding_spent_at IS NULL
	", &[Type::INT8, Type::TIMESTAMPTZ]).await?;
	tx.execute(&stmt, &[&id, &PgTimestamp(jiff::Timestamp::now())]).await.context("failed to mark board funding spent")?;
	Ok(())
}

/// Record that the vtxo of a board exists.
///
/// Returns false if it was recorded already.
pub async fn mark_board_vtxo_created(tx: &Tx<'_>, id: i64) -> anyhow::Result<bool> {
	let stmt = tx.prepare_typed("
		UPDATE board SET vtxo_created_at = $2
		WHERE id = $1 AND vtxo_created_at IS NULL
		RETURNING id
	", &[Type::INT8, Type::TIMESTAMPTZ]).await?;

	let row = tx.query_opt(&stmt, &[&id, &PgTimestamp(jiff::Timestamp::now())]).await
		.context("failed to mark board vtxo created")?;
	Ok(row.is_some())
}

/// Whether a board with this funding outpoint is registered.
pub async fn board_exists(tx: &Tx<'_>, funding_outpoint: OutPoint) -> anyhow::Result<bool> {
	let stmt = tx.prepare_typed(
		"SELECT 1 FROM board WHERE funding_outpoint = $1",
		&[Type::BYTEA],
	).await?;
	let row = tx.query_opt(&stmt, &[&serialize(&funding_outpoint)]).await
		.context("failed to look up board")?;
	Ok(row.is_some())
}

/// Whether the server trusts a board, and if not, when it expects to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoardTrust {
	/// The server created the board vtxo.
	pub trusted: bool,
	/// Set once the funding tx confirmed, while the board isn't trusted.
	pub expected_trust_height: Option<BlockHeight>,
}

impl BoardTrust {
	/// A board that isn't trusted yet, with its funding tx confirmed at
	/// `funding_height` if that is set.
	pub fn pending(funding_height: Option<BlockHeight>, trust_confirmations: u32) -> BoardTrust {
		let expected_trust_height = funding_height
			.and_then(|h| u32::from(h).checked_add(trust_confirmations)?.checked_sub(1))
			.map(BlockHeight::new);
		BoardTrust { trusted: false, expected_trust_height }
	}
}

/// The trust of a registered board, `None` if it isn't registered.
pub async fn get_board_trust(
	tx: &Tx<'_>,
	funding_outpoint: OutPoint,
) -> anyhow::Result<Option<BoardTrust>> {
	let stmt = tx.prepare_typed(
		"SELECT vtxo_created_at IS NOT NULL AS trusted, funding_confirmed_height, trust_confirmations
		FROM board WHERE funding_outpoint = $1",
		&[Type::BYTEA],
	).await?;
	let Some(row) = tx.query_opt(&stmt, &[&serialize(&funding_outpoint)]).await
		.context("failed to look up board")?
	else {
		return Ok(None);
	};
	if row.get::<_, bool>("trusted") {
		return Ok(Some(BoardTrust { trusted: true, expected_trust_height: None }));
	}
	let funding_height = row.get::<_, Option<i32>>("funding_confirmed_height")
		.map(u32::try_from).transpose().context("invalid funding_confirmed_height")?
		.map(BlockHeight::new);
	let trust_confirmations = u32::try_from(row.get::<_, i32>("trust_confirmations"))
		.context("invalid trust_confirmations")?;
	Ok(Some(BoardTrust::pending(funding_height, trust_confirmations)))
}

/// Forget the funding height of one pending board, because its funding tx
/// is no longer confirmed.
pub async fn clear_board_funding_height(tx: &Tx<'_>, id: i64) -> anyhow::Result<()> {
	let stmt = tx.prepare_typed("
		UPDATE board SET funding_confirmed_height = NULL
		WHERE id = $1 AND vtxo_created_at IS NULL AND funding_spent_at IS NULL
	", &[Type::INT8]).await?;
	tx.execute(&stmt, &[&id]).await.context("failed to clear board funding height")?;
	Ok(())
}
