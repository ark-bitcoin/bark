//! Storage for boards that use the legacy board endpoints.

use std::str::FromStr;

use bitcoin::{OutPoint, Script, Txid};
use tokio_postgres::types::Type;

use super::Tx;

/// Bind a board funding output to `exit_txid`, unless it is bound
/// already. Returns the exit txid the output is bound to.
pub async fn bind_board_exit(
	tx: &Tx<'_>,
	funding_outpoint: OutPoint,
	funding_spk: &Script,
	exit_txid: Txid,
) -> anyhow::Result<Txid> {
	let insert = tx.prepare_typed(
		"INSERT INTO board_legacy (funding_outpoint, funding_spk, exit_txid)
		VALUES ($1, $2, $3) ON CONFLICT DO NOTHING;",
		&[Type::TEXT, Type::BYTEA, Type::TEXT],
	).await?;
	let outpoint = funding_outpoint.to_string();
	let spk = funding_spk.as_bytes();
	tx.execute(&insert, &[&outpoint, &spk, &exit_txid.to_string()]).await?;

	// a separate statement, so it sees a row a concurrent insert committed
	let select = tx.prepare_typed(
		"SELECT exit_txid FROM board_legacy WHERE funding_outpoint = $1 AND funding_spk = $2;",
		&[Type::TEXT, Type::BYTEA],
	).await?;
	let row = tx.query_one(&select, &[&outpoint, &spk]).await?;
	Ok(Txid::from_str(row.get("exit_txid"))?)
}

/// Whether a board funding output is bound to `exit_txid`.
pub async fn is_board_exit(
	tx: &Tx<'_>,
	funding_outpoint: OutPoint,
	exit_txid: Txid,
) -> anyhow::Result<bool> {
	let stmt = tx.prepare_typed(
		"SELECT exit_txid FROM board_legacy WHERE funding_outpoint = $1 AND exit_txid = $2;",
		&[Type::TEXT, Type::TEXT],
	).await?;
	let rows = tx.query(&stmt, &[&funding_outpoint.to_string(), &exit_txid.to_string()]).await?;
	Ok(!rows.is_empty())
}
