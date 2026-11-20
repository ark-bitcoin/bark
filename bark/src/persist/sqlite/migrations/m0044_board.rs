use anyhow::Context;
use rusqlite::Transaction;

use super::Migration;

pub struct Migration0044 {}

impl Migration for Migration0044 {
	fn name(&self) -> &str {
		"Add the board table"
	}

	fn to_version(&self) -> i64 { 44 }

	fn do_migration(&self, conn: &Transaction) -> anyhow::Result<()> {
		conn.execute(
			"CREATE TABLE bark_board (
				action_id               TEXT PRIMARY KEY,
				funding_psbt            BLOB NOT NULL,
				movement_id             INTEGER NOT NULL,
				user_pubkey             BLOB NOT NULL,
				server_pubkey           BLOB NOT NULL,
				ephemeral_server_pubkey BLOB NOT NULL,
				expiry_height           INTEGER NOT NULL,
				exit_delta              INTEGER NOT NULL,
				vtxo_amount_sat         INTEGER NOT NULL,
				funding_vout            INTEGER NOT NULL,
				exit_sig                BLOB NOT NULL,
				cosign_attestation      BLOB NOT NULL
			)",
			(),
		).context("failed to create bark_board table")?;
		Ok(())
	}
}
