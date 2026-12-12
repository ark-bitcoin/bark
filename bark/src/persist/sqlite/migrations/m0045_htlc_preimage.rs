use anyhow::Context;
use rusqlite::Transaction;

use super::Migration;

pub struct Migration0045 {}

impl Migration for Migration0045 {
	fn name(&self) -> &str {
		"Add htlc contract preimage table"
	}

	fn to_version(&self) -> i64 { 45 }

	fn do_migration(&self, conn: &Transaction) -> anyhow::Result<()> {
		conn.execute(
			"CREATE TABLE bark_htlc_preimage (
				payment_hash TEXT PRIMARY KEY,
				preimage     TEXT NOT NULL,
				created_at   DATETIME NOT NULL DEFAULT (strftime('%Y-%m-%d %H:%M:%f', 'now'))
			)",
			(),
		).context("failed to create bark_htlc_preimage table")?;

		Ok(())
	}
}
