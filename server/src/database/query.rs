use bitcoin::hex::FromHex;
/// This module contains utilities to create
/// database queries.
///
/// This module does not create connections or
/// transactions. It is up to the user of this
/// module to create a database connection or
/// transaction if that is required.

use std::collections::HashMap;
use std::error::Error;
use std::fmt;
use std::str::FromStr;

use anyhow::Context;
use bitcoin::hashes::Hash;
use bitcoin::hex::DisplayHex;
use bitcoin::{Amount, Txid};
use postgres_types::{IsNull, ToSql};
use postgres_types::private::BytesMut;
use tokio_postgres::{Row, Transaction as PgTransaction};
use tokio_postgres::types::Type;
use tokio_util::bytes::BufMut;

use ark::{ProtocolEncoding, ServerVtxoPolicy, VtxoId, VtxoPolicy, VtxoRequest};
use ark::mailbox::MailboxIdentifier;
use ark::rounds::RoundId;
use ark::cosigner::CosignerStrategy;
use ark::tree::signed::{UnlockHash, UnlockPreimage};
use ark::vtxo::{Bare, Full};
use bitcoin_ext::BlockHeight;

use crate::database::PgTimestamp;
use crate::database::model::{VirtualTransaction, VtxoState};
use crate::database::rounds::{StoredRoundInput, StoredRoundOutput, StoredRoundParticipation};
use crate::error::ContextExt;
use crate::secret::Secret;


/// Binds a [ProtocolEncoding] value as a `bytea` query parameter.
///
/// The value is encoded straight into the parameter buffer, so a slice of
/// these binds as a `bytea[]` without serializing each element up front.
#[derive(Debug)]
pub struct ProtocolEncodedSql<'a, T>(pub &'a T);

impl<'a, T: ProtocolEncoding + fmt::Debug> ToSql for ProtocolEncodedSql<'a, T> {
	fn to_sql(
		&self,
		_ty: &Type,
		out: &mut BytesMut,
	) -> Result<IsNull, Box<dyn Error + Sync + Send>> {
		self.0.encode(&mut out.writer())?;
		Ok(IsNull::No)
	}

	fn accepts(ty: &Type) -> bool {
		*ty == Type::BYTEA
	}

	postgres_types::to_sql_checked!();
}


pub async fn get_virtual_transaction_by_txid(
	tx: &PgTransaction<'_>,
	txid: Txid,
) -> anyhow::Result<Option<VirtualTransaction<'static>>> {
	let stmt = tx.prepare(
		"SELECT txid, signed_tx, is_funding
			FROM virtual_transaction
			WHERE txid = $1").await?;

	match tx.query_opt(&stmt, &[&txid.to_string()]).await? {
		Some(row) => Ok(Some(VirtualTransaction::try_from(row)?)),
		None => Ok(None),
	}
}

/// Returns the first txid that exists in the virtual_transaction table but has no signed_tx.
/// Returns None if all txids either don't exist or are signed.
pub async fn get_first_unsigned_virtual_transaction(
	tx: &PgTransaction<'_>,
	txids: &[Txid],
) -> anyhow::Result<Option<Txid>> {
	if txids.is_empty() {
		return Ok(None);
	}

	let txid_strings = txids.iter().map(|t| t.to_string()).collect::<Vec<_>>();
	let stmt = tx.prepare_typed(
		"SELECT txid FROM virtual_transaction
			WHERE txid = ANY($1) AND signed_tx IS NULL
			LIMIT 1",
		&[Type::TEXT_ARRAY]
	).await?;

	match tx.query_opt(&stmt, &[&txid_strings]).await? {
		Some(row) => {
			let txid_str: &str = row.get("txid");
			Ok(Some(Txid::from_str(txid_str).context("invalid txid in database")?))
		},
		None => Ok(None),
	}
}


/// Get a VTXO by id
///
/// This function returns a [ServerVtxo]
pub async fn get_vtxo_by_id(
	tx: &PgTransaction<'_>,
	id: VtxoId,
) -> anyhow::Result<VtxoState<Full, ServerVtxoPolicy>>
{
	let stmt = tx.prepare_typed("
		SELECT id, vtxo_id, vtxo, expiry, oor_spent_txid, spent_in_round, offboarded_in,
			banned_until_height, confirmed_height, spend_state::TEXT AS spend_state, created_at, updated_at
		FROM vtxo
		WHERE vtxo_id = $1;
	", &[Type::TEXT]).await?;

	let row = tx.query_opt(&stmt, &[&id.to_string()]).await
		.context("Query get_vtxo_by_id failed")?
		.not_found([id], "VTXO not found")?;

	Ok(VtxoState::try_from(row)?)
}

/// Get the vtxos that exist among the given ids, keyed by id.
///
/// Unknown ids are left out. Duplicate ids yield one entry.
pub async fn get_existing_vtxos_by_id(
	tx: &PgTransaction<'_>,
	ids: &[VtxoId],
) -> anyhow::Result<HashMap<VtxoId, VtxoState<Full, ServerVtxoPolicy>>>
{
	let statement = tx.prepare_typed("
		SELECT id, vtxo_id, vtxo, expiry, oor_spent_txid, spent_in_round, offboarded_in,
			banned_until_height, confirmed_height, spend_state::TEXT AS spend_state, created_at, updated_at
		FROM vtxo
		WHERE vtxo_id = ANY($1);
	", &[Type::TEXT_ARRAY]).await?;

	let id_str = ids.iter().map(|id| id.to_string()).collect::<Vec<_>>();
	let rows = tx.query(&statement, &[&id_str]).await
		.context("Query get_existing_vtxos_by_id failed")?;

	rows.into_iter()
		.map(|row| {
			let vtxo = VtxoState::try_from(row)?;
			Ok((vtxo.vtxo.id(), vtxo))
		})
		.collect::<anyhow::Result<HashMap<_, _>>>()
		.context("Failed to parse VtxoState from database")
}

/// Get vtxos by id and ensure the order of the returned vtxos matches
/// the order of the provided ids
///
/// This function returns [ServerVtxo]s
pub async fn get_vtxos_by_id(
	tx: &PgTransaction<'_>,
	ids: &[VtxoId],
) -> anyhow::Result<Vec<VtxoState<Full, ServerVtxoPolicy>>>
{
	let mut vtxos = get_existing_vtxos_by_id(tx, ids).await?;

	// Bail if one of the id's could not be found
	if vtxos.len() != ids.len() {
		let missing = ids.into_iter().filter(|id| !vtxos.contains_key(id));
		return not_found!(missing, "vtxo does not exist");
	}

	Ok(ids.iter().map(|id| vtxos.remove(id).unwrap()).collect())
}

/// A page of the VTXOs owned by `policy`, whatever their spend state.
///
/// The page holds at most `limit` VTXOs ordered by id, starting after the
/// VTXO `after` when given.
///
/// The pagination doesn't take into account new VTXOs sent to the policy
/// between 2 requests. We assume it is unlikely to happen in the context
/// of a recovery.
pub async fn get_vtxos_by_policy_page(
	tx: &PgTransaction<'_>,
	policy: &VtxoPolicy,
	after: Option<VtxoId>,
	limit: usize,
) -> anyhow::Result<Vec<VtxoState<Full, ServerVtxoPolicy>>> {
	let statement = tx.prepare_typed("
		SELECT id, vtxo_id, vtxo, expiry, oor_spent_txid, spent_in_round, offboarded_in,
			banned_until_height, confirmed_height, spend_state::TEXT AS spend_state, created_at, updated_at
		FROM vtxo
		WHERE policy = $1 AND ($2::TEXT IS NULL OR vtxo_id > $2)
		ORDER BY vtxo_id
		LIMIT $3;
	", &[Type::BYTEA, Type::TEXT, Type::INT8]).await?;

	let after = after.map(|id| id.to_string());
	let limit = i64::try_from(limit).context("page limit too large")?;
	let rows = tx.query(&statement, &[&ProtocolEncodedSql(policy), &after, &limit]).await
		.context("Query get_vtxos_by_policy_page failed")?;

	rows.into_iter()
		.map(VtxoState::try_from)
		.collect::<anyhow::Result<Vec<_>>>()
		.context("Failed to parse VtxoState from database")
}

/// The given policies that own at least one VTXO, whatever its spend state.
///
/// This probes the policy index once per policy and reads no VTXO rows, so
/// its cost doesn't grow with the number of VTXOs of a policy.
pub async fn get_used_vtxo_policies(
	tx: &PgTransaction<'_>,
	policies: &[VtxoPolicy],
) -> anyhow::Result<Vec<VtxoPolicy>> {
	let statement = tx.prepare_typed("
		SELECT p.policy
		FROM unnest($1::bytea[]) AS p(policy)
		CROSS JOIN LATERAL (SELECT 1 FROM vtxo WHERE vtxo.policy = p.policy LIMIT 1) AS used;
	", &[Type::BYTEA_ARRAY]).await?;

	let params = policies.iter().map(ProtocolEncodedSql).collect::<Vec<_>>();
	let rows = tx.query(&statement, &[&params]).await
		.context("Query get_used_vtxo_policies failed")?;

	rows.into_iter()
		.map(|row| Ok(VtxoPolicy::deserialize(row.get::<_, &[u8]>("policy"))?))
		.collect::<anyhow::Result<Vec<_>>>()
		.context("Failed to parse VtxoPolicy from database")
}

/// Get a bare VTXO by id, constructed from the metadata columns
/// without deserializing the full vtxo blob.
pub async fn try_get_bare_vtxo_by_id(
	tx: &PgTransaction<'_>,
	id: VtxoId,
) -> anyhow::Result<Option<VtxoState<Bare, ServerVtxoPolicy>>>
{
	let stmt = tx.prepare_typed("
		SELECT id, vtxo_id, expiry, exit_delta, policy_type, policy,
			server_pubkey, amount, anchor_point,
			oor_spent_txid, spent_in_round, offboarded_in,
			banned_until_height, confirmed_height, spend_state::TEXT AS spend_state, created_at, updated_at
		FROM vtxo
		WHERE vtxo_id = $1;
	", &[Type::TEXT]).await?;

	let opt = tx.query_opt(&stmt, &[&id.to_string()]).await
		.context("Query get_bare_vtxo_by_id failed")?;
	if let Some(row) = opt {
		Ok(Some(VtxoState::try_from(row)?))
	} else {
		Ok(None)
	}
}

pub async fn store_round_participation(
	tx: &PgTransaction<'_>,
	unlock_hash: UnlockHash,
	unlock_preimage: UnlockPreimage,
	inputs: &[VtxoId],
	outputs: impl IntoIterator<Item = &StoredRoundOutput>,
	scheduled_height: Option<BlockHeight>,
	user_agent: Option<&str>,
	cosigner_strategy: &CosignerStrategy,
) -> anyhow::Result<()> {
	// The column is an INTEGER, so a larger height would wrap negative.
	let scheduled_height = scheduled_height
		.map(|h| i32::try_from(h.to_u32())
			.map_err(|_| badarg_err!("scheduled height {} is out of range", h)))
		.transpose()?;

	let part_stmt = tx.prepare_typed(
		"INSERT INTO round_participation \
			(unlock_hash, unlock_preimage, scheduled_height, user_agent, cosigner_strategy, \
				created_at) \
		VALUES ($1, $2, $3, $4, $5, NOW()) RETURNING id",
		&[Type::TEXT, Type::TEXT, Type::INT4, Type::TEXT, Type::TEXT]
	).await?;

	let part_row = tx.query_one(&part_stmt, &[
		&unlock_hash.to_string(),
		&unlock_preimage.to_lower_hex_string(),
		&scheduled_height,
		&user_agent,
		&cosigner_strategy.serialize_hex(),
	]).await?;

	let part_id = part_row.get::<_, i64>("id");

	let input_stmt = tx.prepare_typed(
		"INSERT INTO round_part_input (participation_id, vtxo_id) VALUES ($1, $2)",
		&[Type::INT8, Type::TEXT]
	).await?;
	for input in inputs {
		tx.execute(&input_stmt, &[&part_id, &input.to_string()]).await?;
	}

	let output_stmt = tx.prepare_typed(
		"INSERT INTO round_part_output (participation_id, policy, amount, unblinded_mailbox_id) \
		VALUES ($1, $2, $3, $4)",
		&[Type::INT8, Type::BYTEA, Type::INT8, Type::TEXT]
	).await?;

	for output in outputs {
		let unblinded_mailbox_id = output.unblinded_mailbox_id.map(|b| b.to_string());
		tx.execute(&output_stmt, &[
			&part_id,
			&output.vtxo_request.policy.serialize(),
			&(output.vtxo_request.amount.to_sat() as i64),
			&unblinded_mailbox_id,
		]).await?;
	}

	Ok(())
}

/// Delete every *pending* (not yet assigned to a round) delegated round
/// participation that has any of the given vtxos as an input.
pub async fn delete_pending_participations_for_inputs(
	tx: &PgTransaction<'_>,
	inputs: &[VtxoId],
) -> anyhow::Result<u64> {
	if inputs.is_empty() {
		return Ok(0);
	}

	let input_strs = inputs.iter().map(|i| i.to_string()).collect::<Vec<_>>();
	let stmt = tx.prepare_typed(
		"WITH stale AS (
			SELECT DISTINCT rp.id
			FROM round_participation rp
			JOIN round_part_input rpi ON rpi.participation_id = rp.id
			WHERE rp.round_id IS NULL AND rpi.vtxo_id = ANY($1)
		),
		deleted AS (
			-- recheck: a concurrent finish_round may have assigned it meanwhile
			DELETE FROM round_participation
			WHERE id IN (SELECT id FROM stale) AND round_id IS NULL
			RETURNING id
		),
		_inputs AS (
			DELETE FROM round_part_input WHERE participation_id IN (SELECT id FROM deleted)
		),
		_outputs AS (
			DELETE FROM round_part_output WHERE participation_id IN (SELECT id FROM deleted)
		)
		SELECT id FROM deleted",
		&[Type::TEXT_ARRAY],
	).await?;

	Ok(tx.execute(&stmt, &[&input_strs]).await?)
}

/// complete a round participation from the main row
pub async fn complete_round_participation(
	tx: &PgTransaction<'_>,
	part_row: Row,
) -> anyhow::Result<StoredRoundParticipation> {
	let part_id = part_row.get::<_, i64>("id");

	let input_rows = tx.query(
		"SELECT vtxo_id, signed_forfeit_tx \
			FROM round_part_input WHERE participation_id = $1",
		&[&part_id],
	).await?;

	let mut inputs = Vec::with_capacity(input_rows.len());
	for row in input_rows {
		let signed_forfeit_tx = row.get::<_, Option<&[u8]>>("signed_forfeit_tx").map(|b|
			bitcoin::consensus::deserialize::<bitcoin::Transaction>(b)
				.context("invalid round input signed_forfeit_tx")
		).transpose()?;

		inputs.push(StoredRoundInput {
			vtxo_id: VtxoId::from_str(&row.get::<_, &str>("vtxo_id"))
				.context("invalid round input vtxoid")?,
			signed_forfeit_tx,
		});
	}

	let output_rows = tx.query(
		"SELECT policy, amount, unblinded_mailbox_id FROM round_part_output WHERE participation_id = $1",
		&[&part_id],
	).await?;

	let mut outputs = Vec::with_capacity(output_rows.len());
	for row in output_rows {
		let policy_bytes = row.get::<_, &[u8]>("policy");
		let amount = row.get::<_, i64>("amount");
		let unblinded_mailbox_id_str = row.get::<_, Option<&str>>("unblinded_mailbox_id");
		outputs.push(StoredRoundOutput {
			vtxo_request: VtxoRequest {
				policy: ark::VtxoPolicy::deserialize(policy_bytes)
					.context("invalid vtxo policy in round outputs")?,
				amount: Amount::from_sat(amount as u64),
			},
			unblinded_mailbox_id: unblinded_mailbox_id_str.map(|id| MailboxIdentifier::from_str(id))
				.transpose().context("invalid unblinded_mailbox_id in round outputs")?,
		});
	}

	let round_id = part_row.get::<_, Option<&str>>("round_id").map(|id|
		RoundId::from_str(id).context("invalid round id")
	).transpose()?;

	let unlock_preimage = UnlockPreimage::from_hex(part_row.get::<_, &str>("unlock_preimage"))
		.context("invalid unlock_preimage")?;
	let unlock_hash = UnlockHash::from_str(&part_row.get::<_, &str>("unlock_hash"))
		.context("invalid unlock_hash")?;
	ensure!(UnlockHash::hash(&unlock_preimage) == unlock_hash,
		"unlock_preimage does not match unlock_hash {}", unlock_hash,
	);

	let forfeited_at = part_row.get::<_, Option<PgTimestamp>>("forfeited_at").map(|t| t.0);
	let scheduled_height = part_row.get::<_, Option<i32>>("scheduled_height")
		.map(|h| BlockHeight::try_from(h).context("invalid scheduled_height in db"))
		.transpose()?;
	let user_agent = part_row.get::<_, Option<String>>("user_agent");
	let cosigner_strategy = part_row.get::<_, Option<&str>>("cosigner_strategy")
		.map(|s| {
			CosignerStrategy::deserialize_hex(s).context("invalid cosigner_strategy in db")
		})
		.transpose()?
		.unwrap_or_default();

	Ok(StoredRoundParticipation {
		unlock_preimage: Secret::new(unlock_preimage),
		unlock_hash,
		inputs,
		outputs,
		round_id,
		forfeited_at,
		scheduled_height,
		user_agent,
		cosigner_strategy,
	})
}

pub async fn set_round_id_for_participations(
	tx: &PgTransaction<'_>,
	unlock_hashes: impl IntoIterator<Item = UnlockHash>,
	round_txid: Txid,
) -> anyhow::Result<()> {
	let unlock_hash_strings = unlock_hashes.into_iter()
		.map(|h| h.to_string())
		.collect::<Vec<_>>();

	if unlock_hash_strings.is_empty() {
		return Ok(());
	}

	let stmt = tx.prepare_typed(
		"UPDATE round_participation SET round_id = $1 WHERE unlock_hash = ANY($2)",
		&[Type::TEXT, Type::TEXT_ARRAY]
	).await?;
	tx.execute(&stmt, &[&round_txid.to_string(), &unlock_hash_strings]).await?;

	Ok(())
}

