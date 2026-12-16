//!
//! VTXO policies
//! =============
//!
//! # Block height and block delta invariants
//!
//! Policy heights and deltas are `BlockHeight` (u32) and `BlockDelta`
//! (u16 range), but every value crossing a deserialization boundary (protocol
//! decode, gRPC ingress, JSON, postgres) must be validated through
//! [check_block_height] / [check_block_delta]. The `arithmetic_side_effects`
//! clippy lint enforces that interior arithmetic on these values goes through
//! `checked_*`/`saturating_*`/`wrapping_*`.
//!
//! The bounds (see [MAX_BLOCK_DELTA], [MAX_BLOCK_HEIGHT] and the
//! `const _: () = { ... }` block below):
//!
//! * Up to four policy deltas sum into a value that fits in `BlockDelta` (u16).
//!   This lets clause `block_delta` (relative locktime) fields hold any
//!   in-codebase composition without overflowing u16.
//! * Any chain tip plus up to four policy deltas stays below
//!   `LOCK_TIME_THRESHOLD`, so the result is always a valid absolute locktime
//!   height (and therefore `LockTime::from_height` succeeds).
//!
//! Today's maximum composition is two policy deltas (htlc-send clause's
//! `2 * exit_delta`, watchman `confirmed_at + 2 * exit_delta`, htlc-recv clause
//! and watchman `exit_delta + htlc_expiry_delta`); the extra 2x of headroom is
//! defensive so future operations can be added without retuning the bounds.

pub mod clause;
pub mod signing;

use std::fmt;
use std::str::FromStr;

use bitcoin::{Amount, ScriptBuf, TxOut, taproot};
use bitcoin::secp256k1::PublicKey;

use bitcoin_ext::{BlockDelta, BlockHeight, TaprootSpendInfoExt};

use crate::{SECP, musig };
use crate::lightning::PaymentHash;
use crate::tree::signed::UnlockHash;
use crate::vtxo::{HashDelaySignClause, TapScriptClause};
use crate::vtxo::policy::clause::{
	DelayedSignClause, DelayedTimelockSignClause, DelayedTimelockSignClause_v2,
	HashDelaySignClause_v0, HashDelaySignClause_v2, HashSignClause, HashSignClause_v0,
	TimelockSignClause, TimelockSignClause_v2, VtxoClause,
};

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("invalid policy data: {msg}")]
pub struct PolicyError {
	msg: &'static str,
}

impl PolicyError {
	fn new(msg: &'static str) -> Self {
		Self { msg }
	}
}

/// The VTXO policy has no single user public key.
///
/// Returned by operations that need the user key of a VTXO, like signing
/// forfeits or verifying attestations, when [VtxoPolicy::user_pubkey]
/// returns [None].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, thiserror::Error)]
#[error("VTXO policy has no user pubkey")]
pub struct NoUserPubkeyError;

/// The maximum value of a block delta accepted in policies.
///
/// Equals `u16::MAX / 4 = 16383` blocks, or roughly 114 days (~3.8 months).
pub const MAX_BLOCK_DELTA: BlockDelta = BlockDelta::new(u16::MAX / 4);

/// The maximum value of a block height accepted in policies.
///
/// Reserves enough headroom below [bitcoin::absolute::LOCK_TIME_THRESHOLD]
/// for any accepted height plus up to `4 * MAX_BLOCK_DELTA` of additional
/// blocks to still produce a valid absolute locktime height.
pub const MAX_BLOCK_HEIGHT: BlockHeight = BlockHeight::new(
	bitcoin::absolute::LOCK_TIME_THRESHOLD - 1 - 4 * MAX_BLOCK_DELTA.to_u32(),
);

const _: () = {
	// Up to four policy deltas fit in BlockDelta (u16).
	assert!(4 * MAX_BLOCK_DELTA.to_u32() <= u16::MAX as u32);
	// Any accepted height plus up to 4 deltas stays below LOCK_TIME_THRESHOLD.
	assert!((MAX_BLOCK_HEIGHT.to_u32() as u64) + 4 * (MAX_BLOCK_DELTA.to_u32() as u64)
		< (bitcoin::absolute::LOCK_TIME_THRESHOLD as u64));
};

/// Boundary check for a block delta arriving from an untrusted source (protocol
/// decode, gRPC, JSON, DB).
pub fn check_block_delta<T: TryInto<BlockDelta>>(v: T) -> Result<BlockDelta, PolicyError> {
	let v: BlockDelta = v.try_into()
		.map_err(|_| PolicyError::new("block delta out of u16 range"))?;
	if v > MAX_BLOCK_DELTA {
		Err(PolicyError::new("block delta exceeds maximum value"))
	} else {
		Ok(v)
	}
}

/// Boundary check for a block height arriving from an untrusted source.
pub fn check_block_height<T: TryInto<BlockHeight>>(v: T) -> Result<BlockHeight, PolicyError> {
	let v: BlockHeight = v.try_into()
		.map_err(|_| PolicyError::new("block height out of u32 range"))?;
	if v > MAX_BLOCK_HEIGHT {
		Err(PolicyError::new("block height exceeds maximum value"))
	} else {
		Ok(v)
	}
}

/// Trait for policy types that can be used in a Vtxo.
pub trait Policy: Clone + Send + Sync + 'static {
	fn policy_type(&self) -> VtxoPolicyKind;

	fn taproot(
		&self,
		server_pubkey: PublicKey,
		exit_delta: BlockDelta,
		expiry_height: BlockHeight,
	) -> taproot::TaprootSpendInfo;

	fn script_pubkey(
		&self,
		server_pubkey: PublicKey,
		exit_delta: BlockDelta,
		expiry_height: BlockHeight,
	) -> ScriptBuf {
		Policy::taproot(self, server_pubkey, exit_delta, expiry_height).script_pubkey()
	}

	fn txout(
		&self,
		amount: Amount,
		server_pubkey: PublicKey,
		exit_delta: BlockDelta,
		expiry_height: BlockHeight,
	) -> TxOut {
		TxOut {
			script_pubkey: Policy::script_pubkey(self, server_pubkey, exit_delta, expiry_height),
			value: amount,
		}
	}

	fn clauses(
		&self,
		exit_delta: BlockDelta,
		expiry_height: BlockHeight,
		server_pubkey: PublicKey,
	) -> Vec<VtxoClause>;
}

/// Type enum of [VtxoPolicy].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum VtxoPolicyKind {
	/// Standard VTXO output protected with a public key.
	Pubkey,
	/// A VTXO that represents an HTLC with the Ark server to send money.
	ServerHtlcSend,
	/// A VTXO that represents an HTLC with the Ark server to send money.
	#[allow(non_camel_case_types)]
	ServerHtlcSend_v0,
	/// A VTXO that represents an HTLC with the Ark server to receive money.
	ServerHtlcRecv,
	/// A VTXO that represents an HTLC with the Ark server to receive money.
	#[allow(non_camel_case_types)]
	ServerHtlcRecv_v0,
	/// A VTXO that represents an HTLC between two users.
	Htlc,
	/// Simple VTXO owned by the server key
	ServerOwned,
	/// A public policy that grants bitcoin back to the server after expiry
	/// It is used to construct checkpoint transactions
	Checkpoint,
	/// Server-only policy where coins can only be swept by the server after expiry.
	Expiry,
	/// hArk leaf output policy (intermediate outputs spent by leaf txs).
	HarkLeaf,
	/// hArk leaf output policy (intermediate outputs spent by leaf txs).
	#[allow(non_camel_case_types)]
	HarkLeaf_v0,
	/// hArk forfeit tx output policy
	HarkForfeit,
	/// hArk forfeit tx output policy
	#[allow(non_camel_case_types)]
	HarkForfeit_v0,
}

impl fmt::Display for VtxoPolicyKind {
	fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
		match self {
			Self::Pubkey => f.write_str("pubkey"),
			Self::ServerHtlcSend => f.write_str("server-htlc-send-v1"),
			Self::ServerHtlcRecv => f.write_str("server-htlc-receive-v1"),
			Self::ServerHtlcSend_v0 => f.write_str("server-htlc-send"),
			Self::ServerHtlcRecv_v0 => f.write_str("server-htlc-receive"),
			Self::Htlc => f.write_str("htlc"),
			Self::ServerOwned => f.write_str("server-owned"),
			Self::Checkpoint => f.write_str("checkpoint"),
			Self::Expiry => f.write_str("expiry"),
			Self::HarkLeaf => f.write_str("hark-leaf-v1"),
			Self::HarkLeaf_v0 => f.write_str("hark-leaf"),
			Self::HarkForfeit => f.write_str("hark-forfeit-v1"),
			Self::HarkForfeit_v0 => f.write_str("hark-forfeit"),
		}
	}
}

impl FromStr for VtxoPolicyKind {
	type Err = String;
	fn from_str(s: &str) -> Result<Self, Self::Err> {
		Ok(match s {
			"pubkey" => Self::Pubkey,
			"server-htlc-send-v1" => Self::ServerHtlcSend,
			"server-htlc-receive-v1" => Self::ServerHtlcRecv,
			"server-htlc-send" => Self::ServerHtlcSend_v0,
			"server-htlc-receive" => Self::ServerHtlcRecv_v0,
			"htlc" => Self::Htlc,
			"server-owned" => Self::ServerOwned,
			"checkpoint" => Self::Checkpoint,
			"expiry" => Self::Expiry,
			"hark-leaf-v1" => Self::HarkLeaf,
			"hark-leaf" => Self::HarkLeaf_v0,
			"hark-forfeit-v1" => Self::HarkForfeit,
			"hark-forfeit" => Self::HarkForfeit_v0,
			_ => return Err(format!("unknown VtxoPolicyKind: {}", s)),
		})
	}
}

impl serde::Serialize for VtxoPolicyKind {
	fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
		s.collect_str(self)
	}
}

impl<'de> serde::Deserialize<'de> for VtxoPolicyKind {
	fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
		struct Visitor;
		impl<'de> serde::de::Visitor<'de> for Visitor {
			type Value = VtxoPolicyKind;
			fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
				write!(f, "a VtxoPolicyKind")
			}
			fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
				VtxoPolicyKind::from_str(v).map_err(serde::de::Error::custom)
			}
		}
		d.deserialize_str(Visitor)
	}
}

/// Policy enabling VTXO protected with a public key.
///
/// This will build a taproot with 2 spending paths:
/// 1. The keyspend path allows Alice and Server to collaborate to spend
/// the VTXO.
///
/// 2. The script-spend path allows Alice to unilaterally spend the VTXO
/// after a delay.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PubkeyVtxoPolicy {
	pub user_pubkey: PublicKey,
}

impl From<PubkeyVtxoPolicy> for VtxoPolicy {
	fn from(policy: PubkeyVtxoPolicy) -> Self {
		Self::Pubkey(policy)
	}
}

impl PubkeyVtxoPolicy {
	/// Allows Alice to spend the VTXO after a delay.
	pub fn user_pubkey_claim_clause(&self, exit_delta: BlockDelta) -> DelayedSignClause {
		DelayedSignClause { pubkey: self.user_pubkey, block_delta: exit_delta }
	}

	pub fn clauses(&self, exit_delta: BlockDelta) -> Vec<VtxoClause> {
		vec![self.user_pubkey_claim_clause(exit_delta).into()]
	}

	pub fn taproot(
		&self,
		server_pubkey: PublicKey,
		exit_delta: BlockDelta,
	) -> taproot::TaprootSpendInfo {
		let combined_pk = musig::combine_keys([self.user_pubkey, server_pubkey])
			.x_only_public_key().0;

		let user_pubkey_claim_clause = self.user_pubkey_claim_clause(exit_delta);
		taproot::TaprootBuilder::new()
			.add_leaf(0, user_pubkey_claim_clause.tapscript()).unwrap()
			.finalize(&SECP, combined_pk).unwrap()
	}
}

/// Policy enabling server checkpoints
///
/// This will build a taproot with 2 clauses:
/// 1. The keyspend path allows Alice and Server to collaborate to spend
/// the checkpoint.
///
/// 2. The script-spend path allows Server to spend the checkpoint after
/// the expiry height.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CheckpointVtxoPolicy {
	pub user_pubkey: PublicKey,
}

impl From<CheckpointVtxoPolicy> for ServerVtxoPolicy {
	fn from(policy: CheckpointVtxoPolicy) -> Self {
		Self::Checkpoint(policy)
	}
}

impl CheckpointVtxoPolicy {
	/// Allows Server to spend the checkpoint after expiry height.
	pub fn server_sweeping_clause(
		&self,
		expiry_height: BlockHeight,
		server_pubkey: PublicKey,
	) -> TimelockSignClause {
		TimelockSignClause { pubkey: server_pubkey, timelock_height: expiry_height }
	}

	pub fn clauses(
		&self,
		expiry_height: BlockHeight,
		server_pubkey: PublicKey,
	) -> Vec<VtxoClause> {
		vec![self.server_sweeping_clause(expiry_height, server_pubkey).into()]
	}

	pub fn taproot(
		&self,
		server_pubkey: PublicKey,
		expiry_height: BlockHeight,
	) -> taproot::TaprootSpendInfo {
		let combined_pk = musig::combine_keys([self.user_pubkey, server_pubkey])
			.x_only_public_key().0;
		let server_sweeping_clause = self.server_sweeping_clause(expiry_height, server_pubkey);

		taproot::TaprootBuilder::new()
			.add_leaf(0, server_sweeping_clause.tapscript()).unwrap()
			.finalize(&SECP, combined_pk).unwrap()
	}
}

/// Server-only policy where coins can only be swept by the server after expiry.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ExpiryVtxoPolicy {
	pub internal_key: bitcoin::secp256k1::XOnlyPublicKey,
}

impl ExpiryVtxoPolicy {
	/// Creates a new expiry policy with the given internal key.
	pub fn new(internal_key: bitcoin::secp256k1::XOnlyPublicKey) -> Self {
		Self { internal_key }
	}

	/// Allows Server to spend after expiry height.
	pub fn server_sweeping_clause(
		&self,
		expiry_height: BlockHeight,
		server_pubkey: PublicKey,
	) -> TimelockSignClause {
		TimelockSignClause { pubkey: server_pubkey, timelock_height: expiry_height }
	}

	pub fn clauses(
		&self,
		expiry_height: BlockHeight,
		server_pubkey: PublicKey,
	) -> Vec<VtxoClause> {
		vec![self.server_sweeping_clause(expiry_height, server_pubkey).into()]
	}

	pub fn taproot(
		&self,
		server_pubkey: PublicKey,
		expiry_height: BlockHeight,
	) -> taproot::TaprootSpendInfo {
		let server_sweeping_clause = self.server_sweeping_clause(expiry_height, server_pubkey);

		taproot::TaprootBuilder::new()
			.add_leaf(0, server_sweeping_clause.tapscript()).unwrap()
			.finalize(&SECP, self.internal_key).unwrap()
	}
}

/// Policy for hArk leaf outputs (intermediate outputs spent by leaf txs).
///
/// These are the outputs that feed into the final leaf transactions in a signed
/// VTXO tree. They are locked by:
/// 1. An expiry clause allowing the server to sweep after expiry
/// 2. An unlock clause requiring a preimage and a signature from user+server
///
/// The internal key is set to the MuSig of user's VTXO key + server pubkey.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HarkLeafVtxoPolicy {
	pub user_pubkey: PublicKey,
	pub unlock_hash: UnlockHash,
}

impl HarkLeafVtxoPolicy {
	/// Creates the expiry clause allowing the server to sweep after expiry.
	pub fn expiry_clause(
		&self,
		expiry_height: BlockHeight,
		server_pubkey: PublicKey,
	) -> TimelockSignClause {
		TimelockSignClause { pubkey: server_pubkey, timelock_height: expiry_height }
	}

	/// Creates the unlock clause requiring a preimage and aggregate signature.
	pub fn unlock_clause(&self, server_pubkey: PublicKey) -> HashSignClause {
		let agg_pk = musig::combine_keys([self.user_pubkey, server_pubkey]);
		HashSignClause { pubkey: agg_pk, hash: self.unlock_hash }
	}

	/// Returns the clauses for this policy.
	pub fn clauses(
		&self,
		expiry_height: BlockHeight,
		server_pubkey: PublicKey,
	) -> Vec<VtxoClause> {
		vec![
			self.expiry_clause(expiry_height, server_pubkey).into(),
			self.unlock_clause(server_pubkey).into(),
		]
	}

	/// Build the taproot spend info for this policy.
	pub fn taproot(
		&self,
		server_pubkey: PublicKey,
		expiry_height: BlockHeight,
	) -> taproot::TaprootSpendInfo {
		let agg_pk = musig::combine_keys([self.user_pubkey, server_pubkey]);
		let expiry_clause = self.expiry_clause(expiry_height, server_pubkey);
		let unlock_clause = self.unlock_clause(server_pubkey);

		taproot::TaprootBuilder::new()
			.add_leaf(1, expiry_clause.tapscript()).unwrap()
			.add_leaf(1, unlock_clause.tapscript()).unwrap()
			.finalize(&SECP, agg_pk.x_only_public_key().0).unwrap()
	}
}

/// Policy for hArk leaf outputs (intermediate outputs spent by leaf txs).
///
/// These are the outputs that feed into the final leaf transactions in a signed
/// VTXO tree. They are locked by:
/// 1. An expiry clause allowing the server to sweep after expiry
/// 2. An unlock clause requiring a preimage and a signature from user+server
///
/// The internal key is set to the MuSig of user's VTXO key + server pubkey.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[allow(non_camel_case_types)]
pub struct HarkLeaf_v0_VtxoPolicy {
	pub user_pubkey: PublicKey,
	pub unlock_hash: UnlockHash,
}

impl HarkLeaf_v0_VtxoPolicy {
	/// Creates the expiry clause allowing the server to sweep after expiry.
	pub fn expiry_clause(
		&self,
		expiry_height: BlockHeight,
		server_pubkey: PublicKey,
	) -> TimelockSignClause {
		TimelockSignClause { pubkey: server_pubkey, timelock_height: expiry_height }
	}

	/// Creates the unlock clause requiring a preimage and aggregate signature.
	pub fn unlock_clause(&self, server_pubkey: PublicKey) -> HashSignClause_v0 {
		let agg_pk = musig::combine_keys([self.user_pubkey, server_pubkey]);
		HashSignClause_v0 { pubkey: agg_pk, hash: self.unlock_hash }
	}

	/// Returns the clauses for this policy.
	pub fn clauses(
		&self,
		expiry_height: BlockHeight,
		server_pubkey: PublicKey,
	) -> Vec<VtxoClause> {
		vec![
			self.expiry_clause(expiry_height, server_pubkey).into(),
			self.unlock_clause(server_pubkey).into(),
		]
	}

	/// Build the taproot spend info for this policy.
	pub fn taproot(
		&self,
		server_pubkey: PublicKey,
		expiry_height: BlockHeight,
	) -> taproot::TaprootSpendInfo {
		let agg_pk = musig::combine_keys([self.user_pubkey, server_pubkey]);
		let expiry_clause = self.expiry_clause(expiry_height, server_pubkey);
		let unlock_clause = self.unlock_clause(server_pubkey);

		taproot::TaprootBuilder::new()
			.add_leaf(1, expiry_clause.tapscript()).unwrap()
			.add_leaf(1, unlock_clause.tapscript()).unwrap()
			.finalize(&SECP, agg_pk.x_only_public_key().0).unwrap()
	}
}

/// Policy enabling outgoing Lightning payments.
///
/// This will build a taproot with 3 clauses:
/// 1. The keyspend path allows Alice and Server to collaborate to spend
/// the HTLC. The Server can use this path to revoke the HTLC if payment
/// failed
///
/// 2. The script-spend path contains one leaf that allows Server to spend
/// the HTLC after the exit delta, if it knows the preimage. Server can use
/// this path if Alice tries to spend using her clause.
///
/// 3. The second leaf allows Alice to spend the HTLC after its expiry
/// and with a delay. Alice must use this path if the server fails to
/// provide the preimage and refuse to revoke the HTLC. It will either
/// force the Server to reveal the preimage (by spending using her clause)
/// or give Alice her money back.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[allow(non_camel_case_types)]
pub struct ServerHtlcSend_v0_VtxoPolicy {
	pub user_pubkey: PublicKey,
	pub payment_hash: PaymentHash,
	pub htlc_expiry: BlockHeight,
}

impl From<ServerHtlcSend_v0_VtxoPolicy> for VtxoPolicy {
	fn from(policy: ServerHtlcSend_v0_VtxoPolicy) -> Self {
		Self::ServerHtlcSend_v0(policy)
	}
}

impl ServerHtlcSend_v0_VtxoPolicy {
	/// Allows Server to spend the HTLC after the delta, if it knows the
	/// preimage. Server can use this path if Alice tries to spend using her
	/// clause.
	pub fn server_reveals_preimage_clause(
		&self,
		server_pubkey: PublicKey,
		exit_delta: BlockDelta,
	) -> HashDelaySignClause_v0 {
		HashDelaySignClause_v0 {
			pubkey: server_pubkey,
			hash: self.payment_hash.to_sha256_hash(),
			block_delta: exit_delta
		}
	}

	/// Allows Alice to spend the HTLC after its expiry and with a delay.
	/// Alice must use this path if the server fails to provide the preimage
	/// and refuse to revoke the HTLC. It will either force the server to
	/// reveal the preimage (by spending using its clause) or give Alice her
	/// money back.
	pub fn user_claim_after_expiry_clause(
		&self,
		exit_delta: BlockDelta,
	) -> DelayedTimelockSignClause {
		DelayedTimelockSignClause {
			pubkey: self.user_pubkey,
			timelock_height: self.htlc_expiry,
			block_delta: exit_delta * 2,
		}
	}


	pub fn clauses(&self, exit_delta: BlockDelta, server_pubkey: PublicKey) -> Vec<VtxoClause> {
		vec![
			self.server_reveals_preimage_clause(server_pubkey, exit_delta).into(),
			self.user_claim_after_expiry_clause(exit_delta).into(),
		]
	}

	pub fn taproot(&self, server_pubkey: PublicKey, exit_delta: BlockDelta) -> taproot::TaprootSpendInfo {
		let server_reveals_preimage_clause = self.server_reveals_preimage_clause(server_pubkey, exit_delta);
		let user_claim_after_expiry_clause = self.user_claim_after_expiry_clause(exit_delta);

		let combined_pk = musig::combine_keys([self.user_pubkey, server_pubkey])
			.x_only_public_key().0;
		bitcoin::taproot::TaprootBuilder::new()
			.add_leaf(1, server_reveals_preimage_clause.tapscript()).unwrap()
			.add_leaf(1, user_claim_after_expiry_clause.tapscript()).unwrap()
			.finalize(&SECP, combined_pk).unwrap()
	}
}

/// Policy enabling outgoing Lightning payments.
///
/// This will build a taproot with 3 clauses:
/// 1. The keyspend path allows Alice and Server to collaborate to spend
/// the HTLC. The Server can use this path to revoke the HTLC if payment
/// failed
///
/// 2. The script-spend path contains one leaf that allows Server to spend
/// the HTLC after the exit delta, if it knows the preimage. Server can use
/// this path if Alice tries to spend using her clause.
///
/// 3. The second leaf allows Alice to spend the HTLC after its expiry
/// and with a delay. Alice must use this path if the server fails to
/// provide the preimage and refuse to revoke the HTLC. It will either
/// force the Server to reveal the preimage (by spending using her clause)
/// or give Alice her money back.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ServerHtlcSendVtxoPolicy {
	pub user_pubkey: PublicKey,
	pub payment_hash: PaymentHash,
	pub htlc_expiry: BlockHeight,
}

impl ServerHtlcSendVtxoPolicy {
	/// Allows Server to spend the HTLC after the delta, if it knows the
	/// preimage. Server can use this path if Alice tries to spend using her
	/// clause.
	pub fn server_reveals_preimage_clause(
		&self,
		server_pubkey: PublicKey,
		exit_delta: BlockDelta,
	) -> HashDelaySignClause {
		HashDelaySignClause {
			pubkey: server_pubkey,
			hash: self.payment_hash.to_sha256_hash(),
			block_delta: exit_delta
		}
	}

	/// Allows Alice to spend the HTLC after its expiry and with a delay.
	/// Alice must use this path if the server fails to provide the preimage
	/// and refuse to revoke the HTLC. It will either force the server to
	/// reveal the preimage (by spending using its clause) or give Alice her
	/// money back.
	pub fn user_claim_after_expiry_clause(
		&self,
		exit_delta: BlockDelta,
	) -> DelayedTimelockSignClause {
		DelayedTimelockSignClause {
			pubkey: self.user_pubkey,
			timelock_height: self.htlc_expiry,
			block_delta: exit_delta * 2,
		}
	}

	pub fn clauses(&self, exit_delta: BlockDelta, server_pubkey: PublicKey) -> Vec<VtxoClause> {
		vec![
			self.server_reveals_preimage_clause(server_pubkey, exit_delta).into(),
			self.user_claim_after_expiry_clause(exit_delta).into(),
		]
	}

	pub fn taproot(&self, server_pubkey: PublicKey, exit_delta: BlockDelta) -> taproot::TaprootSpendInfo {
		let server_reveals_preimage_clause = self.server_reveals_preimage_clause(server_pubkey, exit_delta);
		let user_claim_after_expiry_clause = self.user_claim_after_expiry_clause(exit_delta);

		let combined_pk = musig::combine_keys([self.user_pubkey, server_pubkey])
			.x_only_public_key().0;
		bitcoin::taproot::TaprootBuilder::new()
			.add_leaf(1, server_reveals_preimage_clause.tapscript()).unwrap()
			.add_leaf(1, user_claim_after_expiry_clause.tapscript()).unwrap()
			.finalize(&SECP, combined_pk).unwrap()
	}
}

impl From<ServerHtlcSendVtxoPolicy> for VtxoPolicy {
	fn from(policy: ServerHtlcSendVtxoPolicy) -> Self {
		Self::ServerHtlcSend(policy)
	}
}


/// Policy enabling incoming Lightning payments.
///
/// This will build a taproot with 3 clauses:
/// 1. The keyspend path allows Alice and Server to collaborate to spend
/// the HTLC. This is the expected path to be used. Server should only
/// accept to collaborate if Alice reveals the preimage.
///
/// 2. The script-spend path contains one leaf that allows Server to spend
/// the HTLC after the expiry, with an exit delta delay. Server can use
/// this path if Alice tries to spend the HTLC using the 3rd path after
/// the HTLC expiry
///
/// 3. The second leaf allows Alice to spend the HTLC if she knows the
/// preimage, but with a greater exit delta delay than server's clause.
/// Alice must use this path if she revealed the preimage but Server
/// refused to collaborate.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[allow(non_camel_case_types)]
pub struct ServerHtlcRecv_v0_VtxoPolicy {
	pub user_pubkey: PublicKey,
	pub payment_hash: PaymentHash,
	pub htlc_expiry_delta: BlockDelta,
	pub htlc_expiry: BlockHeight,
}

impl ServerHtlcRecv_v0_VtxoPolicy {
	/// Allows Alice to spend the HTLC if she knows the preimage, but with a
	/// greater exit delta delay than server's clause. Alice must use this
	/// path if she revealed the preimage but server refused to cosign
	/// claim VTXO.
	pub fn user_reveals_preimage_clause(&self, exit_delta: BlockDelta) -> HashDelaySignClause_v0 {
		HashDelaySignClause_v0 {
			pubkey: self.user_pubkey,
			hash: self.payment_hash.to_sha256_hash(),
			block_delta: self.htlc_expiry_delta + exit_delta,
		}
	}

	/// Allows Server to spend the HTLC after the HTLC expiry, with an exit
	/// delta delay. Server can use this path if Alice tries to spend the
	/// HTLC using her clause after the HTLC expiry.
	pub fn server_claim_after_expiry_clause(
		&self,
		server_pubkey: PublicKey,
		exit_delta: BlockDelta,
	) -> DelayedTimelockSignClause {
		DelayedTimelockSignClause {
			pubkey: server_pubkey,
			timelock_height: self.htlc_expiry,
			block_delta: exit_delta
		}
	}

	pub fn clauses(&self, exit_delta: BlockDelta, server_pubkey: PublicKey) -> Vec<VtxoClause> {
		vec![
			self.user_reveals_preimage_clause(exit_delta).into(),
			self.server_claim_after_expiry_clause(server_pubkey, exit_delta).into(),
		]
	}

	pub fn taproot(&self, server_pubkey: PublicKey, exit_delta: BlockDelta) -> taproot::TaprootSpendInfo {
		let server_claim_after_expiry_clause = self.server_claim_after_expiry_clause(server_pubkey, exit_delta);
		let user_reveals_preimage_clause = self.user_reveals_preimage_clause(exit_delta);

		let combined_pk = musig::combine_keys([self.user_pubkey, server_pubkey])
			.x_only_public_key().0;
		bitcoin::taproot::TaprootBuilder::new()
			.add_leaf(1, server_claim_after_expiry_clause.tapscript()).unwrap()
			.add_leaf(1, user_reveals_preimage_clause.tapscript()).unwrap()
			.finalize(&SECP, combined_pk).unwrap()
	}
}

impl From<ServerHtlcRecv_v0_VtxoPolicy> for VtxoPolicy {
	fn from(policy: ServerHtlcRecv_v0_VtxoPolicy) -> Self {
		Self::ServerHtlcRecv_v0(policy)
	}
}

/// Policy enabling incoming Lightning payments.
///
/// This will build a taproot with 3 clauses:
/// 1. The keyspend path allows Alice and Server to collaborate to spend
/// the HTLC. This is the expected path to be used. Server should only
/// accept to collaborate if Alice reveals the preimage.
///
/// 2. The script-spend path contains one leaf that allows Server to spend
/// the HTLC after the expiry, with an exit delta delay. Server can use
/// this path if Alice tries to spend the HTLC using the 3rd path after
/// the HTLC expiry
///
/// 3. The second leaf allows Alice to spend the HTLC if she knows the
/// preimage, but with a greater exit delta delay than server's clause.
/// Alice must use this path if she revealed the preimage but Server
/// refused to collaborate.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ServerHtlcRecvVtxoPolicy {
	pub user_pubkey: PublicKey,
	pub payment_hash: PaymentHash,
	pub htlc_expiry_delta: BlockDelta,
	pub htlc_expiry: BlockHeight,
}

impl ServerHtlcRecvVtxoPolicy {
	/// Allows Alice to spend the HTLC if she knows the preimage, but with a
	/// greater exit delta delay than server's clause. Alice must use this
	/// path if she revealed the preimage but server refused to cosign
	/// claim VTXO.
	pub fn user_reveals_preimage_clause(&self, exit_delta: BlockDelta) -> HashDelaySignClause {
		HashDelaySignClause {
			pubkey: self.user_pubkey,
			hash: self.payment_hash.to_sha256_hash(),
			block_delta: self.htlc_expiry_delta + exit_delta,
		}
	}

	/// Allows Server to spend the HTLC after the HTLC expiry, with an exit
	/// delta delay. Server can use this path if Alice tries to spend the
	/// HTLC using her clause after the HTLC expiry.
	pub fn server_claim_after_expiry_clause(
		&self,
		server_pubkey: PublicKey,
		exit_delta: BlockDelta,
	) -> DelayedTimelockSignClause {
		DelayedTimelockSignClause {
			pubkey: server_pubkey,
			timelock_height: self.htlc_expiry,
			block_delta: exit_delta
		}
	}

	pub fn clauses(&self, exit_delta: BlockDelta, server_pubkey: PublicKey) -> Vec<VtxoClause> {
		vec![
			self.user_reveals_preimage_clause(exit_delta).into(),
			self.server_claim_after_expiry_clause(server_pubkey, exit_delta).into(),
		]
	}

	pub fn taproot(&self, server_pubkey: PublicKey, exit_delta: BlockDelta) -> taproot::TaprootSpendInfo {
		let server_claim_after_expiry_clause = self.server_claim_after_expiry_clause(server_pubkey, exit_delta);
		let user_reveals_preimage_clause = self.user_reveals_preimage_clause(exit_delta);

		let combined_pk = musig::combine_keys([self.user_pubkey, server_pubkey])
			.x_only_public_key().0;
		bitcoin::taproot::TaprootBuilder::new()
			.add_leaf(1, server_claim_after_expiry_clause.tapscript()).unwrap()
			.add_leaf(1, user_reveals_preimage_clause.tapscript()).unwrap()
			.finalize(&SECP, combined_pk).unwrap()
	}
}

impl From<ServerHtlcRecvVtxoPolicy> for VtxoPolicy {
	fn from(policy: ServerHtlcRecvVtxoPolicy) -> Self {
		Self::ServerHtlcRecv(policy)
	}
}

/// Policy for an HTLC between two users, with the Ark server as a
/// neutral cosigner.
///
/// Unlike [ServerHtlcSendVtxoPolicy] and [ServerHtlcRecvVtxoPolicy], the Ark
/// server is not a party to this HTLC: the claim party can spend by revealing
/// the preimage and the refund party gets the money back after the HTLC
/// expiry. This lets third parties offer hash-locked contracts (e.g.
/// Lightning swaps) on an existing Ark server.
///
/// This will build a taproot with 5 spending paths:
///
/// 1. The keyspend path aggregates the claim, refund and server keys. It is
/// currently unused (a 3-of-3 cosign is difficult off-chain), but all
/// parties contribute to it so no single party can keyspend.
///
/// 2. A claim leaf that lets the claim party and the server cosign a spend
/// when the preimage is revealed. This is an aggregate key of the claim and
/// server keys behind a hash lock, without any timelock. Arkoor spends of the
/// HTLC by the claim party go through this leaf.
///
/// 3. A refund leaf that lets the refund party and the server cosign a spend
/// after the HTLC expiry. This is an aggregate key of the refund and server
/// keys behind an absolute timelock, without any relative timelock. Arkoor
/// spends of the HTLC by the refund party go through this leaf.
///
/// 4. A unilateral refund leaf that lets the refund party spend after the
/// HTLC expiry and one exit delta, without the server.
///
/// 5. A unilateral claim leaf that lets the claim party spend with the
/// preimage after the claim exit delta, without the server. The claim party
/// must exit early enough for this delay to pass before the HTLC expiry:
/// after the expiry the refund party can spend unilaterally too, and the
/// HTLC goes to whoever confirms first. In the terms of BOLT 2, the claim
/// party has a fulfillment deadline: the HTLC expiry minus the claim exit
/// delta and the time its exit takes to confirm.
///
/// In short, if Alice sends an HTLC to Bob (meaning Bob has the preimage), then
/// the following clauses exist
///
/// - A + B + S
/// - A + S + timeout
/// - B + S + preimage
/// - A + exit delta + timeout
/// - B + claim exit delta + preimage
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HtlcVtxoPolicy {
	/// Can spend by revealing the preimage.
	pub claim_pubkey: PublicKey,
	/// Gets refunded after `htlc_expiry`.
	pub refund_pubkey: PublicKey,
	pub payment_hash: PaymentHash,
	pub htlc_expiry: BlockHeight,
	/// The relative timelock of the unilateral claim clause.
	///
	/// This is the time the Ark server has to answer an exit of an HTLC that
	/// was already spent. It is set for each HTLC, apart from the exit delta
	/// of the VTXO.
	pub claim_exit_delta: BlockDelta,
}

impl HtlcVtxoPolicy {
	/// The aggregate key of the claim party and the server,
	/// used in the cosigned claim clause.
	pub fn claim_cosign_pubkey(&self, server_pubkey: PublicKey) -> PublicKey {
		musig::combine_keys([self.claim_pubkey, server_pubkey])
	}

	/// The aggregate key of the refund party and the server,
	/// used in the cosigned refund clause.
	pub fn refund_cosign_pubkey(&self, server_pubkey: PublicKey) -> PublicKey {
		musig::combine_keys([self.refund_pubkey, server_pubkey])
	}

	/// Allows the claim party and the server to cosign a spend by revealing
	/// the preimage, without any timelock. The server should only cosign
	/// this clause when shown a valid preimage.
	pub fn claim_cosign_clause(&self, server_pubkey: PublicKey) -> HashSignClause {
		HashSignClause {
			pubkey: self.claim_cosign_pubkey(server_pubkey),
			hash: self.payment_hash.to_sha256_hash(),
		}
	}

	/// Allows the refund party and the server to cosign a spend after the
	/// HTLC expiry. The server should only cosign this clause after the
	/// HTLC expiry.
	pub fn refund_cosign_clause(&self, server_pubkey: PublicKey) -> TimelockSignClause_v2 {
		TimelockSignClause_v2 {
			pubkey: self.refund_cosign_pubkey(server_pubkey),
			timelock_height: self.htlc_expiry,
		}
	}

	/// Allows the claim party to unilaterally spend the HTLC with the
	/// preimage, after the claim exit delta. The claim party must use this
	/// path if the server refuses to cosign the claim.
	pub fn claim_exit_clause(&self) -> HashDelaySignClause_v2 {
		HashDelaySignClause_v2 {
			pubkey: self.claim_pubkey,
			hash: self.payment_hash.to_sha256_hash(),
			block_delta: self.claim_exit_delta,
		}
	}

	/// Allows the refund party to unilaterally spend the HTLC after its
	/// expiry and one exit delta. The refund party must use this path if
	/// the server refuses to cosign the refund.
	pub fn refund_exit_clause(&self, exit_delta: BlockDelta) -> DelayedTimelockSignClause_v2 {
		DelayedTimelockSignClause_v2 {
			pubkey: self.refund_pubkey,
			timelock_height: self.htlc_expiry,
			block_delta: exit_delta,
		}
	}

	pub fn clauses(&self, exit_delta: BlockDelta, server_pubkey: PublicKey) -> Vec<VtxoClause> {
		vec![
			self.claim_cosign_clause(server_pubkey).into(),
			self.refund_cosign_clause(server_pubkey).into(),
			self.claim_exit_clause().into(),
			self.refund_exit_clause(exit_delta).into(),
		]
	}

	pub fn taproot(&self, server_pubkey: PublicKey, exit_delta: BlockDelta) -> taproot::TaprootSpendInfo {
		let combined_pk = musig::combine_keys(
			[self.claim_pubkey, self.refund_pubkey, server_pubkey],
		).x_only_public_key().0;
		bitcoin::taproot::TaprootBuilder::new()
			.add_leaf(2, self.claim_cosign_clause(server_pubkey).tapscript()).unwrap()
			.add_leaf(2, self.refund_cosign_clause(server_pubkey).tapscript()).unwrap()
			.add_leaf(2, self.claim_exit_clause().tapscript()).unwrap()
			.add_leaf(2, self.refund_exit_clause(exit_delta).tapscript()).unwrap()
			.finalize(&SECP, combined_pk).unwrap()
	}
}

impl From<HtlcVtxoPolicy> for VtxoPolicy {
	fn from(policy: HtlcVtxoPolicy) -> Self {
		Self::Htlc(policy)
	}
}

/// The server-only VTXO policy on hArk forfeit txs
///
/// This policy allows the server to claim the forfeited coins by revealing
/// the hArk unlock preimage or allow the user to recover its money in case
/// the server doesn't.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HarkForfeitVtxoPolicy {
	pub user_pubkey: PublicKey,
	pub unlock_hash: UnlockHash,
}

impl HarkForfeitVtxoPolicy {
	/// Server claims the forfeit revealing the unlock preimage
	pub fn server_claim_clause(
		&self,
		server_pubkey: PublicKey,
	) -> HashSignClause {
		HashSignClause {
			pubkey: server_pubkey,
			hash: self.unlock_hash,
		}
	}

	/// If the server doesn't reveal the preimage, the user can claim the funds
	pub fn user_exit_clause(
		&self,
		exit_delta: BlockDelta,
	) -> DelayedSignClause {
		DelayedSignClause {
			pubkey: self.user_pubkey,
			block_delta: exit_delta
		}
	}

	pub fn clauses(&self, exit_delta: BlockDelta, server_pubkey: PublicKey) -> Vec<VtxoClause> {
		vec![
			self.server_claim_clause(server_pubkey).into(),
			self.user_exit_clause(exit_delta).into(),
		]
	}

	pub fn taproot(
		&self,
		server_pubkey: PublicKey,
		exit_delta: BlockDelta,
	) -> taproot::TaprootSpendInfo {
		let server_claim_clause = self.server_claim_clause(server_pubkey);
		let user_exit_clause = self.user_exit_clause(exit_delta);

		let combined_pk = musig::combine_keys([self.user_pubkey, server_pubkey])
			.x_only_public_key().0;
		bitcoin::taproot::TaprootBuilder::new()
			.add_leaf(1, server_claim_clause.tapscript()).unwrap()
			.add_leaf(1, user_exit_clause.tapscript()).unwrap()
			.finalize(&SECP, combined_pk).unwrap()
	}
}

impl From<HarkForfeitVtxoPolicy> for ServerVtxoPolicy {
	fn from(v: HarkForfeitVtxoPolicy) -> Self {
	    ServerVtxoPolicy::HarkForfeit(v)
	}
}

/// The server-only VTXO policy on hArk forfeit txs
///
/// This policy allows the server to claim the forfeited coins by revealing
/// the hArk unlock preimage or allow the user to recover its money in case
/// the server doesn't.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[allow(non_camel_case_types)]
pub struct HarkForfeit_v0_VtxoPolicy {
	pub user_pubkey: PublicKey,
	pub unlock_hash: UnlockHash,
}

impl HarkForfeit_v0_VtxoPolicy {
	/// Server claims the forfeit revealing the unlock preimage
	pub fn server_claim_clause(
		&self,
		server_pubkey: PublicKey,
	) -> HashSignClause_v0 {
		HashSignClause_v0 {
			pubkey: server_pubkey,
			hash: self.unlock_hash,
		}
	}

	/// If the server doesn't reveal the preimage, the user can claim the funds
	pub fn user_exit_clause(
		&self,
		exit_delta: BlockDelta,
	) -> DelayedSignClause {
		DelayedSignClause {
			pubkey: self.user_pubkey,
			block_delta: exit_delta
		}
	}

	pub fn clauses(&self, exit_delta: BlockDelta, server_pubkey: PublicKey) -> Vec<VtxoClause> {
		vec![
			self.server_claim_clause(server_pubkey).into(),
			self.user_exit_clause(exit_delta).into(),
		]
	}

	pub fn taproot(
		&self,
		server_pubkey: PublicKey,
		exit_delta: BlockDelta,
	) -> taproot::TaprootSpendInfo {
		let server_claim_clause = self.server_claim_clause(server_pubkey);
		let user_exit_clause = self.user_exit_clause(exit_delta);

		let combined_pk = musig::combine_keys([self.user_pubkey, server_pubkey])
			.x_only_public_key().0;
		bitcoin::taproot::TaprootBuilder::new()
			.add_leaf(1, server_claim_clause.tapscript()).unwrap()
			.add_leaf(1, user_exit_clause.tapscript()).unwrap()
			.finalize(&SECP, combined_pk).unwrap()
	}
}

impl From<HarkForfeit_v0_VtxoPolicy> for ServerVtxoPolicy {
	fn from(v: HarkForfeit_v0_VtxoPolicy) -> Self {
	    ServerVtxoPolicy::HarkForfeit_v0(v)
	}
}

/// User-facing VTXO output policy.
///
/// Most variants have an associated user public key, accessible via the
/// `user_pubkey()` method. These policies are used in protocol messages and by clients.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum VtxoPolicy {
	/// Standard VTXO output protected with a public key.
	///
	/// This can be the result of either:
	/// - a board
	/// - a round
	/// - an arkoor tx
	/// - change from a LN payment
	Pubkey(PubkeyVtxoPolicy),
	/// A VTXO that represents an HTLC with the Ark server to send money.
	ServerHtlcSend(ServerHtlcSendVtxoPolicy),
	/// A VTXO that represents an HTLC with the Ark server to send money.
	#[allow(non_camel_case_types)]
	ServerHtlcSend_v0(ServerHtlcSend_v0_VtxoPolicy),
	/// A VTXO that represents an HTLC with the Ark server to receive money.
	ServerHtlcRecv(ServerHtlcRecvVtxoPolicy),
	/// A VTXO that represents an HTLC with the Ark server to receive money.
	#[allow(non_camel_case_types)]
	ServerHtlcRecv_v0(ServerHtlcRecv_v0_VtxoPolicy),
	/// A VTXO that represents an HTLC between two users, with the Ark server
	/// as a neutral cosigner.
	Htlc(HtlcVtxoPolicy),
}

impl VtxoPolicy {
	pub fn new_pubkey(user_pubkey: PublicKey) -> Self {
		Self::Pubkey(PubkeyVtxoPolicy { user_pubkey })
	}

	pub fn new_server_htlc_send(
		user_pubkey: PublicKey,
		payment_hash: PaymentHash,
		htlc_expiry: BlockHeight,
	) -> Self {
		Self::ServerHtlcSend(ServerHtlcSendVtxoPolicy { user_pubkey, payment_hash, htlc_expiry })
	}

	/// Creates a new htlc from server to client
	/// - user_pubkey: A public key owned by the client
	/// - payment_hash: The payment hash, the client can claim the HTLC
	/// by revealing the corresponding pre-image
	/// - htlc_expiry: An absolute blockheight at which the HTLC expires
	/// - htlc_expiry_delta: A safety margin for the server. If the user
	/// tries to exit after time-out the server will have at-least
	/// `htlc_expiry_delta` blocks to claim the payment
	pub fn new_server_htlc_recv(
		user_pubkey: PublicKey,
		payment_hash: PaymentHash,
		htlc_expiry: BlockHeight,
		htlc_expiry_delta: BlockDelta,
	) -> Self {
		Self::ServerHtlcRecv(ServerHtlcRecvVtxoPolicy {
			user_pubkey, payment_hash, htlc_expiry, htlc_expiry_delta,
		})
	}

	/// Creates a new HTLC between two users
	/// - claim_pubkey: A key owned by the party that can claim the HTLC by
	/// revealing the pre-image
	/// - refund_pubkey: A key owned by the party that gets refunded after
	/// the HTLC expires
	/// - payment_hash: The payment hash of the HTLC
	/// - htlc_expiry: An absolute blockheight at which the HTLC expires,
	/// must be non-zero
	/// - claim_exit_delta: The number of blocks the claim party has to wait
	/// before it can claim the HTLC without the server, must be non-zero
	pub fn new_htlc(
		claim_pubkey: PublicKey,
		refund_pubkey: PublicKey,
		payment_hash: PaymentHash,
		htlc_expiry: BlockHeight,
		claim_exit_delta: BlockDelta,
	) -> Result<Self, PolicyError> {
		if htlc_expiry == BlockHeight::ZERO {
			return Err(PolicyError::new("htlc expiry height must be non-zero"));
		}
		if claim_exit_delta == BlockDelta::ZERO {
			return Err(PolicyError::new("htlc claim exit delta must be non-zero"));
		}
		Ok(Self::Htlc(HtlcVtxoPolicy {
			claim_pubkey, refund_pubkey, payment_hash, htlc_expiry, claim_exit_delta,
		}))
	}

	pub fn as_pubkey(&self) -> Option<&PubkeyVtxoPolicy> {
		match self {
			Self::Pubkey(v) => Some(v),
			_ => None,
		}
	}

	pub fn as_server_htlc_send(&self) -> Option<&ServerHtlcSendVtxoPolicy> {
		match self {
			Self::ServerHtlcSend(v) => Some(v),
			_ => None,
		}
	}

	pub fn as_server_htlc_recv(&self) -> Option<&ServerHtlcRecvVtxoPolicy> {
		match self {
			Self::ServerHtlcRecv(v) => Some(v),
			_ => None,
		}
	}

	pub fn as_htlc(&self) -> Option<&HtlcVtxoPolicy> {
		match self {
			Self::Htlc(v) => Some(v),
			_ => None,
		}
	}

	/// The policy type id.
	pub fn policy_type(&self) -> VtxoPolicyKind {
		match self {
			Self::Pubkey { .. } => VtxoPolicyKind::Pubkey,
			Self::ServerHtlcSend { .. } => VtxoPolicyKind::ServerHtlcSend,
			Self::ServerHtlcRecv { .. } => VtxoPolicyKind::ServerHtlcRecv,
			Self::ServerHtlcSend_v0 { .. } => VtxoPolicyKind::ServerHtlcSend_v0,
			Self::ServerHtlcRecv_v0 { .. } => VtxoPolicyKind::ServerHtlcRecv_v0,
			Self::Htlc { .. } => VtxoPolicyKind::Htlc,
		}
	}

	/// Whether a [Vtxo](crate::Vtxo) with this output can be spent in an arkoor tx.
	pub fn is_arkoor_compatible(&self) -> bool {
		match self {
			Self::Pubkey { .. } => true,
			Self::ServerHtlcSend { .. } => false,
			Self::ServerHtlcRecv { .. } => false,
			Self::ServerHtlcSend_v0 { .. } => false,
			Self::ServerHtlcRecv_v0 { .. } => false,
			// only spendable through the dedicated htlc claim/refund RPCs,
			// which cosign through the htlc script clauses
			Self::Htlc { .. } => false,
		}
	}

	/// The public key used to cosign arkoor txs spending a [Vtxo](crate::Vtxo)
	/// with this output.
	/// Returns [None] for HTLC policies.
	pub fn arkoor_pubkey(&self) -> Option<PublicKey> {
		match self {
			Self::Pubkey(PubkeyVtxoPolicy { user_pubkey }) => Some(*user_pubkey),
			Self::ServerHtlcSend { .. } => None,
			Self::ServerHtlcRecv { .. } => None,
			Self::ServerHtlcSend_v0 { .. } => None,
			Self::ServerHtlcRecv_v0 { .. } => None,
			Self::Htlc { .. } => None,
		}
	}

	/// Returns the user pubkey associated with this policy.
	///
	/// Returns [None] for policies that have no single user key.
	pub fn user_pubkey(&self) -> Option<PublicKey> {
		match self {
			Self::Pubkey(PubkeyVtxoPolicy { user_pubkey }) => Some(*user_pubkey),
			Self::ServerHtlcSend(ServerHtlcSendVtxoPolicy { user_pubkey, .. }) => Some(*user_pubkey),
			Self::ServerHtlcRecv(ServerHtlcRecvVtxoPolicy { user_pubkey, .. }) => Some(*user_pubkey),
			Self::ServerHtlcSend_v0(ServerHtlcSend_v0_VtxoPolicy { user_pubkey, .. }) => Some(*user_pubkey),
			Self::ServerHtlcRecv_v0(ServerHtlcRecv_v0_VtxoPolicy { user_pubkey, .. }) => Some(*user_pubkey),
			// an htlc has two users (claim and refund party), there is no single owner
			Self::Htlc { .. } => None,
		}
	}

	pub fn taproot(
		&self,
		server_pubkey: PublicKey,
		exit_delta: BlockDelta,
		expiry_height: BlockHeight,
	) -> taproot::TaprootSpendInfo {
		let _ = expiry_height; // not used by user-facing policies
		match self {
			Self::Pubkey(policy) => policy.taproot(server_pubkey, exit_delta),
			Self::ServerHtlcSend(policy) => policy.taproot(server_pubkey, exit_delta),
			Self::ServerHtlcRecv(policy) => policy.taproot(server_pubkey, exit_delta),
			Self::ServerHtlcSend_v0(policy) => policy.taproot(server_pubkey, exit_delta),
			Self::ServerHtlcRecv_v0(policy) => policy.taproot(server_pubkey, exit_delta),
			Self::Htlc(policy) => policy.taproot(server_pubkey, exit_delta),
		}
	}

	pub fn script_pubkey(
		&self,
		server_pubkey: PublicKey,
		exit_delta: BlockDelta,
		expiry_height: BlockHeight,
	) -> ScriptBuf {
		self.taproot(server_pubkey, exit_delta, expiry_height).script_pubkey()
	}

	pub(crate) fn txout(
		&self,
		amount: Amount,
		server_pubkey: PublicKey,
		exit_delta: BlockDelta,
		expiry_height: BlockHeight,
	) -> TxOut {
		TxOut {
			value: amount,
			script_pubkey: self.script_pubkey(server_pubkey, exit_delta, expiry_height),
		}
	}

	pub fn clauses(
		&self,
		exit_delta: BlockDelta,
		_expiry_height: BlockHeight,
		server_pubkey: PublicKey,
	) -> Vec<VtxoClause> {
		match self {
			Self::Pubkey(policy) => policy.clauses(exit_delta),
			Self::ServerHtlcSend(policy) => policy.clauses(exit_delta, server_pubkey),
			Self::ServerHtlcRecv(policy) => policy.clauses(exit_delta, server_pubkey),
			Self::ServerHtlcSend_v0(policy) => policy.clauses(exit_delta, server_pubkey),
			Self::ServerHtlcRecv_v0(policy) => policy.clauses(exit_delta, server_pubkey),
			Self::Htlc(policy) => policy.clauses(exit_delta, server_pubkey),
		}
	}
}

/// Server-internal VTXO policy.
///
/// This is a superset of [VtxoPolicy] used by the server for internal tracking.
/// Includes policies without user public keys.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ServerVtxoPolicy {
	/// Wraps any user-facing policy.
	User(VtxoPolicy),
	/// Simple output owned only by the server key
	ServerOwned,
	/// A policy which returns all coins to the server after expiry.
	Checkpoint(CheckpointVtxoPolicy),
	/// Server-only policy where coins can only be swept by the server after expiry.
	Expiry(ExpiryVtxoPolicy),
	/// hArk leaf output policy (intermediate outputs spent by leaf txs).
	HarkLeaf(HarkLeafVtxoPolicy),
	/// hArk leaf output policy (intermediate outputs spent by leaf txs).
	#[allow(non_camel_case_types)]
	HarkLeaf_v0(HarkLeaf_v0_VtxoPolicy),
	/// hArk forfeit tx output policy
	HarkForfeit(HarkForfeitVtxoPolicy),
	/// hArk forfeit tx output policy
	#[allow(non_camel_case_types)]
	HarkForfeit_v0(HarkForfeit_v0_VtxoPolicy),
}

impl From<VtxoPolicy> for ServerVtxoPolicy {
	fn from(p: VtxoPolicy) -> Self {
		Self::User(p)
	}
}

impl From<HarkLeafVtxoPolicy> for ServerVtxoPolicy {
	fn from(p: HarkLeafVtxoPolicy) -> Self {
		Self::HarkLeaf(p)
	}
}

impl From<HarkLeaf_v0_VtxoPolicy> for ServerVtxoPolicy {
	fn from(p: HarkLeaf_v0_VtxoPolicy) -> Self {
		Self::HarkLeaf_v0(p)
	}
}

impl ServerVtxoPolicy {
	pub fn new_server_owned() -> Self {
		Self::ServerOwned
	}

	pub fn new_checkpoint(user_pubkey: PublicKey) -> Self {
		Self::Checkpoint(CheckpointVtxoPolicy { user_pubkey })
	}

	pub fn new_expiry(internal_key: bitcoin::secp256k1::XOnlyPublicKey) -> Self {
		Self::Expiry(ExpiryVtxoPolicy { internal_key })
	}

	pub fn new_hark_leaf(user_pubkey: PublicKey, unlock_hash: UnlockHash) -> Self {
		Self::HarkLeaf(HarkLeafVtxoPolicy { user_pubkey, unlock_hash })
	}

	pub fn new_hark_leaf_v0(user_pubkey: PublicKey, unlock_hash: UnlockHash) -> Self {
		Self::HarkLeaf_v0(HarkLeaf_v0_VtxoPolicy { user_pubkey, unlock_hash })
	}

	pub fn new_hark_forfeit(user_pubkey: PublicKey, unlock_hash: UnlockHash) -> Self {
		Self::HarkForfeit(HarkForfeitVtxoPolicy { user_pubkey, unlock_hash })
	}

	/// The policy type id.
	pub fn policy_type(&self) -> VtxoPolicyKind {
		match self {
			Self::User(p) => p.policy_type(),
			Self::ServerOwned => VtxoPolicyKind::ServerOwned,
			Self::Checkpoint { .. } => VtxoPolicyKind::Checkpoint,
			Self::Expiry { .. } => VtxoPolicyKind::Expiry,
			Self::HarkLeaf { .. } => VtxoPolicyKind::HarkLeaf,
			Self::HarkLeaf_v0 { .. } => VtxoPolicyKind::HarkLeaf_v0,
			Self::HarkForfeit { .. } => VtxoPolicyKind::HarkForfeit,
			Self::HarkForfeit_v0 { .. } => VtxoPolicyKind::HarkForfeit_v0,
		}
	}

	/// Whether a [Vtxo](crate::Vtxo) with this output can be spent in an arkoor tx.
	pub fn is_arkoor_compatible(&self) -> bool {
		match self {
			Self::User(p) => p.is_arkoor_compatible(),
			Self::ServerOwned => false,
			Self::Checkpoint { .. } => true,
			Self::Expiry { .. } => false,
			Self::HarkLeaf { .. } => false,
			Self::HarkLeaf_v0 { .. } => false,
			Self::HarkForfeit { .. } => false,
			Self::HarkForfeit_v0 { .. } => false,
		}
	}

	/// Returns the user pubkey if this policy has one.
	pub fn user_pubkey(&self) -> Option<PublicKey> {
		match self {
			Self::User(p) => p.user_pubkey(),
			Self::ServerOwned => None,
			Self::Checkpoint(CheckpointVtxoPolicy { user_pubkey }) => Some(*user_pubkey),
			Self::Expiry { .. } => None,
			Self::HarkLeaf(HarkLeafVtxoPolicy { user_pubkey, .. }) => Some(*user_pubkey),
			Self::HarkLeaf_v0(HarkLeaf_v0_VtxoPolicy { user_pubkey, .. }) => Some(*user_pubkey),
			Self::HarkForfeit(HarkForfeitVtxoPolicy { user_pubkey, .. }) => Some(*user_pubkey),
			Self::HarkForfeit_v0(HarkForfeit_v0_VtxoPolicy { user_pubkey, .. }) => Some(*user_pubkey),
		}
	}

	pub fn taproot(
		&self,
		server_pubkey: PublicKey,
		exit_delta: BlockDelta,
		expiry_height: BlockHeight,
	) -> taproot::TaprootSpendInfo {
		match self {
			Self::User(p) => p.taproot(server_pubkey, exit_delta, expiry_height),
			Self::ServerOwned => {
				taproot::TaprootBuilder::new()
					.finalize(&SECP, server_pubkey.x_only_public_key().0).unwrap()
			},
			Self::Checkpoint(policy) => policy.taproot(server_pubkey, expiry_height),
			Self::Expiry(policy) => policy.taproot(server_pubkey, expiry_height),
			Self::HarkLeaf(policy) => policy.taproot(server_pubkey, expiry_height),
			Self::HarkLeaf_v0(policy) => policy.taproot(server_pubkey, expiry_height),
			Self::HarkForfeit(policy) => policy.taproot(server_pubkey, exit_delta),
			Self::HarkForfeit_v0(policy) => policy.taproot(server_pubkey, exit_delta),
		}
	}

	pub fn script_pubkey(
		&self,
		server_pubkey: PublicKey,
		exit_delta: BlockDelta,
		expiry_height: BlockHeight,
	) -> ScriptBuf {
		self.taproot(server_pubkey, exit_delta, expiry_height).script_pubkey()
	}

	pub fn clauses(
		&self,
		exit_delta: BlockDelta,
		expiry_height: BlockHeight,
		server_pubkey: PublicKey,
	) -> Vec<VtxoClause> {
		match self {
			Self::User(p) => p.clauses(exit_delta, expiry_height, server_pubkey),
			Self::ServerOwned => vec![], // only keyspend
			Self::Checkpoint(policy) => policy.clauses(expiry_height, server_pubkey),
			Self::Expiry(policy) => policy.clauses(expiry_height, server_pubkey),
			Self::HarkLeaf(policy) => policy.clauses(expiry_height, server_pubkey),
			Self::HarkLeaf_v0(policy) => policy.clauses(expiry_height, server_pubkey),
			Self::HarkForfeit(policy) => policy.clauses(exit_delta, server_pubkey),
			Self::HarkForfeit_v0(policy) => policy.clauses(exit_delta, server_pubkey),
		}
	}

	/// Check whether this is a user policy
	pub fn is_user_policy(&self) -> bool {
		matches!(self, ServerVtxoPolicy::User(_))
	}

	/// Try to convert to a user policy if it is one
	pub fn into_user_policy(self) -> Option<VtxoPolicy> {
		match self {
			ServerVtxoPolicy::User(p) => Some(p),
			_ => None,
		}
	}
}

impl Policy for VtxoPolicy {
	fn policy_type(&self) -> VtxoPolicyKind {
		VtxoPolicy::policy_type(self)
	}

	fn taproot(
		&self,
		server_pubkey: PublicKey,
		exit_delta: BlockDelta,
		expiry_height: BlockHeight,
	) -> taproot::TaprootSpendInfo {
		VtxoPolicy::taproot(self, server_pubkey, exit_delta, expiry_height)
	}

	fn clauses(
		&self,
		exit_delta: BlockDelta,
		expiry_height: BlockHeight,
		server_pubkey: PublicKey,
	) -> Vec<VtxoClause> {
		VtxoPolicy::clauses(self, exit_delta, expiry_height, server_pubkey)
	}
}

impl Policy for ServerVtxoPolicy {
	fn policy_type(&self) -> VtxoPolicyKind {
		ServerVtxoPolicy::policy_type(self)
	}

	fn taproot(
		&self,
		server_pubkey: PublicKey,
		exit_delta: BlockDelta,
		expiry_height: BlockHeight,
	) -> taproot::TaprootSpendInfo {
		ServerVtxoPolicy::taproot(self, server_pubkey, exit_delta, expiry_height)
	}

	fn clauses(
		&self,
		exit_delta: BlockDelta,
		expiry_height: BlockHeight,
		server_pubkey: PublicKey,
	) -> Vec<VtxoClause> {
		ServerVtxoPolicy::clauses(self, exit_delta, expiry_height, server_pubkey)
	}
}

#[cfg(test)]
mod tests {
	use std::str::FromStr;

	use bitcoin::hashes::{sha256, Hash};
	use bitcoin::key::Keypair;
	use bitcoin::sighash::{self, SighashCache};
	use bitcoin::{
		Amount, OutPoint, ScriptBuf, Sequence, TxIn, TxOut, Txid, Witness, XOnlyPublicKey,
	};
	use bitcoin::taproot::{self, TapLeafHash};
	use bitcoin_ext::{TaprootSpendInfoExt, fee};

	use crate::{ProtocolEncoding, SECP, musig};
	use crate::test_util::verify_tx;
	use crate::vtxo::policy::clause::TapScriptClause;

	use super::*;

	lazy_static! {
		static ref USER_KEYPAIR: Keypair = Keypair::from_str("5255d132d6ec7d4fc2a41c8f0018bb14343489ddd0344025cc60c7aa2b3fda6a").unwrap();
		static ref SERVER_KEYPAIR: Keypair = Keypair::from_str("1fb316e653eec61de11c6b794636d230379509389215df1ceb520b65313e5426").unwrap();
		static ref CLAIM_KEYPAIR: Keypair = Keypair::from_str("8c74781b57b0f1f27e2503849da6e77a3ffb0eb002cc0d6ed6db8b28ecd0ba22").unwrap();
		static ref REFUND_KEYPAIR: Keypair = Keypair::from_str("d8ec33f0846f6a92e0c14038aa5a86e57adb2b5c9e04e63c53a15fbcfc9b2f74").unwrap();
	}

	fn transaction() -> bitcoin::Transaction {
		let address = bitcoin::Address::from_str("tb1q00h5delzqxl7xae8ufmsegghcl4jwfvdnd8530")
			.unwrap().assume_checked();

		bitcoin::Transaction {
			version: bitcoin::transaction::Version(3),
			lock_time: bitcoin::absolute::LockTime::ZERO,
			input: vec![],
			output: vec![TxOut {
				script_pubkey: address.script_pubkey(),
				value: Amount::from_sat(900_000),
			}, fee::fee_anchor()]
		}
	}

	#[test]
	fn test_hark_leaf_vtxo_policy_unlock_clause() {
		let preimage = [0u8; 32];
		let unlock_hash = sha256::Hash::hash(&preimage);

		let policy = HarkLeafVtxoPolicy {
			user_pubkey: USER_KEYPAIR.public_key(),
			unlock_hash,
		};

		let expiry_height = BlockHeight::new(100_000);

		// Build the taproot spend info using the policy
		let taproot = policy.taproot(SERVER_KEYPAIR.public_key(), expiry_height);
		let unlock_clause = policy.unlock_clause(SERVER_KEYPAIR.public_key());

		let tx_in = TxOut {
			script_pubkey: taproot.script_pubkey(),
			value: Amount::from_sat(1_000_000),
		};

		// Build the spending transaction
		let mut tx = transaction();
		tx.input.push(TxIn {
			previous_output: OutPoint::new(Txid::all_zeros(), 0),
			script_sig: ScriptBuf::default(),
			sequence: Sequence::ZERO,
			witness: Witness::new(),
		});

		// Get the control block for the unlock clause
		let cb = taproot
			.control_block(&(unlock_clause.tapscript(), taproot::LeafVersion::TapScript))
			.expect("script is in taproot");

		// Compute sighash
		let leaf_hash = TapLeafHash::from_script(
			&unlock_clause.tapscript(),
			taproot::LeafVersion::TapScript,
		);
		let mut shc = SighashCache::new(&tx);
		let sighash = shc.taproot_script_spend_signature_hash(
			0, &sighash::Prevouts::All(&[tx_in.clone()]), leaf_hash, sighash::TapSighashType::Default,
		).expect("all prevouts provided");

		// Create MuSig signature from user + server
		let (user_sec_nonce, user_pub_nonce) = musig::nonce_pair(&*USER_KEYPAIR);
		let (server_pub_nonce, server_part_sig) = musig::deterministic_partial_sign(
			&*SERVER_KEYPAIR,
			[USER_KEYPAIR.public_key()],
			&[&user_pub_nonce],
			sighash.to_byte_array(),
			None,
		);
		let agg_nonce = musig::nonce_agg(&[&user_pub_nonce, &server_pub_nonce]);

		let (_user_part_sig, final_sig) = musig::partial_sign(
			[USER_KEYPAIR.public_key(), SERVER_KEYPAIR.public_key()],
			agg_nonce,
			&*USER_KEYPAIR,
			user_sec_nonce,
			sighash.to_byte_array(),
			None,
			Some(&[&server_part_sig]),
		);
		let final_sig = final_sig.expect("should have final signature");

		tx.input[0].witness = unlock_clause.witness(&(final_sig, preimage), &cb);

		// Verify the transaction
		verify_tx(&[tx_in], 0, &tx).expect("unlock clause spending should be valid");
	}

	#[test]
	fn test_hark_leaf_vtxo_policy_expiry_clause() {
		let preimage = [0u8; 32];
		let unlock_hash = sha256::Hash::hash(&preimage);

		let policy = HarkLeafVtxoPolicy {
			user_pubkey: USER_KEYPAIR.public_key(),
			unlock_hash,
		};

		let expiry_height = BlockHeight::new(100);

		// Build the taproot spend info using the policy
		let taproot = policy.taproot(SERVER_KEYPAIR.public_key(), expiry_height);
		let expiry_clause = policy.expiry_clause(expiry_height, SERVER_KEYPAIR.public_key());

		let tx_in = TxOut {
			script_pubkey: taproot.script_pubkey(),
			value: Amount::from_sat(1_000_000),
		};

		// Build the spending transaction with locktime
		let mut tx = transaction();
		tx.lock_time = expiry_clause.locktime();
		tx.input.push(TxIn {
			previous_output: OutPoint::new(Txid::all_zeros(), 0),
			script_sig: ScriptBuf::default(),
			sequence: Sequence::ZERO,
			witness: Witness::new(),
		});

		// Get the control block for the expiry clause
		let cb = taproot
			.control_block(&(expiry_clause.tapscript(), taproot::LeafVersion::TapScript))
			.expect("script is in taproot");

		// Compute sighash
		let leaf_hash = TapLeafHash::from_script(
			&expiry_clause.tapscript(),
			taproot::LeafVersion::TapScript,
		);
		let mut shc = SighashCache::new(&tx);
		let sighash = shc.taproot_script_spend_signature_hash(
			0, &sighash::Prevouts::All(&[tx_in.clone()]), leaf_hash, sighash::TapSighashType::Default,
		).expect("all prevouts provided");

		// Server signs
		let signature = SECP.sign_schnorr(&sighash.into(), &*SERVER_KEYPAIR);

		tx.input[0].witness = expiry_clause.witness(&signature, &cb);

		// Verify the transaction
		verify_tx(&[tx_in], 0, &tx).expect("expiry clause spending should be valid");
	}

	#[test]
	fn htlc_policy_decoding_rejects_values_above_the_maximum() {
		let encoded_policy = |htlc_expiry: u32, htlc_expiry_delta: u16| {
			VtxoPolicy::new_server_htlc_recv(
				USER_KEYPAIR.public_key(),
				PaymentHash::from(sha256::Hash::hash(b"htlc")),
				BlockHeight::new(htlc_expiry),
				BlockDelta::new(htlc_expiry_delta),
			).serialize()
		};
		let max_height = MAX_BLOCK_HEIGHT.to_u32();
		let max_delta = MAX_BLOCK_DELTA.to_u16();

		VtxoPolicy::deserialize(&encoded_policy(max_height, max_delta))
			.expect("the maximum values are accepted");
		VtxoPolicy::deserialize(&encoded_policy(max_height + 1, max_delta))
			.expect_err("htlc_expiry above MAX_BLOCK_HEIGHT");
		VtxoPolicy::deserialize(&encoded_policy(max_height, max_delta + 1))
			.expect_err("htlc_expiry_delta above MAX_BLOCK_DELTA");
	}

	const HTLC_PREIMAGE: [u8; 32] = [7u8; 32];
	const HTLC_EXPIRY: BlockHeight = BlockHeight::new(100_000);
	const HTLC_EXIT_DELTA: BlockDelta = BlockDelta::new(24);
	const HTLC_CLAIM_EXIT_DELTA: BlockDelta = BlockDelta::new(18);

	fn htlc_policy() -> HtlcVtxoPolicy {
		HtlcVtxoPolicy {
			claim_pubkey: CLAIM_KEYPAIR.public_key(),
			refund_pubkey: REFUND_KEYPAIR.public_key(),
			payment_hash: crate::lightning::Preimage::from(HTLC_PREIMAGE).compute_payment_hash(),
			htlc_expiry: HTLC_EXPIRY,
			claim_exit_delta: HTLC_CLAIM_EXIT_DELTA,
		}
	}

	/// Prepare a spend of the given clause of the htlc policy taproot:
	/// returns the spent txout, the spending tx (locktime and sequence set,
	/// witness empty) and the sighash to sign.
	fn htlc_spend_setup<C: TapScriptClause>(
		clause: &C,
		locktime: Option<bitcoin::absolute::LockTime>,
		sequence: Sequence,
	) -> (TxOut, bitcoin::Transaction, taproot::ControlBlock, bitcoin::TapSighash) {
		let taproot = htlc_policy().taproot(SERVER_KEYPAIR.public_key(), HTLC_EXIT_DELTA);

		let tx_in = TxOut {
			script_pubkey: taproot.script_pubkey(),
			value: Amount::from_sat(1_000_000),
		};

		let mut tx = transaction();
		if let Some(lt) = locktime {
			tx.lock_time = lt;
		}
		tx.input.push(TxIn {
			previous_output: OutPoint::new(Txid::all_zeros(), 0),
			script_sig: ScriptBuf::default(),
			sequence: sequence,
			witness: Witness::new(),
		});

		let cb = taproot
			.control_block(&(clause.tapscript(), taproot::LeafVersion::TapScript))
			.expect("script is in taproot");

		let leaf_hash = TapLeafHash::from_script(
			&clause.tapscript(),
			taproot::LeafVersion::TapScript,
		);
		let mut shc = SighashCache::new(&tx);
		let sighash = shc.taproot_script_spend_signature_hash(
			0, &sighash::Prevouts::All(&[tx_in.clone()]), leaf_hash, sighash::TapSighashType::Default,
		).expect("all prevouts provided");

		(tx_in, tx, cb, sighash)
	}

	/// Create a full musig signature of the given sighash with the given
	/// user keypair and the server keypair, without any tweak (as used for
	/// the aggregate-key script clauses).
	fn htlc_cosign_signature(
		user_keypair: &Keypair,
		sighash: bitcoin::TapSighash,
	) -> bitcoin::secp256k1::schnorr::Signature {
		let (user_sec_nonce, user_pub_nonce) = musig::nonce_pair(user_keypair);
		let (server_pub_nonce, server_part_sig) = musig::deterministic_partial_sign(
			&*SERVER_KEYPAIR,
			[user_keypair.public_key()],
			&[&user_pub_nonce],
			sighash.to_byte_array(),
			None,
		);
		let agg_nonce = musig::nonce_agg(&[&user_pub_nonce, &server_pub_nonce]);

		let (_part_sig, final_sig) = musig::partial_sign(
			[user_keypair.public_key(), SERVER_KEYPAIR.public_key()],
			agg_nonce,
			user_keypair,
			user_sec_nonce,
			sighash.to_byte_array(),
			None,
			Some(&[&server_part_sig]),
		);
		final_sig.expect("should have final signature")
	}

	#[test]
	fn test_htlc_vtxo_policy_taproot_structure() {
		let policy = htlc_policy();
		let taproot = policy.taproot(SERVER_KEYPAIR.public_key(), HTLC_EXIT_DELTA);

		// The keyspend path aggregates the claim, refund and server keys,
		// so no single party can use it.
		let combined_pk = musig::combine_keys([
			CLAIM_KEYPAIR.public_key(),
			REFUND_KEYPAIR.public_key(),
			SERVER_KEYPAIR.public_key(),
		]).x_only_public_key().0;
		assert_eq!(taproot.internal_key(), combined_pk);

		// All four clause tapscripts are leaves of the taproot.
		let tapscripts = [
			policy.claim_cosign_clause(SERVER_KEYPAIR.public_key()).tapscript(),
			policy.refund_cosign_clause(SERVER_KEYPAIR.public_key()).tapscript(),
			policy.claim_exit_clause().tapscript(),
			policy.refund_exit_clause(HTLC_EXIT_DELTA).tapscript(),
		];
		for tapscript in tapscripts {
			// Every leaf is sane miniscript.
			miniscript::Miniscript::<XOnlyPublicKey, miniscript::Tap>::parse(&tapscript)
				.expect("htlc clause is not miniscript");
			assert!(taproot
				.control_block(&(tapscript, taproot::LeafVersion::TapScript))
				.is_some());
		}

		// The claim party waits its own delay, the refund party the exit
		// delta of the vtxo after the htlc expiry.
		let claim_exit = policy.claim_exit_clause();
		let refund_exit = policy.refund_exit_clause(HTLC_EXIT_DELTA);
		assert_eq!(claim_exit.block_delta, HTLC_CLAIM_EXIT_DELTA);
		assert_eq!(refund_exit.block_delta, HTLC_EXIT_DELTA);
		assert_eq!(refund_exit.timelock_height, policy.htlc_expiry);
	}

	#[test]
	fn test_htlc_vtxo_policy_claim_cosign_clause() {
		let policy = htlc_policy();
		let clause = policy.claim_cosign_clause(SERVER_KEYPAIR.public_key());

		// No timelocks on the cosigned claim clause.
		let (tx_in, mut tx, cb, sighash) = htlc_spend_setup(&clause, None, Sequence::ZERO);

		// The claim party and the server cosign and reveal the preimage.
		let signature = htlc_cosign_signature(&*CLAIM_KEYPAIR, sighash);
		tx.input[0].witness = clause.witness(&(signature, HTLC_PREIMAGE), &cb);

		verify_tx(&[tx_in], 0, &tx).expect("claim cosign clause spending should be valid");
	}

	#[test]
	fn test_htlc_vtxo_policy_refund_cosign_clause() {
		let policy = htlc_policy();
		let clause = policy.refund_cosign_clause(SERVER_KEYPAIR.public_key());

		// Absolute timelock, no relative timelock.
		let (tx_in, mut tx, cb, sighash) = htlc_spend_setup(
			&clause, Some(clause.locktime()), Sequence::ZERO,
		);

		// The refund party and the server cosign after the htlc expiry.
		let signature = htlc_cosign_signature(&*REFUND_KEYPAIR, sighash);
		tx.input[0].witness = clause.witness(&signature, &cb);

		verify_tx(&[tx_in], 0, &tx).expect("refund cosign clause spending should be valid");
	}

	#[test]
	fn test_htlc_vtxo_policy_claim_exit_clause() {
		let policy = htlc_policy();
		let clause = policy.claim_exit_clause();

		// Relative timelock of the claim exit delta.
		let (tx_in, mut tx, cb, sighash) = htlc_spend_setup(&clause, None, clause.sequence());

		// The claim party signs alone and reveals the preimage.
		let signature = SECP.sign_schnorr(&sighash.into(), &*CLAIM_KEYPAIR);
		tx.input[0].witness = clause.witness(&(signature, HTLC_PREIMAGE), &cb);

		verify_tx(&[tx_in], 0, &tx).expect("claim exit clause spending should be valid");
	}

	#[test]
	fn test_htlc_vtxo_policy_refund_exit_clause() {
		let policy = htlc_policy();
		let clause = policy.refund_exit_clause(HTLC_EXIT_DELTA);

		// Absolute timelock plus a relative timelock of one exit delta.
		let (tx_in, mut tx, cb, sighash) = htlc_spend_setup(
			&clause, Some(clause.locktime()), clause.sequence(),
		);

		// The refund party signs alone after the htlc expiry.
		let signature = SECP.sign_schnorr(&sighash.into(), &*REFUND_KEYPAIR);
		tx.input[0].witness = clause.witness(&signature, &cb);

		verify_tx(&[tx_in], 0, &tx).expect("refund exit clause spending should be valid");
	}
}
