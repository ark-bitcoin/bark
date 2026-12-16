//! Representations of VTXOs in an Ark.


// # The internal representation of VTXOs.
//
// The [Vtxo] type is a struct that exposes a public API through methods, but
// we have deliberately decided to hide all its internal representation from
// the user.
//
// ## Objectives
//
// The objectives of the internal structure of [Vtxo] are the following:
// - have a stable encoding and decoding through [ProtocolEncoding]
// - enable constructing all exit transactions required to perform a
//   unilateral exit for the VTXO
// - enable a user to validate that the exit transaction chain is safe,
//   meaning that there are no unexpected spend paths that could break
//   the exit. this means that
//   - all transitions between transactions (i.e. where a child spends its
//     parent) have only known spend paths and no malicious additional ones
//   - all outputs of all exit transactions are standard, so they can be
//     relayed on the public relay network
//   - the necessary fee anchors are in place to allow the user to fund his
//     exit
//
// ## Internal structure
//
// Each [Vtxo] has what we call a "chain anchor" and a "genesis". The chain
// anchor is the transaction that is to be confirmed on-chain to anchor the
// VTXO's existence into the chain. The genesis represents the data required
// to "conceive" the [Vtxo]'s UTXO on the chain, connected to the chain anchor.
// Conceptually, the genesis data consists of two main things:
// - the output policy data and input witness data for each transition.
//   This ensures we can validate the policy used for the transition and we have
//   the necessary data to satisfy it.
// - the additional output data to reconstruct the transactions in full
//   (since our own transition is just one of the outputs)
//
// Since an exit of N transactions has N times the tx construction data,
// but N+1 times the transition policy data, we decided to structure the
// genesis series as follows:
//
// The genesis consists of "genesis items", which contain:
// - the output policy of the previous output (of the parent)
// - the witness to satisfy this policy
// - the additional output data to construct an exit tx
//
// This means that
// - there are an equal number of genesis items as there are exit transactions
// - the first item will hold the output policy of the chain anchor
// - to construct the output of the exit tx at a certain level, we get the
//   output policy from the next genesis item
// - the last tx's output policy is not held in the genesis, but it is held as
//   the VTXO's own output policy

pub mod policy;
pub mod raw;
pub(crate) mod genesis;
mod validation;

pub use self::validation::VtxoValidationError;
pub use self::policy::{NoUserPubkeyError, Policy, VtxoPolicy, VtxoPolicyKind, ServerVtxoPolicy};
pub(crate) use self::genesis::{GenesisItem, GenesisTransition, ScriptArkoorGenesis};
pub use self::genesis::TransitionKind;

pub use self::policy::{
	PubkeyVtxoPolicy, CheckpointVtxoPolicy, ExpiryVtxoPolicy, HarkLeafVtxoPolicy,
	HarkLeaf_v0_VtxoPolicy, HtlcVtxoPolicy,
	ServerHtlcRecv_v0_VtxoPolicy, ServerHtlcSend_v0_VtxoPolicy, ServerHtlcRecvVtxoPolicy,
	ServerHtlcSendVtxoPolicy,
};
pub use self::policy::clause::{
	VtxoClause, DelayedSignClause, DelayedTimelockSignClause, DelayedTimelockSignClause_v2,
	HashDelaySignClause, HashDelaySignClause_v0, HashDelaySignClause_v2, TapScriptClause,
	TimelockSignClause_v2,
};

/// Type alias for a server-internal VTXO that may have policies without user pubkeys.
pub type ServerVtxo<G = Bare> = Vtxo<G, ServerVtxoPolicy>;

use std::borrow::Cow;
use std::iter::FusedIterator;
use std::{fmt, io};
use std::str::FromStr;

use bitcoin::{
	taproot, Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness
};
use bitcoin::absolute::LockTime;
use bitcoin::hashes::{sha256, Hash};
use bitcoin::secp256k1::{schnorr, PublicKey, XOnlyPublicKey};
use bitcoin::taproot::{
	TapNodeHash, TapTweakHash, TaprootMerkleBranch, TAPROOT_CONTROL_MAX_NODE_COUNT,
};

use bitcoin_ext::{fee, BlockDelta, BlockHeight, NonStandardOutput, TxOutExt, P2TR_DUST, P2TR_DUST_SAT};

use crate::vtxo::policy::{
	check_block_delta, check_block_height, HarkForfeitVtxoPolicy, HarkForfeit_v0_VtxoPolicy,
};
use crate::encode::{
	LengthPrefixedVector, MAX_VEC_SIZE, OversizedVectorError, ProtocolDecodingError,
	ProtocolEncoding, ReadExt, WriteExt,
};
use crate::lightning::PaymentHash;
use crate::tree::signed::{UnlockHash, UnlockPreimage};

/// VTXO dust is the same as [P2TR_DUST_SAT] because all outputs are P2TR
pub const VTXO_DUST_SAT: u64 = P2TR_DUST_SAT;
/// VTXO dust is the same as [P2TR_DUST] because all outputs are P2TR
pub const VTXO_DUST: Amount = P2TR_DUST;

/// The current version of the vtxo encoding.
const VTXO_ENCODING_VERSION: u16 = 2;
/// The version before a fee amount was added to each genesis item.
const VTXO_NO_FEE_AMOUNT_VERSION: u16 = 1;


#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
#[error("failed to parse vtxo id, must be 36 bytes")]
pub struct VtxoIdParseError;

/// Reason a [Vtxo] failed the [Vtxo::check_standard] check.
///
/// A VTXO is standard if and only if every output in its exit chain — its
/// own output plus all sibling outputs of every exit transaction — uses a
/// known script type *and* carries a value at or above that script's dust
/// limit. Each variant identifies the first violation encountered.
///
/// Sibling-typed variants ([VtxoStandardnessError::DustSibling] and
/// [VtxoStandardnessError::ScriptSibling]) locate the offending output by
/// genesis item index plus the index inside that item's `other_outputs`
/// list; with `item_count` they tell you how deep along the chain the
/// problem sits.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum VtxoStandardnessError {
	/// The VTXO's own output value is below the dust limit for its script
	/// type, so the final exit transaction cannot be relayed.
	#[error("the VTXO's own output is below the dust limit for its script type")]
	Dusty,

	/// A sibling output produced somewhere along the exit chain is below
	/// the dust limit. The current VTXO can clear dust on its own and
	/// still trip this variant — the exit transaction containing the
	/// sub-dust sibling is the part that won't relay.
	///
	/// # Example: a small total dust-isolation can't rescue
	///
	/// Suppose Alice owns a 600-sat VTXO and pays Bob 200 sat. The
	/// arkoor builder produces:
	///
	/// ```text
	/// 600 sat  ->  200 sat   // Bob (sub-dust — below P2TR_DUST = 330)
	///              400 sat   // Alice's change (above dust)
	/// ```
	///
	/// Even when the builder is asked to apply dust isolation (see
	/// [`ArkoorBuilder::new_isolate_dust`](crate::arkoor::ArkoorBuilder::new_isolate_dust)),
	/// the total is too small to fix. An isolation output has to be
	/// at least `P2TR_DUST` (330 sat) to clear the relay limit. Bob's
	/// 200 sat already lives in the dust pool; to reach 330 the builder
	/// would have to split Alice's change and pull another 130 sat into
	/// the pool. That leaves 270 sat as the leftover piece of Alice's
	/// change — still sub-dust. Splitting trades one sub-dust output
	/// for two, so the builder does not split. It isolates Alice's
	/// whole change together with Bob's 200 sat. The isolation fanout
	/// transaction then has the 400-sat and the 200-sat outputs, and
	/// the 200-sat output is a sub-dust sibling of Alice's change.
	#[error("dust sibling output at genesis item {item_idx}/{item_count}, output {output_idx}")]
	DustSibling {
		item_idx: usize,
		item_count: usize,
		output_idx: usize,
	},

	/// The VTXO's own output uses an unrecognised script type, or an
	/// OP_RETURN longer than the 83-byte standardness ceiling.
	#[error("the VTXO's own output uses a non-standard script type")]
	Script,

	/// A sibling output along the exit chain uses an unrecognised script
	/// type (or an over-long OP_RETURN). Same locator semantics as
	/// [VtxoStandardnessError::DustSibling].
	#[error("non-standard script in sibling output at genesis item {item_idx}/{item_count}, output {output_idx}")]
	ScriptSibling {
		item_idx: usize,
		item_count: usize,
		output_idx: usize,
	},
}

#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VtxoId([u8; 36]);

impl VtxoId {
	/// Size in bytes of an encoded [VtxoId].
	pub const ENCODE_SIZE: usize = 36;

	/// Parse from bytes
	pub fn from_slice(b: &[u8]) -> Result<VtxoId, VtxoIdParseError> {
		if b.len() == 36 {
			let mut ret = [0u8; 36];
			ret[..].copy_from_slice(&b[0..36]);
			Ok(Self(ret))
		} else {
			Err(VtxoIdParseError)
		}
	}

	/// Get the [OutPoint] representation of this [VtxoId]
	pub fn to_point(&self) -> OutPoint {
		let txid = Txid::from_byte_array(self.0[0..32].try_into().expect("32 bytes"));
		let vout_bytes = [self.0[32], self.0[33], self.0[34], self.0[35]];
		let vout = u32::from_le_bytes(vout_bytes);
		OutPoint::new(txid, vout)
	}

	#[deprecated(since = "0.1.3", note = "use to_point instead")]
	pub fn utxo(self) -> OutPoint {
		self.to_point()
	}

	/// Serialize to bytes
	pub fn to_bytes(self) -> [u8; 36] {
		self.0
	}
}

impl From<OutPoint> for VtxoId {
	fn from(p: OutPoint) -> VtxoId {
		let mut ret = [0u8; 36];
		ret[0..32].copy_from_slice(&p.txid[..]);
		ret[32..].copy_from_slice(&p.vout.to_le_bytes());
		VtxoId(ret)
	}
}

impl AsRef<[u8]> for VtxoId {
	fn as_ref(&self) -> &[u8] {
		&self.0
	}
}

impl fmt::Display for VtxoId {
	fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
		fmt::Display::fmt(&self.to_point(), f)
	}
}

impl fmt::Debug for VtxoId {
	fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
		fmt::Display::fmt(self, f)
	}
}

impl FromStr for VtxoId {
	type Err = VtxoIdParseError;
	fn from_str(s: &str) -> Result<Self, Self::Err> {
		Ok(OutPoint::from_str(s).map_err(|_| VtxoIdParseError)?.into())
	}
}

impl serde::Serialize for VtxoId {
	fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
		if s.is_human_readable() {
			s.collect_str(self)
		} else {
			s.serialize_bytes(self.as_ref())
		}
	}
}

impl<'de> serde::Deserialize<'de> for VtxoId {
	fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
		struct Visitor;
		impl<'de> serde::de::Visitor<'de> for Visitor {
			type Value = VtxoId;
			fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
				write!(f, "a VtxoId")
			}
			fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
				VtxoId::from_slice(v).map_err(serde::de::Error::custom)
			}
			fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
				VtxoId::from_str(v).map_err(serde::de::Error::custom)
			}
		}
		if d.is_human_readable() {
			d.deserialize_str(Visitor)
		} else {
			d.deserialize_bytes(Visitor)
		}
	}
}

impl ProtocolEncoding for VtxoId {
	fn encode<W: io::Write + ?Sized>(&self, w: &mut W) -> Result<(), io::Error> {
		w.emit_slice(&self.0)
	}
	fn decode<R: io::Read + ?Sized>(r: &mut R) -> Result<Self, ProtocolDecodingError> {
		let array: [u8; 36] = r.read_byte_array()
			.map_err(|_| ProtocolDecodingError::invalid("invalid vtxo id. Expected 36 bytes"))?;

		Ok(VtxoId(array))
	}
}

/// Create an exit tx.
///
/// When the `signature` argument is provided,
/// it will be placed in the input witness.
pub fn create_exit_tx(
	prevout: OutPoint,
	output: TxOut,
	signature: Option<&schnorr::Signature>,
	fee: Amount,
) -> Transaction {
	Transaction {
		version: bitcoin::transaction::Version(3),
		lock_time: LockTime::ZERO,
		input: vec![TxIn {
			previous_output: prevout,
			script_sig: ScriptBuf::new(),
			sequence: Sequence::ZERO,
			witness: {
				let mut ret = Witness::new();
				if let Some(sig) = signature {
					ret.push(&sig[..]);
				}
				ret
			},
		}],
		output: vec![output, fee::fee_anchor_with_amount(fee)],
	}
}

/// Enum type used to represent a preimage<>hash relationship
/// for which the preimage might be known but the hash always
/// should be known.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MaybePreimage {
	Preimage([u8; 32]),
	Hash(sha256::Hash),
}

impl MaybePreimage {
	/// Get the hash
	pub fn hash(&self) -> sha256::Hash {
		match self {
			Self::Preimage(p) => sha256::Hash::hash(p),
			Self::Hash(h) => *h,
		}
	}
}

/// Type of the items yielded by [VtxoTxIter], the iterator returned by
/// [Vtxo::transactions].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct VtxoTxIterItem {
	/// The actual transaction.
	pub tx: Transaction,
	/// The index of the relevant output of this tx
	pub output_idx: usize,
}

/// Iterator returned by [Vtxo::transactions].
pub struct VtxoTxIter<'a, P: Policy = VtxoPolicy> {
	vtxo: &'a Vtxo<Full, P>,

	prev: OutPoint,
	genesis_idx: usize,
	current_amount: Amount,
}

impl<'a, P: Policy> VtxoTxIter<'a, P> {
	fn new(vtxo: &'a Vtxo<Full, P>) -> VtxoTxIter<'a, P> {
		// Add all the amounts that go into the other outputs.
		let onchain_amount = vtxo.chain_anchor_amount()
			.expect("This should only fail if the VTXO is invalid.");
		VtxoTxIter {
			prev: vtxo.anchor_point,
			vtxo: vtxo,
			genesis_idx: 0,
			current_amount: onchain_amount,
		}
	}
}

impl<'a, P: Policy> Iterator for VtxoTxIter<'a, P> {
	type Item = VtxoTxIterItem;

	fn next(&mut self) -> Option<Self::Item> {
		let item = self.vtxo.genesis.items.get(self.genesis_idx)?;
		let next_amount = self.current_amount.checked_sub(
			item.other_output_sum().expect("we calculated this amount beforehand")
		).expect("we calculated this amount beforehand");

		let next_output = if let Some(item) = self.vtxo.genesis.items.get(self.genesis_idx.saturating_add(1)) {
			item.transition.input_txout(
				next_amount,
				self.vtxo.server_pubkey,
				self.vtxo.expiry_height,
				self.vtxo.exit_delta,
			)
		} else {
			// when we reach the end of the chain, we take the eventual output of the vtxo
			self.vtxo.policy.txout(
				self.vtxo.amount,
				self.vtxo.server_pubkey,
				self.vtxo.exit_delta,
				self.vtxo.expiry_height,
			)
		};

		let tx = item.tx(self.prev, next_output, self.vtxo.server_pubkey, self.vtxo.expiry_height);
		self.prev = OutPoint::new(tx.compute_txid(), item.output_idx as u32);
		self.genesis_idx = self.genesis_idx.saturating_add(1);
		self.current_amount = next_amount;
		let output_idx = item.output_idx as usize;
		Some(VtxoTxIterItem { tx, output_idx })
	}

	fn size_hint(&self) -> (usize, Option<usize>) {
		let len = self.vtxo.genesis.items.len().saturating_sub(self.genesis_idx);
		(len, Some(len))
	}
}

impl<'a, P: Policy> ExactSizeIterator for VtxoTxIter<'a, P> {}
impl<'a, P: Policy> FusedIterator for VtxoTxIter<'a, P> {}

/// Representing "bare" VTXOs that are just output details without genesis
#[derive(Debug, Clone)]
pub struct Bare;

/// Representing "full" VTXOs that contain the full genesis
#[derive(Debug, Clone)]
pub struct Full {
	pub(crate) items: Vec<genesis::GenesisItem>,
}

/// Represents a VTXO in the Ark.
///
/// The correctness of the return values of methods on this type is conditional
/// on the VTXO being valid. For invalid VTXOs, the methods should never panic,
/// but can return incorrect values.
/// It is advised to always validate a VTXO upon receipt using [Vtxo::validate].
///
/// Be mindful of calling [Clone] on a [Vtxo], as they can be of
/// non-negligible size. It is advised to use references where possible
/// or use an [std::rc::Rc] or [std::sync::Arc] if needed.
///
/// Implementations of [PartialEq], [Eq], [PartialOrd], [Ord] and [Hash] are
/// proxied to the implementation on [Vtxo::id].
#[derive(Debug, Clone)]
pub struct Vtxo<G = Full, P = VtxoPolicy> {
	pub(crate) policy: P,
	pub(crate) amount: Amount,
	pub(crate) expiry_height: BlockHeight,

	pub(crate) server_pubkey: PublicKey,
	pub(crate) exit_delta: BlockDelta,

	pub(crate) anchor_point: OutPoint,
	/// The genesis is generic and can be either present or not
	pub(crate) genesis: G,

	/// The resulting actual "point" of the VTXO. I.e. the output of the last
	/// exit tx of this VTXO.
	///
	/// We keep this for two reasons:
	/// - the ID is based on this, so it should be cheaply accessible
	/// - it forms as a good checksum for all the internal genesis data
	pub(crate) point: OutPoint,
}

impl<G, P: Policy> Vtxo<G, P> {
	/// Get the identifier for this [Vtxo].
	///
	/// This is the same as [Vtxo::point] but encoded as a byte array.
	pub fn id(&self) -> VtxoId {
		self.point.into()
	}

	/// The outpoint from which to build forfeit or arkoor txs.
	///
	/// This can be an on-chain utxo or an off-chain vtxo.
	pub fn point(&self) -> OutPoint {
		self.point
	}

	/// The amount of the [Vtxo].
	pub fn amount(&self) -> Amount {
		self.amount
	}

	/// The UTXO that should be confirmed for this [Vtxo] to be valid.
	///
	/// It is the very root of the VTXO.
	pub fn chain_anchor(&self) -> OutPoint {
		self.anchor_point
	}

	/// The output policy of this VTXO.
	pub fn policy(&self) -> &P {
		&self.policy
	}

	/// The output policy type of this VTXO.
	pub fn policy_type(&self) -> VtxoPolicyKind {
		self.policy.policy_type()
	}

	/// The expiry height of the [Vtxo].
	pub fn expiry_height(&self) -> BlockHeight {
		self.expiry_height
	}

	/// The server pubkey used in arkoor transitions.
	pub fn server_pubkey(&self) -> PublicKey {
		self.server_pubkey
	}

	/// The relative timelock block delta used for exits.
	pub fn exit_delta(&self) -> BlockDelta {
		self.exit_delta
	}

	/// The taproot spend info for the output of this [Vtxo].
	pub fn output_taproot(&self) -> taproot::TaprootSpendInfo {
		self.policy.taproot(self.server_pubkey, self.exit_delta, self.expiry_height)
	}

	/// The scriptPubkey of the output of this [Vtxo].
	pub fn output_script_pubkey(&self) -> ScriptBuf {
		self.policy.script_pubkey(self.server_pubkey, self.exit_delta, self.expiry_height)
	}

	/// The transaction output (eventual UTXO) of this [Vtxo].
	pub fn txout(&self) -> TxOut {
		self.policy.txout(self.amount, self.server_pubkey, self.exit_delta, self.expiry_height)
	}

	/// Convert to a bare VTXO, `Vtxo<Bare>`
	pub fn to_bare(&self) -> Vtxo<Bare, P> {
		Vtxo {
			point: self.point,
			policy: self.policy.clone(),
			amount: self.amount,
			expiry_height: self.expiry_height,
			server_pubkey: self.server_pubkey,
			exit_delta: self.exit_delta,
			anchor_point: self.anchor_point,
			genesis: Bare,
		}
	}

	/// Convert into a bare VTXO, `Vtxo<Bare>`
	pub fn into_bare(self) -> Vtxo<Bare, P> {
		Vtxo {
			point: self.point,
			policy: self.policy,
			amount: self.amount,
			expiry_height: self.expiry_height,
			server_pubkey: self.server_pubkey,
			exit_delta: self.exit_delta,
			anchor_point: self.anchor_point,
			genesis: Bare,
		}
	}
}

impl<P: Policy> Vtxo<Bare, P> {
	/// Construct a bare VTXO from its individual fields.
	pub fn new(
		point: OutPoint,
		policy: P,
		amount: Amount,
		expiry_height: BlockHeight,
		server_pubkey: PublicKey,
		exit_delta: BlockDelta,
		anchor_point: OutPoint,
	) -> Self {
		Vtxo { point, policy, amount, expiry_height, server_pubkey, exit_delta, anchor_point, genesis: Bare }
	}

	/// Upgrade this bare VTXO to a [Vtxo<Full, P>] by attaching a previously
	/// stripped or decoded genesis chain.
	///
	/// Field-by-field copy mirroring the inverse of [Vtxo::into_bare]. The
	/// VTXO's `point` is a deterministic checksum of the genesis chain, so a
	/// caller passing a mismatched `genesis` would simply produce an invalid
	/// VTXO.
	///
	/// A [VtxoValidationError::MissingGenesisItems] will be returned if the provided `genesis`
	/// contains no genesis transitions and the [Vtxo::point] and [Vtxo::chain_anchor] are not
	/// equal.
	///
	/// No further validation of the VTXO will be performed. It's recommended to run
	/// [Vtxo::validate] to ensure the VTXO data is consistent with the provided `genesis`.
	pub fn with_genesis(self, genesis: Full) -> Result<Vtxo<Full, P>, VtxoValidationError> {
		// Allow VTXOs with no genesis items if the chain anchor is equal to the VTXO point. This
		// is effectively a virtual representation of a UTXO.
		if self.point() != self.chain_anchor() {
			if genesis.items.is_empty() {
				return Err(VtxoValidationError::MissingGenesisItems);
			}
		}
		else {
			if !genesis.items.is_empty() {
				return Err(VtxoValidationError::UnexpectedGenesisItems);
			}
		}
		Ok(Vtxo {
			policy: self.policy,
			amount: self.amount,
			expiry_height: self.expiry_height,
			server_pubkey: self.server_pubkey,
			exit_delta: self.exit_delta,
			anchor_point: self.anchor_point,
			genesis,
			point: self.point,
		})
	}
}

// Pins the invariant `exit_depth` relies on: `Full::decode` caps the genesis item
// count at `MAX_VEC_SIZE / size_of::<GenesisItem>()` via `OversizedVectorError`, so
// the count must stay within u16 or the cast below could panic.
const _: () = assert!(
	MAX_VEC_SIZE / core::mem::size_of::<GenesisItem>() <= u16::MAX as usize,
	"genesis decode cap must keep items.len() within u16 for Vtxo::exit_depth",
);

impl<P: Policy> Vtxo<Full, P> {
	/// Returns the total exit depth (including OOR depth) of the vtxo.
	pub fn exit_depth(&self) -> u16 {
		// The genesis item count is the VTXO's exit depth, bounded far below
		// u16::MAX both by construction and, on decode, by the allocation cap
		// enforced via OversizedVectorError on the genesis vector.
		u16::try_from(self.genesis.items.len())
			.expect("genesis item count fits in u16")
	}

	/// Iterate over all oor transitions in this VTXO
	///
	/// The outer `Vec` cointains one element for each transition.
	/// The inner `Vec` contains all pubkeys within that transition.
	///
	/// This does not include the current arkoor pubkey, for that use
	/// [Vtxo::arkoor_pubkey].
	pub fn past_arkoor_pubkeys(&self) -> Vec<Vec<PublicKey>> {
		self.genesis.items.iter().filter_map(|g| {
			match &g.transition {
				// NB in principle, a genesis item's transition MUST have
				// an arkoor pubkey, otherwise the vtxo is invalid
				GenesisTransition::Arkoor(inner) => Some(inner.client_cosigners().collect()),
				GenesisTransition::ScriptArkoor(inner) => {
					Some(inner.client_cosigners().collect())
				},
				_ => None,
			}
		}).collect()
	}

	/// Whether all transaction witnesses are present
	///
	/// It is possible to represent unsigned or otherwise unfinished VTXOs,
	/// for which this method will return false.
	pub fn has_all_witnesses(&self) -> bool {
		self.genesis.items.iter().all(|g| g.transition.has_all_witnesses())
	}

	/// Whether the genesis of this VTXO has a script arkoor transition
	///
	/// Clients from before this transition existed cannot decode such a VTXO.
	pub fn has_script_arkoor_genesis(&self) -> bool {
		self.genesis.items.iter().any(|g| matches!(g.transition, GenesisTransition::ScriptArkoor(_)))
	}

	/// Check if this VTXO is standard for relay purposes
	///
	/// A VTXO is standard if:
	/// - Its own output is standard
	/// - all sibling outputs in the exit path are standard
	/// - each part of the exit path should have a P2A output
	///
	/// See [Vtxo::check_standard] for a variant returning a descriptive
	/// error instead of a bool.
	pub fn is_standard(&self) -> bool {
		self.check_standard().is_ok()
	}

	/// Like [Vtxo::is_standard] but returns a [VtxoStandardnessError]
	/// describing the first standardness violation along the exit chain.
	///
	/// The check is short-circuited: it returns the *first* offending
	/// output rather than enumerating every problem. The VTXO's own
	/// output is checked before its siblings.
	pub fn check_standard(&self) -> Result<(), VtxoStandardnessError> {
		if let Err(kind) = self.txout().check_standard() {
			return Err(match kind {
				NonStandardOutput::Dust => VtxoStandardnessError::Dusty,
				NonStandardOutput::Script => VtxoStandardnessError::Script,
			});
		}
		let item_count = self.genesis.items.len();
		for (item_idx, item) in self.genesis.items.iter().enumerate() {
			for (output_idx, out) in item.other_outputs.iter().enumerate() {
				if let Err(kind) = out.check_standard() {
					return Err(match kind {
						NonStandardOutput::Dust => VtxoStandardnessError::DustSibling {
							item_idx, item_count, output_idx,
						},
						NonStandardOutput::Script => VtxoStandardnessError::ScriptSibling {
							item_idx, item_count, output_idx,
						},
					});
				}
			}
		}
		Ok(())
	}

	/// Returns the "hArk" unlock hash if this is a hArk leaf VTXO
	pub fn unlock_hash(&self) -> Option<UnlockHash> {
		match self.genesis.items.last()?.transition {
			GenesisTransition::HashLockedCosigned(ref inner) => Some(inner.unlock.hash()),
			GenesisTransition::HashLockedCosigned_v0(ref inner) => Some(inner.unlock.hash()),
			_ => None,
		}
	}

	/// Provide the leaf signature for an unfinalized hArk VTXO
	///
	/// Returns true if this VTXO was an unfinalized hArk VTXO.
	pub fn provide_unlock_signature(&mut self, signature: schnorr::Signature) -> bool {
		match self.genesis.items.last_mut().map(|g| &mut g.transition) {
			Some(GenesisTransition::HashLockedCosigned(inner)) => {
				inner.signature.replace(signature);
				true
			},
			Some(GenesisTransition::HashLockedCosigned_v0(inner)) => {
				inner.signature.replace(signature);
				true
			},
			_ => false,
		}
	}

	/// Provide the unlock preimage for an unfinalized hArk VTXO
	///
	/// Returns true if this VTXO was an unfinalized hArk VTXO and the preimage matched.
	pub fn provide_unlock_preimage(&mut self, preimage: UnlockPreimage) -> bool {
		match self.genesis.items.last_mut().map(|g| &mut g.transition) {
			Some(GenesisTransition::HashLockedCosigned(ref mut inner)) => {
				if inner.unlock.hash() == UnlockHash::hash(&preimage) {
					inner.unlock = MaybePreimage::Preimage(preimage);
					true
				} else {
					false
				}
			},
			Some(GenesisTransition::HashLockedCosigned_v0(ref mut inner)) => {
				if inner.unlock.hash() == UnlockHash::hash(&preimage) {
					inner.unlock = MaybePreimage::Preimage(preimage);
					true
				} else {
					false
				}
			},
			_ => false,
		}
	}

	/// Iterator that constructs all the exit txs for this [Vtxo].
	pub fn transactions(&self) -> VtxoTxIter<'_, P> {
		VtxoTxIter::new(self)
	}

	/// Encode just the genesis chain.
	///
	/// The wire format is the same as the genesis section embedded inside a
	/// full VTXO encoding at `VTXO_ENCODING_VERSION`, so callers that already
	/// store a `Vtxo<Bare>` alongside this blob can reassemble the full VTXO
	/// via [Vtxo::deserialize_with_genesis].
	pub fn encode_genesis<W: io::Write + ?Sized>(
		&self,
		w: &mut W,
	) -> Result<(), io::Error> {
		Full::encode(&self.genesis, w, VTXO_ENCODING_VERSION)
	}

	/// Similar to `Vtxo::deserialize` but it takes two byte splices, one containing `Vtxo<Bare>`
	/// data and one for the `Full` genesis data.
	pub fn deserialize_with_genesis(
		mut vtxo_bytes: &[u8],
		mut genesis_bytes: &[u8],
	) -> Result<Self, ProtocolDecodingError>
	where
		P: ProtocolEncoding,
	{
		let (vtxo, version) = vtxo_decode_inner::<Bare, P, _>(&mut vtxo_bytes)?;
		let genesis = Full::decode(&mut genesis_bytes, version)?;
		vtxo.with_genesis(genesis)
			.map_err(|e| ProtocolDecodingError::invalid_err(
				e, "unable to decode VTXO with genesis",
			))
	}

	/// Serialize the genesis chain into a fresh `Vec<u8>`.
	pub fn serialize_genesis(&self) -> Vec<u8> {
		let mut out = Vec::new();
		self.encode_genesis(&mut out).expect("writing to a Vec doesn't fail");
		out
	}

	/// Fully validate this VTXO and its entire transaction chain.
	///
	/// The `chain_anchor_tx` must be the tx with txid matching
	/// [Vtxo::chain_anchor].
	pub fn validate(
		&self,
		chain_anchor_tx: &Transaction,
	) -> Result<(), VtxoValidationError> {
		self::validation::validate(self, chain_anchor_tx)
	}

	/// Validate VTXO structure without checking signatures.
	pub fn validate_unsigned(
		&self,
		chain_anchor_tx: &Transaction,
	) -> Result<(), VtxoValidationError> {
		self::validation::validate_unsigned(self, chain_anchor_tx)
	}

	/// Calculates the onchain amount for the [Vtxo].
	///
	/// Returns `None` if any overflow occurs. This should be impossible for any VTXO that is valid.
	pub(crate) fn chain_anchor_amount(&self) -> Option<Amount> {
		self.amount.checked_add(self.genesis.items.iter().try_fold(Amount::ZERO, |sum, i| {
			i.other_output_sum().and_then(|amt| sum.checked_add(amt))
		})?)
	}

	/// The ids of every intermediate output in this VTXO's genesis chain — a
	/// *superset* of the ancestor VTXOs it (directly or transitively) spent.
	///
	/// [`Vtxo::transactions`] walks the chain from the anchor down to this VTXO;
	/// we return the output of every tx but the last (the last produces this VTXO
	/// itself). The chain also holds intermediate transition outputs (e.g.
	/// checkpoints) that were never owned VTXOs, hence a superset: it contains
	/// every owned ancestor id, but not every id it returns is one.
	pub fn ancestor_ids(&self) -> Vec<VtxoId> {
		let items = self.transactions().collect::<Vec<_>>();
		// The last item is this VTXO itself, so we don't need to include it
		let ancestor_count = items.len().saturating_sub(1);
		items.iter()
			.take(ancestor_count)
			.map(|item| OutPoint::new(item.tx.compute_txid(), item.output_idx as u32).into())
			.collect()
	}
}

impl<G> Vtxo<G, VtxoPolicy> {
	/// Returns the user pubkey associated with this [Vtxo].
	///
	/// Returns [None] if the policy has no single user key, see
	/// [VtxoPolicy::user_pubkey].
	pub fn user_pubkey(&self) -> Option<PublicKey> {
		self.policy.user_pubkey()
	}

	/// The public key used to cosign arkoor txs spending this [Vtxo].
	/// This will return [None] if [VtxoPolicy::is_arkoor_compatible] returns false
	/// for this VTXO's policy.
	pub fn arkoor_pubkey(&self) -> Option<PublicKey> {
		self.policy.arkoor_pubkey()
	}
}

impl Vtxo<Full, VtxoPolicy> {
	/// Shortcut to fully finalize a hark leaf using both keys
	#[cfg(any(test, feature = "test-util"))]
	pub fn finalize_hark_leaf(
		&mut self,
		user_key: &bitcoin::secp256k1::Keypair,
		server_key: &bitcoin::secp256k1::Keypair,
		chain_anchor: &Transaction,
		unlock_preimage: UnlockPreimage,
	) {
		use crate::tree::signed::{LeafVtxoCosignContext, LeafVtxoCosignResponse};

		// first sign and provide the signature
		let (ctx, req) = LeafVtxoCosignContext::new(self, chain_anchor, user_key)
			.expect("not a hArk leaf VTXO");
		let cosign = LeafVtxoCosignResponse::new_cosign(&req, self, chain_anchor, server_key)
			.expect("not a hArk leaf VTXO");
		assert!(ctx.finalize(self, cosign));
		// then provide preimage
		assert!(self.provide_unlock_preimage(unlock_preimage));
	}
}

impl<G> Vtxo<G, ServerVtxoPolicy> {
	/// Try to convert into a user [Vtxo]
	///
	/// Returns the original value on failure.
	pub fn try_into_user_vtxo(self) -> Result<Vtxo<G, VtxoPolicy>, ServerVtxo<G>> {
		if let Some(p) = self.policy.clone().into_user_policy() {
			Ok(Vtxo {
				policy: p,
				amount: self.amount,
				expiry_height: self.expiry_height,
				server_pubkey: self.server_pubkey,
				exit_delta: self.exit_delta,
				anchor_point: self.anchor_point,
				genesis: self.genesis,
				point: self.point,
			})
		} else {
			Err(self)
		}
	}
}

impl<G, P: Policy> PartialEq for Vtxo<G, P> {
	fn eq(&self, other: &Self) -> bool {
		PartialEq::eq(&self.id(), &other.id())
	}
}

impl<G, P: Policy> Eq for Vtxo<G, P> {}

impl<G, P: Policy> PartialOrd for Vtxo<G, P> {
	fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
		PartialOrd::partial_cmp(&self.id(), &other.id())
	}
}

impl<G, P: Policy> Ord for Vtxo<G, P> {
	fn cmp(&self, other: &Self) -> std::cmp::Ordering {
		Ord::cmp(&self.id(), &other.id())
	}
}

impl<G, P: Policy> std::hash::Hash for Vtxo<G, P> {
	fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
		std::hash::Hash::hash(&self.id(), state)
	}
}

impl<G, P: Policy> AsRef<Vtxo<G, P>> for Vtxo<G, P> {
	fn as_ref(&self) -> &Vtxo<G, P> {
	    self
	}
}

impl<G> From<Vtxo<G>> for ServerVtxo<G> {
	fn from(vtxo: Vtxo<G>) -> ServerVtxo<G> {
		ServerVtxo {
			policy: vtxo.policy.into(),
			amount: vtxo.amount,
			expiry_height: vtxo.expiry_height,
			server_pubkey: vtxo.server_pubkey,
			exit_delta: vtxo.exit_delta,
			anchor_point: vtxo.anchor_point,
			genesis: vtxo.genesis,
			point: vtxo.point,
		}
	}
}

/// Implemented on anything that is kinda a [Vtxo]
pub trait VtxoRef<P: Policy = VtxoPolicy> {
	/// The [VtxoId] of the VTXO
	fn vtxo_id(&self) -> VtxoId;

	/// If the bare [Vtxo] can be provided, provides it by reference
	fn as_bare_vtxo(&self) -> Option<Cow<'_, Vtxo<Bare, P>>> { None }

	/// If the full [Vtxo] can be provided, provides it by reference
	fn as_full_vtxo(&self) -> Option<&Vtxo<Full, P>> { None }

	/// If the full [Vtxo] can be provided, provides it by value, either directly or via cloning
	fn into_full_vtxo(self) -> Option<Vtxo<Full, P>> where Self: Sized;
}

impl<P: Policy> VtxoRef<P> for VtxoId {
	fn vtxo_id(&self) -> VtxoId { *self }
	fn into_full_vtxo(self) -> Option<Vtxo<Full, P>> { None }
}

impl<'a, P: Policy> VtxoRef<P> for &'a VtxoId {
	fn vtxo_id(&self) -> VtxoId { **self }
	fn into_full_vtxo(self) -> Option<Vtxo<Full, P>> { None }
}

impl<P: Policy> VtxoRef<P> for Vtxo<Bare, P> {
	fn vtxo_id(&self) -> VtxoId { self.id() }
	fn as_bare_vtxo(&self) -> Option<Cow<'_, Vtxo<Bare, P>>> { Some(Cow::Borrowed(self)) }
	fn into_full_vtxo(self) -> Option<Vtxo<Full, P>> { None }
}

impl<'a, P: Policy> VtxoRef<P> for &'a Vtxo<Bare, P> {
	fn vtxo_id(&self) -> VtxoId { self.id() }
	fn as_bare_vtxo(&self) -> Option<Cow<'_, Vtxo<Bare, P>>> { Some(Cow::Borrowed(*self)) }
	fn into_full_vtxo(self) -> Option<Vtxo<Full, P>> { None }
}

impl<P: Policy> VtxoRef<P> for Vtxo<Full, P> {
	fn vtxo_id(&self) -> VtxoId { self.id() }
	fn as_bare_vtxo(&self) -> Option<Cow<'_, Vtxo<Bare, P>>> { Some(Cow::Owned(self.to_bare())) }
	fn as_full_vtxo(&self) -> Option<&Vtxo<Full, P>> { Some(self) }
	fn into_full_vtxo(self) -> Option<Vtxo<Full, P>> { Some(self) }
}

impl<'a, P: Policy> VtxoRef<P> for &'a Vtxo<Full, P> {
	fn vtxo_id(&self) -> VtxoId { self.id() }
	fn as_bare_vtxo(&self) -> Option<Cow<'_, Vtxo<Bare, P>>> { Some(Cow::Owned(self.to_bare())) }
	fn as_full_vtxo(&self) -> Option<&Vtxo<Full, P>> { Some(*self) }
	fn into_full_vtxo(self) -> Option<Vtxo<Full, P>> { Some(self.clone()) }
}

/// The byte used to encode the [VtxoPolicy::Pubkey] output type.
const VTXO_POLICY_PUBKEY: u8 = 0x00;

/// The byte used to encode the [VtxoPolicy::ServerHtlcSend_v0] output type.
const VTXO_POLICY_SERVER_HTLC_SEND_V0: u8 = 0x01;

/// The byte used to encode the [VtxoPolicy::ServerHtlcRecv_v0] output type.
const VTXO_POLICY_SERVER_HTLC_RECV_V0: u8 = 0x02;

/// The byte used to encode the [ServerVtxoPolicy::Checkpoint] output type.
const VTXO_POLICY_CHECKPOINT: u8 = 0x03;

/// The byte used to encode the [ServerVtxoPolicy::Expiry] output type.
const VTXO_POLICY_EXPIRY: u8 = 0x04;

/// The byte used to encode the [ServerVtxoPolicy::HarkLeaf_v0] output type.
const VTXO_POLICY_HARK_LEAF_V0: u8 = 0x05;

/// The byte used to encode the [ServerVtxoPolicy::HarkForfeit_v0] output type.
const VTXO_POLICY_HARK_FORFEIT_V0: u8 = 0x06;

/// The byte used to encode the [ServerVtxoPolicy::ServerOwned] output type.
const VTXO_POLICY_SERVER_OWNED: u8 = 0x07;

/// The byte used to encode the [VtxoPolicy::ServerHtlcRecv] output type.
const VTXO_POLICY_SERVER_HTLC_RECV: u8 = 0x08;

/// The byte used to encode the [VtxoPolicy::ServerHtlcSend] output type.
const VTXO_POLICY_SERVER_HTLC_SEND: u8 = 0x09;

/// The byte used to encode the [ServerVtxoPolicy::HarkLeaf] output type.
const VTXO_POLICY_HARK_LEAF: u8 = 0x0a;

/// The byte used to encode the [ServerVtxoPolicy::HarkForfeit] output type.
const VTXO_POLICY_HARK_FORFEIT: u8 = 0x0b;

/// The byte used to encode the [VtxoPolicy::Htlc] output type.
const VTXO_POLICY_HTLC: u8 = 0x0c;

impl ProtocolEncoding for VtxoPolicy {
	fn encode<W: io::Write + ?Sized>(&self, w: &mut W) -> Result<(), io::Error> {
		match self {
			Self::Pubkey(PubkeyVtxoPolicy { user_pubkey }) => {
				w.emit_u8(VTXO_POLICY_PUBKEY)?;
				user_pubkey.encode(w)?;
			},
			Self::ServerHtlcSend(ServerHtlcSendVtxoPolicy { user_pubkey, payment_hash, htlc_expiry }) => {
				w.emit_u8(VTXO_POLICY_SERVER_HTLC_SEND)?;
				user_pubkey.encode(w)?;
				payment_hash.to_sha256_hash().encode(w)?;
				w.emit_u32(htlc_expiry.to_u32())?;
			},
			Self::ServerHtlcSend_v0(ServerHtlcSend_v0_VtxoPolicy { user_pubkey, payment_hash, htlc_expiry }) => {
				w.emit_u8(VTXO_POLICY_SERVER_HTLC_SEND_V0)?;
				user_pubkey.encode(w)?;
				payment_hash.to_sha256_hash().encode(w)?;
				w.emit_u32(htlc_expiry.to_u32())?;
			},
			Self::ServerHtlcRecv(ServerHtlcRecvVtxoPolicy {
				user_pubkey, payment_hash, htlc_expiry, htlc_expiry_delta,
			}) => {
				w.emit_u8(VTXO_POLICY_SERVER_HTLC_RECV)?;
				user_pubkey.encode(w)?;
				payment_hash.to_sha256_hash().encode(w)?;
				w.emit_u32(htlc_expiry.to_u32())?;
				w.emit_u16(htlc_expiry_delta.to_u16())?;
			},
			Self::ServerHtlcRecv_v0(ServerHtlcRecv_v0_VtxoPolicy {
				user_pubkey, payment_hash, htlc_expiry, htlc_expiry_delta,
			}) => {
				w.emit_u8(VTXO_POLICY_SERVER_HTLC_RECV_V0)?;
				user_pubkey.encode(w)?;
				payment_hash.to_sha256_hash().encode(w)?;
				w.emit_u32(htlc_expiry.to_u32())?;
				w.emit_u16(htlc_expiry_delta.to_u16())?;
			},
			Self::Htlc(HtlcVtxoPolicy {
				claim_pubkey, refund_pubkey, payment_hash, htlc_expiry, claim_exit_delta,
			}) => {
				w.emit_u8(VTXO_POLICY_HTLC)?;
				claim_pubkey.encode(w)?;
				refund_pubkey.encode(w)?;
				payment_hash.to_sha256_hash().encode(w)?;
				w.emit_u32(htlc_expiry.to_u32())?;
				w.emit_u16(claim_exit_delta.to_u16())?;
			},
		}
		Ok(())
	}

	fn decode<R: io::Read + ?Sized>(r: &mut R) -> Result<Self, ProtocolDecodingError> {
		let type_byte = r.read_u8()?;
		decode_vtxo_policy(type_byte, r)
	}
}

/// Decode a [VtxoPolicy] with the given type byte
///
/// We have this function so it can be reused in [VtxoPolicy] and [ServerVtxoPolicy].
fn decode_vtxo_policy<R: io::Read + ?Sized>(
	type_byte: u8,
	r: &mut R,
) -> Result<VtxoPolicy, ProtocolDecodingError> {
	match type_byte {
		VTXO_POLICY_PUBKEY => {
			let user_pubkey = PublicKey::decode(r)?;
			Ok(VtxoPolicy::Pubkey(PubkeyVtxoPolicy { user_pubkey }))
		},
		VTXO_POLICY_SERVER_HTLC_SEND => {
			let user_pubkey = PublicKey::decode(r)?;
			let payment_hash = PaymentHash::from(sha256::Hash::decode(r)?);
			let htlc_expiry = check_block_height(r.read_u32()?)
				.map_err(|e| ProtocolDecodingError::invalid_err(e, "htlc_expiry"))?;
			Ok(VtxoPolicy::ServerHtlcSend(ServerHtlcSendVtxoPolicy {
				user_pubkey, payment_hash, htlc_expiry,
			}))
		},
		VTXO_POLICY_SERVER_HTLC_SEND_V0 => {
			let user_pubkey = PublicKey::decode(r)?;
			let payment_hash = PaymentHash::from(sha256::Hash::decode(r)?);
			let htlc_expiry = check_block_height(r.read_u32()?)
				.map_err(|e| ProtocolDecodingError::invalid_err(e, "htlc_expiry"))?;
			Ok(VtxoPolicy::ServerHtlcSend_v0(ServerHtlcSend_v0_VtxoPolicy { user_pubkey, payment_hash, htlc_expiry }))
		},
		VTXO_POLICY_SERVER_HTLC_RECV => {
			let user_pubkey = PublicKey::decode(r)?;
			let payment_hash = PaymentHash::from(sha256::Hash::decode(r)?);
			let htlc_expiry = check_block_height(r.read_u32()?)
				.map_err(|e| ProtocolDecodingError::invalid_err(e, "htlc_expiry"))?;
			let htlc_expiry_delta = check_block_delta(r.read_u16()?)
				.map_err(|e| ProtocolDecodingError::invalid_err(e, "htlc_expiry_delta"))?;
			Ok(VtxoPolicy::ServerHtlcRecv(ServerHtlcRecvVtxoPolicy {
				user_pubkey, payment_hash, htlc_expiry, htlc_expiry_delta,
			}))
		},
		VTXO_POLICY_SERVER_HTLC_RECV_V0 => {
			let user_pubkey = PublicKey::decode(r)?;
			let payment_hash = PaymentHash::from(sha256::Hash::decode(r)?);
			let htlc_expiry = check_block_height(r.read_u32()?)
				.map_err(|e| ProtocolDecodingError::invalid_err(e, "htlc_expiry"))?;
			let htlc_expiry_delta = check_block_delta(r.read_u16()?)
				.map_err(|e| ProtocolDecodingError::invalid_err(e, "htlc_expiry_delta"))?;
			Ok(VtxoPolicy::ServerHtlcRecv_v0(ServerHtlcRecv_v0_VtxoPolicy { user_pubkey, payment_hash, htlc_expiry, htlc_expiry_delta }))
		},
		VTXO_POLICY_HTLC => {
			let claim_pubkey = PublicKey::decode(r)?;
			let refund_pubkey = PublicKey::decode(r)?;
			let payment_hash = PaymentHash::from(sha256::Hash::decode(r)?);
			let htlc_expiry = check_block_height(r.read_u32()?)
				.map_err(|e| ProtocolDecodingError::invalid_err(e, "htlc_expiry"))?;
			if htlc_expiry == BlockHeight::ZERO {
				return Err(ProtocolDecodingError::invalid("htlc_expiry must be non-zero"));
			}
			let claim_exit_delta = check_block_delta(r.read_u16()?)
				.map_err(|e| ProtocolDecodingError::invalid_err(e, "claim_exit_delta"))?;
			if claim_exit_delta == BlockDelta::ZERO {
				return Err(ProtocolDecodingError::invalid("claim_exit_delta must be non-zero"));
			}
			Ok(VtxoPolicy::Htlc(HtlcVtxoPolicy {
				claim_pubkey, refund_pubkey, payment_hash, htlc_expiry, claim_exit_delta,
			}))
		},

		// IMPORTANT:
		// When adding a new user vtxo policy variant, don't forget
		// to also add it to the ServerVtxoPolicy decode match arm.

		v => Err(ProtocolDecodingError::invalid(format_args!(
			"invalid VtxoPolicy type byte: {v:#x}",
		))),
	}
}

impl ProtocolEncoding for ServerVtxoPolicy {
	fn encode<W: io::Write + ?Sized>(&self, w: &mut W) -> Result<(), io::Error> {
		match self {
			Self::User(p) => p.encode(w)?,
			Self::ServerOwned => {
				w.emit_u8(VTXO_POLICY_SERVER_OWNED)?;
			},
			Self::Checkpoint(CheckpointVtxoPolicy { user_pubkey }) => {
				w.emit_u8(VTXO_POLICY_CHECKPOINT)?;
				user_pubkey.encode(w)?;
			},
			Self::Expiry(ExpiryVtxoPolicy { internal_key }) => {
				w.emit_u8(VTXO_POLICY_EXPIRY)?;
				internal_key.encode(w)?;
			},
			Self::HarkLeaf(HarkLeafVtxoPolicy { user_pubkey, unlock_hash }) => {
				w.emit_u8(VTXO_POLICY_HARK_LEAF)?;
				user_pubkey.encode(w)?;
				unlock_hash.encode(w)?;
			},
			Self::HarkLeaf_v0(HarkLeaf_v0_VtxoPolicy { user_pubkey, unlock_hash }) => {
				w.emit_u8(VTXO_POLICY_HARK_LEAF_V0)?;
				user_pubkey.encode(w)?;
				unlock_hash.encode(w)?;
			},
			Self::HarkForfeit(HarkForfeitVtxoPolicy { user_pubkey, unlock_hash }) => {
				w.emit_u8(VTXO_POLICY_HARK_FORFEIT)?;
				user_pubkey.encode(w)?;
				unlock_hash.encode(w)?;
			},
			Self::HarkForfeit_v0(HarkForfeit_v0_VtxoPolicy { user_pubkey, unlock_hash }) => {
				w.emit_u8(VTXO_POLICY_HARK_FORFEIT_V0)?;
				user_pubkey.encode(w)?;
				unlock_hash.encode(w)?;
			},
		}
		Ok(())
	}

	fn decode<R: io::Read + ?Sized>(r: &mut R) -> Result<Self, ProtocolDecodingError> {
		let type_byte = r.read_u8()?;
		match type_byte {
			VTXO_POLICY_PUBKEY | VTXO_POLICY_SERVER_HTLC_SEND | VTXO_POLICY_SERVER_HTLC_RECV
				| VTXO_POLICY_SERVER_HTLC_SEND_V0 | VTXO_POLICY_SERVER_HTLC_RECV_V0
				| VTXO_POLICY_HTLC =>
			{
				Ok(Self::User(decode_vtxo_policy(type_byte, r)?))
			},
			VTXO_POLICY_SERVER_OWNED => Ok(Self::ServerOwned),
			VTXO_POLICY_CHECKPOINT => {
				let user_pubkey = PublicKey::decode(r)?;
				Ok(Self::Checkpoint(CheckpointVtxoPolicy { user_pubkey }))
			},
			VTXO_POLICY_EXPIRY => {
				let internal_key = XOnlyPublicKey::decode(r)?;
				Ok(Self::Expiry(ExpiryVtxoPolicy { internal_key }))
			},
			VTXO_POLICY_HARK_LEAF => {
				let user_pubkey = PublicKey::decode(r)?;
				let unlock_hash = sha256::Hash::decode(r)?;
				Ok(Self::HarkLeaf(HarkLeafVtxoPolicy { user_pubkey, unlock_hash }))
			},
			VTXO_POLICY_HARK_LEAF_V0 => {
				let user_pubkey = PublicKey::decode(r)?;
				let unlock_hash = sha256::Hash::decode(r)?;
				Ok(Self::HarkLeaf_v0(HarkLeaf_v0_VtxoPolicy { user_pubkey, unlock_hash }))
			},
			VTXO_POLICY_HARK_FORFEIT => {
				let user_pubkey = PublicKey::decode(r)?;
				let unlock_hash = sha256::Hash::decode(r)?;
				Ok(Self::HarkForfeit(HarkForfeitVtxoPolicy { user_pubkey, unlock_hash }))
			},
			VTXO_POLICY_HARK_FORFEIT_V0 => {
				let user_pubkey = PublicKey::decode(r)?;
				let unlock_hash = sha256::Hash::decode(r)?;
				Ok(Self::HarkForfeit_v0(HarkForfeit_v0_VtxoPolicy { user_pubkey, unlock_hash }))
			},
			v => Err(ProtocolDecodingError::invalid(format_args!(
				"invalid ServerVtxoPolicy type byte: {v:#x}",
			))),
		}
	}
}

/// The byte used to encode the [GenesisTransition::Cosigned] gen transition type.
const GENESIS_TRANSITION_TYPE_COSIGNED: u8 = 1;

/// The byte used to encode the [GenesisTransition::Arkoor] gen transition type.
const GENESIS_TRANSITION_TYPE_ARKOOR: u8 = 2;

/// The byte used to encode the [GenesisTransition::HashLockedCosigned_v0] gen transition type.
const GENESIS_TRANSITION_TYPE_HASH_LOCKED_COSIGNED_V0: u8 = 3;

/// The byte used to encode the [GenesisTransition::HashLockedCosigned] gen transition type.
const GENESIS_TRANSITION_TYPE_HASH_LOCKED_COSIGNED: u8 = 4;

/// The byte used to encode the [GenesisTransition::ScriptArkoor] gen transition type.
const GENESIS_TRANSITION_TYPE_SCRIPT_ARKOOR: u8 = 5;

impl ProtocolEncoding for GenesisTransition {
	fn encode<W: io::Write + ?Sized>(&self, w: &mut W) -> Result<(), io::Error> {
		match self {
			Self::Cosigned(t) => {
				w.emit_u8(GENESIS_TRANSITION_TYPE_COSIGNED)?;
				LengthPrefixedVector::new(&t.pubkeys).encode(w)?;
				t.signature.encode(w)?;
			},
			Self::HashLockedCosigned(t) => {
				w.emit_u8(GENESIS_TRANSITION_TYPE_HASH_LOCKED_COSIGNED)?;
				t.user_pubkey.encode(w)?;
				t.signature.encode(w)?;
				match t.unlock {
					MaybePreimage::Preimage(p) => {
						w.emit_u8(0)?;
						w.emit_slice(&p[..])?;
					},
					MaybePreimage::Hash(h) => {
						w.emit_u8(1)?;
						w.emit_slice(&h[..])?;
					},
				}
			},
			Self::HashLockedCosigned_v0(t) => {
				w.emit_u8(GENESIS_TRANSITION_TYPE_HASH_LOCKED_COSIGNED_V0)?;
				t.user_pubkey.encode(w)?;
				t.signature.encode(w)?;
				match t.unlock {
					MaybePreimage::Preimage(p) => {
						w.emit_u8(0)?;
						w.emit_slice(&p[..])?;
					},
					MaybePreimage::Hash(h) => {
						w.emit_u8(1)?;
						w.emit_slice(&h[..])?;
					},
				}
			},
			Self::Arkoor(t) => {
				w.emit_u8(GENESIS_TRANSITION_TYPE_ARKOOR)?;
				LengthPrefixedVector::new(&t.client_cosigners).encode(w)?;
				t.tap_tweak.encode(w)?;
				t.signature.encode(w)?;
			},
			Self::ScriptArkoor(t) => {
				w.emit_u8(GENESIS_TRANSITION_TYPE_SCRIPT_ARKOOR)?;
				LengthPrefixedVector::new(&t.client_cosigners).encode(w)?;
				w.emit_compact_size(t.script.len() as u64)?;
				w.emit_slice(t.script.as_bytes())?;
				t.internal_key.encode(w)?;
				w.emit_compact_size(t.merkle_branch.len() as u64)?;
				for hash in &t.merkle_branch {
					w.emit_slice(&hash.to_byte_array())?;
				}
				w.emit_compact_size(t.witness_args.len() as u64)?;
				for arg in &t.witness_args {
					w.emit_compact_size(arg.len() as u64)?;
					w.emit_slice(arg)?;
				}
				w.emit_u8(t.signature_index)?;
				w.emit_u32(t.locktime.to_consensus_u32())?;
				t.signature.encode(w)?;
			},
		}
		Ok(())
	}

	fn decode<R: io::Read + ?Sized>(r: &mut R) -> Result<Self, ProtocolDecodingError> {
		match r.read_u8()? {
			GENESIS_TRANSITION_TYPE_COSIGNED => {
				let pubkeys: Vec<PublicKey> = LengthPrefixedVector::decode(r)?.into_inner();
				if pubkeys.is_empty() {
					return Err(ProtocolDecodingError::invalid(
						"cosigned genesis transition with empty pubkey list",
					));
				}
				let signature = Option::<schnorr::Signature>::decode(r)?;
				Ok(Self::new_cosigned(pubkeys, signature))
			},
			GENESIS_TRANSITION_TYPE_HASH_LOCKED_COSIGNED => {
				let user_pubkey = PublicKey::decode(r)?;
				let signature = Option::<schnorr::Signature>::decode(r)?;
				let unlock = match r.read_u8()? {
					0 => MaybePreimage::Preimage(r.read_byte_array()?),
					1 => MaybePreimage::Hash(ProtocolEncoding::decode(r)?),
					v => return Err(ProtocolDecodingError::invalid(format_args!(
						"invalid MaybePreimage type byte: {v:#x}",
					))),
				};
				Ok(Self::HashLockedCosigned(genesis::HashLockedCosignedGenesis {
					user_pubkey, signature, unlock,
				}))
			},
			GENESIS_TRANSITION_TYPE_HASH_LOCKED_COSIGNED_V0 => {
				let user_pubkey = PublicKey::decode(r)?;
				let signature = Option::<schnorr::Signature>::decode(r)?;
				let unlock = match r.read_u8()? {
					0 => MaybePreimage::Preimage(r.read_byte_array()?),
					1 => MaybePreimage::Hash(ProtocolEncoding::decode(r)?),
					v => return Err(ProtocolDecodingError::invalid(format_args!(
						"invalid MaybePreimage type byte: {v:#x}",
					))),
				};
				Ok(Self::HashLockedCosigned_v0(genesis::HashLockedCosignedGenesis_v0 {
					user_pubkey, signature, unlock,
				}))
			},
			GENESIS_TRANSITION_TYPE_ARKOOR => {
				let cosigners = LengthPrefixedVector::decode(r)?.into_inner();
				let taptweak = TapTweakHash::decode(r)?;
				if bitcoin::secp256k1::Scalar::from_be_bytes(taptweak.to_byte_array()).is_err() {
					return Err(ProtocolDecodingError::invalid(
						"arkoor genesis tap tweak is not a valid secp256k1 scalar",
					));
				}
				let signature = Option::<schnorr::Signature>::decode(r)?;
				Ok(Self::new_arkoor(cosigners, taptweak, signature))
			},
			GENESIS_TRANSITION_TYPE_SCRIPT_ARKOOR => {
				let client_cosigners: Vec<PublicKey> = LengthPrefixedVector::decode(r)?.into_inner();
				if client_cosigners.is_empty() {
					return Err(ProtocolDecodingError::invalid(
						"script arkoor genesis transition with empty cosigner list",
					));
				}

				let script_len = r.read_compact_size()? as usize;
				if script_len > genesis::MAX_SCRIPT_ARKOOR_SCRIPT_SIZE {
					return Err(ProtocolDecodingError::invalid(format_args!(
						"script arkoor genesis tapscript too large: {script_len} bytes",
					)));
				}
				let mut script = vec![0u8; script_len];
				r.read_slice(&mut script)?;
				let script = ScriptBuf::from_bytes(script);

				let internal_key = XOnlyPublicKey::decode(r)?;

				let nb_hashes = r.read_compact_size()? as usize;
				if nb_hashes > TAPROOT_CONTROL_MAX_NODE_COUNT {
					return Err(ProtocolDecodingError::invalid(format_args!(
						"script arkoor genesis merkle branch too long: {nb_hashes} hashes",
					)));
				}
				let mut hashes = Vec::with_capacity(nb_hashes);
				for _ in 0..nb_hashes {
					hashes.push(TapNodeHash::from_byte_array(r.read_byte_array()?));
				}
				let merkle_branch = TaprootMerkleBranch::try_from(hashes)
					.expect("checked the length");

				let nb_args = r.read_compact_size()? as usize;
				if nb_args > genesis::MAX_SCRIPT_ARKOOR_WITNESS_ARGS {
					return Err(ProtocolDecodingError::invalid(format_args!(
						"script arkoor genesis has too many witness arguments: {nb_args}",
					)));
				}
				let mut witness_args = Vec::with_capacity(nb_args);
				for _ in 0..nb_args {
					let len = r.read_compact_size()? as usize;
					if len > genesis::MAX_SCRIPT_ARKOOR_WITNESS_ARG_SIZE {
						return Err(ProtocolDecodingError::invalid(format_args!(
							"script arkoor genesis witness argument too large: {len} bytes",
						)));
					}
					let mut arg = vec![0u8; len];
					r.read_slice(&mut arg)?;
					witness_args.push(arg);
				}

				let signature_index = r.read_u8()?;
				if usize::from(signature_index) > nb_args {
					return Err(ProtocolDecodingError::invalid(format_args!(
						"script arkoor genesis signature index out of range: {signature_index}",
					)));
				}

				let locktime = LockTime::from_consensus(r.read_u32()?);
				let signature = Option::<schnorr::Signature>::decode(r)?;
				Ok(Self::ScriptArkoor(ScriptArkoorGenesis {
					client_cosigners, script, internal_key, merkle_branch, witness_args,
					signature_index, locktime, signature,
				}))
			},
			v => Err(ProtocolDecodingError::invalid(format_args!(
				"invalid GenesisTransistion type byte: {v:#x}",
			))),
		}
	}
}

/// A private trait for VTXO sub-objects that have different encodings dependent on
/// the VTXO encoding version
trait VtxoVersionedEncoding: Sized {
	fn encode<W: io::Write + ?Sized>(&self, w: &mut W, version: u16) -> Result<(), io::Error>;

	fn decode<R: io::Read + ?Sized>(
		r: &mut R,
		version: u16,
	) -> Result<Self, ProtocolDecodingError>;
}

impl VtxoVersionedEncoding for Bare {
	fn encode<W: io::Write + ?Sized>(&self, w: &mut W, _version: u16) -> Result<(), io::Error> {
		w.emit_compact_size(0u64)?;
		Ok(())
	}

	fn decode<R: io::Read + ?Sized>(
		r: &mut R,
		version: u16,
	) -> Result<Self, ProtocolDecodingError> {
		// We want to be compatible with [Full] encoded VTXOs, so we just ignore
		// whatever genesis there might be.
		let _full = Full::decode(r, version)?;

		Ok(Bare)
	}
}

impl VtxoVersionedEncoding for Full {
	fn encode<W: io::Write + ?Sized>(&self, w: &mut W, _version: u16) -> Result<(), io::Error> {
		w.emit_compact_size(self.items.len() as u64)?;
		for item in &self.items {
			item.transition.encode(w)?;
			let nb_outputs = item.other_outputs.len().saturating_add(1);
			w.emit_u8(nb_outputs.try_into()
				.map_err(|_| io::Error::other("too many outputs on genesis transaction"))?)?;
			w.emit_u8(item.output_idx)?;
			for txout in &item.other_outputs {
				txout.encode(w)?;
			}
			w.emit_u64(item.fee_amount.to_sat())?;
		}
		Ok(())
	}

	fn decode<R: io::Read + ?Sized>(
		r: &mut R,
		version: u16,
	) -> Result<Self, ProtocolDecodingError> {
		let nb_genesis_items = r.read_compact_size()? as usize;
		OversizedVectorError::check::<GenesisItem>(nb_genesis_items)?;
		let mut genesis = Vec::with_capacity(nb_genesis_items);
		for _ in 0..nb_genesis_items {
			let transition = GenesisTransition::decode(r)?;
			let nb_outputs = r.read_u8()? as usize;
			let output_idx = r.read_u8()?;
			let nb_other = nb_outputs.checked_sub(1)
				.ok_or_else(|| ProtocolDecodingError::invalid("genesis item with 0 outputs"))?;
			// `output_idx` MUST index a real output of the exit tx. Otherwise
			// `GenesisItem::tx` clamps the placement and the VTXO's `point` ends
			// up referencing a sibling output or the anyone-can-spend P2A fee
			// anchor rather than the transition's own output, breaking the
			// invariant that `point` is fully determined by the genesis data.
			if output_idx as usize >= nb_outputs {
				return Err(ProtocolDecodingError::invalid(
					"genesis item output_idx out of range (>= nb_outputs)",
				));
			}
			let mut other_outputs = Vec::with_capacity(nb_other);
			for _ in 0..nb_other {
				other_outputs.push(TxOut::decode(r)?);
			}
			let fee_amount = if version == VTXO_NO_FEE_AMOUNT_VERSION {
				// Maintain backwards compatibility by assuming a fee of zero.
				Amount::ZERO
			} else {
				Amount::from_sat(r.read_u64()?)
			};
			genesis.push(GenesisItem { transition, output_idx, other_outputs, fee_amount });
		}
		Ok(Full { items: genesis })
	}
}

impl<P: Policy + ProtocolEncoding> ProtocolEncoding for Vtxo<Bare, P> {
	fn encode<W: io::Write + ?Sized>(&self, w: &mut W) -> Result<(), io::Error> {
		vtxo_encode_inner(&self, w)
	}

	fn decode<R: io::Read + ?Sized>(r: &mut R) -> Result<Self, ProtocolDecodingError> {
		Ok(vtxo_decode_inner(r)?.0)
	}
}

impl<P: Policy + ProtocolEncoding> ProtocolEncoding for Vtxo<Full, P> {
	fn encode<W: io::Write + ?Sized>(&self, w: &mut W) -> Result<(), io::Error> {
		vtxo_encode_inner(&self, w)
	}

	fn decode<R: io::Read + ?Sized>(r: &mut R) -> Result<Self, ProtocolDecodingError> {
		// Only allow coding Vtxo<Full> with no genesis items if the VTXO is a virtual
		// representation of an onchain UTXO.
		let (vtxo, _) = vtxo_decode_inner::<Full, P, _>(r)?;
		if vtxo.point() != vtxo.chain_anchor() {
			if vtxo.genesis.items.is_empty() {
				return Err(ProtocolDecodingError::invalid_err(
					VtxoValidationError::MissingGenesisItems,
					format!("VTXO {} has no genesis item data", vtxo.id()),
				));
			}
		} else {
			if !vtxo.genesis.items.is_empty() {
				return Err(ProtocolDecodingError::invalid_err(
					VtxoValidationError::UnexpectedGenesisItems,
					format!("decoded genesis item data when there shouldn't be any for VTXO {}", vtxo.id()),
				));
			}
		}
		Ok(vtxo)
	}
}

fn vtxo_encode_inner<G, P, W>(vtxo: &Vtxo<G, P>, w: &mut W) -> Result<(), io::Error>
where
	G: VtxoVersionedEncoding,
	P: Policy + ProtocolEncoding,
	W: io::Write + ?Sized,
{
	let version = VTXO_ENCODING_VERSION;
	w.emit_u16(version)?;
	w.emit_u64(vtxo.amount.to_sat())?;
	w.emit_u32(vtxo.expiry_height.to_u32())?;
	vtxo.server_pubkey.encode(w)?;
	w.emit_u16(vtxo.exit_delta.to_u16())?;
	vtxo.anchor_point.encode(w)?;

	vtxo.genesis.encode(w, version)?;

	vtxo.policy.encode(w)?;
	vtxo.point.encode(w)?;
	Ok(())
}

fn vtxo_decode_inner<G, P, R>(r: &mut R) -> Result<(Vtxo<G, P>, u16), ProtocolDecodingError>
where
	G: VtxoVersionedEncoding,
	P: Policy + ProtocolEncoding,
	R: io::Read + ?Sized,
{
	let version = r.read_u16()?;
	if version != VTXO_ENCODING_VERSION && version != VTXO_NO_FEE_AMOUNT_VERSION {
		return Err(ProtocolDecodingError::invalid(format_args!(
			"invalid Vtxo encoding version byte: {version:#x}",
		)));
	}

	let amount = Amount::from_sat(r.read_u64()?);
	let expiry_height = check_block_height(r.read_u32()?)
		.map_err(|e| ProtocolDecodingError::invalid_err(e, "expiry_height"))?;
	let server_pubkey = PublicKey::decode(r)?;
	let exit_delta = check_block_delta(r.read_u16()?)
		.map_err(|e| ProtocolDecodingError::invalid_err(e, "exit_delta"))?;
	let anchor_point = OutPoint::decode(r)?;

	let genesis = VtxoVersionedEncoding::decode(r, version)?;

	let policy = P::decode(r)?;
	let point = OutPoint::decode(r)?;
	let vtxo = Vtxo {
		amount, expiry_height, server_pubkey, exit_delta, anchor_point, genesis, policy, point,
	};
	Ok((vtxo, version))
}

#[cfg(test)]
mod test {
	use bitcoin::consensus::encode::serialize_hex;
	use bitcoin::hex::DisplayHex;

	use crate::test_util::encoding_roundtrip;
	use crate::test_util::dummy::{DUMMY_SERVER_KEY, DUMMY_USER_KEY};
	use crate::test_util::vectors::{
		generate_vtxo_vectors, VTXO_VECTORS, VTXO_NO_FEE_AMOUNT_VERSION_HEXES,
	};

	use super::*;

	#[test]
	fn test_generate_vtxo_vectors() {
		let g = generate_vtxo_vectors();
		// the generation code prints its inner values

		println!("\n\ngenerated:");
		println!("  anchor_tx: {}", serialize_hex(&g.anchor_tx));
		println!("  board_vtxo: {}", g.board_vtxo.serialize().as_hex().to_string());
		println!("  arkoor_htlc_out_vtxo: {}", g.arkoor_htlc_out_vtxo.serialize().as_hex().to_string());
		println!("  arkoor2_vtxo: {}", g.arkoor2_vtxo.serialize().as_hex().to_string());
		println!("  round_tx: {}", serialize_hex(&g.round_tx));
		println!("  round1_vtxo: {}", g.round1_vtxo.serialize().as_hex().to_string());
		println!("  round2_vtxo: {}", g.round2_vtxo.serialize().as_hex().to_string());
		println!("  arkoor3_vtxo: {}", g.arkoor3_vtxo.serialize().as_hex().to_string());


		let v = &*VTXO_VECTORS;
		println!("\n\nstatic:");
		println!("  anchor_tx: {}", serialize_hex(&v.anchor_tx));
		println!("  board_vtxo: {}", v.board_vtxo.serialize().as_hex().to_string());
		println!("  arkoor_htlc_out_vtxo: {}", v.arkoor_htlc_out_vtxo.serialize().as_hex().to_string());
		println!("  arkoor2_vtxo: {}", v.arkoor2_vtxo.serialize().as_hex().to_string());
		println!("  round_tx: {}", serialize_hex(&v.round_tx));
		println!("  round1_vtxo: {}", v.round1_vtxo.serialize().as_hex().to_string());
		println!("  round2_vtxo: {}", v.round2_vtxo.serialize().as_hex().to_string());
		println!("  arkoor3_vtxo: {}", v.arkoor3_vtxo.serialize().as_hex().to_string());

		assert_eq!(g.anchor_tx, v.anchor_tx, "anchor_tx does not match");
		assert_eq!(g.board_vtxo, v.board_vtxo, "board_vtxo does not match");
		assert_eq!(g.arkoor_htlc_out_vtxo, v.arkoor_htlc_out_vtxo, "arkoor_htlc_out_vtxo does not match");
		assert_eq!(g.arkoor2_vtxo, v.arkoor2_vtxo, "arkoor2_vtxo does not match");
		assert_eq!(g.round_tx, v.round_tx, "round_tx does not match");
		assert_eq!(g.round1_vtxo, v.round1_vtxo, "round1_vtxo does not match");
		assert_eq!(g.round2_vtxo, v.round2_vtxo, "round2_vtxo does not match");
		assert_eq!(g.arkoor3_vtxo, v.arkoor3_vtxo, "arkoor3_vtxo does not match");

		// this passes because the Eq is based on id which doesn't compare signatures
		assert_eq!(g, *v);
	}

	#[test]
	fn test_vtxo_no_fee_amount_version_upgrade() {
		let hexes = &*VTXO_NO_FEE_AMOUNT_VERSION_HEXES;
		let v = hexes.deserialize_test_vectors();

		// Ensure all VTXOs validate correctly.
		v.validate_vtxos();

		// Ensure each VTXO serializes and is different from the old hex.
		let board_hex = v.board_vtxo.serialize().as_hex().to_string();
		let arkoor_htlc_out_vtxo_hex = v.arkoor_htlc_out_vtxo.serialize().as_hex().to_string();
		let arkoor2_vtxo_hex = v.arkoor2_vtxo.serialize().as_hex().to_string();
		let round1_vtxo_hex = v.round1_vtxo.serialize().as_hex().to_string();
		let round2_vtxo_hex = v.round2_vtxo.serialize().as_hex().to_string();
		let arkoor3_vtxo_hex = v.arkoor3_vtxo.serialize().as_hex().to_string();
		assert_ne!(board_hex, hexes.board_vtxo);
		assert_ne!(arkoor_htlc_out_vtxo_hex, hexes.arkoor_htlc_out_vtxo);
		assert_ne!(arkoor2_vtxo_hex, hexes.arkoor2_vtxo);
		assert_ne!(round1_vtxo_hex, hexes.round1_vtxo);
		assert_ne!(round2_vtxo_hex, hexes.round2_vtxo);
		assert_ne!(arkoor3_vtxo_hex, hexes.arkoor3_vtxo);

		// Now verify that deserializing them again results in exactly the same hex. This should be
		// the case because the initial hex strings should have been created with a different
		// version, then, when we serialize the VTXOs, we should use the newest version. If you
		// deserialize a VTXO with the latest version and serialize it, you should get the same
		// result.
		let board_vtxo = Vtxo::<Full>::deserialize_hex(&board_hex).unwrap();
		assert_eq!(board_vtxo.serialize().as_hex().to_string(), board_hex);
		let arkoor_htlc_out_vtxo = Vtxo::<Full>::deserialize_hex(&arkoor_htlc_out_vtxo_hex).unwrap();
		assert_eq!(arkoor_htlc_out_vtxo.serialize().as_hex().to_string(), arkoor_htlc_out_vtxo_hex);
		let arkoor2_vtxo = Vtxo::<Full>::deserialize_hex(&arkoor2_vtxo_hex).unwrap();
		assert_eq!(arkoor2_vtxo.serialize().as_hex().to_string(), arkoor2_vtxo_hex);
		let round1_vtxo = Vtxo::<Full>::deserialize_hex(&round1_vtxo_hex).unwrap();
		assert_eq!(round1_vtxo.serialize().as_hex().to_string(), round1_vtxo_hex);
		let round2_vtxo = Vtxo::<Full>::deserialize_hex(&round2_vtxo_hex).unwrap();
		assert_eq!(round2_vtxo.serialize().as_hex().to_string(), round2_vtxo_hex);
		let arkoor3_vtxo = Vtxo::<Full>::deserialize_hex(&arkoor3_vtxo_hex).unwrap();
		assert_eq!(arkoor3_vtxo.serialize().as_hex().to_string(), arkoor3_vtxo_hex);
	}

	#[test]
	fn exit_depth() {
		let vtxos = &*VTXO_VECTORS;
		// board
		assert_eq!(vtxos.board_vtxo.exit_depth(), 1 /* cosign */);

		// round
		assert_eq!(vtxos.round1_vtxo.exit_depth(), 3 /* cosign */);

		// arkoor
		assert_eq!(
			vtxos.arkoor_htlc_out_vtxo.exit_depth(),
			1 /* cosign */ + 1 /* checkpoint*/ + 1 /* arkoor */,
		);
		assert_eq!(
			vtxos.arkoor2_vtxo.exit_depth(),
			1 /* cosign */ + 2 /* checkpoint */ + 2 /* arkoor */,
		);
		assert_eq!(
			vtxos.arkoor3_vtxo.exit_depth(),
			3 /* cosign */ + 1 /* checkpoint */ + 1 /* arkoor */,
		);
	}

	#[test]
	fn ancestor_ids() {
		let v = &*VTXO_VECTORS;

		// A board VTXO is its own chain anchor: a single genesis tx producing the
		// VTXO itself, hence no ancestors.
		assert_eq!(v.board_vtxo.exit_depth(), 1, "board is a single-tx chain anchor");
		assert!(v.board_vtxo.ancestor_ids().is_empty(),
			"a chain-anchor VTXO has no ancestors");

		// For every fixture: ancestor_ids is the whole genesis chain minus the
		// VTXO itself — length one less than the chain, never the VTXO's own id,
		// and the chain's final tx produces the VTXO itself (the invariant
		// ancestor_ids relies on).
		for vtxo in [
			&v.board_vtxo, &v.arkoor_htlc_out_vtxo, &v.arkoor2_vtxo,
			&v.round1_vtxo, &v.round2_vtxo, &v.arkoor3_vtxo,
		] {
			let ancestors = vtxo.ancestor_ids();

			assert_eq!(ancestors.len(), vtxo.exit_depth() as usize - 1,
				"ancestor_ids is the whole genesis chain except the VTXO itself");
			assert!(!ancestors.contains(&vtxo.id()),
				"ancestor_ids must never contain the VTXO's own id");

			let last = vtxo.transactions().last().expect("a VTXO has >=1 transaction");
			let last_id: VtxoId = OutPoint::new(last.tx.compute_txid(), last.output_idx as u32).into();
			assert_eq!(last_id, vtxo.id(),
				"the final genesis tx must produce the VTXO itself");
		}

		// The recovery-critical property: a VTXO's ancestor set contains the id
		// of every owned VTXO it (transitively) spent, ordered chain-anchor-first,
		// so recovery can skip a parent spent into a newer recovered child.

		// board -> arkoor1: arkoor1 spent the board.
		assert!(v.arkoor_htlc_out_vtxo.ancestor_ids().contains(&v.board_vtxo.id()),
			"a single-hop arkoor lists the board it spent as an ancestor");

		// board -> arkoor1 -> arkoor2: arkoor2 lists both, ordered anchor-first.
		let anc2 = v.arkoor2_vtxo.ancestor_ids();
		let board_pos = anc2.iter().position(|id| *id == v.board_vtxo.id())
			.expect("arkoor2 must list the board ancestor");
		let arkoor1_pos = anc2.iter().position(|id| *id == v.arkoor_htlc_out_vtxo.id())
			.expect("arkoor2 must list the arkoor1 ancestor");
		assert!(board_pos < arkoor1_pos,
			"ancestors are ordered from chain anchor down to the immediate parent");

		// A child's ancestor chain begins with its parent's whole chain (the
		// parent's own ancestors followed by the parent itself).
		let mut parent_chain = v.arkoor_htlc_out_vtxo.ancestor_ids();
		parent_chain.push(v.arkoor_htlc_out_vtxo.id());
		assert!(v.arkoor2_vtxo.ancestor_ids().starts_with(&parent_chain),
			"a child's ancestors extend its parent's full genesis chain");

		// round2 -> arkoor3: an arkoor built on a round output lists that output.
		assert!(v.arkoor3_vtxo.ancestor_ids().contains(&v.round2_vtxo.id()),
			"an arkoor spending a round output lists it as an ancestor");
	}

	#[test]
	fn test_split_genesis_roundtrip() {
		// For each fixture, splitting the encoding into bare bytes + genesis
		// bytes and reassembling must produce a byte-identical full VTXO. This
		// is the load-bearing invariant for the m0029 storage migration.
		fn check<P: Policy + ProtocolEncoding + Clone + std::fmt::Debug>(
			vtxo: &Vtxo<Full, P>,
		) where
			Vtxo<Full, P>: PartialEq,
		{
			let original = vtxo.serialize();

			let bare_bytes = vtxo.to_bare().serialize();
			let genesis_bytes = vtxo.serialize_genesis();

			let bare = Vtxo::<Bare, P>::deserialize(&bare_bytes)
				.expect("bare deserialize");
			let genesis = Full::decode(&mut &genesis_bytes[..], VTXO_ENCODING_VERSION)
				.expect("decode_genesis");
			let reassembled = bare.with_genesis(genesis)
				.expect("reassemble");

			assert_eq!(*vtxo, reassembled, "reassembled vtxo differs from original");
			assert_eq!(reassembled.serialize(), original,
				"reassembled bytes differ from original");
		}

		let v = &*VTXO_VECTORS;
		check(&v.board_vtxo);
		check(&v.arkoor_htlc_out_vtxo);
		check(&v.arkoor2_vtxo);
		check(&v.round1_vtxo);
		check(&v.round2_vtxo);
		check(&v.arkoor3_vtxo);

		// Also exercise a depth-257 genesis to cover compact_size > 252.
		let big: Vtxo<Full> = Vtxo {
			policy: VtxoPolicy::new_pubkey(DUMMY_USER_KEY.public_key()),
			amount: Amount::from_sat(10_000),
			expiry_height: BlockHeight::new(101_010),
			server_pubkey: DUMMY_SERVER_KEY.public_key(),
			exit_delta: BlockDelta::new(2016),
			anchor_point: OutPoint::new(Txid::from_slice(&[1u8; 32]).unwrap(), 1),
			genesis: Full {
				items: vec![GenesisItem {
					transition: GenesisTransition::new_cosigned(
						vec![DUMMY_USER_KEY.public_key()],
						Some(schnorr::Signature::from_slice(&[2u8; 64]).unwrap()),
					),
					output_idx: 0,
					other_outputs: vec![],
					fee_amount: Amount::ZERO,
				}; 257],
			},
			point: OutPoint::new(Txid::from_slice(&[3u8; 32]).unwrap(), 3),
		};
		check(&big);
	}

	#[test]
	fn test_genesis_length_257() {
		let vtxo: Vtxo<Full> = Vtxo {
			policy: VtxoPolicy::new_pubkey(DUMMY_USER_KEY.public_key()),
			amount: Amount::from_sat(10_000),
			expiry_height: BlockHeight::new(101_010),
			server_pubkey: DUMMY_SERVER_KEY.public_key(),
			exit_delta: BlockDelta::new(2016),
			anchor_point: OutPoint::new(Txid::from_slice(&[1u8; 32]).unwrap(), 1),
			genesis: Full {
				items: vec![GenesisItem {
					transition: GenesisTransition::new_cosigned(
						vec![DUMMY_USER_KEY.public_key()],
						Some(schnorr::Signature::from_slice(&[2u8; 64]).unwrap()),
					),
					output_idx: 0,
					other_outputs: vec![],
					fee_amount: Amount::ZERO,
				}; 257],
			},
			point: OutPoint::new(Txid::from_slice(&[3u8; 32]).unwrap(), 3),
		};
		assert_eq!(vtxo.genesis.items.len(), 257);
		encoding_roundtrip(&vtxo);
	}

	#[test]
	fn test_genesis_decoding() {
		// We should disallow decoding a Vtxo<Bare> as a Vtxo<Full> since it's nonsensical and will
		// only lead to confusing errors, such as when validating a VTXO.
		fn check<P: Policy + ProtocolEncoding + Clone + std::fmt::Debug>(
			vtxo: &Vtxo<Full, P>,
		) where
			Vtxo<Full, P>: PartialEq,
		{
			let full_bytes = vtxo.serialize();
			let bare_bytes = vtxo.as_bare_vtxo().unwrap().serialize();

			// We should support the following:
			// - Full -> Full
			// - Full -> Bare
			// - Bare -> Bare
			// We should disallow Bare -> Full.
			let full_to_full = Vtxo::<Full>::deserialize(&full_bytes).expect("works");
			let full_to_bare = Vtxo::<Bare>::deserialize(&full_bytes).expect("works");
			let bare_to_bare = Vtxo::<Bare>::deserialize(&bare_bytes).expect("works");
			Vtxo::<Full>::deserialize(&bare_bytes).expect_err("bare to full fails");

			assert_eq!(full_to_full.serialize(), full_bytes);
			assert_eq!(full_to_bare.serialize(), bare_bytes);
			assert_eq!(bare_to_bare.serialize(), bare_bytes);
		}

		let v = &*VTXO_VECTORS;
		check(&v.board_vtxo);
		check(&v.arkoor_htlc_out_vtxo);
		check(&v.arkoor2_vtxo);
		check(&v.round1_vtxo);
		check(&v.round2_vtxo);
		check(&v.arkoor3_vtxo);
	}

	/// Build a minimal single-item [Vtxo<Full>] for standardness tests.
	///
	/// The genesis chain is one cosigned transition wide; callers control
	/// the VTXO's own amount and the sibling outputs in that transition.
	fn dummy_vtxo_with(amount: Amount, other_outputs: Vec<TxOut>) -> Vtxo<Full> {
		Vtxo {
			policy: VtxoPolicy::new_pubkey(DUMMY_USER_KEY.public_key()),
			amount,
			expiry_height: BlockHeight::new(101_010),
			server_pubkey: DUMMY_SERVER_KEY.public_key(),
			exit_delta: BlockDelta::new(2016),
			anchor_point: OutPoint::new(Txid::from_slice(&[1u8; 32]).unwrap(), 1),
			genesis: Full {
				items: vec![GenesisItem {
					transition: GenesisTransition::new_cosigned(
						vec![DUMMY_USER_KEY.public_key()],
						Some(schnorr::Signature::from_slice(&[2u8; 64]).unwrap()),
					),
					output_idx: 0,
					other_outputs,
					fee_amount: Amount::ZERO,
				}],
			},
			point: OutPoint::new(Txid::from_slice(&[3u8; 32]).unwrap(), 3),
		}
	}

	/// A valid P2TR script_pubkey usable as a sibling output.
	fn dummy_p2tr_script() -> ScriptBuf {
		VtxoPolicy::new_pubkey(DUMMY_USER_KEY.public_key())
			.script_pubkey(DUMMY_SERVER_KEY.public_key(), BlockDelta::new(2016), BlockHeight::new(101_010))
	}

	#[test]
	fn check_standard_accepts_real_vtxos() {
		// The hand-rolled test vectors must all be standard so that
		// regular VTXO use never falsely trips check_standard.
		let v = &*VTXO_VECTORS;
		assert_eq!(v.board_vtxo.check_standard(), Ok(()));
		assert_eq!(v.arkoor_htlc_out_vtxo.check_standard(), Ok(()));
		assert_eq!(v.arkoor2_vtxo.check_standard(), Ok(()));
		assert_eq!(v.round1_vtxo.check_standard(), Ok(()));
		assert_eq!(v.round2_vtxo.check_standard(), Ok(()));
		assert_eq!(v.arkoor3_vtxo.check_standard(), Ok(()));
		assert!(v.board_vtxo.is_standard());
	}

	#[test]
	fn check_standard_dusty_own_output() {
		// A VTXO whose own output is below P2TR_DUST is Dusty. The
		// VtxoPolicy script is always P2TR, so the dust limit is 330 sat.
		let vtxo = dummy_vtxo_with(Amount::from_sat(100), vec![]);
		assert_eq!(vtxo.check_standard(), Err(VtxoStandardnessError::Dusty));
		assert!(!vtxo.is_standard());
	}

	#[test]
	fn check_standard_dust_sibling() {
		// Own amount is fine, but a sub-dust P2TR sibling output along
		// the exit chain should surface as DustSibling and point at the
		// offending position.
		let dust = TxOut {
			value: Amount::from_sat(100),
			script_pubkey: dummy_p2tr_script(),
		};
		let vtxo = dummy_vtxo_with(Amount::from_sat(10_000), vec![dust]);
		assert_eq!(
			vtxo.check_standard(),
			Err(VtxoStandardnessError::DustSibling {
				item_idx: 0,
				item_count: 1,
				output_idx: 0,
			}),
		);
	}

	#[test]
	fn check_standard_script_sibling() {
		// A sibling using an unrecognised script template (here just a
		// pair of arbitrary bytes that match none of P2PKH/P2SH/P2WPKH/
		// P2WSH/P2TR/OP_RETURN) trips ScriptSibling regardless of value.
		let bad = TxOut {
			value: Amount::from_sat(10_000),
			script_pubkey: ScriptBuf::from_bytes(vec![0xab, 0xcd]),
		};
		let vtxo = dummy_vtxo_with(Amount::from_sat(10_000), vec![bad]);
		assert_eq!(
			vtxo.check_standard(),
			Err(VtxoStandardnessError::ScriptSibling {
				item_idx: 0,
				item_count: 1,
				output_idx: 0,
			}),
		);
	}

	#[test]
	fn check_standard_dust_takes_priority_over_later_script_sibling() {
		// The check short-circuits on the first violation: a sub-dust
		// sibling earlier in the list wins over a bad-script one later.
		let dust = TxOut {
			value: Amount::from_sat(100),
			script_pubkey: dummy_p2tr_script(),
		};
		let bad = TxOut {
			value: Amount::from_sat(10_000),
			script_pubkey: ScriptBuf::from_bytes(vec![0xab, 0xcd]),
		};
		let vtxo = dummy_vtxo_with(Amount::from_sat(10_000), vec![dust, bad]);
		assert_eq!(
			vtxo.check_standard(),
			Err(VtxoStandardnessError::DustSibling {
				item_idx: 0,
				item_count: 1,
				output_idx: 0,
			}),
		);
	}

	mod htlc_policy_encoding {
		use crate::lightning::Preimage;
		use crate::vtxo::policy::{MAX_BLOCK_DELTA, MAX_BLOCK_HEIGHT};

		use super::*;

		fn test_policy(htlc_expiry: BlockHeight) -> VtxoPolicy {
			VtxoPolicy::new_htlc(
				DUMMY_USER_KEY.public_key(),
				DUMMY_SERVER_KEY.public_key(),
				Preimage::from([7u8; 32]).compute_payment_hash(),
				htlc_expiry,
				BlockDelta::new(144),
			).unwrap()
		}

		/// Encode [test_policy] with another claim exit delta, also one the
		/// constructor refuses.
		fn encode_with_claim_exit_delta(claim_exit_delta: BlockDelta) -> Vec<u8> {
			let mut policy = test_policy(BlockHeight::new(100_000));
			match policy {
				VtxoPolicy::Htlc(ref mut p) => p.claim_exit_delta = claim_exit_delta,
				_ => unreachable!(),
			}
			policy.serialize()
		}

		#[test]
		fn roundtrip() {
			encoding_roundtrip(&test_policy(BlockHeight::new(100_000)));
		}

		#[test]
		fn roundtrip_as_server_policy() {
			encoding_roundtrip(&ServerVtxoPolicy::User(test_policy(BlockHeight::new(100_000))));
		}

		#[test]
		fn decode_rejects_invalid_expiry_height() {
			let buf = test_policy(MAX_BLOCK_HEIGHT + BlockDelta::new(1)).serialize();
			VtxoPolicy::deserialize(&buf)
				.expect_err("out-of-bounds htlc_expiry must be rejected");
			ServerVtxoPolicy::deserialize(&buf)
				.expect_err("out-of-bounds htlc_expiry must be rejected");
		}

		#[test]
		fn rejects_zero_expiry_height() {
			VtxoPolicy::new_htlc(
				DUMMY_USER_KEY.public_key(),
				DUMMY_SERVER_KEY.public_key(),
				Preimage::from([7u8; 32]).compute_payment_hash(),
				BlockHeight::ZERO,
				BlockDelta::new(144),
			).expect_err("zero htlc_expiry must be rejected");

			let mut policy = test_policy(BlockHeight::new(100_000));
			match policy {
				VtxoPolicy::Htlc(ref mut p) => p.htlc_expiry = BlockHeight::ZERO,
				_ => unreachable!(),
			}
			let buf = policy.serialize();
			VtxoPolicy::deserialize(&buf)
				.expect_err("zero htlc_expiry must be rejected");
			ServerVtxoPolicy::deserialize(&buf)
				.expect_err("zero htlc_expiry must be rejected");
		}

		#[test]
		fn decode_rejects_invalid_claim_exit_delta() {
			let buf = encode_with_claim_exit_delta(MAX_BLOCK_DELTA + BlockDelta::new(1));
			VtxoPolicy::deserialize(&buf)
				.expect_err("out-of-bounds claim_exit_delta must be rejected");
			ServerVtxoPolicy::deserialize(&buf)
				.expect_err("out-of-bounds claim_exit_delta must be rejected");
		}

		#[test]
		fn rejects_zero_claim_exit_delta() {
			VtxoPolicy::new_htlc(
				DUMMY_USER_KEY.public_key(),
				DUMMY_SERVER_KEY.public_key(),
				Preimage::from([7u8; 32]).compute_payment_hash(),
				BlockHeight::new(100_000),
				BlockDelta::ZERO,
			).expect_err("zero claim_exit_delta must be rejected");

			let buf = encode_with_claim_exit_delta(BlockDelta::ZERO);
			VtxoPolicy::deserialize(&buf)
				.expect_err("zero claim_exit_delta must be rejected");
			ServerVtxoPolicy::deserialize(&buf)
				.expect_err("zero claim_exit_delta must be rejected");
		}
	}

	mod genesis_transition_encoding {
		use bitcoin::ScriptBuf;
		use bitcoin::absolute::LockTime;
		use bitcoin::hashes::{sha256, Hash};
		use bitcoin::secp256k1::{Keypair, PublicKey};
		use bitcoin::taproot::{TapNodeHash, TapTweakHash, TaprootMerkleBranch};
		use std::str::FromStr;

		use crate::encode::ProtocolEncoding;
		use crate::test_util::encoding_roundtrip;
		use super::genesis::{
			ArkoorGenesis, CosignedGenesis, GenesisTransition, HashLockedCosignedGenesis_v0,
			ScriptArkoorGenesis, MAX_SCRIPT_ARKOOR_SCRIPT_SIZE, MAX_SCRIPT_ARKOOR_WITNESS_ARGS,
			MAX_SCRIPT_ARKOOR_WITNESS_ARG_SIZE,
		};
		use super::MaybePreimage;

		fn test_pubkey() -> PublicKey {
			Keypair::from_str(
				"916da686cedaee9a9bfb731b77439f2a3f1df8664e16488fba46b8d2bfe15e92"
			).unwrap().public_key()
		}

		fn test_signature() -> bitcoin::secp256k1::schnorr::Signature {
			"cc8b93e9f6fbc2506bb85ae8bbb530b178daac49704f5ce2e3ab69c266fd5932\
			 0b28d028eef212e3b9fdc42cfd2e0760a0359d3ea7d2e9e8cfe2040e3f1b71ea"
				.parse().unwrap()
		}

		#[test]
		fn cosigned_with_signature() {
			let transition = GenesisTransition::Cosigned(CosignedGenesis {
				pubkeys: vec![test_pubkey()],
				signature: Some(test_signature()),
			});
			encoding_roundtrip(&transition);
		}

		#[test]
		fn cosigned_without_signature() {
			let transition = GenesisTransition::Cosigned(CosignedGenesis {
				pubkeys: vec![test_pubkey()],
				signature: None,
			});
			encoding_roundtrip(&transition);
		}

		#[test]
		fn cosigned_empty_pubkeys_rejected() {
			let mut buf = Vec::new();
			buf.push(super::GENESIS_TRANSITION_TYPE_COSIGNED);
			buf.push(0x00); // LengthPrefixedVector length = 0
			buf.push(0x00); // Option::<Signature> = None
			let err = GenesisTransition::deserialize(&mut buf.as_slice())
				.expect_err("empty pubkeys must be rejected");
			assert!(format!("{err}").contains("empty pubkey list"), "got: {err}");
		}

		#[test]
		fn cosigned_multiple_pubkeys() {
			let pk1 = test_pubkey();
			let pk2 = Keypair::from_str(
				"fab9e598081a3e74b2233d470c4ad87bcc285b6912ed929568e62ac0e9409879"
			).unwrap().public_key();

			let transition = GenesisTransition::Cosigned(CosignedGenesis {
				pubkeys: vec![pk1, pk2],
				signature: Some(test_signature()),
			});
			encoding_roundtrip(&transition);
		}

		#[test]
		fn script_arkoor() {
			let leaf = |n: u8| TapNodeHash::from_byte_array([n; 32]);
			let transition = ScriptArkoorGenesis {
				client_cosigners: vec![test_pubkey()],
				script: ScriptBuf::from_bytes(vec![0x51; 40]),
				internal_key: test_pubkey().x_only_public_key().0,
				merkle_branch: TaprootMerkleBranch::try_from(vec![leaf(1), leaf(2)]).unwrap(),
				witness_args: vec![vec![7u8; 32], vec![]],
				signature_index: 2,
				locktime: LockTime::from_consensus(100_000),
				signature: Some(test_signature()),
			};
			encoding_roundtrip(&GenesisTransition::ScriptArkoor(transition.clone()));

			// without signature, witness arguments and merkle branch
			let minimal = ScriptArkoorGenesis {
				merkle_branch: TaprootMerkleBranch::default(),
				witness_args: vec![],
				signature_index: 0,
				locktime: LockTime::ZERO,
				signature: None,
				..transition.clone()
			};
			encoding_roundtrip(&GenesisTransition::ScriptArkoor(minimal));

			// no cosigners is rejected
			let bad = ScriptArkoorGenesis { client_cosigners: vec![], ..transition.clone() };
			GenesisTransition::deserialize(&GenesisTransition::ScriptArkoor(bad).serialize())
				.expect_err("empty cosigner list must be rejected");

			// a signature index after the last witness argument is rejected
			let bad = ScriptArkoorGenesis { signature_index: 3, ..transition.clone() };
			GenesisTransition::deserialize(&GenesisTransition::ScriptArkoor(bad).serialize())
				.expect_err("signature index out of range must be rejected");

			// oversized items are rejected
			let bad = ScriptArkoorGenesis {
				script: ScriptBuf::from_bytes(vec![0x51; MAX_SCRIPT_ARKOOR_SCRIPT_SIZE + 1]),
				..transition.clone()
			};
			GenesisTransition::deserialize(&GenesisTransition::ScriptArkoor(bad).serialize())
				.expect_err("oversized tapscript must be rejected");
			let bad = ScriptArkoorGenesis {
				witness_args: vec![vec![0u8; MAX_SCRIPT_ARKOOR_WITNESS_ARG_SIZE + 1]],
				..transition.clone()
			};
			GenesisTransition::deserialize(&GenesisTransition::ScriptArkoor(bad).serialize())
				.expect_err("oversized witness argument must be rejected");
			let bad = ScriptArkoorGenesis {
				witness_args: vec![vec![]; MAX_SCRIPT_ARKOOR_WITNESS_ARGS + 1],
				..transition
			};
			GenesisTransition::deserialize(&GenesisTransition::ScriptArkoor(bad).serialize())
				.expect_err("too many witness arguments must be rejected");
		}

		#[test]
		fn hash_locked_cosigned_with_preimage() {
			let preimage = [0x42u8; 32];
			let transition = GenesisTransition::HashLockedCosigned_v0(HashLockedCosignedGenesis_v0 {
				user_pubkey: test_pubkey(),
				signature: Some(test_signature()),
				unlock: MaybePreimage::Preimage(preimage),
			});
			encoding_roundtrip(&transition);
		}

		#[test]
		fn hash_locked_cosigned_with_hash() {
			let hash = sha256::Hash::hash(b"test preimage");
			let transition = GenesisTransition::HashLockedCosigned_v0(HashLockedCosignedGenesis_v0 {
				user_pubkey: test_pubkey(),
				signature: Some(test_signature()),
				unlock: MaybePreimage::Hash(hash),
			});
			encoding_roundtrip(&transition);
		}

		#[test]
		fn hash_locked_cosigned_without_signature() {
			let preimage = [0x42u8; 32];
			let transition = GenesisTransition::HashLockedCosigned_v0(HashLockedCosignedGenesis_v0 {
				user_pubkey: test_pubkey(),
				signature: None,
				unlock: MaybePreimage::Preimage(preimage),
			});
			encoding_roundtrip(&transition);
		}

		#[test]
		fn arkoor_with_signature() {
			let tap_tweak = TapTweakHash::from_slice(&[0xabu8; 32]).unwrap();
			let transition = GenesisTransition::Arkoor(ArkoorGenesis {
				client_cosigners: vec![test_pubkey()],
				tap_tweak,
				signature: Some(test_signature()),
			});
			encoding_roundtrip(&transition);
		}

		#[test]
		fn arkoor_without_signature() {
			let tap_tweak = TapTweakHash::from_slice(&[0xabu8; 32]).unwrap();
			let transition = GenesisTransition::Arkoor(ArkoorGenesis {
				client_cosigners: vec![test_pubkey()],
				tap_tweak,
				signature: None,
			});
			encoding_roundtrip(&transition);
		}

		#[test]
		fn arkoor_out_of_range_tweak_rejected() {
			// A tap tweak at or above the secp256k1 curve order is not a valid
			// musig scalar and would panic in `musig::tweaked_key_agg` during
			// validation; decoding must reject it at the untrusted-input boundary.
			let valid = GenesisTransition::Arkoor(ArkoorGenesis {
				client_cosigners: vec![test_pubkey()],
				tap_tweak: TapTweakHash::from_slice(&[0xabu8; 32]).unwrap(),
				signature: None,
			});
			let mut bytes = valid.serialize();
			// Trailing layout is [tap_tweak: 32 bytes][signature: 64 bytes];
			// overwrite the tweak with all-ones, which exceeds the curve order.
			let n = bytes.len();
			for b in &mut bytes[n - 96 .. n - 64] {
				*b = 0xff;
			}
			let err = GenesisTransition::deserialize(&mut bytes.as_slice())
				.expect_err("out-of-range tap tweak must be rejected");
			assert!(
				format!("{err}").contains("not a valid secp256k1 scalar"),
				"got: {err}",
			);
		}
	}
}
