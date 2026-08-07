//! Utilities to create out-of-round transactions using
//! checkpoint transactions.
//!
//! # Checkpoints keep users and the server safe
//!
//! When an Ark transaction is spent out-of-round a new
//! transaction is added on top of that. In the naive
//! approach we just keep adding transactions and the
//! chain becomes longer.
//!
//! A first problem is that this can become unsafe for the server.
//! If a client performs a partial exit attack the server
//! will have to broadcast a long chain of transactions
//! to get the forfeit published.
//!
//! A second problem is that if one user exits it affects everyone.
//! In their chunk of the tree. The server cannot sweep the funds
//! anymore and all other users are forced to collect their funds
//! from the chain (which can be expensive).
//!
//! # How do they work
//!
//! The core idea is that each out-of-round spent will go through
//! a checkpoint transaction. The checkpoint transaction has the policy
//! `A + S or S after expiry`.
//!
//! Note, that the `A+S` path is fast and will always take priority.
//! Users will still be able to exit their funds at any time.
//! But if a partial exit occurs, the server can just broadcast
//! a single checkpoint transaction and continue like nothing happened.
//!
//! Other users will be fully unaffected by this. Their [Vtxo] will now
//! be anchored in the checkpoint which can be swept after expiry.
//!
//! # Usage
//!
//! This module creates a checkpoint transaction that originates
//! from a single [Vtxo]. It is a low-level construct and the developer
//! has to compute the paid amount, change and fees themselves.
//!
//! The core construct is [ArkoorBuilder] which can be
//! used to build arkoor transactions. The struct is designed to be
//! used by both the client and the server.
//!
//! `ArkoorBuilder::new`  is a constructor that validates
//! the intended transaction. At this point, all transactions that
//! will be constructed are fully designed. You can
//! use [ArkoorBuilder::build_unsigned_vtxos] to construct the
//! vtxos but they will still lack signatures.
//!
//! Constructing the signatures is an interactive process in which the
//! server signs first.
//!
//! The client will call [ArkoorBuilder::generate_user_nonces]
//! which will update the builder-state to  [state::UserGeneratedNonces].
//! The client will create a [ArkoorCosignRequest] which contains the details
//! about the arkoor payment including the user nonces. The server will
//! respond with a [ArkoorCosignResponse] which can be used to finalize all
//! signatures. At the end the client can call [ArkoorBuilder::build_signed_vtxos]
//! to get their fully signed VTXOs.
//!
//! The server will also use [ArkoorBuilder::from_cosign_request]
//! to construct a builder. The [ArkoorBuilder::server_cosign]
//! will construct the [ArkoorCosignResponse] which is sent to the client.
//!
//! # Dust isolation
//!
//! The bitcoin network considers any output below 330 sat dust.
//! A transaction with a dust output is considered non-standard and
//! will not be relayed to miners. The transaction is still valid,
//! but it is hard to get it onchain. We don't want clients or the
//! server to face these difficulties.
//!
//! We accept the limitations of the bitcoin network. Exiting a
//! dust-valued vtxo is hard.
//!
//! However, we do not want these problems to escalate to other
//! (and potentially larger) vtxos.
//!
//! The key idea of dust-isolation: we don't want a transaction to
//! mix large and dust outputs. We split dust outputs out into a
//! dust-isolation transaction.
//!
//! E.g. a client who has a 100_000 sat vtxo and pays 160 sat.
//! The checkpoint tx has two outputs:
//! - 99_670 sat (change vtxo)
//! - 330 sat (to the dust-isolation tx)
//!
//! The dust-isolation tx has:
//! - 170 sat (dust change)
//! - 160 sat (payment amount)
//!
//! In the dust-isolation transaction we allow outputs below twice
//! the dust limit.
//!
//! E.g. a user with a 600 sat vtxo pays 100 sat. Splitting
//! [230, 100] sat into dust-isolation would leave 270 sat as
//! change, which is dust again. So both outputs go to the
//! dust-isolation tx. The checkpoint tx has a single 600 sat output.
//!
//! The tx that spends a VTXO never has a dust output. The only exception is a
//! VTXO that is dust itself.
//!

pub mod package;

use std::marker::PhantomData;

use bitcoin::hashes::Hash;
use bitcoin::sighash::{self, SighashCache};
use bitcoin::amount::CheckedSum;
use bitcoin::{
	Amount, OutPoint, ScriptBuf, Sequence, TapSighash, TapSighashType, Transaction, TxIn, TxOut, Txid, Witness
};
use bitcoin::taproot::{LeafVersion, TapTweakHash};
use bitcoin::secp256k1::{schnorr, Keypair, PublicKey};
use bitcoin_ext::{fee, P2TR_DUST, TxOutExt};
use secp256k1_musig::musig::PublicNonce;

use crate::{musig, scripts, Vtxo, VtxoId, ServerVtxo};
use crate::attestations::ArkoorCosignAttestation;
use crate::lightning::Preimage;
use crate::vtxo::{Full, NoUserPubkeyError, ServerVtxoPolicy, TapScriptClause, VtxoPolicy, VtxoRef};
use crate::vtxo::genesis::{GenesisItem, GenesisTransition, ScriptArkoorGenesis};

pub use package::ArkoorPackageBuilder;


#[derive(Debug, Clone, PartialEq, Eq, Hash, thiserror::Error)]
pub enum ArkoorConstructionError {
	#[error("Input amount of {input} does not match output amount of {output}")]
	Unbalanced {
		input: Amount,
		output: Amount,
	},
	#[error("An output is below the dust threshold")]
	Dust,
	#[error("Dust isolation is used but not needed")]
	IsolationNotNeeded,
	#[error("At least one output is required")]
	NoOutputs,
	#[error("An output has zero value")]
	ZeroValueOutput,
	#[error("Too many outputs provided")]
	TooManyOutputs,
	#[error("Too many inputs provided")]
	TooManyInputs,
	#[error("Total amount overflowed while allocating outputs to inputs")]
	Overflow,
	#[error(transparent)]
	NoUserPubkey(#[from] NoUserPubkeyError),
	#[error("An output uses the server pubkey as its user pubkey")]
	ServerKeyAsUserKey,
	#[error("Invalid input spend: {msg}")]
	InvalidInputSpend {
		msg: &'static str,
	},
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, thiserror::Error)]
pub enum ArkoorSigningError {
	#[error("Invalid attestation")]
	InvalidAttestation(AttestationError),
	#[error("An error occurred while building arkoor: {0}")]
	ArkoorConstructionError(ArkoorConstructionError),
	#[error("Wrong number of user nonces provided. Expected {expected}, got {got}")]
	InvalidNbUserNonces {
		expected: usize,
		got: usize,
	},
	#[error("Wrong number of server nonces provided. Expected {expected}, got {got}")]
	InvalidNbServerNonces {
		expected: usize,
		got: usize,
	},
	#[error("Incorrect signing key provided. Expected {expected}, got {got}")]
	IncorrectKey {
		expected: PublicKey,
		got: PublicKey,
	},
	#[error("Wrong number of server partial sigs. Expected {expected}, got {got}")]
	InvalidNbServerPartialSigs {
		expected: usize,
		got: usize
	},
	#[error("Invalid partial signature at index {index}")]
	InvalidPartialSignature {
		index: usize,
	},
	#[error("Wrong number of packages. Expected {expected}, got {got}")]
	InvalidNbPackages {
		expected: usize,
		got: usize,
	},
	#[error("Wrong number of keypairs. Expected {expected}, got {got}")]
	InvalidNbKeypairs {
		expected: usize,
		got: usize,
	},
}

/// The destination of an arkoor pacakage
///
/// Because arkoor does not allow multiple inputs, often the destinations
/// are broken up into multiple VTXOs with the same policy.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize, Serialize)]
pub struct ArkoorDestination {
	pub total_amount: Amount,
	#[serde(with = "crate::encode::serde")]
	pub policy: VtxoPolicy,
}

/// The spend path used to spend the input vtxo of an arkoor transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputSpend {
	/// The cooperative keyspend path, cosigned by the input policy's user
	/// and the server.
	Keyspend,
	/// The cosigned claim clause of an htlc vtxo, revealing the preimage.
	/// The server should only cosign this path when the preimage is valid.
	HtlcClaim { preimage: Preimage },
	/// The cosigned refund clause of an htlc vtxo. The server should only
	/// cosign this path after the htlc expiry.
	HtlcRefund,
}

impl InputSpend {
	/// Validate that this input spend can spend the given policy and
	/// return the user-side key that cosigns the input spend with the
	/// server.
	pub fn cosign_pubkey(
		&self,
		policy: &VtxoPolicy,
	) -> Result<PublicKey, ArkoorConstructionError> {
		match self {
			Self::Keyspend => {
				// an htlc has no single user key to keyspend with
				Ok(policy.user_pubkey().ok_or(NoUserPubkeyError)?)
			},
			Self::HtlcClaim { preimage } => {
				let htlc = policy.as_htlc()
					.ok_or(ArkoorConstructionError::InvalidInputSpend {
						msg: "htlc claim spend of a non-htlc vtxo",
					})?;
				if preimage.compute_payment_hash() != htlc.payment_hash {
					return Err(ArkoorConstructionError::InvalidInputSpend {
						msg: "preimage doesn't match the htlc payment hash",
					});
				}
				Ok(htlc.claim_pubkey)
			},
			Self::HtlcRefund => {
				let htlc = policy.as_htlc()
					.ok_or(ArkoorConstructionError::InvalidInputSpend {
						msg: "htlc refund spend of a non-htlc vtxo",
					})?;
				Ok(htlc.refund_pubkey)
			},
		}
	}

	/// The locktime required on the transaction spending the input.
	///
	/// The htlc refund clause has an absolute timelock at the htlc expiry.
	fn locktime(&self, policy: &VtxoPolicy) -> bitcoin::absolute::LockTime {
		match self {
			Self::HtlcRefund => {
				let htlc = policy.as_htlc().expect("validated at construction");
				htlc.htlc_expiry.to_locktime()
					.expect("htlc_expiry is a valid height by MAX_BLOCK_HEIGHT invariant")
			},
			// Neither has a timelock. No cosigned path has a relative
			// timelock either, so the sequence is the same for all of them.
			Self::Keyspend | Self::HtlcClaim { .. } => bitcoin::absolute::LockTime::ZERO,
		}
	}

	/// The tapscript of the spent clause, [None] for the keyspend path.
	fn spent_tapscript(
		&self,
		policy: &VtxoPolicy,
		server_pubkey: PublicKey,
	) -> Option<ScriptBuf> {
		match self {
			Self::Keyspend => None,
			Self::HtlcClaim { .. } => {
				let htlc = policy.as_htlc().expect("validated at construction");
				Some(htlc.claim_cosign_clause(server_pubkey).tapscript())
			},
			Self::HtlcRefund => {
				let htlc = policy.as_htlc().expect("validated at construction");
				Some(htlc.refund_cosign_clause(server_pubkey).tapscript())
			},
		}
	}

	/// The witness stack items of the spent clause without the signature.
	fn witness_args(&self) -> Vec<Vec<u8>> {
		match self {
			Self::Keyspend | Self::HtlcRefund => vec![],
			Self::HtlcClaim { preimage } => vec![preimage.as_ref().to_vec()],
		}
	}

	/// The position of the signature in the witness stack of the spent
	/// clause.
	fn signature_index(&self) -> u8 {
		match self {
			// the key check is the last part of both HTLC cosign clauses
			Self::Keyspend | Self::HtlcRefund | Self::HtlcClaim { .. } => 0,
		}
	}
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArkoorCosignResponse {
	pub server_pub_nonces: Vec<musig::PublicNonce>,
	pub server_partial_sigs: Vec<musig::PartialSignature>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArkoorCosignRequest<V> {
	pub user_pub_nonces: Vec<musig::PublicNonce>,
	pub input: V,
	pub input_spend: InputSpend,
	pub outputs: Vec<ArkoorDestination>,
	pub isolated_outputs: Vec<ArkoorDestination>,
	pub attestation: ArkoorCosignAttestation,
}

impl<V> ArkoorCosignRequest<V> {
	pub fn new_with_attestation(
		user_pub_nonces: Vec<musig::PublicNonce>,
		input: V,
		input_spend: InputSpend,
		outputs: Vec<ArkoorDestination>,
		isolated_outputs: Vec<ArkoorDestination>,
		attestation: ArkoorCosignAttestation,
	) -> Self {
		Self {
			user_pub_nonces,
			input,
			input_spend,
			outputs,
			isolated_outputs,
			attestation,
		}
	}

	pub fn all_outputs(&self) -> impl Iterator<Item = &ArkoorDestination> + Clone {
		self.outputs.iter().chain(&self.isolated_outputs)
	}
}

impl<V: VtxoRef> ArkoorCosignRequest<V> {
	/// Regular keyspend
	pub fn new(
		user_pub_nonces: Vec<musig::PublicNonce>,
		input: V,
		outputs: Vec<ArkoorDestination>,
		isolated_outputs: Vec<ArkoorDestination>,
		keypair: &Keypair,
	) -> Self {
		let all_outputs = &outputs.iter().chain(&isolated_outputs).collect::<Vec<_>>();
		let attestation = ArkoorCosignAttestation::new(input.vtxo_id(), all_outputs, keypair);

		Self::new_with_attestation(
			user_pub_nonces,
			input,
			InputSpend::Keyspend,
			outputs,
			isolated_outputs,
			attestation,
		)
	}

	/// Variant that takes the [InputSpend] type.
	pub fn new_with_spend(
		user_pub_nonces: Vec<musig::PublicNonce>,
		input: V,
		input_spend: InputSpend,
		outputs: Vec<ArkoorDestination>,
		isolated_outputs: Vec<ArkoorDestination>,
		keypair: &Keypair,
	) -> Self {
		let all_outputs = &outputs.iter().chain(&isolated_outputs).collect::<Vec<_>>();
		let attestation = ArkoorCosignAttestation::new(input.vtxo_id(), all_outputs, keypair);

		Self::new_with_attestation(
			user_pub_nonces,
			input,
			input_spend,
			outputs,
			isolated_outputs,
			attestation,
		)
	}
}

impl ArkoorCosignRequest<VtxoId> {
	pub fn with_vtxo(self, vtxo: Vtxo<Full>) -> Result<ArkoorCosignRequest<Vtxo<Full>>, &'static str> {
		if self.input != vtxo.id() {
			return Err("Input vtxo id does not match the provided vtxo id")
		}

		Ok(ArkoorCosignRequest::new_with_attestation(
			self.user_pub_nonces,
			vtxo,
			self.input_spend,
			self.outputs,
			self.isolated_outputs,
			self.attestation,
		))
	}
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Hash)]
#[error("invalid attestation")]
pub struct AttestationError;

impl ArkoorCosignRequest<Vtxo> {
	pub fn verify_attestation(&self) -> Result<(), AttestationError> {
		// The attestation must be signed by the key that cosigns the input
		// spend: the policy's user key on the keyspend path, the claim or
		// refund party's key for the htlc clauses.
		let cosign_pubkey = self.input_spend.cosign_pubkey(self.input.policy())
			.map_err(|_| AttestationError)?;
		let outputs = self.all_outputs().collect::<Vec<_>>();
		self.attestation.verify(&self.input, cosign_pubkey, &outputs)
			.map_err(|_| AttestationError)
	}
}

pub mod state {
	/// There are two paths that a can be followed
	///
	/// 1. [Initial] -> [UserGeneratedNonces] -> [UserSigned]
	/// 2. [Initial] -> [ServerCanCosign] -> [ServerSigned]
	///
	/// The first option is taken by the user and the second by the server

	mod sealed {
		pub trait Sealed {}
		impl Sealed for super::Initial {}
		impl Sealed for super::UserGeneratedNonces {}
		impl Sealed for super::UserSigned {}
		impl Sealed for super::ServerCanCosign {}
		impl Sealed for super::ServerSigned {}
	}

	pub trait BuilderState: sealed::Sealed {}

	// The initial state of the builder
	pub struct Initial;
	impl BuilderState for Initial {}

	// The user has generated their nonces
	pub struct UserGeneratedNonces;
	impl BuilderState for UserGeneratedNonces {}

	// The user can sign
	pub struct UserSigned;
	impl BuilderState for UserSigned {}

	// The server can cosign
	pub struct ServerCanCosign;
	impl BuilderState for ServerCanCosign {}


	/// The server has signed and knows the partial signatures
	pub struct ServerSigned;
	impl BuilderState for ServerSigned {}
}

pub struct ArkoorBuilder<S: state::BuilderState> {
	// These variables are provided by the user
	/// The input vtxo to be spent
	input: Vtxo<Full>,
	/// The spend path used to spend the input vtxo
	input_spend: InputSpend,
	/// Regular output vtxos
	///
	/// Each one gets its own checkpoint output. Sub-dust amounts are allowed
	/// here only when the input is below [P2TR_DUST] itself. See the dust
	/// isolation section in the module docs.
	///
	/// This is empty when all outputs are isolated.
	outputs: Vec<ArkoorDestination>,
	/// Isolated outputs that will go through an isolation tx
	///
	/// Each one must be below twice [P2TR_DUST]. See the dust isolation
	/// section in the module docs.
	isolated_outputs: Vec<ArkoorDestination>,

	/// Data on the checkpoint tx
	///
	/// - the unsigned checkpoint transaction
	/// - the txid of the checkpoint transaction
	checkpoint_data: (Transaction, Txid),
	/// The unsigned arkoor transactions (one per normal output)
	unsigned_arkoor_txs: Vec<Transaction>,
	/// The unsigned isolation fanout transaction (only when dust isolation is needed)
	/// Splits the combined dust checkpoint output into k outputs with user's final policies
	unsigned_isolation_fanout_tx: Option<Transaction>,
	/// The sighashes that must be signed
	sighashes: Vec<TapSighash>,
	/// Taptweak derived from the input vtxo's policy.
	input_tweak: TapTweakHash,
	/// Taptweak for all outputs of the checkpoint tx.
	checkpoint_policy_tweak: TapTweakHash,
	/// The [VtxoId]s of all new [Vtxo]s that will be created
	new_vtxo_ids: Vec<VtxoId>,

	//  These variables are filled in when the state progresses
	/// We need 1 signature for the checkpoint transaction
	/// We need n signatures. This is one for each arkoor tx
	/// The keypair used to generate nonces and the attestation
	user_keypair: Option<Keypair>,
	/// `1+n` public nonces created by the user
	user_pub_nonces: Option<Vec<musig::PublicNonce>>,
	/// `1+n` secret nonces created by the user
	user_sec_nonces: Option<Vec<musig::SecretNonce>>,
	/// `1+n` public nonces created by the server
	server_pub_nonces: Option<Vec<musig::PublicNonce>>,
	/// `1+n` partial signatures created by the server
	server_partial_sigs: Option<Vec<musig::PartialSignature>>,
	/// `1+n` signatures that are signed by the user and server
	full_signatures: Option<Vec<schnorr::Signature>>,

	_state: PhantomData<S>,
}

impl<S: state::BuilderState> ArkoorBuilder<S> {
	/// Access the input VTXO
	pub fn input(&self) -> &Vtxo<Full> {
		&self.input
	}

	/// Access the regular (non-isolated) outputs of the builder
	pub fn normal_outputs(&self) -> &[ArkoorDestination] {
		&self.outputs
	}

	/// Access the isolated outputs of the builder
	pub fn isolated_outputs(&self) -> &[ArkoorDestination] {
		&self.isolated_outputs
	}

	/// Access all outputs of the builder
	pub fn all_outputs(
		&self,
	) -> impl Iterator<Item = &ArkoorDestination> + Clone {
		self.outputs.iter().chain(&self.isolated_outputs)
	}

	fn build_checkpoint_vtxo_at(
		&self,
		output_idx: usize,
		checkpoint_sig: Option<schnorr::Signature>
	) -> ServerVtxo<Full> {
		let output = &self.outputs[output_idx];
		let (checkpoint_tx, checkpoint_txid) = &self.checkpoint_data;

		Vtxo {
			amount: output.total_amount,
			policy: ServerVtxoPolicy::new_checkpoint(self.input_cosign_pubkey()),
			expiry_height: self.input.expiry_height,
			server_pubkey: self.input.server_pubkey,
			exit_delta: self.input.exit_delta,
			point: OutPoint::new(*checkpoint_txid, u32::try_from(output_idx).expect("output index fits in u32")),
			anchor_point: self.input.anchor_point,
			genesis: Full {
				items: self.input.genesis.items.clone().into_iter().chain([
					GenesisItem {
						transition: self.input_transition(checkpoint_sig),
						output_idx: u8::try_from(output_idx).expect("arkoor output index fits in u8"),
						other_outputs: checkpoint_tx.output
							.iter().enumerate()
							.filter_map(|(i, txout)| {
								if i == output_idx || txout.is_p2a_fee_anchor() {
									None
								} else {
									Some(txout.clone())
								}
							})
							.collect(),
						fee_amount: Amount::ZERO,
					},
				]).collect(),
			},
		}
	}

	fn build_vtxo_at(
		&self,
		output_idx: usize,
		checkpoint_sig: Option<schnorr::Signature>,
		arkoor_sig: Option<schnorr::Signature>,
	) -> Vtxo<Full> {
		let output = &self.outputs[output_idx];
		let (checkpoint_tx, _txid) = &self.checkpoint_data;

		// Two-transition genesis: Input → Checkpoint → Arkoor
		let checkpoint_policy = ServerVtxoPolicy::new_checkpoint(self.input_cosign_pubkey());

		Vtxo {
			amount: output.total_amount,
			policy: output.policy.clone(),
			expiry_height: self.input.expiry_height,
			server_pubkey: self.input.server_pubkey,
			exit_delta: self.input.exit_delta,
			point: self.new_vtxo_ids[output_idx].to_point(),
			anchor_point: self.input.anchor_point,
			genesis: Full {
				items: self.input.genesis.items.iter().cloned().chain([
					GenesisItem {
						transition: self.input_transition(checkpoint_sig),
						output_idx: u8::try_from(output_idx).expect("arkoor output index fits in u8"),
						other_outputs: checkpoint_tx.output
							.iter().enumerate()
							.filter_map(|(i, txout)| {
								if i == output_idx || txout.is_p2a_fee_anchor() {
									None
								} else {
									Some(txout.clone())
								}
							})
							.collect(),
						fee_amount: Amount::ZERO,
					},
					GenesisItem {
						transition: GenesisTransition::new_arkoor(
							vec![self.input_cosign_pubkey()],
							checkpoint_policy.taproot(
								self.input.server_pubkey,
								self.input.exit_delta,
								self.input.expiry_height,
							).tap_tweak(),
							arkoor_sig,
						),
						output_idx: 0,
						other_outputs: vec![],
						fee_amount: Amount::ZERO,
					}
				]).collect(),
			},
		}
	}

	/// Build the isolated vtxo at the given index
	///
	/// Only used when dust isolation is active.
	fn build_isolated_vtxo_at(
		&self,
		isolated_idx: usize,
		checkpoint_sig: Option<schnorr::Signature>,
		isolation_fanout_tx_sig: Option<schnorr::Signature>,
	) -> Vtxo<Full> {
		let output = &self.isolated_outputs[isolated_idx];
		let checkpoint_policy = ServerVtxoPolicy::new_checkpoint(self.input_cosign_pubkey());
		let (checkpoint_tx, _txid) = &self.checkpoint_data;

		let fanout_tx = self.unsigned_isolation_fanout_tx.as_ref()
			.expect("construct_dust_vtxo_at called without dust isolation");

		// The combined dust isolation output is at index outputs.len()
		let dust_isolation_output_idx = self.outputs.len();

		// Two transitions: Input → Checkpoint → Fanout (final vtxo)
		Vtxo {
			amount: output.total_amount,
			policy: output.policy.clone(),
			expiry_height: self.input.expiry_height,
			server_pubkey: self.input.server_pubkey,
			exit_delta: self.input.exit_delta,
			point: OutPoint::new(fanout_tx.compute_txid(), u32::try_from(isolated_idx).expect("output index fits in u32")),
			anchor_point: self.input.anchor_point,
			genesis: Full {
				items: self.input.genesis.items.iter().cloned().chain([
					// Transition 1: input -> checkpoint
					GenesisItem {
						transition: self.input_transition(checkpoint_sig),
						output_idx: u8::try_from(dust_isolation_output_idx).expect("arkoor output index fits in u8"),
						// other outputs are the normal outputs
						// (we skip our combined dust output and fee anchor)
						other_outputs: checkpoint_tx.output
							.iter().enumerate()
							.filter_map(|(idx, txout)| {
								let is_p2a = txout.is_p2a_fee_anchor();
								if idx == dust_isolation_output_idx || is_p2a {
									None
								} else {
									Some(txout.clone())
								}
							})
							.collect(),
						fee_amount: Amount::ZERO,
					},
					// Transition 2: checkpoint -> isolation fanout tx (final vtxo)
					GenesisItem {
						transition: GenesisTransition::new_arkoor(
							vec![self.input_cosign_pubkey()],
							checkpoint_policy.taproot(
								self.input.server_pubkey,
								self.input.exit_delta,
								self.input.expiry_height,
							).tap_tweak(),
							isolation_fanout_tx_sig,
						),
						output_idx: u8::try_from(isolated_idx).expect("arkoor output index fits in u8"),
						// other outputs are the other isolated outputs
						// (we skip our output and fee anchor)
						other_outputs: fanout_tx.output
							.iter().enumerate()
							.filter_map(|(idx, txout)| {
								if idx == isolated_idx || txout.is_p2a_fee_anchor() {
									None
								} else {
									Some(txout.clone())
								}
							})
							.collect(),
						fee_amount: Amount::ZERO,
					},
				]).collect(),
			},
		}
	}

	fn nb_sigs(&self) -> usize {
		let base = self.outputs.len().saturating_add(1);  // 1 checkpoint + m arkoor txs

		if self.unsigned_isolation_fanout_tx.is_some() {
			base.saturating_add(1)  // Just 1 fanout tx signature
		} else {
			base
		}
	}

	pub fn build_unsigned_vtxos<'a>(&'a self) -> impl Iterator<Item = Vtxo<Full>> + 'a {
		let regular = (0..self.outputs.len()).map(|i| self.build_vtxo_at(i, None, None));
		let isolated = (0..self.isolated_outputs.len())
			.map(|i| self.build_isolated_vtxo_at(i, None, None));
		regular.chain(isolated)
	}

	/// Builds the internal VTXOs (checkpoints and dust isolation),
	/// each paired with the txid of the transaction that spends it.
	///
	/// Pass `None` for unsigned, or `Some(sig)` to embed the checkpoint
	/// transaction signature in the genesis data.
	fn build_internal_vtxos(
		&self,
		checkpoint_sig: Option<schnorr::Signature>,
	) -> Vec<(ServerVtxo<Full>, Txid)> {
		let mut ret = Vec::new();

		for idx in 0..self.outputs.len() {
			let vtxo = self.build_checkpoint_vtxo_at(idx, checkpoint_sig);
			let spending_txid = self.unsigned_arkoor_txs[idx].compute_txid();
			ret.push((vtxo, spending_txid));
		}

		if !self.isolated_outputs.is_empty() {
			let output_idx = self.outputs.len();

			let (checkpoint_tx, checkpoint_txid) = &self.checkpoint_data;

			let vtxo = Vtxo {
				amount: self.isolated_outputs.iter().map(|o| o.total_amount).sum(),
				policy: ServerVtxoPolicy::new_checkpoint(self.input_cosign_pubkey()),
				expiry_height: self.input.expiry_height,
				server_pubkey: self.input.server_pubkey,
				exit_delta: self.input.exit_delta,
				point: OutPoint::new(*checkpoint_txid, u32::try_from(output_idx).expect("output index fits in u32")),
				anchor_point: self.input.anchor_point,
				genesis: Full {
					items: self.input.genesis.items.clone().into_iter().chain([
						GenesisItem {
							transition: self.input_transition(checkpoint_sig),
							output_idx: u8::try_from(output_idx).expect("arkoor output index fits in u8"),
							other_outputs: checkpoint_tx.output.iter().enumerate()
								.filter_map(|(i, txout)| {
									if i == output_idx || txout.is_p2a_fee_anchor() {
										None
									} else {
										Some(txout.clone())
									}
								})
								.collect(),
							fee_amount: Amount::ZERO,
						},
					]).collect(),
				},
			};

			let spending_txid = self.unsigned_isolation_fanout_tx.as_ref()
				.expect("isolation fanout tx must exist when isolated_outputs is non-empty")
				.compute_txid();
			ret.push((vtxo, spending_txid));
		}

		ret
	}

	/// Returns the (vtxo_id, spending_txid) for the input vtxo.
	pub fn input_spend_info(&self) -> (VtxoId, Txid) {
		let (_tx, checkpoint_txid) = &self.checkpoint_data;
		(self.input.id(), *checkpoint_txid)
	}

	/// Builds the unsigned internal VTXOs, each paired with the txid
	/// of the transaction that spends it.
	pub fn build_unsigned_internal_vtxos(&self) -> Vec<(ServerVtxo<Full>, Txid)> {
		self.build_internal_vtxos(None)
	}

	/// The returned [VtxoId] is spent out-of-round by [Txid]
	pub fn spend_info(&self) -> Vec<(VtxoId, Txid)> {
		let mut ret = vec![self.input_spend_info()];
		for (vtxo, spending_txid) in self.build_unsigned_internal_vtxos() {
			ret.push((vtxo.id(), spending_txid));
		}
		ret
	}

	/// Returns the txids of all virtual transactions in this arkoor:
	/// - checkpoint tx
	/// - arkoor txs (one per normal output, exits from checkpoint)
	/// - isolation fanout tx (if dust isolation active)
	pub fn virtual_transactions(&self) -> Vec<Txid> {
		let mut ret = Vec::new();
		// Checkpoint tx
		let (_tx, checkpoint_txid) = &self.checkpoint_data;
		ret.push(*checkpoint_txid);
		// Arkoor txs (exits for normal outputs)
		ret.extend(self.unsigned_arkoor_txs.iter().map(|tx| tx.compute_txid()));
		// Isolation fanout tx
		if let Some(tx) = &self.unsigned_isolation_fanout_tx {
			ret.push(tx.compute_txid());
		}
		ret
	}

	/// The taptweak to apply to the musig signature at the given index.
	///
	/// [None] for the input spend of an htlc vtxo: script-spend signatures
	/// are made on the untweaked clause aggregate key.
	fn taptweak_at(&self, idx: usize) -> Option<TapTweakHash> {
		if idx == 0 {
			match self.input_spend {
				InputSpend::Keyspend => Some(self.input_tweak),
				InputSpend::HtlcClaim { .. } | InputSpend::HtlcRefund => None,
			}
		} else {
			Some(self.checkpoint_policy_tweak)
		}
	}

	/// The user-side key that cosigns the input spend with the server.
	fn input_cosign_pubkey(&self) -> PublicKey {
		self.input_spend.cosign_pubkey(self.input.policy())
			.expect("input spend validated at construction")
	}

	/// The genesis transition of the input spend.
	fn input_transition(&self, signature: Option<schnorr::Signature>) -> GenesisTransition {
		let policy = self.input.policy();
		let script = match self.input_spend.spent_tapscript(policy, self.server_pubkey()) {
			Some(script) => script,
			None => return GenesisTransition::new_arkoor(
				vec![self.input_cosign_pubkey()],
				self.input_tweak,
				signature,
			),
		};

		let control_block = self.input.output_taproot()
			.control_block(&(script.clone(), LeafVersion::TapScript))
			.expect("spent clause is in the taproot of the input");
		GenesisTransition::ScriptArkoor(ScriptArkoorGenesis {
			client_cosigners: vec![self.input_cosign_pubkey()],
			script,
			internal_key: control_block.internal_key,
			merkle_branch: control_block.merkle_branch,
			witness_args: self.input_spend.witness_args(),
			signature_index: self.input_spend.signature_index(),
			locktime: self.input_spend.locktime(policy),
			signature,
		})
	}

	fn server_pubkey(&self) -> PublicKey {
		self.input.server_pubkey()
	}

	/// Construct the checkpoint transaction
	///
	/// When dust isolation is needed, `combined_dust_amount` should be Some
	/// with the total dust amount.
	fn construct_unsigned_checkpoint_tx<G>(
		input: &Vtxo<G>,
		input_spend: &InputSpend,
		input_cosign_pubkey: PublicKey,
		outputs: &[ArkoorDestination],
		dust_isolation_amount: Option<Amount>,
	) -> Transaction {

		// All outputs on the checkpoint transaction will use exactly the same policy.
		let output_policy = ServerVtxoPolicy::new_checkpoint(input_cosign_pubkey);
		let checkpoint_spk = output_policy
			.script_pubkey(input.server_pubkey(), input.exit_delta(), input.expiry_height());

		Transaction {
			version: bitcoin::transaction::Version(3),
			lock_time: input_spend.locktime(input.policy()),
			input: vec![TxIn {
				previous_output: input.point(),
				script_sig: ScriptBuf::new(),
				sequence: Sequence::ZERO,
				witness: Witness::new(),
			}],
			output: outputs.iter().map(|o| {
				TxOut {
					value: o.total_amount,
					script_pubkey: checkpoint_spk.clone(),
				}
			})
				// add dust isolation output when required
				.chain(dust_isolation_amount.map(|amt| {
					TxOut {
						value: amt,
						script_pubkey: checkpoint_spk.clone(),
					}
				}))
				.chain([fee::fee_anchor()]).collect()
		}
	}

	/// Construct the arkoor transactions, one for each normal output
	///
	/// Each one spends its own output of the checkpoint transaction.
	fn construct_unsigned_arkoor_txs<G>(
		input: &Vtxo<G>,
		outputs: &[ArkoorDestination],
		checkpoint_txid: Txid,
	) -> Vec<Transaction> {
		let mut arkoor_txs = Vec::with_capacity(outputs.len());

		for (vout, output) in outputs.iter().enumerate() {
			let transaction = Transaction {
				version: bitcoin::transaction::Version(3),
				lock_time: bitcoin::absolute::LockTime::ZERO,
				input: vec![TxIn {
					previous_output: OutPoint::new(checkpoint_txid, u32::try_from(vout).expect("output index fits in u32")),
					script_sig: ScriptBuf::new(),
					sequence: Sequence::ZERO,
					witness: Witness::new(),
				}],
				output: vec![
					output.policy.txout(
						output.total_amount,
						input.server_pubkey(),
						input.exit_delta(),
						input.expiry_height(),
					),
					fee::fee_anchor(),
				]
			};
			arkoor_txs.push(transaction);
		}

		arkoor_txs
	}

	/// Construct the dust isolation transaction that splits the combined
	/// dust output into individual outputs
	///
	/// Each output uses the user's final policy directly.
	/// Called only when dust isolation is needed.
	fn construct_unsigned_isolation_fanout_tx<G>(
		input: &Vtxo<G>,
		isolated_outputs: &[ArkoorDestination],
		checkpoint_txid: Txid,
		dust_isolation_output_vout: u32,  // Output index containing the dust isolation output
	) -> Transaction {

		Transaction {
			version: bitcoin::transaction::Version(3),
			lock_time: bitcoin::absolute::LockTime::ZERO,
			input: vec![TxIn {
				previous_output: OutPoint::new(checkpoint_txid, dust_isolation_output_vout),
				script_sig: ScriptBuf::new(),
				sequence: Sequence::ZERO,
				witness: Witness::new(),
			}],
			output: isolated_outputs.iter().map(|o| {
				TxOut {
					value: o.total_amount,
					script_pubkey: o.policy.script_pubkey(
						input.server_pubkey(),
						input.exit_delta(),
						input.expiry_height(),
					),
				}
			}).chain([fee::fee_anchor()]).collect(),
		}
	}

	fn validate_amounts<G>(
		input: &Vtxo<G>,
		outputs: &[ArkoorDestination],
		isolation_outputs: &[ArkoorDestination],
	) -> Result<(), ArkoorConstructionError> {

		// Check if inputs and outputs are balanced
		// We need to build transactions that pay exactly 0 in onchain fees
		// to ensure our transaction with an ephemeral anchor is standard.
		// We need `==` for standardness and we can't be lenient
		let input_amount = input.amount();

		// `output_amount` is client-supplied and uncapped. Checked sum is needed to prevent overflow.
		let output_amount = outputs.iter().chain(isolation_outputs.iter())
			.map(|o| o.total_amount)
			.checked_sum()
			.ok_or(ArkoorConstructionError::Overflow)?;

		if input_amount != output_amount {
			return Err(ArkoorConstructionError::Unbalanced {
				input: input_amount,
				output: output_amount,
			})
		}

		// We need at least one output. The normal outputs can be empty when
		// all outputs are isolated.
		if outputs.is_empty() && isolation_outputs.is_empty() {
			return Err(ArkoorConstructionError::NoOutputs)
		}

		// Every output must carry value. A zero-value output yields a VTXO that
		// holds nothing: it can't be boarded or spent through arkoor, so it only
		// wastes signing work and storage. Sub-dust (but non-zero) outputs stay
		// allowed; those are what dust isolation handles.
		if outputs.iter().chain(isolation_outputs.iter())
			.any(|o| o.total_amount == Amount::ZERO)
		{
			return Err(ArkoorConstructionError::ZeroValueOutput)
		}

		// Output vouts are encoded as u8 in the genesis chain, so the counts must fit u8.
		if outputs.len() > u8::MAX as usize || isolation_outputs.len() > u8::MAX as usize {
			return Err(ArkoorConstructionError::TooManyOutputs)
		}

		// The isolated outputs are reachable through a single combined
		// checkpoint output, which has to be standard to keep the
		// checkpoint tx relayable.
		if !isolation_outputs.is_empty() {
			let isolation_sum: Amount = isolation_outputs.iter()
				.map(|o| o.total_amount).sum();
			if isolation_sum < P2TR_DUST {
				return Err(ArkoorConstructionError::Dust)
			}
		}

		// An output of 660 sat or more can be split into two standard outputs,
		// so it never needs isolation.
		if isolation_outputs.iter().any(|o| o.total_amount >= P2TR_DUST * 2) {
			return Err(ArkoorConstructionError::IsolationNotNeeded)
		}

		// Dust isolation must contain at least one dust output. Standard
		// outputs alone can simply be normal outputs.
		if !isolation_outputs.is_empty()
			&& isolation_outputs.iter().all(|o| o.total_amount >= P2TR_DUST)
		{
			return Err(ArkoorConstructionError::IsolationNotNeeded)
		}

		// All dust belongs in dust isolation, except if input is dust.
		if input_amount >= P2TR_DUST
			&& outputs.iter().any(|o| o.total_amount < P2TR_DUST)
		{
			return Err(ArkoorConstructionError::Dust)
		}

		Ok(())
	}


	fn to_state<S2: state::BuilderState>(self) -> ArkoorBuilder<S2> {
		ArkoorBuilder {
			input: self.input,
			input_spend: self.input_spend,
			outputs: self.outputs,
			isolated_outputs: self.isolated_outputs,
			checkpoint_data: self.checkpoint_data,
			unsigned_arkoor_txs: self.unsigned_arkoor_txs,
			unsigned_isolation_fanout_tx: self.unsigned_isolation_fanout_tx,
			new_vtxo_ids: self.new_vtxo_ids,
			sighashes: self.sighashes,
			input_tweak: self.input_tweak,
			checkpoint_policy_tweak: self.checkpoint_policy_tweak,
			user_keypair: self.user_keypair,
			user_pub_nonces: self.user_pub_nonces,
			user_sec_nonces: self.user_sec_nonces,
			server_pub_nonces: self.server_pub_nonces,
			server_partial_sigs: self.server_partial_sigs,
			full_signatures: self.full_signatures,
			_state: PhantomData,
		}
	}
}

impl ArkoorBuilder<state::Initial> {
	/// Create builder with automatic dust isolation
	///
	/// This constructor takes a single list of outputs and spreads them over
	/// the normal and isolated lists. See the dust isolation section in the
	/// module docs.
	pub fn new_isolate_dust(
		input: Vtxo<Full>,
		outputs: Vec<ArkoorDestination>,
	) -> Result<Self, ArkoorConstructionError> {
		Self::new_isolate_dust_with_spend(input, InputSpend::Keyspend, outputs)
	}

	/// Variant of [Self::new_isolate_dust] that takes the [InputSpend] type.
	pub(crate) fn new_isolate_dust_with_spend(
		input: Vtxo<Full>,
		input_spend: InputSpend,
		outputs: Vec<ArkoorDestination>,
	) -> Result<Self, ArkoorConstructionError> {
		// fast track if there is no dust to isolate
		if outputs.iter().all(|v| v.total_amount >= P2TR_DUST) {
			return Self::new_with_spend(input, input_spend, outputs, vec![]);
		}

		// A dust input doesn't need further isolation
		if input.amount() < P2TR_DUST {
			return Self::new_with_spend(input, input_spend, outputs, vec![]);
		}

		// else split them up by dust limit
		let (mut dust, mut non_dust) = outputs.iter().cloned()
			.partition::<Vec<_>, _>(|v| v.total_amount < P2TR_DUST);

		let dust_sum = dust.iter().map(|o| o.total_amount).sum::<Amount>();
		if dust_sum >= P2TR_DUST {
			return Self::new_with_spend(input, input_spend, non_dust, dust);
		}

		// The dust alone doesn't make a standard isolation output, so a
		// non-dust output has to add to it.

		// now it gets interesting, we need to break a vtxo in two
		let deficit = P2TR_DUST - dust_sum;
		// Find first viable output to split
		// Viable = output.total_amount - deficit >= P2TR_DUST (won't create two dust)
		let split_idx = non_dust.iter()
			.position(|o| o.total_amount - deficit >= P2TR_DUST);

		if let Some(idx) = split_idx {
			let output_to_split = non_dust[idx].clone();

			let dust_piece = ArkoorDestination {
				total_amount: deficit,
				policy: output_to_split.policy.clone(),
			};
			let leftover = ArkoorDestination {
				total_amount: output_to_split.total_amount - deficit,
				policy: output_to_split.policy,
			};

			non_dust[idx] = leftover;
			// we want to push it to the front
			dust.insert(0, dust_piece);
		} else {
			// No viable split found, so we isolate a non-dust output as a
			// whole. All of them are below `P2TR_DUST + deficit` here, so
			// they are allowed in isolation. We take the smallest one to
			// keep the isolated amount low.
			let smallest_idx = non_dust.iter().enumerate()
				.min_by_key(|(_idx, o)| o.total_amount)
				.map(|(idx, _o)| idx);
			if let Some(idx) = smallest_idx {
				// we want to push it to the front
				dust.insert(0, non_dust.remove(idx));
			}
		}

		Self::new_with_spend(input, input_spend, non_dust, dust)
	}

	#[deprecated(note = "use ArkoorBuilder::new_isolate_dust instead")]
	pub fn new_with_checkpoint_isolate_dust(
		input: Vtxo<Full>,
		outputs: Vec<ArkoorDestination>,
	) -> Result<Self, ArkoorConstructionError> {
		Self::new_isolate_dust(input, outputs)
	}

	/// Create builder with the specified normal and isolated outputs
	pub fn new(
		input: Vtxo<Full>,
		outputs: Vec<ArkoorDestination>,
		isolated_outputs: Vec<ArkoorDestination>,
	) -> Result<Self, ArkoorConstructionError> {
		Self::new_with_spend(input, InputSpend::Keyspend, outputs, isolated_outputs)
	}

	/// Variant of [Self::new] that takes the [InputSpend] type.
	pub(crate) fn new_with_spend(
		input: Vtxo<Full>,
		input_spend: InputSpend,
		outputs: Vec<ArkoorDestination>,
		isolated_outputs: Vec<ArkoorDestination>,
	) -> Result<Self, ArkoorConstructionError> {
		// Validate the input spend against the input policy and resolve the
		// user-side key that cosigns the input spend with the server.
		let input_cosign_pubkey = input_spend.cosign_pubkey(input.policy())?;

		// Do some validation on the amounts
		Self::validate_amounts(&input, &outputs, &isolated_outputs)?;

		let server_pubkey = input.server_pubkey();
		if outputs.iter().chain(&isolated_outputs).any(|o| o.policy.user_pubkey() == Some(server_pubkey)) {
			return Err(ArkoorConstructionError::ServerKeyAsUserKey);
		}

		// Compute combined dust amount if dust isolation is needed
		let combined_dust_amount = if !isolated_outputs.is_empty() {
			Some(isolated_outputs.iter().map(|o| o.total_amount).sum())
		} else {
			None
		};

		// Construct checkpoint transaction
		let checkpoint_tx = Self::construct_unsigned_checkpoint_tx(
			&input,
			&input_spend,
			input_cosign_pubkey,
			&outputs,
			combined_dust_amount,
		);
		let checkpoint_txid = checkpoint_tx.compute_txid();

		// Construct arkoor transactions
		let unsigned_arkoor_txs = Self::construct_unsigned_arkoor_txs(
			&input,
			&outputs,
			checkpoint_txid,
		);

		// Construct dust fanout tx if dust isolation is needed
		let unsigned_isolation_fanout_tx = if !isolated_outputs.is_empty() {
			// Combined dust isolation output is at index outputs.len()
			// (after all normal outputs)
			let dust_isolation_output_vout = u32::try_from(outputs.len())
				.expect("output count fits in u32");

			Some(Self::construct_unsigned_isolation_fanout_tx(
				&input,
				&isolated_outputs,
				checkpoint_txid,
				dust_isolation_output_vout,
			))
		} else {
			None
		};

		// Compute all vtx-ids
		let new_vtxo_ids = unsigned_arkoor_txs.iter()
			.map(|tx| OutPoint::new(tx.compute_txid(), 0))
			.map(|outpoint| VtxoId::from(outpoint))
			.collect();

		// Compute all sighashes
		//
		// The input spend is a keyspend sighash on the keyspend path and a
		// script-spend sighash on the spent clause for the htlc paths. All
		// downstream transactions spend checkpoint outputs through their
		// keyspend path.
		let input_spend_sighash = |tx: &Transaction| -> TapSighash {
			match input_spend.spent_tapscript(input.policy(), input.server_pubkey()) {
				None => arkoor_sighash(&input.txout(), tx),
				Some(tapscript) => arkoor_script_spend_sighash(&input.txout(), tx, &tapscript),
			}
		};

		let mut sighashes = Vec::new();

		// Checkpoint signature
		sighashes.push(input_spend_sighash(&checkpoint_tx));

		// Arkoor transaction signatures (one per tx)
		for vout in 0..outputs.len() {
			let prevout = checkpoint_tx.output[vout].clone();
			sighashes.push(arkoor_sighash(&prevout, &unsigned_arkoor_txs[vout]));
		}

		// Add dust sighash
		if let Some(ref tx) = unsigned_isolation_fanout_tx {
			let dust_output_vout = outputs.len();
			let prevout = checkpoint_tx.output[dust_output_vout].clone();
			sighashes.push(arkoor_sighash(&prevout, tx));
		}

		// Compute taptweaks
		let policy = ServerVtxoPolicy::new_checkpoint(input_cosign_pubkey);
		let input_tweak = input.output_taproot().tap_tweak();
		let checkpoint_policy_tweak = policy.taproot(
			input.server_pubkey(),
			input.exit_delta(),
			input.expiry_height(),
		).tap_tweak();

		Ok(Self {
			input: input,
			input_spend: input_spend,
			outputs: outputs,
			isolated_outputs,
			sighashes: sighashes,
			input_tweak,
			checkpoint_policy_tweak,
			checkpoint_data: (checkpoint_tx, checkpoint_txid),
			unsigned_arkoor_txs: unsigned_arkoor_txs,
			unsigned_isolation_fanout_tx,
			new_vtxo_ids: new_vtxo_ids,
			user_keypair: None,
			user_pub_nonces: None,
			user_sec_nonces: None,
			server_pub_nonces: None,
			server_partial_sigs: None,
			full_signatures: None,
			_state: PhantomData,
		})
	}

	#[deprecated(note = "use ArkoorBuilder::new instead")]
	pub fn new_with_checkpoint(
		input: Vtxo<Full>,
		outputs: Vec<ArkoorDestination>,
		isolated_outputs: Vec<ArkoorDestination>,
	) -> Result<Self, ArkoorConstructionError> {
		Self::new(input, outputs, isolated_outputs)
	}

	/// Generates the user nonces and moves the builder to the [state::UserGeneratedNonces] state
	/// This is the path that is used by the user
	pub fn generate_user_nonces(
		mut self,
		user_keypair: Keypair,
	) -> ArkoorBuilder<state::UserGeneratedNonces> {
		let mut user_pub_nonces = Vec::with_capacity(self.nb_sigs());
		let mut user_sec_nonces = Vec::with_capacity(self.nb_sigs());

		for idx in 0..self.nb_sigs() {
			let sighash = &self.sighashes[idx].to_byte_array();
			let (sec_nonce, pub_nonce) = musig::nonce_pair_with_msg(&user_keypair, sighash);

			user_pub_nonces.push(pub_nonce);
			user_sec_nonces.push(sec_nonce);
		}

		self.user_keypair = Some(user_keypair);
		self.user_pub_nonces = Some(user_pub_nonces);
		self.user_sec_nonces = Some(user_sec_nonces);

		self.to_state::<state::UserGeneratedNonces>()
	}

	/// Sets the pub nonces that a user has generated.
	/// When this has happened the server can cosign.
	///
	/// If you are implementing a client, use [Self::generate_user_nonces] instead.
	/// If you are implementing a server you should look at
	/// [ArkoorBuilder::from_cosign_request].
	fn set_user_pub_nonces(
		mut self,
		user_pub_nonces: Vec<musig::PublicNonce>,
	) -> Result<ArkoorBuilder<state::ServerCanCosign>, ArkoorSigningError> {
		if user_pub_nonces.len() != self.nb_sigs() {
			return Err(ArkoorSigningError::InvalidNbUserNonces {
				expected: self.nb_sigs(),
				got: user_pub_nonces.len()
			})
		}

		self.user_pub_nonces = Some(user_pub_nonces);
		Ok(self.to_state::<state::ServerCanCosign>())
	}

	/// Sign as both server and user in a single step.
	///
	/// This is used when the caller controls both keypairs (e.g. the
	/// vtxopool spending its own VTXOs).
	pub fn cosign_both(
		mut self,
		user_keypair: &Keypair,
		server_keypair: &Keypair,
	) -> Result<ArkoorBuilder<state::UserSigned>, ArkoorSigningError> {
		if user_keypair.public_key() != self.input_cosign_pubkey() {
			return Err(ArkoorSigningError::IncorrectKey {
				expected: self.input_cosign_pubkey(),
				got: user_keypair.public_key(),
			});
		}
		if server_keypair.public_key() != self.input.server_pubkey() {
			return Err(ArkoorSigningError::IncorrectKey {
				expected: self.input.server_pubkey(),
				got: server_keypair.public_key(),
			});
		}

		let mut sigs = Vec::with_capacity(self.nb_sigs());
		for idx in 0..self.nb_sigs() {
			sigs.push(musig::cosign_both(
				user_keypair,
				server_keypair,
				self.sighashes[idx].to_byte_array(),
				self.taptweak_at(idx).map(|t| t.to_byte_array()),
			));
		}

		self.full_signatures = Some(sigs);
		Ok(self.to_state::<state::UserSigned>())
	}
}

impl<'a> ArkoorBuilder<state::ServerCanCosign> {
	pub fn from_cosign_request(
		cosign_request: ArkoorCosignRequest<Vtxo<Full>>,
	) -> Result<ArkoorBuilder<state::ServerCanCosign>, ArkoorSigningError> {
		cosign_request.verify_attestation()
			.map_err(ArkoorSigningError::InvalidAttestation)?;

		let ret = ArkoorBuilder::new_with_spend(
			cosign_request.input,
			cosign_request.input_spend,
			cosign_request.outputs,
			cosign_request.isolated_outputs,
		)
			.map_err(ArkoorSigningError::ArkoorConstructionError)?
			.set_user_pub_nonces(cosign_request.user_pub_nonces.clone())?;
		Ok(ret)
	}

	pub fn server_cosign(
		mut self,
		server_keypair: &Keypair,
	) -> Result<ArkoorBuilder<state::ServerSigned>, ArkoorSigningError> {
		// Verify that the provided keypair is correct
		if server_keypair.public_key() != self.input.server_pubkey() {
			return Err(ArkoorSigningError::IncorrectKey {
				expected: self.input.server_pubkey(),
				got: server_keypair.public_key(),
			});
		}

		let mut server_pub_nonces = Vec::with_capacity(self.outputs.len().saturating_add(1));
		let mut server_partial_sigs = Vec::with_capacity(self.outputs.len().saturating_add(1));

		for idx in 0..self.nb_sigs() {
			let (server_pub_nonce, server_partial_sig) = musig::deterministic_partial_sign(
				&server_keypair,
				[self.input_cosign_pubkey()],
				&[&self.user_pub_nonces.as_ref().expect("state-invariant")[idx]],
				self.sighashes[idx].to_byte_array(),
				self.taptweak_at(idx).map(|t| t.to_byte_array()),
			);

			server_pub_nonces.push(server_pub_nonce);
			server_partial_sigs.push(server_partial_sig);
		};

		self.server_pub_nonces = Some(server_pub_nonces);
		self.server_partial_sigs = Some(server_partial_sigs);
		Ok(self.to_state::<state::ServerSigned>())
	}
}

impl ArkoorBuilder<state::ServerSigned> {
	pub fn user_pub_nonces(&self) -> Vec<musig::PublicNonce> {
		self.user_pub_nonces.as_ref().expect("state invariant").clone()
	}

	pub fn server_partial_signatures(&self) -> Vec<musig::PartialSignature> {
		self.server_partial_sigs.as_ref().expect("state invariant").clone()
	}

	pub fn cosign_response(&self) -> ArkoorCosignResponse {
		ArkoorCosignResponse {
			server_pub_nonces: self.server_pub_nonces.as_ref()
				.expect("state invariant").clone(),
			server_partial_sigs: self.server_partial_sigs.as_ref()
				.expect("state invariant").clone(),
		}
	}
}

impl ArkoorBuilder<state::UserGeneratedNonces> {
	pub fn user_pub_nonces(&self) -> &[PublicNonce] {
		self.user_pub_nonces.as_ref().expect("State invariant")
	}

	pub fn cosign_request(&self) -> ArkoorCosignRequest<Vtxo<Full>> {
		ArkoorCosignRequest::new_with_spend(
			self.user_pub_nonces().to_vec(),
			self.input.clone(),
			self.input_spend,
			self.outputs.clone(),
			self.isolated_outputs.clone(),
			self.user_keypair.as_ref().expect("State invariant"),
		)
	}

	fn validate_server_cosign_response(
		&self,
		data: &ArkoorCosignResponse,
	) -> Result<(), ArkoorSigningError> {

		// Check if the correct number of nonces is provided
		if data.server_pub_nonces.len() != self.nb_sigs() {
			return Err(ArkoorSigningError::InvalidNbServerNonces {
				expected: self.nb_sigs(),
				got: data.server_pub_nonces.len(),
			});
		}

		if data.server_partial_sigs.len() != self.nb_sigs() {
			return Err(ArkoorSigningError::InvalidNbServerPartialSigs {
				expected: self.nb_sigs(),
				got: data.server_partial_sigs.len(),
			})
		}

		// Check if the partial signatures is valid
		for idx in 0..self.nb_sigs() {
			let is_valid_sig = scripts::verify_partial_sig(
				self.sighashes[idx],
				self.taptweak_at(idx),
				(self.input.server_pubkey(), &data.server_pub_nonces[idx]),
				(self.input_cosign_pubkey(), &self.user_pub_nonces()[idx]),
				&data.server_partial_sigs[idx]
			);

			if !is_valid_sig {
				return Err(ArkoorSigningError::InvalidPartialSignature {
					index: idx,
				});
			}
		}
		Ok(())
	}

	pub fn user_cosign(
		mut self,
		user_keypair: &Keypair,
		server_cosign_data: &ArkoorCosignResponse,
	) -> Result<ArkoorBuilder<state::UserSigned>, ArkoorSigningError> {
		// Verify that the correct user keypair is provided
		if user_keypair.public_key() != self.input_cosign_pubkey() {
			return Err(ArkoorSigningError::IncorrectKey {
				expected: self.input_cosign_pubkey(),
				got: user_keypair.public_key(),
			});
		}

		// Verify that the server cosign data is valid
		self.validate_server_cosign_response(&server_cosign_data)?;

		let mut sigs = Vec::with_capacity(self.nb_sigs());

		// Takes the secret nonces out of the [ArkoorBuilder].
		// Note, that we can't clone nonces so we can only sign once
		let user_sec_nonces = self.user_sec_nonces.take().expect("state invariant");

		for (idx, user_sec_nonce) in user_sec_nonces.into_iter().enumerate() {
			let user_pub_nonce = self.user_pub_nonces()[idx];
			let server_pub_nonce = server_cosign_data.server_pub_nonces[idx];
			let agg_nonce = musig::nonce_agg(&[&user_pub_nonce, &server_pub_nonce]);

			let (_partial, maybe_sig) = musig::partial_sign(
				[self.input_cosign_pubkey(), self.server_pubkey()],
				agg_nonce,
				&user_keypair,
				user_sec_nonce,
				self.sighashes[idx].to_byte_array(),
				self.taptweak_at(idx).map(|t| t.to_byte_array()),
				Some(&[&server_cosign_data.server_partial_sigs[idx]])
			);

			let sig = maybe_sig.expect("The full signature exists. The server did sign first");
			sigs.push(sig);
		}

		self.full_signatures = Some(sigs);

		Ok(self.to_state::<state::UserSigned>())
	}
}


impl<'a> ArkoorBuilder<state::UserSigned> {
	pub fn build_signed_vtxos(&self) -> Vec<Vtxo<Full>> {
		let sigs = self.full_signatures.as_ref().expect("state invariant");
		let mut ret = Vec::with_capacity(self.outputs.len().saturating_add(self.isolated_outputs.len()));

		let checkpoint_sig = sigs[0];

		// Build regular vtxos (signatures 1..1+m)
		for i in 0..self.outputs.len() {
			let arkoor_sig = sigs[i.saturating_add(1)];
			ret.push(self.build_vtxo_at(i, Some(checkpoint_sig), Some(arkoor_sig)));
		}

		// Build isolated vtxos if present
		if self.unsigned_isolation_fanout_tx.is_some() {
			let m = self.outputs.len();
			let fanout_tx_sig = sigs[m.saturating_add(1)];

			for i in 0..self.isolated_outputs.len() {
				ret.push(self.build_isolated_vtxo_at(
					i,
					Some(checkpoint_sig),
					Some(fanout_tx_sig),
				));
			}
		}

		ret
	}

	/// Returns signed copies of all intermediate transactions.
	///
	/// Same order as `virtual_transactions`: checkpoint tx,
	/// arkoor txs, isolation fanout tx (if any).
	pub fn signed_virtual_transactions(&self) -> Vec<Transaction> {
		let sigs = self.full_signatures.as_ref().expect("state invariant");
		let mut ret = Vec::new();
		let mut sig_idx = 0usize;
		let (checkpoint_tx, _txid) = &self.checkpoint_data;
		let mut checkpoint_tx = checkpoint_tx.clone();
		// The checkpoint tx spends the input, which can be a script spend that
		// needs more than the signature in its witness.
		checkpoint_tx.input[0].witness = self.input_transition(Some(sigs[sig_idx]))
			.witness(self.server_pubkey(), self.input.expiry_height());
		ret.push(checkpoint_tx);
		sig_idx = sig_idx.saturating_add(1);
		for tx in &self.unsigned_arkoor_txs {
			let mut tx = tx.clone();
			tx.input[0].witness.push(&sigs[sig_idx][..]);
			ret.push(tx);
			sig_idx = sig_idx.saturating_add(1);
		}
		if let Some(tx) = &self.unsigned_isolation_fanout_tx {
			let mut tx = tx.clone();
			tx.input[0].witness.push(&sigs[sig_idx][..]);
			ret.push(tx);
		}
		ret
	}

	/// Builds the signed internal VTXOs (checkpoints and dust isolation),
	/// each paired with the txid of the transaction that spends it.
	pub fn build_signed_internal_vtxos(&self) -> Vec<(ServerVtxo<Full>, Txid)> {
		let sigs = self.full_signatures.as_ref().expect("state invariant");
		let checkpoint_sig = sigs[0];
		self.build_internal_vtxos(Some(checkpoint_sig))
	}
}

fn arkoor_sighash(prevout: &TxOut, arkoor_tx: &Transaction) -> TapSighash {
	let mut shc = SighashCache::new(arkoor_tx);

	shc.taproot_key_spend_signature_hash(
		0, &sighash::Prevouts::All(&[prevout]), TapSighashType::Default,
	).expect("sighash error")
}

fn arkoor_script_spend_sighash(
	prevout: &TxOut,
	arkoor_tx: &Transaction,
	tapscript: &ScriptBuf,
) -> TapSighash {
	let leaf = bitcoin::taproot::TapLeafHash::from_script(
		tapscript, bitcoin::taproot::LeafVersion::TapScript,
	);
	let mut shc = SighashCache::new(arkoor_tx);

	shc.taproot_script_spend_signature_hash(
		0, &sighash::Prevouts::All(&[prevout]), leaf, TapSighashType::Default,
	).expect("sighash error")
}

#[cfg(test)]
mod test {
	use super::*;

	use std::collections::HashSet;

	use bitcoin::Amount;
	use bitcoin::secp256k1::Keypair;
	use bitcoin::secp256k1::rand;
	use bitcoin::secp256k1::rand::{Rng, SeedableRng};

	use bitcoin_ext::{BlockDelta, BlockHeight};

	use crate::SECP;
	use crate::test_util::dummy::DummyTestVtxoSpec;
	use crate::vtxo::VtxoId;

	/// Verify that all signed internal vtxos pass validation.
	fn verify_signed_internal_vtxos(
		builder: &ArkoorBuilder<state::UserSigned>,
		funding_tx: &Transaction,
	) {
		let signed = builder.build_signed_internal_vtxos();
		let unsigned = builder.build_unsigned_internal_vtxos();
		assert_eq!(signed.len(), unsigned.len());

		for (vtxo, _spending_txid) in &signed {
			vtxo.validate(funding_tx).expect("signed internal vtxo must be valid");
		}
	}

	/// Verify properties of spend_info(), build_unsigned_internal_vtxos(), and final vtxos.
	fn verify_builder<S: state::BuilderState>(
		builder: &ArkoorBuilder<S>,
		input: &Vtxo<Full>,
		outputs: &[ArkoorDestination],
		isolated_outputs: &[ArkoorDestination],
	) {
		let has_isolation = !isolated_outputs.is_empty();

		let spend_info = builder.spend_info();
		let spend_vtxo_ids: HashSet<VtxoId> = spend_info.iter().map(|(id, _)| *id).collect();

		// the input vtxo is the first to be spent
		assert_eq!(spend_info[0].0, input.id());

		// no vtxo should be spent twice
		assert_eq!(spend_vtxo_ids.len(), spend_info.len());

		// all intermediate vtxos are spent and use checkpoint policy for efficient cosigning
		let internal_vtxos = builder.build_unsigned_internal_vtxos();
		let internal_vtxo_ids = internal_vtxos.iter().map(|(v, _)| v.id()).collect::<HashSet<_>>();
		for (internal_vtxo, _spending_txid) in &internal_vtxos {
			assert!(spend_vtxo_ids.contains(&internal_vtxo.id()));
			assert!(matches!(internal_vtxo.policy(), ServerVtxoPolicy::Checkpoint(_)));
		}

		// all spent vtxos except the input are internal vtxos
		for (vtxo_id, _) in &spend_info[1..] {
			assert!(internal_vtxo_ids.contains(vtxo_id));
		}

		// isolation vtxo holds combined value of all dust outputs
		if has_isolation {
			let (isolation_vtxo, _) = internal_vtxos.last().unwrap();
			let expected_isolation_amount: Amount = isolated_outputs.iter()
				.map(|o| o.total_amount)
				.sum();
			assert_eq!(isolation_vtxo.amount(), expected_isolation_amount);
		}

		// final vtxos are unspent outputs that recipients receive
		let final_vtxos = builder.build_unsigned_vtxos().collect::<Vec<_>>();
		for final_vtxo in &final_vtxos {
			assert!(!spend_vtxo_ids.contains(&final_vtxo.id()));
		}

		// final vtxos match requested destinations
		let all_destinations = outputs.iter()
			.chain(isolated_outputs.iter())
			.collect::<Vec<&_>>();
		for (vtxo, dest) in final_vtxos.iter().zip(all_destinations.iter()) {
			assert_eq!(vtxo.amount(), dest.total_amount);
			assert_eq!(vtxo.policy, dest.policy);
		}

		// total value is conserved
		let total_output_amount: Amount = final_vtxos.iter().map(|v| v.amount()).sum();
		assert_eq!(total_output_amount, input.amount());

		assert_checkpoint_has_no_dust(builder);
	}

	/// The checkpoint tx must be relayable, so it can't have a dust output
	/// next to its fee anchor. Only a dust input is exempt.
	fn assert_checkpoint_has_no_dust<S: state::BuilderState>(builder: &ArkoorBuilder<S>) {
		if builder.input.amount() < P2TR_DUST {
			return;
		}

		let (checkpoint_tx, _txid) = &builder.checkpoint_data;
		for txout in &checkpoint_tx.output {
			assert!(
				txout.is_p2a_fee_anchor() || txout.value >= P2TR_DUST,
				"dust output of {} on the checkpoint tx", txout.value,
			);
		}
	}

	#[test]
	fn build_checkpointed_arkoor() {
		let alice_keypair = Keypair::new(&SECP, &mut rand::thread_rng());
		let bob_keypair = Keypair::new(&SECP, &mut rand::thread_rng());
		let server_keypair = Keypair::new(&SECP, &mut rand::thread_rng());

		println!("Alice keypair: {}", alice_keypair.public_key());
		println!("Bob keypair: {}", bob_keypair.public_key());
		println!("Server keypair: {}", server_keypair.public_key());
		println!("-----------------------------------------------");

		let (funding_tx, alice_vtxo) = DummyTestVtxoSpec {
			amount: Amount::from_sat(100_330),
			fee: Amount::from_sat(330),
			expiry_height: BlockHeight::new(1000),
			exit_delta: BlockDelta::new(128),
			user_keypair: alice_keypair.clone(),
			server_keypair: server_keypair.clone()
		}.build();

		// Validate Alice's vtxo
		alice_vtxo.validate(&funding_tx).expect("The unsigned vtxo is valid");

		let dest = vec![
			ArkoorDestination {
				total_amount: Amount::from_sat(96_000),
				policy: VtxoPolicy::new_pubkey(bob_keypair.public_key())
			},
			ArkoorDestination {
				total_amount: Amount::from_sat(4_000),
				policy: VtxoPolicy::new_pubkey(alice_keypair.public_key())
			}
		];

		let user_builder = ArkoorBuilder::new(
			alice_vtxo.clone(),
			dest.clone(),
			vec![], // no isolation outputs
		).expect("Valid arkoor request");

		verify_builder(&user_builder, &alice_vtxo, &dest, &[]);

		let user_builder = user_builder.generate_user_nonces(alice_keypair);
		let cosign_request = user_builder.cosign_request();

		// The server will cosign the request
		let server_builder = ArkoorBuilder::from_cosign_request(cosign_request)
			.expect("Invalid cosign request")
			.server_cosign(&server_keypair)
			.expect("Incorrect key");

		let cosign_data = server_builder.cosign_response();

		// The user will cosign the request and construct their vtxos
		let signed_builder = user_builder
			.user_cosign(&alice_keypair, &cosign_data)
			.expect("Valid cosign data and correct key");
		verify_signed_internal_vtxos(&signed_builder, &funding_tx);
		let vtxos = signed_builder.build_signed_vtxos();

		for vtxo in vtxos.into_iter() {
			// Check if the vtxo is considered valid
			vtxo.validate(&funding_tx).expect("Invalid VTXO");

			// Check all transactions using libbitcoin-kernel
			let mut prev_tx = funding_tx.clone();
			for tx in vtxo.transactions().map(|item| item.tx) {
				let prev_outpoint: OutPoint = tx.input[0].previous_output;
				let prev_txout: TxOut = prev_tx.output[prev_outpoint.vout as usize].clone();
				crate::test_util::verify_tx(&[prev_txout], 0, &tx).expect("Valid transaction");
				prev_tx = tx;
			}
		}

	}

	#[test]
	fn build_checkpointed_arkoor_with_dust_isolation() {
		// Test mixed outputs: some dust, some non-dust
		// This should activate dust isolation
		let alice_keypair = Keypair::new(&SECP, &mut rand::thread_rng());
		let bob_keypair = Keypair::new(&SECP, &mut rand::thread_rng());
		let charlie_keypair = Keypair::new(&SECP, &mut rand::thread_rng());
		let server_keypair = Keypair::new(&SECP, &mut rand::thread_rng());

		let (funding_tx, alice_vtxo) = DummyTestVtxoSpec {
			amount: Amount::from_sat(100_330),
			fee: Amount::from_sat(330),
			expiry_height: BlockHeight::new(1000),
			exit_delta: BlockDelta::new(128),
			user_keypair: alice_keypair.clone(),
			server_keypair: server_keypair.clone()
		}.build();

		// Validate Alice's vtxo
		alice_vtxo.validate(&funding_tx).expect("The unsigned vtxo is valid");

		// Non-dust outputs (>= 330 sats)
		let outputs = vec![
			ArkoorDestination {
				total_amount: Amount::from_sat(99_600),
				policy: VtxoPolicy::new_pubkey(bob_keypair.public_key())
			},
		];

		// dust outputs (< 330 sats each, but combined >= 330)
		let dust_outputs = vec![
			ArkoorDestination {
				total_amount: Amount::from_sat(200),  // < 330, truly dust
				policy: VtxoPolicy::new_pubkey(charlie_keypair.public_key())
			},
			ArkoorDestination {
				total_amount: Amount::from_sat(200),  // < 330, truly dust
				policy: VtxoPolicy::new_pubkey(alice_keypair.public_key())
			}
		];

		let user_builder = ArkoorBuilder::new(
			alice_vtxo.clone(),
			outputs.clone(),
			dust_outputs.clone(),
		).expect("Valid arkoor request with dust isolation");

		verify_builder(&user_builder, &alice_vtxo, &outputs, &dust_outputs);

		// Verify dust isolation is active
		assert!(
			user_builder.unsigned_isolation_fanout_tx.is_some(),
			"Dust isolation should be active",
		);

		// Check signature count: 1 checkpoint + 1 arkoor + 1 dust fanout = 3
		assert_eq!(user_builder.nb_sigs(), 3);

		let user_builder = user_builder.generate_user_nonces(alice_keypair);
		let cosign_request = user_builder.cosign_request();

		// The server will cosign the request
		let server_builder = ArkoorBuilder::from_cosign_request(cosign_request)
			.expect("Invalid cosign request")
			.server_cosign(&server_keypair)
			.expect("Incorrect key");

		let cosign_data = server_builder.cosign_response();

		// The user will cosign the request and construct their vtxos
		let signed_builder = user_builder
			.user_cosign(&alice_keypair, &cosign_data)
			.expect("Valid cosign data and correct key");
		verify_signed_internal_vtxos(&signed_builder, &funding_tx);
		let vtxos = signed_builder.build_signed_vtxos();

		// Should have 3 vtxos: 1 non-dust + 2 dust
		assert_eq!(vtxos.len(), 3);

		for vtxo in vtxos.into_iter() {
			// Check if the vtxo is considered valid
			vtxo.validate(&funding_tx).expect("Invalid VTXO");

			// Check all transactions using libbitcoin-kernel
			let mut prev_tx = funding_tx.clone();
			for tx in vtxo.transactions().map(|item| item.tx) {
				let prev_outpoint: OutPoint = tx.input[0].previous_output;
				let prev_txout: TxOut = prev_tx.output[prev_outpoint.vout as usize].clone();
				crate::test_util::verify_tx(&[prev_txout], 0, &tx).expect("Valid transaction");
				prev_tx = tx;
			}
		}
	}

	#[test]
	fn build_checkpointed_arkoor_outputs_must_be_above_dust_if_mixed() {
		// Test that outputs in the outputs list must be >= P2TR_DUST
		let alice_keypair = Keypair::new(&SECP, &mut rand::thread_rng());
		let bob_keypair = Keypair::new(&SECP, &mut rand::thread_rng());
		let server_keypair = Keypair::new(&SECP, &mut rand::thread_rng());

		let (funding_tx, alice_vtxo) = DummyTestVtxoSpec {
			amount: Amount::from_sat(1_330),
			fee: Amount::from_sat(330),
			expiry_height: BlockHeight::new(1000),
			exit_delta: BlockDelta::new(128),
			user_keypair: alice_keypair.clone(),
			server_keypair: server_keypair.clone()
		}.build();

		alice_vtxo.validate(&funding_tx).expect("The unsigned vtxo is valid");

		// only dust is not allowed in the normal outputs
		let res_only_dust = ArkoorBuilder::new(
			alice_vtxo.clone(),
			vec![
				ArkoorDestination {
					total_amount: Amount::from_sat(100),  // < 330 sats (P2TR_DUST)
					policy: VtxoPolicy::new_pubkey(bob_keypair.public_key())
				}; 10
			],
			vec![],
		);
		match res_only_dust {
			Err(ArkoorConstructionError::Dust) => {},
			_ => panic!("Expected Dust error for dust in the normal outputs"),
		}

		// only dust is allowed when all of it is isolated
		ArkoorBuilder::new(
			alice_vtxo.clone(),
			vec![],
			vec![
				ArkoorDestination {
					total_amount: Amount::from_sat(100),  // < 330 sats (P2TR_DUST)
					policy: VtxoPolicy::new_pubkey(bob_keypair.public_key())
				}; 10
			],
		).unwrap();

		// normal case: non-dust in normal outputs and dust in isolation
		ArkoorBuilder::new(
			alice_vtxo.clone(),
			vec![
				ArkoorDestination {
					total_amount: Amount::from_sat(330),  // >= 330 sats
					policy: VtxoPolicy::new_pubkey(alice_keypair.public_key())
				}; 2
			],
			vec![
				ArkoorDestination {
					total_amount: Amount::from_sat(170),
					policy: VtxoPolicy::new_pubkey(alice_keypair.public_key())
				}; 2
			],
		).unwrap();

		// mixing with isolation sum < 330 should fail
		let res_mixed_small = ArkoorBuilder::new(
			alice_vtxo.clone(),
			vec![
				ArkoorDestination {
					total_amount: Amount::from_sat(500),
					policy: VtxoPolicy::new_pubkey(alice_keypair.public_key())
				},
				ArkoorDestination {
					total_amount: Amount::from_sat(300),
					policy: VtxoPolicy::new_pubkey(alice_keypair.public_key())
				}
			],
			vec![
				ArkoorDestination {
					total_amount: Amount::from_sat(100),
					policy: VtxoPolicy::new_pubkey(alice_keypair.public_key())
				}; 2  // sum = 200, which is < 330
			],
		);
		match res_mixed_small {
			Err(ArkoorConstructionError::Dust) => {},
			_ => panic!("Expected Dust error for isolation sum < 330"),
		}
	}

	#[test]
	fn spend_dust_vtxo() {
		// Test the "all dust" case: create a 200 sat vtxo and split into two 100 sat outputs
		let alice_keypair = Keypair::new(&SECP, &mut rand::thread_rng());
		let bob_keypair = Keypair::new(&SECP, &mut rand::thread_rng());
		let server_keypair = Keypair::new(&SECP, &mut rand::thread_rng());

		// Create a 200 sat input vtxo (this is dust since 200 < 330)
		let (funding_tx, alice_vtxo) = DummyTestVtxoSpec {
			amount: Amount::from_sat(200),
			fee: Amount::ZERO,
			expiry_height: BlockHeight::new(1000),
			exit_delta: BlockDelta::new(128),
			user_keypair: alice_keypair.clone(),
			server_keypair: server_keypair.clone()
		}.build();

		alice_vtxo.validate(&funding_tx).expect("The unsigned vtxo is valid");

		// Split into two 100 sat outputs
		// outputs is empty, all outputs go to dust_outputs
		let dust_outputs = vec![
			ArkoorDestination {
				total_amount: Amount::from_sat(100),
				policy: VtxoPolicy::new_pubkey(bob_keypair.public_key())
			},
			ArkoorDestination {
				total_amount: Amount::from_sat(100),
				policy: VtxoPolicy::new_pubkey(alice_keypair.public_key())
			}
		];

		let user_builder = ArkoorBuilder::new(
			alice_vtxo.clone(),
			dust_outputs,
			vec![],
		).expect("Valid arkoor request for all-dust case");

		// Verify dust isolation is NOT active (all-dust case, no mixing)
		assert!(
			user_builder.unsigned_isolation_fanout_tx.is_none(),
			"Dust isolation should NOT be active",
		);

		// Check we have 2 outputs
		assert_eq!(user_builder.outputs.len(), 2);

		// Check signature count: 1 checkpoint + 2 arkoor = 3
		assert_eq!(user_builder.nb_sigs(), 3);

		// The user generates their nonces
		let user_builder = user_builder.generate_user_nonces(alice_keypair);
		let cosign_request = user_builder.cosign_request();

		// The server will cosign the request
		let server_builder = ArkoorBuilder::from_cosign_request(cosign_request)
			.expect("Invalid cosign request")
			.server_cosign(&server_keypair)
			.expect("Incorrect key");

		let cosign_data = server_builder.cosign_response();

		// The user will cosign the request and construct their vtxos
		let signed_builder = user_builder
			.user_cosign(&alice_keypair, &cosign_data)
			.expect("Valid cosign data and correct key");
		verify_signed_internal_vtxos(&signed_builder, &funding_tx);
		let vtxos = signed_builder.build_signed_vtxos();

		// Should have 2 vtxos
		assert_eq!(vtxos.len(), 2);

		for vtxo in vtxos.into_iter() {
			// Check if the vtxo is considered valid
			vtxo.validate(&funding_tx).expect("Invalid VTXO");

			// Verify amount is 100 sats
			assert_eq!(vtxo.amount(), Amount::from_sat(100));

			// Check all transactions using libbitcoin-kernel
			let mut prev_tx = funding_tx.clone();
			for tx in vtxo.transactions().map(|item| item.tx) {
				let prev_outpoint: OutPoint = tx.input[0].previous_output;
				let prev_txout: TxOut = prev_tx.output[prev_outpoint.vout as usize].clone();
				crate::test_util::verify_tx(&[prev_txout], 0, &tx).expect("Valid transaction");
				prev_tx = tx;
			}
		}
	}

	#[test]
	fn spend_nondust_vtxo_to_dust() {
		// Test: take a 500 sat vtxo (above dust) and split into two 250 sat vtxos (below dust)
		// Input is non-dust, outputs are all dust - all outputs go to dust isolation
		let alice_keypair = Keypair::new(&SECP, &mut rand::thread_rng());
		let bob_keypair = Keypair::new(&SECP, &mut rand::thread_rng());
		let server_keypair = Keypair::new(&SECP, &mut rand::thread_rng());

		// Create a 500 sat input vtxo (this is above P2TR_DUST of 330)
		let (funding_tx, alice_vtxo) = DummyTestVtxoSpec {
			amount: Amount::from_sat(500),
			fee: Amount::ZERO,
			expiry_height: BlockHeight::new(1000),
			exit_delta: BlockDelta::new(128),
			user_keypair: alice_keypair.clone(),
			server_keypair: server_keypair.clone()
		}.build();

		alice_vtxo.validate(&funding_tx).expect("The unsigned vtxo is valid");

		// Split into two 250 sat outputs (each below P2TR_DUST)
		// outputs is empty, all outputs go to dust_outputs
		let dust_outputs = vec![
			ArkoorDestination {
				total_amount: Amount::from_sat(250),
				policy: VtxoPolicy::new_pubkey(bob_keypair.public_key())
			},
			ArkoorDestination {
				total_amount: Amount::from_sat(250),
				policy: VtxoPolicy::new_pubkey(alice_keypair.public_key())
			}
		];

		// The dust is not allowed on the checkpoint tx
		let res_not_isolated = ArkoorBuilder::new(
			alice_vtxo.clone(),
			dust_outputs.clone(),
			vec![],
		);
		assert_eq!(res_not_isolated.err(), Some(ArkoorConstructionError::Dust));

		let user_builder = ArkoorBuilder::new(
			alice_vtxo.clone(),
			vec![],
			dust_outputs.clone(),
		).expect("Valid arkoor request for non-dust to dust case");

		verify_builder(&user_builder, &alice_vtxo, &[], &dust_outputs);

		// Verify dust isolation is active
		assert!(
			user_builder.unsigned_isolation_fanout_tx.is_some(),
			"Dust isolation should be active",
		);

		// The checkpoint tx has the combined output and the fee anchor
		let (checkpoint_tx, _txid) = &user_builder.checkpoint_data;
		assert_eq!(checkpoint_tx.output.len(), 2);
		assert_eq!(checkpoint_tx.output[0].value, Amount::from_sat(500));

		// Check we have 2 isolated outputs
		assert_eq!(user_builder.outputs.len(), 0);
		assert_eq!(user_builder.isolated_outputs.len(), 2);

		// Check signature count: 1 checkpoint + 1 dust fanout = 2
		assert_eq!(user_builder.nb_sigs(), 2);

		// The user generates their nonces
		let user_builder = user_builder.generate_user_nonces(alice_keypair);
		let cosign_request = user_builder.cosign_request();

		// The server will cosign the request
		let server_builder = ArkoorBuilder::from_cosign_request(cosign_request)
			.expect("Invalid cosign request")
			.server_cosign(&server_keypair)
			.expect("Incorrect key");

		let cosign_data = server_builder.cosign_response();

		// The user will cosign the request and construct their vtxos
		let signed_builder = user_builder
			.user_cosign(&alice_keypair, &cosign_data)
			.expect("Valid cosign data and correct key");
		verify_signed_internal_vtxos(&signed_builder, &funding_tx);
		let vtxos = signed_builder.build_signed_vtxos();

		// Should have 2 vtxos
		assert_eq!(vtxos.len(), 2);

		for vtxo in vtxos.into_iter() {
			// Check if the vtxo is considered valid
			vtxo.validate(&funding_tx).expect("Invalid VTXO");

			// Verify amount is 250 sats
			assert_eq!(vtxo.amount(), Amount::from_sat(250));

			// Check all transactions using libbitcoin-kernel
			let mut prev_tx = funding_tx.clone();
			for tx in vtxo.transactions().map(|item| item.tx) {
				let prev_outpoint: OutPoint = tx.input[0].previous_output;
				let prev_txout: TxOut = prev_tx.output[prev_outpoint.vout as usize].clone();
				crate::test_util::verify_tx(&[prev_txout], 0, &tx).expect("Valid transaction");
				prev_tx = tx;
			}
		}
	}

	#[test]
	fn spend_nondust_vtxo_to_all_dust_keeps_checkpoint_relayable() {
		// Test: split a 1316 sat vtxo into four 329 sat vtxos.
		// A checkpoint tx with these four outputs is not relayed. Then the
		// server can't stop an exit of the input after the outputs are spent.
		// So the checkpoint tx must carry a single 1316 sat output, and the
		// four dust outputs go to the dust fanout tx.
		let alice_keypair = Keypair::new(&SECP, &mut rand::thread_rng());
		let bob_keypair = Keypair::new(&SECP, &mut rand::thread_rng());
		let server_keypair = Keypair::new(&SECP, &mut rand::thread_rng());

		let (funding_tx, alice_vtxo) = DummyTestVtxoSpec {
			amount: Amount::from_sat(1316),
			fee: Amount::ZERO,
			expiry_height: BlockHeight::new(1000),
			exit_delta: BlockDelta::new(128),
			user_keypair: alice_keypair.clone(),
			server_keypair: server_keypair.clone()
		}.build();

		alice_vtxo.validate(&funding_tx).expect("The unsigned vtxo is valid");

		let dust_outputs = vec![
			ArkoorDestination {
				total_amount: Amount::from_sat(329),
				policy: VtxoPolicy::new_pubkey(bob_keypair.public_key())
			}; 4
		];

		// The server refuses to cosign when the dust is not isolated
		let user_builder = ArkoorBuilder::new(
			alice_vtxo.clone(), vec![], dust_outputs.clone(),
		).unwrap().generate_user_nonces(alice_keypair);
		let mut not_isolated = user_builder.cosign_request();
		not_isolated.outputs = not_isolated.isolated_outputs.drain(..).collect();
		assert_eq!(
			ArkoorBuilder::from_cosign_request(not_isolated).err(),
			Some(ArkoorSigningError::ArkoorConstructionError(ArkoorConstructionError::Dust)),
		);

		// The automatic placement isolates all outputs
		let auto_builder = ArkoorBuilder::new_isolate_dust(
			alice_vtxo.clone(), dust_outputs.clone(),
		).expect("Valid arkoor request for all-dust case");
		assert_eq!(auto_builder.outputs.len(), 0);
		assert_eq!(auto_builder.isolated_outputs, dust_outputs);

		verify_builder(&user_builder, &alice_vtxo, &[], &dust_outputs);

		// The checkpoint tx has the combined output and the fee anchor
		let (checkpoint_tx, _txid) = &user_builder.checkpoint_data;
		assert_eq!(checkpoint_tx.input[0].previous_output, alice_vtxo.point());
		assert_eq!(checkpoint_tx.output.len(), 2);
		assert_eq!(checkpoint_tx.output[0].value, Amount::from_sat(1316));
		assert!(checkpoint_tx.output[1].is_p2a_fee_anchor());

		// Check signature count: 1 checkpoint + 1 dust fanout = 2
		assert_eq!(user_builder.nb_sigs(), 2);

		let cosign_request = user_builder.cosign_request();

		// The server will cosign the request
		let server_builder = ArkoorBuilder::from_cosign_request(cosign_request)
			.expect("Invalid cosign request")
			.server_cosign(&server_keypair)
			.expect("Incorrect key");

		let cosign_data = server_builder.cosign_response();

		// The user will cosign the request and construct their vtxos
		let signed_builder = user_builder
			.user_cosign(&alice_keypair, &cosign_data)
			.expect("Valid cosign data and correct key");
		verify_signed_internal_vtxos(&signed_builder, &funding_tx);
		assert_eq!(signed_builder.signed_virtual_transactions().len(), 2);
		let vtxos = signed_builder.build_signed_vtxos();

		// Should have 4 vtxos
		assert_eq!(vtxos.len(), 4);

		for vtxo in vtxos.into_iter() {
			// Check if the vtxo is considered valid
			vtxo.validate(&funding_tx).expect("Invalid VTXO");

			// Verify amount is 329 sats
			assert_eq!(vtxo.amount(), Amount::from_sat(329));

			// Check all transactions using libbitcoin-kernel
			let mut prev_tx = funding_tx.clone();
			for tx in vtxo.transactions().map(|item| item.tx) {
				let prev_outpoint: OutPoint = tx.input[0].previous_output;
				let prev_txout: TxOut = prev_tx.output[prev_outpoint.vout as usize].clone();
				crate::test_util::verify_tx(&[prev_txout], 0, &tx).expect("Valid transaction");
				prev_tx = tx;
			}
		}
	}

	#[test]
	fn isolate_dust_all_nondust() {
		// Test scenario: All outputs >= 330 sats
		// Should use normal path without isolation
		let alice_keypair = Keypair::new(&SECP, &mut rand::thread_rng());
		let bob_keypair = Keypair::new(&SECP, &mut rand::thread_rng());
		let server_keypair = Keypair::new(&SECP, &mut rand::thread_rng());

		let (funding_tx, alice_vtxo) = DummyTestVtxoSpec {
			amount: Amount::from_sat(1000),
			fee: Amount::ZERO,
			expiry_height: BlockHeight::new(1000),
			exit_delta: BlockDelta::new(128),
			user_keypair: alice_keypair.clone(),
			server_keypair: server_keypair.clone()
		}.build();

		alice_vtxo.validate(&funding_tx).expect("Valid vtxo");

		let builder = ArkoorBuilder::new_isolate_dust(
			alice_vtxo,
			vec![
				ArkoorDestination {
					total_amount: Amount::from_sat(500),
					policy: VtxoPolicy::new_pubkey(bob_keypair.public_key())
				},
				ArkoorDestination {
					total_amount: Amount::from_sat(500),
					policy: VtxoPolicy::new_pubkey(bob_keypair.public_key())
				}
			],
		).unwrap();

		// Should not have dust isolation active
		assert!(builder.unsigned_isolation_fanout_tx.is_none());

		// Should have 2 regular outputs
		assert_eq!(builder.outputs.len(), 2);
		assert_eq!(builder.isolated_outputs.len(), 0);
	}

	#[test]
	fn isolate_dust_all_dust() {
		// Test scenario: All outputs < 330 sats
		// Should isolate all outputs
		let alice_keypair = Keypair::new(&SECP, &mut rand::thread_rng());
		let bob_keypair = Keypair::new(&SECP, &mut rand::thread_rng());
		let server_keypair = Keypair::new(&SECP, &mut rand::thread_rng());

		let (funding_tx, alice_vtxo) = DummyTestVtxoSpec {
			amount: Amount::from_sat(400),
			fee: Amount::ZERO,
			expiry_height: BlockHeight::new(1000),
			exit_delta: BlockDelta::new(128),
			user_keypair: alice_keypair.clone(),
			server_keypair: server_keypair.clone()
		}.build();

		alice_vtxo.validate(&funding_tx).expect("Valid vtxo");

		let builder = ArkoorBuilder::new_isolate_dust(
			alice_vtxo,
			vec![
				ArkoorDestination {
					total_amount: Amount::from_sat(200),
					policy: VtxoPolicy::new_pubkey(bob_keypair.public_key())
				},
				ArkoorDestination {
					total_amount: Amount::from_sat(200),
					policy: VtxoPolicy::new_pubkey(bob_keypair.public_key())
				}
			],
		).unwrap();

		// Should have dust isolation active (all dust)
		assert!(builder.unsigned_isolation_fanout_tx.is_some());

		// All outputs should be in isolated outputs vec
		assert_eq!(builder.outputs.len(), 0);
		assert_eq!(builder.isolated_outputs.len(), 2);
		assert_checkpoint_has_no_dust(&builder);
	}

	#[test]
	fn isolate_dust_all_dust_from_dust_input() {
		// Test scenario: All outputs < 330 sats and the input is dust too
		// The outputs can't add up to a standard isolation output
		let alice_keypair = Keypair::new(&SECP, &mut rand::thread_rng());
		let bob_keypair = Keypair::new(&SECP, &mut rand::thread_rng());
		let server_keypair = Keypair::new(&SECP, &mut rand::thread_rng());

		let (funding_tx, alice_vtxo) = DummyTestVtxoSpec {
			amount: Amount::from_sat(300),
			fee: Amount::ZERO,
			expiry_height: BlockHeight::new(1000),
			exit_delta: BlockDelta::new(128),
			user_keypair: alice_keypair.clone(),
			server_keypair: server_keypair.clone()
		}.build();

		alice_vtxo.validate(&funding_tx).expect("Valid vtxo");

		let builder = ArkoorBuilder::new_isolate_dust(
			alice_vtxo,
			vec![
				ArkoorDestination {
					total_amount: Amount::from_sat(200),
					policy: VtxoPolicy::new_pubkey(bob_keypair.public_key())
				},
				ArkoorDestination {
					total_amount: Amount::from_sat(100),
					policy: VtxoPolicy::new_pubkey(bob_keypair.public_key())
				}
			],
		).unwrap();

		// Should not have dust isolation active
		assert!(builder.unsigned_isolation_fanout_tx.is_none());

		// All outputs should be in outputs vec
		assert_eq!(builder.outputs.len(), 2);
		assert_eq!(builder.isolated_outputs.len(), 0);
	}

	#[test]
	fn isolate_dust_sufficient_dust() {
		// Test scenario: Mixed with dust sum >= 330
		// Should use dust isolation
		let alice_keypair = Keypair::new(&SECP, &mut rand::thread_rng());
		let bob_keypair = Keypair::new(&SECP, &mut rand::thread_rng());
		let server_keypair = Keypair::new(&SECP, &mut rand::thread_rng());

		let (funding_tx, alice_vtxo) = DummyTestVtxoSpec {
			amount: Amount::from_sat(1000),
			fee: Amount::ZERO,
			expiry_height: BlockHeight::new(1000),
			exit_delta: BlockDelta::new(128),
			user_keypair: alice_keypair.clone(),
			server_keypair: server_keypair.clone()
		}.build();

		alice_vtxo.validate(&funding_tx).expect("Valid vtxo");

		// 600 non-dust + 200 + 200 dust = 400 dust total (>= 330)
		let builder = ArkoorBuilder::new_isolate_dust(
			alice_vtxo,
			vec![
				ArkoorDestination {
					total_amount: Amount::from_sat(600),
					policy: VtxoPolicy::new_pubkey(bob_keypair.public_key())
				},
				ArkoorDestination {
					total_amount: Amount::from_sat(200),
					policy: VtxoPolicy::new_pubkey(bob_keypair.public_key())
				},
				ArkoorDestination {
					total_amount: Amount::from_sat(200),
					policy: VtxoPolicy::new_pubkey(bob_keypair.public_key())
				}
			],
		).unwrap();

		// Should have dust isolation active
		assert!(builder.unsigned_isolation_fanout_tx.is_some());

		// 1 regular output, 2 isolated dust outputs
		assert_eq!(builder.outputs.len(), 1);
		assert_eq!(builder.isolated_outputs.len(), 2);
	}

	#[test]
	fn isolate_dust_split_successful() {
		// Test scenario: Mixed with dust sum < 330, but can split
		// 800 non-dust + 100 + 100 dust = 200 dust, need 130 more
		// Should split 800 into 670 + 130
		let alice_keypair = Keypair::new(&SECP, &mut rand::thread_rng());
		let bob_keypair = Keypair::new(&SECP, &mut rand::thread_rng());
		let server_keypair = Keypair::new(&SECP, &mut rand::thread_rng());

		let (funding_tx, alice_vtxo) = DummyTestVtxoSpec {
			amount: Amount::from_sat(1000),
			fee: Amount::ZERO,
			expiry_height: BlockHeight::new(1000),
			exit_delta: BlockDelta::new(128),
			user_keypair: alice_keypair.clone(),
			server_keypair: server_keypair.clone()
		}.build();

		alice_vtxo.validate(&funding_tx).expect("Valid vtxo");

		let builder = ArkoorBuilder::new_isolate_dust(
			alice_vtxo,
			vec![
				ArkoorDestination {
					total_amount: Amount::from_sat(800),
					policy: VtxoPolicy::new_pubkey(bob_keypair.public_key())
				},
				ArkoorDestination {
					total_amount: Amount::from_sat(100),
					policy: VtxoPolicy::new_pubkey(bob_keypair.public_key())
				},
				ArkoorDestination {
					total_amount: Amount::from_sat(100),
					policy: VtxoPolicy::new_pubkey(bob_keypair.public_key())
				}
			],
		).unwrap();

		// Should have dust isolation active (split successful)
		assert!(builder.unsigned_isolation_fanout_tx.is_some());

		// 1 regular output (670), 3 isolated dust outputs (130 + 100 + 100 = 330)
		assert_eq!(builder.outputs.len(), 1);
		assert_eq!(builder.isolated_outputs.len(), 3);

		// Verify the split amounts
		assert_eq!(builder.outputs[0].total_amount, Amount::from_sat(670));
		let isolated_sum: Amount = builder.isolated_outputs.iter().map(|o| o.total_amount).sum();
		assert_eq!(isolated_sum, P2TR_DUST);
	}

	#[test]
	fn isolate_dust_split_impossible() {
		// Test scenario: Mixed with dust sum < 330, can't split
		// 400 non-dust + 100 + 100 dust = 200 dust, need 130 more
		// 400 - 130 = 270 < 330, can't split without creating two dust
		// Should isolate the 400 as a whole
		let alice_keypair = Keypair::new(&SECP, &mut rand::thread_rng());
		let bob_keypair = Keypair::new(&SECP, &mut rand::thread_rng());
		let server_keypair = Keypair::new(&SECP, &mut rand::thread_rng());

		let (funding_tx, alice_vtxo) = DummyTestVtxoSpec {
			amount: Amount::from_sat(600),
			fee: Amount::ZERO,
			expiry_height: BlockHeight::new(1000),
			exit_delta: BlockDelta::new(128),
			user_keypair: alice_keypair.clone(),
			server_keypair: server_keypair.clone()
		}.build();

		alice_vtxo.validate(&funding_tx).expect("Valid vtxo");

		let builder = ArkoorBuilder::new_isolate_dust(
			alice_vtxo,
			vec![
				ArkoorDestination {
					total_amount: Amount::from_sat(400),
					policy: VtxoPolicy::new_pubkey(bob_keypair.public_key())
				},
				ArkoorDestination {
					total_amount: Amount::from_sat(100),
					policy: VtxoPolicy::new_pubkey(bob_keypair.public_key())
				},
				ArkoorDestination {
					total_amount: Amount::from_sat(100),
					policy: VtxoPolicy::new_pubkey(bob_keypair.public_key())
				}
			],
		).unwrap();

		// Should have dust isolation active
		assert!(builder.unsigned_isolation_fanout_tx.is_some());

		// All 3 outputs should be in isolated outputs vec
		assert_eq!(builder.outputs.len(), 0);
		assert_eq!(builder.isolated_outputs.len(), 3);
		assert_eq!(builder.isolated_outputs[0].total_amount, Amount::from_sat(400));
		assert_checkpoint_has_no_dust(&builder);
	}

	#[test]
	fn isolate_dust_split_impossible_isolates_smallest() {
		// Test scenario: Mixed with dust sum < 330, can't split
		// 450 + 400 non-dust + 100 dust, need 230 more
		// 450 - 230 = 220 < 330, can't split without creating two dust
		// Should isolate the 400 as a whole and keep the 450
		let alice_keypair = Keypair::new(&SECP, &mut rand::thread_rng());
		let bob_keypair = Keypair::new(&SECP, &mut rand::thread_rng());
		let server_keypair = Keypair::new(&SECP, &mut rand::thread_rng());

		let (funding_tx, alice_vtxo) = DummyTestVtxoSpec {
			amount: Amount::from_sat(950),
			fee: Amount::ZERO,
			expiry_height: BlockHeight::new(1000),
			exit_delta: BlockDelta::new(128),
			user_keypair: alice_keypair.clone(),
			server_keypair: server_keypair.clone()
		}.build();

		alice_vtxo.validate(&funding_tx).expect("Valid vtxo");

		let builder = ArkoorBuilder::new_isolate_dust(
			alice_vtxo,
			vec![
				ArkoorDestination {
					total_amount: Amount::from_sat(450),
					policy: VtxoPolicy::new_pubkey(bob_keypair.public_key())
				},
				ArkoorDestination {
					total_amount: Amount::from_sat(400),
					policy: VtxoPolicy::new_pubkey(bob_keypair.public_key())
				},
				ArkoorDestination {
					total_amount: Amount::from_sat(100),
					policy: VtxoPolicy::new_pubkey(bob_keypair.public_key())
				}
			],
		).unwrap();

		assert!(builder.unsigned_isolation_fanout_tx.is_some());

		assert_eq!(builder.outputs.len(), 1);
		assert_eq!(builder.outputs[0].total_amount, Amount::from_sat(450));
		assert_eq!(builder.isolated_outputs.len(), 2);
		assert_eq!(builder.isolated_outputs[0].total_amount, Amount::from_sat(400));
		assert_eq!(builder.isolated_outputs[1].total_amount, Amount::from_sat(100));
		assert_checkpoint_has_no_dust(&builder);
	}

	#[test]
	fn isolate_dust_exactly_boundary() {
		// Test scenario: dust sum is already >= 330 (exactly at boundary)
		// 660 non-dust + 170 + 170 dust = 340 dust (>= 330)
		// Should use isolation without splitting
		let alice_keypair = Keypair::new(&SECP, &mut rand::thread_rng());
		let bob_keypair = Keypair::new(&SECP, &mut rand::thread_rng());
		let server_keypair = Keypair::new(&SECP, &mut rand::thread_rng());

		let (funding_tx, alice_vtxo) = DummyTestVtxoSpec {
			amount: Amount::from_sat(1000),
			fee: Amount::ZERO,
			expiry_height: BlockHeight::new(1000),
			exit_delta: BlockDelta::new(128),
			user_keypair: alice_keypair.clone(),
			server_keypair: server_keypair.clone()
		}.build();

		alice_vtxo.validate(&funding_tx).expect("Valid vtxo");

		let builder = ArkoorBuilder::new_isolate_dust(
			alice_vtxo,
			vec![
				ArkoorDestination {
					total_amount: Amount::from_sat(660),
					policy: VtxoPolicy::new_pubkey(bob_keypair.public_key())
				},
				ArkoorDestination {
					total_amount: Amount::from_sat(170),
					policy: VtxoPolicy::new_pubkey(bob_keypair.public_key())
				},
				ArkoorDestination {
					total_amount: Amount::from_sat(170),
					policy: VtxoPolicy::new_pubkey(bob_keypair.public_key())
				}
			],
		).unwrap();

		// Should have dust isolation active (340 >= 330)
		assert!(builder.unsigned_isolation_fanout_tx.is_some());

		// 1 regular output, 2 isolated dust outputs
		assert_eq!(builder.outputs.len(), 1);
		assert_eq!(builder.isolated_outputs.len(), 2);

		// Verify amounts weren't modified
		assert_eq!(builder.outputs[0].total_amount, Amount::from_sat(660));
		assert_eq!(builder.isolated_outputs[0].total_amount, Amount::from_sat(170));
		assert_eq!(builder.isolated_outputs[1].total_amount, Amount::from_sat(170));
	}

	#[test]
	fn validate_amounts_output_sum_overflow_rejected() {
		// This is the path captaind runs on every arkoor cosign request
		// (from_cosign_request -> ArkoorBuilder::new -> validate_amounts).
		// Client output amounts are uncapped, so two near-`u64::MAX` amounts
		// must be rejected, not panic the `Amount` sum.
		let alice_keypair = Keypair::new(&SECP, &mut rand::thread_rng());
		let bob_keypair = Keypair::new(&SECP, &mut rand::thread_rng());
		let server_keypair = Keypair::new(&SECP, &mut rand::thread_rng());

		let (_funding_tx, alice_vtxo) = DummyTestVtxoSpec {
			amount: Amount::from_sat(10_330),
			fee: Amount::from_sat(330),
			expiry_height: BlockHeight::new(1000),
			exit_delta: BlockDelta::new(128),
			user_keypair: alice_keypair,
			server_keypair,
		}.build();

		let outputs = vec![
			ArkoorDestination {
				total_amount: Amount::from_sat(u64::MAX),
				policy: VtxoPolicy::new_pubkey(bob_keypair.public_key()),
			},
			ArkoorDestination {
				total_amount: Amount::from_sat(u64::MAX),
				policy: VtxoPolicy::new_pubkey(bob_keypair.public_key()),
			},
		];

		let result = ArkoorBuilder::new(alice_vtxo, outputs, vec![]);
		assert_eq!(result.err(), Some(ArkoorConstructionError::Overflow));
	}

	#[test]
	fn arkoor_refuses_the_server_key_as_output_user_key() {
		let alice_keypair = Keypair::new(&SECP, &mut rand::thread_rng());
		let server_keypair = Keypair::new(&SECP, &mut rand::thread_rng());

		let (_funding_tx, alice_vtxo) = DummyTestVtxoSpec {
			amount: Amount::from_sat(10_330),
			fee: Amount::from_sat(330),
			expiry_height: BlockHeight::new(1000),
			exit_delta: BlockDelta::new(128),
			user_keypair: alice_keypair,
			server_keypair,
		}.build();

		let outputs = vec![ArkoorDestination {
			total_amount: Amount::from_sat(10_000),
			policy: VtxoPolicy::new_pubkey(server_keypair.public_key()),
		}];

		let result = ArkoorBuilder::new(alice_vtxo, outputs, vec![]);
		assert_eq!(result.err(), Some(ArkoorConstructionError::ServerKeyAsUserKey));
	}

	/// This is a test helper. It checks the output placement rules for the
	/// given normal and isolated output amounts. The server cosign path
	/// enforces the same rules: [ArkoorBuilder::from_cosign_request] funnels
	/// into [ArkoorBuilder::new].
	fn verify_isolation_rules(
		normal_amounts: &[u64],
		isolation_amounts: &[u64],
	) -> Result<(), ArkoorConstructionError> {
		let user_keypair = Keypair::new(&SECP, &mut rand::thread_rng());
		let server_keypair = Keypair::new(&SECP, &mut rand::thread_rng());

		// A vtxo can't be worth nothing, so the empty case gets a single sat.
		let total = normal_amounts.iter().chain(isolation_amounts).sum::<u64>();
		let (_funding_tx, vtxo) = DummyTestVtxoSpec {
			amount: Amount::from_sat(total.max(1)),
			fee: Amount::ZERO,
			expiry_height: BlockHeight::new(1000),
			exit_delta: BlockDelta::new(128),
			user_keypair: user_keypair.clone(),
			server_keypair,
		}.build();

		let dest = |amount: &u64| ArkoorDestination {
			total_amount: Amount::from_sat(*amount),
			policy: VtxoPolicy::new_pubkey(user_keypair.public_key()),
		};
		let outputs = normal_amounts.iter().map(dest).collect::<Vec<_>>();
		let isolated_outputs = isolation_amounts.iter().map(dest).collect::<Vec<_>>();

		ArkoorBuilder::new(vtxo, outputs, isolated_outputs).map(|_| ())
	}

	#[test]
	fn output_placement_rules() {
		verify_isolation_rules(&[], &[]).expect_err("no outputs");
		verify_isolation_rules(&[100], &[]).expect("a dust input keeps its dust in normal outputs");
		verify_isolation_rules(&[200, 129], &[])
			.expect("a dust input keeps its dust in normal outputs");
		verify_isolation_rules(&[200, 130], &[])
			.expect_err("the input is not dust, so its dust must be isolated");
		verify_isolation_rules(&[200, 200], &[])
			.expect_err("all-dust outputs of a non-dust input must be isolated");
		verify_isolation_rules(&[], &[200, 200]).expect("all outputs may be isolated");
		verify_isolation_rules(&[329, 329, 329, 329], &[])
			.expect_err("all-dust outputs of a non-dust input must be isolated");
		verify_isolation_rules(&[], &[329, 329, 329, 329]).expect("all outputs may be isolated");
		verify_isolation_rules(&[200, 400], &[]).expect_err("dust may not mix with sub-660 outputs");
		verify_isolation_rules(&[], &[200, 400]).expect("a sub-660 output may join the dust");
		verify_isolation_rules(&[200, 500], &[]).expect_err("dust may not mix with small outputs");
		verify_isolation_rules(&[600, 200, 200], &[])
			.expect_err("dust may not mix, also when no output reaches 660");
		verify_isolation_rules(&[600], &[200, 200])
			.expect("the same outputs must use isolation");
		verify_isolation_rules(&[], &[100, 200])
			.expect_err("isolation sum below the dust limit");
		verify_isolation_rules(&[500], &[100])
			.expect_err("isolation sum below the dust limit next to normal outputs");
		verify_isolation_rules(&[10_000], &[100, 100])
			.expect_err("isolation sum must reach the dust limit");
		verify_isolation_rules(&[500], &[200, 200]).expect("isolation sum reaches the dust limit");
		verify_isolation_rules(&[], &[660])
			.expect_err("660 sat can be split and does not need isolation");
		verify_isolation_rules(&[], &[659])
			.expect_err("dust-isolation must contain at least one dust output");
		verify_isolation_rules(&[400], &[660])
			.expect_err("660 sat can be split and does not need isolation");
		verify_isolation_rules(&[400], &[659])
			.expect_err("dust-isolation must contain at least one dust output");
		verify_isolation_rules(&[400], &[659, 100]).expect("just below the split threshold");
		verify_isolation_rules(&[330], &[]).expect("the dust limit itself is a valid normal output");
		verify_isolation_rules(&[10_000], &[100_000])
			.expect_err("large outputs never need isolation");
		verify_isolation_rules(&[10_000], &[100, 10_000])
			.expect_err("isolated outputs cannot be large");
		verify_isolation_rules(&[200], &[400, 100])
			.expect_err("dust in the normal outputs while dust-isolation is used");
		verify_isolation_rules(&[100, 10_000], &[])
			.expect_err("dust must not share the checkpoint with a large output");

		// The dust rule rejects it, and not a malformed request.
		assert_eq!(
			verify_isolation_rules(&[200, 10_000], &[]).unwrap_err(),
			ArkoorConstructionError::Dust,
			"dust must not share the checkpoint with a large output",
		);
		assert_eq!(
			verify_isolation_rules(&[329, 329, 329, 329], &[]).unwrap_err(),
			ArkoorConstructionError::Dust,
			"all-dust outputs of a non-dust input must be isolated",
		);
	}

	#[test]
	#[ignore = "slow; run on demand with --run-ignored all"]
	fn isolate_dust_fuzz() {
		// new_isolate_dust must find a placement that satisfies
		// the dust isolation rules for every list of non-zero outputs.
		// Self::new validates the placement, so Ok means the rules hold.
		let mut rng = rand::rngs::StdRng::seed_from_u64(1105);

		let user_keypair = Keypair::new(&SECP, &mut rand::thread_rng());
		let server_keypair = Keypair::new(&SECP, &mut rand::thread_rng());

		for nb_outputs in 1..=4 {
			for _ in 0..2_500 {
				let amounts = (0..nb_outputs)
					.map(|_| rng.gen_range(1..10_000u64))
					.collect::<Vec<u64>>();

				let (_funding_tx, vtxo) = DummyTestVtxoSpec {
					amount: Amount::from_sat(amounts.iter().sum()),
					fee: Amount::ZERO,
					expiry_height: BlockHeight::new(1000),
					exit_delta: BlockDelta::new(128),
					user_keypair: user_keypair.clone(),
					server_keypair: server_keypair.clone(),
				}.build();

				let outputs = amounts.iter().map(|a| ArkoorDestination {
					total_amount: Amount::from_sat(*a),
					policy: VtxoPolicy::new_pubkey(user_keypair.public_key()),
				}).collect::<Vec<_>>();

				let result = ArkoorBuilder::new_isolate_dust(vtxo, outputs);
				assert!(result.is_ok(), "amounts {:?}: {:?}", amounts, result.err());
				assert_checkpoint_has_no_dust(&result.unwrap());
			}
		}
	}
}
