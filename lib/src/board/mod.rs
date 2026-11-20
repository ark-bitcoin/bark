//! Boarding turns an on-chain utxo into an Ark vtxo.
//!
//! The user and the server first sign an exit tx. It spends a funding output
//! that doesn't exist yet and creates the board vtxo. Then the user sends funds
//! to that funding output. Because the exit tx is already signed, the user can
//! always take the funds back on-chain.
//!
//! # Attack vectors on the server
//!
//! A malicious user can attack the server in these ways:
//!
//! * **Cosigning twice.** A malicious user can steal from the server if it
//!   succeeds in making the server sign two different exit txs for one
//!   funding output. Two exit txs make two vtxos from the same coins. The
//!   attacker spends one vtxo in Ark and exits with the other. Only one exit
//!   can confirm, so the vtxo the server accepted is worth nothing and the
//!   server pays for it.
//! * **Denial of service.** Anyone can request a cosign. If the server stores
//!   something for every request, anyone can make it store without limit.
//! * **Cross-domain signatures.** `S` also signs in arkoor and rounds, under
//!   key sets the client picks. A signature made in another flow must not pass
//!   as a board signature.
//!
//! The [legacy] board stops cosigning twice by storing one exit txid per
//! funding output before it signs, which leaves it open to denial of service.
//! The server can't remember every cosign, so this design needs no memory for
//! the first two attacks.
//!
//! # The ephemeral server key
//!
//! The server makes a fresh key `S_e` for every board. It keeps `S_e` in
//! memory, signs one exit tx with it, and drops it.
//!
//! ```text
//! funding output:  A + S_e       or   S after expiry_height
//! exit output:     A + S         or   A after exit_delta
//! ```
//!
//! Once `S_e` is gone nobody can sign for the funding output again, so the
//! exit tx the server signed is the only one that can exist. The server stores
//! nothing to enforce this.
//!
//! The expiry clause uses `S`, not `S_e`. The server sweeps expired boards
//! long after `S_e` is gone.
//!
//! The exit output is a normal vtxo under `S`. Spending the vtxo in Ark does
//! not need `S_e`.
//!
//! # The cosign attestation
//!
//! Against cross-domain signatures, the server also hands out a cosign
//! attestation for the funding outpoint when it cosigns, and registration
//! requires it. The attestation is opaque to the user: the server builds it,
//! and the user returns its bytes unchanged. So it isn't part of this module.
//!
//! # Signing once
//!
//! The server starts by handing out `S_e` and its nonce in a
//! [ServerCosignSession]. The user needs `S_e` to build the funding output, and
//! MuSig2 needs both nonces before anyone signs.
//!
//! [BoardParams::server_cosign] takes the session by value. The session holds
//! the only copy of `S_e` and of its secret nonce, and secret nonces cannot be
//! cloned. After the call neither exists. A nonce used for two different
//! signatures leaks the key; the types make that impossible.
//!
//! # Flow
//!
//! * server creates a [ServerCosignSession] with its current [BoardPolicy] and
//!   sends `S_e` and its public nonce
//! * user builds the unsigned funding tx paying to [funding_script_pubkey]
//! * user checks [UncheckedBoardParams] into [BoardParams] and signs first
//!   with [BoardParams::user_sign]
//! * server checks the same [UncheckedBoardParams] from the request and calls
//!   [BoardParams::server_cosign]. It checks the policy and returns the exit
//!   signature and its cosign attestation
//! * user builds the vtxo with [BoardParams::build_vtxo] and keeps the
//!   attestation
//! * user signs and broadcasts the funding tx
//! * the user registers the board by sending the [UncheckedBoardParams], the
//!   exit signature, the cosign attestation, its mailbox id and a
//!   [BoardRegisterAttestation] for that mailbox
//! * server checks the cosign attestation and that the funding tx is on chain,
//!   checks the [UncheckedBoardParams] and calls
//!   [BoardParams::build_server_vtxos]
//!
//! The user broadcasts only after it holds the exit signature. If the cosign
//! response gets lost, the user starts over with a new session. A funding tx
//! broadcast without an exit signature can only be swept by the server after
//! expiry.
//!
//! Registration needs no server state either. The attestation proves the
//! server cosigned this funding outpoint, the funding output fixes `S_e`, and
//! `S_e` signed exactly once. So the exit signature is the only one that can
//! exist.

pub mod legacy;

use std::fmt;

use bitcoin::hashes::{sha256t_hash_newtype, Hash, HashEngine};
use bitcoin::sighash::{self, SighashCache};
use bitcoin::taproot::TaprootSpendInfo;
use bitcoin::{Amount, OutPoint, ScriptBuf, TapSighash, Transaction, TxOut, Txid};
use bitcoin::secp256k1::{schnorr, Keypair, Message, PublicKey, SecretKey};
use bitcoin::secp256k1::constants::PUBLIC_KEY_SIZE;

use bitcoin_ext::{BlockDelta, BlockHeight, TaprootSpendInfoExt, P2TR_DUST};

use crate::error::IncorrectSigningKeyError;
use crate::fees::BoardFees;
use crate::mailbox::BlindedMailboxIdentifier;
use crate::{musig, vtxo, SECP};
use crate::tree::signed::cosign_taproot;
use crate::vtxo::{
	Full, GenesisItem, GenesisTransition, ServerVtxo, ServerVtxoPolicy, Vtxo, VtxoId, VtxoPolicy,
};
use crate::vtxo::policy::{check_block_delta, check_block_height, PolicyError};


/// Cached data computed from the exit transaction.
#[derive(Debug, Clone)]
struct ExitData {
	sighash: TapSighash,
	funding_taproot: TaprootSpendInfo,
	tx: Transaction,
	txid: Txid,
}

fn compute_exit_data(
	user_pubkey: PublicKey,
	server_pubkey: PublicKey,
	ephemeral_server_pubkey: PublicKey,
	expiry_height: BlockHeight,
	exit_delta: BlockDelta,
	vtxo_amount: Amount,
	fee: Amount,
	funding_value: Amount,
	utxo: OutPoint,
) -> ExitData {
	let funding_taproot = funding_taproot(user_pubkey, server_pubkey, ephemeral_server_pubkey, expiry_height);
	let funding_txout = TxOut {
		value: funding_value,
		script_pubkey: funding_taproot.script_pubkey(),
	};

	let exit_taproot = VtxoPolicy::new_pubkey(user_pubkey)
		.taproot(server_pubkey, exit_delta, expiry_height);
	let exit_txout = TxOut {
		value: vtxo_amount,
		script_pubkey: exit_taproot.script_pubkey(),
	};

	/// The exit tx spends the funding output as its only input.
	const FUNDING_INPUT_IDX: usize = 0;

	let tx = vtxo::create_exit_tx(utxo, exit_txout, None, fee);
	let sighash = SighashCache::new(&tx).taproot_key_spend_signature_hash(
		FUNDING_INPUT_IDX, &sighash::Prevouts::All(&[funding_txout]), sighash::TapSighashType::Default,
	).expect("create_exit_tx makes one input and we pass one prevout");

	let txid = tx.compute_txid();
	ExitData { sighash, funding_taproot, tx, txid }
}

fn funding_taproot(
	user_pubkey: PublicKey,
	server_pubkey: PublicKey,
	ephemeral_server_pubkey: PublicKey,
	expiry_height: BlockHeight,
) -> TaprootSpendInfo {
	let combined_pubkey = musig::combine_keys([user_pubkey, ephemeral_server_pubkey])
		.x_only_public_key().0;
	cosign_taproot(combined_pubkey, server_pubkey, expiry_height)
}

/// The scriptPubkey the user sends the board funds to.
pub fn funding_script_pubkey(
	user_pubkey: PublicKey,
	server_pubkey: PublicKey,
	ephemeral_server_pubkey: PublicKey,
	expiry_height: BlockHeight,
) -> ScriptBuf {
	funding_taproot(user_pubkey, server_pubkey, ephemeral_server_pubkey, expiry_height).script_pubkey()
}

#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
pub enum BoardFundingError {
	#[error("vtxo amount is zero")]
	ZeroAmount,
	#[error("funding value {funding_value} is below the vtxo amount {vtxo_amount}")]
	FundingValueBelowVtxoAmount {
		vtxo_amount: Amount,
		funding_value: Amount,
	},
}

#[derive(Debug, Clone, thiserror::Error)]
pub enum BoardParamsError {
	#[error(transparent)]
	Policy(#[from] PolicyError),
	#[error(transparent)]
	Funding(#[from] BoardFundingError),
	#[error(transparent)]
	FundingTx(#[from] BoardFundingTxError),
	#[error("the ephemeral server key must not be the server key")]
	EphemeralServerKeyIsServerKey,
	#[error("the user key must not be the server key")]
	UserKeyIsServerKey,
}

#[derive(Debug, Clone, thiserror::Error)]
pub enum BoardCosignError {
	#[error("server key {got} doesn't match board server key {expected}")]
	ServerKeyMismatch {
		expected: PublicKey,
		got: PublicKey,
	},
	#[error("cosign session is for ephemeral server key {session}, board uses {board}")]
	EphemeralServerKeyMismatch {
		session: PublicKey,
		board: PublicKey,
	},
	#[error(transparent)]
	Policy(#[from] BoardPolicyError),
	#[error("invalid user partial signature")]
	InvalidUserPartialSig,
	#[error("the combined exit signature is invalid")]
	InvalidExitSig,
}

#[derive(Debug, Clone, thiserror::Error)]
pub enum BoardPolicyError {
	#[error("boards are disabled")]
	BoardsDisabled,
	#[error("board amount {got} is below the minimum {min}")]
	AmountTooLow {
		min: Amount,
		got: Amount,
	},
	#[error("board amount {got} is above the maximum {max}")]
	AmountTooHigh {
		max: Amount,
		got: Amount,
	},
	#[error("board exit delta {got} doesn't match the server exit delta {expected}")]
	ExitDeltaMismatch {
		expected: BlockDelta,
		got: BlockDelta,
	},
	#[error("board expiry height {expiry_height} is below the tip {tip}")]
	Expired {
		expiry_height: BlockHeight,
		tip: BlockHeight,
	},
	#[error("board lifetime of {lifetime} blocks is above the maximum {max}")]
	LifetimeTooLong {
		max: u32,
		lifetime: u32,
	},
	#[error("board fee {got} is below the required fee {required}")]
	InsufficientFee {
		required: Amount,
		got: Amount,
	},
	#[error("board fee overflows for funding value {funding_value}")]
	FeeOverflow {
		funding_value: Amount,
	},
}

#[derive(Debug, Clone, thiserror::Error)]
#[error("board expires at {expiry_height}, {remaining} blocks after the tip {tip}, \
	it needs more than {min_lifetime}")]
pub struct BoardTooShortLived {
	pub expiry_height: BlockHeight,
	pub tip: BlockHeight,
	pub remaining: u32,
	pub min_lifetime: BlockDelta,
}

#[derive(Debug, Clone, thiserror::Error)]
#[error("invalid board exit signature")]
pub struct InvalidExitSignature;

#[derive(Debug, Clone, thiserror::Error)]
#[error("invalid board register attestation")]
pub struct InvalidBoardRegisterAttestation;

#[derive(Debug, Clone, thiserror::Error)]
pub enum BoardFundingTxError {
	#[error("the funding tx is signed, the board needs it unsigned")]
	Signed,
	#[error("the funding tx has no output {vout}")]
	MissingOutput {
		vout: u32,
	},
	#[error("funding output script is {got}, the board needs script {expected}")]
	ScriptMismatch {
		expected: ScriptBuf,
		got: ScriptBuf,
	},
}

#[derive(Debug, Clone, thiserror::Error)]
pub enum BoardRegisterError {
	#[error(transparent)]
	RegisterAttestation(#[from] InvalidBoardRegisterAttestation),
	#[error(transparent)]
	ExitSignature(#[from] InvalidExitSignature),
}

sha256t_hash_newtype! {
	struct BoardRegisterAttestationTag = hash_str("ark/board/register-attestation");

	/// BIP340 tagged hash of a [BoardRegisterAttestation] message.
	struct BoardRegisterAttestationHash(_);
}

/// The user's statement that it registers the board on a funding outpoint
/// and wants the registration announced to a mailbox.
///
/// Signed with the user key, so only the user picks the mailbox. A board
/// has one mailbox, and nobody else can redirect its notification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoardRegisterAttestation {
	signature: schnorr::Signature,
}

impl BoardRegisterAttestation {
	fn message(funding_outpoint: OutPoint, mailbox_id: BlindedMailboxIdentifier) -> Message {
		let mut engine = BoardRegisterAttestationHash::engine();
		engine.input(&funding_outpoint.txid.to_byte_array());
		engine.input(&funding_outpoint.vout.to_le_bytes());
		engine.input(&<[u8; PUBLIC_KEY_SIZE]>::from(mailbox_id));
		Message::from_digest(BoardRegisterAttestationHash::from_engine(engine).to_byte_array())
	}

	pub fn new(
		funding_outpoint: OutPoint,
		mailbox_id: BlindedMailboxIdentifier,
		user_key: &Keypair,
	) -> BoardRegisterAttestation {
		let msg = Self::message(funding_outpoint, mailbox_id);
		let signature = SECP.sign_schnorr_with_aux_rand(&msg, user_key, &rand::random());
		BoardRegisterAttestation { signature }
	}

	pub fn from_signature(signature: schnorr::Signature) -> BoardRegisterAttestation {
		BoardRegisterAttestation { signature }
	}

	pub fn signature(&self) -> &schnorr::Signature {
		&self.signature
	}

	pub fn verify(
		&self,
		funding_outpoint: OutPoint,
		mailbox_id: BlindedMailboxIdentifier,
		user_pubkey: PublicKey,
	) -> Result<(), InvalidBoardRegisterAttestation> {
		let msg = Self::message(funding_outpoint, mailbox_id);
		SECP.verify_schnorr(&self.signature, &msg, &user_pubkey.x_only_public_key().0)
			.map_err(|_| InvalidBoardRegisterAttestation)
	}
}

/// Blocks the server tolerates between its tip and the tip the user saw when
/// it picked the expiry height.
pub const BOARD_LIFETIME_TOLERANCE: BlockDelta = BlockDelta::new(3);

/// The terms under which the server cosigns a board.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoardPolicy {
	pub fees: BoardFees,
	/// The smallest vtxo amount the server cosigns. Never below dust.
	pub min_amount: Amount,
	/// The largest vtxo amount the server cosigns. Zero disables boards.
	pub max_amount: Option<Amount>,
	/// The longest lifetime, from the tip to the expiry height, a board may ask for.
	pub max_lifetime: BlockDelta,
	/// The exit delta every board must use.
	pub exit_delta: BlockDelta,
}

impl BoardPolicy {
	pub fn check(&self, params: &BoardParams, tip: BlockHeight) -> Result<(), BoardPolicyError> {
		if let Some(max) = self.max_amount {
			if max == Amount::ZERO {
				return Err(BoardPolicyError::BoardsDisabled);
			}
			if params.vtxo_amount > max {
				return Err(BoardPolicyError::AmountTooHigh { max, got: params.vtxo_amount });
			}
		}

		let min = self.min_amount.max(P2TR_DUST);
		if params.vtxo_amount < min {
			return Err(BoardPolicyError::AmountTooLow { min, got: params.vtxo_amount });
		}

		if params.exit_delta != self.exit_delta {
			return Err(BoardPolicyError::ExitDeltaMismatch {
				expected: self.exit_delta,
				got: params.exit_delta,
			});
		}

		let lifetime = params.expiry_height.checked_blocks_since(tip)
			.ok_or(BoardPolicyError::Expired { expiry_height: params.expiry_height, tip })?;
		let max_lifetime = self.max_lifetime.to_u32()
			.saturating_add(BOARD_LIFETIME_TOLERANCE.to_u32());
		if lifetime > max_lifetime {
			return Err(BoardPolicyError::LifetimeTooLong { max: max_lifetime, lifetime });
		}

		let required = self.fees.calculate(params.funding_value)
			.ok_or(BoardPolicyError::FeeOverflow { funding_value: params.funding_value })?;
		if params.fee < required {
			return Err(BoardPolicyError::InsufficientFee { required, got: params.fee });
		}

		Ok(())
	}
}

/// The ephemeral server key and nonce for a single board, held by the server.
pub struct ServerCosignSession {
	server_pubkey: PublicKey,
	ephemeral_server_key: Keypair,
	sec_nonce: musig::SecretNonce,
	pub_nonce: musig::PublicNonce,
	/// The policy when the session was created. The cosign refuses a board
	/// that breaks it.
	policy: BoardPolicy,
}

impl ServerCosignSession {
	pub fn new(server_key: &Keypair, policy: BoardPolicy) -> ServerCosignSession {
		// `Keypair::new` takes a secp256k1 rng, which only the dev-dependencies enable.
		let ephemeral_server_key = loop {
			if let Ok(sk) = SecretKey::from_slice(&rand::random::<[u8; 32]>()) {
				break Keypair::from_secret_key(&SECP, &sk);
			}
		};
		let (sec_nonce, pub_nonce) = musig::nonce_pair(&ephemeral_server_key);
		ServerCosignSession {
			server_pubkey: server_key.public_key(),
			ephemeral_server_key,
			sec_nonce,
			pub_nonce,
			policy,
		}
	}

	pub fn ephemeral_server_pubkey(&self) -> PublicKey {
		self.ephemeral_server_key.public_key()
	}

	pub fn pub_nonce(&self) -> musig::PublicNonce {
		self.pub_nonce
	}
}

impl fmt::Debug for ServerCosignSession {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		f.debug_struct("ServerCosignSession")
			.field("server_pubkey", &self.server_pubkey)
			.field("ephemeral_server_pubkey", &self.ephemeral_server_key.public_key())
			.finish_non_exhaustive()
	}
}

/// The fields of a board, before anything about them is checked.
///
/// [UncheckedBoardParams::check] turns them into [BoardParams]. The user and
/// the server each build this from the same fields.
#[derive(Debug, Clone)]
pub struct UncheckedBoardParams {
	pub user_pubkey: PublicKey,
	pub server_pubkey: PublicKey,
	pub ephemeral_server_pubkey: PublicKey,
	pub expiry_height: BlockHeight,
	pub exit_delta: BlockDelta,
	/// The amount of the board vtxo, the output of the exit tx.
	pub vtxo_amount: Amount,
	/// The funding tx before the user signed it.
	///
	/// Signing must not change its txid, so every input has to be segwit.
	/// Otherwise the exit signature spends an outpoint that never exists, and
	/// the server can sweep the funding output after expiry. The lib doesn't
	/// check the inputs: a client must not use pre-segwit inputs.
	pub unsigned_funding_tx: Transaction,
	pub funding_vout: u32,
}

impl UncheckedBoardParams {
	pub fn check(self) -> Result<BoardParams, BoardParamsError> {
		let UncheckedBoardParams {
			user_pubkey, server_pubkey, ephemeral_server_pubkey, expiry_height, exit_delta, vtxo_amount,
			unsigned_funding_tx, funding_vout,
		} = self;

		// With S as ephemeral server key the funding output is musig(A, S),
		// which arkoor and the legacy board also sign for.
		if ephemeral_server_pubkey == server_pubkey {
			return Err(BoardParamsError::EphemeralServerKeyIsServerKey);
		}
		// The exit output would be musig(S, S), a key set the server never
		// expects to sign for.
		if user_pubkey == server_pubkey {
			return Err(BoardParamsError::UserKeyIsServerKey);
		}
		check_block_height(expiry_height)?;
		check_block_delta(exit_delta)?;
		if vtxo_amount == Amount::ZERO {
			return Err(BoardFundingError::ZeroAmount.into());
		}

		// With a signed funding tx the server could broadcast it and withhold
		// the exit signature. The user couldn't exit, and the server would
		// sweep the funds after expiry.
		let signed = unsigned_funding_tx.input.iter()
			.any(|i| !i.script_sig.is_empty() || !i.witness.is_empty());
		if signed {
			return Err(BoardFundingTxError::Signed.into());
		}

		let funding_txout = usize::try_from(funding_vout).ok()
			.and_then(|i| unsigned_funding_tx.output.get(i))
			.ok_or(BoardFundingTxError::MissingOutput { vout: funding_vout })?;
		let expected_script = funding_script_pubkey(
			user_pubkey, server_pubkey, ephemeral_server_pubkey, expiry_height,
		);
		if funding_txout.script_pubkey != expected_script {
			return Err(BoardFundingTxError::ScriptMismatch {
				expected: expected_script,
				got: funding_txout.script_pubkey.clone(),
			}.into());
		}

		let funding_value = funding_txout.value;
		let fee = funding_value.checked_sub(vtxo_amount)
			.ok_or(BoardFundingError::FundingValueBelowVtxoAmount { vtxo_amount, funding_value })?;
		let utxo = OutPoint::new(unsigned_funding_tx.compute_txid(), funding_vout);

		let exit_data = compute_exit_data(
			user_pubkey, server_pubkey, ephemeral_server_pubkey, expiry_height, exit_delta,
			vtxo_amount, fee, funding_value, utxo,
		);

		Ok(BoardParams {
			user_pubkey, server_pubkey, ephemeral_server_pubkey, expiry_height, exit_delta, vtxo_amount, fee, utxo,
			unsigned_funding_tx, funding_value, exit_data,
		})
	}
}

/// Everything that fixes the funding output and the exit tx of a board,
/// checked by [UncheckedBoardParams::check].
#[derive(Debug, Clone)]
pub struct BoardParams {
	user_pubkey: PublicKey,
	server_pubkey: PublicKey,
	ephemeral_server_pubkey: PublicKey,
	expiry_height: BlockHeight,
	exit_delta: BlockDelta,
	vtxo_amount: Amount,
	fee: Amount,
	utxo: OutPoint,
	unsigned_funding_tx: Transaction,
	funding_value: Amount,
	exit_data: ExitData,
}

impl BoardParams {
	pub fn user_pubkey(&self) -> PublicKey {
		self.user_pubkey
	}

	pub fn server_pubkey(&self) -> PublicKey {
		self.server_pubkey
	}

	pub fn ephemeral_server_pubkey(&self) -> PublicKey {
		self.ephemeral_server_pubkey
	}

	pub fn expiry_height(&self) -> BlockHeight {
		self.expiry_height
	}

	pub fn exit_delta(&self) -> BlockDelta {
		self.exit_delta
	}

	/// The amount of the board vtxo, the output of the exit tx.
	pub fn vtxo_amount(&self) -> Amount {
		self.vtxo_amount
	}

	/// The board fee, the funding value minus the vtxo amount. The fee anchor
	/// of the exit tx holds it.
	///
	/// [BoardParams::server_cosign] checks it against the [BoardPolicy] in the
	/// [ServerCosignSession]. At registration the server accepts the fee the
	/// exit signature covers, even if the policy changed since.
	pub fn fee(&self) -> Amount {
		self.fee
	}

	/// The funding output.
	pub fn utxo(&self) -> OutPoint {
		self.utxo
	}

	/// The funding tx before the user signed it.
	pub fn unsigned_funding_tx(&self) -> &Transaction {
		&self.unsigned_funding_tx
	}

	/// The value of the funding output.
	pub fn funding_value(&self) -> Amount {
		self.funding_value
	}

	/// Check the board leaves the user enough time to exit.
	///
	/// After `expiry_height` the server can sweep the funding output, so the
	/// exit tx must confirm before it. `min_lifetime` is the number of blocks
	/// the user needs for that. The server doesn't check this: a board that
	/// expires too soon only hurts the user.
	pub fn check_client_safety(
		&self,
		tip: BlockHeight,
		min_lifetime: BlockDelta,
	) -> Result<(), BoardTooShortLived> {
		let remaining = self.expiry_height.checked_blocks_since(tip).unwrap_or(0);
		if remaining <= min_lifetime.to_u32() {
			return Err(BoardTooShortLived {
				expiry_height: self.expiry_height, tip, remaining, min_lifetime,
			});
		}
		Ok(())
	}

	fn musig_pubkeys(&self) -> [PublicKey; 2] {
		[self.user_pubkey, self.ephemeral_server_pubkey]
	}

	pub fn funding_txout(&self) -> TxOut {
		TxOut {
			value: self.funding_value,
			script_pubkey: self.exit_data.funding_taproot.script_pubkey(),
		}
	}

	pub fn exit_tx(&self) -> &Transaction {
		&self.exit_data.tx
	}

	pub fn exit_txid(&self) -> Txid {
		self.exit_data.txid
	}

	/// The board vtxo, the first output of the exit tx.
	pub fn vtxo_id(&self) -> VtxoId {
		OutPoint::new(self.exit_data.txid, 0).into()
	}

	/// Returns spend information mapping input VTXO IDs to spending transaction IDs.
	pub fn spend_info(&self) -> Vec<(VtxoId, Txid)> {
		vec![(self.utxo.into(), self.exit_data.txid)]
	}

	/// The user's part of the exit tx signature.
	///
	/// Returns the user's public nonce and partial signature for the server.
	pub fn user_sign(
		&self,
		user_key: &Keypair,
		server_pub_nonce: &musig::PublicNonce,
	) -> Result<(musig::PublicNonce, musig::PartialSignature), IncorrectSigningKeyError> {
		if user_key.public_key() != self.user_pubkey {
			return Err(IncorrectSigningKeyError {
				required: Some(self.user_pubkey),
				provided: user_key.public_key(),
			});
		}

		let sighash = self.exit_data.sighash.to_byte_array();
		let tweak = self.exit_data.funding_taproot.tap_tweak().to_byte_array();

		let (sec_nonce, pub_nonce) = musig::nonce_pair_with_msg(user_key, &sighash);
		let agg_nonce = musig::nonce_agg(&[&pub_nonce, server_pub_nonce]);
		let (partial_sig, _) = musig::partial_sign(
			self.musig_pubkeys(),
			agg_nonce,
			user_key,
			sec_nonce,
			sighash,
			Some(tweak),
			None,
		);
		Ok((pub_nonce, partial_sig))
	}

	/// Cosign the exit tx with the ephemeral server key of the session.
	/// Returns the exit signature.
	///
	/// Refuses a board that breaks the session's [BoardPolicy] at `tip`.
	///
	/// Consumes the session, so its key and nonce sign at most once.
	pub fn server_cosign(
		&self,
		session: ServerCosignSession,
		tip: BlockHeight,
		user_pub_nonce: &musig::PublicNonce,
		user_partial_sig: &musig::PartialSignature,
	) -> Result<schnorr::Signature, BoardCosignError> {
		if session.server_pubkey != self.server_pubkey {
			return Err(BoardCosignError::ServerKeyMismatch {
				expected: self.server_pubkey,
				got: session.server_pubkey,
			});
		}
		if session.ephemeral_server_pubkey() != self.ephemeral_server_pubkey {
			return Err(BoardCosignError::EphemeralServerKeyMismatch {
				session: session.ephemeral_server_pubkey(),
				board: self.ephemeral_server_pubkey,
			});
		}

		session.policy.check(self, tip)?;

		let sighash = self.exit_data.sighash.to_byte_array();
		let tweak = self.exit_data.funding_taproot.tap_tweak().to_byte_array();
		let agg_nonce = musig::nonce_agg(&[user_pub_nonce, &session.pub_nonce]);

		let (key_agg, _) = musig::tweaked_key_agg(self.musig_pubkeys(), tweak);
		let musig_session = musig::Session::new(&key_agg, agg_nonce, &sighash);
		let user_sig_ok = musig_session.partial_verify(
			&key_agg, user_partial_sig, user_pub_nonce, musig::pubkey_to(self.user_pubkey),
		);
		if !user_sig_ok {
			return Err(BoardCosignError::InvalidUserPartialSig);
		}

		let (cosign_partial_sig, _) = musig::partial_sign(
			self.musig_pubkeys(),
			agg_nonce,
			&session.ephemeral_server_key,
			session.sec_nonce,
			sighash,
			Some(tweak),
			None,
		);
		let exit_sig = musig::combine_partial_signatures(
			self.musig_pubkeys(),
			agg_nonce,
			sighash,
			Some(tweak),
			&[user_partial_sig, &cosign_partial_sig],
		);
		if !self.verify_exit_sig(&exit_sig) {
			return Err(BoardCosignError::InvalidExitSig);
		}

		Ok(exit_sig)
	}

	fn verify_exit_sig(&self, exit_sig: &schnorr::Signature) -> bool {
		let output_key = self.exit_data.funding_taproot.output_key().to_x_only_public_key();
		SECP.verify_schnorr(exit_sig, &self.exit_data.sighash.into(), &output_key).is_ok()
	}

	/// Build the board vtxo, checking `exit_sig` first.
	pub fn build_vtxo(&self, exit_sig: schnorr::Signature) -> Result<Vtxo<Full>, InvalidExitSignature> {
		if !self.verify_exit_sig(&exit_sig) {
			return Err(InvalidExitSignature);
		}

		Ok(Vtxo {
			amount: self.vtxo_amount,
			expiry_height: self.expiry_height,
			server_pubkey: self.server_pubkey,
			exit_delta: self.exit_delta,
			anchor_point: self.utxo,
			genesis: Full {
				items: vec![GenesisItem {
					transition: GenesisTransition::new_cosigned(
						self.musig_pubkeys().to_vec(),
						Some(exit_sig),
					),
					output_idx: 0,
					other_outputs: vec![],
					fee_amount: self.fee,
				}],
			},
			policy: VtxoPolicy::new_pubkey(self.user_pubkey),
			point: self.vtxo_id().to_point(),
		})
	}

	/// The vtxos the server stores when it registers this board.
	///
	/// Checks the register attestation, then `exit_sig`. Returns the expiry
	/// vtxo on the funding output, then the board vtxo.
	///
	/// The caller must check the cosign attestation and that the funding tx
	/// is on chain.
	pub fn build_server_vtxos(
		&self,
		exit_sig: schnorr::Signature,
		mailbox_id: BlindedMailboxIdentifier,
		register_attestation: &BoardRegisterAttestation,
	) -> Result<Vec<ServerVtxo<Full>>, BoardRegisterError> {
		register_attestation.verify(self.utxo, mailbox_id, self.user_pubkey)?;
		let vtxo = self.build_vtxo(exit_sig)?;
		let combined_pubkey = musig::combine_keys(self.musig_pubkeys()).x_only_public_key().0;

		Ok(vec![
			Vtxo {
				policy: ServerVtxoPolicy::new_expiry(combined_pubkey),
				amount: self.funding_value,
				expiry_height: self.expiry_height,
				server_pubkey: self.server_pubkey,
				exit_delta: self.exit_delta,
				anchor_point: self.utxo,
				genesis: Full { items: vec![] },
				point: self.utxo,
			},
			ServerVtxo::from(vtxo),
		])
	}
}


#[cfg(test)]
mod test {
	use std::str::FromStr;

	use bitcoin::{absolute, transaction, TxIn, Witness};

	use crate::fees::PpmFeeRate;
	use crate::test_util::encoding_roundtrip;

	use super::*;

	#[test]
	fn register_attestation_message_is_stable() {
		let outpoint = OutPoint::from_str(
			"8c4b87af4ce8456bbd682859959ba64b95d5425d761a367f4f20b8ffccb1bde0:1",
		).unwrap();
		let mailbox_id = BlindedMailboxIdentifier::from_pubkey(
			"0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798".parse().unwrap(),
		);

		assert_eq!(
			BoardRegisterAttestation::message(outpoint, mailbox_id).to_string(),
			"581c533dc1bb48e0f8b813fb82c39d7ca3c7d5c8dfd49c79ef0f099b623d66b6",
		);
	}

	#[test]
	fn board_flow_produces_valid_vtxos() {
		let user_key = Keypair::from_str("5255d132d6ec7d4fc2a41c8f0018bb14343489ddd0344025cc60c7aa2b3fda6a").unwrap();
		let server_key = Keypair::from_str("1fb316e653eec61de11c6b794636d230379509389215df1ceb520b65313e5426").unwrap();
		let expiry_height = BlockHeight::new(100_000);
		let fee = Amount::from_btc(0.1).unwrap();

		let session = ServerCosignSession::new(&server_key, BoardPolicy {
			fees: BoardFees { min_fee: Amount::ZERO, base_fee: fee, ppm: PpmFeeRate::ZERO },
			min_amount: Amount::ZERO,
			max_amount: None,
			max_lifetime: BlockDelta::new(2016),
			exit_delta: BlockDelta::new(24),
		});

		let unsigned_funding_tx = Transaction {
			version: transaction::Version::TWO,
			lock_time: absolute::LockTime::ZERO,
			input: vec![],
			output: vec![TxOut {
				value: Amount::from_btc(1.5).unwrap(),
				script_pubkey: funding_script_pubkey(
					user_key.public_key(), server_key.public_key(), session.ephemeral_server_pubkey(), expiry_height,
				),
			}],
		};
		let unchecked = UncheckedBoardParams {
			user_pubkey: user_key.public_key(),
			server_pubkey: server_key.public_key(),
			ephemeral_server_pubkey: session.ephemeral_server_pubkey(),
			expiry_height,
			exit_delta: BlockDelta::new(24),
			vtxo_amount: Amount::from_btc(1.4).unwrap(),
			unsigned_funding_tx: unsigned_funding_tx.clone(),
			funding_vout: 0,
		};

		let user_params = unchecked.clone().check().unwrap();
		assert_eq!(user_params.fee(), fee);
		let (user_pub_nonce, user_partial_sig) = user_params.user_sign(&user_key, &session.pub_nonce()).unwrap();

		let server_params = unchecked.check().unwrap();
		let exit_sig = server_params.server_cosign(
			session, BlockHeight::new(99_000), &user_pub_nonce, &user_partial_sig,
		).unwrap();

		let vtxo = user_params.build_vtxo(exit_sig).unwrap();
		encoding_roundtrip(&vtxo);
		vtxo.validate(&unsigned_funding_tx).unwrap();

		let [exit_tx] = <[_; 1]>::try_from(vtxo.transactions().map(|item| item.tx).collect::<Vec<_>>()).unwrap();
		let funding_txout = unsigned_funding_tx.output.first().unwrap().clone();
		crate::test_util::verify_tx(&[funding_txout], 0, &exit_tx).expect("consensus-valid exit tx");

		let mailbox_id = BlindedMailboxIdentifier::from_pubkey(user_key.public_key());
		let register_attestation = BoardRegisterAttestation::new(server_params.utxo(), mailbox_id, &user_key);
		let server_vtxos = server_params.build_server_vtxos(
			exit_sig, mailbox_id, &register_attestation,
		).unwrap();
		let [expiry_vtxo, board_vtxo] = <[_; 2]>::try_from(server_vtxos).unwrap();
		assert!(matches!(expiry_vtxo.policy(), ServerVtxoPolicy::Expiry(..)));
		assert_eq!(Some(&expiry_vtxo.txout()), unsigned_funding_tx.output.first());
		assert_eq!(board_vtxo.id(), vtxo.id());
	}

	#[test]
	fn check_refuses_a_signed_funding_tx() {
		let user_key = Keypair::from_str("5255d132d6ec7d4fc2a41c8f0018bb14343489ddd0344025cc60c7aa2b3fda6a").unwrap();
		let server_key = Keypair::from_str("1fb316e653eec61de11c6b794636d230379509389215df1ceb520b65313e5426").unwrap();
		let ephemeral_server_key = Keypair::from_str("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb").unwrap();
		let expiry_height = BlockHeight::new(100_000);

		let signed_funding_tx = Transaction {
			version: transaction::Version::TWO,
			lock_time: absolute::LockTime::ZERO,
			input: vec![TxIn {
				witness: Witness::from_slice(&[[1u8; 64]]),
				..TxIn::default()
			}],
			output: vec![TxOut {
				value: Amount::from_sat(100_000_001),
				script_pubkey: funding_script_pubkey(
					user_key.public_key(), server_key.public_key(), ephemeral_server_key.public_key(), expiry_height,
				),
			}],
		};

		let result = UncheckedBoardParams {
			user_pubkey: user_key.public_key(),
			server_pubkey: server_key.public_key(),
			ephemeral_server_pubkey: ephemeral_server_key.public_key(),
			expiry_height,
			exit_delta: BlockDelta::new(24),
			vtxo_amount: Amount::ONE_BTC,
			unsigned_funding_tx: signed_funding_tx,
			funding_vout: 0,
		}.check();
		assert!(matches!(result, Err(BoardParamsError::FundingTx(BoardFundingTxError::Signed))));
	}

	#[test]
	fn check_refuses_a_funding_output_for_another_ephemeral_server_key() {
		let user_key = Keypair::from_str("5255d132d6ec7d4fc2a41c8f0018bb14343489ddd0344025cc60c7aa2b3fda6a").unwrap();
		let server_key = Keypair::from_str("1fb316e653eec61de11c6b794636d230379509389215df1ceb520b65313e5426").unwrap();
		let ephemeral_server_key = Keypair::from_str("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb").unwrap();
		let attacker_key = Keypair::from_str("cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc").unwrap();
		let expiry_height = BlockHeight::new(100_000);

		let unsigned_funding_tx = Transaction {
			version: transaction::Version::TWO,
			lock_time: absolute::LockTime::ZERO,
			input: vec![],
			output: vec![TxOut {
				value: Amount::from_sat(100_000_001),
				script_pubkey: funding_script_pubkey(
					user_key.public_key(), server_key.public_key(), attacker_key.public_key(), expiry_height,
				),
			}],
		};

		let result = UncheckedBoardParams {
			user_pubkey: user_key.public_key(),
			server_pubkey: server_key.public_key(),
			ephemeral_server_pubkey: ephemeral_server_key.public_key(),
			expiry_height,
			exit_delta: BlockDelta::new(24),
			vtxo_amount: Amount::ONE_BTC,
			unsigned_funding_tx,
			funding_vout: 0,
		}.check();
		assert!(matches!(result, Err(BoardParamsError::FundingTx(BoardFundingTxError::ScriptMismatch { .. }))));
	}

	#[test]
	fn check_refuses_a_funding_value_below_the_vtxo_amount() {
		let user_key = Keypair::from_str("5255d132d6ec7d4fc2a41c8f0018bb14343489ddd0344025cc60c7aa2b3fda6a").unwrap();
		let server_key = Keypair::from_str("1fb316e653eec61de11c6b794636d230379509389215df1ceb520b65313e5426").unwrap();
		let ephemeral_server_key = Keypair::from_str("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb").unwrap();
		let expiry_height = BlockHeight::new(100_000);

		let unsigned_funding_tx = Transaction {
			version: transaction::Version::TWO,
			lock_time: absolute::LockTime::ZERO,
			input: vec![],
			output: vec![TxOut {
				value: Amount::from_sat(99_999_999),
				script_pubkey: funding_script_pubkey(
					user_key.public_key(), server_key.public_key(), ephemeral_server_key.public_key(), expiry_height,
				),
			}],
		};

		let result = UncheckedBoardParams {
			user_pubkey: user_key.public_key(),
			server_pubkey: server_key.public_key(),
			ephemeral_server_pubkey: ephemeral_server_key.public_key(),
			expiry_height,
			exit_delta: BlockDelta::new(24),
			vtxo_amount: Amount::ONE_BTC,
			unsigned_funding_tx,
			funding_vout: 0,
		}.check();
		assert!(matches!(result, Err(BoardParamsError::Funding(BoardFundingError::FundingValueBelowVtxoAmount { .. }))));
	}

	#[test]
	fn check_refuses_the_server_key_as_ephemeral_server_key() {
		let user_key = Keypair::from_str("5255d132d6ec7d4fc2a41c8f0018bb14343489ddd0344025cc60c7aa2b3fda6a").unwrap();
		let server_key = Keypair::from_str("1fb316e653eec61de11c6b794636d230379509389215df1ceb520b65313e5426").unwrap();
		let expiry_height = BlockHeight::new(100_000);

		let unsigned_funding_tx = Transaction {
			version: transaction::Version::TWO,
			lock_time: absolute::LockTime::ZERO,
			input: vec![],
			output: vec![TxOut {
				value: Amount::from_sat(100_000_001),
				script_pubkey: funding_script_pubkey(
					user_key.public_key(), server_key.public_key(), server_key.public_key(), expiry_height,
				),
			}],
		};

		let result = UncheckedBoardParams {
			user_pubkey: user_key.public_key(),
			server_pubkey: server_key.public_key(),
			ephemeral_server_pubkey: server_key.public_key(),
			expiry_height,
			exit_delta: BlockDelta::new(24),
			vtxo_amount: Amount::ONE_BTC,
			unsigned_funding_tx,
			funding_vout: 0,
		}.check();
		assert!(matches!(result, Err(BoardParamsError::EphemeralServerKeyIsServerKey)));
	}

	#[test]
	fn check_refuses_the_server_key_as_user_key() {
		let server_key = Keypair::from_str("1fb316e653eec61de11c6b794636d230379509389215df1ceb520b65313e5426").unwrap();
		let ephemeral_server_key = Keypair::from_str("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb").unwrap();
		let expiry_height = BlockHeight::new(100_000);

		let unsigned_funding_tx = Transaction {
			version: transaction::Version::TWO,
			lock_time: absolute::LockTime::ZERO,
			input: vec![],
			output: vec![TxOut {
				value: Amount::from_sat(100_000_001),
				script_pubkey: funding_script_pubkey(
					server_key.public_key(), server_key.public_key(), ephemeral_server_key.public_key(), expiry_height,
				),
			}],
		};

		let result = UncheckedBoardParams {
			user_pubkey: server_key.public_key(),
			server_pubkey: server_key.public_key(),
			ephemeral_server_pubkey: ephemeral_server_key.public_key(),
			expiry_height,
			exit_delta: BlockDelta::new(24),
			vtxo_amount: Amount::ONE_BTC,
			unsigned_funding_tx,
			funding_vout: 0,
		}.check();
		assert!(matches!(result, Err(BoardParamsError::UserKeyIsServerKey)));
	}

	#[test]
	fn server_cosign_refuses_a_session_for_another_key() {
		let user_key = Keypair::from_str("5255d132d6ec7d4fc2a41c8f0018bb14343489ddd0344025cc60c7aa2b3fda6a").unwrap();
		let server_key = Keypair::from_str("1fb316e653eec61de11c6b794636d230379509389215df1ceb520b65313e5426").unwrap();
		let policy = BoardPolicy {
			fees: BoardFees { min_fee: Amount::ZERO, base_fee: Amount::ZERO, ppm: PpmFeeRate::ZERO },
			min_amount: Amount::ZERO,
			max_amount: None,
			max_lifetime: BlockDelta::new(2016),
			exit_delta: BlockDelta::new(24),
		};
		let session = ServerCosignSession::new(&server_key, policy.clone());
		let other_session = ServerCosignSession::new(&server_key, policy);
		let expiry_height = BlockHeight::new(100_000);

		let unsigned_funding_tx = Transaction {
			version: transaction::Version::TWO,
			lock_time: absolute::LockTime::ZERO,
			input: vec![],
			output: vec![TxOut {
				value: Amount::from_sat(100_000_001),
				script_pubkey: funding_script_pubkey(
					user_key.public_key(), server_key.public_key(), session.ephemeral_server_pubkey(), expiry_height,
				),
			}],
		};
		let params = UncheckedBoardParams {
			user_pubkey: user_key.public_key(),
			server_pubkey: server_key.public_key(),
			ephemeral_server_pubkey: session.ephemeral_server_pubkey(),
			expiry_height,
			exit_delta: BlockDelta::new(24),
			vtxo_amount: Amount::ONE_BTC,
			unsigned_funding_tx,
			funding_vout: 0,
		}.check().unwrap();
		let (user_pub_nonce, user_partial_sig) = params.user_sign(&user_key, &session.pub_nonce()).unwrap();

		let result = params.server_cosign(
			other_session, BlockHeight::new(99_000), &user_pub_nonce, &user_partial_sig,
		);
		assert!(matches!(result, Err(BoardCosignError::EphemeralServerKeyMismatch { .. })));
	}

	#[test]
	fn server_cosign_refuses_an_invalid_user_signature() {
		let user_key = Keypair::from_str("5255d132d6ec7d4fc2a41c8f0018bb14343489ddd0344025cc60c7aa2b3fda6a").unwrap();
		let server_key = Keypair::from_str("1fb316e653eec61de11c6b794636d230379509389215df1ceb520b65313e5426").unwrap();
		let session = ServerCosignSession::new(&server_key, BoardPolicy {
			fees: BoardFees { min_fee: Amount::ZERO, base_fee: Amount::ZERO, ppm: PpmFeeRate::ZERO },
			min_amount: Amount::ZERO,
			max_amount: None,
			max_lifetime: BlockDelta::new(2016),
			exit_delta: BlockDelta::new(24),
		});
		let expiry_height = BlockHeight::new(100_000);

		let unsigned_funding_tx = Transaction {
			version: transaction::Version::TWO,
			lock_time: absolute::LockTime::ZERO,
			input: vec![],
			output: vec![TxOut {
				value: Amount::from_sat(100_000_001),
				script_pubkey: funding_script_pubkey(
					user_key.public_key(), server_key.public_key(), session.ephemeral_server_pubkey(), expiry_height,
				),
			}],
		};
		let params = UncheckedBoardParams {
			user_pubkey: user_key.public_key(),
			server_pubkey: server_key.public_key(),
			ephemeral_server_pubkey: session.ephemeral_server_pubkey(),
			expiry_height,
			exit_delta: BlockDelta::new(24),
			vtxo_amount: Amount::ONE_BTC,
			unsigned_funding_tx,
			funding_vout: 0,
		}.check().unwrap();
		let (_, user_partial_sig) = params.user_sign(&user_key, &session.pub_nonce()).unwrap();
		let (other_pub_nonce, _) = params.user_sign(&user_key, &session.pub_nonce()).unwrap();

		let result = params.server_cosign(
			session, BlockHeight::new(99_000), &other_pub_nonce, &user_partial_sig,
		);
		assert!(matches!(result, Err(BoardCosignError::InvalidUserPartialSig)));
	}

	#[test]
	fn server_cosign_refuses_a_board_that_breaks_the_policy() {
		let user_key = Keypair::from_str("5255d132d6ec7d4fc2a41c8f0018bb14343489ddd0344025cc60c7aa2b3fda6a").unwrap();
		let server_key = Keypair::from_str("1fb316e653eec61de11c6b794636d230379509389215df1ceb520b65313e5426").unwrap();
		let session = ServerCosignSession::new(&server_key, BoardPolicy {
			fees: BoardFees { min_fee: Amount::ZERO, base_fee: Amount::from_sat(2), ppm: PpmFeeRate::ZERO },
			min_amount: Amount::ZERO,
			max_amount: None,
			max_lifetime: BlockDelta::new(2016),
			exit_delta: BlockDelta::new(24),
		});
		let expiry_height = BlockHeight::new(100_000);

		let unsigned_funding_tx = Transaction {
			version: transaction::Version::TWO,
			lock_time: absolute::LockTime::ZERO,
			input: vec![],
			output: vec![TxOut {
				value: Amount::from_sat(100_000_001),
				script_pubkey: funding_script_pubkey(
					user_key.public_key(), server_key.public_key(), session.ephemeral_server_pubkey(), expiry_height,
				),
			}],
		};
		let params = UncheckedBoardParams {
			user_pubkey: user_key.public_key(),
			server_pubkey: server_key.public_key(),
			ephemeral_server_pubkey: session.ephemeral_server_pubkey(),
			expiry_height,
			exit_delta: BlockDelta::new(24),
			vtxo_amount: Amount::ONE_BTC,
			unsigned_funding_tx,
			funding_vout: 0,
		}.check().unwrap();
		let (user_pub_nonce, user_partial_sig) = params.user_sign(&user_key, &session.pub_nonce()).unwrap();

		let result = params.server_cosign(
			session, BlockHeight::new(99_000), &user_pub_nonce, &user_partial_sig,
		);
		assert!(matches!(result, Err(BoardCosignError::Policy(BoardPolicyError::InsufficientFee { .. }))));
	}

	#[test]
	fn policy_refuses_boards_outside_its_terms() {
		let user_key = Keypair::from_str("5255d132d6ec7d4fc2a41c8f0018bb14343489ddd0344025cc60c7aa2b3fda6a").unwrap();
		let server_key = Keypair::from_str("1fb316e653eec61de11c6b794636d230379509389215df1ceb520b65313e5426").unwrap();
		let ephemeral_server_key = Keypair::from_str("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb").unwrap();
		let policy = BoardPolicy {
			fees: BoardFees { min_fee: Amount::ZERO, base_fee: Amount::ZERO, ppm: PpmFeeRate::ZERO },
			min_amount: Amount::from_sat(10_000),
			max_amount: Some(Amount::ONE_BTC),
			max_lifetime: BlockDelta::new(2016),
			exit_delta: BlockDelta::new(24),
		};
		let tip = BlockHeight::new(99_000);
		let board = |vtxo_amount: Amount, expiry_height: u32, exit_delta: u16| {
			let expiry_height = BlockHeight::new(expiry_height);
			UncheckedBoardParams {
				user_pubkey: user_key.public_key(),
				server_pubkey: server_key.public_key(),
				ephemeral_server_pubkey: ephemeral_server_key.public_key(),
				expiry_height,
				exit_delta: BlockDelta::new(exit_delta),
				vtxo_amount,
				unsigned_funding_tx: Transaction {
					version: transaction::Version::TWO,
					lock_time: absolute::LockTime::ZERO,
					input: vec![],
					output: vec![TxOut {
						value: vtxo_amount,
						script_pubkey: funding_script_pubkey(
							user_key.public_key(), server_key.public_key(), ephemeral_server_key.public_key(), expiry_height,
						),
					}],
				},
				funding_vout: 0,
			}.check().unwrap()
		};

		policy.check(&board(Amount::from_sat(10_000), 100_000, 24), tip).unwrap();

		let result = policy.check(&board(Amount::from_sat(9_999), 100_000, 24), tip);
		assert!(matches!(result, Err(BoardPolicyError::AmountTooLow { .. })));

		let result = policy.check(&board(Amount::from_sat(100_000_001), 100_000, 24), tip);
		assert!(matches!(result, Err(BoardPolicyError::AmountTooHigh { .. })));

		let result = policy.check(&board(Amount::from_sat(10_000), 100_000, 25), tip);
		assert!(matches!(result, Err(BoardPolicyError::ExitDeltaMismatch { .. })));

		let result = policy.check(&board(Amount::from_sat(10_000), 98_999, 24), tip);
		assert!(matches!(result, Err(BoardPolicyError::Expired { .. })));

		policy.check(&board(Amount::from_sat(10_000), 101_019, 24), tip).unwrap();
		let result = policy.check(&board(Amount::from_sat(10_000), 101_020, 24), tip);
		assert!(matches!(result, Err(BoardPolicyError::LifetimeTooLong { .. })));

		let disabled = BoardPolicy { max_amount: Some(Amount::ZERO), ..policy };
		let result = disabled.check(&board(Amount::from_sat(10_000), 100_000, 24), tip);
		assert!(matches!(result, Err(BoardPolicyError::BoardsDisabled)));
	}

	#[test]
	fn policy_accepts_a_fee_above_the_schedule() {
		let user_key = Keypair::from_str("5255d132d6ec7d4fc2a41c8f0018bb14343489ddd0344025cc60c7aa2b3fda6a").unwrap();
		let server_key = Keypair::from_str("1fb316e653eec61de11c6b794636d230379509389215df1ceb520b65313e5426").unwrap();
		let ephemeral_server_key = Keypair::from_str("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb").unwrap();
		let policy = BoardPolicy {
			fees: BoardFees { min_fee: Amount::ZERO, base_fee: Amount::from_sat(1_000), ppm: PpmFeeRate::ZERO },
			min_amount: Amount::ZERO,
			max_amount: None,
			max_lifetime: BlockDelta::new(2016),
			exit_delta: BlockDelta::new(24),
		};
		let expiry_height = BlockHeight::new(100_000);

		let unsigned_funding_tx = Transaction {
			version: transaction::Version::TWO,
			lock_time: absolute::LockTime::ZERO,
			input: vec![],
			output: vec![TxOut {
				value: Amount::from_sat(100_005_000),
				script_pubkey: funding_script_pubkey(
					user_key.public_key(), server_key.public_key(), ephemeral_server_key.public_key(), expiry_height,
				),
			}],
		};
		let params = UncheckedBoardParams {
			user_pubkey: user_key.public_key(),
			server_pubkey: server_key.public_key(),
			ephemeral_server_pubkey: ephemeral_server_key.public_key(),
			expiry_height,
			exit_delta: BlockDelta::new(24),
			vtxo_amount: Amount::ONE_BTC,
			unsigned_funding_tx,
			funding_vout: 0,
		}.check().unwrap();

		policy.check(&params, BlockHeight::new(99_000)).unwrap();
	}

	#[test]
	fn check_client_safety_refuses_a_board_that_expires_within_the_minimum_lifetime() {
		let user_key = Keypair::from_str("5255d132d6ec7d4fc2a41c8f0018bb14343489ddd0344025cc60c7aa2b3fda6a").unwrap();
		let server_key = Keypair::from_str("1fb316e653eec61de11c6b794636d230379509389215df1ceb520b65313e5426").unwrap();
		let ephemeral_server_key = Keypair::from_str("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb").unwrap();
		let expiry_height = BlockHeight::new(100_000);

		let unsigned_funding_tx = Transaction {
			version: transaction::Version::TWO,
			lock_time: absolute::LockTime::ZERO,
			input: vec![],
			output: vec![TxOut {
				value: Amount::from_sat(100_000_001),
				script_pubkey: funding_script_pubkey(
					user_key.public_key(), server_key.public_key(), ephemeral_server_key.public_key(), expiry_height,
				),
			}],
		};
		let params = UncheckedBoardParams {
			user_pubkey: user_key.public_key(),
			server_pubkey: server_key.public_key(),
			ephemeral_server_pubkey: ephemeral_server_key.public_key(),
			expiry_height,
			exit_delta: BlockDelta::new(24),
			vtxo_amount: Amount::ONE_BTC,
			unsigned_funding_tx,
			funding_vout: 0,
		}.check().unwrap();

		params.check_client_safety(BlockHeight::new(99_855), BlockDelta::new(144)).unwrap();
		assert!(params.check_client_safety(BlockHeight::new(99_856), BlockDelta::new(144)).is_err());
		assert!(params.check_client_safety(BlockHeight::new(100_001), BlockDelta::new(144)).is_err());
	}

	#[test]
	fn build_vtxo_refuses_a_signature_for_another_board() {
		let user_key = Keypair::from_str("5255d132d6ec7d4fc2a41c8f0018bb14343489ddd0344025cc60c7aa2b3fda6a").unwrap();
		let server_key = Keypair::from_str("1fb316e653eec61de11c6b794636d230379509389215df1ceb520b65313e5426").unwrap();
		let session = ServerCosignSession::new(&server_key, BoardPolicy {
			fees: BoardFees { min_fee: Amount::ZERO, base_fee: Amount::ZERO, ppm: PpmFeeRate::ZERO },
			min_amount: Amount::ZERO,
			max_amount: None,
			max_lifetime: BlockDelta::new(2016),
			exit_delta: BlockDelta::new(24),
		});
		let expiry_height = BlockHeight::new(100_000);

		let unsigned_funding_tx = Transaction {
			version: transaction::Version::TWO,
			lock_time: absolute::LockTime::ZERO,
			input: vec![],
			output: vec![TxOut {
				value: Amount::from_sat(100_000_001),
				script_pubkey: funding_script_pubkey(
					user_key.public_key(), server_key.public_key(), session.ephemeral_server_pubkey(), expiry_height,
				),
			}],
		};
		let signed = UncheckedBoardParams {
			user_pubkey: user_key.public_key(),
			server_pubkey: server_key.public_key(),
			ephemeral_server_pubkey: session.ephemeral_server_pubkey(),
			expiry_height,
			exit_delta: BlockDelta::new(24),
			vtxo_amount: Amount::ONE_BTC,
			unsigned_funding_tx: unsigned_funding_tx.clone(),
			funding_vout: 0,
		};
		let other_exit_delta = UncheckedBoardParams {
			exit_delta: BlockDelta::new(25),
			..signed.clone()
		}.check().unwrap();
		let signed = signed.check().unwrap();
		let (user_pub_nonce, user_partial_sig) = signed.user_sign(&user_key, &session.pub_nonce()).unwrap();
		let exit_sig = signed.server_cosign(
			session, BlockHeight::new(99_000), &user_pub_nonce, &user_partial_sig,
		).unwrap();

		assert!(other_exit_delta.build_vtxo(exit_sig).is_err());
	}

	#[test]
	fn build_server_vtxos_refuses_a_register_attestation_for_another_mailbox() {
		let user_key = Keypair::from_str("5255d132d6ec7d4fc2a41c8f0018bb14343489ddd0344025cc60c7aa2b3fda6a").unwrap();
		let server_key = Keypair::from_str("1fb316e653eec61de11c6b794636d230379509389215df1ceb520b65313e5426").unwrap();
		let session = ServerCosignSession::new(&server_key, BoardPolicy {
			fees: BoardFees { min_fee: Amount::ZERO, base_fee: Amount::ZERO, ppm: PpmFeeRate::ZERO },
			min_amount: Amount::ZERO,
			max_amount: None,
			max_lifetime: BlockDelta::new(2016),
			exit_delta: BlockDelta::new(24),
		});
		let expiry_height = BlockHeight::new(100_000);

		let unsigned_funding_tx = Transaction {
			version: transaction::Version::TWO,
			lock_time: absolute::LockTime::ZERO,
			input: vec![],
			output: vec![TxOut {
				value: Amount::from_sat(100_000_001),
				script_pubkey: funding_script_pubkey(
					user_key.public_key(), server_key.public_key(), session.ephemeral_server_pubkey(), expiry_height,
				),
			}],
		};
		let params = UncheckedBoardParams {
			user_pubkey: user_key.public_key(),
			server_pubkey: server_key.public_key(),
			ephemeral_server_pubkey: session.ephemeral_server_pubkey(),
			expiry_height,
			exit_delta: BlockDelta::new(24),
			vtxo_amount: Amount::ONE_BTC,
			unsigned_funding_tx,
			funding_vout: 0,
		}.check().unwrap();
		let (user_pub_nonce, user_partial_sig) = params.user_sign(&user_key, &session.pub_nonce()).unwrap();
		let exit_sig = params.server_cosign(
			session, BlockHeight::new(99_000), &user_pub_nonce, &user_partial_sig,
		).unwrap();

		let user_mailbox_id = BlindedMailboxIdentifier::from_pubkey(user_key.public_key());
		let other_mailbox_id = BlindedMailboxIdentifier::from_pubkey(server_key.public_key());
		let register_attestation = BoardRegisterAttestation::new(params.utxo(), user_mailbox_id, &user_key);

		let result = params.build_server_vtxos(
			exit_sig, other_mailbox_id, &register_attestation,
		);
		assert!(matches!(result, Err(BoardRegisterError::RegisterAttestation(..))));
	}
}
