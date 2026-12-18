//! Fuzz the *context binding* of the attestation `compute_message` functions
//! (`lib/src/attestations.rs`).
//!
//! `compute_message` folds variable-length structured context (amounts,
//! policies, pubkeys, VTXO ids) into one hash. If two distinct contexts
//! serialize to the same preimage, one signature authorizes both — a forgery
//! needing no broken crypto. A Schnorr sig over `msg(A)` verifies under
//! `msg(B)` iff `msg(A) == msg(B)`, so for a fixed signed context A and a
//! fuzzer-built context B, `verify(B)` succeeding must equal A and B having
//! equal committed fields. Oracle: `verify_ok == committed_equal`; a divergence
//! is a message collision or a non-deterministic message.
//!
//! `VtxoStatusAttestation` is excluded: its message is `prefix || vtxo_id` with
//! no variable-length content, and the id doubles as the verify key.

use std::sync::LazyLock;

use honggfuzz::fuzz;

use ark::attestations::{
	ArkoorCosignAttestation, Challenge, DelegatedRoundParticipationAttestation,
	LightningReceiveAttestation, OffboardRequestAttestation, RoundAttemptAttestation,
};
use ark::arkoor::ArkoorDestination;
use ark::encode::ProtocolEncoding;
use ark::lightning::PaymentHash;
use ark::musig;
use ark::offboard::OffboardRequest;
use ark::test_util::VTXO_VECTORS;
use ark::{SignedVtxoRequest, Vtxo, VtxoId, VtxoPolicy, VtxoRequest};
use bitcoin::hashes::{sha256, Hash};
use bitcoin::key::Keypair;
use bitcoin::secp256k1::PublicKey;
use bitcoin::{Amount, FeeRate, ScriptBuf};

/// Number of items the fuzzer may put in a variable-length context vector. Kept
/// small so short-vs-long collisions are reachable and the time per iteration
/// stays low.
const MAX_ITEMS: usize = 4;
/// Fixed pubkey pool the fuzzer draws policy / cosign keys from.
const POOL: usize = 4;

/// The attestations over context A of each selector, and the public nonce of
/// the signed requests, from `examples/gen_sig_baselines.rs`. The signing
/// constructors and `musig::nonce_pair` use random values, and each signature
/// takes another path through the verify code, so with a signature made at run
/// time the coverage of an input changes from run to run.
const NONCE_HEX: &str =
	"03869ef2a49273182b82f703dd66a2012774d4f152d90dffda583599b66eceb59e02c27e9cb1667de25221c961d5966fbe91be92fcf736e2d1d91a772000e5b32a6f";
const ROUND_ATTEMPT_HEX: &str =
	"05e9f208b55801ea122eec496c6aaed4f59d83886db3588054920a08c43b84fc3c8bfd1eeb948a8577a30f05516f3bdf8f92783bf5b0c5e38ff8bf7f46483abe";
const DELEGATED_HEX: &str =
	"13ecd1468e02ddc5d73c9c39a3378737da9e8baa8a2a9e172ee3f16aafd056e41232f297366408e5572e6eb91154cf86b5c28b8d7a58caf60e21c01127436f41";
const LN_RECEIVE_HEX: &str =
	"0aac28f99661a330f96767a41a14e9191480e23349879c8e73402ce83af9e27e2a7a639df5f262cdf0871f515cdf5ba72f49c3b9fa32447d37c5cf5b54e9b2ea";
const OFFBOARD_HEX: &str =
	"798b336250b20357d523b048c7f36262749a22fa0393e68fe94d1fd295c12a36be000df4e045060f3dfbf10795309a56057436246ad86f02f0466b2ff0d4d3ff";
const ARKOOR_COSIGN_HEX: &str =
	"71c2df513782ea80ae0dbcfe19cdd591e5ab1e9383f6feb979314b5aed91223d292f94b676c987e0b3570d437a4fe2eba11e151c0a73d08416192e75b658dcf9";

struct Fixture {
	vtxo: Vtxo,
	pool: Vec<PublicKey>,
	/// A fixed, valid public nonce; `SignedVtxoRequest.nonces` is not committed
	/// by `compute_message`, so it stays constant and never affects the oracle.
	nonce: musig::PublicNonce,
	round_attempt: RoundAttemptAttestation,
	delegated: DelegatedRoundParticipationAttestation,
	ln_receive: LightningReceiveAttestation,
	offboard: OffboardRequestAttestation,
	arkoor_cosign: ArkoorCosignAttestation,
}

static FIXTURE: LazyLock<Fixture> = LazyLock::new(|| {
	let vtxo: Vtxo = VTXO_VECTORS.arkoor3_vtxo.clone();
	let secp = bitcoin::secp256k1::Secp256k1::new();
	let pool = (0..POOL as u8)
		.map(|i| Keypair::from_seckey_slice(&secp, &[i.wrapping_mul(9) | 1; 32])
			.expect("valid sk").public_key())
		.collect();
	Fixture {
		vtxo,
		pool,
		nonce: decode(NONCE_HEX),
		round_attempt: decode(ROUND_ATTEMPT_HEX),
		delegated: decode(DELEGATED_HEX),
		ln_receive: decode(LN_RECEIVE_HEX),
		offboard: decode(OFFBOARD_HEX),
		arkoor_cosign: decode(ARKOOR_COSIGN_HEX),
	}
});

fn main() {
	LazyLock::force(&FIXTURE);
	loop {
		fuzz!(|data| {
			bark_fuzz::harness::guard("attestation_context_bind", data, do_test);
		});
	}
}

/// A little cursor that yields deterministic values from the fuzz bytes.
struct Cursor<'a> {
	data: &'a [u8],
	pos: usize,
}

impl<'a> Cursor<'a> {
	fn u8(&mut self) -> u8 {
		let b = self.data.get(self.pos).copied().unwrap_or(0);
		self.pos += 1;
		b
	}
	fn amount(&mut self) -> Amount {
		Amount::from_sat(1_000 + u16::from_le_bytes([self.u8(), self.u8()]) as u64)
	}
	fn pubkey(&mut self, f: &Fixture) -> PublicKey {
		f.pool[self.u8() as usize % POOL]
	}
	fn count(&mut self) -> usize {
		self.u8() as usize % (MAX_ITEMS + 1)
	}
}

fn do_test(data: &[u8]) {
	if data.len() < 2 {
		return;
	}
	let f = &*FIXTURE;
	let selector = data[0] % 5;
	let mut c = Cursor { data: &data[1..], pos: 0 };

	match selector {
		0 => round_attempt(f, &mut c),
		1 => delegated(f, &mut c),
		2 => ln_receive(f, &mut c),
		3 => offboard(f, &mut c),
		4 => arkoor_cosign(f, &mut c),
		_ => bark_fuzz::oracle_unreachable!(),
	}
}

/// The shared oracle: a signature over context A verifies under context B iff
/// the committed projections of A and B are equal.
fn check(verify_ok: bool, committed_equal: bool, what: &str) {
	bark_fuzz::oracle_assert_eq!(verify_ok, committed_equal,
		"{}: verify/committed-equality diverged (message collision or non-determinism)", what);
}

fn round_attempt(f: &Fixture, c: &mut Cursor) {
	// Committed: challenge + per-req (amount, policy, cosign_pubkey).
	let (challenge_a, reqs_a) = round_attempt_a(f);

	let challenge_b = Challenge::new([c.u8(); 32]);
	let n = c.count();
	let reqs_b: Vec<SignedVtxoRequest> = (0..n)
		.map(|_| signed_req(f, c.amount(), c.pubkey(f), c.pubkey(f)))
		.collect();

	let verify_ok = f.round_attempt.verify(challenge_b, &f.vtxo, &reqs_b).is_ok();
	let committed_equal = challenge_a == challenge_b && reqs_a == reqs_b;
	check(verify_ok, committed_equal, "round_attempt");
}

fn delegated(f: &Fixture, c: &mut Cursor) {
	// Committed: per-req (amount, policy).
	let reqs_a = delegated_a(f);
	let n = c.count();
	let reqs_b: Vec<VtxoRequest> = (0..n).map(|_| vtxo_req(c.amount(), c.pubkey(f))).collect();

	let verify_ok = f.delegated.verify(&f.vtxo, &reqs_b).is_ok();
	check(verify_ok, reqs_a == reqs_b, "delegated");
}

fn ln_receive(f: &Fixture, c: &mut Cursor) {
	// Committed: payment_hash.
	let hash_a = ln_receive_a();
	let hash_b: PaymentHash = sha256::Hash::from_byte_array([c.u8(); 32]).into();

	let verify_ok = f.ln_receive.verify(hash_b, &f.vtxo).is_ok();
	check(verify_ok, hash_a == hash_b, "ln_receive");
}

fn offboard(f: &Fixture, c: &mut Cursor) {
	// Committed: req.to_txout() + the ordered input id list.
	let (req_a, inputs_a) = offboard_a(f);

	let amount_b = c.amount();
	// A script byte of 0 gives an empty script, so context B can equal A.
	let script_b = match c.u8() {
		0 => vec![],
		b => vec![b],
	};
	let req_b = offboard_req(amount_b, script_b);
	let n = c.count();
	let inputs_b: Vec<VtxoId> = (0..n).map(|_| f.vtxo.id()).collect();

	let verify_ok = f.offboard.verify(&req_b, &inputs_b, &f.vtxo).is_ok();
	let committed_equal = req_a.to_txout() == req_b.to_txout() && inputs_a == inputs_b;
	check(verify_ok, committed_equal, "offboard");
}

fn arkoor_cosign(f: &Fixture, c: &mut Cursor) {
	// Committed: per-output (amount, policy).
	let outs_a = arkoor_cosign_a(f);
	let n = c.count();
	let outs_b: Vec<ArkoorDestination> = (0..n).map(|_| arkoor_dest(c.amount(), c.pubkey(f))).collect();

	let refs_b: Vec<&ArkoorDestination> = outs_b.iter().collect();

	let cosign_pubkey = f.vtxo.user_pubkey().expect("pubkey vtxo");
	let verify_ok = f.arkoor_cosign.verify(&f.vtxo, cosign_pubkey, &refs_b).is_ok();
	check(verify_ok, outs_a == outs_b, "arkoor_cosign");
}

/// Context A of each selector: the context that its embedded attestation signs.
/// The selectors and `positive_case_verifies` share these, so that the test
/// fails when a context A no longer matches its embedded attestation.
fn round_attempt_a(f: &Fixture) -> (Challenge, Vec<SignedVtxoRequest>) {
	let reqs = vec![signed_req(f, Amount::from_sat(10_000), f.pool[0], f.pool[0])];
	(Challenge::new([0x22; 32]), reqs)
}

fn delegated_a(f: &Fixture) -> Vec<VtxoRequest> {
	vec![vtxo_req(Amount::from_sat(10_000), f.pool[0])]
}

fn ln_receive_a() -> PaymentHash {
	sha256::Hash::from_byte_array([0x11; 32]).into()
}

fn offboard_a(f: &Fixture) -> (OffboardRequest, Vec<VtxoId>) {
	(offboard_req(Amount::from_sat(5_000), vec![]), vec![f.vtxo.id()])
}

fn arkoor_cosign_a(f: &Fixture) -> Vec<ArkoorDestination> {
	vec![arkoor_dest(Amount::from_sat(10_000), f.pool[0])]
}

fn vtxo_req(amount: Amount, pk: PublicKey) -> VtxoRequest {
	VtxoRequest { amount, policy: VtxoPolicy::new_pubkey(pk) }
}

fn signed_req(f: &Fixture, amount: Amount, policy_pk: PublicKey, cosign_pk: PublicKey) -> SignedVtxoRequest {
	SignedVtxoRequest {
		vtxo: vtxo_req(amount, policy_pk),
		cosign_pubkey: cosign_pk,
		nonces: vec![f.nonce],
	}
}

fn arkoor_dest(amount: Amount, pk: PublicKey) -> ArkoorDestination {
	ArkoorDestination { total_amount: amount, policy: VtxoPolicy::new_pubkey(pk) }
}

fn offboard_req(net_amount: Amount, script: Vec<u8>) -> OffboardRequest {
	OffboardRequest {
		script_pubkey: ScriptBuf::from_bytes(script),
		net_amount,
		deduct_fees_from_gross_amount: false,
		fee_rate: FeeRate::from_sat_per_kwu(1_000),
	}
}

/// Decode a compile-time hex constant. Panics on malformed input, which can
/// only happen if an embedded constant above is edited by hand incorrectly.
fn decode<T: ProtocolEncoding>(hex: &str) -> T {
	assert!(hex.len() % 2 == 0, "hex constant must have even length");
	let bytes: Vec<u8> = (0..hex.len())
		.step_by(2)
		.map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("valid hex constant"))
		.collect();
	T::deserialize(&bytes).expect("embedded constant must decode")
}

#[cfg(test)]
mod tests {
	use super::*;

	/// Drive every selector across many inputs. The context-binding oracle
	/// (`verify_ok == committed_equal`) must hold for all of them; a message
	/// collision or non-determinism would panic here.
	#[test]
	fn context_binding_holds() {
		LazyLock::force(&FIXTURE);
		for sel in 0u8..5 {
			for seed in 0u8..64 {
				let mut input = vec![sel];
				// A spread of bytes drives counts, amounts, key indices, hashes.
				for k in 0..24u8 {
					input.push(seed.wrapping_add(k).wrapping_mul(7));
				}
				do_test(&input);
			}
		}
	}

	/// The oracle would be vacuously satisfied if `verify` never succeeded, so
	/// confirm the positive branch (B == A ⇒ verify Ok) fires for each embedded
	/// attestation. This also fails when an embedded attestation no longer
	/// matches context A, which is the signal to run gen_sig_baselines again.
	#[test]
	fn positive_case_verifies() {
		let f = &*FIXTURE;
		let (ch, reqs) = round_attempt_a(f);
		assert!(f.round_attempt.verify(ch, &f.vtxo, &reqs).is_ok(), "identical round-attempt context must verify");

		let reqs = delegated_a(f);
		assert!(f.delegated.verify(&f.vtxo, &reqs).is_ok(), "identical delegated context must verify");

		assert!(f.ln_receive.verify(ln_receive_a(), &f.vtxo).is_ok(), "identical ln-receive context must verify");

		let (req, inputs) = offboard_a(f);
		assert!(f.offboard.verify(&req, &inputs, &f.vtxo).is_ok(), "identical offboard context must verify");

		let outs = arkoor_cosign_a(f);
		let refs: Vec<&ArkoorDestination> = outs.iter().collect();
		let cosign_pubkey = f.vtxo.user_pubkey().expect("pubkey vtxo");
		assert!(f.arkoor_cosign.verify(&f.vtxo, cosign_pubkey, &refs).is_ok(), "identical arkoor-cosign context must verify");
	}
}
