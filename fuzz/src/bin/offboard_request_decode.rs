//! Fuzz `OffboardRequest::validate` — the offboard request a client submits
//! (anonymously reachable; built from the wire in server-rpc, then validated).
//! `validate` constructs the destination output and checks `is_standard`, so we
//! feed adversarial script_pubkey / amount combinations and assert neither
//! `validate()` nor the `to_txout()` it calls ever panics. Neither reads the fee
//! rate or the fee-deduction flag, so the target sets them to constants. See
//! lib/src/offboard.rs.

use honggfuzz::fuzz;

use ark::offboard::OffboardRequest;
use bitcoin::{Amount, FeeRate, ScriptBuf};

fn main() {
	loop {
		fuzz!(|data| {
			bark_fuzz::harness::guard("offboard_request_decode", data, do_test);
		});
	}
}

fn do_test(data: &[u8]) {
	// Layout: [8B net_amount sat LE][rest = script_pubkey].
	if data.len() < 8 {
		return;
	}
	let net_amount = Amount::from_sat(u64::from_le_bytes(data[0..8].try_into().unwrap()));
	let script_pubkey = ScriptBuf::from_bytes(data[8..].to_vec());

	let req = OffboardRequest {
		script_pubkey,
		net_amount,
		deduct_fees_from_gross_amount: false,
		fee_rate: FeeRate::ZERO,
	};

	// Neither validate() nor the to_txout()/is_standard() it relies on may panic
	// on attacker-controlled fields. A returned Err is a normal rejection.
	let _ = req.validate();
	let _ = req.to_txout();
}
