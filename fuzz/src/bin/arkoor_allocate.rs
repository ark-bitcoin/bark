//! Fuzz `ArkoorPackageBuilder::new(inputs, outputs)` and the
//! `allocate_outputs_to_inputs` splitting loop (`lib/src/arkoor/package.rs`).
//! Captaind builds an arkoor package from client-supplied output amounts on
//! every cosign request; a panic in the splitting loop or an `Ok` that pays an
//! output a wrong amount breaks round integrity.
//!
//! The client controls the output amounts unbounded: `server-rpc` builds each
//! `ArkoorDestination` straight from the wire u64 (`convert.rs`, no cap). The
//! allocator sums them with `checked_sum` (`package.rs`) and returns
//! `ArkoorConstructionError::Overflow` on overflow. Two amount modes:
//! * **bounded** — amounts reduced to the total input, so the balanced `Ok`
//!   path (and the oracle) is reachable.
//! * **unbounded** — raw u64 amounts, so the overflow path is reachable.
//!
//! Inputs are drawn from a pool of pubkey-policy fixture VTXOs (all valid arkoor
//! inputs). Their amounts are not all equal, so the cross-input splitting
//! branches see uneven input sizes. Each output has its own policy.
//!
//! Oracle: on `Ok`, the built outputs with the policy of a requested output add
//! up to the amount of that output. The allocator already rejects a package
//! whose totals differ, so a check of the totals alone cannot fail.

use std::sync::LazyLock;

use honggfuzz::fuzz;

use ark::VtxoPolicy;
use ark::arkoor::ArkoorDestination;
use ark::arkoor::package::ArkoorPackageBuilder;
use ark::test_util::VTXO_VECTORS;
use ark::vtxo::{Full, Vtxo};
use bitcoin::Amount;
use bitcoin::secp256k1::{Secp256k1, SecretKey};

const MAX_OUTPUTS: usize = 8;
const MAX_INPUTS: usize = 4;

struct Fixture {
	/// Pubkey-policy VTXOs (all valid arkoor inputs).
	pool: Vec<Vtxo<Full>>,
	/// One policy per output, all different.
	policies: Vec<VtxoPolicy>,
}

static FIXTURE: LazyLock<Fixture> = LazyLock::new(|| {
	// board = 10_000, arkoor2 = 8_000, arkoor3 = 10_000 sat — all Pubkey policy.
	let pool = vec![
		VTXO_VECTORS.board_vtxo.clone(),
		VTXO_VECTORS.arkoor2_vtxo.clone(),
		VTXO_VECTORS.arkoor3_vtxo.clone(),
	];
	for v in &pool {
		assert!(v.amount().to_sat() > 0, "fixture input must have a non-zero amount");
	}

	let secp = Secp256k1::new();
	let policies: Vec<VtxoPolicy> = (0..MAX_OUTPUTS)
		.map(|i| {
			let key = SecretKey::from_slice(&[i as u8 + 1; 32]).expect("valid fixed key");
			VtxoPolicy::new_pubkey(key.public_key(&secp))
		})
		.collect();
	// ArkoorBuilder::new rejects an output whose key is the server key.
	for v in &pool {
		for p in &policies {
			assert_ne!(p.user_pubkey(), Some(v.server_pubkey()), "output key is the server key");
		}
	}

	Fixture { pool, policies }
});

fn main() {
	LazyLock::force(&FIXTURE);
	loop {
		fuzz!(|data| {
			bark_fuzz::harness::guard("arkoor_allocate", data, do_test);
		});
	}
}

fn do_test(data: &[u8]) {
	if data.len() < 3 {
		return;
	}
	let f = &*FIXTURE;

	// data[0]: flags — bit0 selects unbounded amounts; bits1.. seed input choice.
	// data[1]: input count. data[2]: output count. data[3..]: little-endian u64
	// output amounts.
	let flags = data[0];
	let unbounded = flags & 1 == 1;
	let seed = (flags >> 1) as usize;
	let n_inputs = (data[1] as usize % MAX_INPUTS) + 1;
	let n_outputs = (data[2] as usize % MAX_OUTPUTS) + 1;

	// Pick inputs from the pool starting at `seed` so amounts vary between runs.
	let inputs: Vec<Vtxo<Full>> = (0..n_inputs)
		.map(|i| f.pool[(seed + i) % f.pool.len()].clone())
		.collect();
	let total_input_sat: u128 = inputs.iter().map(|v| v.amount().to_sat() as u128).sum();

	let mut rest = &data[3..];
	let mut outputs = Vec::with_capacity(n_outputs);
	for i in 0..n_outputs {
		if rest.len() < 8 {
			break;
		}
		let raw = u64::from_le_bytes(rest[..8].try_into().unwrap());
		rest = &rest[8..];
		// Bounded mode reduces to the total input so the balanced `Ok` path is
		// reachable; unbounded mode passes raw amounts so the summing-overflow
		// path is reachable.
		let sat = if unbounded {
			raw
		} else {
			(raw as u128 % (total_input_sat + 1)) as u64
		};
		outputs.push(ArkoorDestination {
			total_amount: Amount::from_sat(sat),
			policy: f.policies[i].clone(),
		});
	}
	if outputs.is_empty() {
		return;
	}

	let Ok(package) = ArkoorPackageBuilder::new(inputs, outputs.clone()) else {
		return;
	};

	// A split piece keeps the policy of its output. Sum in u128 so that the
	// oracle cannot overflow.
	for (i, requested) in outputs.iter().enumerate() {
		let built: u128 = package.builders.iter()
			.flat_map(|b| b.all_outputs())
			.filter(|o| o.policy == requested.policy)
			.map(|o| o.total_amount.to_sat() as u128)
			.sum();
		bark_fuzz::oracle_assert_eq!(
			built, requested.total_amount.to_sat() as u128,
			"new returned Ok but output {i} does not get its requested amount",
		);
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	/// Drive both amount modes across input/output shapes with amounts small
	/// enough never to overflow the allocator's sum. do_test checks the oracle
	/// on every `Ok`, so this fails if a build panics on a well-formed input or
	/// returns an `Ok` that pays an output a wrong amount.
	#[test]
	fn output_oracle_holds() {
		for flags in [0u8, 1, 2, 3, 5, 7] {
			for n_outputs in 1u8..=MAX_OUTPUTS as u8 {
				let mut input = vec![flags, MAX_INPUTS as u8, n_outputs];
				for k in 0..n_outputs {
					input.extend_from_slice(&((k as u64) * 1_000 + 500).to_le_bytes());
				}
				do_test(&input);
			}
		}
	}

	/// A balanced package over 3 inputs (28_000 sat): the second and the third
	/// output each span two inputs, and the 100 sat dust output makes the first
	/// builder split the second output for dust isolation.
	#[test]
	fn output_oracle_holds_on_balanced_package() {
		let mut input = vec![0u8, 2, 2];
		for sat in [100u64, 12_900, 15_000] {
			input.extend_from_slice(&sat.to_le_bytes());
		}
		do_test(&input);
	}
}
