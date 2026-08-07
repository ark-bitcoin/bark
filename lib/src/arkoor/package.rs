
use std::convert::Infallible;

use bitcoin::{Transaction, Txid};
use bitcoin::amount::CheckedSum;
use bitcoin::secp256k1::Keypair;

use crate::{Vtxo, VtxoId, VtxoPolicy, ServerVtxo, Amount};
use crate::arkoor::ArkoorDestination;
use crate::arkoor::{
	ArkoorBuilder, ArkoorConstructionError, state, ArkoorCosignResponse,
	ArkoorSigningError, ArkoorCosignRequest, InputSpend,
};
use crate::lightning::Preimage;
use crate::vtxo::Full;


/// A builder struct for creating arkoor packages
///
/// A package consists out of one or more inputs and matching outputs.
/// When packages are created, the outputs can be possibly split up
/// between the inputs.
///
/// The builder always keeps input and output order.
pub struct ArkoorPackageBuilder<S: state::BuilderState> {
	pub builders: Vec<ArkoorBuilder<S>>,
}

#[derive(Debug, Clone)]
pub struct ArkoorPackageCosignRequest<V> {
	pub requests: Vec<ArkoorCosignRequest<V>>
}

impl<V> ArkoorPackageCosignRequest<V> {
	pub fn convert_vtxo<F, O>(self, mut f: F) -> ArkoorPackageCosignRequest<O>
		where F: FnMut(V) -> O
	{
		ArkoorPackageCosignRequest {
			requests: self.requests.into_iter().map(|r| {
				ArkoorCosignRequest {
					user_pub_nonces: r.user_pub_nonces,
					input: f(r.input),
					input_spend: r.input_spend,
					outputs: r.outputs,
					isolated_outputs: r.isolated_outputs,
					attestation: r.attestation,
				}
			}).collect::<Vec<_>>(),
		}
	}

	pub fn inputs(&self) -> impl Iterator<Item=&V> {
		self.requests.iter()
			.map(|r| Some(&r.input))
			.flatten()
	}

	/// Set the input spend path on all parts.
	///
	/// The wire format doesn't carry the input spend path, it is implied
	/// by the RPC endpoint the request was received on. The handlers of
	/// the htlc endpoints use this to set it authoritatively.
	pub fn with_input_spend(mut self, input_spend: InputSpend) -> Self {
		for r in &mut self.requests {
			r.input_spend = input_spend;
		}
		self
	}

	pub fn all_outputs(
		&self,
	) -> impl Iterator<Item = &ArkoorDestination> + Clone {
		self.requests.iter()
			.map(|r| r.all_outputs())
			.flatten()
	}
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, thiserror::Error)]
#[error("VTXO id mismatch. Expected {expected}, got {got}")]
pub struct InputMismatchError {
	expected: VtxoId,
	got: VtxoId,
}

impl ArkoorPackageCosignRequest<VtxoId> {
	pub fn set_vtxos(
		self,
		vtxos: impl IntoIterator<Item = Vtxo<Full>>,
	) -> Result<ArkoorPackageCosignRequest<Vtxo<Full>>, InputMismatchError> {
		let package = ArkoorPackageCosignRequest {
			requests: self.requests.into_iter().zip(vtxos).map(|(r, vtxo)| {
				if r.input != vtxo.id() {
					return Err(InputMismatchError {
						expected: r.input,
						got: vtxo.id(),
					})
				}

				Ok(ArkoorCosignRequest {
					input: vtxo,
					input_spend: r.input_spend,
					user_pub_nonces: r.user_pub_nonces,
					outputs: r.outputs,
					isolated_outputs: r.isolated_outputs,
					attestation: r.attestation,
				})
			}).collect::<Result<Vec<_>, _>>()?,
		};

		Ok(package)
	}
}

#[derive(Debug, Clone)]
pub struct ArkoorPackageCosignResponse {
	pub responses: Vec<ArkoorCosignResponse>
}

impl ArkoorPackageBuilder<state::Initial> {
	/// Allocate outputs to inputs with splitting support
	///
	/// Distributes outputs across inputs in order, splitting outputs when needed
	/// to match input amounts exactly. Dust fragments are allowed.
	fn allocate_outputs_to_inputs(
		inputs: impl IntoIterator<Item = Vtxo<Full>>,
		outputs: Vec<ArkoorDestination>,
	) -> Result<Vec<(Vtxo<Full>, Vec<ArkoorDestination>)>, ArkoorConstructionError> {
		// Output amounts are client-supplied and uncapped, so perform checked sum to avoid overflow.
		let total_output = outputs.iter().map(|r| r.total_amount)
			.checked_sum()
			.ok_or(ArkoorConstructionError::Overflow)?;
		if outputs.is_empty() || total_output == Amount::ZERO {
			return Err(ArkoorConstructionError::NoOutputs);
		}

		let mut allocations: Vec<(Vtxo<Full>, Vec<ArkoorDestination>)> = Vec::new();

		let mut output_iter = outputs.into_iter();
		let mut current_output = output_iter.next();
		let mut current_output_remaining = current_output.as_ref()
			.map(|o| o.total_amount).unwrap_or_default();

		let mut total_input = Amount::ZERO;
		'inputs:
		for input in inputs {
			total_input = total_input.checked_add(input.amount())
				.ok_or(ArkoorConstructionError::Overflow)?;

			let mut input_remaining = input.amount();
			let mut input_allocation: Vec<ArkoorDestination> = Vec::new();

			'outputs:
			while let Some(ref output) = current_output {
				let _: Infallible = if input_remaining == current_output_remaining {
					// perfect match: finish allocation and advance output
					input_allocation.push(ArkoorDestination {
						total_amount: current_output_remaining,
						policy: output.policy.clone(),
					});

					current_output = output_iter.next();
					current_output_remaining = current_output.as_ref()
						.map(|o| o.total_amount).unwrap_or_default();
					allocations.push((input, input_allocation));
					continue 'inputs;
				} else if input_remaining > current_output_remaining {
					// input exceeds output: consume output, continue
					input_allocation.push(ArkoorDestination {
						total_amount: current_output_remaining,
						policy: output.policy.clone(),
					});

					input_remaining -= current_output_remaining;

					current_output = output_iter.next();
					current_output_remaining = current_output.as_ref()
						.map(|o| o.total_amount).unwrap_or_default();
					continue 'outputs;
				} else {
					// input is less than output: finish allocation and keep remaining output
					input_allocation.push(ArkoorDestination {
						total_amount: input_remaining,
						policy: output.policy.clone(),
					});

					current_output_remaining -= input_remaining;

					allocations.push((input, input_allocation));
					continue 'inputs;
				};
			}
		}

		if total_input != total_output {
			return Err(ArkoorConstructionError::Unbalanced {
				input: total_input,
				output: total_output,
			});
		}

		Ok(allocations)
	}

	/// Create a builder that claims each of the given htlc vtxos into an
	/// output of its own, revealing the given preimage through the cosigned
	/// claim clause. All inputs must carry an htlc policy matching the
	/// preimage.
	pub fn new_htlc_claim(
		inputs: impl IntoIterator<Item = Vtxo<Full>>,
		output_policy: VtxoPolicy,
		preimage: Preimage,
	) -> Result<Self, ArkoorConstructionError> {
		Self::new_claim_all_with_spend(inputs, InputSpend::HtlcClaim { preimage }, output_policy)
	}

	/// Create a builder that refunds each of the given htlc vtxos into an
	/// output of its own through the cosigned refund clause. All inputs must
	/// carry an htlc policy.
	pub fn new_htlc_refund(
		inputs: impl IntoIterator<Item = Vtxo<Full>>,
		output_policy: VtxoPolicy,
	) -> Result<Self, ArkoorConstructionError> {
		Self::new_claim_all_with_spend(inputs, InputSpend::HtlcRefund, output_policy)
	}

	/// Convenience constructor for single output with automatic change
	///
	/// Calculates change amount and creates appropriate output
	/// (backward-compatible with old API)
	pub fn new_single_output(
		inputs: impl IntoIterator<Item = Vtxo<Full>>,
		output: ArkoorDestination,
		change_policy: VtxoPolicy,
	) -> Result<Self, ArkoorConstructionError> {
		// Calculate total input amount
		let inputs = inputs.into_iter().collect::<Vec<_>>();
		let total_input = inputs.iter().map(|v| v.amount()).sum::<Amount>();

		let change_amount = total_input.checked_sub(output.total_amount)
			.ok_or(ArkoorConstructionError::Unbalanced {
				input: total_input,
				output: output.total_amount,
			})?;

		let outputs = if change_amount == Amount::ZERO {
			vec![output]
		} else {
			vec![
				output,
				ArkoorDestination {
					total_amount: change_amount,
					policy: change_policy,
				},
			]
		};

		Self::new(inputs, outputs)
	}

	/// Convenience constructor for single output that claims all inputs
	pub fn new_claim_all(
		inputs: impl IntoIterator<Item = Vtxo<Full>>,
		output_policy: VtxoPolicy,
	) -> Result<Self, ArkoorConstructionError> {
		Self::new_claim_all_with_spend(inputs, InputSpend::Keyspend, output_policy)
	}

	/// Variant of [Self::new_claim_all] that takes the [InputSpend] type.
	pub fn new_claim_all_with_spend(
		inputs: impl IntoIterator<Item = Vtxo<Full>>,
		input_spend: InputSpend,
		output_policy: VtxoPolicy,
	) -> Result<Self, ArkoorConstructionError> {
		// Calculate total input amount
		let inputs = inputs.into_iter().collect::<Vec<_>>();
		let total_input = inputs.iter().map(|v| v.amount()).sum::<Amount>();

		let output = ArkoorDestination {
			total_amount: total_input,
			policy: output_policy,
		};

		Self::new_with_spend(inputs, input_spend, vec![output])
	}

	#[deprecated(note = "use ArkoorPackageBuilder::new instead")]
	pub fn new_with_checkpoints(
		inputs: impl IntoIterator<Item = Vtxo<Full>>,
		outputs: Vec<ArkoorDestination>,
	) -> Result<Self, ArkoorConstructionError> {
		Self::new(inputs, outputs)
	}

	#[deprecated(note = "use ArkoorPackageBuilder::new_single_output instead")]
	pub fn new_single_output_with_checkpoints(
		inputs: impl IntoIterator<Item = Vtxo<Full>>,
		output: ArkoorDestination,
		change_policy: VtxoPolicy,
	) -> Result<Self, ArkoorConstructionError> {
		Self::new_single_output(inputs, output, change_policy)
	}

	#[deprecated(note = "use ArkoorPackageBuilder::new_claim_all instead")]
	pub fn new_claim_all_with_checkpoints(
		inputs: impl IntoIterator<Item = Vtxo<Full>>,
		output_policy: VtxoPolicy,
	) -> Result<Self, ArkoorConstructionError> {
		Self::new_claim_all(inputs, output_policy)
	}

	/// Create builder for multiple outputs
	pub fn new(
		inputs: impl IntoIterator<Item = Vtxo<Full>>,
		outputs: Vec<ArkoorDestination>,
	) -> Result<Self, ArkoorConstructionError> {
		Self::new_with_spend(inputs, InputSpend::Keyspend, outputs)
	}

	/// Variant of [Self::new] that takes the [InputSpend] type.
	fn new_with_spend(
		inputs: impl IntoIterator<Item = Vtxo<Full>>,
		input_spend: InputSpend,
		outputs: Vec<ArkoorDestination>,
	) -> Result<Self, ArkoorConstructionError> {
		// Allocate outputs to inputs
		let allocations = Self::allocate_outputs_to_inputs(inputs, outputs)?;

		// Build one ArkoorBuilder per inputpackage
		let mut builders = Vec::with_capacity(allocations.len());
		for (input, allocated_outputs) in allocations {
			let builder = ArkoorBuilder::new_isolate_dust_with_spend(
				input,
				input_spend,
				allocated_outputs,
			)?;
			builders.push(builder);
		}

		Ok(Self { builders })
	}

	pub fn generate_user_nonces(
		self,
		user_keypairs: &[Keypair],
	) -> Result<ArkoorPackageBuilder<state::UserGeneratedNonces>, ArkoorSigningError> {
		if user_keypairs.len() != self.builders.len() {
			return Err(ArkoorSigningError::InvalidNbKeypairs {
				expected: self.builders.len(),
				got: user_keypairs.len(),
			})
		}

		let mut builder = Vec::with_capacity(self.builders.len());
		for (idx, package) in self.builders.into_iter().enumerate() {
			builder.push(package.generate_user_nonces(user_keypairs[idx]));
		}
		Ok(ArkoorPackageBuilder { builders: builder })
	}

	/// Sign as both server and user in a single step.
	///
	/// See [ArkoorBuilder::cosign_both].
	pub fn cosign_both(
		self,
		user_keypairs: &[Keypair],
		server_keypair: &Keypair,
	) -> Result<ArkoorPackageBuilder<state::UserSigned>, ArkoorSigningError> {
		if user_keypairs.len() != self.builders.len() {
			return Err(ArkoorSigningError::InvalidNbKeypairs {
				expected: self.builders.len(),
				got: user_keypairs.len(),
			})
		}

		let mut packages = Vec::with_capacity(self.builders.len());
		for (idx, pkg) in self.builders.into_iter().enumerate() {
			packages.push(pkg.cosign_both(&user_keypairs[idx], server_keypair)?);
		}
		Ok(ArkoorPackageBuilder { builders: packages })
	}
}

impl ArkoorPackageBuilder<state::UserGeneratedNonces> {
	pub fn user_cosign(
		self,
		user_keypairs: &[Keypair],
		server_cosign_response: ArkoorPackageCosignResponse,
	) -> Result<ArkoorPackageBuilder<state::UserSigned>, ArkoorSigningError> {
		if server_cosign_response.responses.len() != self.builders.len() {
			return Err(ArkoorSigningError::InvalidNbPackages {
				expected: self.builders.len(),
				got: server_cosign_response.responses.len()
			})
		}

		if user_keypairs.len() != self.builders.len() {
			return Err(ArkoorSigningError::InvalidNbKeypairs {
				expected: self.builders.len(),
				got: user_keypairs.len(),
			})
		}

		let mut packages = Vec::with_capacity(self.builders.len());

		for (idx, pkg) in self.builders.into_iter().enumerate() {
			packages.push(pkg.user_cosign(
				&user_keypairs[idx],
				&server_cosign_response.responses[idx],
			)?,);
		}
		Ok(ArkoorPackageBuilder { builders: packages })
	}

	pub fn cosign_request(&self) -> ArkoorPackageCosignRequest<Vtxo<Full>> {
		let requests = self.builders.iter()
			.map(|package| package.cosign_request())
			.collect::<Vec<_>>();

		ArkoorPackageCosignRequest { requests }
	}

}

impl ArkoorPackageBuilder<state::UserSigned> {
	pub fn build_signed_vtxos(self) -> Vec<Vtxo<Full>> {
		self.builders.into_iter()
			.map(|b| b.build_signed_vtxos())
			.flatten()
			.collect::<Vec<_>>()
	}

	/// Builds the signed internal VTXOs, each paired with the txid
	/// of the transaction that spends it.
	pub fn build_signed_internal_vtxos(&self) -> Vec<(ServerVtxo<Full>, Txid)> {
		self.builders.iter()
			.map(|b| b.build_signed_internal_vtxos())
			.flatten()
			.collect()
	}

	pub fn signed_virtual_transactions(&self) -> Vec<Transaction> {
		self.builders.iter()
			.flat_map(|b| b.signed_virtual_transactions())
			.collect()
	}
}

impl ArkoorPackageBuilder<state::ServerCanCosign> {
	pub fn from_cosign_request(
		cosign_request: ArkoorPackageCosignRequest<Vtxo<Full>>,
	) -> Result<Self, (usize, ArkoorSigningError)> {
		let request_iter = cosign_request.requests.into_iter();
		let mut packages = Vec::with_capacity(request_iter.size_hint().0);
		for (idx, request) in request_iter.enumerate() {
			packages.push(ArkoorBuilder::from_cosign_request(request)
				.map_err(|e| (idx, e))?);
		}

		Ok(Self { builders: packages })
	}

	pub fn server_cosign(
		self,
		server_keypair: &Keypair,
	) -> Result<ArkoorPackageBuilder<state::ServerSigned>, ArkoorSigningError> {
		let mut packages = Vec::with_capacity(self.builders.len());
		for package in self.builders.into_iter() {
			packages.push(package.server_cosign(&server_keypair)?);
		}
		Ok(ArkoorPackageBuilder { builders: packages })
	}
}

impl ArkoorPackageBuilder<state::ServerSigned> {
	pub fn cosign_response(&self) -> ArkoorPackageCosignResponse {
		let responses = self.builders.iter()
			.map(|package| package.cosign_response())
			.collect::<Vec<_>>();

		ArkoorPackageCosignResponse { responses }
	}
}

impl<S: state::BuilderState> ArkoorPackageBuilder<S> {
	/// Access the input VTXO IDs
	pub fn input_ids<'a>(&'a self) -> impl Iterator<Item = VtxoId> + Clone + 'a {
		self.builders.iter().map(|b| b.input().id())
	}

	pub fn build_unsigned_vtxos<'a>(&'a self) -> impl Iterator<Item = Vtxo<Full>> + 'a {
		self.builders.iter()
			.map(|b| b.build_unsigned_vtxos())
			.flatten()
	}

	/// Builds the unsigned internal VTXOs, each paired with the txid
	/// of the transaction that spends it.
	pub fn build_unsigned_internal_vtxos(&self) -> Vec<(ServerVtxo<Full>, Txid)> {
		self.builders.iter()
			.map(|b| b.build_unsigned_internal_vtxos())
			.flatten()
			.collect()
	}

	/// Returns the (vtxo_id, spending_txid) for each input vtxo.
	pub fn input_spend_info<'a>(&'a self) -> impl Iterator<Item = (VtxoId, Txid)> + 'a {
		self.builders.iter().map(|b| b.input_spend_info())
	}

	/// Each [VtxoId] in the list is spent by [Txid]
	/// in an out-of-round transaction
	pub fn spend_info<'a>(&'a self) -> impl Iterator<Item = (VtxoId, Txid)> + 'a {
		self.builders.iter()
			.map(|b| b.spend_info())
			.flatten()
	}

	pub fn virtual_transactions<'a>(&'a self) -> impl Iterator<Item = Txid> + 'a {
		self.builders.iter()
			.flat_map(|b| b.virtual_transactions())
	}
}

#[cfg(test)]
mod test {
	use std::collections::{HashMap, HashSet};
	use std::str::FromStr;

	use bitcoin::{Transaction, Txid};
	use bitcoin::secp256k1::Keypair;

	use bitcoin_ext::{BlockDelta, BlockHeight, P2TR_DUST};

	use super::*;
	use crate::test_util::dummy::DummyTestVtxoSpec;
	use crate::PublicKey;

	fn server_keypair() -> Keypair {
		Keypair::from_str("f7a2a5d150afb575e98fff9caeebf6fbebbaeacfdfa7433307b208b39f1155f2").expect("Invalid key")
	}

	fn alice_keypair() -> Keypair {
		Keypair::from_str("9b4382c8985f12e4bd8d1b51e63615bf0187843630829f4c5e9c45ef2cf994a4").expect("Invalid key")
	}

	fn bob_keypair() -> Keypair {
		Keypair::from_str("c86435ba7e30d7afd7c5df9f3263ce2eb86b3ff9866a16ccd22a0260496ddf0f").expect("Invalid key")
	}


	fn alice_public_key() -> PublicKey {
		alice_keypair().public_key()
	}

	fn bob_public_key() -> PublicKey {
		bob_keypair().public_key()
	}

	fn dummy_vtxo_for_amount(amt: Amount) -> (Transaction, Vtxo<Full>) {
		DummyTestVtxoSpec {
			amount: amt + P2TR_DUST,
			fee: P2TR_DUST,
			expiry_height: BlockHeight::new(1000),
			exit_delta: BlockDelta::new(128),
			user_keypair: alice_keypair(),
			server_keypair: server_keypair()
		}.build()
	}

	fn verify_package_builder(
		builder: ArkoorPackageBuilder<state::Initial>,
		keypairs: &[Keypair],
		funding_tx_map: HashMap<Txid, Transaction>,
	) {
		// Verify virtual_transactions and spend_info consistency
		let vtxs: Vec<Txid> = builder.virtual_transactions().collect();
		let vtx_set: HashSet<Txid> = vtxs.iter().copied().collect();
		let spend_txids: HashSet<Txid> = builder.spend_info().map(|(_, txid)| txid).collect();

		// No duplicates in virtual_transactions
		assert_eq!(vtxs.len(), vtx_set.len(), "virtual_transactions() contains duplicates");

		// Every virtual_transaction is in spend_info
		for txid in &vtx_set {
			assert!(spend_txids.contains(txid), "virtual_transaction {} not in spend_info", txid);
		}

		// Every spend_info txid is in virtual_transactions
		for txid in &spend_txids {
			assert!(vtx_set.contains(txid), "spend_info txid {} not in virtual_transactions", txid);
		}

		let user_builder = builder.generate_user_nonces(keypairs).expect("Valid nb of keypairs");
		let cosign_requests = user_builder.cosign_request();

		let cosign_responses = ArkoorPackageBuilder::from_cosign_request(cosign_requests)
			.expect("Invalid cosign requests")
			.server_cosign(&server_keypair())
			.expect("Wrong server key")
			.cosign_response();


		let vtxos = user_builder.user_cosign(keypairs, cosign_responses)
			.expect("Invalid cosign responses")
			.build_signed_vtxos();

		for vtxo in vtxos {
			let funding_txid = vtxo.chain_anchor().txid;
			let funding_tx = funding_tx_map.get(&funding_txid).expect("Funding tx not found");
			vtxo.validate(&funding_tx).expect("Invalid vtxo");

			let mut prev_tx = funding_tx.clone();
			for tx in vtxo.transactions().map(|item| item.tx) {
				crate::test_util::verify_tx(
					&[prev_tx.output[vtxo.chain_anchor().vout as usize].clone()],
					0,
					&tx).expect("Invalid transaction");
				prev_tx = tx;
			}
		}
	}

	#[test]
	fn send_full_vtxo() {
		// Alice sends 100_000 sat to Bob
		// She owns a single vtxo and fully spends it
		let (funding_tx, alice_vtxo) = dummy_vtxo_for_amount(Amount::from_sat(100_000));

		let package_builder = ArkoorPackageBuilder::new_single_output(
			[alice_vtxo],
			ArkoorDestination {
				total_amount: Amount::from_sat(100_000),
				policy: VtxoPolicy::new_pubkey(bob_public_key()),
			},
			VtxoPolicy::new_pubkey(alice_public_key())
		).expect("Valid package");

		let funding_map = HashMap::from([(funding_tx.compute_txid(), funding_tx)]);
		verify_package_builder(package_builder, &[alice_keypair()], funding_map);
	}

	#[test]
	fn arkoor_dust_change() {
		// Alice tries to send 900 sats to Bob
		// She only has a vtxo worth a 1000 sats
		// She will create two outputs: 900 for Bob, 100 subdust change for Alice
		let (_funding_tx, alice_vtxo) = dummy_vtxo_for_amount(Amount::from_sat(1000));
		let package_builder = ArkoorPackageBuilder::new_single_output(
			[alice_vtxo],
			ArkoorDestination {
				total_amount: Amount::from_sat(900),
				policy: VtxoPolicy::new_pubkey(bob_public_key()),
			},
			VtxoPolicy::new_pubkey(alice_public_key())
		).expect("Valid package");

		// We should generate 3 vtxos: 670 and 230 for Bob, 100 dust change for Alice
		let vtxos: Vec<Vtxo<Full>> = package_builder.build_unsigned_vtxos().collect();
		assert_eq!(vtxos.len(), 3);
		assert_eq!(vtxos[0].amount(), Amount::from_sat(670));
		assert_eq!(vtxos[0].policy().user_pubkey(), Some(bob_public_key()));
		assert_eq!(vtxos[1].amount(), Amount::from_sat(230));
		assert_eq!(vtxos[1].policy().user_pubkey(), Some(bob_public_key()));
		assert_eq!(vtxos[2].amount(), Amount::from_sat(100));
		assert_eq!(vtxos[2].policy().user_pubkey(), Some(alice_public_key()));
	}

	#[test]
	fn can_send_multiple_inputs() {
		// Alice has a vtxo of 10_000, 5_000 and 2_000 sats
		// Seh can make a payment of 17_000 sats to Bob and spend all her money
		let (funding_tx_1, alice_vtxo_1) = dummy_vtxo_for_amount(Amount::from_sat(10_000));
		let (funding_tx_2, alice_vtxo_2) = dummy_vtxo_for_amount(Amount::from_sat(5_000));
		let (funding_tx_3, alice_vtxo_3) = dummy_vtxo_for_amount(Amount::from_sat(2_000));

		let package = ArkoorPackageBuilder::new_single_output(
			[alice_vtxo_1, alice_vtxo_2, alice_vtxo_3],
			ArkoorDestination {
				total_amount: Amount::from_sat(17_000),
				policy: VtxoPolicy::new_pubkey(bob_public_key()),
			},
			VtxoPolicy::new_pubkey(alice_public_key())
		).expect("Valid package");

		let vtxos: Vec<Vtxo<Full>> = package.build_unsigned_vtxos().collect();
		assert_eq!(vtxos.len(), 3);
		assert_eq!(vtxos[0].amount(), Amount::from_sat(10_000));
		assert_eq!(vtxos[1].amount(), Amount::from_sat(5_000));
		assert_eq!(vtxos[2].amount(), Amount::from_sat(2_000));
		assert_eq!(
			vtxos.iter().map(|v| v.policy().user_pubkey()).collect::<Vec<_>>(),
			vec![Some(bob_public_key()); 3],
		);

		let funding_map = HashMap::from([
			(funding_tx_1.compute_txid(), funding_tx_1),
			(funding_tx_2.compute_txid(), funding_tx_2),
			(funding_tx_3.compute_txid(), funding_tx_3),
		]);
		verify_package_builder(
			package, &[alice_keypair(), alice_keypair(), alice_keypair()], funding_map,
		);
	}

	#[test]
	fn can_send_multiple_inputs_with_change() {
		// Alice has a vtxo of 10_000, 5_000 and 2_000 sats
		// She can make a payment of 16_000 sats to Bob
		// She will also get a vtxo with 1_000 sats as change
		let (funding_tx_1, alice_vtxo_1) = dummy_vtxo_for_amount(Amount::from_sat(10_000));
		let (funding_tx_2, alice_vtxo_2) = dummy_vtxo_for_amount(Amount::from_sat(5_000));
		let (funding_tx_3, alice_vtxo_3) = dummy_vtxo_for_amount(Amount::from_sat(2_000));

		let package = ArkoorPackageBuilder::new_single_output(
			[alice_vtxo_1, alice_vtxo_2, alice_vtxo_3],
			ArkoorDestination {
				total_amount: Amount::from_sat(16_000),
				policy: VtxoPolicy::new_pubkey(bob_public_key()),
			},
			VtxoPolicy::new_pubkey(alice_public_key())
		).expect("Valid package");

		let vtxos: Vec<Vtxo<Full>> = package.build_unsigned_vtxos().collect();
		assert_eq!(vtxos.len(), 4);
		assert_eq!(vtxos[0].amount(), Amount::from_sat(10_000));
		assert_eq!(vtxos[1].amount(), Amount::from_sat(5_000));
		assert_eq!(vtxos[2].amount(), Amount::from_sat(1_000));
		assert_eq!(vtxos[3].amount(), Amount::from_sat(1_000),
			"Alice should receive a 1000 sats as change",
		);

		assert_eq!(vtxos[0].policy().user_pubkey(), Some(bob_public_key()));
		assert_eq!(vtxos[1].policy().user_pubkey(), Some(bob_public_key()));
		assert_eq!(vtxos[2].policy().user_pubkey(), Some(bob_public_key()));
		assert_eq!(vtxos[3].policy().user_pubkey(), Some(alice_public_key()));

		let funding_map = HashMap::from([
			(funding_tx_1.compute_txid(), funding_tx_1),
			(funding_tx_2.compute_txid(), funding_tx_2),
			(funding_tx_3.compute_txid(), funding_tx_3),
		]);
		verify_package_builder(
			package, &[alice_keypair(), alice_keypair(), alice_keypair()], funding_map,
		);
	}

	#[test]
	fn can_send_multiple_vtxos_with_dust_change() {
		// Alice has a vtxo of 5_000 sat and one of 1_000 sat
		// Alice will send 5_700 sats to Bob
		// The 300 sat change is subdust but will be created as separate output
		let (_funding_tx_1, alice_vtxo_1) = dummy_vtxo_for_amount(Amount::from_sat(5_000));
		let (_funding_tx_2, alice_vtxo_2) = dummy_vtxo_for_amount(Amount::from_sat(1_000));

		let package = ArkoorPackageBuilder::new_single_output(
			[alice_vtxo_1, alice_vtxo_2],
			ArkoorDestination {
				total_amount: Amount::from_sat(5_700),
				policy: VtxoPolicy::new_pubkey(bob_public_key()),
			},
			VtxoPolicy::new_pubkey(alice_public_key())
		).expect("Valid package");

		let vtxos: Vec<Vtxo<Full>> = package.build_unsigned_vtxos().collect();
		assert_eq!(vtxos.len(), 4);
		assert_eq!(vtxos[0].amount(), Amount::from_sat(5_000));
		assert_eq!(vtxos[0].policy().user_pubkey(), Some(bob_public_key()));
		assert_eq!(vtxos[1].amount(), Amount::from_sat(670));
		assert_eq!(vtxos[1].policy().user_pubkey(), Some(bob_public_key()));
		assert_eq!(vtxos[2].amount(), Amount::from_sat(30));
		assert_eq!(vtxos[2].policy().user_pubkey(), Some(bob_public_key()));
		assert_eq!(vtxos[3].amount(), Amount::from_sat(300));
		assert_eq!(vtxos[3].policy().user_pubkey(), Some(alice_public_key()));
	}

	#[test]
	fn not_enough_money() {
		// Alice tries to send 1000 sats to Bob
		// She only has a vtxo worth a 900 sats
		// She will not be able to send the payment
		let (_funding_tx, alice_vtxo) = dummy_vtxo_for_amount(Amount::from_sat(900));
		let result = ArkoorPackageBuilder::new_single_output(
			[alice_vtxo],
			ArkoorDestination {
				total_amount: Amount::from_sat(1000),
				policy: VtxoPolicy::new_pubkey(bob_public_key()),
			},
			VtxoPolicy::new_pubkey(alice_public_key())
		);

		match result {
			Ok(_) => panic!("Package should be invalid"),
			Err(ArkoorConstructionError::Unbalanced { input, output }) => {
				assert_eq!(input, Amount::from_sat(900));
				assert_eq!(output, Amount::from_sat(1000));
			}
			Err(e) => panic!("Unexpected error: {:?}", e),
		}
	}

	#[test]
	fn not_enough_money_with_multiple_inputs() {
		// Alice has a vtxo of 10_000, 5_000 and 2_000 sats
		// She tries to send 20_000 sats to Bob
		// She will not be able to send the payment
		let (_funding_tx, alice_vtxo_1) = dummy_vtxo_for_amount(Amount::from_sat(10_000));
		let (_funding_tx, alice_vtxo_2) = dummy_vtxo_for_amount(Amount::from_sat(5_000));
		let (_funding_tx, alice_vtxo_3) = dummy_vtxo_for_amount(Amount::from_sat(2_000));

		let package = ArkoorPackageBuilder::new_single_output(
			[alice_vtxo_1, alice_vtxo_2, alice_vtxo_3],
			ArkoorDestination {
				total_amount: Amount::from_sat(20_000),
				policy: VtxoPolicy::new_pubkey(bob_public_key()),
			},
			VtxoPolicy::new_pubkey(alice_public_key())
		);

		match package {
			Ok(_) => panic!("Package should be invalid"),
			Err(ArkoorConstructionError::Unbalanced { input, output }) => {
				assert_eq!(input, Amount::from_sat(17_000));
				assert_eq!(output, Amount::from_sat(20_000));
			}
			Err(e) => panic!("Unexpected error: {:?}", e)
		}
	}

	#[test]
	fn can_use_all_provided_inputs_with_change() {
		// Alice has 4 vtxos of a thousand sats each
		// She will make a payment of 2000 sats to Bob
		// She includes all vtxos as input to the arkoor builder
		// The builder will use all inputs and create 2000 sats of change
		let (_funding_tx, alice_vtxo_1) = dummy_vtxo_for_amount(Amount::from_sat(1000));
		let (_funding_tx, alice_vtxo_2) = dummy_vtxo_for_amount(Amount::from_sat(1000));
		let (_funding_tx, alice_vtxo_3) = dummy_vtxo_for_amount(Amount::from_sat(1000));
		let (_funding_tx, alice_vtxo_4) = dummy_vtxo_for_amount(Amount::from_sat(1000));

		let package = ArkoorPackageBuilder::new_single_output(
			[alice_vtxo_1, alice_vtxo_2, alice_vtxo_3, alice_vtxo_4],
			ArkoorDestination {
				total_amount: Amount::from_sat(2000),
				policy: VtxoPolicy::new_pubkey(bob_public_key()),
			},
			VtxoPolicy::new_pubkey(alice_public_key())
		).expect("Package should be valid");

		// Verify outputs: should have 2000 for Bob and 2000 change for Alice
		let vtxos = package.build_unsigned_vtxos().collect::<Vec<_>>();
		let total_output = vtxos.iter().map(|v| v.amount()).sum::<Amount>();
		assert_eq!(total_output, Amount::from_sat(4000));
	}

	#[test]
	fn single_input_multiple_outputs() {
		// [10_000] -> [4_000, 3_000, 3_000]
		let (funding_tx, alice_vtxo) = dummy_vtxo_for_amount(Amount::from_sat(10_000));

		let outputs = vec![
			ArkoorDestination {
				total_amount: Amount::from_sat(4_000),
				policy: VtxoPolicy::new_pubkey(bob_public_key())
			},
			ArkoorDestination {
				total_amount: Amount::from_sat(3_000),
				policy: VtxoPolicy::new_pubkey(bob_public_key())
			},
			ArkoorDestination {
				total_amount: Amount::from_sat(3_000),
				policy: VtxoPolicy::new_pubkey(bob_public_key())
			},
		];

		let package = ArkoorPackageBuilder::new(
			[alice_vtxo.clone()],
			outputs,
		).expect("Valid package");

		let vtxos: Vec<Vtxo<Full>> = package.build_unsigned_vtxos().collect();
		assert_eq!(vtxos.len(), 3);
		assert_eq!(vtxos[0].amount(), Amount::from_sat(4_000));
		assert_eq!(vtxos[1].amount(), Amount::from_sat(3_000));
		assert_eq!(vtxos[2].amount(), Amount::from_sat(3_000));

		// Manually test one vtxo to verify the approach
		let user_keypair = alice_keypair();
		let user_builder = package.generate_user_nonces(&[user_keypair])
			.expect("Valid nb of keypairs");
		let cosign_requests = user_builder.cosign_request();

		let cosign_responses = ArkoorPackageBuilder::from_cosign_request(cosign_requests)
			.expect("Invalid cosign requests")
			.server_cosign(&server_keypair())
			.expect("Wrong server key")
			.cosign_response();

		let signed_vtxos = user_builder.user_cosign(&[user_keypair], cosign_responses)
			.expect("Invalid cosign responses")
			.build_signed_vtxos();

		assert_eq!(signed_vtxos.len(), 3, "Should create 3 signed vtxos");

		// Just validate the first vtxo against funding tx
		signed_vtxos[0].validate(&funding_tx).expect("First vtxo should be valid");
	}

	#[test]
	fn output_split_across_inputs() {
		// [600, 500] -> [800, 300]
		// Expect: input[0]->600, input[1]->[200, 300]
		let (_funding_tx_1, alice_vtxo_1) = dummy_vtxo_for_amount(Amount::from_sat(600));
		let (_funding_tx_2, alice_vtxo_2) = dummy_vtxo_for_amount(Amount::from_sat(500));

		let outputs = vec![
			ArkoorDestination {
				total_amount: Amount::from_sat(800),
				policy: VtxoPolicy::new_pubkey(bob_public_key())
			},
			ArkoorDestination {
				total_amount: Amount::from_sat(300),
				policy: VtxoPolicy::new_pubkey(bob_public_key())
			},
		];

		let package = ArkoorPackageBuilder::new(
			[alice_vtxo_1, alice_vtxo_2],
			outputs,
		).expect("Valid package");

		let vtxos: Vec<Vtxo<Full>> = package.build_unsigned_vtxos().collect();
		assert_eq!(vtxos.len(), 3);
		assert_eq!(vtxos[0].amount(), Amount::from_sat(600));
		assert_eq!(vtxos[0].policy().user_pubkey(), Some(bob_public_key()));
		assert_eq!(vtxos[1].amount(), Amount::from_sat(200));
		assert_eq!(vtxos[1].policy().user_pubkey(), Some(bob_public_key()));
		assert_eq!(vtxos[2].amount(), Amount::from_sat(300));
		assert_eq!(vtxos[2].policy().user_pubkey(), Some(bob_public_key()));
	}

	#[test]
	fn dust_splits_allowed() {
		// [500, 500] -> [750, 250]
		// Results in 250 sat fragments (< 330)
		let (_funding_tx_1, alice_vtxo_1) = dummy_vtxo_for_amount(Amount::from_sat(500));
		let (_funding_tx_2, alice_vtxo_2) = dummy_vtxo_for_amount(Amount::from_sat(500));

		let outputs = vec![
			ArkoorDestination {
				total_amount: Amount::from_sat(750),
				policy: VtxoPolicy::new_pubkey(bob_public_key())
			},
			ArkoorDestination {
				total_amount: Amount::from_sat(250),
				policy: VtxoPolicy::new_pubkey(bob_public_key())
			},
		];

		let package = ArkoorPackageBuilder::new(
			[alice_vtxo_1, alice_vtxo_2],
			outputs,
		).expect("Valid package");

		let vtxos: Vec<Vtxo<Full>> = package.build_unsigned_vtxos().collect();
		assert_eq!(vtxos.len(), 3);
		assert_eq!(vtxos[0].amount(), Amount::from_sat(500));
		assert_eq!(vtxos[1].amount(), Amount::from_sat(250)); // sub-dust!
		assert_eq!(vtxos[2].amount(), Amount::from_sat(250));
	}

	#[test]
	fn unbalanced_amounts_rejected() {
		// [1000] -> [600, 600] = 1200 > 1000
		let (_funding_tx, alice_vtxo) = dummy_vtxo_for_amount(Amount::from_sat(1000));

		let outputs = vec![
			ArkoorDestination {
				total_amount: Amount::from_sat(600),
				policy: VtxoPolicy::new_pubkey(bob_public_key())
			},
			ArkoorDestination {
				total_amount: Amount::from_sat(600),
				policy: VtxoPolicy::new_pubkey(bob_public_key())
			},
		];

		let result = ArkoorPackageBuilder::new(
			[alice_vtxo],
			outputs,
		);

		match result {
			Err(ArkoorConstructionError::Unbalanced { input, output }) => {
				assert_eq!(input, Amount::from_sat(1000));
				assert_eq!(output, Amount::from_sat(1200));
			}
			_ => panic!("Expected Unbalanced error"),
		}
	}

	#[test]
	fn empty_outputs_rejected() {
		let (_funding_tx, alice_vtxo) = dummy_vtxo_for_amount(Amount::from_sat(1000));

		let result = ArkoorPackageBuilder::new(
			[alice_vtxo],
			vec![],
		);

		match result {
			Err(ArkoorConstructionError::NoOutputs) => {}
			Err(e) => panic!("Expected NoOutputs error, got: {:?}", e),
			Ok(_) => panic!("Expected NoOutputs error, got Ok"),
		}
	}

	#[test]
	fn multiple_inputs_multiple_outputs_exact_balance() {
		// [1000, 2000, 1500] -> [2500, 2000]
		let (_funding_tx_1, alice_vtxo_1) = dummy_vtxo_for_amount(Amount::from_sat(1000));
		let (_funding_tx_2, alice_vtxo_2) = dummy_vtxo_for_amount(Amount::from_sat(2000));
		let (_funding_tx_3, alice_vtxo_3) = dummy_vtxo_for_amount(Amount::from_sat(1500));

		let outputs = vec![
			ArkoorDestination {
				total_amount: Amount::from_sat(2500),
				policy: VtxoPolicy::new_pubkey(bob_public_key())
			},
			ArkoorDestination {
				total_amount: Amount::from_sat(2000),
				policy: VtxoPolicy::new_pubkey(bob_public_key())
			},
		];

		let package = ArkoorPackageBuilder::new(
			[alice_vtxo_1, alice_vtxo_2, alice_vtxo_3],
			outputs,
		).expect("Valid package");

		let vtxos: Vec<Vtxo<Full>> = package.build_unsigned_vtxos().collect();
		assert_eq!(vtxos.len(), 4);
		// input[0] 1000 -> output[0]
		// input[1] 2000 -> output[0] 1500, output[1] 500
		// input[2] 1500 -> output[1] 1500
		assert_eq!(vtxos[0].amount(), Amount::from_sat(1000));
		assert_eq!(vtxos[1].amount(), Amount::from_sat(1500));
		assert_eq!(vtxos[2].amount(), Amount::from_sat(500));
		assert_eq!(vtxos[3].amount(), Amount::from_sat(1500));
	}

	#[test]
	fn single_output_across_many_inputs() {
		// [100, 100, 100, 100] -> [400]
		// All inputs consumed fully to create single output
		let (_funding_tx_1, alice_vtxo_1) = dummy_vtxo_for_amount(Amount::from_sat(100));
		let (_funding_tx_2, alice_vtxo_2) = dummy_vtxo_for_amount(Amount::from_sat(100));
		let (_funding_tx_3, alice_vtxo_3) = dummy_vtxo_for_amount(Amount::from_sat(100));
		let (_funding_tx_4, alice_vtxo_4) = dummy_vtxo_for_amount(Amount::from_sat(100));

		let outputs = vec![
			ArkoorDestination {
				total_amount: Amount::from_sat(400),
				policy: VtxoPolicy::new_pubkey(bob_public_key())
			},
		];

		let package = ArkoorPackageBuilder::new(
			[alice_vtxo_1, alice_vtxo_2, alice_vtxo_3, alice_vtxo_4],
			outputs,
		).expect("Valid package");

		let vtxos: Vec<Vtxo<Full>> = package.build_unsigned_vtxos().collect();
		assert_eq!(vtxos.len(), 4);
		assert_eq!(vtxos[0].amount(), Amount::from_sat(100));
		assert_eq!(vtxos[1].amount(), Amount::from_sat(100));
		assert_eq!(vtxos[2].amount(), Amount::from_sat(100));
		assert_eq!(vtxos[3].amount(), Amount::from_sat(100));
		let total: Amount = vtxos.iter().map(|v| v.amount()).sum();
		assert_eq!(total, Amount::from_sat(400));
	}

	#[test]
	fn many_outputs_from_single_input() {
		// [1000] -> [100, 200, 150, 250, 300]
		let (_funding_tx, alice_vtxo) = dummy_vtxo_for_amount(Amount::from_sat(1000));

		let outputs = vec![
			ArkoorDestination {
				total_amount: Amount::from_sat(100),
				policy: VtxoPolicy::new_pubkey(bob_public_key())
			},
			ArkoorDestination {
				total_amount: Amount::from_sat(200),
				policy: VtxoPolicy::new_pubkey(bob_public_key())
			},
			ArkoorDestination {
				total_amount: Amount::from_sat(150),
				policy: VtxoPolicy::new_pubkey(bob_public_key())
			},
			ArkoorDestination {
				total_amount: Amount::from_sat(250),
				policy: VtxoPolicy::new_pubkey(bob_public_key())
			},
			ArkoorDestination {
				total_amount: Amount::from_sat(300),
				policy: VtxoPolicy::new_pubkey(bob_public_key())
			},
		];

		let package = ArkoorPackageBuilder::new(
			[alice_vtxo],
			outputs,
		).expect("Valid package");

		let vtxos: Vec<Vtxo<Full>> = package.build_unsigned_vtxos().collect();
		assert_eq!(vtxos.len(), 5);
		assert_eq!(vtxos[0].amount(), Amount::from_sat(100));
		assert_eq!(vtxos[1].amount(), Amount::from_sat(200));
		assert_eq!(vtxos[2].amount(), Amount::from_sat(150));
		assert_eq!(vtxos[3].amount(), Amount::from_sat(250));
		assert_eq!(vtxos[4].amount(), Amount::from_sat(300));
	}

	#[test]
	fn first_input_exactly_matches_first_output() {
		// [1000, 500] -> [1000, 500]
		// Perfect alignment - each input goes to one output
		let (_funding_tx_1, alice_vtxo_1) = dummy_vtxo_for_amount(Amount::from_sat(1000));
		let (_funding_tx_2, alice_vtxo_2) = dummy_vtxo_for_amount(Amount::from_sat(500));

		let outputs = vec![
			ArkoorDestination {
				total_amount: Amount::from_sat(1000),
				policy: VtxoPolicy::new_pubkey(bob_public_key())
			},
			ArkoorDestination {
				total_amount: Amount::from_sat(500),
				policy: VtxoPolicy::new_pubkey(bob_public_key())
			},
		];

		let package = ArkoorPackageBuilder::new(
			[alice_vtxo_1, alice_vtxo_2],
			outputs,
		).expect("Valid package");

		let vtxos: Vec<Vtxo<Full>> = package.build_unsigned_vtxos().collect();
		assert_eq!(vtxos.len(), 2);
		assert_eq!(vtxos[0].amount(), Amount::from_sat(1000));
		assert_eq!(vtxos[1].amount(), Amount::from_sat(500));
	}

	#[test]
	fn empty_inputs_rejected() {
		// [] -> [1000] should fail
		let outputs = vec![
			ArkoorDestination {
				total_amount: Amount::from_sat(1000),
				policy: VtxoPolicy::new_pubkey(bob_public_key())
			},
		];

		let result = ArkoorPackageBuilder::new(
			Vec::<Vtxo<Full>>::new(),
			outputs,
		);

		match result {
			Ok(_) => panic!("Should reject empty inputs"),
			Err(ArkoorConstructionError::Unbalanced { input, output }) => {
				assert_eq!(input, Amount::ZERO);
				assert_eq!(output, Amount::from_sat(1000));
			}
			Err(e) => panic!("Unexpected error: {:?}", e),
		}
	}

	#[test]
	fn alternating_split_pattern() {
		// [300, 700, 500] -> [500, 400, 600]
		// Complex pattern: input[0] split across output[0-1],
		// input[1] covers rest of output[1] and part of output[2],
		// input[2] covers rest of output[2]
		let (_funding_tx_1, alice_vtxo_1) = dummy_vtxo_for_amount(Amount::from_sat(300));
		let (_funding_tx_2, alice_vtxo_2) = dummy_vtxo_for_amount(Amount::from_sat(700));
		let (_funding_tx_3, alice_vtxo_3) = dummy_vtxo_for_amount(Amount::from_sat(500));

		let outputs = vec![
			ArkoorDestination {
				total_amount: Amount::from_sat(500),
				policy: VtxoPolicy::new_pubkey(bob_public_key())
			},
			ArkoorDestination {
				total_amount: Amount::from_sat(400),
				policy: VtxoPolicy::new_pubkey(bob_public_key())
			},
			ArkoorDestination {
				total_amount: Amount::from_sat(600),
				policy: VtxoPolicy::new_pubkey(bob_public_key())
			},
		];

		let package = ArkoorPackageBuilder::new(
			[alice_vtxo_1, alice_vtxo_2, alice_vtxo_3],
			outputs,
		).expect("Valid package");

		let vtxos: Vec<Vtxo<Full>> = package.build_unsigned_vtxos().collect();
		assert_eq!(vtxos.len(), 6);
		// input[0] 300 -> output[0] 300
		assert_eq!(vtxos[0].amount(), Amount::from_sat(300));
		// input[1] 700 -> output[0] 200, output[1] 400, output[2] 100
		// The 200 and 100 dust need 30 more to be isolated. The 400 gives it
		// and keeps 370 on the checkpoint tx.
		assert_eq!(vtxos[1].amount(), Amount::from_sat(370));
		assert_eq!(vtxos[2].amount(), Amount::from_sat(30));
		assert_eq!(vtxos[3].amount(), Amount::from_sat(200));
		assert_eq!(vtxos[4].amount(), Amount::from_sat(100));
		// input[2] 500 -> output[2] 500
		assert_eq!(vtxos[5].amount(), Amount::from_sat(500));
		let total: Amount = vtxos.iter().map(|v| v.amount()).sum();
		assert_eq!(total, Amount::from_sat(1500));
	}

	#[test]
	fn spend_info_correctness_simple_checkpoint() {
		// Test spend_info with simple checkpoint case
		let (_funding_tx, alice_vtxo) = dummy_vtxo_for_amount(
			Amount::from_sat(100_000)
		);
		let input_id = alice_vtxo.id();

		let package = ArkoorPackageBuilder::new_single_output(
			[alice_vtxo],
			ArkoorDestination {
				total_amount: Amount::from_sat(100_000),
				policy: VtxoPolicy::new_pubkey(bob_public_key()),
			},
			VtxoPolicy::new_pubkey(alice_public_key())
		).expect("Valid package");

		// Collect all internal VTXOs
		let internal_vtxos: Vec<VtxoId> = package
			.build_unsigned_internal_vtxos()
			.iter().map(|(v, _)| v.id())
			.collect();

		// Collect all spend_info entries
		let spend_info: Vec<(VtxoId, Txid)> = package.spend_info().collect();

		// The spend_info should contain the input and all internal VTXOs
		let mut expected_vtxo_ids = vec![input_id];
		expected_vtxo_ids.extend(internal_vtxos.iter());

		let actual_vtxo_ids: Vec<VtxoId> = spend_info
			.iter()
			.map(|(id, _)| *id)
			.collect();

		// Check that all expected IDs are present
		for id in &expected_vtxo_ids {
			assert!(
				actual_vtxo_ids.contains(id),
				"Expected VTXO ID {} not found in spend_info",
				id
			);
		}

		// Check that no extra IDs are present
		assert_eq!(
			actual_vtxo_ids.len(),
			expected_vtxo_ids.len(),
			"spend_info contains unexpected entries"
		);
	}

	#[test]
	fn spend_info_correctness_with_dust_isolation() {
		// Test spend_info with dust isolation
		let (_funding_tx, alice_vtxo) = dummy_vtxo_for_amount(
			Amount::from_sat(1000)
		);
		let input_id = alice_vtxo.id();

		let package = ArkoorPackageBuilder::new_single_output(
			[alice_vtxo],
			ArkoorDestination {
				total_amount: Amount::from_sat(900),
				policy: VtxoPolicy::new_pubkey(bob_public_key()),
			},
			VtxoPolicy::new_pubkey(alice_public_key())
		).expect("Valid package");

		// Collect all internal VTXOs (checkpoints + dust isolation)
		let internal_vtxos: Vec<VtxoId> = package
			.build_unsigned_internal_vtxos()
			.iter().map(|(v, _)| v.id())
			.collect();

		// Collect all spend_info entries
		let spend_info: Vec<(VtxoId, Txid)> = package.spend_info().collect();

		// The spend_info should contain the input and all internal VTXOs
		let mut expected_vtxo_ids = vec![input_id];
		expected_vtxo_ids.extend(internal_vtxos.iter());

		let actual_vtxo_ids: Vec<VtxoId> = spend_info
			.iter()
			.map(|(id, _)| *id)
			.collect();

		// Check that all expected IDs are present
		for id in &expected_vtxo_ids {
			assert!(
				actual_vtxo_ids.contains(id),
				"Expected VTXO ID {} not found in spend_info",
				id
			);
		}

		// Check that no extra IDs are present
		assert_eq!(
			actual_vtxo_ids.len(),
			expected_vtxo_ids.len(),
			"spend_info contains unexpected entries"
		);
	}

	#[test]
	fn spend_info_correctness_multiple_inputs() {
		// Test spend_info with multiple inputs
		let (_funding_tx_1, alice_vtxo_1) = dummy_vtxo_for_amount(
			Amount::from_sat(10_000)
		);
		let (_funding_tx_2, alice_vtxo_2) = dummy_vtxo_for_amount(
			Amount::from_sat(5_000)
		);
		let (_funding_tx_3, alice_vtxo_3) = dummy_vtxo_for_amount(
			Amount::from_sat(2_000)
		);

		let input_ids = vec![
			alice_vtxo_1.id(),
			alice_vtxo_2.id(),
			alice_vtxo_3.id(),
		];

		let package = ArkoorPackageBuilder::new_single_output(
			[alice_vtxo_1, alice_vtxo_2, alice_vtxo_3],
			ArkoorDestination {
				total_amount: Amount::from_sat(16_000),
				policy: VtxoPolicy::new_pubkey(bob_public_key()),
			},
			VtxoPolicy::new_pubkey(alice_public_key())
		).expect("Valid package");

		// Collect all internal VTXOs
		let internal_vtxos: Vec<VtxoId> = package
			.build_unsigned_internal_vtxos()
			.iter().map(|(v, _)| v.id())
			.collect();

		// Collect all spend_info entries
		let spend_info: Vec<(VtxoId, Txid)> = package.spend_info().collect();

		// The spend_info should contain all inputs and all internal VTXOs
		let mut expected_vtxo_ids = input_ids.clone();
		expected_vtxo_ids.extend(internal_vtxos.iter());

		let actual_vtxo_ids: Vec<VtxoId> = spend_info
			.iter()
			.map(|(id, _)| *id)
			.collect();

		// Check that all expected IDs are present
		for id in &expected_vtxo_ids {
			assert!(
				actual_vtxo_ids.contains(id),
				"Expected VTXO ID {} not found in spend_info",
				id
			);
		}

		// Check that no extra IDs are present
		assert_eq!(
			actual_vtxo_ids.len(),
			expected_vtxo_ids.len(),
			"spend_info contains unexpected entries"
		);
	}

	/// Run the full cosign roundtrip of the given package builder and
	/// return the resulting signed vtxos, validated against the funding tx.
	fn sign_and_validate_package(
		builder: ArkoorPackageBuilder<state::Initial>,
		keypairs: &[Keypair],
		funding_tx: &Transaction,
	) -> Vec<Vtxo<Full>> {
		let user_builder = builder.generate_user_nonces(keypairs).expect("valid nb of keypairs");
		let cosign_requests = user_builder.cosign_request();

		let cosign_responses = ArkoorPackageBuilder::from_cosign_request(cosign_requests)
			.expect("invalid cosign requests")
			.server_cosign(&server_keypair())
			.expect("wrong server key")
			.cosign_response();

		let signed_builder = user_builder.user_cosign(keypairs, cosign_responses)
			.expect("invalid cosign responses");

		// The signed checkpoint tx is a valid spend of its input, also when
		// it spends through a script clause.
		for builder in &signed_builder.builders {
			let checkpoint_tx = &builder.signed_virtual_transactions()[0];
			crate::test_util::verify_tx(&[builder.input().txout()], 0, checkpoint_tx)
				.expect("invalid signed checkpoint tx");
		}

		let vtxos = signed_builder.build_signed_vtxos();

		for vtxo in &vtxos {
			vtxo.validate(funding_tx).expect("invalid vtxo");
		}
		vtxos
	}

	/// Create an htlc vtxo with Bob as the claim party and Alice as the
	/// refund party, funded out of one of Alice's vtxos.
	fn create_htlc_vtxo(
		preimage: crate::lightning::Preimage,
		htlc_expiry: BlockHeight,
	) -> (Transaction, Vtxo<Full>) {
		let (funding_tx, alice_vtxo) = dummy_vtxo_for_amount(Amount::from_sat(100_000));

		let package = ArkoorPackageBuilder::new(
			[alice_vtxo],
			vec![ArkoorDestination {
				total_amount: Amount::from_sat(100_000),
				policy: VtxoPolicy::new_htlc(
					bob_public_key(),
					alice_public_key(),
					preimage.compute_payment_hash(),
					htlc_expiry,
					BlockDelta::new(144),
				).unwrap(),
			}],
		).expect("valid package");

		let mut vtxos = sign_and_validate_package(package, &[alice_keypair()], &funding_tx);
		assert_eq!(vtxos.len(), 1);
		(funding_tx, vtxos.remove(0))
	}

	#[test]
	fn htlc_claim_cosign() {
		// Bob claims the htlc by revealing the preimage through the
		// cosigned claim clause.
		let preimage = crate::lightning::Preimage::from([7u8; 32]);
		let (funding_tx, htlc_vtxo) = create_htlc_vtxo(preimage, BlockHeight::new(100_000));

		let package = ArkoorPackageBuilder::new_htlc_claim(
			[htlc_vtxo],
			VtxoPolicy::new_pubkey(bob_public_key()),
			preimage,
		).expect("valid package");

		let vtxos = sign_and_validate_package(package, &[bob_keypair()], &funding_tx);
		assert_eq!(vtxos.len(), 1);
		assert_eq!(vtxos[0].policy().user_pubkey(), Some(bob_public_key()));
		assert_eq!(vtxos[0].amount(), Amount::from_sat(100_000));
	}

	#[test]
	fn htlc_refund_cosign() {
		// Alice gets refunded through the cosigned refund clause. The
		// spending transactions must carry the htlc expiry as locktime.
		let preimage = crate::lightning::Preimage::from([7u8; 32]);
		let htlc_expiry = BlockHeight::new(100_000);
		let (funding_tx, htlc_vtxo) = create_htlc_vtxo(preimage, htlc_expiry);

		let package = ArkoorPackageBuilder::new_htlc_refund(
			[htlc_vtxo.clone()],
			VtxoPolicy::new_pubkey(alice_public_key()),
		).expect("valid package");

		let vtxos = sign_and_validate_package(package, &[alice_keypair()], &funding_tx);
		assert_eq!(vtxos.len(), 1);
		assert_eq!(vtxos[0].policy().user_pubkey(), Some(alice_public_key()));

		// The tx spending the htlc vtxo satisfies the refund clause's
		// absolute timelock.
		let htlc_spend_tx = vtxos[0].transactions()
			.map(|item| item.tx)
			.find(|tx| tx.input[0].previous_output == htlc_vtxo.point())
			.expect("the genesis contains the htlc spend");
		assert_eq!(htlc_spend_tx.lock_time.to_consensus_u32(), htlc_expiry.to_u32());
	}

	#[test]
	fn htlc_claim_requires_matching_preimage() {
		let preimage = crate::lightning::Preimage::from([7u8; 32]);
		let (_funding_tx, htlc_vtxo) = create_htlc_vtxo(preimage, BlockHeight::new(100_000));

		let wrong_preimage = crate::lightning::Preimage::from([8u8; 32]);
		let err = ArkoorPackageBuilder::new_htlc_claim(
			[htlc_vtxo],
			VtxoPolicy::new_pubkey(bob_public_key()),
			wrong_preimage,
		).err().expect("wrong preimage must be rejected");
		assert!(matches!(err, ArkoorConstructionError::InvalidInputSpend { .. }));
	}

	#[test]
	fn htlc_spends_require_htlc_policy() {
		// The htlc spend paths cannot spend a regular pubkey vtxo and the
		// keyspend path cannot spend an htlc vtxo.
		let preimage = crate::lightning::Preimage::from([7u8; 32]);
		let (_funding_tx, alice_vtxo) = dummy_vtxo_for_amount(Amount::from_sat(100_000));

		let err = ArkoorPackageBuilder::new_htlc_claim(
			[alice_vtxo.clone()],
			VtxoPolicy::new_pubkey(bob_public_key()),
			preimage,
		).err().expect("htlc claim of a pubkey vtxo must be rejected");
		assert!(matches!(err, ArkoorConstructionError::InvalidInputSpend { .. }));

		let err = ArkoorPackageBuilder::new_htlc_refund(
			[alice_vtxo],
			VtxoPolicy::new_pubkey(bob_public_key()),
		).err().expect("htlc refund of a pubkey vtxo must be rejected");
		assert!(matches!(err, ArkoorConstructionError::InvalidInputSpend { .. }));

		let (_funding_tx, htlc_vtxo) = create_htlc_vtxo(preimage, BlockHeight::new(100_000));
		let err = ArkoorPackageBuilder::new_claim_all(
			[htlc_vtxo],
			VtxoPolicy::new_pubkey(bob_public_key()),
		).err().expect("keyspend of an htlc vtxo must be rejected");
		assert!(matches!(err, ArkoorConstructionError::NoUserPubkey(_)));
	}

	#[test]
	fn zero_value_output_rejected() {
		// Every arkoor output must carry value; a zero-value output would yield
		// a valueless dead-end VTXO. The check lives in validate_amounts, so it
		// applies even alongside a value-carrying output.
		let (_funding_tx, vtxo) = dummy_vtxo_for_amount(P2TR_DUST);
		let outputs = vec![
			ArkoorDestination {
				total_amount: P2TR_DUST,
				policy: VtxoPolicy::new_pubkey(bob_public_key()),
			},
			ArkoorDestination {
				total_amount: Amount::ZERO,
				policy: VtxoPolicy::new_pubkey(alice_public_key()),
			},
		];

		let result = ArkoorBuilder::new_isolate_dust(vtxo, outputs);
		assert_eq!(result.err(), Some(ArkoorConstructionError::ZeroValueOutput));
	}

	#[test]
	fn zero_value_cosign_request_rejected() {
		// The client package path drops zero change instead of emitting it, but
		// the server cosign path builds parts straight from the wire. An
		// authenticated owner can therefore craft a part with a zero-value
		// output: the attestation is signed with their own key, so it verifies.
		// The server-facing cosign entry point must reject it.
		let (_funding_tx, vtxo) = dummy_vtxo_for_amount(P2TR_DUST);
		let outputs = vec![
			ArkoorDestination {
				total_amount: P2TR_DUST,
				policy: VtxoPolicy::new_pubkey(bob_public_key()),
			},
			ArkoorDestination {
				total_amount: Amount::ZERO,
				policy: VtxoPolicy::new_pubkey(alice_public_key()),
			},
		];

		// An arkoor needs a user nonce for the checkpoint tx and for the arkoor
		// tx of each output. With the right count and a valid attestation, the
		// request is well-formed, so only the amount check can reject it.
		let nonces = (0..outputs.len() + 1)
			.map(|_| crate::musig::nonce_pair(&alice_keypair()).1)
			.collect();
		let request = ArkoorCosignRequest::new(
			nonces,
			vtxo,
			outputs,
			vec![],
			&alice_keypair(),
		);

		let package = ArkoorPackageCosignRequest { requests: vec![request] };
		assert_eq!(
			ArkoorPackageBuilder::from_cosign_request(package).err(),
			Some((0, ArkoorSigningError::ArkoorConstructionError(
				ArkoorConstructionError::ZeroValueOutput,
			))),
			"a zero-value output must not be accepted for server cosigning",
		);
	}

	#[test]
	fn output_sum_overflow_rejected() {
		// Output amounts come straight off the wire uncapped; two near-
		// `u64::MAX` amounts must be rejected, not panic the `Amount` sum.
		let (_funding_tx, alice_vtxo) = dummy_vtxo_for_amount(Amount::from_sat(10_000));
		let outputs = vec![
			ArkoorDestination {
				total_amount: Amount::from_sat(u64::MAX),
				policy: VtxoPolicy::new_pubkey(bob_public_key()),
			},
			ArkoorDestination {
				total_amount: Amount::from_sat(u64::MAX),
				policy: VtxoPolicy::new_pubkey(bob_public_key()),
			},
		];

		let result = ArkoorPackageBuilder::new([alice_vtxo], outputs);
		assert_eq!(result.err(), Some(ArkoorConstructionError::Overflow));
	}
}
