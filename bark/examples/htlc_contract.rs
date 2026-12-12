//! Two wallets settling an HTLC between them.
//!
//! Alice is the payer: she pays Bob for a preimage. She creates an HTLC that
//! Bob can claim by revealing the preimage, and that she gets back after the
//! expiry if Bob doesn't. Bob is the claimer.
//!
//! The Ark server only co-signs; it never holds the bitcoin. This is the
//! building block for atomic swaps between two Ark users.
//!
//! An HTLC VTXO has no single owner key, so it can't be sent through the
//! mailbox like a regular payment: Alice hands the HTLC VTXOs to Bob
//! out-of-band, here as hex strings.

#![cfg(all(not(target_arch = "wasm32"), feature = "sqlite"))]

use std::sync::Arc;

use anyhow::Context;
use bitcoin::{Amount, Network};

use ark::{ProtocolEncoding, Vtxo};
use ark::lightning::Preimage;
use ark::vtxo::Full;
use bitcoin_ext::BlockDelta;
use bark::{Config, OpenWalletArgs, Wallet, WalletSeed};
use bark::persist::adaptor::StorageAdaptorWrapper;
use bark::subsystem::Subsystem;

/// The HTLC expires this many blocks after it is created.
///
/// It must stay within the Ark expiry of the VTXOs that fund it.
const HTLC_EXPIRY_DELTA: BlockDelta = BlockDelta::new(144);

async fn open_wallet(mnemonic: &str) -> anyhow::Result<Wallet> {
	let mnemonic = mnemonic.parse()?;
	let cfg = Config {
		server_address: "https://ark.signet.2nd.dev".into(),
		esplora_address: Some("https://esplora.signet.2nd.dev".into()),
		..Config::network_default(Network::Signet)
	};
	let db = Arc::new(StorageAdaptorWrapper::new_memory());
	Wallet::open(
		Network::Signet,
		WalletSeed::new_from_mnemonic(Network::Signet, &mnemonic),
		cfg,
		OpenWalletArgs {
			persister: Some(db),
			..Default::default()
		},
	).await
}

/// Prints the HTLC movement of the wallet: a `send` for the payer, a
/// `receive` for the claimer.
async fn print_htlc_movement(name: &str, wallet: &Wallet) -> anyhow::Result<()> {
	let history = wallet.history().await?;
	let movement = history.iter()
		.filter(|m| m.subsystem.is_subsystem(Subsystem::HTLC))
		.max_by_key(|m| m.id)
		.expect("an HTLC movement");
	println!("{}'s HTLC {} movement is {:?}: intended {}, effective {}",
		name, movement.subsystem.kind, movement.status,
		movement.intended_balance, movement.effective_balance,
	);
	if let Some(preimage) = movement.metadata.get("preimage") {
		println!("{} got the preimage {}", name, preimage);
	}
	Ok(())
}

/// Bob claims the HTLC by revealing the preimage.
async fn claim_flow(alice: &Wallet, bob: &Wallet) -> anyhow::Result<()> {
	// Bob picks the secret. He shares the payment hash and a claim key
	// with Alice, and keeps the preimage until he wants the bitcoin.
	let preimage = Preimage::random();
	let payment_hash = preimage.compute_payment_hash();
	let (bob_claim_keypair, _) = bob.derive_store_next_keypair().await?;
	let bob_claim_pubkey = bob_claim_keypair.public_key();
	println!("Bob asks Alice for an HTLC to hash {} and key {}", payment_hash, bob_claim_pubkey);

	// Alice creates the HTLC from her spendable balance. A fresh key of
	// hers takes the refund. The HTLC gets one HTLC VTXO for each VTXO of
	// hers that funds it.
	let tip = alice.chain().tip().await?;
	let htlc_vtxos = alice.create_htlc(
		Amount::from_sat(100_000),
		bob_claim_pubkey,
		payment_hash,
		tip + HTLC_EXPIRY_DELTA,
	).await?;
	for v in &htlc_vtxos {
		println!("Alice created HTLC VTXO {} for {}", v.id(), v.amount());
	}

	// Alice's movement is pending for as long as the HTLC is live.
	print_htlc_movement("Alice", alice).await?;

	// Alice hands the HTLC VTXOs to Bob out-of-band...
	let handoff = htlc_vtxos.iter().map(|v| v.serialize_hex()).collect::<Vec<_>>();
	let htlc_vtxos = handoff.iter()
		.map(|hex| Vtxo::<Full>::deserialize_hex(hex))
		.collect::<Result<Vec<_>, _>>()?;

	// ... and Bob claims them. He reveals the preimage to the server, which
	// co-signs the claim into a regular VTXO of his. From this call on his
	// wallet does not give up on the HTLC: if the server does not answer in
	// time, the wallet exits the HTLC VTXOs with the preimage.
	let claimed = bob.claim_htlc(&htlc_vtxos, preimage).await?;
	for v in &claimed {
		println!("Bob claimed VTXO {} for {}", v.id(), v.amount());
	}
	println!("Bob's spendable balance: {}", bob.balance().await?.spendable);
	print_htlc_movement("Bob", bob).await?;

	// Alice's wallet notices the claim on its next sync. Her movement
	// succeeds and her wallet holds the preimage she paid for.
	alice.sync().await;
	print_htlc_movement("Alice", alice).await?;
	let paid_for = alice.htlc_preimage(preimage.compute_payment_hash()).await?
		.context("the claim reveals the preimage to Alice")?;
	println!("Alice got preimage {}", paid_for);

	Ok(())
}

/// Bob never claims and Alice takes her bitcoin back after the expiry.
async fn refund_flow(alice: &Wallet, bob: &Wallet) -> anyhow::Result<()> {
	let preimage = Preimage::random();
	let (bob_claim_keypair, _) = bob.derive_store_next_keypair().await?;

	let tip = alice.chain().tip().await?;
	let htlc_expiry = tip + HTLC_EXPIRY_DELTA;
	let htlc_vtxo_ids = alice.create_htlc(
		Amount::from_sat(100_000),
		bob_claim_keypair.public_key(),
		preimage.compute_payment_hash(),
		htlc_expiry,
	).await?.iter().map(|v| v.id()).collect::<Vec<_>>();
	println!("Alice created HTLC VTXOs {:?} expiring at height {}", htlc_vtxo_ids, htlc_expiry);

	// There is no refund before the expiry: a sync leaves the HTLC as it is
	// while it is still live.

	// Wait for the chain to reach the expiry height...

	// After the expiry Alice gets the bitcoin back without any cooperation
	// from Bob: her wallet takes the refund on its next sync, there is no
	// call for it. The refund is co-signed into a regular VTXO of hers.
	alice.sync().await;
	println!("Alice's spendable balance: {}", alice.balance().await?.spendable);

	// The movement fails without a change in balance. It keeps the amount
	// that Alice intended to pay.
	print_htlc_movement("Alice", alice).await?;

	Ok(())
}

async fn example() -> anyhow::Result<()> {
	// Alice needs a spendable balance to fund the HTLC.
	let alice = open_wallet("alice's secret mnemonic ...").await?;
	let bob = open_wallet("bob's secret mnemonic ...").await?;

	claim_flow(&alice, &bob).await?;
	refund_flow(&alice, &bob).await?;

	Ok(())
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
	example().await.unwrap();
}
