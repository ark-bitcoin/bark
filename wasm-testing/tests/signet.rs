#![cfg(all(target_arch = "wasm32", feature = "wasm"))]

use wasm_bindgen_test::*;

use std::sync::Arc;

use bitcoin::Network;

use bark::lock_manager::web_locks::WebLockManager;
use bark::persist::BarkPersister;
use bark::persist::adaptor::StorageAdaptorWrapper;
use bark::persist::adaptor::indexed_db::IndexedDbClient;
use bark::{Config, OpenWalletArgs, Wallet, WalletSeed};

wasm_bindgen_test_configure!(run_in_browser);

/// A wasm wallet gets the ark info from the signet Ark server.
#[wasm_bindgen_test]
async fn bark_wasm_ark_info() {
	let _ = console_log::init_with_level(log::Level::Debug);

	let config = Config {
		server_address: "https://ark.signet.2nd.dev".into(),
		esplora_address: Some("https://esplora.signet.2nd.dev".into()),
		..Config::network_default(Network::Signet)
	};
	let storage = IndexedDbClient::open("signet_wallet").await
		.expect("failed to open IndexedDB");
	let db: Arc<dyn BarkPersister> = Arc::new(StorageAdaptorWrapper::new(storage));
	let mnemonic = bip39::Mnemonic::generate(12).expect("12 is valid");
	let wallet = Wallet::open(
		Network::Signet,
		WalletSeed::new_from_mnemonic(Network::Signet, &mnemonic),
		config,
		OpenWalletArgs {
			persister: Some(db),
			lock_manager: Some(Box::new(WebLockManager::new())),
			run_daemon: false,
			create_if_not_exists: true,
			..Default::default()
		},
	).await.expect("failed to create wallet");

	let info = wallet.require_ark_info().await.expect("failed to get ark info");
	assert_eq!(info.network, Network::Signet);
}
