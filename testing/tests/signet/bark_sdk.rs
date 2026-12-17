use bitcoin::Network;

use ark_testing::TestContext;
use bark::{Config, OpenWalletArgs, Wallet, WalletSeed};

use crate::{SIGNET_ARK_URL, SIGNET_ESPLORA_URL};

/// A bark_sdk wallet gets the ark info from the signet Ark server.
#[tokio::test]
async fn bark_sdk_ark_info() {
	let ctx = TestContext::new_minimal("signet/bark_sdk_ark_info").await;

	let config = Config {
		server_address: SIGNET_ARK_URL.into(),
		esplora_address: Some(SIGNET_ESPLORA_URL.into()),
		..Config::network_default(Network::Signet)
	};
	let mnemonic = bip39::Mnemonic::generate(12).expect("12 is valid");
	let wallet = Wallet::open(
		Network::Signet,
		WalletSeed::new_from_mnemonic(Network::Signet, &mnemonic),
		config,
		OpenWalletArgs {
			datadir: Some(ctx.datadir.join("bark")),
			create_if_not_exists: true,
			..Default::default()
		},
	).await.expect("failed to create wallet");

	let info = wallet.require_ark_info().await.expect("failed to get ark info");
	assert_eq!(info.network, Network::Signet);
}
