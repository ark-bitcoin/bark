use bitcoin::Network;

use ark_testing::TestContext;
use ark_testing::daemon::barkd::{Barkd, BarkdChainSource};
use bark_json::web::BarkNetwork;

use crate::{SIGNET_ARK_URL, SIGNET_ESPLORA_URL};

/// barkd creates a wallet and gets the ark info from the signet Ark server.
#[tokio::test]
async fn barkd_ark_info() {
	let ctx = TestContext::new_minimal("signet/barkd_ark_info").await;

	let barkd = Barkd::new("barkd", ctx.datadir.join("barkd"), SIGNET_ARK_URL.into(),
		BarkdChainSource::Esplora(SIGNET_ESPLORA_URL.into()), None);
	barkd.start().await.unwrap();

	let mut req = barkd.create_wallet_request();
	req.network = BarkNetwork::Signet;
	barkd.create_wallet_from_args(req).await.expect("failed to create wallet");

	let info = barkd.ark_info().await;
	assert_eq!(info.network, Network::Signet);
}
