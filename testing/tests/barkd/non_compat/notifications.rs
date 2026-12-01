use std::time::Duration;

use ark_testing::{TestContext, btc, sat};
use bark_json::movements::PaymentMethod;
use bark_json::notifications::WalletNotification;

/// The long-poll `/notifications/wait` endpoint without `since` skips
/// notifications from before the request.
#[tokio::test]
async fn barkd_long_poll_without_since_waits_for_new_notifications() {
	let ctx = TestContext::new("barkd/barkd_long_poll_without_since_waits_for_new_notifications").await;

	let srv = ctx.captaind("server").funded(btc(10)).create().await;
	let sender = ctx.bark("sender", &srv).funded(sat(90_000)).create().await;
	let receiver = ctx.barkd("receiver", &srv).create().await;

	sender.board_and_confirm_and_register(&ctx, sat(80_000)).await;

	let since = jiff::Timestamp::now();
	let addr_1 = receiver.ark_address().await;
	sender.send_oor(&addr_1, sat(30_000)).await;
	receiver.wait_notification(Some(since)).await;

	let addr_2 = receiver.ark_address().await;
	let (resp, _) = tokio::join!(
		receiver.wait_notification(None),
		async {
			tokio::time::sleep(Duration::from_millis(300)).await;
			sender.send_oor(&addr_2, sat(20_000)).await;
		},
	);

	let [notif] = resp.notifications.try_into()
		.expect("expected exactly one notification");
	match &notif {
		WalletNotification::MovementCreated { movement } => {
			assert_eq!(movement.received_on[0].destination, PaymentMethod::Ark(addr_2));
		},
		_ => panic!("expected a MovementCreated notification"),
	}
}
