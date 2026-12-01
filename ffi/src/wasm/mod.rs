pub mod db;
mod functions;
mod logger;
pub mod notification;
#[cfg(feature = "nwc")]
pub mod nwc;
pub mod onchain;
pub mod wallet;

pub use notification::NotificationHolder;
pub use onchain::OnchainWallet;
pub use wallet::Wallet;

/// A JS amount in sats as a `u64`, refusing one that is not a whole number
/// from 0 to `Number.MAX_SAFE_INTEGER`.
pub(crate) fn amount_sats_from_js(v: f64) -> Result<u64, wasm_bindgen::JsError> {
	crate::core::exact_u64(v).ok_or_else(|| wasm_bindgen::JsError::new(&format!(
		"Invalid amount: {v} (expected a non-negative whole number of sats)"
	)))
}

/// A JS fee rate in sat/vB as a `u64`, refusing one that is not a whole
/// number from 0 to `Number.MAX_SAFE_INTEGER`.
pub(crate) fn fee_rate_sat_per_vb_from_js(v: f64) -> Result<u64, wasm_bindgen::JsError> {
	crate::core::exact_u64(v).ok_or_else(|| wasm_bindgen::JsError::new(&format!(
		"Invalid fee rate: {v} (expected a non-negative whole number of sat/vB)"
	)))
}
