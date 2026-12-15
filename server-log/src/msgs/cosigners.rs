use bitcoin::secp256k1::PublicKey;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CosignerReady {
	pub pubkey: PublicKey,
	pub domain: String,
}
impl_slog!(CosignerReady, INFO, "a cosigner is reachable and serves this server");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CosignerUnavailable {
	pub pubkey: PublicKey,
	pub error: String,
}
impl_slog!(CosignerUnavailable, WARN, "a cosigner can't be used");
