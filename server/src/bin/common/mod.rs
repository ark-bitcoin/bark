
pub fn set_panic_hook() {
	// Set a custom panic hook to make sure we print stack traces
	// when one of our background processes panic.
	std::panic::set_hook(Box::new(|panic_info| {
		let backtrace = std::backtrace::Backtrace::force_capture();
		eprintln!("Panic occurred: {}\n\nBacktrace:\n{}", panic_info, backtrace);

		tracing::error!(
			panic_info = %panic_info,
			backtrace = %backtrace,
			"Panic occurred"
		);
	}));
}

pub struct WalletStatus(pub server_rpc::WalletStatus);

impl serde::Serialize for WalletStatus {
	fn serialize<S: serde::Serializer>(&self, ser: S) -> Result<S::Ok, S::Error> {
		use serde::ser::SerializeStruct;
		let mut s = ser.serialize_struct("", 6)?;
		s.serialize_field("address", &self.0.address)?;
		s.serialize_field("total_balance", &self.0.total_balance.to_sat())?;
		s.serialize_field("trusted_balance", &self.0.trusted_balance.to_sat())?;
		s.serialize_field("untrusted_balance", &self.0.untrusted_balance.to_sat())?;
		s.serialize_field("confirmed_utxos", &self.0.confirmed_utxos)?;
		s.serialize_field("unconfirmed_utxos", &self.0.unconfirmed_utxos)?;
		s.end()
	}
}
