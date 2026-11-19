#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MailboxAuthorizationExpired {
	pub expiry: jiff::Timestamp,
	pub now: jiff::Timestamp,
	pub late_by_secs: i64,
}
impl_slog!(MailboxAuthorizationExpired, TRACE, "mailbox authorization expired");
