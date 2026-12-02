use std::error::Error;

use bytes::BytesMut;
use tokio_postgres::types::{to_sql_checked, FromSql, IsNull, ToSql, Type};

/// Microseconds from the Unix epoch to 2000-01-01 00:00:00 UTC.
const PG_EPOCH_MICROS: i64 = 946_684_800_000_000;

/// A [jiff::Timestamp] stored as a postgres `timestamptz`
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct PgTimestamp(pub jiff::Timestamp);

impl<'a> FromSql<'a> for PgTimestamp {
	fn from_sql(_: &Type, raw: &[u8]) -> Result<Self, Box<dyn Error + Sync + Send>> {
		let pg_micros = i64::from_be_bytes(raw.try_into()?);
		let micros = pg_micros.checked_add(PG_EPOCH_MICROS)
			.ok_or("timestamp too large to decode")?;
		Ok(PgTimestamp(jiff::Timestamp::from_microsecond(micros)?))
	}

	fn accepts(ty: &Type) -> bool {
		*ty == Type::TIMESTAMPTZ
	}
}

impl ToSql for PgTimestamp {
	fn to_sql(&self, _: &Type, w: &mut BytesMut) -> Result<IsNull, Box<dyn Error + Sync + Send>> {
		let pg_micros = self.0.as_microsecond().checked_sub(PG_EPOCH_MICROS)
			.ok_or("timestamp too large to transmit")?;
		w.extend_from_slice(&pg_micros.to_be_bytes());
		Ok(IsNull::No)
	}

	fn accepts(ty: &Type) -> bool {
		*ty == Type::TIMESTAMPTZ
	}

	to_sql_checked!();
}

#[cfg(test)]
mod test {
	use super::*;

	#[test]
	fn pg_epoch_encodes_as_zero() {
		let ts = PgTimestamp("2000-01-01T00:00:00Z".parse().unwrap());
		let mut buf = BytesMut::new();
		ts.to_sql(&Type::TIMESTAMPTZ, &mut buf).unwrap();
		assert_eq!(&buf[..], &0i64.to_be_bytes());
	}

	#[test]
	fn round_trip_truncates_to_microseconds() {
		let ts = PgTimestamp("2026-11-19T19:10:04.123456789Z".parse().unwrap());
		let mut buf = BytesMut::new();
		ts.to_sql(&Type::TIMESTAMPTZ, &mut buf).unwrap();
		let decoded = PgTimestamp::from_sql(&Type::TIMESTAMPTZ, &buf).unwrap();
		assert_eq!(decoded.0, "2026-11-19T19:10:04.123456Z".parse::<jiff::Timestamp>().unwrap());
	}
}
