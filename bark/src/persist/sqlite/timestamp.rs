use rusqlite::ToSql;
use rusqlite::types::{FromSql, FromSqlError, FromSqlResult, ToSqlOutput, ValueRef};

/// A [jiff::Timestamp] stored as UTC text: `YYYY-MM-DD HH:MM:SS.fff+00:00`
///
/// Text without an offset is read as UTC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SqliteTimestamp(pub jiff::Timestamp);

impl ToSql for SqliteTimestamp {
	fn to_sql(&self) -> rusqlite::Result<ToSqlOutput<'_>> {
		let text = self.0.strftime("%Y-%m-%d %H:%M:%S%.f+00:00").to_string();
		Ok(ToSqlOutput::from(text))
	}
}

impl FromSql for SqliteTimestamp {
	fn column_result(value: ValueRef<'_>) -> FromSqlResult<Self> {
		let text = value.as_str()?;
		if let Ok(ts) = text.parse::<jiff::Timestamp>() {
			return Ok(SqliteTimestamp(ts));
		}
		let datetime = text.parse::<jiff::civil::DateTime>()
			.map_err(|e| FromSqlError::Other(Box::new(e)))?;
		let ts = jiff::tz::Offset::UTC.to_timestamp(datetime)
			.map_err(|e| FromSqlError::Other(Box::new(e)))?;
		Ok(SqliteTimestamp(ts))
	}
}

#[cfg(test)]
mod test {
	use rusqlite::types::Value;

	use super::*;

	fn read(text: &str) -> jiff::Timestamp {
		SqliteTimestamp::column_result(ValueRef::Text(text.as_bytes())).unwrap().0
	}

	#[test]
	fn writes_the_format_rusqlite_chrono_wrote() {
		let ts = SqliteTimestamp("2026-11-19T19:10:04.123Z".parse().unwrap());
		let out = ts.to_sql().unwrap();
		assert_eq!(out, ToSqlOutput::Owned(Value::Text("2026-11-19 19:10:04.123+00:00".into())));
	}

	#[test]
	fn reads_rows_written_by_rusqlite_chrono() {
		let expected = "2026-11-19T19:10:04.123456789Z".parse::<jiff::Timestamp>().unwrap();
		assert_eq!(read("2026-11-19 19:10:04.123456789+00:00"), expected);
	}

	#[test]
	fn reads_column_defaults_without_offset_as_utc() {
		let expected = "2026-11-19T19:10:04.123Z".parse::<jiff::Timestamp>().unwrap();
		assert_eq!(read("2026-11-19 19:10:04.123"), expected);
	}
}
