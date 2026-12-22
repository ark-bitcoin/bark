//! Cosigners that sign round trees next to the server.

use std::{fmt, io, slice};

use bitcoin::secp256k1::PublicKey;

use crate::encode::{ProtocolDecodingError, ProtocolEncoding, ReadExt, WriteExt};

const STRATEGY_UNRESTRICTED: u8 = 0x00;
const STRATEGY_REQUIRE_ONE: u8 = 0x01;

/// The cosigners that have to sign a round before a delegated
/// participation forfeits its inputs to it.
///
/// In JSON it reads `{ "type": "unrestricted" }` or
/// `{ "type": "require-one", "cosigner": "<pubkey>" }`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
#[non_exhaustive]
pub enum CosignerStrategy {
	/// Requires no cosigner: any round the server runs will do.
	#[default]
	Unrestricted,
	/// Requires this cosigner to sign.
	RequireOne {
		cosigner: PublicKey,
	},
}

/// What a [CosignerStrategy] asks of its cosigners, without naming them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum CosignerStrategyKind {
	/// No cosigner.
	Unrestricted,
	/// One cosigner, which has to sign.
	RequireOne,
}

impl fmt::Display for CosignerStrategyKind {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		match self {
			CosignerStrategyKind::Unrestricted => f.write_str("unrestricted"),
			CosignerStrategyKind::RequireOne => f.write_str("require-one"),
		}
	}
}

/// The cosigners given don't fit the kind of strategy.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub struct InvalidCosignerCount {
	pub kind: CosignerStrategyKind,
	/// The fewest cosigners the strategy takes.
	pub min: usize,
	/// The most cosigners the strategy takes, if it has a limit.
	pub max: Option<usize>,
	pub got: usize,
}

impl fmt::Display for InvalidCosignerCount {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		let InvalidCosignerCount { kind, min, max, got } = self;
		match max {
			Some(0) => write!(f, "the {kind} cosigner strategy takes no cosigners, got {got}"),
			Some(1) if *min == 1 => {
				write!(f, "the {kind} cosigner strategy takes exactly one cosigner, got {got}")
			},
			Some(max) if max == min => {
				write!(f, "the {kind} cosigner strategy takes exactly {max} cosigners, got {got}")
			},
			Some(max) => {
				write!(f, "the {kind} cosigner strategy takes {min} to {max} cosigners, got {got}")
			},
			None => {
				write!(f, "the {kind} cosigner strategy takes {min} or more cosigners, got {got}")
			},
		}
	}
}

impl CosignerStrategy {
	/// The strategy of the given kind over `cosigners`.
	pub fn new(
		kind: CosignerStrategyKind,
		cosigners: &[PublicKey],
	) -> Result<CosignerStrategy, InvalidCosignerCount> {
		match (kind, cosigners) {
			(CosignerStrategyKind::Unrestricted, []) => Ok(CosignerStrategy::Unrestricted),
			(CosignerStrategyKind::Unrestricted, _) => {
				Err(InvalidCosignerCount { kind, min: 0, max: Some(0), got: cosigners.len() })
			},
			(CosignerStrategyKind::RequireOne, [cosigner]) => {
				Ok(CosignerStrategy::RequireOne { cosigner: *cosigner })
			},
			(CosignerStrategyKind::RequireOne, _) => {
				Err(InvalidCosignerCount { kind, min: 1, max: Some(1), got: cosigners.len() })
			},
		}
	}

	pub fn kind(&self) -> CosignerStrategyKind {
		match self {
			CosignerStrategy::Unrestricted => CosignerStrategyKind::Unrestricted,
			CosignerStrategy::RequireOne { .. } => CosignerStrategyKind::RequireOne,
		}
	}

	/// Whether the strategy requires no cosigner.
	pub fn is_unrestricted(&self) -> bool {
		matches!(self, CosignerStrategy::Unrestricted)
	}

	/// Every cosigner the strategy names.
	pub fn cosigners(&self) -> &[PublicKey] {
		match self {
			CosignerStrategy::Unrestricted => &[],
			CosignerStrategy::RequireOne { cosigner } => slice::from_ref(cosigner),
		}
	}

	/// Whether the cosigners for which `signed` holds meet the strategy.
	pub fn is_satisfied_by(&self, signed: impl Fn(&PublicKey) -> bool) -> bool {
		match self {
			CosignerStrategy::Unrestricted => true,
			CosignerStrategy::RequireOne { cosigner } => signed(cosigner),
		}
	}
}

impl fmt::Display for CosignerStrategy {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		match self {
			CosignerStrategy::Unrestricted => f.write_str("unrestricted"),
			CosignerStrategy::RequireOne { cosigner } => write!(f, "require-one({})", cosigner),
		}
	}
}

impl ProtocolEncoding for CosignerStrategy {
	fn encode<W: io::Write + ?Sized>(&self, w: &mut W) -> Result<(), io::Error> {
		match self {
			CosignerStrategy::Unrestricted => w.emit_u8(STRATEGY_UNRESTRICTED),
			CosignerStrategy::RequireOne { cosigner } => {
				w.emit_u8(STRATEGY_REQUIRE_ONE)?;
				cosigner.encode(w)
			},
		}
	}

	fn decode<R: io::Read + ?Sized>(r: &mut R) -> Result<Self, ProtocolDecodingError> {
		match r.read_u8()? {
			STRATEGY_UNRESTRICTED => Ok(CosignerStrategy::Unrestricted),
			STRATEGY_REQUIRE_ONE => Ok(CosignerStrategy::RequireOne {
				cosigner: PublicKey::decode(r)?,
			}),
			t => Err(ProtocolDecodingError::invalid(
				format!("unknown cosigner strategy {:#04x}", t),
			)),
		}
	}
}

#[cfg(test)]
mod test {
	use std::str::FromStr;

	use super::*;

	#[test]
	fn require_one() {
		let pk = PublicKey::from_str(
			"02bbaeff9dc50394a21886a2cf2018fce2e3a215032ba4f0ff9bb7b37c52614605",
		).unwrap();
		let strategy = CosignerStrategy::RequireOne { cosigner: pk };
		assert_eq!(strategy.cosigners(), &[pk]);
		assert!(strategy.is_satisfied_by(|c| *c == pk));
		assert!(!strategy.is_satisfied_by(|_| false));
		assert_eq!(strategy.to_string(), format!("require-one({})", pk));

		let bytes = strategy.serialize();
		assert_eq!(bytes.len(), 34);
		assert_eq!(CosignerStrategy::deserialize(&bytes).unwrap(), strategy);
		let mut unknown = bytes.clone();
		unknown[0] = 0x02;
		CosignerStrategy::deserialize(&unknown).expect_err("unknown strategy");
		let mut trailing = bytes.clone();
		trailing.push(0);
		CosignerStrategy::deserialize(&trailing).expect_err("trailing byte");
		CosignerStrategy::deserialize(&bytes[..33]).expect_err("cut off");
		CosignerStrategy::deserialize(&[]).expect_err("empty");

		let json = serde_json::to_string(&strategy).unwrap();
		assert_eq!(json, format!(r#"{{"type":"require-one","cosigner":"{}"}}"#, pk));
		assert_eq!(serde_json::from_str::<CosignerStrategy>(&json).unwrap(), strategy);

		let kind = CosignerStrategyKind::RequireOne;
		assert_eq!(strategy.kind(), kind);
		assert_eq!(kind.to_string(), "require-one");
		assert_eq!(CosignerStrategy::new(kind, &[pk]).unwrap(), strategy);
		let err = CosignerStrategy::new(kind, &[pk, pk]).unwrap_err();
		assert_eq!(err.to_string(),
			"the require-one cosigner strategy takes exactly one cosigner, got 2");
		CosignerStrategy::new(kind, &[]).expect_err("no cosigner");
	}

	#[test]
	fn unrestricted() {
		let pk = PublicKey::from_str(
			"02bbaeff9dc50394a21886a2cf2018fce2e3a215032ba4f0ff9bb7b37c52614605",
		).unwrap();
		let strategy = CosignerStrategy::Unrestricted;
		assert_eq!(CosignerStrategy::default(), strategy);
		assert!(strategy.is_unrestricted());
		assert!(!CosignerStrategy::RequireOne { cosigner: pk }.is_unrestricted());
		assert!(strategy.cosigners().is_empty());
		assert!(strategy.is_satisfied_by(|_| false));
		assert_eq!(strategy.to_string(), "unrestricted");

		let bytes = strategy.serialize();
		assert_eq!(bytes, [0x00]);
		assert_eq!(CosignerStrategy::deserialize(&bytes).unwrap(), strategy);
		CosignerStrategy::deserialize(&[0x00, 0x00]).expect_err("trailing byte");

		let json = serde_json::to_string(&strategy).unwrap();
		assert_eq!(json, r#"{"type":"unrestricted"}"#);
		assert_eq!(serde_json::from_str::<CosignerStrategy>(&json).unwrap(), strategy);

		let kind = CosignerStrategyKind::Unrestricted;
		assert_eq!(strategy.kind(), kind);
		assert_eq!(kind.to_string(), "unrestricted");
		assert_eq!(CosignerStrategy::new(kind, &[]).unwrap(), strategy);
		let err = CosignerStrategy::new(kind, &[pk]).unwrap_err();
		assert_eq!(err.to_string(), "the unrestricted cosigner strategy takes no cosigners, got 1");
	}
}
