//! Scheduled delegated refreshes.
//!
//! The wallet keeps a delegated refresh scheduled for every spendable VTXO,
//! before its expiry, so an offline wallet still gets its VTXOs refreshed.
//! An online wallet refreshes them itself first, in the must-refresh window.
//!
//! The [planner] decides what the server should hold; it is pure and tested
//! on its own.

pub mod planner;

pub use planner::{
	PlannedParticipation, PendingParticipation, PlanVtxo, PlannerConfig, RefreshRequest,
	RefreshSchedule, WalletSnapshot, plan,
};
