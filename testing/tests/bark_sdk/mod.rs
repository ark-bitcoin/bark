//! Integration tests that exercise the bark Rust SDK (the `bark-wallet`
//! crate's public API) directly, rather than driving the `bark` CLI binary
//! as a subprocess.
//!
//! These tests must NOT be included in the backward-compat job
//! (`compat-bark-0.1.4` in `.gitlab/tests.yml`), which substitutes an older
//! `bark` binary via `BARK_EXEC` — the substitution has no effect on tests
//! that link against the current `bark-wallet` crate, so running them in
//! that mode would silently test the current code under a "compat" label.

mod arkoor;
mod balance;
mod board;
mod cosigners;
mod exit;
mod htlc;
mod import;
mod lightning;
mod mailbox;
mod offboard;
mod payment_request;
mod recovery;
mod refresh_schedule;
mod round;
mod vtxo_lock;
