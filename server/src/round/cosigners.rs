//! Cosigners in a round attempt.
//!
//! Each cosigner gets a session per attempt. Its session key joins the tree's
//! global cosign pubkeys next to the server's, so the tree can't be finished
//! without its partial signatures.

use std::collections::HashSet;
use std::panic::AssertUnwindSafe;
use std::sync::Arc;

use bitcoin::secp256k1::PublicKey;
use futures::FutureExt;
use futures::future::join_all;
use tokio::task::JoinSet;
use tracing::{debug, warn};

use ark::musig::{self, AggregatedNonce, PartialSignature, PublicNonce};
use ark::tree::signed::UnsignedVtxoTree;
use snot_protocol::protocol::CosignResponse;

use crate::Server;
use crate::cosigners::{self, Cosigner};
use crate::telemetry::TimedRoundStep;

/// Dropped before it signed, the session is ended at its cosigner.
pub struct CosignerSession {
	pub cosigner: Arc<Cosigner>,
	/// The session's ephemeral key, one of the tree's global cosign pubkeys.
	pub session_pubkey: PublicKey,
	pub pub_nonces: Vec<PublicNonce>,
	pub part_sigs: CosignerPartSigs,
}

impl Drop for CosignerSession {
	/// Otherwise the cosigner holds its key until its session ttl runs out.
	/// Best effort and off the round's path; a failure doesn't count against
	/// the cosigner.
	fn drop(&mut self) {
		if matches!(self.part_sigs, CosignerPartSigs::Signed { .. }) {
			return;
		}
		// unit tests drop sessions outside a runtime
		let Ok(runtime) = tokio::runtime::Handle::try_current() else {
			return;
		};
		let cosigner = self.cosigner.clone();
		let session = self.session_pubkey;
		runtime.spawn(async move {
			match cosigner.abort(musig::pubkey_to(session)).await {
				Ok(()) => debug!("Ended session {} at cosigner {}", session, cosigner.pubkey),
				Err(e) => warn!("Failed to end session {} at cosigner {}: {:#}",
					session, cosigner.pubkey, e,
				),
			}
		});
	}
}

pub enum CosignerPartSigs {
	Pending,
	Signed(Vec<PartialSignature>),
	Failed,
}

/// Opens a session at every cosigner that takes part in the round. A
/// cosigner that fails leaves `participating` for the rest of the round.
///
/// `pubkeys_in_use` are the tree's cosign pubkeys so far; a session key may
/// not repeat one of them.
pub async fn open_sessions(
	srv: &Server,
	participating: &mut Vec<PublicKey>,
	pubkeys_in_use: &HashSet<PublicKey>,
	nb_nonces: usize,
	round_step: TimedRoundStep,
) -> Vec<CosignerSession> {
	let Some(ref cosigners) = srv.cosigners else {
		return Vec::new();
	};

	// A cosigner whose retry delay passed since the round started doesn't
	// join it: the cosigners a participation finds in one attempt are
	// all it may find in the next.
	let pubkeys = participating.clone();
	let opened = join_all(pubkeys.iter().map(async |pubkey| {
		let (cosigner, session) = cosigners.open_session(*pubkey, nb_nonces).await?;
		Ok::<_, anyhow::Error>(CosignerSession {
			cosigner,
			session_pubkey: musig::pubkey_from(session.session_pubkey),
			pub_nonces: session.nonces,
			part_sigs: CosignerPartSigs::Pending,
		})
	})).await;

	let mut session_pubkeys = HashSet::new();
	let mut ret = Vec::with_capacity(opened.len());
	for (cosigner, res) in pubkeys.into_iter().zip(opened) {
		// a session refused here is ended as it is dropped
		let res = res.and_then(|s| {
			if s.pub_nonces.len() != nb_nonces {
				bail!("cosigner at {} sent {} nonces, asked for {}",
					s.cosigner.domain, s.pub_nonces.len(), nb_nonces,
				);
			}
			if pubkeys_in_use.contains(&s.session_pubkey)
				|| !session_pubkeys.insert(s.session_pubkey)
			{
				bail!("session key {} is already a cosign pubkey of the tree", s.session_pubkey);
			}
			Ok(s)
		});
		match res {
			Ok(s) => ret.push(s),
			Err(e) => {
				crate::server_rslog!(CosignerFailed, round_step,
					cosigner, error: format!("failed to open a session: {:#}", e),
				);
				cosigners.failed(cosigner);
				participating.retain(|pk| *pk != cosigner);
			},
		}
	}
	ret
}

/// Tells the server which cosigners signed the attempt and which failed it.
pub fn report_sessions(srv: &Server, sessions: &[CosignerSession]) {
	let Some(ref cosigners) = srv.cosigners else {
		return;
	};
	for session in sessions {
		match session.part_sigs {
			CosignerPartSigs::Signed(_) => cosigners.signed(session.cosigner.pubkey),
			CosignerPartSigs::Failed | CosignerPartSigs::Pending => {
				cosigners.failed(session.cosigner.pubkey);
			},
		}
	}
}

/// Asks every cosigner to sign all internal nodes of the tree. The task
/// output carries the session's index.
pub fn start_cosigning(
	sessions: &[CosignerSession],
	tree: &UnsignedVtxoTree,
	agg_nonces: &[AggregatedNonce],
) -> JoinSet<(usize, anyhow::Result<CosignResponse>)> {
	let mut ret = JoinSet::new();
	if sessions.is_empty() {
		return ret;
	}

	let req = Arc::new(cosigners::cosign_request(tree, agg_nonces));
	for (idx, session) in sessions.iter().enumerate() {
		let req = req.clone();
		let cosigner = session.cosigner.clone();
		let session_pubkey = musig::pubkey_to(session.session_pubkey);
		ret.spawn(async move {
			// a panic over a cosigner's answer must not reach the round coordinator
			let res = AssertUnwindSafe(cosigner.cosign(session_pubkey, &req)).catch_unwind().await
				.unwrap_or_else(|_| Err(anyhow!("cosign request panicked")));
			(idx, res)
		});
	}
	ret
}
