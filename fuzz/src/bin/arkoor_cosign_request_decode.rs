//! Fuzz the real wire decoder for `request_arkoor_cosign` (anonymously reachable).
//!
//! The server handler (server/src/rpcserver/ark.rs) receives a
//! `protos::ArkoorPackageCosignRequest` that tonic has prost-decoded off the
//! wire, then runs `ArkoorPackageCosignRequest::<VtxoId>::try_from` (the
//! conversion in server-rpc/src/convert.rs, which maps each part through the
//! per-part `TryFrom<protos::ArkoorCosignRequest>` — input vtxo id, cosign
//! attestation, user pub nonces, destination outputs).
//!
//! This follows the same path: prost-decode the fuzz bytes into the proto
//! message, then run the domain `TryFrom`. Both the protobuf decode (prost,
//! fuzzed upstream) and Bark's conversion are exercised end-to-end. A
//! decode/convert `Err` is a normal rejection; only a panic is a finding.

use honggfuzz::fuzz;
use prost::Message;

use ark::VtxoId;
use ark::arkoor::package::ArkoorPackageCosignRequest;
use server_rpc::protos::ArkoorPackageCosignRequest as ProtoArkoorPackageCosignRequest;

fn main() {
	loop {
		fuzz!(|data| {
			bark_fuzz::harness::guard("arkoor_cosign_request_decode", data, do_test);
		});
	}
}

fn do_test(data: &[u8]) {
	if let Ok(proto) = ProtoArkoorPackageCosignRequest::decode(data) {
		let _ = ArkoorPackageCosignRequest::<VtxoId>::try_from(proto);
	}
}
