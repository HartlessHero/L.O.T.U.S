#![no_main]

use libfuzzer_sys::fuzz_target;
use lotus_core::{
    AgentAuthProof, SignedAgentRequest, SignedExecRequest, SignedProposalRequest,
    SignedProxyRequest,
};

fuzz_target!(|data: &[u8]| {
    let _ = serde_json::from_slice::<SignedAgentRequest>(data);
    let _ = serde_json::from_slice::<SignedExecRequest>(data);
    let _ = serde_json::from_slice::<SignedProxyRequest>(data);
    let _ = serde_json::from_slice::<SignedProposalRequest>(data);
    let _ = serde_json::from_slice::<AgentAuthProof>(data);
});
