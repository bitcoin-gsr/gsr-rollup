//! gsr-bridge/v1 transition guest. Input frame: one batch (`bridge_core::parse`). Journal: pi, whose SHA-256 the
//! settle leaf computes as the journal digest. An invalid batch panics: no receipt exists for it.
use risc0_zkvm::guest::env;

fn main() {
    let input = env::read_frame();
    let journal = bridge_core::journal(&input).unwrap_or_else(|r| panic!("rejected: {}", r.0));
    env::commit_slice(&journal);
}
