//! gsr-bridge/v1 transition guest. Input frames: one batch (`bridge_core::parse`), then the host's lift_x hints (32-byte
//! y coordinates, `bridge_core::hints`). Journal: pi, whose SHA-256 the settle leaf computes as the journal digest.
//! An invalid batch, or a wrong hint, panics: no receipt exists for it.
use risc0_zkvm::guest::env;

fn main() {
    let input = env::read_frame();
    let hints: Vec<[u8; 32]> = env::read_frame().chunks_exact(32).map(|c| c.try_into().unwrap()).collect();
    let journal = bridge_core::journal(&input, &hints).unwrap_or_else(|r| panic!("rejected: {}", r.0));
    env::commit_slice(&journal);
}
