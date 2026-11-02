//! The guest images: the bridge transition (`BRIDGE_TRANSITION_ELF`, `BRIDGE_TRANSITION_ID`) and the shared verifier's
//! aggregation (`AGGREGATE_ELF`, `AGGREGATE_ID`).
include!(concat!(env!("OUT_DIR"), "/methods.rs"));
