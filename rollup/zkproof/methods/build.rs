use std::{env, path::PathBuf};

fn main() {
    // risc0-build drops CARGO_* variables but passes the rest to the guest's cargo, so the wrapper and its
    // cargo-home root reach the guest build (and only it: this process's env is not the host's).
    let methods = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let canon = |p: PathBuf| p.canonicalize().unwrap().display().to_string();
    let cargo_home = env::var("CARGO_HOME")
        .unwrap_or_else(|_| format!("{}/.cargo", env::var("HOME").unwrap()));
    env::set_var("RUSTC_WRAPPER", canon(methods.join("remap-rustc.sh")));
    env::set_var("ZKPROOF_REMAP_CARGO_HOME", canon(PathBuf::from(cargo_home)));
    risc0_build::embed_methods();
}
