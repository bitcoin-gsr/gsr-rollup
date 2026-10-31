#!/bin/sh
# rustc wrapper for the guest build only (set by build.rs): maps cargo's home to a fixed name, so no machine
# path reaches the guest ELF. Together with the relative path dependencies in guest/vendor/, the image ID
# depends only on the sources and toolchains.
rustc="$1"
shift
exec "$rustc" "$@" --remap-path-prefix="$ZKPROOF_REMAP_CARGO_HOME=/cargo"
