# zkproof/: the ledger transition proven with RISC Zero, verified in the settlement

This folder holds the side system's state-transition program in Rust (`core/`), proves each batch with RISC Zero, and supplies the verifier that the settle leaves run to check the receipt on chain (D-3). No oracle key is involved. Until 2026-10-30 it was `prototype/guest/` ("guest" is RISC Zero's term for the proven program).

**Origin**
- **Written here:** the program (`core/`; `rollup/ledger.py::run_program` runs it natively, the guest in `methods/guest/` proves it), the prover CLI (`host/`) and the Python around it. Until 2026-10-30 `ledger.py` had its own Python copy of the program, kept byte-identical by `difftest.py`.
- **From gsr-stark-verifier's `risc0-succinct/tools`** (imported read-only from the local checkout): the verifier script generator and covenant-mode claim builder.
- **From gsr-tooling** (`projects/gsr-tooling` @ 6bafd3b): `gsr anchor` and `gsr compress`, which shrink the generated verifier (`gsr-bridge/gsrlib/__init__.py::gsr_compress`).
- **RISC Zero:** v3.0.6 with gsr-stark-verifier's `risc0-v3.0.6.patch`, checked out at `projects/risc0-stock`. The guest uses RISC Zero's sha2, k256 and crypto-bigint forks.

**Status (2026-11-04)**
- Q1 is closed on regtest, with the verifier in a separate transaction V at the time. Since D-3 the verifier runs inside the settlement; it passes consensus there on a real seal (below).
- Since gsr-bridge D-34 (proof-only exits), D-38 (instance constants in the leaves) and D-39 (the review 3 fixes) the guest is unchanged (same image ID), but the leaves, and so every `bridge_id` and `pi`, changed; `regtest_one_batch.py` was rerun with a real receipt, now verified inside the settlement (below). Exits without the operator are settlements with a proof of their own: `settle_forced` and `settle_any` have both run with real receipts (below), and `rollup/tests/live_runs.py` covers their cases with the stand-in.
- The verifier pins RISC Zero's stock inner control root `a54dc85a…1f56`. No local recursion program, such as privacy-rollup's `resolve_zk`, is under it.
- Every regtest run proves its batches for real.
- The guest's image ID does not depend on where the folders sit (see "Reproducible image ID").

## Results (measured 2026-10-30/31, Apple M4 Pro, CPU only)

**Branch `scale`:** the guest is the ported one (image `39e4ff42…`, the same as gsr-bridge `scale-monolith`'s
final guest); `difftest.py` passes 51/51. The real proofs and verifier measurements below are branch `main`'s
(image `2f5b61b0…`) and were not redone here; the verifier's size does not depend on the image ID.

**The settlement with the real verifier** (`verifier_leaf.py measure` → `measurements/zkproof_v.json`; remeasured 2026-11-03 after gsr-bridge D-39)

| | Result |
|---|---|
| Settlement of an empty batch, real leaf | **309,975 WU**; settle leaf 79,001 B, of which the verifier is 77,140 B |
| The same with the twin leaf, on a real seal | 310,010 WU. Consensus pass: 1,857,346,974 of 3,097,300,000 varops (60.0%); unrolled script 3,391,691 B (85% of 4 MB) |
| The same with the stand-in | 3,370 WU, so the verifier adds 306,605 WU |

**One batch with a real receipt, verifier in the settlement** (`regtest_one_batch.py`, 2026-11-04, after gsr-bridge D-39 →
`measurements/zkproof_regtest.json`)

| | Result |
|---|---|
| Proof | 667,591 cycles, 1 segment, **181.3 s** wall (104.4 s in the run before; wall time depends on what else the machine runs): segment 156.8 s, lift/join 16.2 s, `identity_sha256_padded` 8.3 s. Peak memory 9.8 GB. Verified natively. |
| Receipt | Claim `0883fdcd…7a12`. Inner control root `a54dc85a…1f56`, as predicted: the leaf regenerated from the receipt equals the one committed at genesis. |
| S1 (operator; 2 deposits, 1 transfer, 1 withdrawal paying bob 30k) | **311,739 WU**. 1,863,008,701 of 3,113,590,000 varops (59.8%). Mined at height 114 under standard policy. |
| Altered S1 | **Both rejected**, by mempool and consensus (`OP_VERIFY`): the receipt of another transition (only the beneficiary differs), and a receipt made under the old root `5edc9538…5b01`. |
| DA | The tree rebuilt from the genesis OP_RETURN and S1's DA blob has S1's root. |

**Exits without the operator, real receipts** (`regtest_one_batch.py exit-prepare` and `exit-finish`, 2026-11-04 →
`measurements/zkproof_exits.json`)

| | `settle_forced` (S2) | `settle_any` (S3) |
|---|---|---|
| Settler | A watcher with no operator key, K blocks after the request | The same watcher, `T_op` blocks after S2 |
| Pays | Carol's whole balance, 50,000 sats, to Carol's L1 address | Alice's whole balance, 150,000 sats, to Alice's L1 address |
| Proof | 404,048 cycles, 1 segment, **93.7 s** wall, peak memory 4.9 GB | 419,506 cycles, 1 segment, **97.2 s** wall, peak memory 4.9 GB |
| Settlement | **311,265 WU**. 1,860,911,481 of 3,109,350,000 varops (59.8%). Mined at height 119 under standard policy | **311,280 WU**. 1,860,807,399 of 3,109,500,000 varops (59.8%). Mined at height 122 under standard policy |
| Too early | Refused, non-BIP68-final: the request is younger than K | Refused, non-BIP68-final: the head is younger than `T_op` |

The watcher rebuilds the tree from what the node serves: genesis's OP_RETURN and the DA item in each settlement's witness. After S3 the same replay gives S3's root.

Earlier runs, with the verifier in a separate transaction V and the freezes (before D-3 and D-34), are at tag
`research-record`: the code they ran and their measurements.

**Other checks**

| | Result |
|---|---|
| Differential test (`difftest.py`, native run vs guest executor) | **28/28 pass**:<br>• 13 valid batches: the guest's journal equals the native pi;<br>• 10 invalid batches: both reject;<br>• 5 inputs only a dishonest prover could give: the guest rejects all of them. |
| Guest cycles | 672,293 for the lifecycle batch S1; 7.5 M (8 segments) for 12 deposits, 5 transfers, 17 withdrawals and 5 requests; 20.6 M (21 segments) for 70 withdrawals. About 0.32 M per BIP 340 verification. |
| Image ID | `2f5b61b0269834a44b0af0962afc65a47f941c96cdc6fb0dab53ccceb9076886` (since 2026-10-30, D-3: one batch per proof, journal = pi). The proofs above were made under `812d9580…0401`; in between, `54b76fb4…a84a` (D-33); before, `1c456dc1…924b` |
| Old root (`verifier_leaf.py old-root` → `measurements/zkproof_old_root_check.json`) | The first run's receipt (2026-10-20, root `5edc9538`, kept in `fixtures/receipt-5edc9538/`), each verifier alone in a leaf: it passes the old verifier (control: 1,851,205,189 varops) and fails both the same verifier with only the root changed and the current one, at the output-globals check early in the verifier (`OP_VERIFY`). |

## How the proof is bound to the settlement

The guest commits `journal = pi`, where `pi = H(bridge_id ‖ th)` (gsr-bridge SPEC §4.6). The settle leaf computes `pi` from the transaction and hashes it: `jd = SHA-256(pi)` is the journal digest inside RISC Zero's `ReceiptClaim`.

So the leaf **derives the claim digest from jd**:
- it uses the covenant-mode claim builder; that costs two tagged hashes;
- no journal goes in the witness.

```
claim = H(H("risc0.ReceiptClaim") ‖ 0^32 ‖ IMAGE_ID ‖ post_halted ‖ H(H("risc0.Output") ‖ jd ‖ 0^32 ‖ 0200) ‖ 0^8 ‖ 0400)
```

The verifier requires the seal's output globals to equal this claim. `IMAGE_ID`, the control ID, the padded-suite control root and the inner control root are leaf constants.

**Leaf layout** (gsr-net Tapleaf 0xc2; `covenants.build_settle`):
1. macro declarations (verifier, then settlement);
2. the settlement checks (gsr-bridge SPEC §4.6), which consume their own witness items and leave `jd` alone above the proof items;
3. the verifier main, anchored and compressed by gsr-tooling (`gsr anchor`, `gsr compress`), which reads the proof items from the bottom of the stack and leaves `01`.

After `covenants.use_side_system(ledger.REQ_LEN, vscript)`, `covenants.Instance` builds one bridge's head leaves around a verifier (`verifier.real_verifier(image_id)`), and with them the deposit and request leaves, which embed `HEAD_ROOT`; `Bridge.genesis` does this once the genesis coin is chosen. `Bridge.proof_items(tr)` supplies the witness items: the stand-in signature by default, the receipt's items in the real runs.

**The twin** measured varops before our own receipt existed. It is the same generator with privacy-rollup's committed `full-joinsplit` receipt constants, plus that receipt's journal digest pushed after `jd` is computed and dropped. It executes the whole settlement on a real seal. The real leaf differs only in 32-byte constants and the missing push/drop: it is 35 B smaller.

## Reproducible image ID

The head's settle leaves embed the image ID, and every head's scriptPubKey commits to them from genesis on, so the ID must not depend on the build machine. Two mechanisms ensure that:
- **`methods/remap-rustc.sh`**, set by `methods/build.rs` for the guest build only. It maps cargo's home to `/cargo`, so no `/Users/...` path reaches the ELF.
- **`methods/guest/vendor/`** holds relative symlinks to the guest's two path dependencies (`bridge-core` and the risc0 checkout). Cargo hashes a path dependency into symbol names relative to the workspace root only when it lies inside it.

Checked: a copy of this folder built in another directory produced the same image ID.

Still assumed: the same toolchain (`rust-toolchain.toml`, the RISC Zero toolchain) and the same layout next to `projects/risc0-stock`.

## Files

| File | |
|---|---|
| `core/src/lib.rs` | The program (`run_program`): account sum tree, transfers, withdrawals, requests, deposits, payouts (`wd_hash`), DA blob, T_rest, th, pi; input parser. |
| `core/examples/ledger.rs` | Native run: prints T_rest, th, pi, the DA blob and the request results. `ledger.py::run_program` calls it (and builds it on first use). |
| `methods/guest` | The guest: `journal(input)` (= pi of one batch) → `commit_slice`. |
| `methods/build.rs`, `remap-rustc.sh`, `guest/vendor/` | Reproducible image ID (above). |
| `host/src/main.rs` | `bridge-host id \| exec <input> \| prove <input> <out>`. `prove` runs segments → lift/join → `identity_sha256_padded`, verifies natively, and writes `receipt.json`, `seal.bin`, `journal.bin` and `stats.json`. |
| `difftest.py` | Differential test: native run against the guest (executor) → `measurements/zkproof_difftest.json` |
| `verifier.py` | The RISC Zero verifier for the bridge's verifier slot (gsr-bridge INTERFACE.md), bound to `pi`: Ekrem's generator in covenant mode, then `gsr anchor` and `gsr compress`; `real_verifier(image_id)`. Not rollup-specific; moved here from gsr-bridge's `bridge/verifier.py` (gsr-bridge D-37) |
| `verifier_leaf.py` | Measures the settlement with the real verifier (real and twin) and runs the old-root check |
| `regtest_one_batch.py` | Regtest runs with real receipts: an operator's settlement, then `settle_forced` and `settle_any` by a watcher |
| `fixtures/receipt-5edc9538/` | The first run's receipt (old inner root), which the verifier must reject |
| `risc0-skip-metal.patch` | Applied to `projects/risc0-stock`: lets the build skip Metal kernels with `RISC0_SKIP_METAL=1` (CPU-only proving). It touches no recursion program. |

## Commands

```sh
cd rollup/zkproof
RISC0_SKIP_METAL=1 cargo build --release -p bridge-host && cargo build --release -p bridge-core --examples
python3 difftest.py                    # ~10 s, executor only
python3 verifier_leaf.py measure       # ~1 min with gsr anchor/compress cached in build/, ~9 min without
python3 verifier_leaf.py old-root      # old receipt against the old and the stock-root verifier
python3 regtest_one_batch.py prepare   # genesis with the real verifier in the settle leaves, 2 deposits, input.bin
/usr/bin/time -l target/release/bridge-host prove build/regtest-real/input.bin build/regtest-real/receipt 2> build/regtest-real/prove-time.txt
python3 regtest_one_batch.py finish    # 2 altered settlements rejected → S1 with the receipt (pays bob) → DA replay
python3 regtest_one_batch.py exit-prepare   # operator gone: tree rebuilt from the node, 2 forced requests, exit-forced.bin, exit-any.bin
/usr/bin/time -l target/release/bridge-host prove build/regtest-real/exit-forced.bin build/regtest-real/receipt-forced 2> build/regtest-real/prove-time-forced.txt
/usr/bin/time -l target/release/bridge-host prove build/regtest-real/exit-any.bin build/regtest-real/receipt-any 2> build/regtest-real/prove-time-any.txt
python3 regtest_one_batch.py exit-finish    # S2 settle_forced pays carol → S3 settle_any pays alice → DA replay
```

The regtest node is private (gsr-net binary, `-acceptnonstdtxn=0`), ports 28843/28844. `regtest_all_runs.py`, which replayed `live_runs.py`'s scenarios with a real proof per settlement (`measurements/zkproof_live_*.json`), was removed with the freezes it exercised (D-34; in git at tag `research-record`).

**capnp.** The gsr and gsr-net `bitcoin-cli` and `test_bitcoin` builds link Homebrew's capnp 1.2.0, which Homebrew has replaced with 1.5.0. Neither uses IPC here, so the runs set `DYLD_LIBRARY_PATH` to `rollup/build/capnp-shim` (the top-level README makes it): 1.2.0-named symlinks to the 1.5.0 dylibs. The old-root control reproduces the 2026-10-20 varops exactly under the shim.

`finish` stops early if any of these fails:
- the receipt's image is not this guest's;
- its journal is not pi;
- the verifier regenerated from the real receipt is not the one in the settle leaves since genesis. That catches a wrong control-root prediction.

## Differences from ledger.py

Every difference makes the guest stricter, and only for inputs that `ledger.py` never builds, because it owns its tree:
- Leaf indices must be strictly ascending and below 2^D.
- Account keys must be distinct.
- Deposit and request records must be exactly 100 and 179 B. The settlement leaf enforces the same sizes.
- The input may not have trailing bytes.

Python exceptions (KeyError, overflow) are rejections in the guest. BIP 340 is written out on k256 arithmetic, because k256's `schnorr::Signature` also rejects r = 0 and s = 0, which BIP 340 allows.

## What remains

1. **Q2 audit items found here**:
   - **Phantom leaves in the ledger.** `ledger.AccountTree.set` accepts an index ≥ 2^D. Such a leaf counts in `total()` but not in the root. Harmless in `ledger.py`, but a guest without the range check would let a prover hide balance. The guest checks the range.
   - **New script code to review:** the settle leaf's `pi` binding (`covenants.build_settle`) and `BridgeStatement`.
   - **Toolchain pinning.** The image ID no longer depends on paths, but other machines must use the same toolchains; a containerised build would pin them.
2. **Scaling, not needed for the PoC.** The guest rebuilds the whole tree from all leaves, which costs n·D hashes. At D = 24 and 1 M accounts that is infeasible. Production needs Merkle-path witnesses and an index for `by_pk` lookups.
