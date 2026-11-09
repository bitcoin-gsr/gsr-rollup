# zkproof/: the ledger transition proven with RISC Zero, verified in the settlement

This folder holds the side system's state-transition program in Rust (`core/`), proves each batch with RISC Zero, and supplies the verifier that the settle leaves run to check the receipt on chain (D-3). No oracle key is involved. Until 2026-10-30 it was `prototype/guest/` ("guest" is RISC Zero's term for the proven program).

**Origin**
- **Written here:** the program (`core/`; `rollup/ledger.py::run_program` runs it natively, the guest in `methods/guest/` proves it), the prover CLI (`host/`) and the Python around it. Until 2026-10-30 `ledger.py` had its own Python copy of the program, kept byte-identical by `difftest.py`.
- **From gsr-stark-verifier's `risc0-succinct/tools`** (imported read-only from the local checkout): the verifier script generator and covenant-mode claim builder.
- **From gsr-tooling** (`projects/gsr-tooling` @ 6bafd3b): `gsr anchor` and `gsr compress`, which shrink the generated verifier (`gsr-bridge/gsrlib/__init__.py::gsr_compress`).
- **RISC Zero:** v3.0.6 with gsr-stark-verifier's `risc0-v3.0.6.patch`, checked out at `projects/risc0-stock`; the guest builds against it (`methods/guest/vendor/`). The host and the guest builder use `projects/risc0-param`, the same checkout with the patch for the final proof's FRI parameters (below), which leaves the guest unchanged. The guest uses RISC Zero's sha2, k256 and crypto-bigint forks.

**Status (2026-11-04)**
- Q1 is closed on regtest, with the verifier in a separate transaction V at the time. Since D-3 the verifier runs inside the settlement; it passes consensus there on a real seal (below).
- Since gsr-bridge D-34 (proof-only exits), D-38 (instance constants in the leaves) and D-39 (the review 3 fixes) the guest is unchanged (same image ID), but the leaves, and so every `bridge_id` and `pi`, changed; `regtest_one_batch.py` was rerun with a real receipt, now verified inside the settlement (below). Exits without the operator are settlements with a proof of their own: `settle_forced` and `settle_any` have both run with real receipts (below), and `rollup/tests/live_runs.py` covers their cases with the stand-in.
- The verifier pins RISC Zero's stock inner control root `a54dc85a…1f56`. No local recursion program, such as privacy-rollup's `resolve_zk`, is under it.
- Every regtest run proves its batches for real.
- The guest's image ID does not depend on where the folders sit (see "Reproducible image ID").

## Results (branch `scale`, with the final proof's FRI parameters; measured 2026-11-02, again 2026-11-09 after gsr-bridge D-39 (review 3 fixes), the regtest runs with Metal receipts, Apple M4 Pro; `main`'s values in parentheses)

The guest is the ported one (image `39e4ff42…`, the same as gsr-bridge `scale-monolith`'s final guest) and the
final proof uses the FRI parameters below.

**The settlement with the real verifier** (`verifier_leaf.py measure` → `measurements/zkproof_v.json`; remeasured 2026-11-09 after gsr-bridge D-39)

| | Result |
|---|---|
| Settlement of an empty batch, real leaf | **172,024 WU** (309,975); settle leaf 79,164 B, of which the verifier is 77,303 B (77,140); proof 283 items, 90,636 B (762, 227,724 B) |
| The same with the twin leaf, on this guest's seal under those parameters (`fixtures/fri-params/`) | 172,059 WU. Consensus pass: 1,129,108,753 of 1,717,790,000 varops (65.7%); unrolled script 2,300,677 B (58% of 4 MB) |
| The same with the stand-in | 3,401 WU, so the verifier adds **168,623 WU** (306,605). The shared leaves (below) add 64 WU to every settlement: a deeper control block and `CERT_ROOT` in the config |

**One batch with a real receipt, verifier in the settlement** (`regtest_one_batch.py`, 2026-11-03 →
`measurements/zkproof_regtest.json`)

| | Result |
|---|---|
| Proof | 370,949 cycles, 1 segment, **64.6 s** wall on Metal at 10 threads: segment 16.4 s, lift/join 2.4 s, the final proof 45.8 s on the CPU (with its 28-bit grinding search, whose time varies from run to run: 21–165 s, [below](#proving-on-the-apple-gpu-branch-scale)). Peak memory 5.1 GB. Verified natively under the final proof's parameters; fails under stock parameters (the host checks both). |
| Receipt | Claim `1d659f27…0151`, suite `sha-256-padded-t26`. Inner control root `a54dc85a…1f56`, as predicted: the leaf regenerated from the receipt equals the one committed at genesis. |
| S1 (operator; 2 deposits, 1 transfer, 1 withdrawal paying bob 30k) | **173,755 WU** (311,739). 1,134,796,814 of 1,733,750,000 varops (65.5%). Mined at height 114 under standard policy. |
| Altered S1 | **All four rejected**, by mempool and consensus (`OP_VERIFY`): the receipt of another transition (only the beneficiary differs); the same batch's stock-parameter receipt; this receipt with the proof-of-work nonce + 1; a receipt made under the old root `5edc9538…5b01`. |
| DA | The tree rebuilt from the genesis OP_RETURN and S1's DA blob has S1's root. |

**Exits without the operator, real receipts** (`regtest_one_batch.py exit-prepare` and `exit-finish`, 2026-11-09, `main`'s values in parentheses →
`measurements/zkproof_exits.json`)

| | `settle_forced` (S2) | `settle_any` (S3) |
|---|---|---|
| Settler | A watcher with no operator key, K blocks after the request | The same watcher, `T_op` blocks after S2 |
| Pays | Carol's whole balance, 50,000 sats, to Carol's L1 address | Alice's whole balance, 150,000 sats, to Alice's L1 address |
| Proof | 313,741 cycles, 1 segment, **48.1 s** wall on Metal, peak memory 5.1 GB | 314,282 cycles, 1 segment, **42.7 s** wall on Metal, peak memory 5.1 GB |
| Settlement | **173,280 WU** (311,265). 1,132,585,894 of 1,729,500,000 varops (65.5%). Mined at height 119 under standard policy | **173,278 WU** (311,280). 1,132,573,578 of 1,729,480,000 varops (65.5%). Mined at height 122 under standard policy |
| Too early | Refused, non-BIP68-final: the request is younger than K | Refused, non-BIP68-final: the head is younger than `T_op` |

The watcher rebuilds the tree from what the node serves: genesis's OP_RETURN and the DA item in each settlement's witness. After S3 the same replay gives S3's root.

**The shared verifier transaction V with real proofs** (`regtest_shared.py`, 2026-11-09 →
`measurements/zkproof_shared.json`; gsr-bridge SPEC §5.1)

Two bridges, each with its own leaves and certificate root, settle one batch each without a verifier of their own: one aggregation receipt, checked
once in V, certifies both claims `H(image_id ‖ pi)`, and each settlement spends its 330-sat certificate.

| | Result |
|---|---|
| Proof | Bridge A's batch (369,437 cycles) and bridge B's (303,840) proven succinct in 18 s each; the aggregation guest (`aggregate.rs`, image `9862e642…`, the same as the monolith's; 18,337 cycles) with both receipts as assumptions in 9.5 s; its final proof in 121.9 s (the grinding search). **168.5 s** wall on Metal at 10 threads, peak memory 5.1 GB. Verified natively under the final proof's parameters. |
| Receipt | Claim `52444cc7…8129`, journal `claim_A ‖ claim_B`. The verifier regenerated from it equals the one in V's leaves, which were fixed (with VERIFY_ROOT, so in both bridges' ids) before any proof existed. |
| V (`verify2`: G_v in; two certificates and the change out) | **169,913 WU**. 1,126,162,100 of 1,698,630,000 varops (66.3%). Leaf 77,594 B, of which the verifier is 77,303 B; proof 283 items, 90,636 B. Mined at height 116 under standard policy. |
| S_A, S_B (`settle_op_shared`) | **6,310 WU** for S_A (2 deposits, 1 transfer, 1 withdrawal: S1's batch above, which weighs 173,755 WU with its own verifier) and **5,512 WU** for S_B (1 deposit, 1 withdrawal). 15.9M and 13.1M varops. Mined at heights 117 and 118. |
| Altered | **All three rejected**, by mempool and consensus: V with the two claims swapped and V with one claim altered (the verifier's claim check, `OP_VERIFY`); S_A with bridge B's certificate (`OP_EQUALVERIFY`). |
| DA | Both trees rebuilt from chain data. |

Per settlement this is (169,913 + 6,310 + 5,512) / 2 = 90,868 WU at two claims per V. With 32 claims V grows by
9,697 WU to 179,610 and each settlement by 1,290 WU (V's 30 more outputs, which its witness carries), so S1's batch
costs 7,600 + 179,610 / 32 = **13,213 WU** instead of 173,755 (derived from the measured weights and the stand-in's
exact per-claim sizes). A 4 MWU block then holds about 300 such settlements instead of 23.

Earlier runs, with the verifier in a separate transaction V and the freezes (before D-3 and D-34), are at tag
`research-record`: the code they ran and their measurements.

**Other checks**

| | Result |
|---|---|
| Differential test (`difftest.py`, native run vs guest executor) | **51/51 pass** (`main`: 28/28): valid batches with journals equal to the native pi, invalid batches both reject, and inputs only a dishonest prover could give (bad witnesses, wrong lift_x hints), which the guest rejects. |
| Guest cycles | 365,161 for the lifecycle batch S1 (672,293); 31,894 per transfer in a batch of 1,024 (`measurements/compact_rollup.json`). |
| Image ID | `39e4ff42f8a5a72c14003a7a983eab5317da97e9a2470f28af3e5f39d5e00df5` (`main`: `2f5b61b0…`). |
| Old root (`verifier_leaf.py old-root` → `measurements/zkproof_old_root_check.json`, branch `main`'s run with the stock verifiers) | The first run's receipt (2026-10-20, root `5edc9538`, kept in `fixtures/receipt-5edc9538/`), each verifier alone in a leaf: it passes the old verifier (control: 1,851,205,189 varops) and fails both the same verifier with only the root changed and the current one, at the output-globals check early in the verifier (`OP_VERIFY`). |

## Proving on the Apple GPU (branch `scale`)

`bridge-host` proves on the GPU through Metal when the machine has one; `RISC0_PROVER_HAL=cpu` forces the CPU in the
same binary, and `stats.json` records the prover as `hal`. The image ID and the inner control root don't change. For
each input, the Metal and CPU receipts have the same claim digest, journal, control ID, control root and seal size.

RISC Zero 3.0.6 has no Metal prover, so `patches/risc0-metal.patch` adds one on risc0-zkp's Metal HAL. No Metal kernel
was written. NTT, Merkle commits and FRI run on the GPU; `witgen`, `accum` and `eval_check` run the CPU kernels on the
shared buffers. Segments, lift and join use Metal. The final proof stays on the CPU, because `sha-256-padded-t26` has
no Metal hash.

Apple M4 Pro, 20 GPU cores, 10 CPU threads, on AC power, one run per row (`measurements/zkproof_prover.json`):

| Batch | User cycles | Segments | Prover | Proving segments | Lift + join | Final proof | Wall | Peak |
|---|---|---|---|---|---|---|---|---|
| S1 | 365,943 | 1 | CPU | 41.8 s | 9.8 s | 20.6 s | 72.3 s | 4.9 GB |
| S1 | 365,943 | 1 | Metal | 16.3 s | 2.4 s | 46.3 s | 65.1 s | 5.1 GB |
| 256 transfers | 9,023,915 | 10 | CPU | 976.1 s | 242.8 s | 164.6 s | 1,383.6 s | 10.0 GB |
| 256 transfers | 9,023,915 | 10 | Metal | 351.5 s | 47.0 s | 29.5 s | 427.9 s | 10.2 GB |
| 1,024 transfers | 32,695,224 | 37 | Metal | 1,258.3 s | 180.0 s | 29.0 s | 1,467.8 s | 10.1 GB |

- **Per machine.** In a batch of 1,024, one M4 Pro proves **0.70 transfers per second** (1.43 s each), which is
  **8.2 WU per second** at 11.7 WU per transfer. The CPU alone would be about 3× slower.
- **Speed.** Metal runs 22.7 k user cycles per second through segments, lift and join; the CPU runs 7.4 k, so Metal is
  3.06× faster on the 256-transfer batch. The final proof is per batch and is not in these rates.
- **A full block.** 341,500 transfers every 600 s take **799 M4 Pros** (`compact_rollup.json`), against the 697 derived
  earlier from an older per-segment time.
- **End to end.** `regtest_one_batch.py` and `regtest_shared.py` pass with Metal receipts: S1, V, S_A and S_B are mined
  at the weights above, and every altered transaction is rejected.
- **Where Metal's time goes.** rv32im `eval_check`, still on the CPU, is 13.1 s of S1's 16.3 s segment.
- **The final proof's time varies.** It took 21–165 s across runs, on the CPU in both modes, so the wall times of small
  batches don't compare. The 28-bit grinding is a random search and the likely cause; it was not timed on its own.
- **Not done.** Nothing has been measured on CUDA, because this machine has no NVIDIA GPU.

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

## FRI parameters of the final proof (branch `scale`)

Only the final proof, the one the verifier checks, changes: segments, lift and join keep stock parameters, so
the inner control root `a54dc85a…1f56` is unchanged. Parameters (`fri-params.json`, from the Script-proof cost-model
research): blowup 2⁴, 18 queries, fold 2⁴ down to degree 2⁶, 28-bit grinding after the final polynomial's
commitment, Merkle caps of 2⁵, and the `sha-256-padded-t26` suite (26-byte digests: leaves `SHA256(row)[..26]`,
parents `SHA256(l ‖ r)[..26]`, one compression block each).

**Soundness, conjectured** (as stock RISC Zero's is; nothing here is proven):
- FRI, the query formula: q·r + g = 18·4 + 28 = **100 bits** (stock: 50·2 = 100).
- Field heuristic, log₂|BabyBear⁴| − log₂|D| = 123.6 − 22 = **101.6 bits** (stock 103.6).
- Digests of 26 B: collisions at **2¹⁰⁴** classical, about **2⁶⁹** quantum (BHT); stock 32 B gives 2¹²⁸ and about 2⁸⁵.

**Where it comes from.** The prover is `projects/risc0-param`: `projects/risc0-stock` (v3.0.6 + gsr-stark-verifier's
patch) with `patches/risc0-param.patch` (FRI parameters per proof by a scoped guard, the check polynomial in 4
pieces at any blowup, the grinding nonce, the t26 suite, `identity_sha256_padded_with`). The verifier is Ekrem's
generator with `patches/generator.patch` (parametrized by `GSR_FRI_PARAMS`), at `GSR_GENERATOR` (default
`projects/gsr-script-proofs/param/risc0-succinct/tools`). To rebuild the fork:
`cp -Rc projects/risc0-stock projects/risc0-param && git -C projects/risc0-param apply <this>/patches/risc0-param.patch`.
The host builds against `projects/risc0-param-metal`, that tree with `patches/risc0-metal.patch`:
`cp -Rc projects/risc0-param projects/risc0-param-metal && patch -d projects/risc0-param-metal -p1 < <this>/patches/risc0-metal.patch`.
The host and `risc0-build` must both come from it; the guest still builds from `projects/risc0-stock`.

**Limits.** The receipt's `proof_system_info` does not name the FRI parameters; the verifier binds them through
its pinned control ID and root (the code tree depends on blowup and suite) and its fixed item sizes. The
parameters are process-wide while a proof runs (one proof per process here). RISC Zero still stores each digest
as 32 B with 6 zero bytes, so the native seal is malleable in bytes the verifier never reads; the Script witness
carries 26 B. The proving cost moves to the final step: 21–165 s and 4.9 GB peak here, against about 5 s stock.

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
| `methods/guest` | The guest: `journal(input)` (= pi of one batch) → `commit_slice`. `src/bin/aggregate.rs`: the shared verifier's aggregation guest (gsr-bridge SPEC §5.1): `env::verify` per record `image_id ‖ pi`, journal `h_1 ‖ … ‖ h_m`. |
| `methods/build.rs`, `remap-rustc.sh`, `guest/vendor/` | Reproducible image ID (above). |
| `host/src/main.rs` | `bridge-host id \| exec <input> \| prove <input> <out> [params.json] \| agg-id \| agg-exec <claims> \| agg-prove <out> <params.json\|stock> <input>...`. `prove` runs segments → lift/join → `identity_sha256_padded` (with `params.json`: `identity_sha256_padded_with` under those parameters), verifies natively, and writes `receipt.json`, `seal.bin`, `journal.bin` and `stats.json`. `agg-prove` proves each settlement (succinct), then the aggregation with them as assumptions, and writes its padded receipt the same way. Built on `projects/risc0-param`. |
| `fri-params.json`, `patches/` | The final proof's FRI parameters; the fork's, the Metal prover's and the generator's patches (above). |
| `stock_witness.py` | Witness items of a stock-parameter receipt, in a stock-configured process (for `regtest_one_batch.py`'s rejection checks) |
| `fixtures/fri-params/` | This guest's receipt under those parameters (batch S1); the template of the verifier's control constants and the twin's seal |
| `difftest.py` | Differential test: native run against the guest (executor) → `measurements/zkproof_difftest.json` |
| `verifier.py` | The RISC Zero verifier for the bridge's verifier slot (gsr-bridge INTERFACE.md), bound to `pi`: Ekrem's generator in covenant mode, then `gsr anchor` and `gsr compress`; `real_verifier(image_id)`. Not rollup-specific; moved here from gsr-bridge's `bridge/verifier.py` (gsr-bridge D-37) |
| `verifier_leaf.py` | Measures the settlement with the real verifier (real and twin) and runs the old-root check |
| `regtest_one_batch.py` | Regtest runs with real receipts: an operator's settlement, then `settle_forced` and `settle_any` by a watcher |
| `regtest_shared.py` | Two-phase regtest run of the shared verifier: two bridges, one aggregation receipt in V, two settlements that spend certificates |
| `fixtures/receipt-5edc9538/` | The first run's receipt (old inner root), which the verifier must reject |
| `risc0-skip-metal.patch` | Applied to `projects/risc0-stock`: lets the build skip Metal kernels with `RISC0_SKIP_METAL=1` (CPU-only proving). It touches no recursion program. |

## Commands

```sh
cd rollup/zkproof
cargo build --release -p bridge-host && cargo build --release -p bridge-core --examples   # RISC0_SKIP_METAL=1: CPU only
python3 difftest.py                    # ~10 s, executor only
python3 verifier_leaf.py measure       # ~1 min with gsr anchor/compress cached in build/, ~9 min without
python3 verifier_leaf.py old-root      # old receipt against the old and the stock-root verifier
python3 regtest_one_batch.py prepare   # genesis with the real verifier in the settle leaves, 2 deposits, input.bin
/usr/bin/time -l target/release/bridge-host prove build/regtest-real/input.bin build/regtest-real/receipt fri-params.json 2> build/regtest-real/prove-time.txt
target/release/bridge-host prove build/regtest-real/input.bin build/regtest-real/receipt-stock   # stock, for a rejection check
python3 regtest_one_batch.py finish    # 4 altered settlements rejected → S1 with the receipt (pays bob) → DA replay
python3 regtest_one_batch.py exit-prepare   # operator gone: tree rebuilt from the node, 2 forced requests, exit-forced.bin, exit-any.bin
/usr/bin/time -l target/release/bridge-host prove build/regtest-real/exit-forced.bin build/regtest-real/receipt-forced fri-params.json 2> build/regtest-real/prove-time-forced.txt
/usr/bin/time -l target/release/bridge-host prove build/regtest-real/exit-any.bin build/regtest-real/receipt-any fri-params.json 2> build/regtest-real/prove-time-any.txt
python3 regtest_one_batch.py exit-finish    # S2 settle_forced pays carol → S3 settle_any pays alice → DA replay
python3 regtest_shared.py prepare      # two bridges with the shared leaves, their deposits, input_a.bin, input_b.bin, G_v
/usr/bin/time -l target/release/bridge-host agg-prove build/regtest-shared/agg fri-params.json build/regtest-shared/input_a.bin build/regtest-shared/input_b.bin 2> build/regtest-shared/prove-time.txt
python3 regtest_shared.py finish       # 3 altered transactions rejected → V → S_A, S_B with certificates → DA replay
```

The regtest node is private (gsr-net binary, `-acceptnonstdtxn=0`), ports 28843/28844 (`regtest_shared.py`: 28853/28854). `regtest_all_runs.py`, which replayed `live_runs.py`'s scenarios with a real proof per settlement (`measurements/zkproof_live_*.json`), was removed with the freezes it exercised (D-34; in git at tag `research-record`).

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
