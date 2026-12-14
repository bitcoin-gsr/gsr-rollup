# zkproof/: the ledger transition proven with RISC Zero, verified in the settlement

This folder holds the side system's state-transition program in Rust (`core/`), proves each batch with RISC Zero, and fills the bridge's verifier slot with gsr-stark-verifier's verifier for this guest, which the settle leaves run to check the receipt on chain (D-3). No oracle key is involved. Until 2026-10-30 it was `prototype/guest/` ("guest" is RISC Zero's term for the proven program).

**Origin**
- **Written here:** the program (`core/`; `rollup/ledger.py::run_program` runs it natively, the guest in `methods/guest/` proves it), the prover CLI (`host/`) and the Python around it. Until 2026-10-30 `ledger.py` had its own Python copy of the program, kept byte-identical by `difftest.py`.
- **From gsr-stark-verifier** (the `gsr-stark-verifier/` submodule): the verifier's script generator, its Python reference verifier and its `gsr compress` step. `verifier.py` calls them for this guest's image ID and holds no verifier code of its own.
- **From gsr-tooling** (`projects/gsr-tooling` @ 3270914, the commit the verifier pins): the `gsr` CLI the verifier compresses its script with.
- **RISC Zero:** v3.0.6 with the `risc0-succinct/risc0-v3.0.6.patch` of github.com/ekrembal/gsr-stark-verifier (a10f734, the repository our verifier derives from), checked out at `projects/risc0-stock`. The guest uses RISC Zero's sha2, k256 and crypto-bigint forks.

**Status (2026-12-14)**
- Branch `scale`: the guest takes only the touched part of the tree, writes diff-encoded data and batch-verifies signatures (image ID below), and `regtest_shared.py` runs gsr-bridge `scale`'s shared verifier transaction with real proofs. The prover and the verifier are `main`'s: stock RISC Zero v3.0.6 and gsr-stark-verifier's `main`. All results below were measured on this branch.
- Since gsr-bridge D-41 the bridge's outputs carry their state as a node of the script tree, with nothing in the internal key. The guest and its receipts are unchanged (same image ID); the leaves, and so every `bridge_id` and `pi`, changed. `regtest_one_batch.py` was rerun: all three settle leaves on real receipts (below).
- Since gsr-bridge D-40 the verifier is gsr-stark-verifier's. The guest and its receipts are unchanged (same image ID); the settle leaves, and so every `bridge_id` and `pi`, changed. `regtest_one_batch.py` was rerun: all three settle leaves on real receipts (below).
- Q1 is closed on regtest, with the verifier in a separate transaction V at the time. Since D-3 the verifier runs inside the settlement; it passes consensus there on a real seal (below).
- Since gsr-bridge D-34 (proof-only exits), D-38 (instance constants in the leaves) and D-39 (the review 3 fixes) the guest is unchanged (same image ID), but the leaves, and so every `bridge_id` and `pi`, changed; `regtest_one_batch.py` was rerun with a real receipt, now verified inside the settlement (below). Exits without the operator are settlements with a proof of their own: `settle_forced` and `settle_any` have both run with real receipts (below), and `rollup/tests/live_runs.py` covers their cases with the stand-in.
- The verifier pins RISC Zero's stock inner control root `a54dc85a…1f56`. No local recursion program, such as privacy-rollup's `resolve_zk`, is under it.
- Every regtest run proves its batches for real.
- The guest's image ID does not depend on where the folders sit (see "Reproducible image ID").

## Results (measured 2026-12-14, Apple M4 Pro, CPU only)

**The settlement with the real verifier** (`verifier.py` → `measurements/zkproof_v.json`)

| | Result |
|---|---|
| Settlement of an empty batch | **284,882 WU**; settle leaf 53,813 B, of which the verifier is 51,881 B (weights only; the runs below execute the leaf) |
| The same with the stand-in | 3,541 WU, so the verifier adds 281,341 WU. On this branch every settle leaf also checks `CERT_ROOT` and sits in a tree of six, which adds 39 WU to `main`'s settlement |

**One batch with a real receipt, verifier in the settlement** (`regtest_one_batch.py` → `measurements/zkproof_regtest.json`)

| | Result |
|---|---|
| Proof | 369,685 cycles (`main`: 679,022), 1 segment, **140.4 s** wall: segment 96.2 s, lift/join 31.5 s, `identity_sha256_padded` 12.6 s. Peak memory 5.0 GB. Verified natively. |
| Receipt | Claim `f45ef357…fc83`. Its control ID, control root and inner control root `a54dc85a…1f56` are the verifier's, and the verifier's Python reference accepts the seal; both are checked before the settlement is built. |
| S1 (operator; 2 deposits, 1 transfer, 1 withdrawal paying bob 30k) | **286,805 WU**. 1,564,823,147 of 2,864,250,000 varops (54.6%). Mined at height 114 under standard policy. |
| Altered S1 | **Rejected**, by mempool and consensus (`OP_NUMEQUALVERIFY`, the verifier's check of the claim): the settlement of another transition (only the beneficiary differs) with this receipt. |
| DA | The tree rebuilt from the genesis OP_RETURN and S1's DA blob has S1's root. |

**Exits without the operator, real receipts** (`regtest_one_batch.py exit-prepare` and `exit-finish` →
`measurements/zkproof_exits.json`)

| | `settle_forced` (S2) | `settle_any` (S3) |
|---|---|---|
| Settler | A watcher with no operator key, K blocks after the request | The same watcher, `T_op` blocks after S2 |
| Pays | Carol's whole balance, 50,000 sats, to Carol's L1 address | Alice's whole balance, 150,000 sats, to Alice's L1 address |
| Proof | 314,815 cycles, 1 segment, **227.2 s** wall, peak memory 5.3 GB | 312,936 cycles, 1 segment, **152.7 s** wall, peak memory 5.3 GB |
| Settlement | **286,298 WU**. 1,563,513,914 of 2,859,680,000 varops (54.7%). Mined at height 119 under standard policy | **286,298 WU**. 1,563,531,978 of 2,859,680,000 varops (54.7%). Mined at height 122 under standard policy |
| Too early | Refused, non-BIP68-final: the request is younger than K | Refused, non-BIP68-final: the head is younger than `T_op` |

The watcher rebuilds the tree from what the node serves: genesis's OP_RETURN and the DA item in each settlement's witness. After S3 the same replay gives S3's root.

**The shared verifier transaction V with real proofs** (`regtest_shared.py` → `measurements/zkproof_shared.json`;
gsr-bridge `scale`, SPEC §5.1)

Two bridges, each with its own leaves and certificate root, settle one batch each without a verifier of their own:
one aggregation receipt, checked once in V, certifies both claims `H(image_id ‖ pi)`, and each settlement spends its
330-sat certificate.

| | Result |
|---|---|
| Proof | Bridge A's batch (364,006 cycles) and bridge B's (308,259) proven succinct; the aggregation guest (`aggregate.rs`, image `9862e642…`, 18,337 cycles) with both receipts as assumptions; its `identity_sha256_padded` in 5.9 s. **520.7 s** wall for all of it, peak memory 5.4 GB. Verified natively. |
| Receipt | Claim `bd37368f…3080`, journal `claim_A ‖ claim_B`. The verifier is gsr-stark-verifier's for the aggregation image; V's leaves, and with `VERIFY_ROOT` both bridges' ids, were fixed before any proof existed. |
| V (`verify2`: G_v in; two certificates and the change out) | **282,728 WU**. 1,557,684,801 of 2,826,780,000 varops (55.1%). Leaf 52,233 B, of which the verifier is 51,881 B; proof 762 items, 227,725 B. Mined at height 116 under standard policy. |
| S_A, S_B (`settle_op_shared`) | **6,739 WU** for S_A (2 deposits, 1 transfer, 1 withdrawal: S1's batch above, which weighs 286,805 WU with its own verifier) and **5,845 WU** for S_B (1 deposit, 1 withdrawal). 11.2M and 9.8M varops. Mined at heights 117 and 118. |
| Altered | **All three rejected**, by mempool and consensus: V with the two claims swapped and V with one claim altered (the verifier's claim check, `OP_NUMEQUALVERIFY`); S_A with bridge B's certificate (`OP_EQUALVERIFY`). |
| DA | Both trees rebuilt from chain data. |

Per settlement this is (282,728 + 6,739 + 5,845) / 2 = 147,656 WU at two claims per V. With 32 claims V grows by
about 9,725 WU to 292,453 (the `verify32` leaf is 2,585 B longer; each further claim adds 238 WU in the
stand-in runs of gsr-bridge) and each settlement by 1,290 WU (V's 30 more outputs, which its witness carries), so
S1's batch costs 8,029 + 292,453 / 32 = **17,168 WU** instead of 286,805 (derived). A 4 MWU block then
holds about 232 such settlements instead of 13.

Earlier runs are in git: with the verifier built here from Ekrem's generator (≈ 311 kWU per settlement), up to
dc961c7; with the verifier in a separate transaction V and the freezes (before D-3 and D-34), at tag
`research-record`.

**Other checks**

| | Result |
|---|---|
| Differential test (`difftest.py`, native run vs guest executor) | **51/51 pass** (`main`: 28/28): valid batches with journals equal to the native pi, invalid batches both reject, and inputs only a dishonest prover could give (bad witnesses, wrong lift_x hints), which the guest rejects. |
| Guest cycles | 671,699 for the lifecycle batch S1; 7.5 M (8 segments) for 12 deposits, 5 transfers, 17 withdrawals and 5 requests; 20.6 M (21 segments) for 70 withdrawals. About 0.32 M per BIP 340 verification. |
| Image ID | `40f027818d58ee1efc7c86e042fe628aa969fec70fdedaa1ea10627e33744694` (`main`: `b72ba743…`); the aggregation guest's is `9862e642cac941f0d9923100122f3217cf5e76b05bf761cc982918007df6d55d`. |

## How the proof is bound to the settlement

The guest commits `journal = pi`, where `pi = H(bridge_id ‖ th)` (gsr-bridge SPEC §4.6). The settle leaf computes `pi` from the transaction and hashes it: `jd = SHA-256(pi)` is the journal digest inside RISC Zero's `ReceiptClaim`.

So the verifier **computes the claim digest from jd** (gsr-stark-verifier's README, "A guest image instead of
one claim"): two tagged hashes, and no journal in the witness.

```
claim = H(H("risc0.ReceiptClaim") ‖ 0^32 ‖ IMAGE_ID ‖ post_halted ‖ H(H("risc0.Output") ‖ jd ‖ 0^32 ‖ 0200) ‖ 0^8 ‖ 0400)
```

The verifier requires the seal's output globals to equal this claim. `IMAGE_ID`, the control ID, the padded-suite control root and the inner control root are leaf constants.

**Leaf layout** (gsr-net Tapleaf 0xc2; `covenants.build_settle`):
1. macro declarations (verifier, then settlement);
2. the settlement checks (gsr-bridge SPEC §4.6), which consume their own witness items and leave `jd` alone above the proof items;
3. the verifier main, compressed with `gsr compress`, which takes `jd` and the proof items below it and leaves `01`.

After `covenants.use_side_system(ledger.REQ_LEN, vscript)`, `covenants.Instance` builds one bridge's head leaves around a verifier (`verifier.real_verifier(image_id)`), and with them the deposit and request leaves, which embed `HEAD_ROOT`; `Bridge.genesis` does this once the genesis coin is chosen. `Bridge.proof_items(tr)` supplies the witness items: the stand-in signature by default, the receipt's items (`verifier.proof_items`) in the real runs.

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
| `host/src/main.rs` | `bridge-host id \| exec <input> [hints] \| hints <input> \| prove <input> <out> \| agg-id \| agg-exec <claims> \| agg-prove <out> <input>...`. `prove` runs segments → lift/join → `identity_sha256_padded`, verifies natively, and writes `receipt.json`, `seal.bin`, `journal.bin` and `stats.json`. `agg-prove` proves each settlement (succinct), then the aggregation with them as assumptions, and writes its padded receipt the same way. |
| `difftest.py` | Differential test: native run against the guest (executor) → `measurements/zkproof_difftest.json` |
| `verifier.py` | Fills the bridge's verifier slot (gsr-bridge INTERFACE.md) with gsr-stark-verifier's verifier for this guest: `real_verifier(image_id)` and `proof_items(image, receipt, seal)`. Run as a script, it measures an empty settlement with the stand-in and with the verifier |
| `regtest_one_batch.py` | Regtest runs with real receipts: an operator's settlement, then `settle_forced` and `settle_any` by a watcher |
| `risc0-skip-metal.patch` | Applied to `projects/risc0-stock`: lets the build skip Metal kernels with `RISC0_SKIP_METAL=1` (CPU-only proving). It touches no recursion program. |

## Commands

```sh
cd rollup/zkproof
RISC0_SKIP_METAL=1 cargo build --release -p bridge-host && cargo build --release -p bridge-core --examples
python3 difftest.py                    # ~10 s, executor only
python3 verifier.py                    # an empty settlement with the stand-in and with the verifier; seconds
python3 regtest_one_batch.py prepare   # genesis with the real verifier in the settle leaves, 2 deposits, input.bin
/usr/bin/time -l target/release/bridge-host prove build/regtest-real/input.bin build/regtest-real/receipt 2> build/regtest-real/prove-time.txt
python3 regtest_one_batch.py finish    # an altered settlement rejected → S1 with the receipt (pays bob) → DA replay
python3 regtest_one_batch.py exit-prepare   # operator gone: tree rebuilt from the node, 2 forced requests, exit-forced.bin, exit-any.bin
/usr/bin/time -l target/release/bridge-host prove build/regtest-real/exit-forced.bin build/regtest-real/receipt-forced 2> build/regtest-real/prove-time-forced.txt
/usr/bin/time -l target/release/bridge-host prove build/regtest-real/exit-any.bin build/regtest-real/receipt-any 2> build/regtest-real/prove-time-any.txt
python3 regtest_one_batch.py exit-finish    # S2 settle_forced pays carol → S3 settle_any pays alice → DA replay
python3 regtest_shared.py prepare      # two bridges with the shared leaves, their deposits, input_a.bin, input_b.bin, G_v
/usr/bin/time -l target/release/bridge-host agg-prove build/regtest-shared/agg build/regtest-shared/input_a.bin build/regtest-shared/input_b.bin 2> build/regtest-shared/prove-time.txt
python3 regtest_shared.py finish       # 3 altered transactions rejected → V → S_A, S_B with certificates → DA replay
```

The regtest node is private (gsr-net binary, `-acceptnonstdtxn=0`), ports 28843/28844 (`regtest_shared.py`: 28853/28854). `regtest_all_runs.py`, which replayed `live_runs.py`'s scenarios with a real proof per settlement (`measurements/zkproof_live_*.json`), was removed with the freezes it exercised (D-34; in git at tag `research-record`).

**capnp.** The gsr and gsr-net `bitcoin-cli` and `test_bitcoin` builds link Homebrew's capnp 1.2.0, which Homebrew has replaced with 1.5.0. Neither uses IPC here, so the runs set `DYLD_LIBRARY_PATH` to `rollup/build/capnp-shim` (the top-level README makes it): 1.2.0-named symlinks to the 1.5.0 dylibs.

`finish` stops early if any of these fails:
- the receipt's image is not this guest's;
- its journal is not pi;
- its control ID or control roots are not the verifier's, its claim is not this image's with that journal, or the verifier's Python reference rejects the seal.

## Differences from ledger.py

Every difference makes the guest stricter, and only for inputs that `ledger.py` never builds, because it owns its tree:
- Leaf indices must be strictly ascending and below 2^D.
- Account keys must be distinct.
- Deposit and request records must be exactly 100 and 211 B. The settlement leaf enforces the same sizes.
- The input may not have trailing bytes.

Python exceptions (KeyError, overflow) are rejections in the guest. BIP 340 is written out on k256 arithmetic, because k256's `schnorr::Signature` also rejects r = 0 and s = 0, which BIP 340 allows.

## What remains

1. **Q2 audit items found here**:
   - **Phantom leaves in the ledger.** `ledger.AccountTree.set` accepts an index ≥ 2^D. Such a leaf counts in `total()` but not in the root. Harmless in `ledger.py`, but a guest without the range check would let a prover hide balance. The guest checks the range.
   - **New script code to review:** the settle leaf's `pi` binding (`covenants.build_settle`) and the verifier's claim computation (gsr-stark-verifier's `generate.py`, the `image_id` branch).
   - **Toolchain pinning.** The image ID no longer depends on paths, but other machines must use the same toolchains; a containerised build would pin them.
2. **Scaling, not needed for the PoC.** The guest rebuilds the whole tree from all leaves, which costs n·D hashes. At D = 24 and 1 M accounts that is infeasible. Production needs Merkle-path witnesses and an index for `by_pk` lookups.
