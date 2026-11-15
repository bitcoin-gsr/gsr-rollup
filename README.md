# gsr-rollup

An account rollup that settles on Bitcoin through [gsr-bridge](gsr-bridge/README.md) (the `gsr-bridge/`
submodule). Users hold balances in a Merkle-sum account tree, pay each other with signed transfers, and leave with
signed withdrawals. Every batch is proven with RISC Zero and verified in Script by the bridge. The bridge does not
know any of this: the rollup is one side system behind its interface (`gsr-bridge/docs/INTERFACE.md`).

Exits need no operator: a user posts a forced request, and anyone with a prover and the chain's data settles it
once it is `K` blocks old (`settle_forced`). A one-segment batch proves in about a minute on an M4 Pro (measured).

## Branch `scale`

Branch `main` plus the scalability work, ported from gsr-bridge's `scale-monolith` branch (the earlier all-in-one
layout). The `gsr-bridge/` submodule tracks gsr-bridge's `scale` branch, which holds the bridge's part (the shared
verifier). `git diff main..scale` shows the whole difference.

| Change (monolith commit) | Measured on this branch (`rollup/measure/compact_rollup.py` → `measurements/compact_rollup.json`) |
|---|---|
| The guest takes only the touched part of the tree; requests name their account, 179 B (Q12, 3616e72) | An empty batch is 35,916 cycles at 1k, 16k or 100k accounts (`main`: 54,300 cycles per account in the tree) |
| Diff-encoded DA (Q5, 025b7e8) | 5.59 WU per changed existing account, 36.96 per new one (`main`: 49) |
| Batch signature check (9c95028), then two cycle passes (cd09afb, 36f6269) | 31,894 cycles per transfer in a batch of 1,024 (`main`: 379,276) |
| The final proof with 18 queries at inverse rate 16 (blowup 2⁴), 28-bit grinding and 26-byte digests ([rollup/zkproof/](rollup/zkproof/README.md#fri-parameters-of-the-final-proof-branch-scale)) | The verifier adds 168,623 WU to a settlement (`main`: 306,605); a real S1 weighs 173,755 WU (311,739) and was mined on regtest; conjectured soundness 100 bits by the query formula, as stock |
| Shared verifier transaction V (Q13/Q14, 667b351, d0d9a5c, dce70bd; the bridge's part on gsr-bridge `scale`, SPEC §5.1): the aggregation guest `aggregate.rs`, `bridge-host agg-prove`, `program_id` = the image ID | Real proofs on regtest (`regtest_shared.py` → `measurements/zkproof_shared.json`): one V of 169,913 WU certifies the batches of two bridges, whose settlements weigh 6,310 and 5,512 WU; all mined. At 32 claims per V, S1's batch costs 13,213 WU instead of 173,755 (derived) |
| Proving on the Apple GPU ([rollup/zkproof/](rollup/zkproof/README.md#proving-on-the-apple-gpu-branch-scale)) | 0.70 transfers per second per M4 Pro in a batch of 1,024, about 3× the CPU; about 800 M4 Pros for a full block |

At the consensus limit, one settlement filling a 4 MWU block carries 341,500 transfers between existing accounts
(11.7 WU each, derived from the measured DA sizes; the block-sized settlement itself passes gsr consensus with the
stand-in, 3,821,380 WU + 168,623 for the verifier). Under the 400 kWU policy limit a settlement has 227,975 WU of
room (`main`: 90,024). The guest's image ID is `39e4ff42…`, the same as the monolith's final guest, and
`difftest.py` passes 51/51. Still to port, as a bridge change on gsr-bridge `scale`: 256 deposits and requests per
settlement (Q9).

## The rollup's side of the interface

| | |
|---|---|
| State | Merkle-sum tree of depth `D` (8 in the prototype, 24 for production); `root` in the head state is its root |
| Leaf, node | `leaf(pk, bal, nonce) = H(00 ‖ pk(32) ‖ bal u64 ‖ nonce u32)`, `EMPTY = leaf(0^32, 0, 0)`; `node(L, R, sL, sR) = H(01 ‖ L ‖ R ‖ sL u64 ‖ sR u64)`; account index = path bits, LSB = level 0 |
| Deposit `recipient` | The account key credited (a new account if it has none) |
| Request (`REQ_LEN = 179`) | `bid ‖ pk ‖ amount u64 ‖ nonce u32 ‖ dest_len u8 ‖ dest_spk(34, zero-padded) ‖ l2sig(64) ‖ idx u32`. `pk` is the account key and the bridge's refund key; `l2sig` is its BIP 340 signature over `H("gsr-bridge/v1/request" ‖ req[0:111])`; `idx` is the account it debits (not signed; the request UTXO commits to it) |
| Transfers, withdrawals | Signed L2 messages the operator batches (`ledger.transfer_msg`, `ledger.withdraw_msg`), with account nonces |
| DA blob | Every changed leaf, ascending: `varint(count) ‖ (varint(index delta) ‖ varint(nonce delta << 1 ‖ new) ‖ pk if new ‖ varint(bal))*` (LEB128 varints); an existing account costs a few bytes, a new one adds its 32 B key; the genesis OP_RETURN carries the initial leaves in the same format |
| Beneficiary | The account credited with the request bonds of the batch |

Program rules, on top of the bridge's: a request is honoured if its signature, nonce and balance are valid, and
rejected otherwise. A withdrawal or request whose destination is not P2WPKH/P2WSH/P2TR, whose `dest_len > 34` or
whose amount is below 330 sat is invalid or rejected. **Dust floor:** every balance stays 0 or ≥ 330 sat, so
every balance can be withdrawn; a debit that would leave 0 < rest < 330 pays out the whole balance, and a transfer
or new account that would create such a balance makes the batch invalid.

## Layout

| Path | What it is |
|---|---|
| `gsr-bridge/` | The bridge (submodule): covenants, transactions, the spec |
| `rollup/ledger.py` | The rollup, Python side: account tree, L2 messages, the request record, DA replay. `run_program` runs the Rust program natively |
| [rollup/zkproof/](rollup/zkproof/README.md) | The program in Rust (`core/`), the RISC Zero guest and prover CLI, the verifier for the bridge's settle leaves, the native-vs-guest difftest, the real-proof regtest run |
| `rollup/tests/test_rollup.py` | The rollup through the bridge: 4 consensus cases and 6 program checks (stand-in verifier) → `measurements/offline_rollup.json` |
| `rollup/tests/live_runs.py` | `regtest`: lifecycle, fallback, the operator gone (everyone exits in one forced settlement), censorship (`settle_forced`), attacks, reorg → `measurements/live_regtest.json` |
| `rollup/measure/` | Settlement weights vs batch contents (`measure_costs.py`), batch capacity and per-transfer costs (`amortize.py`), guest cycles and DA sizes against `main`'s whole-tree guest (`compact_rollup.py`, baseline `measurements/scalability.json`) |
| [wallet/](wallet/README.md) | A local web playground: Alice, Bob and the operator on a private regtest node, with the stand-in or real RISC Zero proofs |
| [operator/](operator/README.md) | The operator on gsr-net (the public GSR signet) with a JSON API for programs and agents, and a standard-library client |
| `rollup/paths.py` | Puts the bridge's modules on `sys.path`; every script imports it |

## Running

```sh
git -c protocol.file.allow=always submodule update --init   # gsr-bridge (a local path; the flag is not needed for a remote URL)
python3 rollup/tests/test_rollup.py        # no node
python3 rollup/tests/live_runs.py regtest   # private regtest node
python3 wallet/server.py                   # http://localhost:8742
```

The real-proof commands are in [rollup/zkproof/README.md](rollup/zkproof/README.md). Requirements and the capnp
workaround are as in gsr-bridge's README; here the shim goes in `rollup/build/capnp-shim`:

```sh
mkdir -p rollup/build/capnp-shim && for l in capnp capnp-rpc kj kj-async; do ln -sf /opt/homebrew/opt/capnp/lib/lib$l.1.5.0.dylib rollup/build/capnp-shim/lib$l.1.2.0.dylib; done
export DYLD_LIBRARY_PATH=$PWD/rollup/build/capnp-shim
```

**History.** Until 2026-10-31 the rollup and the bridge were one repository; this one keeps that history. The
research record (report, reviews, notes, and the earlier freeze design) is at tag `research-record` in gsr-bridge.
