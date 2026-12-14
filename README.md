# gsr-rollup

An account rollup that settles on Bitcoin through [gsr-bridge](gsr-bridge/README.md) (the `gsr-bridge/`
submodule). Users hold balances in a Merkle-sum account tree, pay each other with signed transfers, and leave with
signed withdrawals. Every batch is proven with RISC Zero and verified in Script by the bridge, with the verifier of
the `gsr-stark-verifier/` submodule. The bridge does not
know any of this: the rollup is one side system behind its interface (`gsr-bridge/docs/INTERFACE.md`).

Exits need no operator: a user posts a forced request, and anyone with a prover and the chain's data settles it
once it is `K` blocks old (`settle_forced`). A one-segment batch proves in ≈ 94 s on an M4 Pro CPU (measured).

## Branch `scale`

Branch `main` plus the scalability work. The `gsr-bridge/` submodule tracks gsr-bridge's `scale` branch, which holds
the bridge's part (the shared verifier transaction); the prover and the verifier are `main`'s. `git diff main..scale`
shows the whole difference.

| Change | Measured on this branch |
|---|---|
| The guest takes only the touched part of the tree; a request names its account (`idx`, 211 B) | An empty batch is 35,916 cycles at 1k, 16k or 100k accounts (`main`: 54,300 cycles per account in the tree) (`rollup/measure/compact_rollup.py` → `measurements/compact_rollup.json`) |
| Diff-encoded on-chain data | 5.59 WU per changed existing account, 36.96 per new one (`main`: 49) |
| Batch signature check in the guest, then two passes over its cycle count | 31,894 cycles per transfer in a batch of 1,024 (`main`: 379,276) |
| Shared verifier transaction V (gsr-bridge `scale`, SPEC §5.1): the aggregation guest `aggregate.rs`, `bridge-host agg-prove`, `program_id` = the image ID | Real proofs on regtest (`rollup/zkproof/regtest_shared.py` → `measurements/zkproof_shared.json`): one V of 282,728 WU certifies the batches of two bridges, whose settlements weigh 6,739 and 5,845 WU; all mined. At 32 claims per V, the first batch costs 17,168 WU instead of 286,805 (derived, [rollup/zkproof/](rollup/zkproof/README.md)) |

With its own verifier a settlement weighs about what it does on `main`: S1 286,805 WU (`main`: 286,799),
`settle_forced` and `settle_any` 286,298 WU each (286,293 and 286,310), with real receipts, all mined on regtest. At the consensus limit, one settlement
filling a 4 MWU block carries 331,405 transfers between existing accounts (12.1 WU each, derived from the
measured sizes of the on-chain data; the block-sized settlement itself passes gsr consensus with the stand-in,
3,708,662 WU + 281,341 for the verifier). The guest's image ID is `40f02781…` and `difftest.py`
passes 51/51.

Not on this branch: the final proof with fewer queries (18 at inverse rate 16, 26-byte digests; the verifier then
added 168,623 WU) and proving on the Apple GPU. Both ran on a patched prover and a verifier generator kept here, and
are at tag `archive/scale-own-verifier`. A smaller proof now belongs in gsr-stark-verifier (its `proof-size` branch).
Still to port, as a bridge change on gsr-bridge `scale`: 256 deposits and requests per settlement.

## The rollup's side of the interface

| | |
|---|---|
| State | Merkle-sum tree of depth `D` (8 in the prototype, 24 for production); `root` in the head state is its root |
| Leaf, node | `leaf(pk, bal, nonce) = H(00 ‖ pk(32) ‖ bal u64 ‖ nonce u32)`, `EMPTY = leaf(0^32, 0, 0)`; `node(L, R, sL, sR) = H(01 ‖ L ‖ R ‖ sL u64 ‖ sR u64)`; account index = path bits, LSB = level 0 |
| Deposit `recipient` | The account key credited (a new account if it has none) |
| Request (`REQ_LEN = 211`) | `bid ‖ refund_h ‖ pk ‖ amount u64 ‖ nonce u32 ‖ dest_len u8 ‖ dest_spk(34, zero-padded) ‖ l2sig(64) ‖ idx u32`. `refund_h` is the bridge's field: the SHA-256 of the scriptPubKey the bond goes back to if nobody settles the request (gsr-bridge D-43; `make_request` uses `dest_spk`). `pk` is the account key; `l2sig` is its BIP 340 signature over `H("gsr-bridge/v1/request" ‖ req[0:143])`; `idx` is the account it debits (not signed; the request UTXO commits to it) |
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
| `gsr-stark-verifier/` | The RISC Zero STARK verifier in Script (submodule): its generator, tests and measurements |
| `rollup/ledger.py` | The rollup, Python side: account tree, L2 messages, the request record, DA replay. `run_program` runs the Rust program natively |
| [rollup/zkproof/](rollup/zkproof/README.md) | The program in Rust (`core/`), the RISC Zero guest and prover CLI, the glue that puts the verifier into the bridge's settle leaves, the native-vs-guest difftest, the real-proof regtest run |
| `rollup/tests/test_rollup.py` | The rollup through the bridge: 4 consensus cases and 6 program checks (stand-in verifier) → `measurements/offline_rollup.json` |
| `rollup/tests/live_runs.py` | `regtest`: lifecycle, fallback, the operator gone (everyone exits in one forced settlement), censorship (`settle_forced`), attacks, reorg → `measurements/live_regtest.json` |
| `rollup/measure/` | Settlement weights vs batch contents (`measure_costs.py`), batch capacity and per-transfer costs (`amortize.py`), guest cycles and DA sizes against `main`'s whole-tree guest (`compact_rollup.py`, baseline `measurements/scalability.json`) |
| [wallet/](wallet/README.md) | A local web playground: Alice, Bob and the operator on a private regtest node, with the stand-in or real RISC Zero proofs |
| `rollup/paths.py` | Puts the bridge's modules on `sys.path`; every script imports it |

## Running

```sh
git -c protocol.file.allow=always submodule update --init   # gsr-bridge and gsr-stark-verifier (local paths; the flag is not needed for remote URLs)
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
