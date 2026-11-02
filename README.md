# gsr-rollup

An account rollup that settles on Bitcoin through [gsr-bridge](gsr-bridge/README.md) (the `gsr-bridge/`
submodule). Users hold balances in a Merkle-sum account tree, pay each other with signed transfers, and leave with
signed withdrawals. Every batch is proven with RISC Zero and verified in Script by the bridge, with the verifier of
the `gsr-stark-verifier/` submodule. The bridge does not
know any of this: the rollup is one side system behind its interface (`gsr-bridge/docs/INTERFACE.md`).

Exits need no operator: a user posts a forced request, and anyone with a prover and the chain's data settles it
once it is `K` blocks old (`settle_forced`). A one-segment batch proves in ≈ 94 s on an M4 Pro CPU (measured).

## The rollup's side of the interface

| | |
|---|---|
| State | Merkle-sum tree of depth `D` (8 in the prototype, 24 for production); `root` in the head state is its root |
| Leaf, node | `leaf(pk, bal, nonce) = H(00 ‖ pk(32) ‖ bal u64 ‖ nonce u32)`, `EMPTY = leaf(0^32, 0, 0)`; `node(L, R, sL, sR) = H(01 ‖ L ‖ R ‖ sL u64 ‖ sR u64)`; account index = path bits, LSB = level 0 |
| Deposit `recipient` | The account key credited (a new account if it has none) |
| Request (`REQ_LEN = 207`) | `bid ‖ refund_h ‖ pk ‖ amount u64 ‖ nonce u32 ‖ dest_len u8 ‖ dest_spk(34, zero-padded) ‖ l2sig(64)`. `refund_h` is the bridge's field: the SHA-256 of the scriptPubKey the bond goes back to if nobody settles the request (gsr-bridge D-43; `make_request` uses `dest_spk`). `pk` is the account key; `l2sig` is its BIP 340 signature over `H("gsr-bridge/v1/request" ‖ req[0:143])` |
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
| `rollup/measure/` | Settlement weights vs batch contents (`measure_costs.py`), batch capacity and per-transfer costs (`amortize.py`) |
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
