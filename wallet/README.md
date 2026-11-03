# wallet/: a local playground for the bridge

One page to play with gsr-bridge/v1 on a private regtest node, with three parties: Alice, Bob and the Operator.

```sh
python3 wallet/server.py            # then open http://localhost:8742 (--port to change)
```

It needs only the Python standard library and the gsr-net `bitcoind` (`core/gsr/gsr-net/build/bin`, used read-only). It
talks to the node over JSON-RPC, so it does not need `bitcoin-cli` or the capnp shim. In the desktop app, the
`wallet` entry in `.claude/launch.json` starts it.

Each start is a new chain. The server wipes `wallet/regtest-data/` and starts `bitcoind` on rpc 29143 / p2p 29144. It
mines 110 blocks, funds the Operator and creates the bridge (genesis, with the Operator's own 10,000 sat account). All
state is in memory. Stopping the server stops the node.

## What the page shows

| Pane | What you can do |
|---|---|
| Alice, Bob: on-chain | Create a wallet (a bitcoind wallet), fund it from the miner (+1,000,000 sats) and send to the other party |
| Alice, Bob: off-chain | Their account in the bridge's account tree. The big number is what they can spend now, pending payments included. Below it, where that balance stands: **Mined** (the last confirmed head), **In L1 settlement** (settlements in the mempool), **Being proven** (RISC Zero mode) and **Off-chain only** (the next batch). **Deposit** moves L1 coins into a deposit covenant output, and the first deposit opens the account. **Pay** is an off-chain transfer. **Withdraw** pays out to a new address of the party's L1 wallet |
| Operator | **Real proof (RISC Zero)** picks the verifier (see below). The head (seq, value, root, confirmations of the head output) and the pending batch, with the root and value it would produce. **Settle batch on L1** runs `ledger.run_program` on the batch and broadcasts the settlement S, which pays the withdrawals |
| Bridge on L1 | The settlement as UTXOs: the head and the waiting deposit outputs go in (plus the Operator's fee coin), the new head and the withdrawal payouts come out. **Next** is the pending batch, with each deposit's refund countdown (CSV `R`); `#1`, `#2`, … are past settlements, with weights and fee |
| Header | **Reset bridge** starts over with a new bridge on the same chain (L1 wallets stay, off-chain balances start over). **Mine block** mines one block |
| Blocks | **Mine block** in the header. Each block shows its transactions, weight and which of this app's transactions it confirmed |
| Transactions | Every transaction the app sent, with its weight (WU) and confirmations |

Settlements go to the mempool, and **Mine block** confirms them. The head shows "mempool" until it confirms.

## Verifier: stand-in or RISC Zero

The verifier is part of the head's settle leaves (`covenants.Instance`), so it is fixed per bridge, and S checks
the proof in the head input's witness. Flipping the toggle or **Reset bridge** creates a new bridge on the same chain. L1
wallets stay, off-chain balances start over, and the old bridge's head stays on L1.

- **Stand-in** (default): the settle leaf checks an oracle signature over PI (`Bridge.proof_items`, `ledger.prove`).
  Settlement is instant.
- **RISC Zero**: the leaves embed the compressed verifier of the current guest image
  (`verifier_leaf.real_verifier`, cached in `rollup/zkproof/build/`: a few seconds with the cache, several minutes of
  full CPU without it). **Settle** proves the batch with `bridge-host prove` in a background thread, CPU only, and
  puts the receipt's witness items into S (`verifier_leaf.verifier`, `g.build_witness`, as
  `zkproof/regtest_one_batch.py`). Measured in this UI: 25 s for one deposit, 54 s for one transfer. The
  Operator card shows a timer, and Alice and Bob keep transacting meanwhile into the next batch, which builds on the
  batch being proven. A real S weighs about 310 kWU (310,620 WU for one deposit) and pays about 78k sats of fee at
  1 sat/vB. Two unconfirmed real settlements of one bridge exceed the mempool cluster limit (404 kWU), so a proven
  batch waits until the previous settlement has confirmed: mine a block when the card asks. If proving fails, the
  batch goes back in front of the queue and the error is shown. Inputs, receipts and prover logs are kept in
  `wallet/regtest-data/proofs/`.

## How it maps to the bridge code

`server.py` drives the same calls as `rollup/tests/live_runs.py` (`lifecycle`):

- the bridge is `transactions.Bridge(T_op=144, K=144)` over an account tree of depth 8. The Operator's L1 coins are a
  `transactions.Wallet` that pays for genesis and the settlement sponsor input;
- a deposit is `transactions.make_dep` (R = 288) paid to the bridge instance's `dep_spk` from the user's bitcoind wallet;
- L2 keys are `covenants.key("L2 alice")` etc. The page plays both users' wallets. Transfers and withdrawals are kept as
  intents and signed in program order (deposits, transfers, withdrawals) against the projected tree. Each one is
  checked by running the whole batch through `ledger.run_program` before it is accepted, so an overdraft or a dust
  balance is refused at once;
- settlement is `settle_tx(mode="op")`, checked with `testmempoolaccept`, then broadcast; then `Bridge.advance`. The
  prover input is `ledger.encode(bid, tree, old_value, seq, batch)`, as in `zkproof/regtest_one_batch.py`;
- the RISC Zero path imports `rollup/zkproof/verifier_leaf.py` on first use (not `regtest_one_batch` or `live_runs`).

Not exposed: forced withdrawal requests, deposit refunds, `settle_any` and `settle_forced` (see `rollup/tests/live_runs.py`).
