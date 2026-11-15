# operator/: the rollup on gsr-net

An operator for the rollup on [gsr-net](https://github.com/bitcoin-gsr/gsr-net), the public GSR signet with
30-second blocks, and a JSON API that programs and agents use directly. Users keep their keys: the operator
returns the digest of each transfer or withdrawal, the user signs it with BIP 340, and the operator batches
the signed messages, proves each batch with RISC Zero and broadcasts the settlement.

This is branch `gsr-net-scale`: the operator on scale's guest, verifier and Metal prover. Branch `gsr-net` runs
the same operator on main's guest (first deployment and load test, kept below as the baseline).

```sh
python3 operator/server.py                    # gsr-net, through the local node below; API on http://127.0.0.1:8750/v1
python3 operator/server.py --chain regtest    # a private regtest node that mines every 10 s (--verifier stand-in: no proving)
python3 operator/client.py --help             # the client and CLI, standard library only
```

## Setup

The operator talks to a local gsr-net node over RPC (cookie in `~/.bitcoin-gsr-net/signet_21a9c698/`). Build the
pinned commit with `core.patch` as in gsr-net's README; this checkout keeps that build in
`projects/gsr-net/core` (ignored there), with `bitcoind` and `bitcoin-cli` in `projects/gsr-net/bin`:

```sh
cat > ~/.bitcoin-gsr-net/bitcoin.conf <<EOF
signet=1
server=1
[signet]
signetchallenge=0014fc65bb67e5653778c206cfe6aca97084d817cb79
vbparams=tapleaf_0xc2:-1:0
addnode=204.168.231.217:38333
dnsseed=0
fixedseeds=0
EOF
../gsr-net/bin/bitcoind -datadir=$HOME/.bitcoin-gsr-net -daemon
```

The prover is `rollup/zkproof/target/release/bridge-host` (image `39e4ff42…`), built with the Metal patch, so
segments, lift and join run on the Apple GPU. The final proof runs on the CPU under `rollup/zkproof/fri-params.json`,
which the operator passes to `bridge-host prove`. The verifier comes from `rollup/zkproof/build`; see
`rollup/zkproof/README.md`. CPU work uses 10 threads (`RAYON_NUM_THREADS`).

On its first start the operator makes random keys (bridge operator key, L1 fee wallet, its own L2 account),
funds the fee wallet from the gsr-net faucet, or waits for coins at the address it prints if the faucet's
hourly limit refuses, and broadcasts the genesis. State, keys included, is in `operator/data/<chain>/state.pickle`
(0600, ignored by git), so a restart continues the same bridge. To start a new bridge, move that file away.

## API

`GET /v1` describes everything below in JSON, with a quickstart, the digest formats and the error codes, so an
agent can start from that one URL.

| | |
|---|---|
| `GET /v1/status` | Height, bridge id, head (seq, value, root, confirmations), queue, the proof in progress, recent batches with weights and fees |
| `GET /v1/accounts/{pk}` | `balance.available` (after every queued op), `settled` (newest settlement on L1), `confirmed` (newest one in a block); `index`, `next_nonce`, the deposit address, recent ops |
| `POST /v1/deposit-address {pk}` | Registers `pk` and returns its deposit address: the bridge's deposit covenant with `pk` as recipient and refund key, `R = 288` blocks |
| `POST /v1/faucet {address}` | gsr-net: the public faucet (1 coin, once per hour per address and IP); regtest: 0.01 coin from the miner |
| `POST /v1/prepare {type, from, to \| address, amount}` | Checks the op against the next batch; returns `digest`, `index`, `bridge_id` and the `submit` object |
| `POST /v1/submit {…submit, sig}` | Queues the signed op; returns it with its `id`. Resubmitting the same signature returns the same op |
| `GET /v1/ops/{id}?until=confirmed&timeout=600` | An op; with `until`, waits until it reaches that status: `queued` → `proving` → `waiting` → `broadcast` → `confirmed` |

Errors are HTTP 4xx with `{"error": {"code", "message"}}`. The codes are `bad_request`, `bad_address`, `below_dust`,
`no_account`, `insufficient_balance`, `stale_nonce`, `bad_signature`, `withdrawal_queued`, `rejected_by_program`
(for example a balance that would end between 0 and 330 sats) and `not_found`.

An agent's whole flow with the client:

```sh
export GSR_ROLLUP_URL=http://127.0.0.1:8750 GSR_ROLLUP_KEY=~/.gsr-rollup/agent.key
python3 operator/client.py keygen                      # {"pk": …}
python3 operator/client.py faucet                      # 1 coin to this key's deposit address
python3 operator/client.py account                     # the deposit's op, then balance.available
python3 operator/client.py pay <pk> 300000             # {"id": …, "status": "queued"}
python3 operator/client.py withdraw tb1p… 100000
python3 operator/client.py wait <id>                   # returns once the settlement is in a block
```

The client recomputes every digest from the fields it asked for before signing, so the operator cannot get a
signature over a different message.

## How a batch runs

Every second the operator scans new blocks: payments to registered deposit addresses become deposit ops,
coins to the fee wallet are added, and settlements confirm. Once the oldest queued op has waited `--batch-wait`
seconds (default 20), the queue's front becomes a batch in program order: up to 32 deposits, then up to
`--max-ops` (default 32) transfers and withdrawals. `bridge-host prove` proves it and S is broadcast. The cap
bounds the proof. On scale a transfer costs about 32k guest cycles in a large batch (main: about 306k, mostly its
BIP 340 signature, which scale checks as one batch), and the final proof is a fixed CPU step per batch. So larger
batches pay off; the gsr-net runs use `--max-ops 256`. New ops meanwhile go into the next batch, which builds on the
batch being proven. S waits for the previous settlement to confirm. Two unconfirmed settlements chained through the
head must fit the mempool's 404 kWU cluster limit, which main's ~310 kWU settlements exceed. If proving or
broadcasting fails, the batch goes back to the front of the queue.

Two rules keep signatures valid when they are executed. Signatures commit to the sender's index and nonce, and
the program runs transfers before withdrawals. So a transfer from an account with a withdrawal in the next batch
is refused (`withdrawal_queued`). An account created by a queued transfer can send only once that batch is being
proven (`no_account`).

## Measured on gsr-net (2026-11-15)

With main's guest (branch `gsr-net`): bridge `afe8de55…`, genesis `be4bf97c…`, at block 67,143.

| Settlement | Ops | Weight | Fee | Proved in |
|---|---|---|---|---|
| #1 `360b0f65…` | Alice's deposit of 1,000,000 sats, then her transfer of 300,000 to Bob | 310,797 WU | 77,701 sat | 93.7 s |
| #2 `fbaaa14a…` | Bob's withdrawal of 100,000 sats to a P2TR address (S's output 1) | 310,283 WU | 77,572 sat | 94.0 s |

Each took about two to three minutes from the op to a confirmed settlement: proving, then the next 30-second block.

With scale's guest on regtest, the same contents (one deposit, one transfer) settle in 172,824 WU for 43,207 sat.
They proved in 175 s: 28 s on the GPU for the segment, 4 s of recursion and 142 s for the CPU's final proof, whose
28-bit grinding varies from run to run.

## Load test

`operator/simulate.py` plays many users through the same API:

```sh
python3 operator/simulate.py init --users 100 --deposit 100000 --fund-key FILE   # keys, deposit addresses, one L1 tx paying them all
python3 operator/simulate.py run --start-rate 0.02 --end-rate 1 --ramp-minutes 20 --minutes 25 --max-backlog 100
python3 operator/simulate.py report                                               # settlements, proving, latency, limits
```

`run` walks the users in turn at a rate that ramps up. A user with a balance pays 5–20 % of it to a random
other user. Submissions pause while the operator's queue holds `--max-backlog` ops. `report` reads the
operator's settlements (`GET /v1/batches`) and the run's ops, and derives per-transfer proving cost, on-chain
weight and the throughput limits. Keys, runs and reports are kept in `operator/data/sim/`.

**Scale's guest (2026-11-15, `measurements/gsrnet_load.json`).** The same run: 100 users, ramp from 0.02 to 1
transfer/s over 20 min, 25 min in all, queue capped at 100. Up to 256 transfers per batch, Metal prover. Bridge
`714c631c…`.

| Settlement | Deposits | Transfers | Weight | On-chain data | Fee | Segments | Guest cycles | Proved in |
|---|---|---|---|---|---|---|---|---|
| #1 `58926449…` | 32 | 0 | 196,382 WU | 1,185 B | 49,097 sat | 1 | 0.22 M | 93 s |
| #4 `e7a49f73…` | 4 | 31 | 177,972 WU | 367 B | 44,494 sat | 2 | 1.60 M | 239 s |
| #5 `b4456bdf…` | 0 | 95 | 174,055 WU | 496 B | 43,515 sat | 4 | 3.42 M | 418 s |
| #6 `c6504ecc…` | 0 | 100 | 172,744 WU | 501 B | 43,187 sat | 4 | 3.56 M | 320 s |

Against main's run:

| | main | scale |
|---|---|---|
| Guest cycles per transfer | ~350k | ~31k |
| Proving per transfer, this Mac | ~68 s (CPU) | ~3–4 s (Metal plus CPU) |
| Prover throughput | 0.015 transfers/s | 0.25–0.31 transfers/s |
| Settlement with no transfers | ~310 kWU | ~173 kWU |
| On-chain data per transfer, 100 users | ~60 B | ~5 B |
| Fee per transfer, fullest batch | 1,326 sat (#5, 64 ops) | 432 sat (#6, 100 transfers) |
| Transfers accepted in 25 min | 137 | 444 |
| Median time to a confirmed settlement | 16 min (9 transfers) | 10 min (244 transfers) |

- **Bitcoin's limit at scale's encoding** is about 342,000 transfers per 4 MWU block (11.2 WU per transfer between
  two existing accounts): about 570/s on 10-minute blocks. The prover here is more than 2,000 times short of that.
- **The fixed parts set the pace.** #6's 100 transfers cost 228 s of segments, 28 s of recursion and 62 s of final
  proof, whose 28-bit grinding runs on the CPU and took 45–156 s across batches. The queue cap of 100 kept batches at
  about 100 transfers. Larger batches spread the final proof further.
- **On-chain data stops growing.** With 100 users, a batch's data is about 500 B whether it holds 95 or 100
  transfers, because each account appears once with its final balance. #6 is lighter than #5.

**Baseline: main's guest (2026-11-15, branch `gsr-net`, `measurements/gsrnet_load_main.json`).** 100 users, ramp
from 0.02 to 1 transfer/s over 20 min, 25 min in all, queue capped at 100, at most 32 transfers per batch. CPU
prover (10 threads, M4 Pro).

| Settlement | Deposits | Transfers | Weight | Fee | Segments | Guest cycles | Proved in |
|---|---|---|---|---|---|---|---|
| #3 `8f3a6079…` | 32 | 0 | 334,791 WU | 83,699 sat | 1 | 0.76 M | 183 s |
| #4 `934e0ca4…` | 32 | 9 | 336,736 WU | 84,185 sat | 5 | 4.28 M | 842 s |
| #5 `1797bf9f…` | 32 | 32 | 339,399 WU | 84,851 sat | 13 | 12.14 M | 2,283 s |

- **Proving decides throughput.** A transfer costs about 350k guest cycles, so about 68 s of proving on this
  machine: 0.015 transfers/s. #5 spent 1,862 s proving segments (143 s each), 412 s on recursion and 8 s on the
  final step.
- **Bitcoin is far from the limit.** The fixed ~310 kWU proof and verifier dominates each settlement. #5 is
  only ~2.7 kWU heavier than #4 for 23 more transfers, about 116 WU each. At 96 WU per transfer, a 4 MWU block
  holds about 38,000 transfers: about 64/s on 10-minute blocks, about 1,280/s on gsr-net's 30-second blocks.
- **The run ran into the prover.** It offered up to 1/s, got 137 transfers accepted with no rejections, and spent
  1,015 of 1,500 s paused because the queue was full. The 9 transfers in #4 confirmed a median 16 minutes after
  submission.

## Not done yet

- Forced requests and `settle_forced`/`settle_any` (exits without the operator) are in the bridge and in
  `rollup/tests/live_runs.py`, but not in this API.
- The API listens on 127.0.0.1 only. Running it on the gsr-net server behind its Caddy is the next step.
- Reorgs are not handled (gsr-net has one miner). A crash between broadcasting S and saving the state would
  need a manual fix.
- The tree has depth 8, so at most 256 accounts.
- A gsr-net reset ends the bridge: the operator refuses to start when the genesis is gone.
