#!/usr/bin/env python3
"""Compact rollup (gsr-bridge scale-monolith Q12): guest cycles with the witness input, against the whole-tree
guest of branch main measured in measurements/scalability.json (gsr-bridge a460d2c).

Measured here: guest cycles (`bridge-host exec`, executor only) vs accounts in the tree, depth and batch items.
Derived: proving time per settlement and per transfer with the M4 Pro seconds per segment from scalability.json.
Writes measurements/compact_rollup.json.

  python3 rollup/measure/compact_rollup.py      (after `RISC0_SKIP_METAL=1 cargo build --release` in rollup/zkproof)
"""
import json
import sys
from pathlib import Path

sys.dont_write_bytecode = True
ROLLUP = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROLLUP), str(ROLLUP / "zkproof"), str(ROLLUP / "tests")]
import paths  # noqa: E402
import difftest as dt  # noqa: E402
import ledger  # noqa: E402
from gsrlib import sha  # noqa: E402

M = paths.MEASUREMENTS
CASES = ROLLUP / "zkproof/build/cases/compact"
BLOCK_S, T_OP = 600, 144


def scenario(D, n, users=()):
    """n filler accounts (keys need not be valid) and signing users, in a tree whose nodes are all computed."""
    s = dt.Scenario(f"compact D{D} n{n} u{len(users)}", D=D)
    for i in range(n):
        s.tree.set(i, sha(b"filler" + i.to_bytes(4, "little")), 10_000, 0)
    for j, u in enumerate(users):
        s.tree.set(n + j, u[1], 10_000_000, 0)
    s.old_value, s.t = s.tree.total(), s.tree.copy()
    return s


def execute(s, label):
    p = CASES / f"{label}.bin"
    p.write_bytes(ledger.encode(*s.bridge()))
    g = dt.run([str(dt.HOST), "exec", str(p)])
    assert g["ok"], label
    print(f"  {label:34} {g['cycles_user']:>11,} cycles {g['segments']:>4} segments {p.stat().st_size:>8,} B input", flush=True)
    return {"case": label, "cycles_user": g["cycles_user"], "segments": g["segments"], "input_bytes": p.stat().st_size}


def measure():
    CASES.mkdir(parents=True, exist_ok=True)
    users = [dt.k(f"compact{j}") for j in range(64)]
    rows, per = {}, {}
    for n in (1_000, 16_000, 100_000):
        rows[f"empty_N{n}"] = execute(scenario(24, n), f"D24_N{n}_empty")
    for D in (16, 24, 32):
        base = scenario(D, 1_000, users)
        rows[f"base_D{D}"] = execute(base, f"D{D}_base")
        for m in (16, 64):
            s = scenario(D, 1_000, users)
            for j in range(m):
                s.transfer(users[j], users[(j + 32) % 64][1], 1_000)
            rows[f"transfer_D{D}_{m}"] = execute(s, f"D{D}_transfer{m}")
        per[f"transfer_existing_D{D}"] = (rows[f"transfer_D{D}_64"]["cycles_user"] - rows[f"transfer_D{D}_16"]["cycles_user"]) / 48
    for m in (16, 64):
        s = scenario(24, 16_000, users)
        for j in range(m):
            s.transfer(users[j], dt.k(f"compact new {j}")[1], 1_000)
        rows[f"transfer_new_{m}"] = execute(s, f"D24_N16000_transfer_new{m}")
        s = scenario(24, 16_000, users)
        for j in range(m):
            s.withdraw(users[j], 5_000, dt.dest("tr", f"compact w{j}"))
        rows[f"withdrawal_{m}"] = execute(s, f"D24_N16000_withdrawal{m}")
    s = scenario(24, 16_000, users)
    rows["transfer_existing_N16000_64"] = execute(
        (lambda s: [s.transfer(users[j], users[(j + 32) % 64][1], 1_000) for j in range(64)] and s)(s), "D24_N16000_transfer64")
    for m in (8, 32):
        s = scenario(24, 16_000, users)
        for j in range(m):
            s.deposit(dt.k(f"compact dep {j}")[1], 50_000, f"compact dep {j}")
        rows[f"deposit_{m}"] = execute(s, f"D24_N16000_deposit{m}")
        s = scenario(24, 16_000, users)
        for j in range(m):
            s.request(users[j], 5_000, dt.dest("tr", f"compact r{j}"), f"compact req {j}")
        rows[f"request_{m}"] = execute(s, f"D24_N16000_request{m}")
    d = lambda a, b, n: (rows[a]["cycles_user"] - rows[b]["cycles_user"]) / n  # noqa: E731
    per.update({
        "empty_batch_by_accounts": {n: rows[f"empty_N{n}"]["cycles_user"] for n in (1_000, 16_000, 100_000)},
        "transfer_existing_D24_N16000": round((rows["transfer_existing_N16000_64"]["cycles_user"]
                                               - rows["base_D24"]["cycles_user"]) / 64),
        "transfer_new": round(d("transfer_new_64", "transfer_new_16", 48)),
        "withdrawal": round(d("withdrawal_64", "withdrawal_16", 48)),
        "deposit_new_key": round(d("deposit_32", "deposit_8", 24)),
        "request_honoured": round(d("request_32", "request_8", 24)),
    })
    per = {k: (round(v) if isinstance(v, float) else v) for k, v in per.items()}
    return list(rows.values()), per


def records(da):
    """Sizes of the DA's records, split into existing and new accounts (format: accounts.apply_leaves)."""
    n, o = accounts.read_varint(da, 0)
    out = {"existing": [], "new": []}
    for _ in range(n):
        start = o
        _, o = accounts.read_varint(da, o)
        f, o = accounts.read_varint(da, o)
        o += 32 if f & 1 else 0
        _, o = accounts.read_varint(da, o)
        out["new" if f & 1 else "existing"].append(o - start)
    return out


def da_case(N, m, new, rng):
    """The program's DA for m transfers from distinct senders to distinct existing accounts or to new keys, in a
    depth-24 tree of N accounts (packed at indices 0..N-1, as the operator assigns them) with balances log-uniform
    in [10^4, 10^8) sat."""
    tree, bid = ledger.AccountTree(24), sha(b"compact da")
    picks = rng.sample(range(N), 2 * m)
    senders, recips = picks[:m], picks[m:]
    keys = {i: dt.k(f"compact da {i}") for i in senders}
    for i in range(N):
        tree.set(i, keys[i][1] if i in keys else sha(b"filler" + i.to_bytes(4, "little")), int(10 ** rng.uniform(4, 8)), 0)
    batch = ledger.Batch(beneficiary=dt.BENEF)
    for j, (i, r) in enumerate(zip(senders, recips)):
        to = sha(b"compact new" + j.to_bytes(4, "little")) if new else tree.leaves[r][0]
        a = rng.randint(1_000, tree.leaves[i][1] // 2)
        batch.transfers.append((i, to, a, 0, sign_schnorr(keys[i][0], ledger.transfer_msg(bid, i, to, a, 0), aux=bytes(32))))
    _, tr = ledger.run_program(bid, tree, tree.total(), 0, batch)   # also replays the DA in Python against the program
    rec = records(tr.da)
    row = {"accounts": N, "transfers": m, "recipients": "new" if new else "existing", "da_bytes": len(tr.da),
           "changed_accounts": 2 * m, "da_bytes_before_q5": 4 + OLD_DA_PER_ACCOUNT * 2 * m,
           **{f"bytes_per_{k}_account": round(sum(v) / len(v), 2) for k, v in rec.items() if v}}
    print("  da", row, flush=True)
    return row


def da_measure(room):
    rng = random.Random(5)
    rows = [da_case(N, 920, new, rng) for N in (16_000, 1_000_000) for new in (False, True)]
    # A settlement that fills the room: more changed accounts in the same tree, so smaller index deltas.
    e = rows[2]["bytes_per_existing_account"]
    rows.append(da_case(1_000_000, int(room // (2 * e)), False, rng))
    assert rows[-1]["da_bytes"] + 3 <= room, rows[-1]
    # The settlement carries the DA as one witness item, so S grows by its bytes (stand-in verifier, offline consensus).
    items, das = [], []
    for n in (1, 10, 50, 100, 300):
        S, Ss, tr = measure_costs.settle_case(10, 4, 0, n_transfers=n)
        items.append((S, Ss))
        das.append(len(tr.da))
    res = measure_txs(items)
    assert all("error" not in r for r in res), res
    tx = [{"transfers_to_new_accounts": n, "da_bytes": d, "weight": S.get_weight(), "weight_minus_da": S.get_weight() - d}
          for n, d, (S, _) in zip((1, 10, 50, 100, 300), das, items)]
    for r in tx:
        print("  settle", r, flush=True)
    return rows, tx


def main():
    sc = json.loads((M / "scalability.json").read_text())
    rows, per = measure()
    da_rows, da_tx = da_measure(sc["l1_one_bridge"]["room_WU"])
    seg_s, cps = sc["proving"]["seconds_per_segment"], sc["proving"]["user_cycles_per_segment"]
    old = sc["cycles_model"]
    tx = per["transfer_existing_D24"]
    hours = lambda c, hal: round(c / cps * seg_s[hal] / 3600, 2)  # noqa: E731
    full = 920 * tx                                   # a full settlement of two-party transfers (L1-bound today)
    derived = {
        "per_account_in_tree": {"before": old["per_account_in_tree_D24"], "after": 0},
        "per_transfer_existing": {"before": old["per_transfer_existing"], "after": tx},
        "per_transfer_new_at_16k_accounts": {"before": old["per_transfer_new_at_16k_accounts"], "after": per["transfer_new"]},
        "per_withdrawal": {"before": old["per_withdrawal"], "after": per["withdrawal"]},
        "settlement_for_1M_accounts_empty_batch_hours_metal": {
            "before": sc["proving"]["current_guest_tree_rebuild_D24"]["1000000"]["hours_metal"],
            "after": hours(per["empty_batch_by_accounts"][100_000], "metal")},
        "machine_seconds_per_transfer": {hal: round(tx / cps * seg_s[hal], 1) for hal in seg_s},
        "transfers_per_m4_pro_metal": {"per_block": int(BLOCK_S / (tx / cps * seg_s["metal"])),
                                       "per_day": int(BLOCK_S * T_OP / (tx / cps * seg_s["metal"]))},
        "full_settlement_920_transfers": {"cycles": full, "hours_cpu": hours(full, "cpu"), "hours_metal": hours(full, "metal"),
                                          "m4_pros_metal_to_settle_every_block": round(full / cps * seg_s["metal"] / BLOCK_S)},
        "accounts_per_m4_pro": "not limited by proving: the witness grows with the batch, not with the tree",
    }
    l1, room = sc["l1_one_bridge"], sc["l1_one_bridge"]["room_WU"]
    full = da_rows[-1]                                 # the fullest settlement measured, 1M accounts
    nr = next(r for r in da_rows if r["accounts"] == 1_000_000 and r["recipients"] == "new")
    e, nw = full["bytes_per_existing_account"], nr["bytes_per_new_account"]
    fixed = {r["weight_minus_da"] for r in da_tx}
    between, to_new = int(room // (2 * e)), int(room // (nr["bytes_per_existing_account"] + nw))
    q5 = {
        "WU_per_changed_account": {"before": l1["WU_per_changed_account"],
                                   "after_existing": e, "after_new": nw,
                                   "note": "1 WU per DA byte: S minus its DA varies by "
                                           f"{max(fixed) - min(fixed)} WU over {len(da_tx)} settlements (item length prefix)"},
        "transfers_per_block": {"before": l1["transfers_per_block"]["two_new_accounts_each"],
                                "after_between_existing_accounts": between, "after_to_a_new_account": to_new,
                                "measured_full_settlement": {"transfers": full["transfers"], "da_bytes": full["da_bytes"],
                                                             "room_WU": room}},
        "WU_per_transfer_full_settlement": {"before": sc["base_layer"]["WU_per_transfer_full_settlement"]["two_new_accounts_each"],
                                            "after_between_existing_accounts": round(400_000 / between),
                                            "after_to_a_new_account": round(400_000 / to_new)},
        "base_layer_payments_per_block": sc["base_layer"]["payments_per_block"],
        "m4_pros_metal_to_prove_a_full_block_every_block": {
            "between_existing_accounts": round(between * tx / cps * seg_s["metal"] / BLOCK_S),
            "to_a_new_account": round(to_new * per["transfer_new"] / cps * seg_s["metal"] / BLOCK_S)},
    }
    out = {"label": "guest cycles measured (bridge-host exec); DA measured (program output) and S weights measured "
                    "(gsr consensus, stand-in verifier); hours, machines and transfers per block derived",
           "image_id": dt.subprocess.run([str(dt.HOST), "id"], capture_output=True, text=True).stdout.strip(),
           "cycles_measured": rows, "cycles_per_item": per, "q12_before_after": derived,
           "da_measured": da_rows, "settlement_vs_da": da_tx, "q5_before_after": q5}
    (M / "compact_rollup.json").write_text(json.dumps(out, indent=1) + "\n")
    print(json.dumps(per, indent=1))
    print(json.dumps(derived, indent=1))
    print(json.dumps(q5, indent=1))


if __name__ == "__main__":
    main()
