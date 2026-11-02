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


def main():
    rows, per = measure()
    sc = json.loads((M / "scalability.json").read_text())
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
    out = {"label": "guest cycles measured (bridge-host exec); hours derived with scalability.json's seconds per segment",
           "image_id": dt.subprocess.run([str(dt.HOST), "id"], capture_output=True, text=True).stdout.strip(),
           "cycles_measured": rows, "cycles_per_item": per, "q12_before_after": derived}
    (M / "compact_rollup.json").write_text(json.dumps(out, indent=1) + "\n")
    print(json.dumps(per, indent=1))
    print(json.dumps(derived, indent=1))


if __name__ == "__main__":
    main()
