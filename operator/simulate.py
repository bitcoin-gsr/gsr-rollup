#!/usr/bin/env python3
"""Load test for the rollup operator: many users paying each other through the API, at a rising rate.

  python3 operator/simulate.py init --users 100 --deposit 100000 --fund-key FILE
  python3 operator/simulate.py run --start-rate 0.05 --end-rate 1 --ramp-minutes 20 --minutes 30 --max-backlog 150
  python3 operator/simulate.py report

init makes the users' keys (operator/data/sim/keys.json, 0600), registers their deposit addresses and pays all
of them in one L1 transaction, from the key-path P2TR coin of FILE's secret key, through the local gsr-net node.

run walks the users in turn at a rate that ramps from start to end (transfers per second). A user with a balance
pays a random 5-20 % of it to a random other user, signed here exactly as client.py does. It pauses while the
operator's queue holds max-backlog ops or more, samples the operator's status every 10 s and writes
operator/data/sim/run-<time>.json.

report combines the newest run with the operator's batches: weight, fee and on-chain data per settlement, proving
time and guest cycles per transfer, latency, and the throughput limits that follow from them.
"""
import argparse
import importlib.util
import json
import os
import random
import secrets
import statistics
import sys
import time
from collections import Counter
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
SIM = HERE / "data" / "sim"
KEYS = SIM / "keys.json"
_spec = importlib.util.spec_from_file_location("client", HERE / "client.py")
client = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(client)
DUST = 330
BLOCK_WU = 4_000_000
LEAF_WU = 5.59  # one changed existing account in the on-chain data (branch scale: varint diff encoding, compact_rollup.json)
DEP_WU = 761    # one deposit input in a settlement (measurements/cost_model.json, settle_vs_deposits)


def write_keys(users):
    SIM.mkdir(parents=True, exist_ok=True)
    tmp = KEYS.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(users, f, indent=1)
    tmp.replace(KEYS)


def init(a, api):
    users = json.loads(KEYS.read_text()) if KEYS.exists() else []
    while len(users) < a.users:
        sk = secrets.token_bytes(32)
        users.append({"sk": sk.hex(), "pk": client.pubkey(sk).hex()})
    for u in users:
        u["deposit"] = api.call("POST", "/v1/deposit-address", {"pk": u["pk"]})["address"]
    write_keys(users)
    out = {"users": len(users), "keys": str(KEYS)}
    if a.fund_key:
        out["funding_txid"] = fund(users[:a.users], a.deposit, Path(a.fund_key).expanduser())
    print(json.dumps(out, indent=1))


def fund(users, amount, key_file):
    """One L1 transaction paying every user's deposit address, from the key's largest coin."""
    sys.path.insert(0, str(HERE))
    import server  # the node RPC and the bridge's transaction helpers
    import transactions
    from gsrlib import compute_xonly_pubkey, p2tr_key_spk
    node = server.SignetNode(Path.home() / ".bitcoin-gsr-net", 38332)
    w = transactions.Wallet("unused")
    w.sk = bytes.fromhex(key_file.read_text().strip())
    w.pk = compute_xonly_pubkey(w.sk)[0]
    w.spk = p2tr_key_spk(w.pk)
    found = node.cli("scantxoutset", "start", [f"addr({node.addr(w.spk)})"])["unspents"]
    if not found:
        raise SystemExit(f"no confirmed coins at {node.addr(w.spk)}")
    c = max(found, key=lambda u: u["amount"])
    coin = transactions.Utxo(c["txid"], c["vout"], server.sats(c["amount"]), bytes(w.spk))
    if coin.value < amount * len(users) + 50_000:
        raise SystemExit(f"the largest coin has {coin.value} sats; {amount * len(users)} needed")
    outs = [(amount, client.address_spk(u["deposit"])) for u in users] + [(0, w.spk)]
    tx = transactions.mk([(coin, 0xfffffffd)], outs)
    transactions.finalize(tx, [coin.txout()], w, 0, 1.0, lambda t: None)
    r = node.accept(tx)[0]
    if not r.get("allowed"):
        raise SystemExit(f"funding rejected: {r.get('reject-reason')}")
    node.send(tx)
    return tx.txid_hex


def send(api, sk, pk, to, amount):
    """prepare → recompute the digest → sign → submit, as client.py does."""
    prep = api.call("POST", "/v1/prepare", {"type": "transfer", "from": pk, "to": to, "amount": amount})
    sub = prep["submit"]
    d = client.digest(bytes.fromhex(prep["bridge_id"]), sub | {"index": prep["index"]})
    if d.hex() != prep["digest"] or sub["to"] != to or sub["amount"] != amount:
        raise client.ApiError({"code": "digest_mismatch", "message": "prepared digest differs"})
    return api.call("POST", "/v1/submit", sub | {"sig": client.sign(sk, d).hex()})


def pick_amount(bal, rnd):
    if bal < 2 * DUST:
        return None
    amount = max(DUST, int(bal * rnd.uniform(0.05, 0.20)))
    return bal if bal - amount < DUST else amount   # never leave a balance between 0 and 330 sats


def run(a, api):
    users = json.loads(KEYS.read_text())[:a.users]
    pks = [u["pk"] for u in users]
    rnd = random.Random(a.seed)
    st = api.call("GET", "/v1/status")
    rec = {"started": time.time(), "args": vars(a), "start_seq": st["head"]["seq"], "samples": [], "ops": [],
           "errors": Counter(), "skipped_no_funds": 0, "paused_s": 0}
    t0 = next_t = time.time()
    i, last_sample, backlog = 0, 0.0, st["queue"]["ops"]
    print(f"simulating {len(users)} users for {a.minutes} min, {a.start_rate} -> {a.end_rate} transfers/s", flush=True)
    try:
        while time.time() - t0 < a.minutes * 60:
            el = time.time() - t0
            rate = a.start_rate + (a.end_rate - a.start_rate) * min(1.0, el / max(1.0, a.ramp_minutes * 60))
            if time.time() - last_sample >= 10 or backlog >= a.max_backlog:
                st = api.call("GET", "/v1/status")
                backlog, last_sample = st["queue"]["ops"], time.time()
                rec["samples"].append({"t": round(el, 1), "rate": round(rate, 3), "queue": backlog,
                                       "proving": st["proving"], "head_seq": st["head"]["seq"],
                                       "accepted": len(rec["ops"])})
                print(f"t={el:6.0f}s rate={rate:.2f}/s accepted={len(rec['ops'])} queue={backlog} "
                      f"head=#{st['head']['seq']} proving={st['proving'] and st['proving']['ops']}", flush=True)
            if backlog >= a.max_backlog:
                time.sleep(5)
                rec["paused_s"] += 5
                next_t = time.time()
                continue
            time.sleep(max(0.0, next_t - time.time()))
            next_t += 1.0 / rate
            u = users[i % len(users)]
            i += 1
            try:
                bal = api.call("GET", f"/v1/accounts/{u['pk']}")["balance"]["available"]
                amount = pick_amount(bal, rnd)
                if amount is None:
                    rec["skipped_no_funds"] += 1
                    continue
                to = rnd.choice([p for p in pks if p != u["pk"]])
                op = send(api, bytes.fromhex(u["sk"]), u["pk"], to, amount)
                rec["ops"].append({"id": op["id"], "t": round(time.time() - t0, 2), "rate": round(rate, 3)})
                backlog += 1
            except client.ApiError as e:
                rec["errors"][(e.err or {}).get("code", "unknown")] += 1
    except KeyboardInterrupt:
        pass
    rec["ended"] = time.time()
    path = SIM / f"run-{time.strftime('%Y%m%d-%H%M%S', time.localtime(rec['started']))}.json"
    path.write_text(json.dumps(rec, indent=1))
    print(json.dumps({"run": str(path), "accepted": len(rec["ops"]), "errors": rec["errors"],
                      "skipped_no_funds": rec["skipped_no_funds"], "paused_s": rec["paused_s"]}, indent=1))


def fit(xs, ys):
    """Least squares y = a + b·x."""
    mx, my = statistics.fmean(xs), statistics.fmean(ys)
    vx = sum((x - mx) ** 2 for x in xs)
    b = sum((x - mx) * (y - my) for x, y in zip(xs, ys)) / vx if vx else 0.0
    return my - b * mx, b


def report(a, api):
    runs = sorted(SIM.glob("run-*.json"))
    if not runs:
        raise SystemExit("no runs yet")
    rec = json.loads(runs[-1].read_text())
    batches = [b for b in api.call("GET", "/v1/batches")["batches"] if b["seq"] > rec["start_seq"]]
    ops = [api.call("GET", f"/v1/ops/{o['id']}") for o in rec["ops"]]
    status = Counter(o["status"] for o in ops)
    lat = sorted(o["confirmed_at"] - o["queued_at"] for o in ops if o.get("confirmed_at"))
    proven = [b for b in batches if b.get("cycles_user") and b.get("proved_in")]
    out = {"run": runs[-1].name, "minutes": round((rec["ended"] - rec["started"]) / 60, 1),
           "submitted_ok": len(rec["ops"]), "errors": rec["errors"], "skipped_no_funds": rec["skipped_no_funds"],
           "paused_s": rec["paused_s"], "op_status": status,
           "max_queue": max((s["queue"] for s in rec["samples"]), default=0),
           "offered_rate_end": rec["args"]["end_rate"],
           "batches": [{k: b.get(k) for k in ("seq", "deposits", "transfers", "weight", "da_bytes", "fee",
                                               "segments", "cycles_user", "proved_in")} for b in batches]}
    if lat:
        out["latency_s"] = {"median": round(statistics.median(lat)), "p90": round(lat[int(0.9 * (len(lat) - 1))]),
                            "max": round(lat[-1]), "confirmed_ops": len(lat)}
    if proven:
        tr = [b["transfers"] for b in proven]
        cyc = [b["cycles_user"] for b in proven]
        secs = [b["proved_in"] for b in proven]
        c0, c_tr = fit(tr, cyc) if len(set(tr)) > 1 else (0.0, sum(cyc) / max(1, sum(tr)))
        s_per_cycle = sum(secs) / sum(b["cycles_user"] for b in proven)
        s_tr = c_tr * s_per_cycle
        fixed = [b["weight"] - b["da_bytes"] - DEP_WU * b["deposits"] for b in batches]
        F = statistics.median(fixed)
        worst = 2 * LEAF_WU          # a transfer between two existing accounts no other op of the batch touches
        only = [b for b in batches if b["transfers"] and not b["deposits"]]
        out["per_transfer"] = {"guest_cycles": round(c_tr), "proving_s": round(s_tr, 1),
                               "onchain_data_bytes_measured": round(sum(b["da_bytes"] for b in only) /
                                                                    sum(b["transfers"] for b in only), 1) if only else None,
                               "onchain_wu_at_most": worst, "fee_share_sat":
                               round(statistics.fmean(b["fee"] / max(1, b["transfers"] + b["deposits"])
                                                      for b in batches))}
        out["per_batch_fixed"] = {"guest_cycles": round(c0), "settlement_wu": round(F),
                                  "proving_s_per_segment": round(sum(secs) / sum(b["segments"] for b in proven), 1)}
        l1_per_block = (BLOCK_WU - F) / worst
        out["throughput_limits"] = {
            "prover_this_machine_tps": round(1 / s_tr, 3),
            "l1_consensus_per_block": round(l1_per_block),
            "l1_consensus_tps_gsrnet_30s": round(l1_per_block / 30, 1),
            "l1_consensus_tps_mainnet_600s": round(l1_per_block / 600, 1),
            "note": f"L1 counts each transfer as two changed existing accounts ({worst:.1f} WU); transfers among "
                    "accounts already changed in the batch add no on-chain data",
        }
    path = SIM / runs[-1].name.replace("run-", "report-")
    path.write_text(json.dumps(out, indent=1))
    print(json.dumps(out, indent=1))


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0],
                                 formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    ap.add_argument("--url", default=os.environ.get("GSR_ROLLUP_URL", "http://127.0.0.1:8750"))
    sp = ap.add_subparsers(dest="cmd", required=True)
    p = sp.add_parser("init")
    p.add_argument("--users", type=int, default=100)
    p.add_argument("--deposit", type=int, default=100_000, help="sats per user")
    p.add_argument("--fund-key", help="file with the hex secret key whose key-path P2TR coin pays the deposits")
    p = sp.add_parser("run")
    p.add_argument("--users", type=int, default=100)
    p.add_argument("--start-rate", type=float, default=0.05)
    p.add_argument("--end-rate", type=float, default=1.0)
    p.add_argument("--ramp-minutes", type=float, default=20)
    p.add_argument("--minutes", type=float, default=30)
    p.add_argument("--max-backlog", type=int, default=150)
    p.add_argument("--seed", type=int, default=1)
    sp.add_parser("report")
    a = ap.parse_args()
    api = client.Client(a.url, os.devnull)
    {"init": init, "run": run, "report": report}[a.cmd](a, api)


if __name__ == "__main__":
    main()
