#!/usr/bin/env python3
"""gsr-bridge/v1 on regtest with the REAL RISC Zero verifier in the settlement (no oracle key anywhere).

The proof covers the batch's deposit outpoints, which exist only once the deposits are on chain, so the run
has two phases around one proving step:

  python3 rollup/zkproof/regtest_one_batch.py prepare [DIR]
      fresh private regtest (gsr-net binary, 0xc2 active, -acceptnonstdtxn=0); the settle leaves carry the real
      verifier for this guest image (verifier_leaf.real_verifier); genesis, two deposits (mined); batch 1 = collect
      both deposits, alice -> carol 50k, bob withdraws 30k; runs ledger and the guest in the executor (journals must
      match); writes DIR/input.bin and DIR/state.pkl; stops the node.

  /usr/bin/time -l rollup/zkproof/target/release/bridge-host prove DIR/input.bin DIR/receipt 2> DIR/prove-time.txt

  python3 rollup/zkproof/regtest_one_batch.py finish [DIR]
      restarts the node; checks the receipt (image ID, journal = pi, padded suite, and that the verifier generated
      from it equals the one in the settle leaves); two altered settlements rejected (the receipt for another
      transition, a receipt made under the old control root 5edc9538); S1 with the receipt (operator; pays bob;
      standard policy, mined); users rebuild the tree from chain data (DA). -> measurements/zkproof_regtest.json

An exit without the operator is a forced settlement, which needs a proof of its own; tests/live_runs.py exercises it
with the stand-in. All three settle leaves end with the same verifier.

DIR defaults to rollup/zkproof/build/regtest-real. Node ports 28843/28844.
"""
import dataclasses
import json
import pickle
import re
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent), str(HERE.parent / "tests")]
import verifier_leaf  # noqa: E402  (puts risc0-succinct/tools and bridge/ on sys.path)
import covenants  # noqa: E402
import live_runs  # noqa: E402
import ledger  # noqa: E402
import transactions  # noqa: E402
from gsrlib import Regtest, sha, sign_schnorr  # noqa: E402

HOST = HERE / "target/release/bridge-host"
OUT = HERE.parent.parent / "measurements/zkproof_regtest.json"


def node(d):
    return Regtest(d / "regtest", rpcport=28843, port=28844)


def image_id():
    return bytes.fromhex(subprocess.run([str(HOST), "id"], capture_output=True, text=True, check=True).stdout.strip())


# ---------------------------------------------------------------------------------------------
def prepare(d):
    d.mkdir(parents=True, exist_ok=True)
    img = image_id()
    covenants.use_side_system(ledger.REQ_LEN, verifier_leaf.real_verifier(img))
    rt = node(d)
    rt.start()
    net = live_runs.Network(rt, rt.wallet, rt.mine)
    try:
        ws = live_runs.build_people(net)
        for w in ws.values():
            net.fund_wallet(w, 6, 1_000_000)
        net.mine(1)
        A, Bk, C, OPB = live_runs.l2("alice"), live_runs.l2("bob"), live_runs.l2("carol"), live_runs.l2("operator-beneficiary")
        bridge = transactions.Bridge(T_op=3, K=4, operator_label="operator R")
        tree0 = ledger.AccountTree(8)
        tree0.set(0, live_runs.l2("creator")[1], 10_000, 0)
        g, gs = bridge.genesis(ws["creator"], tree0.root()[0], tree0.total(), ledger.leaves_blob(tree0),
                               height=net.height(), side=tree0)
        bridge.head.born = net.send("genesis (settle leaves with the real verifier)", g, gs)["height"]
        ws["creator"].coins.append(transactions.utxo_of(g, 2))
        d1, d1s, dep1 = bridge.deposit_tx(ws["alice"], A[1], 200_000, R=6)
        net.send("deposit alice 200k", d1, d1s, mine=False)
        d2, d2s, dep2 = bridge.deposit_tx(ws["bob"], Bk[1], 150_000, R=6)
        net.send("deposit bob 150k", d2, d2s)
        for w, t in ((ws["alice"], d1), (ws["bob"], d2)):
            w.coins.append(transactions.utxo_of(t, 1))
        du1, du2 = transactions.utxo_of(d1, 0), transactions.utxo_of(d2, 0)
        batch = ledger.Batch(deposits=[(du1.outpoint36, du1.value, dep1), (du2.outpoint36, du2.value, dep2)], beneficiary=OPB[1])
        tmp = bridge.head.side.copy()
        for _, amt, dep in batch.deposits:
            ledger.credit(tmp, dep[32:64], amt)
        ia, ib = tmp.by_pk[A[1]], tmp.by_pk[Bk[1]]
        batch.transfers.append((ia, C[1], 50_000, 0, sign_schnorr(A[0], ledger.transfer_msg(bridge.bid, ia, C[1], 50_000, 0), aux=bytes(32))))
        bob_dest = bytes(ws["bob"].spk)
        batch.withdrawals.append((ib, 30_000, bob_dest, 0,
                                  sign_schnorr(Bk[0], ledger.withdraw_msg(bridge.bid, ib, 30_000, bob_dest, 0), aux=bytes(32))))
        args = (bridge.bid, bridge.head.side, bridge.head.utxo.value, bridge.head.seq, batch)
        t1, tr1 = ledger.run_program(*args)
        pi = transactions.pi_of(bridge.bid, tr1.th())
        (d / "input.bin").write_bytes(ledger.encode(*args))
        ex = json.loads(subprocess.run([str(HOST), "exec", str(d / "input.bin")], capture_output=True, text=True,
                                       check=True).stdout.strip().splitlines()[-1])
        assert ex["ok"] and ex["journal"] == pi.hex(), ex
        state = {"bridge": bridge, "ws": ws, "batch": batch, "t1": t1, "tr1": tr1, "du": (du1, du2), "image_id": img,
                 "keys": (A, Bk, C, OPB), "log": live_runs.LOG, "exec": ex}
        (d / "state.pkl").write_bytes(pickle.dumps(state))
        print(json.dumps({"image_id": img.hex(), "pi": pi.hex(), "cycles_user": ex["cycles_user"],
                          "segments": ex["segments"], "input": str(d / "input.bin")}))
        print(f"\nnext:  {HOST} prove {d / 'input.bin'} {d / 'receipt'}\nthen:  python3 {__file__} finish {d}")
    finally:
        rt.stop()


# ---------------------------------------------------------------------------------------------
def prove_time(path):
    """Wall clock, CPU and peak memory of the proving step, from `/usr/bin/time -l` (macOS) output."""
    if not path.exists():
        return None
    t = path.read_text()
    real, user = (float(x) for x in re.search(r"([\d.]+) real\s+([\d.]+) user", t).groups())
    peak = re.search(r"(\d+)\s+peak memory footprint", t)
    return {"wall_seconds": real, "user_cpu_seconds": user, "peak_memory_bytes": int(peak.group(1)) if peak else None,
            "machine": "Apple M4 Pro, CPU only (RISC0_SKIP_METAL)"}


def finish(d):
    st = pickle.loads((d / "state.pkl").read_bytes())
    bridge, ws, tr1, t1 = st["bridge"], st["ws"], st["tr1"], st["t1"]
    A, Bk, C, OPB = st["keys"]
    live_runs.LOG[:] = st["log"]
    img = st["image_id"]
    assert image_id() == img, "the guest was rebuilt since prepare: its image ID changed"
    vscript = verifier_leaf.real_verifier(img)
    covenants.use_side_system(ledger.REQ_LEN, vscript)
    i = bridge.inst
    assert covenants.Instance(i.gen, i.operator_pk, i.T_op, i.K).head_root == i.head_root
    rdir = d / "receipt"
    receipt = json.loads((rdir / "receipt.json").read_text())
    seal = (rdir / "seal.bin").read_bytes()
    pi = transactions.pi_of(bridge.bid, tr1.th())
    assert receipt["claim"]["pre"] == img.hex() and receipt["journal"] == pi.hex(), "receipt is not for this batch"
    # the verifier generated from the real receipt must be the one in the settle leaves since genesis
    gen, vscript_r, _ = verifier_leaf.verifier(verifier_leaf.BridgeStatement(receipt))
    assert vscript_r == vscript, "receipt constants differ from the predicted statement"
    items = verifier_leaf.g.build_witness(gen, receipt, seal)
    out = {"image_id": img.hex(), "pi": pi.hex(), "receipt_claim": receipt["claim_digest"],
           "control_root": receipt["control_root"], "inner_control_root": receipt["inner_control_root"],
           "stats": json.loads((rdir / "stats.json").read_text()) if (rdir / "stats.json").exists() else None,
           "proving": prove_time(d / "prove-time.txt")}
    rt = node(d)
    rt.start(fresh=False)
    net = live_runs.Network(rt, rt.wallet, rt.mine)
    try:
        du1, du2 = st["du"]
        # binding: the receipt for another transition (only the beneficiary differs), and a valid receipt made under
        # the old inner control root 5edc9538 (resolve_zk), are rejected
        other = dataclasses.replace(tr1, beneficiary=sha(b"another beneficiary"))
        Sx, Sxs, _ = bridge.settle_tx(other, [du1, du2], [], ws["sponsor"], height=net.height(), proof=items)
        net.send("NEG S1 with the receipt of another transition", Sx, Sxs, expect_ok=False, give_back=ws["sponsor"])
        if verifier_leaf.OLD.exists():
            r_old, seal_old, _, _ = verifier_leaf.old_receipt()
            items_old = verifier_leaf.g.build_witness(verifier_leaf.verifier(verifier_leaf.BridgeStatement(r_old))[0], r_old, seal_old)
            Sz, Szs, _ = bridge.settle_tx(tr1, [du1, du2], [], ws["sponsor"], height=net.height(), proof=items_old)
            net.send("NEG S1 with a receipt made under the old control root 5edc9538", Sz, Szs, expect_ok=False,
                     give_back=ws["sponsor"])
        S1, S1s, adv1 = bridge.settle_tx(tr1, [du1, du2], [], ws["sponsor"], height=net.height(), mode="op", side=t1,
                                         proof=items)
        r = out["S1"] = net.send("S1 settlement with the RISC Zero receipt (operator; 2 deposits, 1 transfer, "
                                 "1 withdrawal paying bob 30k; no oracle)", S1, S1s, da_bytes=len(tr1.da))
        bridge.advance(S1, *adv1)
        bridge.head.born = r["height"]
        ws["sponsor"].coins.append(transactions.utxo_of(S1, len(S1.vout) - 1))
        # users rebuild the tree from chain data alone (DA)
        rebuilt = ledger.replay_da(8, [bridge.genesis_da, tr1.da])
        assert rebuilt.root() == t1.root(), "DA replay mismatch"
        out["da_replay_root_matches"] = True
        chk = OUT.parent / "zkproof_old_root_check.json"
        if chk.exists():
            out["old_root_check"] = json.loads(chk.read_text())
        out["transactions"] = live_runs.LOG
        OUT.write_text(json.dumps(out, indent=1, default=str) + "\n")
        print("done ->", OUT)
    finally:
        rt.stop()


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    target = Path(sys.argv[2]) if len(sys.argv) > 2 else HERE / "build/regtest-real"
    {"prepare": prepare, "finish": finish}.get(cmd, lambda _: sys.exit(__doc__))(target)
