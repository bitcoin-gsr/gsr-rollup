#!/usr/bin/env python3
"""gsr-bridge/v1 on regtest with the REAL RISC Zero verifier in the settlement (no oracle key anywhere).

The proof covers the batch's deposit outpoints, which exist only once the deposits are on chain, so the run
has two phases around one proving step:

  python3 rollup/zkproof/regtest_one_batch.py prepare [DIR]
      fresh private regtest (gsr-net binary, 0xc2 active, -acceptnonstdtxn=0); the settle leaves carry the real
      verifier for this guest image (verifier_leaf.real_verifier); genesis, two deposits (mined); batch 1 = collect
      both deposits, alice -> carol 50k, bob withdraws 30k; runs ledger and the guest in the executor (journals must
      match); writes DIR/input.bin and DIR/state.pkl; stops the node.

  /usr/bin/time -l rollup/zkproof/target/release/bridge-host prove DIR/input.bin DIR/receipt rollup/zkproof/fri-params.json \
      2> DIR/prove-time.txt
  rollup/zkproof/target/release/bridge-host prove DIR/input.bin DIR/receipt-stock     (stock parameters, for a check)

  python3 rollup/zkproof/regtest_one_batch.py finish [DIR]
      restarts the node; checks the receipt (image ID, journal = pi, padded suite, and that the verifier generated
      from it equals the one in the settle leaves); altered settlements rejected: the receipt for another
      transition, the same batch's stock-parameter receipt, the proof-of-work nonce + 1, a receipt made under the old
      control root 5edc9538; S1 with the receipt (operator; pays bob; standard policy, mined); users rebuild the tree
      from chain data (DA). -> measurements/zkproof_regtest.json

Then the operator is gone, and the two settle leaves anyone may use each run with a real proof of their own:

  python3 rollup/zkproof/regtest_one_batch.py exit-prepare [DIR]
      a watcher rebuilds the tree from what the node serves; carol and alice post forced requests for their whole
      balances (mined); both batches run in the executor; writes DIR/exit-forced.bin and DIR/exit-any.bin.

  /usr/bin/time -l rollup/zkproof/target/release/bridge-host prove DIR/exit-forced.bin DIR/receipt-forced \
      rollup/zkproof/fri-params.json 2> DIR/prove-time-forced.txt
  /usr/bin/time -l rollup/zkproof/target/release/bridge-host prove DIR/exit-any.bin DIR/receipt-any \
      rollup/zkproof/fri-params.json 2> DIR/prove-time-any.txt

  python3 rollup/zkproof/regtest_one_batch.py exit-finish [DIR]
      settle_forced before the request is K blocks old is refused; then S2, settle_forced by the watcher, pays carol;
      settle_any before T_op is refused; then S3, settle_any by the watcher, pays alice; the tree rebuilt from what
      the node serves has S3's root. -> measurements/zkproof_exits.json

DIR defaults to rollup/zkproof/build/regtest-real. Node ports 28843/28844.
"""
import dataclasses
import json
import os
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
OUT_EXITS = OUT.with_name("zkproof_exits.json")


def node(d):
    return Regtest(d / "regtest", rpcport=28843, port=28844)


def image_id():
    return bytes.fromhex(subprocess.run([str(HOST), "id"], capture_output=True, text=True, check=True).stdout.strip())


def execute(path, args, pi):
    """Write the guest's input and run it in the executor; its journal must be pi."""
    path.write_bytes(ledger.encode(*args))
    ex = json.loads(subprocess.run([str(HOST), "exec", str(path)], capture_output=True, text=True,
                                   check=True).stdout.strip().splitlines()[-1])
    assert ex["ok"] and ex["journal"] == pi.hex(), ex
    return ex


def resume(d, name):
    """The state an earlier phase left in d, with the verifier of the settle leaves set up again."""
    st = pickle.loads((d / name).read_bytes())
    live_runs.LOG[:] = st["log"]
    assert image_id() == st["image_id"], "the guest was rebuilt since prepare: its image ID changed"
    st["vscript"] = verifier_leaf.real_verifier(st["image_id"])
    covenants.use_side_system(ledger.REQ_LEN, st["vscript"])
    i = st["bridge"].inst
    assert covenants.Instance(i.gen, i.operator_pk, i.T_op, i.K).head_root == i.head_root
    return st


def load_proof(rdir, st, pi, time_file):
    """Check a receipt against this batch and the leaves' verifier. Returns its witness items and a record of it."""
    receipt = json.loads((rdir / "receipt.json").read_text())
    seal = (rdir / "seal.bin").read_bytes()
    assert receipt["claim"]["pre"] == st["image_id"].hex() and receipt["journal"] == pi.hex(), "receipt is not for this batch"
    # the verifier generated from the real receipt must be the one in the settle leaves since genesis
    gen, vscript_r, _ = verifier_leaf.verifier(verifier_leaf.BridgeStatement(receipt))
    assert vscript_r == st["vscript"], "receipt constants differ from the predicted statement"
    return verifier_leaf.g.build_witness(gen, receipt, seal), {
        "pi": pi.hex(), "receipt_claim": receipt["claim_digest"], "control_root": receipt["control_root"],
        "inner_control_root": receipt["inner_control_root"],
        "stats": json.loads((rdir / "stats.json").read_text()) if (rdir / "stats.json").exists() else None,
        "proving": prove_time(time_file)}


def chain_da(rt, txids):
    """The DA blobs as anyone reads them from a node: genesis's OP_RETURN, then each settlement's DA item, 17th from
    the end of the head input's witness (Bridge.settle_tx)."""
    g, *settlements = (rt.cli("getrawtransaction", t, "1") for t in txids)
    ret = bytes.fromhex(g["vout"][1]["scriptPubKey"]["hex"])
    return [ret[3:] if ret[1] == 0x4c else ret[4:]] + [bytes.fromhex(s["vin"][0]["txinwitness"][-17]) for s in settlements]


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
        ex = execute(d / "input.bin", args, pi)
        state = {"bridge": bridge, "ws": ws, "batch": batch, "t1": t1, "tr1": tr1, "du": (du1, du2), "image_id": img,
                 "keys": (A, Bk, C, OPB), "log": live_runs.LOG, "exec": ex}
        (d / "state.pkl").write_bytes(pickle.dumps(state))
        print(json.dumps({"image_id": img.hex(), "pi": pi.hex(), "cycles_user": ex["cycles_user"],
                          "segments": ex["segments"], "input": str(d / "input.bin")}))
        print(f"\nnext:  {HOST} prove {d / 'input.bin'} {d / 'receipt'} {HERE / 'fri-params.json'}"
              f"\n       {HOST} prove {d / 'input.bin'} {d / 'receipt-stock'}\nthen:  python3 {__file__} finish {d}")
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


def stock_items(rdir):
    """The witness items of a stock-parameter receipt (built in a stock-configured process)."""
    env = {**os.environ, "GSR_FRI_PARAMS": ""}
    out = subprocess.run([sys.executable, str(HERE / "stock_witness.py"), str(rdir)], capture_output=True, text=True,
                         check=True, env=env).stdout
    return [bytes.fromhex(x) for x in json.loads(out)]


def finish(d):
    st = resume(d, "state.pkl")
    bridge, ws, tr1, t1 = st["bridge"], st["ws"], st["tr1"], st["t1"]
    pi = transactions.pi_of(bridge.bid, tr1.th())
    items, record = load_proof(d / "receipt", st, pi, d / "prove-time.txt")
    out = {"image_id": st["image_id"].hex(), **record}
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
        # the final proof's parameters: the same batch's stock-parameter receipt, and its own receipt with the proof-of-work nonce + 1
        if (d / "receipt-stock").exists():
            Ss_, Sss_, _ = bridge.settle_tx(tr1, [du1, du2], [], ws["sponsor"], height=net.height(),
                                            proof=stock_items(d / "receipt-stock"))
            net.send("NEG S1 with the same batch's stock-parameter receipt", Ss_, Sss_, expect_ok=False,
                     give_back=ws["sponsor"])
        k = verifier_leaf.g.SETUP_ITEMS
        at = len(items) - 1 - k.index("pow_nonce")            # setup items sit reversed above the query items
        gen = verifier_leaf.verifier(verifier_leaf.BridgeStatement(json.loads((d / "receipt/receipt.json").read_text())))[0]
        assert items[at] == verifier_leaf.g.wit.split_seal((d / "receipt/seal.bin").read_bytes(), gen.layout)["pow_nonce"]
        bad = items[:at] + [(int.from_bytes(items[at], "little") + 1).to_bytes(4, "little")] + items[at + 1:]
        Sn, Sns, _ = bridge.settle_tx(tr1, [du1, du2], [], ws["sponsor"], height=net.height(), proof=bad)
        net.send("NEG S1 with the proof-of-work nonce + 1", Sn, Sns, expect_ok=False, give_back=ws["sponsor"])
        if verifier_leaf.OLD.exists():                         # a stock-parameter receipt under the old root
            Sz, Szs, _ = bridge.settle_tx(tr1, [du1, du2], [], ws["sponsor"], height=net.height(),
                                          proof=stock_items(verifier_leaf.OLD))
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
        (d / "exit.pkl").write_bytes(pickle.dumps({"bridge": bridge, "ws": ws, "keys": st["keys"], "log": live_runs.LOG,
                                                   "image_id": st["image_id"],
                                                   "txids": [bridge.head.G.txid_hex, S1.txid_hex]}))
        print("done ->", OUT)
    finally:
        rt.stop()


# ---------------------------------------------------------------------------------------------
def exit_prepare(d):
    st = resume(d, "exit.pkl")
    bridge, ws = st["bridge"], st["ws"]
    A, _, C, _ = st["keys"]
    rt = node(d)
    rt.start(fresh=False)
    net = live_runs.Network(rt, rt.wallet, rt.mine)
    try:
        # the operator is gone: from here on nothing comes from it
        h = bridge.head
        tree = ledger.replay_da(8, chain_da(rt, st["txids"]))
        assert tree.root()[0] == h.state[32:64], "DA replay mismatch"

        def post(n, key, label):
            _, bal, nonce = tree.leaves[tree.by_pk[key[1]]]
            return live_runs.request(net, bridge, ws[n], key, bal, nonce, covenants.REQ_MIN, label, mine=n == "alice")[:2]
        rc, qc = post("carol", C, "forced request: carol's whole balance")
        ra, qa = post("alice", A, "forced request: alice's whole balance")
        st["req_height"] = net.height()
        benef = live_runs.l2("watcher")[1]
        args2 = (bridge.bid, tree, h.utxo.value, h.seq, ledger.Batch(requests=[(rc.outpoint36, rc.value, qc)], beneficiary=benef))
        t2, tr2 = ledger.run_program(*args2)
        args3 = (bridge.bid, t2, tr2.new_value, h.seq + 1, ledger.Batch(requests=[(ra.outpoint36, ra.value, qa)], beneficiary=benef))
        t3, tr3 = ledger.run_program(*args3)
        assert tr2.request_results == tr3.request_results == ["honoured"], (tr2.request_results, tr3.request_results)
        ex = [execute(d / f"exit-{n}.bin", a, transactions.pi_of(bridge.bid, tr.th()))
              for n, a, tr in (("forced", args2, tr2), ("any", args3, tr3))]
        st |= {"forced": (t2, tr2, rc), "any": (t3, tr3, ra), "log": live_runs.LOG}
        (d / "exit.pkl").write_bytes(pickle.dumps(st))
        print(json.dumps({"cycles_user": [e["cycles_user"] for e in ex], "segments": [e["segments"] for e in ex]}))
        print(f"\nnext:  prove {d / 'exit-forced.bin'} and {d / 'exit-any.bin'} with {HERE / 'fri-params.json'}\nthen:  python3 {__file__} exit-finish {d}")
    finally:
        rt.stop()


def exit_finish(d):
    st = resume(d, "exit.pkl")
    bridge, ws = st["bridge"], st["ws"]
    w = ws["watcher"]
    (t2, tr2, rc), (t3, tr3, ra) = st["forced"], st["any"]
    out = {"image_id": st["image_id"].hex()}
    items = {}
    for n, tr in (("forced", tr2), ("any", tr3)):
        items[n], out[n] = load_proof(d / f"receipt-{n}", st, transactions.pi_of(bridge.bid, tr.th()),
                                      d / f"prove-time-{n}.txt")
    rt = node(d)
    rt.start(fresh=False)
    net = live_runs.Network(rt, rt.wallet, rt.mine)
    try:
        def settle(mode, tr, ru, t, label, early, wait):
            """Refused while its timer runs (`early`), then accepted in the block after height `wait`."""
            Sx, Sxs, _ = bridge.settle_tx(tr, [], [ru], w, height=net.height(), mode=mode, proof=items[mode])
            net.send(early, Sx, Sxs, expect_ok=False, give_back=w)
            rt.mine(max(0, wait - net.height()))
            S, Ss, adv = bridge.settle_tx(tr, [], [ru], w, height=net.height(), mode=mode, side=t, proof=items[mode])
            r = out[mode]["S"] = net.send(label, S, Ss, da_bytes=len(tr.da))
            bridge.advance(S, *adv)
            bridge.head.born = r["height"]
            w.coins.append(transactions.utxo_of(S, len(S.vout) - 1))
            return S

        S2 = settle("forced", tr2, rc, t2, "S2 settle_forced by a watcher with a RISC Zero receipt: pays carol, no operator",
                    "NEG settle_forced before the request is K blocks old", st["req_height"] + bridge.K - 1)
        S3 = settle("any", tr3, ra, t3, "S3 settle_any by a watcher with a RISC Zero receipt: pays alice, no operator",
                    "NEG settle_any before T_op", bridge.head.born + bridge.T_op - 1)
        rebuilt = ledger.replay_da(8, chain_da(rt, [*st["txids"], S2.txid_hex, S3.txid_hex]))
        assert rebuilt.root() == t3.root(), "DA replay mismatch"
        out["da_replay_root_matches"] = True
        out["transactions"] = live_runs.LOG
        OUT_EXITS.write_text(json.dumps(out, indent=1, default=str) + "\n")
        print("done ->", OUT_EXITS)
    finally:
        rt.stop()


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    target = Path(sys.argv[2]) if len(sys.argv) > 2 else HERE / "build/regtest-real"
    {"prepare": prepare, "finish": finish, "exit-prepare": exit_prepare,
     "exit-finish": exit_finish}.get(cmd, lambda _: sys.exit(__doc__))(target)
