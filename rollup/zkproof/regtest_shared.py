#!/usr/bin/env python3
"""The shared verifier transaction V on regtest with REAL proofs (gsr-bridge SPEC §5.1; no oracle key anywhere).

Two rollup bridges of the same code settle one batch each. Neither settlement carries a verifier: one aggregation
proof, checked once in V, certifies both claims H(image_id ‖ pi), and each settlement spends its certificate.

  python3 rollup/zkproof/regtest_shared.py prepare [DIR]
      fresh private regtest (gsr-net binary, 0xc2 active, -acceptnonstdtxn=0). The head leaves carry the real verifier
      for the settlement guest, and the shared leaves the program ID and VERIFY_ROOT of V's leaves around the real
      verifier for the aggregation guest. Bridge A: two deposits, batch = collect both, alice -> carol 50k, bob
      withdraws 30k. Bridge B: one deposit, batch = collect it, carol withdraws 20k. Runs ledger and the guest in the
      executor for both (journals must match); the prover's VSPK output G_v is mined. Writes DIR/input_a.bin,
      DIR/input_b.bin and DIR/state.pkl; stops the node.

  /usr/bin/time -l rollup/zkproof/target/release/bridge-host agg-prove DIR/agg rollup/zkproof/fri-params.json \
      DIR/input_a.bin DIR/input_b.bin 2> DIR/prove-time.txt

  python3 rollup/zkproof/regtest_shared.py finish [DIR]
      restarts the node; checks the aggregation receipt (image ID, journal = claim_A ‖ claim_B, and that the verifier
      generated from it equals the one in V's leaves); V with the claims swapped and with one claim altered rejected;
      V (verify2) mined; S_A with B's certificate rejected; S_A and S_B (settle_op_shared) mined; both trees rebuilt
      from chain data (DA). -> measurements/zkproof_shared.json

DIR defaults to rollup/zkproof/build/regtest-shared. Node ports 28853/28854.
"""
import json
import pickle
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
from regtest_one_batch import prove_time  # noqa: E402
from gsrlib import Regtest, sha, sign_schnorr  # noqa: E402

HOST = HERE / "target/release/bridge-host"
OUT = HERE.parent.parent / "measurements/zkproof_shared.json"


def node(d):
    return Regtest(d / "regtest", rpcport=28853, port=28854)


def host_id(cmd):
    return bytes.fromhex(subprocess.run([str(HOST), cmd], capture_output=True, text=True, check=True).stdout.strip())


def use_leaves(img, agg):
    """The settle leaves around the settlement guest's verifier, V's leaves (VERIFY_ROOT, which the shared settle
    leaves embed) around the aggregation guest's; every bridge built afterwards has both."""
    covenants.use_side_system(ledger.REQ_LEN, verifier_leaf.real_verifier(img), program_id=img)
    covenants.use_shared_verifier(verifier_leaf.real_verifier(agg))


def batch_for(bridge, deposits, transfers, withdrawals, benef):
    """deposits: [(utxo, record)]; transfers: [(sender key, to_pk, amount)]; withdrawals: [(key, amount, dest_spk)]."""
    batch = ledger.Batch(deposits=[(u.outpoint36, u.value, dep) for u, dep in deposits], beneficiary=benef)
    tmp = bridge.head.side.copy()
    for _, amt, dep in batch.deposits:
        ledger.credit(tmp, dep[32:64], amt)
    for (sk, pk), to, amt in transfers:
        i = tmp.by_pk[pk]
        batch.transfers.append((i, to, amt, 0, sign_schnorr(sk, ledger.transfer_msg(bridge.bid, i, to, amt, 0), aux=bytes(32))))
    for (sk, pk), amt, dest in withdrawals:
        i = tmp.by_pk[pk]
        batch.withdrawals.append((i, amt, dest, 0, sign_schnorr(sk, ledger.withdraw_msg(bridge.bid, i, amt, dest, 0), aux=bytes(32))))
    return batch


# ---------------------------------------------------------------------------------------------
def prepare(d):
    d.mkdir(parents=True, exist_ok=True)
    img, agg = host_id("id"), host_id("agg-id")
    use_leaves(img, agg)
    rt = node(d)
    rt.start()
    net = live_runs.Network(rt, rt.wallet, rt.mine)
    try:
        ws = live_runs.build_people(net)
        for w in ws.values():
            net.fund_wallet(w, 6, 1_000_000)
        net.mine(1)
        A, Bk, C, OPB = live_runs.l2("alice"), live_runs.l2("bob"), live_runs.l2("carol"), live_runs.l2("operator-beneficiary")
        bridges, runs = {}, {}
        for name, label in (("A", "operator R"), ("B", "operator R2")):
            b = bridges[name] = transactions.Bridge(T_op=3, K=4, operator_label=label)
            tree0 = ledger.AccountTree(8)
            tree0.set(0, live_runs.l2("creator")[1], 10_000, 0)
            g, gs = b.genesis(ws["creator"], tree0.root()[0], tree0.total(), ledger.leaves_blob(tree0),
                              height=net.height(), side=tree0)
            b.head.born = net.send(f"genesis of bridge {name} (real verifier; shared leaves)", g, gs)["height"]
            ws["creator"].coins.append(transactions.utxo_of(g, 2))
        bA, bB = bridges["A"], bridges["B"]
        deps = {}
        for name, b, who, key, amt in (("a1", bA, "alice", A, 200_000), ("a2", bA, "bob", Bk, 150_000),
                                       ("b1", bB, "carol", C, 120_000)):
            t, ts, dep = b.deposit_tx(ws[who], key[1], amt, R=2 * b.T_op)
            net.send(f"deposit {who} {amt // 1000}k to bridge {name[0].upper()}", t, ts, mine=False)
            ws[who].coins.append(transactions.utxo_of(t, 1))
            deps[name] = (transactions.utxo_of(t, 0), dep)
        net.mine(1)
        batches = {
            "A": batch_for(bA, [deps["a1"], deps["a2"]], [(A, C[1], 50_000)], [(Bk, 30_000, bytes(ws["bob"].spk))], OPB[1]),
            "B": batch_for(bB, [deps["b1"]], [], [(C, 20_000, bytes(ws["carol"].spk))], OPB[1]),
        }
        for name, b in bridges.items():
            args = (b.bid, b.head.side, b.head.utxo.value, b.head.seq, batches[name])
            t1, tr = ledger.run_program(*args)
            pi = transactions.pi_of(b.bid, tr.th())
            inp = d / f"input_{name.lower()}.bin"
            inp.write_bytes(ledger.encode(*args))
            ex = json.loads(subprocess.run([str(HOST), "exec", str(inp)], capture_output=True, text=True,
                                           check=True).stdout.strip().splitlines()[-1])
            assert ex["ok"] and ex["journal"] == pi.hex(), ex
            runs[name] = {"t1": t1, "tr": tr, "pi": pi, "claim": covenants.claim(pi), "exec": ex}
        prover = transactions.Prover("zk shared prover")
        gv, gvs = prover.funding_tx(ws["sponsor"], 100_000)
        net.send("G_v: the prover's VSPK (VERIFY_ROOT fixed before any proof exists)", gv, gvs)
        ws["sponsor"].coins.append(transactions.utxo_of(gv, 1))
        state = {"bridges": bridges, "ws": ws, "runs": runs, "deps": deps, "gv": gv, "image_id": img, "agg_id": agg,
                 "keys": (A, Bk, C, OPB), "log": live_runs.LOG}
        (d / "state.pkl").write_bytes(pickle.dumps(state))
        print(json.dumps({"image_id": img.hex(), "aggregation_image_id": agg.hex(),
                          **{f"pi_{k}": r["pi"].hex() for k, r in runs.items()},
                          **{f"cycles_user_{k}": r["exec"]["cycles_user"] for k, r in runs.items()}}))
        print(f"\nnext:  /usr/bin/time -l {HOST} agg-prove {d / 'agg'} {HERE / 'fri-params.json'} {d / 'input_a.bin'} "
              f"{d / 'input_b.bin'} 2> {d / 'prove-time.txt'}\nthen:  python3 {__file__} finish {d}")
    finally:
        rt.stop()


# ---------------------------------------------------------------------------------------------
def finish(d):
    st = pickle.loads((d / "state.pkl").read_bytes())
    bridges, ws, runs, gv = st["bridges"], st["ws"], st["runs"], st["gv"]
    live_runs.LOG[:] = st["log"]
    img, agg = st["image_id"], st["agg_id"]
    assert (host_id("id"), host_id("agg-id")) == (img, agg), "a guest was rebuilt since prepare: its image ID changed"
    use_leaves(img, agg)
    for b in bridges.values():   # the pickled leaves are the ones rebuilt around both verifiers
        i = b.inst
        assert covenants.Instance(i.gen, i.operator_pk, i.T_op, i.K).head_root == i.head_root
    rdir = d / "agg"
    receipt = json.loads((rdir / "receipt.json").read_text())
    seal = (rdir / "seal.bin").read_bytes()
    hs = [runs["A"]["claim"], runs["B"]["claim"]]
    assert receipt["claim"]["pre"] == agg.hex() and receipt["journal"] == b"".join(hs).hex(), "receipt is not for these claims"
    # the verifier generated from the real receipt must be the one in V's leaves since genesis
    gen, vscript_r, ci = verifier_leaf.verifier(verifier_leaf.BridgeStatement(receipt))
    assert vscript_r == verifier_leaf.real_verifier(agg), "receipt constants differ from the predicted statement"
    items = verifier_leaf.g.build_witness(gen, receipt, seal)
    prover = transactions.Prover("zk shared prover")
    out = {"image_id": img.hex(), "aggregation_image_id": agg.hex(), "claims": [h.hex() for h in hs],
           "aggregation_receipt_claim": receipt["claim_digest"], "control_root": receipt["control_root"],
           "inner_control_root": receipt["inner_control_root"], "hashfn": receipt["hashfn"],
           "stats": json.loads((rdir / "stats.json").read_text()), "proving": prove_time(d / "prove-time.txt"),
           "aggregation_verifier": {"bytes": len(vscript_r), **ci}, "proof_items": len(items),
           "proof_item_bytes": sum(map(len, items)),
           "leaf_bytes": {f"verify{m}": len(covenants.v_info(prover.pk).leaves[f"verify{m}"].script)
                          for m in covenants.VERIFY_MS},
           "settle_op_shared_bytes": len(bridges["A"].inst.settle_op_shared)}
    rt = node(d)
    rt.start(fresh=False)
    net = live_runs.Network(rt, rt.wallet, rt.mine)
    try:
        bA, bB = bridges["A"], bridges["B"]
        claims = [(hs[0], bA.inst.cert_root), (hs[1], bB.inst.cert_root)]    # each bridge's own certificate root
        change = ws["sponsor"].spk
        Vs_, Vss_ = prover.verifier_tx(gv, claims[::-1], change, proof=items)
        net.send("NEG V with the two claims swapped", Vs_, Vss_, expect_ok=False)
        Va, Vas = prover.verifier_tx(gv, [(sha(hs[0]), claims[0][1]), claims[1]], change, proof=items)
        net.send("NEG V with one claim altered", Va, Vas, expect_ok=False)
        V, Vs = prover.verifier_tx(gv, claims, change, proof=items)
        out["V"] = net.send("V (verify2): the aggregation receipt certifies both settlements", V, Vs)
        ws["sponsor"].coins.append(transactions.utxo_of(V, 2))
        dA = [st["deps"]["a1"][0], st["deps"]["a2"][0]]
        dB = [st["deps"]["b1"][0]]
        Sx, Sxs, _ = bA.settle_tx(runs["A"]["tr"], dA, [], ws["sponsor"], height=net.height(),
                                  cert=(V, gv, 1, prover.pk))
        net.send("NEG S_A with bridge B's certificate", Sx, Sxs, expect_ok=False, give_back=ws["sponsor"])
        for name, b, du, vout in (("A", bA, dA, 0), ("B", bB, dB, 1)):
            r = runs[name]
            S, Ss, adv = b.settle_tx(r["tr"], du, [], ws["sponsor"], height=net.height(), side=r["t1"],
                                     cert=(V, gv, vout, prover.pk))
            out[f"S_{name}"] = net.send(f"S_{name} settle_op_shared: its certificate instead of a proof", S, Ss,
                                        da_bytes=len(r["tr"].da))
            b.advance(S, *adv)
            ws["sponsor"].coins.append(transactions.utxo_of(S, len(S.vout) - 1))
            rebuilt = ledger.replay_da(8, [b.genesis_da, r["tr"].da])
            assert rebuilt.root() == r["t1"].root(), "DA replay mismatch"
        out["da_replay_roots_match"] = True
        # the same settlements with their own proof: regtest_one_batch.py's S1 (bridge A's batch)
        one = OUT.parent / "zkproof_regtest.json"
        if one.exists():
            s1 = json.loads(one.read_text())["S1"]["weight"]
            shared = out["V"]["weight"] + out["S_A"]["weight"] + out["S_B"]["weight"]
            out["comparison"] = {"S1_own_verifier_weight": s1, "V_plus_both_settlements_weight": shared,
                                 "per_settlement_weight_shared": shared / 2}
        out["transactions"] = live_runs.LOG
        OUT.write_text(json.dumps(out, indent=1, default=str) + "\n")
        print("done ->", OUT)
    finally:
        rt.stop()


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    target = Path(sys.argv[2]) if len(sys.argv) > 2 else HERE / "build/regtest-shared"
    {"prepare": prepare, "finish": finish}.get(cmd, lambda _: sys.exit(__doc__))(target)
