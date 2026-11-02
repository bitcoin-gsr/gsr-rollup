#!/usr/bin/env python3
"""Offline check of the account rollup (ledger.py, the Rust program run natively) settling through the bridge.

Builds a lifecycle in memory (no node) and validates every spend with gsr-net's consensus code (vector runner):
settle_op with deposits, a transfer and a withdrawal; settle_any with a forced request; settle_forced with a
censored request. Then the program checks: the dust floor and its sweep rule (reviews 2b, 2c). The bridge's own
negative cases are in the bridge's tests/test_offline.py. The verifier is the stand-in.
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # rollup/
import paths  # noqa: E402
import covenants  # noqa: E402
import ledger  # noqa: E402
import transactions  # noqa: E402
from gsrlib import sha, measure_txs  # noqa: E402
from test_framework.key import sign_schnorr  # noqa: E402
from transactions import Utxo, utxo_of  # noqa: E402

D = 8
cases = []   # (label, tx, spent, expect)


def add(label, tx, spent, expect="pass"):
    cases.append((label, tx, spent, expect))


def fake_coin(w, value, tag):
    w.coins.append(Utxo(sha(tag.encode()).hex(), 0, value, bytes(w.spk)))


def wallets():
    ws = {}
    for n in ("creator", "alice", "bob", "carol", "sponsor", "mallory"):
        ws[n] = transactions.Wallet("L1 " + n)
        for k in range(30):
            fake_coin(ws[n], 2_000_000, f"{n}-{k}")
    return ws


def l2key(n):
    return covenants.key("L2 " + n)


def request(bridge, w, sk, pk, amount, nonce, dest, bond):
    req = ledger.make_request(bridge.bid, sk, pk, amount, nonce, dest, ledger.account_of(bridge.head.side, pk))
    tx, _ = bridge.request_tx(w, req, bond)
    return utxo_of(tx, 0), req


def recs(*utxos_items):
    return [(u.outpoint36, u.value, item) for u, item in utxos_items]


def program_checks(prog, t1, v1, ws, A, C, OPB, bid):
    """Review 2b M-1 and its fix review: every balance stays 0 or >= DUST, and a forced request is never turned into
    a rejection by a few sats someone else credits."""
    def rejects(fn):
        try:
            fn()
            return False
        except ledger.BatchRejected:
            return True
    M = l2key("mallory")[1]
    ia1 = t1.by_pk[A[1]]
    _, a_bal, a_n = t1.leaves[ia1]
    bt = ledger.Batch(beneficiary=OPB[1])
    bt.transfers.append((ia1, M, a_bal - 1, a_n, sign_schnorr(A[0], ledger.transfer_msg(bid, ia1, M, a_bal - 1, a_n), aux=bytes(32))))
    prog.append({"check": "transfer leaving the sender with 1 sat is rejected",
                 "ok": rejects(lambda: ledger.run_program(bid, t1, v1, 1, bt))})
    bt2 = ledger.Batch(beneficiary=OPB[1])
    bt2.transfers.append((ia1, M, 1, a_n, sign_schnorr(A[0], ledger.transfer_msg(bid, ia1, M, 1, a_n), aux=bytes(32))))
    prog.append({"check": "transfer creating a 1-sat account is rejected",
                 "ok": rejects(lambda: ledger.run_program(bid, t1, v1, 1, bt2))})
    adest = bytes(ws["alice"].spk)
    bt3 = ledger.Batch(beneficiary=OPB[1])
    bt3.withdrawals.append((ia1, a_bal - 100, adest, a_n,
                            sign_schnorr(A[0], ledger.withdraw_msg(bid, ia1, a_bal - 100, adest, a_n), aux=bytes(32))))
    t3w, tr3w = ledger.run_program(bid, t1, v1, 1, bt3)
    prog.append({"check": "withdrawal that would leave 100 sat pays out the whole balance",
                 "ok": tr3w.wd_total == a_bal and t3w.leaves[ia1][1] == 0})
    req = ledger.make_request(bid, A[0], A[1], a_bal - 1, a_n, adest, ia1)
    td, trd = ledger.run_program(bid, t1, v1, 1, ledger.Batch(requests=[(b"\x21" * 36, covenants.REQ_MIN, req)],
                                                               beneficiary=OPB[1]))
    prog.append({"check": "forced request that would leave 1 sat is honoured with the whole balance",
                 "ok": trd.request_results == ["honoured"] and trd.wd_total == a_bal and td.leaves[ia1][1] == 0})
    reqf = ledger.make_request(bid, A[0], A[1], a_bal, a_n, adest, ia1)
    ic1 = t1.by_pk[C[1]]
    cn = t1.leaves[ic1][2]
    bf = ledger.Batch(requests=[(b"\x22" * 36, covenants.REQ_MIN, reqf)], beneficiary=OPB[1])
    bf.transfers.append((ic1, A[1], 1, cn, sign_schnorr(C[0], ledger.transfer_msg(bid, ic1, A[1], 1, cn), aux=bytes(32))))
    tf, trf = ledger.run_program(bid, t1, v1, 1, bf)
    prog.append({"check": "1-sat credit before a full-balance forced request: still honoured, pays bal + 1",
                 "ok": trf.request_results == ["honoured"] and trf.wd_total == a_bal + 1 and tf.leaves[ia1][1] == 0})
    # review 2c: the same with the 1-sat credit in an earlier batch
    bid_a = sha(b"review2c-bid")
    V, Mk = covenants.key("2c victim"), covenants.key("2c mallory")
    ta = ledger.AccountTree(D)
    ta.set(0, V[1], 10_000, 0)
    ta.set(1, Mk[1], 10_000, 0)
    rq = (b"\x22" * 36, covenants.REQ_MIN, ledger.make_request(bid_a, V[0], V[1], 10_000, 0, b"\x51\x20" + b"\x11" * 32, 0))
    tm = (1, V[1], 1, 0, sign_schnorr(Mk[0], ledger.transfer_msg(bid_a, 1, V[1], 1, 0), aux=bytes(32)))
    ta1, _ = ledger.run_program(bid_a, ta, 20_000, 0, ledger.Batch(transfers=[tm], beneficiary=OPB[1]))
    _, tr = ledger.run_program(bid_a, ta1, 20_000, 1, ledger.Batch(requests=[rq], beneficiary=OPB[1]))
    prog.append({"check": "1-sat credit in an earlier batch before a full-balance forced request: still honoured",
                 "ok": tr.request_results == ["honoured"] and tr.wd_total == 10_001})


def main():
    ws = wallets()
    A, Bk, C, OPB = l2key("alice"), l2key("bob"), l2key("carol"), l2key("operator-beneficiary")
    bridge = transactions.Bridge(T_op=3, K=4)
    tree0 = ledger.AccountTree(D)
    tree0.set(0, l2key("creator")[1], 10_000, 0)
    g, gs = bridge.genesis(ws["creator"], tree0.root()[0], tree0.total(), ledger.leaves_blob(tree0), side=tree0)
    add("genesis (key path)", g, gs)

    # S1 (operator): collect two deposits, alice -> carol 50k, bob withdraws 30k to L1
    d1, _, dep1 = bridge.deposit_tx(ws["alice"], A[1], 200_000, R=6)
    d2, _, dep2 = bridge.deposit_tx(ws["bob"], Bk[1], 150_000, R=6)
    du1, du2 = utxo_of(d1, 0), utxo_of(d2, 0)
    batch = ledger.Batch(deposits=recs((du1, dep1), (du2, dep2)), beneficiary=OPB[1])
    t_after_dep = tree0.copy()
    for op, amt, dep in batch.deposits:
        ledger.credit(t_after_dep, dep[32:64], amt)
    ia, ib = t_after_dep.by_pk[A[1]], t_after_dep.by_pk[Bk[1]]
    batch.transfers.append((ia, C[1], 50_000, 0, sign_schnorr(A[0], ledger.transfer_msg(bridge.bid, ia, C[1], 50_000, 0), aux=bytes(32))))
    bob_dest = bytes(ws["bob"].spk)
    batch.withdrawals.append((ib, 30_000, bob_dest, 0, sign_schnorr(Bk[0], ledger.withdraw_msg(bridge.bid, ib, 30_000, bob_dest, 0), aux=bytes(32))))
    t1, tr1 = ledger.run_program(bridge.bid, tree0, bridge.head.utxo.value, 0, batch)
    S1, S1s, adv1 = bridge.settle_tx(tr1, [du1, du2], [], ws["sponsor"], height=110, side=t1)
    add("S1 settle_op: 2 deposits, 1 transfer, 1 withdrawal paid as output 1", S1, S1s)
    bridge.advance(S1, *adv1)

    # S2 (anyone, after T_op): carol's request is honoured
    ru, req = request(bridge, ws["carol"], C[0], C[1], 20_000, 0, bytes(ws["carol"].spk), bond=1_000)
    t2, tr2 = ledger.run_program(bridge.bid, t1, bridge.head.utxo.value, 1, ledger.Batch(requests=recs((ru, req)),
                                                                                           beneficiary=OPB[1]))
    assert tr2.request_results == ["honoured"], tr2.request_results
    S2, S2s, adv2 = bridge.settle_tx(tr2, [], [ru], ws["mallory"], height=113, mode="any", side=t2)
    add("S2 settle_any by a third party: carol's request honoured", S2, S2s)
    bridge.advance(S2, *adv2)

    # S3 (anyone, right away): the operator censors bob's full-balance request; K blocks later a third party
    # settles it (proof-only exit), together with alice's withdrawal request with a wrong nonce (rejected)
    _, b_bal, b_n = t2.leaves[t2.by_pk[Bk[1]]]
    rb, reqb = request(bridge, ws["bob"], Bk[0], Bk[1], b_bal, b_n, bytes(ws["bob"].spk), bond=covenants.REQ_MIN)
    rw, reqw = request(bridge, ws["alice"], A[0], A[1], 1_000, 7, bytes(ws["alice"].spk), bond=1_000)
    t3, tr3 = ledger.run_program(bridge.bid, t2, bridge.head.utxo.value, 2,
                                 ledger.Batch(requests=recs((rb, reqb), (rw, reqw)), beneficiary=OPB[1]))
    assert tr3.request_results == ["honoured", "rejected"], tr3.request_results
    S3, S3s, adv3 = bridge.settle_tx(tr3, [], [rb, rw], ws["mallory"], height=120, mode="forced", side=t3)
    add("S3 settle_forced by a third party: bob's K-block-old full-balance request (1 more rejected)", S3, S3s)
    bridge.advance(S3, *adv3)
    rebuilt = ledger.replay_da(D, [bridge.genesis_da, tr1.da, tr2.da, tr3.da])
    assert rebuilt.root() == t3.root() and rebuilt.leaves[rebuilt.by_pk[Bk[1]]][1] == 0

    prog = []
    program_checks(prog, t1, S1.vout[0].nValue, ws, A, C, OPB, bridge.bid)

    res = measure_txs([(tx, sp) for _, tx, sp, _ in cases])
    ok_all = True
    rows = []
    for (label, tx, sp, expect), r in zip(cases, res):
        got = r.get("error", "pass")
        ok = got == expect
        ok_all &= ok
        rows.append({"case": label, "expect": expect, "got": got, "ok": ok, "weight": tx.get_weight(),
                     "varops": r.get("varops"), "budget": r.get("budget"), "n_in": len(tx.vin), "n_out": len(tx.vout)})
        print(f"{'ok' if ok else 'XX'} {label[:80]:80} {got:10} {tx.get_weight():7} WU {str(r.get('varops')):>11} / {r.get('budget')}")
    for c in prog:
        ok_all &= c["ok"]
        print(f"{'ok' if c['ok'] else 'XX'} program: {c['check']}")
    out = {"leaf_sizes": bridge.inst.leaf_sizes(), "cases": rows, "program_checks": prog, "all_ok": ok_all}
    paths.MEASUREMENTS.mkdir(exist_ok=True)
    (paths.MEASUREMENTS / "offline_rollup.json").write_text(json.dumps(out, indent=1) + "\n")
    print("ALL OK" if ok_all else "MISMATCH")
    return 0 if ok_all else 1


if __name__ == "__main__":
    sys.exit(main())
