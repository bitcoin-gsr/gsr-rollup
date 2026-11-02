#!/usr/bin/env python3
"""Live end-to-end runs of the account rollup on gsr-bridge/v1 (stand-in verifier in the settlement, everything else
real), on a private regtest node (gsr-net binary, 0xc2 active, standard policy): mined, reorged.

  python3 live_runs.py regtest

The shared gsr-net signet cannot host these runs: its blocks carry at most 3,200 WU of transactions and a
settlement weighs more, even with the stand-in, so neither the operator nor an exiting user could settle there.

Every transaction is recorded with txid, weight, vsize, varops/budget (gsr consensus code via the
vector runner) and the block it confirmed in. Output: measurements/live_regtest.json.
"""
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # rollup/
import paths  # noqa: E402
import covenants  # noqa: E402
import ledger  # noqa: E402
import transactions  # noqa: E402
from gsrlib import Regtest, fund, measure_tx, sha  # noqa: E402
from test_framework.key import sign_schnorr  # noqa: E402

SCRATCH = paths.BUILD / "live"
LOG = []


def l2(n):
    return covenants.key("L2 " + n)


class Network:
    def __init__(self, node, wallet, mine):
        self.node, self.wallet, self.mine_fn = node, wallet, mine

    def height(self):
        return self.node.height()

    def mine(self, n=1):
        if self.mine_fn:
            self.mine_fn(n)
        else:
            h = self.height()
            self.node.wait_height(h + n)

    def fund_wallet(self, w, n, sats):
        for _ in range(n):
            txid, vout, val = fund(self.node, w.spk, sats, self.wallet)
            w.coins.append(transactions.Utxo(txid, vout, val, bytes(w.spk)))

    def send(self, label, tx, spent, expect_ok=True, mine=True, give_back=None, **extra):
        m = measure_tx(tx, spent)
        acc = self.node.accept(tx)[0]
        rec = {"label": label, "txid": tx.txid_hex, "weight": tx.get_weight(), "vsize": tx.get_vsize(),
               "varops": m.get("varops"), "varops_budget": m.get("budget"), "consensus_error": m.get("error"),
               "accepted": acc.get("allowed"), "reject": acc.get("reject-reason"), "network": self.node.name, **extra}
        if expect_ok:
            assert acc.get("allowed"), (label, acc, m)
            self.node.send(tx, maxburn=0)
            if mine:
                self.mine(1)
                rec["height"] = self.node.wait_conf(tx.txid_hex)
        else:
            assert not acc.get("allowed"), (label, "unexpectedly accepted")
            if give_back is not None:
                give_back.coins.append(transactions.input_utxo(tx, spent, len(tx.vin) - 1))
        LOG.append(rec)
        print(f"  {'+' if expect_ok else '-'} {label[:66]:66} {rec['weight']:7} WU  varops {rec['varops']}  "
              f"{'h=' + str(rec.get('height')) if expect_ok else 'rejected: ' + str(rec['reject'])[:60]}", flush=True)
        return rec


def build_people(net, n_extra=0):
    ws = {}
    for n in ("creator", "alice", "bob", "carol", "sponsor", "mallory", "watcher"):
        ws[n] = transactions.Wallet("L1 " + n)
    return ws


# ---------------------------------------------------------------------------
def lifecycle(net, D=8, prefix="A"):
    ws = build_people(net)
    for n, w in ws.items():
        net.fund_wallet(w, 6, 1_000_000)
    net.mine(1)
    A, Bk, C, OPB = l2("alice"), l2("bob"), l2("carol"), l2("operator-beneficiary")
    bridge = transactions.Bridge(T_op=3, K=4, operator_label=f"operator {prefix}")
    tree0 = ledger.AccountTree(D)
    tree0.set(0, l2("creator")[1], 10_000, 0)
    g, gs = bridge.genesis(ws["creator"], tree0.root()[0], tree0.total(), ledger.leaves_blob(tree0), height=net.height(),
                           side=tree0)
    bridge.head.born = net.send(f"{prefix} genesis", g, gs)["height"]
    ws["creator"].coins.append(transactions.utxo_of(g, 2))

    # deposits (one well-formed for alice, one for bob, one malformed for another bridge id)
    d1, d1s, dep1 = bridge.deposit_tx(ws["alice"], A[1], 200_000, R=6)
    net.send(f"{prefix} deposit alice 200k", d1, d1s, mine=False)
    d2, d2s, dep2 = bridge.deposit_tx(ws["bob"], Bk[1], 150_000, R=6)
    net.send(f"{prefix} deposit bob 150k", d2, d2s, mine=False)
    d3, d3s, dep3 = bridge.deposit_tx(ws["carol"], C[1], 50_000, R=6, bid=sha(b"some other bridge"))
    bridge.d3_height = net.send(f"{prefix} malformed deposit (wrong bridge id)", d3, d3s)["height"]
    for w, t in ((ws["alice"], d1), (ws["bob"], d2), (ws["carol"], d3)):
        w.coins.append(transactions.utxo_of(t, 1))
    du1, du2, du3 = transactions.utxo_of(d1, 0), transactions.utxo_of(d2, 0), transactions.utxo_of(d3, 0)

    # batch 1
    batch = ledger.Batch(deposits=[(du1.outpoint36, du1.value, dep1), (du2.outpoint36, du2.value, dep2)], beneficiary=OPB[1])
    tmp = bridge.head.side.copy()
    for op, amt, dep in batch.deposits:
        ledger.credit(tmp, dep[32:64], amt)
    ia, ib = tmp.by_pk[A[1]], tmp.by_pk[Bk[1]]
    batch.transfers.append((ia, C[1], 50_000, 0, sign_schnorr(A[0], ledger.transfer_msg(bridge.bid, ia, C[1], 50_000, 0), aux=bytes(32))))
    bob_dest = bytes(ws["bob"].spk)
    batch.withdrawals.append((ib, 30_000, bob_dest, 0, sign_schnorr(Bk[0], ledger.withdraw_msg(bridge.bid, ib, 30_000, bob_dest, 0), aux=bytes(32))))
    t1, tr1 = ledger.run_program(bridge.bid, bridge.head.side, bridge.head.utxo.value, bridge.head.seq, batch)
    h = net.height()
    S1, S1s, adv1 = bridge.settle_tx(tr1, [du1, du2], [], ws["sponsor"], height=h, mode="op", side=t1)
    head_before = bridge.head
    r = net.send(f"{prefix} S1 settlement (operator; 2 deposits, 1 transfer, 1 withdrawal paying bob 30k)", S1, S1s, da_bytes=len(tr1.da))
    bridge.advance(S1, *adv1)
    bridge.head.born = r["height"]
    ws["sponsor"].coins.append(transactions.utxo_of(S1, len(S1.vout) - 1))

    # malformed deposit can't be collected; refund after R
    rf, rfs = bridge.refund_tx(du3, dep3, bytes(ws["carol"].spk), ws["carol"], R=6)
    net.send(f"{prefix} refund of malformed deposit too early (CSV)", rf, rfs, expect_ok=False)
    return ws, bridge, (A, Bk, C, OPB), (head_before, tr1, t1, du1, du2), (rf, rfs)


def request(net, bridge, w, key, amount, nonce, bond, label, mine=True):
    """A forced request paying to w's own address; returns (utxo, req, tx)."""
    req = ledger.make_request(bridge.bid, key[0], key[1], amount, nonce, bytes(w.spk), ledger.account_of(bridge.head.side, key[1]))
    tx, sp = bridge.request_tx(w, req, bond)
    net.send(label, tx, sp, mine=mine)
    w.coins.append(transactions.utxo_of(tx, 1))
    return transactions.utxo_of(tx, 0), req, tx


def forced(bridge, net, tree, reqs, ws, benef, **kw):
    """A third party settles the given requests with settle_forced (proof: stand-in), from the tree it rebuilt."""
    t, tr = ledger.run_program(bridge.bid, tree, bridge.head.utxo.value, bridge.head.seq,
                               ledger.Batch(requests=[(u.outpoint36, u.value, q) for u, q in reqs], beneficiary=benef))
    S, Ss, adv = bridge.settle_tx(tr, [], [u for u, _ in reqs], ws["watcher"], height=net.height(), mode="forced", side=t,
                                  **kw)
    return S, Ss, adv, tr


def scenario_regtest():
    rt = Regtest(SCRATCH / "regtest", rpcport=28443, port=28444)
    rt.start()
    net = Network(rt, rt.wallet, rt.mine)
    out = {}
    try:
        print("== Bridge A: lifecycle, fallback settlement, operator disappears, everyone exits with one forced settlement")
        ws, bridge, keys, s1ctx, refund = lifecycle(net, D=8, prefix="A")
        A, Bk, C, OPB = keys
        # forced request by carol, processed by a third party via settle_any T_op blocks after S1 (CSV on the head)
        ru, req, _ = request(net, bridge, ws["carol"], C, 20_000, 0, covenants.REQ_MIN,
                             f"A forced withdrawal request (carol 20k, bond {covenants.REQ_MIN})", mine=False)
        batch2 = ledger.Batch(requests=[(ru.outpoint36, ru.value, req)], beneficiary=l2("mallory")[1])
        t2, tr2 = ledger.run_program(bridge.bid, bridge.head.side, bridge.head.utxo.value, bridge.head.seq, batch2)
        S2e, S2es, _ = bridge.settle_tx(tr2, [], [ru], ws["mallory"], height=net.height(), mode="any", side=t2)
        net.send(f"A settle_any {net.height() + 1 - bridge.head.born} blocks after S1 (< T_op = 3; BIP 68)", S2e, S2es,
                 expect_ok=False, give_back=ws["mallory"])
        rt.mine(max(0, bridge.head.born + bridge.T_op - 1 - net.height()))
        S2, S2s, adv2 = bridge.settle_tx(tr2, [], [ru], ws["mallory"], height=net.height(), mode="any", side=t2)
        r2 = net.send("A S2 fallback settlement by a third party, T_op blocks after S1 (forced request honoured, pays carol 20k)",
                      S2, S2s, da_bytes=len(tr2.da))
        bridge.advance(S2, *adv2)
        bridge.head.born = r2["height"]
        # refund of the malformed deposit after R
        rt.mine(max(0, bridge.d3_height + 6 - 1 - net.height()))
        net.send("A refund of malformed deposit after R=6", *refund)
        # the operator disappears. Every account holder posts a full-balance request; a watcher rebuilds the tree from
        # chain data alone (DA) and, K blocks later, settles all of them in one forced settlement
        tree = ledger.replay_da(8, [bridge.genesis_da, s1ctx[1].da, tr2.da])
        assert tree.root() == bridge.head.side.root(), "DA replay mismatch"
        out["A_da_replay_root_matches"] = True
        owners = {l2(n)[1]: (n, l2(n)) for n in ("creator", "alice", "bob", "carol", "mallory", "operator-beneficiary")}
        for n in ("creator", "operator-beneficiary", "mallory"):
            ws.setdefault(n, transactions.Wallet("L1 " + n))
        net.fund_wallet(ws["operator-beneficiary"], 1, 100_000)
        reqs = []
        for idx in sorted(tree.leaves):
            pk, bal, nonce = tree.leaves[idx]
            if bal:
                n, key = owners[pk]
                reqs.append(request(net, bridge, ws[n], key, bal, nonce, covenants.REQ_MIN,
                                    f"A exit request: {n} asks for the whole {bal}", mine=False)[:2])
        net.mine(1)
        hq = net.node.wait_conf(reqs[0][0].txid)
        S3e, S3es, _, _ = forced(bridge, net, tree, reqs, ws, l2("watcher")[1])
        net.send(f"A settle_forced {net.height() + 1 - hq} blocks after the requests (< K = 4; BIP 68)", S3e, S3es,
                 expect_ok=False, give_back=ws["watcher"])
        rt.mine(max(0, hq + bridge.K - 1 - net.height()))
        S3, S3s, adv3, tr3 = forced(bridge, net, tree, reqs, ws, l2("watcher")[1])
        assert all(r == "honoured" for r in tr3.request_results), tr3.request_results
        net.send(f"A S3 settle_forced by a watcher: {len(reqs)} exits paid in one settlement (operator gone)", S3, S3s,
                 da_bytes=len(tr3.da))
        bridge.advance(S3, *adv3)
        left = {owners[pk][0]: bal for pk, bal, _ in bridge.head.side.leaves.values() if bal and pk in owners}
        out["A_exits_complete"] = not left
        out["A_exits_paid"] = len(tr3.payouts)

        print("== Bridge B: operator censors a forced request -> settle_forced; covenant copy; competing settlement")
        ws, bridge, keys, s1ctx, refund = lifecycle(net, D=8, prefix="B")
        A, Bk, C, OPB = keys
        head_before, tr1, t1, du1, du2 = s1ctx
        # covenant copy: mallory creates a fake head under the real leaves and tries to collect a real deposit
        dd, dds, depd = bridge.deposit_tx(ws["carol"], C[1], 60_000, R=50)
        net.send("B deposit carol 60k", dd, dds)
        ws["carol"].coins.append(transactions.utxo_of(dd, 1))
        ddu = transactions.utxo_of(dd, 0)
        fake_tree = ledger.AccountTree(8)
        fake_tree.set(0, l2("mallory")[1], 100_000, 0)
        fake_state = covenants.head_state(bridge.bid, fake_tree.root()[0], 0)
        mcoin = ws["mallory"].take()
        fg = transactions.mk([(mcoin, 0xffffffff)], [(100_000, bridge.inst.head_info(fake_state).scriptPubKey), (0, ws["mallory"].spk)])
        transactions.finalize(fg, [mcoin.txout()], ws["mallory"], 0, 1.0, lambda t: None)
        net.send("B covenant copy: fake head under the real leaves", fg, [mcoin.txout()])
        ws["mallory"].coins.append(transactions.utxo_of(fg, 1))
        fb = transactions.Bridge(3, 4)
        fb.inst, fb.bid = bridge.inst, bridge.bid
        fb.op_sk, fb.op_pk = bridge.op_sk, bridge.op_pk     # even with the operator key
        fb.head = transactions.Head(fake_state, transactions.utxo_of(fg, 0), fg, None, b"", 0, 0, fake_tree)
        ftree, ftr = ledger.run_program(fb.bid, fake_tree, 100_000, 0, ledger.Batch(deposits=[(ddu.outpoint36, ddu.value, depd)], beneficiary=OPB[1]))
        FS, FSs, _ = fb.settle_tx(ftr, [ddu], [], ws["mallory"], height=net.height(), mode="op", side=ftree)
        net.send("B covenant copy collects carol's deposit (lineage must reject)", FS, FSs, expect_ok=False, give_back=ws["mallory"])
        # competing settlement: a second, proven batch from the same old state, after S1 confirmed
        alt = ledger.Batch(deposits=[(du1.outpoint36, du1.value, tr1.dep_blob[0:100])], beneficiary=OPB[1])
        t1b, tr1b = ledger.run_program(bridge.bid, head_before.side, head_before.utxo.value, head_before.seq, alt)
        cur = bridge.head
        bridge.head = head_before
        try:
            Sb, Sbs, _ = bridge.settle_tx(tr1b, [du1], [], ws["sponsor"], height=net.height(), mode="op", side=t1b)
        finally:
            bridge.head = cur
        net.send("B stale competing settlement on the spent head", Sb, Sbs, expect_ok=False, give_back=ws["sponsor"])
        # rebuilt on the current head: its proof binds the old root and seq, so it fails
        Sc, Scs, _ = bridge.settle_tx(tr1b, [], [], ws["sponsor"], height=net.height(), mode="op", side=t1b)
        net.send("B competing proof rebased onto the new head (old root/seq bound)", Sc, Scs, expect_ok=False, give_back=ws["sponsor"])

        # censorship: carol posts a forced request; the operator ignores it; after K blocks anyone settles it
        ru, req, _ = request(net, bridge, ws["carol"], C, 40_000, 0, covenants.REQ_MIN, "B forced request (carol 40k) ignored by the operator")
        rqd, reqd, rqdtx = request(net, bridge, ws["mallory"], l2("mallory"), 1, 0, covenants.REQ_MIN - 1,
                                   "B request by mallory with a bond below REQ_MIN")
        tree = ledger.replay_da(8, [bridge.genesis_da, tr1.da])
        # review H-1: a version-1 transaction would skip BIP 68; the leaf refuses it
        F1, F1s, _, _ = forced(bridge, net, tree, [(ru, req)], ws, l2("watcher")[1], version=1)
        net.send("B settle_forced in a version-1 tx right away (H-1)", F1, F1s, expect_ok=False, give_back=ws["watcher"])
        rt.mine(bridge.K)   # carol's request ages, so the attempt at age 3 fails on the K check, not on BIP 68
        F9, F9s, _, _ = forced(bridge, net, tree, [(ru, req)], ws, l2("watcher")[1], req_age=3)
        net.send("B settle_forced with age 3 < K", F9, F9s, expect_ok=False, give_back=ws["watcher"])
        # the copy tries to destroy the request
        FR, FRs, _, _ = forced(fb, net, fake_tree, [(ru, req)], ws, l2("watcher")[1])
        net.send("B covenant copy consumes carol's request (lineage must reject)", FR, FRs, expect_ok=False, give_back=ws["watcher"])
        # review M-2: a request below REQ_MIN cannot force a settlement
        Fd, Fds, _, _ = forced(bridge, net, tree, [(rqd, reqd)], ws, l2("watcher")[1])
        net.send("B settle_forced with a bond below REQ_MIN (M-2)", Fd, Fds, expect_ok=False, give_back=ws["watcher"])
        FQ, FQs, advq, trq = forced(bridge, net, tree, [(ru, req)], ws, l2("watcher")[1])
        assert trq.request_results == ["honoured"] and trq.payouts == [(40_000, bytes(ws["carol"].spk))]
        net.send("B settle_forced by a watcher after K blocks: carol is paid 40k without the operator", FQ, FQs)
        bridge.advance(FQ, *advq)
        # review M-1: a request nobody settles is refunded to the requester after 2K blocks
        hrd = net.node.wait_conf(rqdtx.txid_hex)
        RFe, RFes = bridge.req_refund_tx(rqd, reqd, bytes(ws["mallory"].spk), ws["watcher"])
        if net.height() + 1 < hrd + 2 * bridge.K:
            net.send(f"B request refund {net.height() + 1 - hrd} blocks after posting (< 2K = 8; BIP 68)", RFe, RFes,
                     expect_ok=False)
        rt.mine(max(0, hrd + 2 * bridge.K - 1 - net.height()))
        net.send("B unsettled request's bond sent back to the requester by a watcher after 2K (M-1)", RFe, RFes)

        print("== Bridge R: reorg of a settlement")
        lifecycle(net, D=8, prefix="R")
        s1 = [r for r in LOG if r["label"].startswith("R S1")][-1]
        blk = rt.cli("getblockhash", str(s1["height"]))
        rt.cli("invalidateblock", blk)
        in_mempool = s1["txid"] in rt.cli("getrawmempool")
        h_after = rt.height()
        rt.mine(2)
        conf = rt.wait_conf(s1["txid"])
        out["reorg"] = {"invalidated_block": blk, "s1_back_in_mempool": in_mempool, "height_after_invalidate": h_after,
                        "s1_reconfirmed_height": conf}
        print("  reorg:", out["reorg"])
    finally:
        out["log"] = LOG
        (paths.MEASUREMENTS / "live_regtest.json").write_text(json.dumps(out, indent=1) + "\n")
        rt.stop()


if __name__ == "__main__":
    {"regtest": scenario_regtest}[sys.argv[1]]()
