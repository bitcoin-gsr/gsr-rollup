#!/usr/bin/env python3
"""Local web playground for gsr-bridge/v1: Alice, Bob and the Operator on a private regtest node.

  python3 wallet/server.py [--port 8742]      then open http://localhost:8742

Starts a fresh regtest node (gsr-net binary, 0xc2 active) under wallet/regtest-data, creates the bridge
(genesis) and serves one page. Everything is in memory: restarting the server starts a new chain.

L1 wallets are bitcoind wallets ("alice", "bob"); the miner wallet "w" funds them. Off-chain accounts are
leaves of the bridge's account tree, keyed by each party's L2 key. The Operator collects deposits, transfers
and withdrawals into a batch, runs ledger.run_program and settles with one transaction S, as live_runs.py does:
S spends the head, with the proof in the head input's witness, and the waiting deposits, and pays the withdrawals.

The verifier is part of the head's settle leaves (covenants.use_side_system), so it is fixed per bridge:
  - stand-in: the leaf checks an oracle signature over PI (transactions.prove); settlement is instant;
  - RISC Zero: the leaves embed the compressed verifier of the current guest image (verifier_leaf.real_verifier).
    Settling proves the batch with bridge-host in a background thread (half a minute to a few minutes of full CPU)
    and puts the receipt's witness items into S, as zkproof/regtest_one_batch.py does. Users keep transacting
    meanwhile; their actions go into the next batch, which builds on the batch being proven.
"""
import argparse
import base64
import copy
import json
import signal
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

sys.dont_write_bytecode = True  # no __pycache__ in rollup/, the bridge or the gsr-net tree
HERE = Path(__file__).resolve().parent
ROLLUP = HERE.parent / "rollup"
sys.path.insert(0, str(ROLLUP))

import paths  # noqa: E402,F401  (puts the bridge on sys.path)
import covenants  # noqa: E402
import ledger  # noqa: E402
import transactions  # noqa: E402
from gsrlib import COIN, Regtest, fund  # noqa: E402
from test_framework.key import sign_schnorr  # noqa: E402

DATADIR = HERE / "regtest-data"
PROOFS = DATADIR / "proofs"
RPC_PORT, P2P_PORT = 29143, 29144
USERS = ("alice", "bob")
FUND_SATS = 1_000_000
OP_COINS, OP_COIN_SATS = 10, 1_000_000
GENESIS_SATS = 10_000          # the Operator's own account; a head needs a non-dust value
DEP_R = 144                    # deposit refund delay (blocks)
D, T_OP, K = 8, 144, 144
HOST = ROLLUP / "zkproof/target/release/bridge-host"


class UserError(Exception):
    pass


_zk = None


def zk():
    """rollup/zkproof's verifier_leaf, imported on first use (it puts risc0-succinct/tools on sys.path), and the
    compressed verifier of the current guest image (gsr anchor/compress, cached in rollup/zkproof/build)."""
    global _zk
    if _zk is None:
        sys.path.insert(0, str(ROLLUP / "zkproof"))
        import verifier_leaf
        img = verifier_leaf.image_id()
        _zk = SimpleNamespace(vl=verifier_leaf, image_id=img, vscript=verifier_leaf.real_verifier(img))
    return _zk


def use_verifier(real):
    """Build the head's settle leaves (and the deposit leaves, which embed them) around the verifier."""
    covenants.use_side_system(ledger.REQ_LEN, zk().vscript if real else None)


class Node(Regtest):
    """Regtest over JSON-RPC (cookie auth) instead of bitcoin-cli: faster, and no capnp dylib needed."""

    def rpc(self, method, *params, wallet=None):
        cookie = (Path(self.datadir) / "regtest/.cookie").read_text().strip()
        url = f"http://127.0.0.1:{self.rpcport}/" + (f"wallet/{wallet}" if wallet else "")
        body = json.dumps({"jsonrpc": "1.0", "id": 0, "method": method, "params": list(params)}).encode()
        req = urllib.request.Request(url, body, {"Authorization": "Basic " + base64.b64encode(cookie.encode()).decode(),
                                                 "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=120) as r:
                data = json.load(r)
        except urllib.error.HTTPError as e:
            data = json.load(e)
        if data.get("error"):
            raise RuntimeError(data["error"]["message"])
        return data["result"]

    def cli(self, *args, wallet=None, check=True):
        # gsrlib passes bitcoin-cli style string arguments ("110", "1", "0.01000000"); give them JSON types
        def conv(a):
            if isinstance(a, str) and len(a) < 20:
                try:
                    return json.loads(a)
                except ValueError:
                    pass
            return a
        try:
            return self.rpc(args[0], *[conv(a) for a in args[1:]], wallet=wallet)
        except Exception as e:  # noqa: BLE001
            if check:
                raise RuntimeError(f"{args[0]}: {e}")
            return {"error": str(e)}


def sats(btc):
    return int(round(btc * COIN))


class Playground:
    def __init__(self):
        self.lock = threading.Lock()
        self.node = Node(DATADIR, rpcport=RPC_PORT, port=P2P_PORT)
        self.l2 = {n: covenants.key("L2 " + n) for n in (*USERS, "operator")}
        self.owner = {pk: n for n, (_, pk) in self.l2.items()}
        self.wallets = {}           # user -> receive address (bitcoind wallet exists)
        self.log = []               # L1 transactions this app sent: {label, txid, weight, height}
        self.blocks = {}            # hash -> block summary (immutable)
        self.deposits = []          # pending: {who, utxo, dep}
        self.intents = []           # pending: {kind, frm, to, amount, dest}
        self.batch = None           # (Batch, new_tree, Transition) of the pending set
        self.settlements = []
        self.flows = []             # settled batches as UTXOs in and out (the "Bridge on L1" pane)
        self.heads = []             # every head so far: {seq, txid, tree}, for balances per stage
        self.real = False          # this bridge's verifier: stand-in or RISC Zero
        self.proving = None         # the batch being proven (RISC Zero bridges)
        self.prove_error = None
        self.last_real = None       # txid of the last real settlement

    # ------------------------------------------------------------------ setup
    def start(self):
        print("starting regtest node ...", flush=True)
        self.node.start(fresh=True)
        self.op = transactions.Wallet("L1 operator")
        for _ in range(OP_COINS):
            txid, vout, val = fund(self.node, self.op.spk, OP_COIN_SATS, self.node.wallet)
            self.op.coins.append(transactions.Utxo(txid, vout, val, bytes(self.op.spk)))
            self.record("fund operator", txid)
        self.node.mine(1)
        self.new_bridge(False)
        self.node.mine(1)
        print(f"bridge {self.bridge.bid.hex()[:16]}… at height {self.node.height()}", flush=True)

    def new_bridge(self, real):
        """A new bridge on the same chain; the verifier is part of its config. Off-chain state starts over."""
        use_verifier(real)
        self.cancel_proof()
        self.real = real
        self.bridge = transactions.Bridge(T_op=T_OP, K=K, operator_label="operator wallet-ui")
        tree0 = ledger.AccountTree(D)
        tree0.set(0, self.l2["operator"][1], GENESIS_SATS, 0)
        g, gs = self.bridge.genesis(self.op, tree0.root()[0], tree0.total(), ledger.leaves_blob(tree0),
                                    height=self.node.height(), side=tree0)
        self.broadcast(("bridge genesis" + (" (RISC Zero)" if real else ""), g))
        self.op.coins.append(transactions.utxo_of(g, 2))
        self.heads = [{"seq": 0, "txid": g.txid_hex, "tree": self.bridge.head.side}]
        self.deposits, self.intents, self.settlements, self.flows = [], [], [], []
        self.prove_error, self.last_real = None, None
        self.refresh_batch()

    def cancel_proof(self):
        job, self.proving = self.proving, None
        if job:
            job["cancelled"] = True
            if job.get("proc"):
                job["proc"].terminate()

    def stop(self):
        self.cancel_proof()
        self.node.stop()

    # ------------------------------------------------------------------ L1 helpers
    def broadcast(self, *items):
        """items: (label, tx). Accepted as a package first, so either all enter the mempool or none does."""
        res = self.node.accept(*[tx for _, tx in items])
        for (label, _), r in zip(items, res):
            if not r.get("allowed"):
                raise UserError(f"{label} rejected: {r.get('reject-reason') or r.get('package-error') or 'package failed'}")
        for label, tx in items:
            self.node.send(tx)
            self.log.append({"label": label, "txid": tx.txid_hex, "weight": tx.get_weight(), "height": None})

    def record(self, label, txid):
        tx = self.node.cli("getrawtransaction", txid, 1)
        self.log.append({"label": label, "txid": txid, "weight": tx["weight"], "height": None})
        return tx

    def need_wallet(self, who):
        if who not in self.wallets:
            raise UserError(f"{who.title()} has no L1 wallet yet")

    def spk_of(self, address):
        return bytes.fromhex(self.node.cli("validateaddress", address)["scriptPubKey"])

    # ------------------------------------------------------------------ L1 actions
    def create_wallet(self, who):
        if who not in self.wallets:
            self.node.cli("createwallet", who)
            self.wallets[who] = self.node.cli("getnewaddress", wallet=who)

    def fund(self, who):
        self.need_wallet(who)
        txid = self.node.cli("sendtoaddress", self.wallets[who], f"{FUND_SATS / COIN:.8f}", wallet=self.node.wallet)
        self.record(f"fund {who.title()}", txid)

    def send(self, who, amount):
        other = next(u for u in USERS if u != who)
        self.need_wallet(who)
        self.need_wallet(other)
        addr = self.node.cli("getnewaddress", wallet=other)
        txid = self.node.cli("sendtoaddress", addr, f"{amount / COIN:.8f}", wallet=who)
        self.record(f"{who.title()} → {other.title()}", txid)

    def mine(self, n=1):
        self.node.mine(n)
        self.try_finish()

    # ------------------------------------------------------------------ off-chain
    def tip(self):
        """(tree, value, seq) the next batch starts from: the head, or the result of the batch being proven."""
        if self.proving:
            return self.proving["new_tree"], self.proving["tr"].new_value, self.bridge.head.seq + 1
        h = self.bridge.head
        return h.side, h.utxo.value, h.seq

    def signed_batch(self, deposits, intents):
        """Sign the intents in program order (deposits, transfers, withdrawals) and run the batch.

        The page plays both users' wallets, so their L2 keys sign here; each signature commits to the
        sender's account index and nonce as they will be when the program reaches it."""
        br = self.bridge
        tree, value, seq = self.tip()
        t = tree.copy()
        b = ledger.Batch(beneficiary=self.l2["operator"][1])
        for d in deposits:
            b.deposits.append((d["utxo"].outpoint36, d["utxo"].value, d["dep"]))
            ledger.credit(t, d["dep"][32:64], d["utxo"].value)
        for it in sorted(intents, key=lambda i: i["kind"] == "withdraw"):
            sk, pk = self.l2[it["frm"]]
            idx = t.by_pk.get(pk)
            if idx is None or idx not in t.leaves:
                raise UserError(f"{it['frm'].title()} has no off-chain account yet: deposit first")
            _, bal, nonce = t.leaves[idx]
            amt = it["amount"]
            if bal < amt:
                raise UserError(f"{it['frm'].title()} has only {bal:,} sats off-chain")
            if it["kind"] == "transfer":
                to_pk = self.l2[it["to"]][1]
                sig = sign_schnorr(sk, ledger.transfer_msg(br.bid, idx, to_pk, amt, nonce), aux=bytes(32))
                b.transfers.append((idx, to_pk, amt, nonce, sig))
                t.set(idx, pk, bal - amt, nonce + 1)
                ledger.credit(t, to_pk, amt)
            else:
                sig = sign_schnorr(sk, ledger.withdraw_msg(br.bid, idx, amt, it["dest"], nonce), aux=bytes(32))
                b.withdrawals.append((idx, amt, it["dest"], nonce, sig))
                t.set(idx, pk, bal - ledger.sweep(bal, amt), nonce + 1)
        try:
            new_tree, tr = ledger.run_program(br.bid, tree, value, seq, b)
        except ledger.BatchRejected as e:
            msg = {"dust balance": f"a balance would end between 0 and {ledger.DUST} sats (dust)"}.get(str(e), str(e))
            raise UserError("the ledger program rejects this: " + msg)
        return b, new_tree, tr

    def refresh_batch(self, deposits=None, intents=None):
        deposits = self.deposits if deposits is None else deposits
        intents = self.intents if intents is None else intents
        self.batch = self.signed_batch(deposits, intents)
        self.deposits, self.intents = deposits, intents

    def deposit(self, who, amount):
        self.need_wallet(who)
        if amount < covenants.MIN_DEP:
            raise UserError(f"minimum deposit is {covenants.MIN_DEP:,} sats")
        if len(self.deposits) >= covenants.DMAX:
            raise UserError(f"a batch holds at most {covenants.DMAX} deposits: settle first")
        pk = self.l2[who][1]
        dep = transactions.make_dep(self.bridge.bid, pk, pk, DEP_R)
        spk = covenants.dep_spk(dep)
        txid, vout, val = fund(self.node, spk, amount, who)
        self.record(f"deposit {who.title()}", txid)
        d = {"who": who, "utxo": transactions.Utxo(txid, vout, val, bytes(spk)), "dep": dep}
        self.refresh_batch(deposits=self.deposits + [d])

    def transfer(self, who, amount):
        other = next(u for u in USERS if u != who)
        self.refresh_batch(intents=self.intents + [{"kind": "transfer", "frm": who, "to": other, "amount": amount}])

    def withdraw(self, who, amount):
        self.need_wallet(who)
        if amount < ledger.DUST:
            raise UserError(f"minimum withdrawal is {ledger.DUST} sats")
        dest = self.spk_of(self.node.cli("getnewaddress", wallet=who))
        self.refresh_batch(intents=self.intents + [{"kind": "withdraw", "frm": who, "amount": amount, "dest": dest}])

    def settle(self):
        if self.proving:
            raise UserError("the previous batch is still being proven")
        if not self.deposits and not self.intents:
            raise UserError("nothing to settle")
        batch, new_tree, tr = self.batch
        job = {"deposits": self.deposits, "intents": self.intents, "batch": batch, "new_tree": new_tree, "tr": tr,
               "seq": self.bridge.head.seq + 1}
        self.prove_error = None
        if not self.real:
            self.finish(job)
            self.deposits, self.intents = [], []
            self.refresh_batch()
            return
        h = self.bridge.head
        job |= {"record": (self.bridge.bid, h.side.copy(), h.utxo.value, h.seq, copy.deepcopy(batch)),
                "bridge": self.bridge, "started": time.time(), "status": "proving"}
        self.proving = job
        self.deposits, self.intents = [], []
        self.refresh_batch()
        threading.Thread(target=self.prove, args=(job,), daemon=True).start()

    def prove(self, job):
        """Background thread: prove the batch with bridge-host, then build S's proof items from the receipt."""
        z, bid = zk(), job["bridge"].bid
        d = PROOFS / f"{bid.hex()[:8]}-{job['seq']}"
        try:
            d.mkdir(parents=True, exist_ok=True)
            (d / "input.bin").write_bytes(ledger.encode(*job["record"]))
            if job.get("cancelled"):
                return
            job["proc"] = subprocess.Popen([str(HOST), "prove", str(d / "input.bin"), str(d)],
                                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            out, _ = job["proc"].communicate()
            (d / "prove.log").write_text(out)
            if job.get("cancelled"):
                return
            if job["proc"].returncode:
                raise RuntimeError(f"bridge-host prove exited with {job['proc'].returncode}: "
                                   + (out.strip().splitlines() or [""])[-1][:200])
            receipt = json.loads((d / "receipt.json").read_text())
            seal = (d / "seal.bin").read_bytes()
            if receipt["journal"] != transactions.pi_of(bid, job["tr"].th()).hex():
                raise RuntimeError("the receipt's journal is not this batch's pi")
            gen, vscript, _ = z.vl.verifier(z.vl.BridgeStatement(receipt))
            if vscript != z.vscript:
                raise RuntimeError("the receipt's constants differ from the verifier in the settle leaves")
            job["items"] = z.vl.g.build_witness(gen, receipt, seal)
            job["proved_in"] = time.time() - job["started"]
        except Exception as e:  # noqa: BLE001
            with self.lock:
                if self.proving is job:
                    self.abort_proof(f"proof failed: {e}")
            return
        with self.lock:
            if self.proving is job:
                job["status"] = "ready"
                self.try_finish()

    def try_finish(self):
        """Broadcast a proven batch. A real settlement weighs ~308k WU, and two unconfirmed ones (chained through
        the head) exceed the mempool's 101 kvB cluster limit, so the previous one must confirm first."""
        job = self.proving
        if not job or job["status"] not in ("ready", "waiting"):
            return
        prev = next((e for e in self.log if e["txid"] == self.last_real), None)
        if prev and self.conf(prev, self.node.height()) == 0:
            job["status"] = "waiting"
            return
        try:
            S = self.finish(job, job["items"])
        except Exception as e:  # noqa: BLE001
            self.abort_proof(f"settlement failed: {e}")
            return
        self.last_real = S.txid_hex
        self.proving = None
        self.refresh_batch()

    def abort_proof(self, msg):
        """Put the batch back in front of whatever was queued behind it."""
        job, self.proving = self.proving, None
        self.prove_error = msg
        try:
            self.refresh_batch(job["deposits"] + self.deposits, job["intents"] + self.intents)
        except UserError:
            self.refresh_batch(job["deposits"], job["intents"])

    def finish(self, job, proof=None):
        """S: spends the head (proof in its witness; None: the stand-in's) and the deposits, pays the withdrawals."""
        br, op, tr, h0 = self.bridge, self.op, job["tr"], self.bridge.head
        coins = list(op.coins)
        try:
            S, spent, adv = br.settle_tx(tr, [d["utxo"] for d in job["deposits"]], [], op, height=self.node.height(),
                                         mode="op", side=job["new_tree"], proof=proof)
            self.broadcast((f"settlement #{job['seq']}", S))
        except Exception:
            op.coins = coins
            raise
        op.coins.append(transactions.utxo_of(S, len(S.vout) - 1))
        br.advance(S, *adv)
        self.heads.append({"seq": br.head.seq, "txid": S.txid_hex, "tree": br.head.side})
        b = job["batch"]
        self.settlements.append({"seq": br.head.seq, "txid": S.txid_hex, "weight": S.get_weight(),
                                 "ops": len(b.deposits) + len(b.transfers) + len(b.withdrawals),
                                 "proved_in": job.get("proved_in")})
        f = self.flow(job["seq"], (h0.seq, h0.utxo.value, h0.utxo.txid), job["deposits"], job["intents"], tr)
        # S's other input and output: the Operator's fee coin, and its change
        f["ins"].append({"kind": "fee", "label": "Operator fee coin", "value": spent[-1].nValue,
                         "txid": f"{S.vin[-1].prevout.hash:064x}"})
        for x in f["outs"]:
            x["txid"] = S.txid_hex
        f["outs"].append({"kind": "change", "label": "Change", "value": S.vout[-1].nValue, "txid": S.txid_hex})
        f |= {"status": "settled", "txid": S.txid_hex, "weight": S.get_weight(),
              "fee": sum(o.nValue for o in spent) - sum(o.nValue for o in S.vout)}
        self.flows.append(f)
        return S

    def flow(self, seq, head, deposits, intents, tr):
        """A batch as UTXOs: the head and the waiting deposits in; the new head and the payouts out."""
        hseq, hval, htxid = head
        who = {it["dest"]: it["frm"] for it in intents if it["kind"] == "withdraw"}
        ins = [{"kind": "head", "label": f"Head #{hseq}", "value": hval, "txid": htxid}]
        ins += [{"kind": "deposit", "label": f"Deposit · {d['who'].title()}", "value": d["utxo"].value,
                 "txid": d["utxo"].txid} for d in deposits]
        outs = [{"kind": "head", "label": f"Head #{seq}", "value": tr.new_value}]
        outs += [{"kind": "payout", "label": f"Payout · {who.get(spk, '?').title()}", "value": a} for a, spk in tr.payouts]
        return {"seq": seq, "ins": ins, "outs": outs, "transfers": sum(it["kind"] == "transfer" for it in intents),
                "math": [hval, sum(d["utxo"].value for d in deposits), sum(a for a, _ in tr.payouts)]}

    # ------------------------------------------------------------------ state
    def conf(self, entry, tip):
        if entry["height"] is None:
            r = self.node.cli("getrawtransaction", entry["txid"], 1, check=False)
            if isinstance(r, dict) and r.get("blockhash"):
                entry["height"] = self.node.cli("getblockheader", r["blockhash"])["height"]
        return 0 if entry["height"] is None else tip - entry["height"] + 1

    def block(self, h):
        bh = self.node.cli("getblockhash", h)
        if bh not in self.blocks:
            b = self.node.cli("getblock", bh, 1)
            self.blocks[bh] = {"height": h, "hash": bh, "ntx": b["nTx"], "weight": b["weight"], "time": b["time"],
                               "txids": b["tx"]}
        return self.blocks[bh]

    def state(self):
        node, br = self.node, self.bridge
        tip = node.height()
        labels = {e["txid"]: e["label"] for e in self.log}
        blocks = []
        for h in range(tip, max(-1, tip - 8), -1):
            b = self.block(h)
            names = Counter(labels[t] for t in b["txids"] if t in labels)
            blocks.append({k: b[k] for k in ("height", "hash", "ntx", "weight", "time")} |
                          {"labels": [n if c == 1 else f"{n} ×{c}" for n, c in names.items()]})
        txs = [{"label": e["label"], "txid": e["txid"], "weight": e["weight"], "conf": self.conf(e, tip)}
               for e in self.log[::-1][:14]]
        head_tree = br.head.side
        proj = self.batch[1]
        by_txid = {e["txid"]: e for e in self.log}
        heads = [(h, self.conf(by_txid[h["txid"]], tip)) for h in self.heads]
        mined, mconf = next(((h, c) for h, c in reversed(heads) if c), heads[0])
        unconfirmed = [h["seq"] for h, _ in heads if h["seq"] > mined["seq"]]

        def acct(tree, who):
            i = tree.by_pk.get(self.l2[who][1])
            return None if i is None or i not in tree.leaves else {"index": i, "balance": tree.leaves[i][1],
                                                                   "nonce": tree.leaves[i][2]}
        def stages(who):
            """The balance as of each stage, oldest first: mined head, unconfirmed settlements, the batch being
            proven, the pending batch. The last one is what the user can spend now."""
            b = lambda tree: (acct(tree, who) or {}).get("balance")  # noqa: E731
            out = [{"key": "mined", "name": "Mined", "balance": b(mined["tree"]),
                    "detail": f"head #{mined['seq']} · " + (f"{mconf} conf" if mconf else "not mined yet")},
                   {"key": "mempool", "name": "In L1 settlement", "balance": b(head_tree),
                    "detail": ", ".join(f"#{n}" for n in unconfirmed) + " · mempool" if unconfirmed else ""}]
            if self.proving:
                out.append({"key": "proving", "name": "Being proven", "balance": b(self.proving["new_tree"]),
                            "detail": f"batch #{self.proving['seq']}"})
            return out + [{"key": "pending", "name": "Off-chain only", "balance": b(proj), "detail": "next batch"}]

        users = {}
        for u in USERS:
            l1 = None
            if u in self.wallets:
                bal = node.cli("getbalances", wallet=u)["mine"]
                l1 = {"address": self.wallets[u], "confirmed": sats(bal["trusted"]),
                      "pending": sats(bal["untrusted_pending"])}
            users[u] = {"l1": l1, "l2": acct(head_tree, u), "l2_after": acct(proj, u), "stages": stages(u)}
        pending = [{"kind": "deposit", "who": d["who"], "amount": d["utxo"].value,
                    "conf": self.conf(next(e for e in self.log if e["txid"] == d["utxo"].txid), tip)}
                   for d in self.deposits]
        pending += [{"kind": it["kind"], "who": it["frm"], "to": it.get("to"), "amount": it["amount"]}
                    for it in sorted(self.intents, key=lambda i: i["kind"] == "withdraw")]
        head_entry = next((e for e in self.log if e["txid"] == br.head.utxo.txid), None)

        def with_conf(f):
            f = copy.deepcopy(f)
            for x in f["ins"] + f["outs"]:
                if x.get("txid") in by_txid:
                    x["conf"] = self.conf(by_txid[x["txid"]], tip)
                if x["kind"] == "deposit" and f["status"] != "settled" and x.get("conf"):
                    x["refund_in"] = max(0, DEP_R - x["conf"] + 1)   # CSV R from the deposit's confirmation
            if f.get("txid"):
                f["conf"] = self.conf(by_txid[f["txid"]], tip)
            return f
        flows = self.flows[-6:]
        head = (br.head.seq, br.head.utxo.value, br.head.utxo.txid)
        if self.proving:
            j = self.proving
            flows = flows + [self.flow(j["seq"], head, j["deposits"], j["intents"], j["tr"]) | {"status": j["status"]}]
            head = (j["seq"], j["tr"].new_value, None)
        flows = flows + [self.flow(head[0] + 1, head, self.deposits, self.intents, self.batch[2]) | {"status": "next"}]
        return {
            "chain": {"height": tip, "mempool": node.cli("getmempoolinfo")["size"], "blocks": blocks},
            "users": users,
            "operator": {
                "bid": br.bid.hex(),
                "head": {"seq": br.head.seq, "root": head_tree.root()[0].hex(), "value": br.head.utxo.value,
                         "txid": br.head.utxo.txid, "conf": self.conf(head_entry, tip) if head_entry else None},
                "account": acct(head_tree, "operator"),
                "fee_wallet": sum(c.value for c in self.op.coins),
                "pending": pending,
                "after": {"root": proj.root()[0].hex(), "value": self.batch[2].new_value},
                "settlements": self.settlements[::-1][:5],
                "real": self.real,
                "proving": self.proving and {"seq": self.proving["seq"], "status": self.proving["status"],
                                             "elapsed": round(time.time() - self.proving["started"], 1),
                                             "ops": len(self.proving["deposits"]) + len(self.proving["intents"])},
                "error": self.prove_error,
            },
            "flows": [with_conf(f) for f in flows],
            "txs": txs,
        }


# ---------------------------------------------------------------------- HTTP
PG = Playground()
ACTIONS = {
    "create_wallet": lambda b: PG.create_wallet(b["who"]),
    "fund": lambda b: PG.fund(b["who"]),
    "send": lambda b: PG.send(b["who"], b["amount"]),
    "mine": lambda b: PG.mine(int(b.get("n", 1))),
    "deposit": lambda b: PG.deposit(b["who"], b["amount"]),
    "transfer": lambda b: PG.transfer(b["who"], b["amount"]),
    "withdraw": lambda b: PG.withdraw(b["who"], b["amount"]),
    "settle": lambda b: PG.settle(),
    "new_bridge": lambda b: PG.new_bridge(bool(b["real"])),
}


class Handler(BaseHTTPRequestHandler):
    def reply(self, code, body, ctype="application/json"):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            return self.reply(200, (HERE / "index.html").read_bytes(), "text/html; charset=utf-8")
        if self.path == "/api/state":
            with PG.lock:
                return self.reply(200, PG.state())
        self.reply(404, {"error": "not found"})

    def do_POST(self):
        name = self.path.removeprefix("/api/")
        if name not in ACTIONS:
            return self.reply(404, {"error": "unknown action"})
        try:
            body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
            if "who" in body and body["who"] not in USERS:
                raise UserError("unknown party")
            if "amount" in body:
                body["amount"] = int(body["amount"])
                if body["amount"] <= 0:
                    raise UserError("amount must be positive")
            if name == "new_bridge" and body.get("real"):
                zk()  # builds the verifier (gsr anchor/compress, minutes on a cache miss) without holding the lock
            with PG.lock:
                ACTIONS[name](body)
            self.reply(200, {"ok": True})
        except (UserError, RuntimeError, ValueError, KeyError) as e:
            self.reply(400, {"error": str(e)})
        except Exception as e:  # noqa: BLE001
            self.reply(500, {"error": f"{type(e).__name__}: {e}"})

    def log_message(self, fmt, *args):
        if not self.path.startswith("/api/state"):
            super().log_message(fmt, *args)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8742)
    port = ap.parse_args().port
    PG.start()
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)

    def shutdown(*_):
        threading.Thread(target=srv.shutdown, daemon=True).start()
    signal.signal(signal.SIGTERM, shutdown)
    signal.signal(signal.SIGINT, shutdown)
    print(f"serving http://localhost:{port}", flush=True)
    try:
        srv.serve_forever()
    finally:
        print("stopping regtest node ...", flush=True)
        PG.stop()


if __name__ == "__main__":
    main()
