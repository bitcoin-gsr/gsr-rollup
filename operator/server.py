#!/usr/bin/env python3
"""The rollup's operator on a live chain, with a JSON API for programs and agents.

  python3 operator/server.py                    # gsr-net, through a local node (~/.bitcoin-gsr-net, rpc 38332)
  python3 operator/server.py --chain regtest    # a private regtest node that mines a block every few seconds

Users hold their own L2 keys; the operator never signs for them. A client asks POST /v1/prepare for the 32-byte
digest of a transfer or withdrawal, signs it with BIP 340 and posts the signature to POST /v1/submit. GET /v1
describes the whole API; operator/client.py is a standard-library client and CLI.

The operator watches the chain for payments to registered deposit addresses, queues them with the signed
transfers and withdrawals, runs the batch with the program (ledger.run_program), proves it with bridge-host
(RISC Zero, CPU) and broadcasts the settlement S, as wallet/server.py does on regtest. The operator's keys are
random. State is kept in operator/data/<chain>/state.pickle, so a restart continues the same bridge.
"""
import argparse
import base64
import copy
import hashlib
import json
import os
import pickle
import secrets
import signal
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import parse_qs, urlparse

sys.dont_write_bytecode = True  # no __pycache__ in rollup/, the bridge or the gsr-net tree
HERE = Path(__file__).resolve().parent
ROLLUP = HERE.parent / "rollup"
sys.path.insert(0, str(ROLLUP))

import paths  # noqa: E402,F401  (puts the bridge on sys.path)
import covenants  # noqa: E402
import ledger  # noqa: E402
import transactions  # noqa: E402
from gsrlib import COIN, Node, Regtest, compute_xonly_pubkey, fund, p2tr_key_spk  # noqa: E402
from test_framework.key import verify_schnorr  # noqa: E402

HOST = ROLLUP / "zkproof/target/release/bridge-host"
FRI_PARAMS = ROLLUP / "zkproof/fri-params.json"   # branch scale: the final proof's FRI parameters
D, T_OP, K, DEP_R = 8, 144, 144, 288   # tree depth; operator window, forced-request delay, deposit refund delay (blocks)
GENESIS_SATS = 10_000                   # the operator's own account at genesis; a head needs a non-dust value
FEE_LOW = 200_000                       # top up the fee wallet below this
PROVE_THREADS = "10"
FAUCET = "https://gsr-net.204-168-231-217.sslip.io/faucet/claim"
EXPLORER = "https://gsr-net.204-168-231-217.sslip.io"
STATUS_ORDER = ["queued", "proving", "waiting", "broadcast", "confirmed"]
DEST_KINDS = {(0x00, 22): "p2wpkh", (0x00, 34): "p2wsh", (0x51, 34): "p2tr"}


class ApiError(Exception):
    def __init__(self, code, message, status=400):
        super().__init__(message)
        self.code, self.status = code, status


def sats(btc):
    return int(round(btc * COIN))


def hexb(v, n, name):
    try:
        b = bytes.fromhex(v)
    except (TypeError, ValueError):
        raise ApiError("bad_request", f"{name} must be {n} bytes of hex") from None
    if len(b) != n:
        raise ApiError("bad_request", f"{name} must be {n} bytes of hex")
    return b


def positive(v, name="amount"):
    if not isinstance(v, int) or isinstance(v, bool) or v <= 0:
        raise ApiError("bad_request", f"{name} must be a positive integer (sats)")
    return v


# ---------------------------------------------------------------------- nodes
class Rpc:
    """bitcoind over JSON-RPC with cookie auth, behind gsrlib's bitcoin-cli style interface."""
    net = None

    def rpc(self, method, *params, wallet=None):
        cookie = (Path(self.datadir) / self.net / ".cookie").read_text().strip()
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
        def conv(a):  # gsrlib passes bitcoin-cli style strings ("1", "0.5"); give them JSON types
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
                raise RuntimeError(f"{args[0]}: {e}") from None
            return {"error": str(e)}


class SignetNode(Rpc, Node):
    def __init__(self, datadir, rpcport):
        Node.__init__(self, datadir, name="gsr-net", hrp="tb")
        self.rpcport = rpcport
        # a custom signet keeps its files in signet_<message magic> (gsr-net: signet_21a9c698)
        found = sorted(Path(datadir).glob("signet*/.cookie"))
        self.net = found[0].parent.name if len(found) == 1 else "signet_21a9c698"


class RegtestNode(Rpc, Regtest):
    net = "regtest"


# ---------------------------------------------------------------------- operator
class Operator:
    def __init__(self, chain, data, verifier, batch_wait, max_ops):
        self.chain, self.data, self.verifier, self.batch_wait = chain, data, verifier, batch_wait
        self.max_ops = max_ops
        self.lock = threading.RLock()
        self.changed = threading.Condition(self.lock)   # notified when an op changes status (long polls)
        self.proving = None
        self.prove_error = None
        self.last_top_up = 0.0
        self.zk = None
        self.s = None        # persistent state (pickled)
        self.proj = None     # (Batch, tree, Transition) of the queued ops: the next batch
        if chain == "gsrnet":
            self.node = SignetNode(Path.home() / ".bitcoin-gsr-net", 38332)
        else:
            self.node = RegtestNode(data / "node", rpcport=29153, port=29154)

    # ------------------------------------------------------------------ setup
    def use_verifier(self):
        vscript = None
        if self.verifier == "risc0":
            sys.path.insert(0, str(ROLLUP / "zkproof"))
            import verifier_leaf
            img = verifier_leaf.image_id()
            self.zk = SimpleNamespace(vl=verifier_leaf, image_id=img, vscript=verifier_leaf.real_verifier(img))
            vscript = self.zk.vscript
        # program_id: the guest's image ID, as the shared verifier names programs (gsr-bridge scale, D-40)
        covenants.use_side_system(ledger.REQ_LEN, vscript, self.zk.image_id if self.zk else bytes(32))

    def start(self):
        self.data.mkdir(parents=True, exist_ok=True)
        state = self.data / "state.pickle"
        if self.chain == "regtest":
            fresh = not state.exists()
            print("starting regtest node ...", flush=True)
            self.node.start(fresh=fresh)
        info = self.node.cli("getblockchaininfo")
        if info["initialblockdownload"] or info["blocks"] < info["headers"]:
            raise SystemExit(f"node is syncing ({info['blocks']}/{info['headers']}); start the operator when it is done")
        self.use_verifier()
        if state.exists():
            self.s = pickle.loads(state.read_bytes())
            if self.s.verifier != self.verifier:
                raise SystemExit(f"this bridge uses the {self.s.verifier} verifier; pass --verifier {self.s.verifier}")
            requeue = sorted((o for o in self.s.ops.values() if o["status"] in ("proving", "waiting")),
                             key=lambda o: o["n"])
            for o in requeue:
                o["status"], o["batch"] = "queued", None
            self.s.queue = [o["id"] for o in requeue] + self.s.queue
            self.scan()   # blocks mined while the operator was down; the genesis may be in one of them
            if self.chain == "gsrnet" and not self.tx_known(self.s.genesis_txid):
                raise SystemExit("the bridge's genesis is not on this chain (gsr-net reset?): move "
                                 f"{state} away to start a new bridge")
            print(f"loaded bridge {self.s.bridge.bid.hex()[:16]}… at head #{self.s.bridge.head.seq}", flush=True)
        else:
            self.create()
        self.refresh()
        self.save()

    def create(self):
        keys = {k: secrets.token_bytes(32) for k in ("op_sk", "fee_sk", "l2_sk")}
        fee = transactions.Wallet("unused")
        fee.sk, fee.pk = keys["fee_sk"], compute_xonly_pubkey(keys["fee_sk"])[0]
        fee.spk = p2tr_key_spk(fee.pk)
        self.s = SimpleNamespace(
            chain=self.chain, verifier=self.verifier, created=time.time(), fee=fee, bridge=None, genesis_txid=None,
            l2_sk=keys["l2_sk"], l2_pk=compute_xonly_pubkey(keys["l2_sk"])[0], heads=[], batches=[], ops={},
            queue=[], n=0, watch={}, deps={}, seen=set(), scanned=self.node.height(), head_height={})
        try:
            self.top_up(force=True)
        except RuntimeError as e:   # e.g. the faucet's hourly limit: wait for coins from elsewhere
            print(f"{e}\nsend at least 0.001 coin to the operator's fee address {self.node.addr(fee.spk)}", flush=True)
            while self.fee_balance() < 100_000:
                time.sleep(5)
                self.scan()
            print(f"fee wallet funded: {self.fee_balance()} sats", flush=True)
        br = transactions.Bridge(T_op=T_OP, K=K)
        br.op_sk, br.op_pk = keys["op_sk"], compute_xonly_pubkey(keys["op_sk"])[0]
        tree0 = ledger.AccountTree(D)
        tree0.set(0, self.s.l2_pk, GENESIS_SATS, 0)
        g, _ = br.genesis(fee, tree0.root()[0], tree0.total(), ledger.leaves_blob(tree0), height=self.node.height(),
                          side=tree0)
        self.broadcast(g)
        self.add_coin(transactions.utxo_of(g, 2))
        self.s.bridge, self.s.genesis_txid = br, g.txid_hex
        self.s.heads = [{"seq": 0, "txid": g.txid_hex, "tree": tree0}]
        print(f"created bridge {br.bid.hex()[:16]}… genesis {g.txid_hex}", flush=True)

    def save(self):
        tmp = self.data / "state.pickle.tmp"
        tmp.write_bytes(pickle.dumps(self.s))
        os.chmod(tmp, 0o600)   # holds the operator's keys
        tmp.replace(self.data / "state.pickle")

    # ------------------------------------------------------------------ L1
    def tx_known(self, txid):
        """In the mempool, or in the block the scanner saw it in (gsr-net nodes have no txindex)."""
        h = self.s.head_height.get(txid)
        if h is None:
            r = self.node.cli("getrawtransaction", txid, 1, check=False)
            return isinstance(r, dict) and "error" not in r
        if h > self.node.height():
            return False
        return txid in self.node.cli("getblock", self.node.cli("getblockhash", h), 1)["tx"]

    def broadcast(self, tx):
        r = self.node.accept(tx)[0]
        if not r.get("allowed"):
            raise RuntimeError(f"rejected by the node: {r.get('reject-reason')}")
        self.node.send(tx)

    def add_coin(self, u):
        if (u.txid, u.vout) not in self.s.seen:
            self.s.seen.add((u.txid, u.vout))
            self.s.fee.coins.append(u)

    def fee_balance(self):
        return sum(c.value for c in self.s.fee.coins)

    def top_up(self, force=False):
        """Fund the fee wallet: the public faucet on gsr-net (1 coin per hour), the miner on regtest."""
        if not force and (self.fee_balance() >= FEE_LOW or time.time() - self.last_top_up < 900):
            return
        self.last_top_up = time.time()
        spk = self.s.fee.spk
        if self.chain == "regtest":
            txid, vout, val = fund(self.node, spk, 5_000_000, self.node.wallet)
            self.add_coin(transactions.Utxo(txid, vout, val, bytes(spk)))
            return
        r = faucet(self.node.addr(spk))
        if "txid" not in r:
            raise RuntimeError(f"faucet: {r.get('error', r)}")
        for _ in range(60):   # the faucet's transaction reaches this node through the network
            tx = self.node.cli("getrawtransaction", r["txid"], 1, check=False)
            if isinstance(tx, dict) and "vout" in tx:
                for o in tx["vout"]:
                    if o["scriptPubKey"]["hex"] == bytes(spk).hex():
                        self.add_coin(transactions.Utxo(r["txid"], o["n"], sats(o["value"]), bytes(spk)))
                return
            time.sleep(2)
        raise RuntimeError(f"faucet transaction {r['txid']} did not reach the node")

    def scan(self):
        """New blocks: deposits to registered addresses, the fee wallet's coins, confirmations of settlements."""
        s, tip = self.s, self.node.height()
        heads = {h["txid"]: h["seq"] for h in s.heads}
        moved = False
        for height in range(s.scanned + 1, tip + 1):
            blk = self.node.cli("getblock", self.node.cli("getblockhash", height), 2)
            for tx in blk["tx"]:
                txid = tx["txid"]
                if txid in heads:
                    s.head_height[txid] = height
                    for o in s.ops.values():
                        if o.get("txid") == txid and o["status"] == "broadcast":
                            o |= {"status": "confirmed", "height": height, "confirmed_at": time.time()}
                            moved = True
                for o in tx["vout"]:
                    spk = bytes.fromhex(o["scriptPubKey"]["hex"])
                    if spk == bytes(s.fee.spk):
                        self.add_coin(transactions.Utxo(txid, o["n"], sats(o["value"]), spk))
                    elif spk in s.watch:
                        moved |= self.on_deposit(s.watch[spk], transactions.Utxo(txid, o["n"], sats(o["value"]), spk),
                                                 height)
            s.scanned = height
        if moved:
            self.refresh()
        return moved

    def on_deposit(self, pk, u, height):
        oid = f"{u.txid}:{u.vout}"
        if oid in self.s.ops:
            return False
        op = self.new_op(oid, "deposit", to=pk.hex(), amount=u.value, utxo=u, dep=self.s.deps[pk], seen_height=height)
        if u.value < covenants.MIN_DEP:
            op["status"], op["error"] = "ignored", (f"below the minimum deposit of {covenants.MIN_DEP} sats; the "
                                                    f"depositor's key can refund it after {DEP_R} blocks")
        else:
            self.s.queue.append(oid)
        return True

    def new_op(self, oid, typ, **fields):
        self.s.n += 1
        op = {"id": oid, "type": typ, "status": "queued", "n": self.s.n, "queued_at": time.time(), "batch": None,
              "txid": None, "height": None, "error": None} | fields
        self.s.ops[oid] = op
        return op

    # ------------------------------------------------------------------ batches
    def tip(self):
        """(tree, value, seq) the next batch starts from: the head, or the result of the batch being proven."""
        if self.proving:
            return self.proving["new_tree"], self.proving["tr"].new_value, self.s.bridge.head.seq + 1
        h = self.s.bridge.head
        return h.side, h.utxo.value, h.seq

    def batch_ops(self, extra=None):
        """The queued ops of the next batch: at most DMAX deposits (later ones wait), then everything else."""
        ops = [self.s.ops[i] for i in self.s.queue] + ([extra] if extra else [])
        return [o for o in ops if o["type"] == "deposit"][:covenants.DMAX], [o for o in ops if o["type"] != "deposit"]

    def run(self, deps, rest):
        """The batch in program order (deposits, transfers, withdrawals), executed by the program."""
        tree, value, seq = self.tip()
        b = ledger.Batch(beneficiary=self.s.l2_pk)
        b.deposits = [(o["utxo"].outpoint36, o["utxo"].value, o["dep"]) for o in deps]
        b.transfers = [(o["index"], bytes.fromhex(o["to"]), o["amount"], o["nonce"], bytes.fromhex(o["sig"]))
                       for o in rest if o["type"] == "transfer"]
        b.withdrawals = [(o["index"], o["amount"], bytes.fromhex(o["dest"]), o["nonce"], bytes.fromhex(o["sig"]))
                         for o in rest if o["type"] == "withdraw"]
        new_tree, tr = ledger.run_program(self.s.bridge.bid, tree, value, seq, b)
        return b, new_tree, tr

    def refresh(self):
        self.proj = self.run(*self.batch_ops())
        self.changed.notify_all()

    def check(self, body, signed):
        """Validate a transfer or withdrawal against the next batch; return the op (without sig) and its digest."""
        typ = body.get("type")
        if typ not in ("transfer", "withdraw"):
            raise ApiError("bad_request", "type must be \"transfer\" or \"withdraw\"")
        frm = hexb(body.get("from"), 32, "from")
        amount = positive(body.get("amount"))
        op = {"type": typ, "from": frm.hex(), "amount": amount}
        if typ == "transfer":
            to = hexb(body.get("to"), 32, "to")
            if to == frm:
                raise ApiError("bad_request", "from and to are the same account")
            op["to"] = to.hex()
        else:
            if amount < ledger.DUST:
                raise ApiError("below_dust", f"a withdrawal pays out at least {ledger.DUST} sats")
            op["address"] = body.get("address")
            op["dest"] = self.dest_spk(op["address"]).hex()
        deps, rest = self.batch_ops()
        tree = self.tip()[0].copy()
        for o in deps:
            ledger.credit(tree, o["dep"][32:64], o["utxo"].value)
        idx = tree.by_pk.get(frm)
        if idx is None or idx not in tree.leaves:
            raise ApiError("no_account", "no account for this key yet. Deposit first (POST /v1/deposit-address); an "
                           "account created by a queued transfer can send once that batch is broadcast", 404)
        if typ == "transfer" and any(o["type"] == "withdraw" and o["from"] == op["from"] for o in rest):
            raise ApiError("withdrawal_queued", "this account has a withdrawal in the next batch, and the program runs "
                           "transfers before withdrawals: retry once that batch is being proven", 409)
        proj = self.proj[1]
        _, bal, nonce = proj.leaves[idx]
        if bal < amount:
            raise ApiError("insufficient_balance", f"available balance is {bal} sats", 409)
        if signed and body.get("nonce") != nonce:
            raise ApiError("stale_nonce", f"the account's next nonce is {nonce}: prepare and sign again", 409)
        bid = self.s.bridge.bid
        digest = (ledger.transfer_msg(bid, idx, bytes.fromhex(op.get("to", "")), amount, nonce) if typ == "transfer"
                  else ledger.withdraw_msg(bid, idx, amount, bytes.fromhex(op["dest"]), nonce))
        return op | {"index": idx, "nonce": nonce}, digest

    def dest_spk(self, address):
        if not isinstance(address, str):
            raise ApiError("bad_request", "address is required for a withdrawal")
        r = self.node.cli("validateaddress", address, check=False)
        if not r.get("isvalid"):
            raise ApiError("bad_address", f"not a {self.node.hrp}1… address of this chain")
        spk = bytes.fromhex(r["scriptPubKey"])
        if (spk[0], len(spk)) not in DEST_KINDS:
            raise ApiError("bad_address", "withdrawals pay P2WPKH, P2WSH or P2TR addresses")
        return spk

    def prepare(self, body):
        with self.lock:
            op, digest = self.check(body, signed=False)
            return {"digest": digest.hex(), "sign_with": op["from"], "bridge_id": self.s.bridge.bid.hex(),
                    "index": op["index"],
                    "submit": {k: op[k] for k in ("type", "from", "to", "address", "amount", "nonce") if k in op},
                    "next": "sign digest with BIP 340 using the key of `from`, add it as `sig` to `submit`, "
                            "and POST that object to /v1/submit"}

    def submit(self, body):
        sig = hexb(body.get("sig"), 64, "sig")
        oid = hashlib.sha256(sig).hexdigest()[:16]
        with self.lock:
            if oid in self.s.ops:          # the same signed message again: idempotent
                return self.view_op(self.s.ops[oid])
            op, digest = self.check(body, signed=True)
            if not verify_schnorr(bytes.fromhex(op["from"]), sig, digest):
                raise ApiError("bad_signature", "sig is not a BIP 340 signature of the prepared digest by `from`")
            op = self.new_op(oid, op.pop("type"), sig=sig.hex(), **op)
            try:
                self.run(*self.batch_ops(extra=op))
            except ledger.BatchRejected as e:
                del self.s.ops[oid]
                raise ApiError("rejected_by_program", f"the program rejects the batch with it: {e}", 409) from None
            self.s.queue.append(oid)
            self.refresh()
            self.save()
            return self.view_op(op)

    def maybe_settle(self):
        if self.proving or not self.s.queue:
            return
        deps, rest = self.batch_ops()
        rest = rest[:self.max_ops]   # bounds the proof: a transfer costs ~306k guest cycles
        if not deps and not rest:
            return
        if time.time() - min(o["queued_at"] for o in deps + rest) < self.batch_wait:
            return
        self.top_up()
        try:
            b, new_tree, tr = self.run(deps, rest)
        except ledger.BatchRejected as e:   # the queue's prefix must run like the whole queue; it should
            self.prove_error = f"next batch rejected by the program: {e}"
            return
        ids = [o["id"] for o in deps + rest]
        h = self.s.bridge.head
        job = {"ids": ids, "deps": deps, "batch": b, "new_tree": new_tree, "tr": tr, "seq": h.seq + 1,
               "started": time.time(), "status": "proving", "items": None}
        for o in deps + rest:
            o["status"], o["batch"] = "proving", job["seq"]
        self.s.queue = [i for i in self.s.queue if i not in ids]
        self.proving, self.prove_error = job, None
        self.refresh()
        if self.verifier == "stand-in":
            job["status"] = "ready"
            self.try_finish()
            return
        job["record"] = (self.s.bridge.bid, h.side.copy(), h.utxo.value, h.seq, copy.deepcopy(b))
        threading.Thread(target=self.prove, args=(job,), daemon=True).start()

    def prove(self, job):
        """Background thread: prove the batch with bridge-host, then build S's proof items from the receipt."""
        z, bid = self.zk, self.s.bridge.bid
        d = self.data / "proofs" / f"{bid.hex()[:8]}-{job['seq']}"
        try:
            d.mkdir(parents=True, exist_ok=True)
            (d / "input.bin").write_bytes(ledger.encode(*job["record"]))
            env = os.environ | {"RAYON_NUM_THREADS": PROVE_THREADS}
            p = subprocess.run([str(HOST), "prove", str(d / "input.bin"), str(d), str(FRI_PARAMS)], env=env,
                               capture_output=True, text=True)
            (d / "prove.log").write_text(p.stdout + p.stderr)
            if p.returncode:
                raise RuntimeError(f"bridge-host prove exited with {p.returncode}")
            stats = next((json.loads(x) for x in p.stdout.splitlines() if x.startswith("{")), {})
            job["stats"] = {k: stats.get(k) for k in ("cycles_user", "cycles_total", "segments",
                                                      "segment_proving_seconds", "lift_join_seconds")}
            receipt = json.loads((d / "receipt.json").read_text())
            if receipt["journal"] != transactions.pi_of(bid, job["tr"].th()).hex():
                raise RuntimeError("the receipt's journal is not this batch's pi")
            gen, vscript, _ = z.vl.verifier(z.vl.BridgeStatement(receipt))
            if vscript != z.vscript:
                raise RuntimeError("the receipt's constants differ from the verifier in the settle leaves")
            job["items"] = z.vl.g.build_witness(gen, receipt, (d / "seal.bin").read_bytes())
            job["proved_in"] = round(time.time() - job["started"], 1)
        except Exception as e:  # noqa: BLE001
            with self.lock:
                self.abort(job, f"proof failed: {e}")
            return
        with self.lock:
            job["status"] = "ready"
            self.try_finish()

    def try_finish(self):
        """Broadcast a proven batch once the previous settlement has confirmed: two unconfirmed real settlements,
        chained through the head, exceed the mempool's cluster limit."""
        job = self.proving
        if not job or job["status"] not in ("ready", "waiting"):
            return
        prev = self.s.heads[-1]["txid"]
        if prev not in self.s.head_height:
            if job["status"] != "waiting":
                job["status"] = "waiting"
                for i in job["ids"]:
                    self.s.ops[i]["status"] = "waiting"
                self.changed.notify_all()
            return
        try:
            self.finish(job)
        except Exception as e:  # noqa: BLE001
            self.abort(job, f"settlement failed: {e}")

    def abort(self, job, msg):
        """Put the batch back in front of the queue."""
        if self.proving is not job:
            return
        self.proving, self.prove_error = None, msg
        print(msg, flush=True)
        for i in job["ids"]:
            self.s.ops[i] |= {"status": "queued", "batch": None, "error": msg}
        self.s.queue = job["ids"] + self.s.queue
        self.refresh()
        self.save()

    def finish(self, job):
        br, s = self.s.bridge, self.s
        coins = list(s.fee.coins)
        try:
            S, spent, adv = br.settle_tx(job["tr"], [o["utxo"] for o in job["deps"]], [], s.fee,
                                         height=self.node.height(), mode="op", side=job["new_tree"], proof=job["items"])
            self.broadcast(S)
        except Exception:
            s.fee.coins = coins
            raise
        self.add_coin(transactions.utxo_of(S, len(S.vout) - 1))
        br.advance(S, *adv)
        s.heads.append({"seq": br.head.seq, "txid": S.txid_hex, "tree": br.head.side})
        b, now = job["batch"], time.time()
        s.batches.append({"seq": br.head.seq, "txid": S.txid_hex, "weight": S.get_weight(), "ops": job["ids"],
                          "deposits": len(b.deposits), "transfers": len(b.transfers),
                          "withdrawals": len(b.withdrawals), "da_bytes": len(job["tr"].da),
                          "fee": sum(o.nValue for o in spent) - sum(o.nValue for o in S.vout),
                          "proved_in": job.get("proved_in"), "prove_started_at": job["started"],
                          "broadcast_at": now} | job.get("stats", {}))
        for i in job["ids"]:
            s.ops[i] |= {"status": "broadcast", "txid": S.txid_hex, "error": None, "broadcast_at": now}
        self.proving = None
        self.refresh()
        self.save()
        print(f"settlement #{br.head.seq} {S.txid_hex} ({S.get_weight()} WU, {len(job['ids'])} ops)", flush=True)

    def tick(self):
        with self.lock:
            try:
                moved = self.scan()
                self.try_finish()
                self.maybe_settle()
                if moved:
                    self.save()
            except Exception as e:  # noqa: BLE001
                print(f"tick: {type(e).__name__}: {e}", flush=True)

    # ------------------------------------------------------------------ views
    def register(self, body):
        pk = hexb(body.get("pk"), 32, "pk")
        with self.lock:
            dep = transactions.make_dep(self.s.bridge.bid, pk, pk, DEP_R)
            spk = bytes(self.s.bridge.inst.dep_spk(dep))
            if spk not in self.s.watch:
                self.s.watch[spk] = pk
                self.s.deps[pk] = dep
                self.save()
            return self.deposit_view(pk)

    def deposit_view(self, pk):
        dep = self.s.deps[pk]
        return {"address": self.node.addr(self.s.bridge.inst.dep_spk(dep)), "pk": pk.hex(), "record": dep.hex(),
                "min_amount": covenants.MIN_DEP, "refund_after_blocks": DEP_R,
                "note": "Pay any amount of at least min_amount to address from any wallet. The operator credits it to "
                        "pk in the first batch after the payment confirms. If no batch collects it, pk's key can "
                        f"spend it back after {DEP_R} blocks."}

    def confirmations(self, height):
        return 0 if height is None else self.s.scanned - height + 1

    def view_op(self, o):
        v = {k: o.get(k) for k in ("id", "type", "status", "from", "to", "address", "amount", "nonce", "batch",
                                   "txid", "height", "error", "queued_at", "broadcast_at", "confirmed_at")}
        v["confirmations"] = self.confirmations(o.get("height"))
        if o["type"] == "deposit":
            v["deposit_outpoint"] = o["id"]
        return {k: x for k, x in v.items() if x is not None}

    def account(self, pk):
        with self.lock:
            s = self.s

            def leaf(tree):
                i = tree.by_pk.get(pk)
                return tree.leaves[i] if i is not None and i in tree.leaves else None

            def bal(tree):
                lf = leaf(tree)
                return lf[1] if lf else 0
            mined = next((h for h in reversed(s.heads) if h["txid"] in s.head_height), s.heads[0])
            proj = self.proj[1]
            i = proj.by_pk.get(pk)
            mine = [o for o in s.ops.values() if pk.hex() in (o.get("from"), o.get("to"))]
            out = {"pk": pk.hex(), "index": i, "next_nonce": leaf(proj)[2] if leaf(proj) else None,
                   "balance": {"available": bal(proj), "settled": bal(s.bridge.head.side),
                               "confirmed": bal(mined["tree"])},
                   "balance_notes": {"available": "after every queued op: what you can spend now",
                                     "settled": "as of the newest settlement on L1, in a block or the mempool",
                                     "confirmed": "as of the newest settlement in a block"},
                   "ops": [self.view_op(o) for o in sorted(mine, key=lambda o: -o["n"])[:20]]}
            if self.proving:
                out["balance"]["proving"] = bal(self.proving["new_tree"])
            if pk in s.deps:
                out["deposit"] = self.deposit_view(pk)
            return out

    def wait_op(self, oid, until, timeout):
        with self.lock:
            if oid not in self.s.ops:
                raise ApiError("not_found", "no op with this id", 404)
            o = self.s.ops[oid]
            target = STATUS_ORDER.index(until) if until in STATUS_ORDER else None
            deadline = time.time() + timeout
            while target is not None and o["status"] in STATUS_ORDER and STATUS_ORDER.index(o["status"]) < target:
                left = deadline - time.time()
                if left <= 0:
                    break
                self.changed.wait(min(left, 5))
            v = self.view_op(o)
            if until:
                v["reached"] = o["status"] in STATUS_ORDER and target is not None and \
                    STATUS_ORDER.index(o["status"]) >= target
            return v

    def status(self):
        with self.lock:
            s, br = self.s, self.s.bridge
            head = s.heads[-1]
            return {
                "chain": self.chain, "height": s.scanned, "verifier": self.verifier,
                "bridge_id": br.bid.hex(), "genesis_txid": s.genesis_txid,
                "head": {"seq": br.head.seq, "txid": head["txid"], "value": br.head.utxo.value,
                         "root": br.head.side.root()[0].hex(),
                         "confirmations": self.confirmations(s.head_height.get(head["txid"]))},
                "queue": {"ops": len(s.queue), "next_batch_in_s": self.next_batch_in()},
                "proving": self.proving and {"seq": self.proving["seq"], "status": self.proving["status"],
                                             "ops": len(self.proving["ids"]),
                                             "elapsed_s": round(time.time() - self.proving["started"], 1)},
                "last_error": self.prove_error,
                "operator": {"account": s.l2_pk.hex(), "fee_wallet_sats": self.fee_balance(),
                             "fee_address": self.node.addr(s.fee.spk)},
                "batches": [self.view_batch(b) for b in s.batches[::-1][:10]],
            }

    def view_batch(self, b):
        v = {k: b.get(k) for k in ("seq", "txid", "weight", "fee", "deposits", "transfers", "withdrawals",
                                   "da_bytes", "proved_in", "segments", "cycles_user", "prove_started_at",
                                   "broadcast_at")}
        v |= {"ops": len(b["ops"]), "confirmations": self.confirmations(self.s.head_height.get(b["txid"]))}
        return {k: x for k, x in v.items() if x is not None}

    def batches(self):
        with self.lock:
            return {"batches": [self.view_batch(b) for b in self.s.batches]}

    def next_batch_in(self):
        if self.proving or not self.s.queue:
            return None
        return max(0, round(self.batch_wait - (time.time() - min(self.s.ops[i]["queued_at"] for i in self.s.queue))))

    def describe(self):
        with self.lock:
            bid = self.s.bridge.bid.hex()
        explorer = EXPLORER if self.chain == "gsrnet" else None
        return {
            "service": "gsr-rollup operator",
            "summary": "An account rollup on Bitcoin (gsr-net signet) that settles through gsr-bridge. Users keep their "
                       "own keys: the operator only batches messages users signed, proves each batch with RISC Zero, "
                       "and Bitcoin Script verifies the proof before the bridge's coins move.",
            "chain": self.chain, "explorer": explorer, "bridge_id": bid, "verifier": self.verifier,
            "conventions": {
                "amounts": "integers, in sats",
                "keys": "an account is a BIP 340 x-only public key (32 bytes, hex); keep its secret key yourself",
                "signatures": "BIP 340 Schnorr over the 32-byte digest from /v1/prepare, 64 bytes hex",
                "errors": "HTTP 4xx with {\"error\": {\"code\": ..., \"message\": ...}}",
            },
            "quickstart": [
                "1. Make a secret key (32 random bytes); pk is its x-only public key.",
                "2. POST /v1/deposit-address {\"pk\": pk} -> address. Pay at least min_amount sats to it on L1 "
                "(on gsr-net, POST /v1/faucet {\"address\": address} sends 1 coin, once per hour).",
                "3. Wait until GET /v1/accounts/{pk} shows the deposit's op as broadcast or confirmed; "
                "balance.available is what you can spend.",
                "4. POST /v1/prepare {\"type\": \"transfer\", \"from\": pk, \"to\": other_pk, \"amount\": n} -> digest "
                "and submit; sign digest, POST /v1/submit with submit plus \"sig\".",
                "5. GET /v1/ops/{id}?until=confirmed&timeout=600 waits until the batch with your op is in a block.",
                "6. Withdraw with {\"type\": \"withdraw\", \"from\": pk, \"address\": l1_address, \"amount\": n}; "
                "the payout is an output of the settlement transaction.",
            ],
            "endpoints": [
                {"method": "GET", "path": "/v1", "does": "this description"},
                {"method": "GET", "path": "/v1/status", "does": "height, bridge head, queue, proof in progress, recent "
                 "batches"},
                {"method": "GET", "path": "/v1/batches", "does": "every settlement: ops by type, weight, fee, "
                 "on-chain data bytes, proving time, guest cycles and segments"},
                {"method": "GET", "path": "/v1/accounts/{pk}", "does": "balances (available, settled, confirmed), "
                 "index, next_nonce, deposit address, recent ops"},
                {"method": "POST", "path": "/v1/deposit-address", "body": {"pk": "hex32"},
                 "does": "register pk and return its deposit address (a covenant output that credits pk)"},
                {"method": "POST", "path": "/v1/faucet", "body": {"address": "tb1…"},
                 "does": "gsr-net: the public faucet (1 coin, once per hour per address and IP); regtest: 0.01 coin"},
                {"method": "POST", "path": "/v1/prepare",
                 "body": {"type": "transfer | withdraw", "from": "hex32", "to": "hex32 (transfer)",
                          "address": "L1 address (withdraw)", "amount": "sats"},
                 "does": "check the op against the next batch; return the digest to sign and the object to submit"},
                {"method": "POST", "path": "/v1/submit", "body": "the prepared `submit` object plus \"sig\"",
                 "does": "queue the signed op for the next batch; returns the op. Resubmitting is idempotent"},
                {"method": "GET", "path": "/v1/ops/{id}?until=STATUS&timeout=SECONDS",
                 "does": "an op; with until, wait (at most timeout, default 60, max 600) until it reaches that status"},
            ],
            "op_statuses": {"queued": "waiting for the next batch", "proving": "in the batch being proven",
                            "waiting": "proven; waiting for the previous settlement to confirm",
                            "broadcast": "in a settlement in the mempool (txid)",
                            "confirmed": "in a settlement in a block (height, confirmations)",
                            "ignored": "a deposit below the minimum"},
            "error_codes": {"bad_request": "malformed body", "bad_address": "not a P2WPKH/P2WSH/P2TR address of this "
                            "chain", "below_dust": "withdrawal below 330 sats", "no_account": "no account for `from`",
                            "insufficient_balance": "amount above balance.available",
                            "stale_nonce": "prepare again", "bad_signature": "sig does not verify",
                            "withdrawal_queued": "retry after the account's withdrawal is in a batch",
                            "rejected_by_program": "the ledger program refuses the batch with this op, e.g. a "
                            "balance between 0 and 330 sats", "not_found": "unknown op or path"},
            "digests": {
                "transfer": "sha256(\"gsr-bridge/v1/transfer\" ‖ bridge_id ‖ index u32le ‖ to ‖ amount u64le ‖ nonce "
                            "u32le)",
                "withdraw": "sha256(\"gsr-bridge/v1/withdraw\" ‖ bridge_id ‖ index u32le ‖ amount u64le ‖ len(spk) u8 ‖ "
                            "spk ‖ nonce u32le)",
                "note": "index and nonce come from /v1/prepare; recompute the digest before signing",
            },
            "parameters": {"tree_depth": D, "max_accounts": 2 ** D, "dust": ledger.DUST,
                           "min_deposit": covenants.MIN_DEP, "deposit_refund_blocks": DEP_R, "T_op_blocks": T_OP,
                           "K_blocks": K, "batch_wait_s": self.batch_wait, "deposits_per_batch": covenants.DMAX,
                           "ops_per_batch": self.max_ops},
            "trust": "The operator cannot move an account's coins without its key's signature, and a batch only "
                     "settles with a valid proof. It can delay or refuse messages; exits that bypass it (forced "
                     "requests, settle_forced) are part of the bridge but not of this API yet.",
        }


def faucet(address):
    req = urllib.request.Request(FAUCET, json.dumps({"address": address}).encode(),
                                 {"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        try:
            return json.load(e)
        except ValueError:
            return {"error": f"HTTP {e.code}"}


# ---------------------------------------------------------------------- HTTP
OP = None


class Handler(BaseHTTPRequestHandler):
    def reply(self, code, body):
        data = json.dumps(body, indent=1).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(data)

    def handle_api(self, fn):
        try:
            self.reply(200, fn())
        except ApiError as e:
            self.reply(e.status, {"error": {"code": e.code, "message": str(e)}})
        except Exception as e:  # noqa: BLE001
            self.reply(500, {"error": {"code": "internal", "message": f"{type(e).__name__}: {e}"}})

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()

    def do_GET(self):
        u = urlparse(self.path)
        q = {k: v[-1] for k, v in parse_qs(u.query).items()}
        p = u.path.rstrip("/") or "/"
        if p in ("/", "/v1"):
            return self.handle_api(OP.describe)
        if p == "/v1/status":
            return self.handle_api(OP.status)
        if p == "/v1/batches":
            return self.handle_api(OP.batches)
        if p.startswith("/v1/accounts/"):
            return self.handle_api(lambda: OP.account(hexb(p.rsplit("/", 1)[1], 32, "pk")))
        if p.startswith("/v1/ops/"):
            def get():
                try:
                    timeout = min(600.0, max(0.0, float(q.get("timeout", 60))))
                except ValueError:
                    raise ApiError("bad_request", "timeout must be a number of seconds") from None
                return OP.wait_op(p.rsplit("/", 1)[1], q.get("until"), timeout)
            return self.handle_api(get)
        self.reply(404, {"error": {"code": "not_found", "message": "unknown path; GET /v1 lists the API"}})

    def do_POST(self):
        p = urlparse(self.path).path.rstrip("/")
        routes = {"/v1/prepare": OP.prepare, "/v1/submit": OP.submit, "/v1/deposit-address": OP.register,
                  "/v1/faucet": self.faucet}
        if p not in routes:
            return self.reply(404, {"error": {"code": "not_found", "message": "unknown path; GET /v1 lists the API"}})

        def call():
            try:
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
            except ValueError:
                raise ApiError("bad_request", "body must be JSON") from None
            if not isinstance(body, dict):
                raise ApiError("bad_request", "body must be a JSON object")
            return routes[p](body)
        self.handle_api(call)

    def faucet(self, body):
        address = body.get("address")
        if not isinstance(address, str):
            raise ApiError("bad_request", "address is required")
        if OP.chain == "regtest":
            with OP.lock:
                txid = OP.node.cli("sendtoaddress", address, "0.01", wallet=OP.node.wallet)
            return {"txid": txid, "amount": "0.01"}
        r = faucet(address)
        if "txid" not in r:
            raise ApiError("faucet", str(r.get("error", r)), 429)
        return r

    def log_message(self, fmt, *args):
        if "/v1/ops/" not in self.path and "/v1/status" not in self.path:
            super().log_message(fmt, *args)


def main():
    global OP
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--chain", choices=("gsrnet", "regtest"), default="gsrnet")
    ap.add_argument("--verifier", choices=("risc0", "stand-in"), default="risc0",
                    help="stand-in (an oracle signature) only on regtest")
    ap.add_argument("--port", type=int, default=8750)
    ap.add_argument("--batch-wait", type=float, default=20, help="seconds a batch collects ops before proving")
    ap.add_argument("--max-ops", type=int, default=32, help="transfers and withdrawals per batch (deposits: up to 32 more)")
    ap.add_argument("--block-secs", type=float, default=10, help="regtest: mine a block this often")
    a = ap.parse_args()
    if a.verifier == "stand-in" and a.chain != "regtest":
        ap.error("the stand-in verifier trusts an oracle key; use it on regtest only")
    OP = Operator(a.chain, HERE / "data" / a.chain, a.verifier, a.batch_wait, a.max_ops)
    with OP.lock:
        OP.start()
    stop = threading.Event()

    def loop():
        last_block = time.time()
        while not stop.is_set():
            if a.chain == "regtest" and time.time() - last_block >= a.block_secs:
                with OP.lock:
                    OP.node.mine(1)
                last_block = time.time()
            OP.tick()
            stop.wait(1)
    threading.Thread(target=loop, daemon=True).start()
    srv = ThreadingHTTPServer(("127.0.0.1", a.port), Handler)

    def shutdown(*_):
        stop.set()
        threading.Thread(target=srv.shutdown, daemon=True).start()
    signal.signal(signal.SIGTERM, shutdown)
    signal.signal(signal.SIGINT, shutdown)
    print(f"operator API on http://127.0.0.1:{a.port}/v1", flush=True)
    try:
        srv.serve_forever()
    finally:
        with OP.lock:
            OP.save()
        if a.chain == "regtest":
            OP.node.stop()


if __name__ == "__main__":
    main()
