"""The account rollup, a side system on gsr-bridge (docs/INTERFACE.md), Python side: account sum-tree, L2
messages, the request record, DA replay.

The state-transition program itself is Rust (`rollup/zkproof/core`, the code the guest proves);
`run_program` runs it natively and returns the bridge's Transition. Importing this module builds the bridge's
leaves for the rollup's request length, with the stand-in verifier (`transactions.prove`).
"""
import json
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

import paths  # noqa: F401  (puts the bridge on sys.path)
import covenants
from covenants import u32, u64
from gsrlib import sha, sign_schnorr

REQ_LEN = 207              # bid ‖ refund_h ‖ pk ‖ amount u64 ‖ nonce u32 ‖ dest_len u8 ‖ dest(34) ‖ l2sig(64)
covenants.use_side_system(REQ_LEN)
from transactions import DUST, Transition, parse_payouts  # noqa: E402

ZK = Path(__file__).resolve().parent / "zkproof"
NATIVE = ZK / "target/release/examples/ledger"


# ---------------------------------------------------------------------------
# Account tree
def leaf_hash(pk, bal, nonce):
    return sha(b"\x00" + pk + u64(bal) + u32(nonce))


EMPTY_LEAF = leaf_hash(bytes(32), 0, 0)


def node_hash(L, R, sL, sR):
    return sha(b"\x01" + L + R + u64(sL) + u64(sR))


class AccountTree:
    """Sparse Merkle sum tree of depth D (SPEC §7.1)."""

    def __init__(self, D):
        self.D = D
        self.E = [(EMPTY_LEAF, 0)]
        for _ in range(D):
            h, s = self.E[-1]
            self.E.append((node_hash(h, h, 0, 0), 0))
        self.nodes = [dict() for _ in range(D + 1)]
        self.leaves = {}          # idx -> (pk, bal, nonce)
        self.by_pk = {}

    def get(self, lvl, i):
        return self.nodes[lvl].get(i, self.E[lvl])

    def set(self, idx, pk, bal, nonce):
        self.leaves[idx] = (pk, bal, nonce)
        self.by_pk.setdefault(pk, idx)
        h, s = leaf_hash(pk, bal, nonce), bal
        self.nodes[0][idx] = (h, s)
        i = idx
        for lvl in range(self.D):
            sib = self.get(lvl, i ^ 1)
            L, R = ((h, s), sib) if i % 2 == 0 else (sib, (h, s))
            h, s = node_hash(L[0], R[0], L[1], R[1]), L[1] + R[1]
            i //= 2
            self.nodes[lvl + 1][i] = (h, s)

    def root(self):
        return self.get(self.D, 0)

    def path(self, idx):
        out, i = [], idx
        for lvl in range(self.D):
            out.append(self.get(lvl, i ^ 1))
            i //= 2
        return out

    def free_index(self):
        i = 0
        while i in self.leaves:
            i += 1
        assert i < 2 ** self.D
        return i

    def total(self):
        return sum(v[1] for v in self.leaves.values())

    def copy(self):
        t = AccountTree.__new__(AccountTree)
        t.D, t.E = self.D, self.E
        t.nodes = [dict(n) for n in self.nodes]
        t.leaves = dict(self.leaves)
        t.by_pk = dict(self.by_pk)
        return t


# ---------------------------------------------------------------------------
# L2 messages
def transfer_msg(bid, frm, to_pk, amount, nonce):
    return sha(b"gsr-bridge/v1/transfer" + bid + u32(frm) + to_pk + u64(amount) + u32(nonce))


def withdraw_msg(bid, frm, amount, dest, nonce):
    return sha(b"gsr-bridge/v1/withdraw" + bid + u32(frm) + u64(amount) + bytes([len(dest)]) + dest + u32(nonce))


def make_request(bid, sk, pk, amount, nonce, dest, refund_spk=None):
    """refund_spk: where the bond goes back if nobody settles the request (default: dest, where the withdrawal pays)."""
    body = bid + sha(refund_spk or dest) + pk + u64(amount) + u32(nonce) + bytes([len(dest)]) + dest.ljust(34, b"\x00")
    sig = sign_schnorr(sk, sha(b"gsr-bridge/v1/request" + body), aux=bytes(32))
    req = body + sig
    assert len(req) == REQ_LEN, len(req)
    return req


# ---------------------------------------------------------------------------
# Program
class BatchRejected(Exception):
    pass


@dataclass
class Batch:
    deposits: list = field(default_factory=list)   # (outpoint36, amount, dep)
    requests: list = field(default_factory=list)   # (outpoint36, amount, req)
    transfers: list = field(default_factory=list)  # (frm, to_pk, amount, nonce, sig)
    withdrawals: list = field(default_factory=list)  # (frm, amount, dest, nonce, sig)
    beneficiary: bytes = bytes(32)


@dataclass
class LedgerTransition(Transition):
    request_results: list = field(default_factory=list)   # "honoured" / "rejected", in request order


def credit(tree, pk, amount):
    """The program's credit rule, for building genesis trees and previewing batches before signing."""
    if pk in tree.by_pk and tree.by_pk[pk] in tree.leaves:
        i = tree.by_pk[pk]
        p, b, n = tree.leaves[i]
        tree.set(i, p, b + amount, n)
    else:
        tree.set(tree.free_index(), pk, amount, 0)


def sweep(bal, amount):
    """A debit that would leave 0 < rest < DUST takes the whole balance instead (dust floor, review 2b M-1).
    Not a rejection: anyone can credit a requester a few sats, and that must not turn a forced
    full-balance request into "rejected" (round-2b fix review)."""
    return bal if 0 < bal - amount < DUST else amount


def lp(b):
    return u32(len(b)) + b


def encode(bid, tree, old_value, seq, batch):
    """Program input (`bridge_core::parse`) -> bytes."""
    leaves = sorted(tree.leaves.items())
    out = bid + bytes([tree.D]) + u64(old_value) + u32(seq)
    out += u32(len(leaves)) + b"".join(u32(i) + pk + u64(bal) + u32(n) for i, (pk, bal, n) in leaves)
    out += u32(len(batch.deposits)) + b"".join(op + u64(a) + lp(d) for op, a, d in batch.deposits)
    out += u32(len(batch.transfers)) + b"".join(u32(f) + to + u64(a) + u32(n) + s for f, to, a, n, s in batch.transfers)
    out += u32(len(batch.withdrawals)) + b"".join(u32(f) + u64(a) + lp(d) + u32(n) + s
                                                  for f, a, d, n, s in batch.withdrawals)
    out += u32(len(batch.requests)) + b"".join(op + u64(b) + lp(r) for op, b, r in batch.requests)
    return out + batch.beneficiary


_built = False


def native(raw):
    """Run the program natively (`core/examples/ledger.rs`) on an encoded input; returns its JSON result."""
    global _built
    if not _built:           # once per process; a no-op when the binary is current
        subprocess.run(["cargo", "build", "--release", "-q", "-p", "bridge-core", "--example", "ledger"], cwd=ZK, check=True)
        _built = True
    return json.loads(subprocess.run([str(NATIVE), "-"], input=raw, capture_output=True, check=True).stdout)


def run_program(bid, tree, old_value, seq, batch):
    """Execute a batch with the program; return (new_tree, Transition). Raises BatchRejected for an invalid batch."""
    out = native(encode(bid, tree, old_value, seq, batch))
    if not out["ok"]:
        raise BatchRejected(out["error"])
    T, da = bytes.fromhex(out["t_rest"]), bytes.fromhex(out["da"])
    t = tree.copy()
    apply_leaves(t, da)
    payouts = bytes.fromhex(out["payouts"])
    num = lambda a, b: int.from_bytes(T[a:b], "little")  # noqa: E731
    tr = LedgerTransition(T[0:32], T[32:64], num(64, 72), num(72, 80), num(80, 84), T[84:116], T[116:148], T[148:180],
                    num(180, 188), da, T[220:252], parse_payouts(payouts), b"".join(d for _, _, d in batch.deposits),
                    b"".join(q for _, _, q in batch.requests), ["honoured" if h else "rejected" for h in out["honoured"]])
    assert tr.T_rest() == T and tr.th().hex() == out["th"] and t.root()[0] == tr.new_root
    assert tr.wd_hash == (sha(payouts) if payouts else bytes(32))
    if len(tr.payouts) > covenants.PMAX:     # the settle leaves refuse it (gsr-bridge D-35): split the batch
        raise BatchRejected(f"{len(tr.payouts)} payouts, more than PMAX = {covenants.PMAX}")
    return t, tr


def leaves_blob(tree, idxs=None):
    idxs = sorted(tree.leaves) if idxs is None else idxs
    return u32(len(idxs)) + b"".join(u32(i) + tree.leaves[i][0] + u64(tree.leaves[i][1]) + u32(tree.leaves[i][2]) for i in idxs)


def apply_leaves(t, da):
    """Apply the changed leaves of a DA blob to t."""
    n = int.from_bytes(da[0:4], "little")
    assert len(da) == 4 + 48 * n, "DA blob"
    for k in range(n):
        r = da[4 + 48 * k:52 + 48 * k]
        t.set(int.from_bytes(r[0:4], "little"), r[4:36], int.from_bytes(r[36:44], "little"), int.from_bytes(r[44:48], "little"))


def replay_da(D, das):
    """Rebuild the account tree from DA blobs alone (users' recovery path, SPEC §8)."""
    t = AccountTree(D)
    for da in das:
        apply_leaves(t, da)
    return t
