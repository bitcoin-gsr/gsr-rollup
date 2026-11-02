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

REQ_LEN = 211              # bid ‖ refund_h ‖ pk ‖ amount u64 ‖ nonce u32 ‖ dest_len u8 ‖ dest(34) ‖ l2sig(64) ‖ idx u32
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


def account_of(tree, pk):
    """pk's account index in tree, or 0xffffffff (none: the program rejects a request naming it)."""
    i = tree.by_pk.get(pk)
    return i if i is not None and i in tree.leaves else 0xffffffff


def make_request(bid, sk, pk, amount, nonce, dest, idx, refund_spk=None):
    """idx is the account the request debits; it follows the signature (the request UTXO commits to it).
    refund_spk: where the bond goes back if nobody settles the request (default: dest, where the withdrawal pays)."""
    body = bid + sha(refund_spk or dest) + pk + u64(amount) + u32(nonce) + bytes([len(dest)]) + dest.ljust(34, b"\x00")
    sig = sign_schnorr(sk, sha(b"gsr-bridge/v1/request" + body), aux=bytes(32))
    req = body + sig + u32(idx)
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


def plan(tree, batch):
    """The operator's side of the witness (Q12): the index credited for every deposit, every transfer and the bonds
    (the account of that key, else the lowest free slot, as `credit` does), and the indices the batch touches."""
    by_pk, taken = {}, set(tree.leaves)

    def target(pk):
        if pk in tree.by_pk and tree.by_pk[pk] in tree.leaves:
            return tree.by_pk[pk]
        if pk not in by_pk:
            by_pk[pk] = next(i for i in range(2 ** tree.D + 1) if i not in taken)
            taken.add(by_pk[pk])
        return by_pk[pk]
    dep_to = [target(d[32:64]) for _, _, d in batch.deposits]
    tr_to = [target(to) for _, to, _, _, _ in batch.transfers]
    benef_to = target(batch.beneficiary) if sum(b for _, b, _ in batch.requests) else 0
    touched = set(dep_to + tr_to) | {x[0] for x in batch.transfers + batch.withdrawals}
    touched |= {int.from_bytes(r[REQ_LEN - 4:], "little") for _, _, r in batch.requests if len(r) == REQ_LEN}
    if sum(b for _, b, _ in batch.requests):
        touched.add(benef_to)
    return dep_to, tr_to, benef_to, sorted(i for i in touched if i < 2 ** tree.D)


def witness(tree, touched):
    """The siblings off the touched paths that are not empty, ascending (lvl, pos); the root if nothing is touched."""
    if not touched:
        return [(tree.D, 0, tree.root())] if tree.root() != tree.E[tree.D] else []
    on = [{i >> lvl for i in touched} for lvl in range(tree.D + 1)]
    return [(lvl, p ^ 1, tree.get(lvl, p ^ 1)) for lvl in range(tree.D) for p in sorted(on[lvl])
            if p ^ 1 not in on[lvl] and tree.get(lvl, p ^ 1) != tree.E[lvl]]


def encode(bid, tree, old_value, seq, batch):
    """Program input (`bridge_core::parse`) -> bytes: the batch and the witness of the part of the tree it touches."""
    dep_to, tr_to, benef_to, touched = plan(tree, batch)
    sibs = sorted(witness(tree, touched), key=lambda x: (x[0], x[1]))
    empty = (bytes(32), 0, 0)
    out = bid + bytes([tree.D]) + u64(old_value) + u32(seq)
    out += u32(len(touched)) + b"".join(u32(i) + pk + u64(bal) + u32(n) for i in touched
                                        for pk, bal, n in [tree.leaves.get(i, empty)])
    out += u32(len(sibs)) + b"".join(bytes([lvl]) + u32(p) + h + u64(s) for lvl, p, (h, s) in sibs)
    out += u32(len(batch.deposits)) + b"".join(op + u64(a) + lp(d) + u32(t) for (op, a, d), t in zip(batch.deposits, dep_to))
    out += u32(len(batch.transfers)) + b"".join(u32(f) + to + u64(a) + u32(n) + s + u32(t)
                                                for (f, to, a, n, s), t in zip(batch.transfers, tr_to))
    out += u32(len(batch.withdrawals)) + b"".join(u32(f) + u64(a) + lp(d) + u32(n) + s
                                                  for f, a, d, n, s in batch.withdrawals)
    out += u32(len(batch.requests)) + b"".join(op + u64(b) + lp(r) for op, b, r in batch.requests)
    return out + batch.beneficiary + u32(benef_to)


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
    assert tr.T_rest() == T and tr.th().hex() == out["th"] and t.root()[0] == tr.new_root and tree.root()[0] == tr.old_root
    assert tr.wd_hash == (sha(payouts) if payouts else bytes(32))
    if len(tr.payouts) > covenants.PMAX:     # the settle leaves refuse it (gsr-bridge D-35): split the batch
        raise BatchRejected(f"{len(tr.payouts)} payouts, more than PMAX = {covenants.PMAX}")
    return t, tr


def varint(n):
    """Unsigned LEB128, as the program writes it."""
    out = bytearray()
    while n >= 0x80:
        out.append(n & 0x7F | 0x80)
        n >>= 7
    return bytes(out + bytes([n]))


def read_varint(b, o):
    n = s = 0
    while b[o] & 0x80:
        n, s, o = n | (b[o] & 0x7F) << s, s + 7, o + 1
    return n | b[o] << s, o + 1


def leaves_blob(tree, idxs=None):
    """The DA blob that creates leaves idxs (default all) of tree in an empty tree: the genesis data."""
    idxs = sorted(tree.leaves) if idxs is None else idxs
    out, prev = varint(len(idxs)), 0
    for i in idxs:
        pk, bal, nonce = tree.leaves[i]
        out += varint(i - prev) + varint(nonce << 1 | 1) + pk + varint(bal)
        prev = i
    return out


def apply_leaves(t, da):
    """Apply a DA blob to t: per changed leaf, ascending, varint(index delta) ‖ varint(nonce delta << 1 | new) ‖
    key if new ‖ varint(balance). A leaf that is not new keeps its key."""
    n, o = read_varint(da, 0)
    idx = 0
    for _ in range(n):
        d, o = read_varint(da, o)
        f, o = read_varint(da, o)
        idx += d
        if f & 1:
            pk, nonce, o = da[o:o + 32], 0, o + 32
        else:
            pk, _, nonce = t.leaves[idx]
        bal, o = read_varint(da, o)
        t.set(idx, pk, bal, nonce + (f >> 1))
    assert o == len(da), "DA blob"


def replay_da(D, das):
    """Rebuild the account tree from DA blobs alone (users' recovery path, SPEC §8)."""
    t = AccountTree(D)
    for da in das:
        apply_leaves(t, da)
    return t
