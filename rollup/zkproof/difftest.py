#!/usr/bin/env python3
"""Differential test: the program run natively (`ledger.run_program`, `core/examples/ledger.rs`) against the
RISC Zero guest (executor only, no proof). Same Rust source; the guest runs it on the zkVM with RISC Zero's
sha2/k256/crypto-bigint forks.

Cases:
  * every run_program call that test_rollup.py makes (recorded; its consensus runs are skipped);
  * synthetic batches that reach every branch: deposits, transfers (new account, self, chained nonces),
    withdrawals (sweep, all three payout types, 17 and 70 payouts), requests (honoured, wrong nonce, other
    bridge, unknown key) and bond credit;
  * invalid batches, which both must reject;
  * inputs that only a dishonest prover can give the guest (bad witness order or range, credits to another key or
    outside the witness), which both must reject;
  * wrong lift_x hints (the host's y coordinates for the batch signature check), which the guest must reject
    although the batch is valid, and a surplus hint, which it may ignore;
  * witnesses both accept but that change old_root (a sibling left out with old_value lowered by its sum, a
    touched balance raised), which the settle leaf then refuses because old_root must equal the head's root. (A
    sibling left out alone already fails the program: the root's sum no longer equals old_value.)

For each case it compares
  * the native pi with the guest's journal (`bridge-host exec`), byte for byte;
  * acceptance: the native run rejects  <=>  the guest panics.
Writes measurements/zkproof_difftest.json.

  python3 rollup/zkproof/difftest.py          (after `RISC0_SKIP_METAL=1 cargo build --release` in rollup/zkproof)
"""
import contextlib
import copy
import json
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROLLUP = HERE.parent
sys.path[:0] = [str(ROLLUP), str(ROLLUP / "tests")]
import paths  # noqa: E402
import covenants  # noqa: E402
import ledger  # noqa: E402
import transactions  # noqa: E402
from gsrlib import sha  # noqa: E402
from test_framework.key import sign_schnorr  # noqa: E402

HOST = HERE / "target/release/bridge-host"
CASES = HERE / "build/cases"
OUT = paths.MEASUREMENTS / "zkproof_difftest.json"
u32, u64 = covenants.u32, covenants.u64
RUN_PROGRAM = ledger.run_program
encode = ledger.encode


# ---------------------------------------------------------------------------------------------
# recorded cases: every run_program call of test_rollup.py
class _Stop(Exception):
    pass


def recorded():
    import test_rollup as to
    rec = []

    def wrapped(bid, tree, old_value, seq, batch):
        rec.append((bid, tree.copy(), old_value, seq, copy.deepcopy(batch)))
        return RUN_PROGRAM(bid, tree, old_value, seq, batch)

    def stop(_):
        raise _Stop()

    ledger.run_program, to.measure_txs = wrapped, stop
    try:
        to.main()
    except _Stop:
        pass
    finally:
        ledger.run_program = RUN_PROGRAM
    return [(f"test_rollup run_program #{k + 1}", r) for k, r in enumerate(rec)]


# ---------------------------------------------------------------------------------------------
# synthetic cases
REFUND = b"\x51\x20" + covenants.key("difftest refund")[1]     # a deposit's refund scriptPubKey
BENEF = covenants.key("L2 operator-beneficiary")[1]


def k(label):
    return covenants.key("difftest " + label)


def dest(kind, tag):
    h = sha(tag.encode())
    return {"wpkh": b"\x00\x14" + h[:20], "wsh": b"\x00\x20" + h, "tr": b"\x51\x20" + h,
            "pkh": b"\x76\xa9\x14" + h[:20] + b"\x88\xac"}[kind]


class Scenario:
    """Builds a batch phase by phase (deposits, transfers, withdrawals, requests: run_program's order),
    applying each operation to a scratch tree so indices, balances and nonces are known when signing."""

    def __init__(self, tag, D=8, leaves=(), seq=0):
        self.bid = sha(b"difftest bridge " + tag.encode())
        self.tree = ledger.AccountTree(D)
        for i, (pk, bal, n) in enumerate(leaves):
            self.tree.set(i, pk, bal, n)
        self.old_value, self.seq = self.tree.total(), seq
        self.t = self.tree.copy()
        self.b = ledger.Batch(beneficiary=BENEF)

    def deposit(self, pk, amount, tag, bid=None):
        dep = transactions.make_dep(bid or self.bid, pk, REFUND, 5)
        self.b.deposits.append((sha(tag.encode()) + u32(1), amount, dep))
        if bid is None:
            ledger.credit(self.t, pk, amount)

    def transfer(self, kp, to_pk, amount, nonce=None, bad_sig=False):
        sk, pk = kp
        i = self.t.by_pk[pk]
        _, bal, n = self.t.leaves[i]
        n = n if nonce is None else nonce
        sig = sign_schnorr(sk, ledger.transfer_msg(self.bid, i, to_pk, amount, n), aux=bytes(32))
        if bad_sig:
            sig = sig[:63] + bytes([sig[63] ^ 1])
        self.b.transfers.append((i, to_pk, amount, n, sig))
        if bal >= amount:
            self.t.set(i, pk, bal - amount, n + 1)
            ledger.credit(self.t, to_pk, amount)

    def withdraw(self, kp, amount, d):
        sk, pk = kp
        i = self.t.by_pk[pk]
        _, bal, n = self.t.leaves[i]
        self.b.withdrawals.append((i, amount, d, n, sign_schnorr(sk, ledger.withdraw_msg(self.bid, i, amount, d, n), aux=bytes(32))))
        if bal >= amount:
            self.t.set(i, pk, bal - ledger.sweep(bal, amount), n + 1)

    def balance(self, kp):
        return self.t.leaves[self.t.by_pk[kp[1]]][1]

    def request(self, kp, amount, d, tag, nonce=None, bid=None, bond=5_000):
        sk, pk = kp
        i = self.t.by_pk.get(pk)
        n = nonce if nonce is not None else (self.t.leaves[i][2] if i is not None else 0)
        idx = i if i is not None else 0xffffffff
        self.b.requests.append((sha(tag.encode()) + u32(0), bond, ledger.make_request(bid or self.bid, sk, pk, amount, n, d, idx)))

    def bridge(self):
        return (self.bid, self.tree, self.old_value, self.seq, self.b)


def s_mixed():
    users = [k(f"user{j}") for j in range(12)]
    s = Scenario("mixed", leaves=[(k("creator")[1], 10_000, 0)], seq=3)
    for j, u in enumerate(users):
        s.deposit(u[1], 100_000 + 1_000 * j, f"dep{j}")
    s.transfer(users[0], users[1][1], 20_000)
    s.transfer(users[1], k("fresh")[1], 15_000)          # creates an account
    s.transfer(users[2], users[2][1], 5_000)             # to self
    s.transfer(users[0], users[3][1], 1_000)             # chained nonce
    s.transfer(users[3], users[0][1], 0)                 # zero amount
    kinds = ("wpkh", "wsh", "tr")
    for j in range(16):
        s.withdraw(users[4 + j % 8], 2_000 + j, dest(kinds[j % 3], f"w{j}"))
    s.withdraw(users[5], s.balance(users[5]) - 100, dest("tr", "sweep"))   # leaves 100 -> pays the whole balance
    s.request(users[6], 5_000, dest("wpkh", "r0"), "req0")                  # honoured
    s.request(users[7], 5_000, dest("wsh", "r1"), "req1", nonce=99)         # wrong nonce -> rejected
    s.request(users[8], 5_000, dest("tr", "r2"), "req2", bid=sha(b"other"))  # other bridge -> rejected
    s.request(k("stranger"), 5_000, dest("tr", "r3"), "req3")               # unknown key -> rejected
    s.request(users[9], 200, dest("tr", "r4"), "req4")                      # below dust -> rejected
    return s


def s_wide():
    """70 payouts in one settlement."""
    users = [k(f"wide{j}") for j in range(20)]
    s = Scenario("wide", leaves=[(u[1], 1_000_000, 0) for u in users], seq=7)
    for j in range(70):
        s.withdraw(users[j % 20], 3_000 + j, dest(("wpkh", "wsh", "tr")[j % 3], f"wide{j}"))
    return s


def s_small(tag, amount=50_000):
    a, b = k(tag + "a"), k(tag + "b")
    s = Scenario(tag, leaves=[(a[1], 200_000, 0)])
    s.deposit(b[1], amount, tag + "dep")
    s.transfer(a, b[1], 30_000)
    s.withdraw(b, 40_000, dest("wpkh", tag))
    return s


def s_one_sender():
    """One key signs 10 transfers and a withdrawal: the batch check keeps one term for that key."""
    a = k("one sender")
    s = Scenario("one sender", leaves=[(a[1], 1_000_000, 0)])
    for j in range(10):
        s.transfer(a, k(f"one sender to {j}")[1], 10_000 + j)
    s.withdraw(a, 20_000, dest("tr", "one sender w"))
    return s


SECP_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SECP_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F


def resign(s, j, sig):
    """Replace transfer j's signature."""
    s.b.transfers[j] = s.b.transfers[j][:4] + (sig,)


def twelve(s, a, b):
    for _ in range(6):
        s.transfer(a, b[1], 1_000)
        s.transfer(b, a[1], 1_000)


def invalid(fn):
    """A valid deposit + transfer + withdrawal, then one offending operation (added in its phase)."""
    a, b, c = k("inv a"), k("inv b"), k("inv c")
    s = Scenario("invalid", leaves=[(a[1], 100_000, 0), (b[1], 100_000, 0)])
    s.deposit(c[1], 50_000, "inv dep")
    fn(s, a, b, c)
    return s.bridge()


def synthetic():
    out = [("synthetic mixed: 12 deposits, 5 transfers, 17 withdrawals, 5 requests", s_mixed().bridge()),
           ("synthetic wide: 70 withdrawals", s_wide().bridge()),
           ("control for the INVALID cases (valid)", invalid(lambda s, a, b, c: s.transfer(a, b[1], 1_000))),
           ("one sender: 10 transfers and a withdrawal", s_one_sender().bridge()),
           ("control for the batch cases: 12 transfers (valid)", invalid(lambda s, a, b, c: twelve(s, a, b)))]
    for label, fn in (
            ("bad transfer signature", lambda s, a, b, c: s.transfer(a, b[1], 1_000, bad_sig=True)),
            ("wrong transfer nonce", lambda s, a, b, c: s.transfer(a, b[1], 1_000, nonce=7)),
            ("transfer overdraft", lambda s, a, b, c: s.transfer(a, b[1], 100_001)),
            ("transfer from an unknown index",
             lambda s, a, b, c: (s.transfer(a, b[1], 1_000), s.b.transfers.append((200,) + s.b.transfers[0][1:]))),
            ("withdrawal to P2PKH (non-standard)", lambda s, a, b, c: s.withdraw(b, 5_000, dest("pkh", "pkh"))),
            ("withdrawal below dust", lambda s, a, b, c: s.withdraw(b, 300, dest("tr", "dust"))),
            ("deposit for another bridge", lambda s, a, b, c: s.deposit(a[1], 50_000, "foreign", bid=sha(b"other"))),
            ("transfer creating a 1-sat account", lambda s, a, b, c: s.transfer(a, k("dusty")[1], 1)),
            ("transfer leaving the sender 1 sat", lambda s, a, b, c: s.transfer(a, b[1], 99_999)),
            ("old value mismatch", lambda s, a, b, c: setattr(s, "old_value", s.old_value + 1)),
            ("batch: the 7th of 12 transfer signatures bad",
             lambda s, a, b, c: (twelve(s, a, b), resign(s, 6, s.b.transfers[6][4][:63] + bytes([s.b.transfers[6][4][63] ^ 1])))),
            ("batch: two transfers' signatures swapped",
             lambda s, a, b, c: (twelve(s, a, b), (lambda x, y: (resign(s, 0, y), resign(s, 1, x)))(s.b.transfers[0][4], s.b.transfers[1][4]))),
            ("batch: transfer signature with s = n",
             lambda s, a, b, c: (twelve(s, a, b), resign(s, 3, s.b.transfers[3][4][:32] + SECP_N.to_bytes(32, "big")))),
            ("batch: transfer signature with r = 0",
             lambda s, a, b, c: (twelve(s, a, b), resign(s, 3, bytes(32) + s.b.transfers[3][4][32:]))),
            ("batch: transfer signature with r = p",
             lambda s, a, b, c: (twelve(s, a, b), resign(s, 3, SECP_P.to_bytes(32, "big") + s.b.transfers[3][4][32:]))),
            ("batch: bad withdrawal signature after 12 good transfers",
             lambda s, a, b, c: (twelve(s, a, b), s.withdraw(b, 5_000, dest("tr", "bw")),
                                 s.b.withdrawals.__setitem__(0, s.b.withdrawals[0][:4] + (bytes(64),))))):
        out.append(("INVALID " + label, invalid(fn)))
    return out


def split_input(raw):
    """(header, touched-leaf records, sibling records, rest) of a program input (`bridge_core::parse`)."""
    n = int.from_bytes(raw[45:49], "little")
    o = 49 + 48 * n
    m = int.from_bytes(raw[o:o + 4], "little")
    return (raw[:45], [raw[49 + 48 * k:97 + 48 * k] for k in range(n)],
            [raw[o + 4 + 45 * k:o + 49 + 45 * k] for k in range(m)], raw[o + 4 + 45 * m:])


def join_input(head, leaves, sibs, rest):
    return head + u32(len(leaves)) + b"".join(leaves) + u32(len(sibs)) + b"".join(sibs) + rest


@contextlib.contextmanager
def tampered_plan(fn):
    """The operator's credit indices and touched set, altered by fn(dep_to, tr_to, benef_to, touched)."""
    orig = ledger.plan
    ledger.plan = lambda tree, batch: fn(*orig(tree, batch))
    try:
        yield
    finally:
        ledger.plan = orig


def s_spread():
    """Six accounts; a transfer from leaf 0 to leaf 5, so the witness has siblings at levels 0 and 1."""
    users = [k(f"spread{j}") for j in range(6)]
    s = Scenario("spread", leaves=[(u[1], 100_000, 0) for u in users])
    s.transfer(users[0], users[5][1], 10_000)
    return s


def dishonest():
    """Inputs only a dishonest prover gives the program (Python never builds them); both runs must refuse each."""
    s = s_small("dis")
    good = encode(*s.bridge())
    bid, tree, ov, seq, b = s.bridge()
    sp = encode(*s_spread().bridge())
    h, L, S, rest = split_input(sp)
    D = s_spread().tree.D
    rows = [
        ("touched leaf beyond 2^D (phantom account)", join_input(h, L + [u32(1 << D) + L[0][4:]], S, rest)),
        ("touched leaf listed twice", join_input(h, L[:1] + L, S, rest)),
        ("touched leaves unsorted", join_input(h, L[::-1], S, rest)),
        ("sibling beyond the tree (level D + 1)", join_input(h, L, [bytes([D + 1]) + S[0][1:]] + S[1:], rest)),
        ("siblings unsorted", join_input(h, L, S[::-1], rest)),
    ]
    with tampered_plan(lambda d, t, bt, tc: ([0] + d[1:], t, bt, tc)):
        rows.append(("deposit credited to another key's account", encode(bid, tree, ov, seq, b)))
    with tampered_plan(lambda d, t, bt, tc: ([7] + d[1:], t, bt, tc)):
        rows.append(("deposit credited to a slot not in the witness", encode(bid, tree, ov, seq, b)))
    s9 = s_spread()
    s9.request((k("spread1")[0], k("spread1")[1]), 5_000, dest("tr", "dis"), "dis req")
    with tampered_plan(lambda d, t, bt, tc: (d, t, bt, [i for i in tc if i != 1])):
        rows.append(("request debiting an account not in the witness", encode(*s9.bridge())))
    b4 = copy.deepcopy(b)
    op, a, d = b4.deposits[0]
    b4.deposits[0] = (op, a, d + b"\x00")
    rows.append(("deposit record of 101 bytes", encode(bid, tree, ov, seq, b4)))
    rows.append(("trailing byte after the batch", good + b"\x00"))
    return rows


def hint_cases():
    """The batch check's lift_x hints, altered: (label, input, hints, guest must accept)."""
    raw = encode(*s_one_sender().bridge())
    path = CASES / "hints_input.bin"
    path.write_bytes(raw)
    ys = bytes.fromhex(subprocess.run([str(HOST), "hints", str(path)], capture_output=True, text=True, check=True).stdout.strip())
    assert len(ys) == 32 * 12, len(ys)  # 11 signatures' R, one key's P
    y = [int.from_bytes(ys[i:i + 32], "big") for i in range(0, len(ys), 32)]
    enc = lambda vals: b"".join(v.to_bytes(32, "big") for v in vals)
    return [("the honest hints", raw, ys, True),
            ("a surplus hint after the last", raw, ys + ys[:32], True),
            ("R's hint with the odd y (p - y)", raw, enc([SECP_P - y[0]] + y[1:]), False),
            ("the key's hint with the odd y (p - y)", raw, enc(y[:1] + [SECP_P - y[1]] + y[2:]), False),
            ("a hint off the curve (y + 2)", raw, enc([y[0] + 2] + y[1:]), False),
            ("two hints swapped", raw, enc([y[1], y[0]] + y[2:]), False),
            ("the last hint missing", raw, ys[:-32], False),
            ("no hints", raw, b"", False)]


def witness_binding():
    """Witnesses the program accepts but that change old_root, so the settle leaf (old_root = head root) refuses them."""
    s = s_spread()
    h, L, S, rest = split_input(encode(*s.bridge()))
    bal = L[0][36:44]
    richer = L[0][:36] + u64(int.from_bytes(bal, "little") + 1) + L[0][44:]
    old_value = h[33:41]
    h2 = h[:33] + u64(int.from_bytes(old_value, "little") + 1) + h[41:]
    gone = int.from_bytes(S[0][37:45], "little")
    h3 = h[:33] + u64(int.from_bytes(old_value, "little") - gone) + h[41:]
    return s.tree.root()[0], [("a sibling left out, old_value lowered by its sum", join_input(h3, L, S[1:], rest)),
                              ("a touched balance raised by 1 (with old_value)", join_input(h2, [richer] + L[1:], S, rest))]


# ---------------------------------------------------------------------------------------------
def run(cmd):
    p = subprocess.run(cmd, capture_output=True, text=True)
    if p.returncode or not p.stdout.strip():
        raise RuntimeError(f"{cmd}: {p.stderr[-2000:]}")
    return json.loads(p.stdout.strip().splitlines()[-1])


def main():
    CASES.mkdir(parents=True, exist_ok=True)
    image = subprocess.run([str(HOST), "id"], capture_output=True, text=True, check=True).stdout.strip()
    rows, ok_all = [], True
    for label, case in recorded() + synthetic():
        raw = encode(*case)
        path = CASES / f"case{len(rows):02d}.bin"
        path.write_bytes(raw)
        nat, gst = ledger.native(raw), run([str(HOST), "exec", str(path)])
        row = {"case": label, "input": path.name, "input_bytes": len(raw), "native": nat["ok"], "guest": gst["ok"]}
        ok = nat["ok"] == gst["ok"]
        if nat["ok"] and ok:
            row["journal_equal"] = gst["journal"] == nat["pi"]
            row["honoured"] = nat["honoured"]
            ok &= row["journal_equal"]
            row.update({k2: gst[k2] for k2 in ("cycles_user", "cycles_total", "segments", "execute_seconds")})
        else:
            row["native_error"], row["guest_error"] = nat.get("error"), (gst.get("error") or "")[-300:]
        row["ok"] = ok
        ok_all &= ok
        rows.append(row)
        print(f"{'ok' if ok else 'XX'} {label[:72]:72} native={nat['ok']!s:5} guest={gst['ok']!s:5} "
              f"{row.get('cycles_user', ''):>9} {row.get('segments', '')}", flush=True)
    for label, raw in dishonest():
        path = CASES / f"case{len(rows):02d}.bin"
        path.write_bytes(raw)
        nat, gst = ledger.native(raw), run([str(HOST), "exec", str(path)])
        ok = not nat["ok"] and not gst["ok"]
        ok_all &= ok
        rows.append({"case": "DISHONEST " + label, "input": path.name, "native": nat["ok"], "guest": gst["ok"],
                     "native_error": nat.get("error"), "guest_error": (gst.get("error") or "")[-300:], "ok": ok})
        print(f"{'ok' if ok else 'XX'} DISHONEST {label[:62]:62} native={nat['ok']!s:5} guest={gst['ok']!s:5}", flush=True)
    for label, raw, ys, accept in hint_cases():
        path, hp = CASES / f"case{len(rows):02d}.bin", CASES / f"case{len(rows):02d}.hints"
        path.write_bytes(raw)
        hp.write_bytes(ys)
        nat, gst = ledger.native(raw), run([str(HOST), "exec", str(path), str(hp)])
        ok = nat["ok"] and gst["ok"] == accept and (not accept or gst["journal"] == nat["pi"])
        ok_all &= ok
        rows.append({"case": "HINT " + label, "input": path.name, "native": nat["ok"], "guest": gst["ok"],
                     "guest_error": (gst.get("error") or "")[-300:], "ok": ok})
        print(f"{'ok' if ok else 'XX'} HINT {label[:67]:67} native={nat['ok']!s:5} guest={gst['ok']!s:5}", flush=True)
    root, cases = witness_binding()
    for label, raw in cases:
        path = CASES / f"case{len(rows):02d}.bin"
        path.write_bytes(raw)
        nat, gst = ledger.native(raw), run([str(HOST), "exec", str(path)])
        ok = nat["ok"] and gst["ok"] and gst["journal"] == nat["pi"] and bytes.fromhex(nat["t_rest"])[:32] != root
        ok_all &= ok
        rows.append({"case": "BOUND " + label, "input": path.name, "native": nat["ok"], "guest": gst["ok"],
                     "old_root_differs": ok, "ok": ok})
        print(f"{'ok' if ok else 'XX'} BOUND {label[:66]:66} native={nat['ok']!s:5} guest={gst['ok']!s:5}", flush=True)
    out = {"image_id": image, "all_ok": ok_all, "cases": rows}
    OUT.write_text(json.dumps(out, indent=1) + "\n")
    print("ALL OK" if ok_all else "MISMATCH", "->", OUT)
    return 0 if ok_all else 1


if __name__ == "__main__":
    sys.exit(main())
