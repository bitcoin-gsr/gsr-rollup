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
  * inputs that only a dishonest prover can give the guest (ledger builds its own trees), which the guest
    must reject.

For each case it compares
  * the native pi with the guest's journal (`bridge-host exec`), byte for byte;
  * acceptance: the native run rejects  <=>  the guest panics.
Writes measurements/zkproof_difftest.json.

  python3 rollup/zkproof/difftest.py          (after `RISC0_SKIP_METAL=1 cargo build --release` in rollup/zkproof)
"""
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
        self.b.requests.append((sha(tag.encode()) + u32(0), bond, ledger.make_request(bid or self.bid, sk, pk, amount, n, d)))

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
           ("control for the INVALID cases (valid)", invalid(lambda s, a, b, c: s.transfer(a, b[1], 1_000)))]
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
            ("old value mismatch", lambda s, a, b, c: setattr(s, "old_value", s.old_value + 1))):
        out.append(("INVALID " + label, invalid(fn)))
    return out


def dishonest():
    """Inputs only a dishonest prover gives the program (Python never builds such trees); both runs must refuse each."""
    s = s_small("dis")
    good = encode(*s.bridge())
    bid, tree, ov, seq, b = s.bridge()
    rows = []
    # a leaf beyond 2^D counts in total() but not in the root: phantom balance
    t2 = tree.copy()
    t2.set(1 << tree.D, k("phantom")[1], 0, 0)
    rows.append(("leaf index beyond 2^D (phantom account)", encode(bid, t2, ov, seq, b)))
    # the same key twice: by_pk would depend on the order the prover lists leaves
    t3 = tree.copy()
    t3.set(5, tree.leaves[0][0], 0, 0)
    rows.append(("duplicate account key", encode(bid, t3, ov, seq, b)))
    b4 = copy.deepcopy(b)
    op, a, d = b4.deposits[0]
    b4.deposits[0] = (op, a, d + b"\x00")
    rows.append(("deposit record of 101 bytes", encode(bid, tree, ov, seq, b4)))
    rows.append(("trailing byte after the batch", good + b"\x00"))
    rows.append(("unsorted leaves", unsorted_input()))
    return rows


def unsorted_input():
    s = Scenario("uns", leaves=[(k("u0")[1], 50_000, 0), (k("u1")[1], 60_000, 0)])
    raw = encode(*s.bridge())
    # swap the two 48-byte leaf records
    off = 32 + 1 + 8 + 4 + 4
    return raw[:off] + raw[off + 48:off + 96] + raw[off:off + 48] + raw[off + 96:]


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
    out = {"image_id": image, "all_ok": ok_all, "cases": rows}
    OUT.write_text(json.dumps(out, indent=1) + "\n")
    print("ALL OK" if ok_all else "MISMATCH", "->", OUT)
    return 0 if ok_all else 1


if __name__ == "__main__":
    sys.exit(main())
