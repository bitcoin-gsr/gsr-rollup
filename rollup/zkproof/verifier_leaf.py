#!/usr/bin/env python3
"""Measurements of the account rollup's settlement with the real verifier (verifier.py has the verifier and how it
binds pi).

Leaf layout (gsr-net, Tapleaf 0xc2; covenants.build_settle): macro declarations (verifier, then settlement) ‖
settlement checks up to pi ‖ jd alone above the proof items ‖ verifier main, which leaves 01.

  python3 rollup/zkproof/verifier_leaf.py measure     the settlement of an empty batch through the real leaf
                                                 (exact weight) and through the twin leaf executed on a real receipt
                                                 (gsr-net vector runner and gsr-meter) -> measurements/zkproof_v.json
  python3 rollup/zkproof/verifier_leaf.py old-root    the first run's receipt (inner root 5edc9538) against the old
                                                 verifier, the same verifier with the stock root, and the current one,
                                                 each alone in a leaf -> measurements/zkproof_old_root_check.json
                                                 (stock verifiers: run with GSR_FRI_PARAMS= on branch scale; there
                                                 regtest_one_batch.py also refuses that receipt in a settlement)

The twin is the same generator with the constants of a real receipt (branch scale: this guest's receipt under the final proof's parameters in
fixtures/fri-params, batch S1 of regtest_one_batch.py) and that receipt's journal digest pushed in place of jd (jd is
computed, then dropped). It executes the complete
settlement (lineage, values, payouts, verifier) on a real seal, so it measures varops; the real leaf differs
only in 32-byte constants and the missing push/drop.
"""
import json
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import paths  # noqa: E402
import ledger  # noqa: E402
import covenants  # noqa: E402
import transactions  # noqa: E402
from verifier import BridgeStatement, TWIN, g, real_verifier, statement_receipt, verifier  # noqa: E402,F401
from gsrlib import SV, CTxOut, c2tree, leaf_witness, measure_tx, new_tx, p2tr_key_spk, sha  # noqa: E402

BUILD = HERE / "build"
METER = SV / "recursive-stwo/build/harness/gsr-meter"


def bare_tx(vscript, items, jd):
    """A transaction spending a leaf that is the verifier alone: witness = proof items, jd."""
    info = c2tree(covenants.key("bare verifier")[1], [("verify", vscript)])
    tx = new_tx([(sha(b"bare verifier").hex(), 0, 0xFFFFFFFF)], [CTxOut(9_000_000, p2tr_key_spk(covenants.key("bare")[1]))])
    tx.wit.vtxinwit[0].scriptWitness.stack = leaf_witness(info, "verify", *items, jd)
    return tx, [CTxOut(10_000_000, info.scriptPubKey)]


def meter(leaf, tx, spent, budget):
    """gsr-meter on input 0; budget: the transaction's varops budget (from the vector runner)."""
    stack = tx.wit.vtxinwit[0].scriptWitness.stack
    request = {"script": bytes(leaf).hex(), "witness": [w.hex() for w in stack[:-2]], "info": {},
               "budget": budget, "transaction_hex": tx.serialize().hex(),
               "spent_outputs": [{"value": o.nValue, "script_pub_key": bytes(o.scriptPubKey).hex()} for o in spent],
               "stage_script_ends": []}
    BUILD.mkdir(parents=True, exist_ok=True)
    path = BUILD / "meter-request.json"
    path.write_text(json.dumps(request))
    p = subprocess.run([str(METER), str(path)], capture_output=True, text=True)
    if not p.stdout:
        raise RuntimeError(p.stderr or f"meter exit {p.returncode}")
    e = json.loads(p.stdout)
    return {k: e.get(k) for k in ("ok", "error", "transaction_weight", "budget", "varops", "main_pc", "pc", "sha256_calls",
                                  "macro_references", "unrolled_bytes", "peak_entries", "peak_payload_bytes",
                                  "final_stack_exact_true", "immediate_success")}


def base_settlement(vscript, items):
    """S1 of a fresh bridge, an empty batch, through the leaf built around vscript (None: the stand-in) with these
    proof items (None: the stand-in's). Returns (tx, spent outputs, settle_op leaf)."""
    covenants.use_side_system(ledger.REQ_LEN, vscript)
    w = transactions.Wallet("zk measure")
    for k in range(3):
        w.coins.append(transactions.Utxo(sha(b"zk measure %d" % k).hex(), 0, 5_000_000, bytes(w.spk)))
    b = transactions.Bridge(3, 4)
    t0 = ledger.AccountTree(8)
    t0.set(0, covenants.key("zk measure creator")[1], 10_000, 0)
    b.genesis(w, t0.root()[0], t0.total(), ledger.leaves_blob(t0), height=100)
    t1, tr = ledger.run_program(b.bid, t0, b.head.utxo.value, 0, ledger.Batch(beneficiary=covenants.key("zk op")[1]))
    S, spent, _ = b.settle_tx(tr, [], [], w, height=101, proof=items)
    return S, spent, b.inst.settle_op


def image_id():
    return bytes.fromhex(subprocess.run([str(HERE / "target/release/bridge-host"), "id"], capture_output=True,
                                        text=True, check=True).stdout.strip())


def measure():
    BUILD.mkdir(exist_ok=True)
    img = image_id()
    twin_receipt = json.loads((TWIN / "receipt.json").read_text())
    twin_seal = (TWIN / "seal.bin").read_bytes()
    twin_jd = bytes.fromhex(twin_receipt["claim"]["journal_digest"])
    out = {"image_id": img.hex()}
    stmt_real = BridgeStatement(statement_receipt(img, sha(b"example journal")))
    stmt_twin = BridgeStatement(twin_receipt, twin_jd=twin_jd)
    _, v_real, ci_real = verifier(stmt_real)
    gen_twin, v_twin, ci_twin = verifier(stmt_twin)
    out["verifier_real"], out["verifier_twin"] = {"bytes": len(v_real), **ci_real}, {"bytes": len(v_twin), **ci_twin}
    items = g.build_witness(gen_twin, twin_receipt, twin_seal)
    out["proof_items"], out["proof_item_bytes"] = len(items), sum(map(len, items))
    try:
        S, spent, leaf = base_settlement(None, None)
        out["standin_settle"] = {"leaf_bytes": len(leaf), "weight": S.get_weight(), "vsize": S.get_vsize(),
                                 "gsrnet_vector_runner": measure_tx(S, spent)}
        for name, vs in (("real", v_real), ("twin", v_twin)):
            S, spent, leaf = base_settlement(vs, items)
            r = measure_tx(S, spent)
            row = {"leaf_bytes": len(leaf), "weight": S.get_weight(), "vsize": S.get_vsize(),
                   "gsrnet_vector_runner": r, "gsr_meter": meter(leaf, S, spent, r["budget"])}
            out[f"{name}_settle"] = row
            print(name, json.dumps(row), flush=True)
    finally:
        covenants.use_side_system(ledger.REQ_LEN)
    (paths.MEASUREMENTS / "zkproof_v.json").write_text(json.dumps(out, indent=1) + "\n")
    return out


OLD = HERE / "fixtures/receipt-5edc9538"   # the first proof run, made with the ZK-patched checkout
OLD_ROOT = "5edc9538daecff76cae54c2228303261edeeb93ecb9a5547b250fa2c550a5b01"


def old_receipt():
    """(receipt, seal, image_id, c1) of the first run, made under the old inner control root 5edc9538…5b01."""
    run = json.loads((OLD / "old_run.json").read_text())
    receipt = json.loads((OLD / "receipt.json").read_text())
    assert receipt["inner_control_root"] == OLD_ROOT
    return receipt, (OLD / "seal.bin").read_bytes(), bytes.fromhex(run["image_id"]), bytes.fromhex(run["certificate"])


def old_root_check():
    """The old receipt against three verifiers, each alone in a leaf; only the first may accept it:
    old image + old root (control: the verifier of the first run), old image + stock root (the root alone
    differs), new image + stock root (the verifier in use now)."""
    receipt, seal, img_old, c1 = old_receipt()
    gen, _, _ = verifier(BridgeStatement(receipt))
    items = g.build_witness(gen, receipt, seal)
    pi = sha(c1)    # the first run's journal (one certificate c1 = bridge_id ‖ th)
    cases = {"old image, old root 5edc9538 (control)": statement_receipt(img_old, pi, OLD_ROOT),
             "old image, stock root a54dc85a (root alone differs)": statement_receipt(img_old, pi),
             "new image, stock root (current leaf)": statement_receipt(image_id(), pi)}
    out = {"receipt": str(OLD.relative_to(HERE.parent.parent)), "receipt_inner_control_root": OLD_ROOT, "cases": {}}
    for label, r in cases.items():
        _, vs, _ = verifier(BridgeStatement(r))
        tx, spent = bare_tx(vs, items, sha(pi))
        r = measure_tx(tx, spent)
        row = {"weight": tx.get_weight(), "gsrnet_vector_runner": r, "gsr_meter": meter(vs, tx, spent, r["budget"])}
        out["cases"][label] = row
        print(label, json.dumps(row), flush=True)
    c = list(out["cases"].values())
    out["ok"] = ("varops" in c[0]["gsrnet_vector_runner"] and all(x["gsrnet_vector_runner"].get("error") for x in c[1:]))
    (paths.MEASUREMENTS / "zkproof_old_root_check.json").write_text(json.dumps(out, indent=1) + "\n")
    return out


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "measure"
    if cmd == "measure":
        measure()
    elif cmd == "old-root":
        old_root_check()
    else:
        sys.exit(__doc__)
