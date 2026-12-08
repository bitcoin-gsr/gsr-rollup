#!/usr/bin/env python3
"""The bridge's verifier slot (gsr-bridge docs/INTERFACE.md) filled with the RISC Zero verifier of the
`gsr-stark-verifier-poc/` submodule, generated for this guest.

Binding. The guest commits journal = pi. The settle leaf computes pi from the transaction (gsr-bridge SPEC §4.6)
and leaves jd = SHA-256(pi) above the proof items. The verifier is generated for the guest's image ID: it computes
the claim of that image with journal digest jd and requires the receipt to carry it, so a receipt verifies only for
this guest and this transition. The control ID and the two control roots are those of every RISC Zero v3.0.6
receipt under the padded SHA-256 suite, taken from the verifier's own fixture.

  python3 rollup/zkproof/verifier.py    the settlement of an empty batch with the stand-in and with the verifier
                                        -> measurements/zkproof_v.json
"""
import json
import os
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import paths  # noqa: E402
import covenants  # noqa: E402
import ledger  # noqa: E402
import transactions  # noqa: E402
from gsrlib import ROOT, measure_tx, sha  # noqa: E402

# the verifier's `gsr compress`: bitcoin-gsr/gsr-tooling at the commit the verifier pins (its tools/build.sh)
os.environ.setdefault("GSR", str(ROOT / "projects/gsr-tooling/target/release/gsr"))
sys.path[:0] = [str(paths.VERIFIER / "verifier"), str(paths.VERIFIER / "tools")]
import generate as g  # noqa: E402
import reference as ref  # noqa: E402
import run  # noqa: E402

FIXTURE = paths.VERIFIER / "fixtures"
STATEMENT = json.loads((FIXTURE / "receipt.json").read_text())
CONSTANTS = ("hashfn", "proof_system_info", "circuit_info", "control_id", "control_root", "inner_control_root")


def image_id():
    return bytes.fromhex(subprocess.run([str(HERE / "target/release/bridge-host"), "id"], capture_output=True,
                                        text=True, check=True).stdout.strip())


def real_verifier(image):
    """The compressed verifier for a guest image: the `vscript` passed to covenants.use_side_system."""
    return run.compress(g.generate_script(STATEMENT, image_id=image))[0]


def proof_items(image, receipt, seal):
    """The settlement's proof items for a receipt of this guest. Fails unless the receipt is under the verifier's
    constants, claims this image with its journal, and passes the verifier's Python reference."""
    differ = [k for k in CONSTANTS if receipt[k] != STATEMENT[k]]
    assert not differ, f"the receipt's {differ} differ from the verifier in the settle leaves"
    claim = ref.claim_digest(image, sha(bytes.fromhex(receipt["journal"])))
    assert receipt["claim_digest"] == claim.hex(), "the receipt is not this guest's, or did not halt with exit code 0"
    return g.build_witness(g.Gen(g.Statement(STATEMENT, image), ref.load_circuit()), receipt, seal)


def empty_settlement(vscript, items):
    """S1 of a fresh bridge with an empty batch, through the leaf built around vscript (None: the stand-in)."""
    covenants.use_side_system(ledger.REQ_LEN, vscript)
    w = transactions.Wallet("zk measure")
    for k in range(3):
        w.coins.append(transactions.Utxo(sha(b"zk measure %d" % k).hex(), 0, 5_000_000, bytes(w.spk)))
    b = transactions.Bridge(3, 4)
    t0 = ledger.AccountTree(8)
    t0.set(0, covenants.key("zk measure creator")[1], 10_000, 0)
    b.genesis(w, t0.root()[0], t0.total(), ledger.leaves_blob(t0), height=100)
    _, tr = ledger.run_program(b.bid, t0, b.head.utxo.value, 0, ledger.Batch(beneficiary=covenants.key("zk op")[1]))
    S, spent, _ = b.settle_tx(tr, [], [], w, height=101, proof=items)
    return S, spent, b.inst.settle_op


def measure():
    """Weights only: the proof items are the verifier fixture's, which have the sizes of every receipt's but prove
    another statement. regtest_one_batch.py runs the leaf on receipts of its own batches."""
    img = image_id()
    vscript = real_verifier(img)
    items = g.build_witness(g.Gen(g.Statement(STATEMENT), ref.load_circuit()), STATEMENT, (FIXTURE / "seal.bin").read_bytes())
    commit = subprocess.run(["git", "-C", str(paths.VERIFIER), "rev-parse", "--short", "HEAD"], capture_output=True,
                            text=True, check=True).stdout.strip()
    out = {"image_id": img.hex(), "verifier": f"{paths.VERIFIER.name} @ {commit}", "verifier_bytes": len(vscript),
           "proof_items": len(items), "proof_item_bytes": sum(map(len, items))}
    try:
        S, spent, leaf = empty_settlement(None, None)
        out["standin_settle"] = {"leaf_bytes": len(leaf), "weight": S.get_weight(),
                                 "gsrnet_vector_runner": measure_tx(S, spent)}
        S, spent, leaf = empty_settlement(vscript, items)
        out["real_settle"] = {"leaf_bytes": len(leaf), "weight": S.get_weight()}
    finally:
        covenants.use_side_system(ledger.REQ_LEN)
    out["verifier_adds_weight"] = out["real_settle"]["weight"] - out["standin_settle"]["weight"]
    (paths.MEASUREMENTS / "zkproof_v.json").write_text(json.dumps(out, indent=1) + "\n")
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    measure()
