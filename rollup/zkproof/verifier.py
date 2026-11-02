"""The RISC Zero verifier for the bridge's verifier slot (gsr-bridge docs/INTERFACE.md), bound to pi. It replaces
the bridge's stand-in, CSFS(osig, pi, ORACLE_PK); the bridge itself knows no proof system.

Binding. The guest commits journal = pi. The settle leaf computes pi from the transaction (SPEC §4.6) and leaves
jd = SHA-256(pi), the journal digest inside RISC Zero's ReceiptClaim, as the verifier's one extra item. The
verifier derives the claim from jd with the covenant-mode claim builder of risc0-succinct/tools/generate.py (two
tagged hashes) and needs no journal in the witness:

  claim = H(H("risc0.ReceiptClaim") ‖ input(0) ‖ IMAGE_ID ‖ post(halted) ‖
            H(H("risc0.Output") ‖ jd ‖ assumptions(0) ‖ 02 00) ‖ exit 0, 0 ‖ 04 00)

The verifier requires the seal's output globals to carry that claim, so a receipt verifies only for this
image and this transition. IMAGE_ID and the control constants (control ID, padded-suite control root,
stock inner control root a54dc85a…1f56) are compile-time constants of the leaf.

Leaf layout (gsr-net, Tapleaf 0xc2; covenants.build_settle): macro declarations (verifier, then settlement) ‖
settlement checks up to pi ‖ jd alone above the proof items ‖ verifier main, which leaves 01.

`real_verifier(image_id)` gives the compressed verifier for a guest; after `covenants.use_side_system(REQ_LEN,
vscript)`, `covenants.Instance` builds the settle leaves around it. Nothing here is specific to the rollup: any RISC
Zero v3.0.6 guest that commits journal = pi, exits normally and uses no composition can use it. Needs gsr-tooling
(`gsr anchor`, `gsr compress`).
Moved here from gsr-bridge's bridge/verifier.py on 2026-11-01 (gsr-bridge D-37).

Branch scale: the final proof uses other FRI parameters and a 26-byte digest (`fri-params.json`: blowup
2^4, 18 queries, 28-bit grinding, `sha-256-padded-t26`, Merkle cap 2^5), so the verifier is the parametrized
generator (Ekrem's risc0-succinct/tools + patches/generator.patch, at `GSR_GENERATOR`) under `GSR_FRI_PARAMS`, and
the prover is projects/risc0-param (RISC Zero + patches/risc0-param.patch). Set GSR_FRI_PARAMS to an empty string
for stock parameters (then GSR_GENERATOR and the template must be stock ones too).
"""
import hashlib
import json
import re
import struct
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import paths  # noqa: E402,F401  (puts gsrlib and the bridge on sys.path)
from gsrlib import ROOT  # noqa: E402
RISC0 = Path(os.environ.get("RISC0_STOCK", ROOT / "projects/risc0-stock"))  # stock RISC Zero: the pinned inner root
R0T = Path(os.environ.get("GSR_GENERATOR", ROOT / "projects/gsr-script-proofs/param/risc0-succinct/tools"))
PARAMS = HERE / "fri-params.json"
os.environ.setdefault("GSR_FRI_PARAMS", str(PARAMS))   # read by the generator's fri.py at import
sys.path.insert(0, str(R0T))
import generate as g  # noqa: E402
import reference as ref  # noqa: E402
from gsrlib import gsr_compress, sha  # noqa: E402

CACHE = HERE / "build"             # gsr anchor/compress results, by the plain script's hash (ignored by git)
TWIN = HERE / "fixtures/fri-params"  # a real receipt of this guest under those parameters (batch S1 of regtest_one_batch.py)
TEMPLATE = TWIN / "receipt.json"   # its control ID, control root and suite; inner control root stock a54dc85a…1f56


class BridgeStatement(g.Statement):
    """Covenant-mode statement whose journal digest is jd = H(pi), the one stack item above the proof."""
    extra_items = ("pi",)

    def __init__(self, receipt, twin_jd=None):
        super().__init__(receipt, covenant=True)
        self.twin_jd = twin_jd
        self.pi = None

    def prologue(self, m, items, heads):
        g.Gen.size_check(m, items["pi"], 32)
        self.pi = items["pi"]

    def journal_digest(self, m):
        if self.twin_jd is None:
            return self.pi
        m.drop(self.pi)
        return m.push(self.twin_jd)


def claim_digest(image_id, journal_digest, post):
    output = hashlib.sha256(hashlib.sha256(b"risc0.Output").digest() + journal_digest + bytes(32) + struct.pack("<H", 2)).digest()
    return hashlib.sha256(hashlib.sha256(b"risc0.ReceiptClaim").digest() + bytes(32) + image_id + post + output
                          + struct.pack("<IIH", 0, 0, 4)).digest()


def statement_receipt(image_id: bytes, journal: bytes, inner_control_root: str | None = None) -> dict:
    """The receipt fields the leaf is specialized to, for an image proven with the stock checkout.

    Control ID, control root (padded suite) and post state are those of every padded receipt; the inner
    control root is stock RISC Zero v3.0.6's ALLOWED_CONTROL_ROOT (`a54dc85a…1f56`, no resolve_zk), taken from
    RISC0 and checked against a committed receipt made under it. `inner_control_root` overrides it (only for
    the old-root rejection check). `journal` only serves Statement's self-check: the leaf does not embed it."""
    tpl = json.loads(TEMPLATE.read_text())
    allowed = re.search(r'ALLOWED_CONTROL_ROOT: Digest =\s*digest!\("([0-9a-f]{64})"\)',
                        (RISC0 / "risc0/circuit/recursion/src/control_id.rs").read_text()).group(1)
    assert tpl["inner_control_root"] == allowed, "receipt template and risc0 checkout disagree on the control root"
    post = bytes.fromhex(tpl["claim"]["post"])
    r = {k: tpl[k] for k in ("control_id", "control_root", "inner_control_root", "hashfn", "circuit_info",
                             "proof_system_info", "control_inclusion_proof")}
    if inner_control_root:
        r["inner_control_root"] = inner_control_root
    r["claim"] = {"input": "00" * 32, "pre": image_id.hex(), "post": post.hex(), "sys_exit": 0, "user_exit": 0,
                  "assumptions_digest": "00" * 32, "journal_digest": sha(journal).hex()}
    r["journal"] = journal.hex()
    r["claim_digest"] = claim_digest(image_id, sha(journal), post).hex()
    return r


def verifier(stmt, cache=CACHE):
    """Generate the verifier for `stmt`, address its deep stack reads from the bottom (`gsr anchor`) and compress it
    with macros (`gsr compress`); results are cached in `cache` by the plain script's hash."""
    gen = g.Gen(stmt, ref.load_circuit())
    first = gen.generate()[1]
    script, info = gen.generate(first["accesses"], first["pool"])
    code = bytes(script.code)
    out, cinfo = gsr_compress(code, cache)
    return gen, out, {"uncompressed_bytes": len(code), **cinfo}


def real_verifier(img, cache=CACHE):
    """The compressed verifier for a guest image, from the predicted statement (constants of the current prover
    checkout); equal to the one generated from any receipt of the image. This is the `vscript` a side system passes
    to covenants.use_side_system."""
    return verifier(BridgeStatement(statement_receipt(img, sha(b"example journal"))), cache)[1]
