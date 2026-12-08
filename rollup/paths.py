"""Where things are: the rollup, the bridge it settles through and the verifier of its proofs (the gsr-bridge and
gsr-stark-verifier-poc submodules), outputs.
Importing it puts the rollup and the bridge's modules on sys.path."""
import sys
from pathlib import Path

ROLLUP = Path(__file__).resolve().parent                  # rollup/
REPO = ROLLUP.parent
BRIDGE = REPO / "gsr-bridge/bridge"                       # covenants, transactions
GSRLIB = REPO / "gsr-bridge"                              # holds gsrlib/, the generic GSR helpers
VERIFIER = REPO / "gsr-stark-verifier-poc"                # the RISC Zero verifier in Script (zkproof/verifier.py)
MEASUREMENTS = REPO / "measurements"
BUILD = ROLLUP / "build"                                  # scratch: regtest datadirs (ignored by git)
for p in (GSRLIB, BRIDGE, ROLLUP):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))
