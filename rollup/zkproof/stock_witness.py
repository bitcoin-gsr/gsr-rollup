#!/usr/bin/env python3
"""Witness items of a stock-parameter receipt, as a JSON list of hex strings (for the rejection checks).

The generator reads its FRI parameters once at import, so the stock items come from a separate process:
  GSR_FRI_PARAMS= python3 rollup/zkproof/stock_witness.py <receipt-dir>
"""
import json
import os
import sys
from pathlib import Path

assert os.environ.get("GSR_FRI_PARAMS") == "", "run with GSR_FRI_PARAMS set to an empty string (stock parameters)"
sys.path.insert(0, str(Path(__file__).resolve().parent))
import verifier as V  # noqa: E402

d = Path(sys.argv[1])
receipt = json.loads((d / "receipt.json").read_text())
gen = V.g.Gen(V.BridgeStatement(receipt), V.ref.load_circuit())
print(json.dumps([x.hex() for x in V.g.build_witness(gen, receipt, (d / "seal.bin").read_bytes())]))
