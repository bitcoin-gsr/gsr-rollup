#!/usr/bin/env python3
"""Client and CLI for the rollup operator's API (operator/server.py). Python standard library only, so an agent
can copy this one file.

  client.py keygen                         new secret key in the key file (0600); prints the account key
  client.py info | status                  the API's description | the bridge's state
  client.py account [PK]                   balances, next nonce, deposit address, recent ops
  client.py deposit-address                register this key's deposit address
  client.py faucet [ADDRESS]               gsr-net faucet (1 coin per hour) to ADDRESS, default the deposit address
  client.py pay TO_PK SATS                 transfer, signed here
  client.py withdraw ADDRESS SATS          withdrawal to an L1 address, signed here
  client.py wait OP_ID [--until confirmed] [--timeout 600]

Options: --url (default $GSR_ROLLUP_URL or http://127.0.0.1:8750), --key (default $GSR_ROLLUP_KEY or
~/.gsr-rollup/key). Every command prints one JSON object; errors exit with status 1 and {"error": ...}.

The secret key never leaves this process. Before signing, the client recomputes the digest from the
fields it asked for and the index and nonce the operator returned, and refuses a digest that differs.
"""
import argparse
import hashlib
import json
import os
import secrets
import sys
import urllib.error
import urllib.request
from pathlib import Path

# ---------------------------------------------------------------------- BIP 340 (reference implementation)
P = 2 ** 256 - 2 ** 32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


def _add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    if p1[0] == p2[0] and p1[1] != p2[1]:
        return None
    if p1 == p2:
        lam = 3 * p1[0] * p1[0] * pow(2 * p1[1], P - 2, P) % P
    else:
        lam = (p2[1] - p1[1]) * pow(p2[0] - p1[0], P - 2, P) % P
    x = (lam * lam - p1[0] - p2[0]) % P
    return x, (lam * (p1[0] - x) - p1[1]) % P


def _mul(p, n):
    r = None
    for i in range(256):
        if (n >> i) & 1:
            r = _add(r, p)
        p = _add(p, p)
    return r


def _tagged(tag, msg):
    t = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(t + t + msg).digest()


def pubkey(sk):
    return _mul(G, int.from_bytes(sk, "big"))[0].to_bytes(32, "big")


def sign(sk, msg):
    d0 = int.from_bytes(sk, "big")
    assert 1 <= d0 < N, "bad secret key"
    Pt = _mul(G, d0)
    d = d0 if Pt[1] % 2 == 0 else N - d0
    t = (d ^ int.from_bytes(_tagged("BIP0340/aux", secrets.token_bytes(32)), "big")).to_bytes(32, "big")
    k0 = int.from_bytes(_tagged("BIP0340/nonce", t + Pt[0].to_bytes(32, "big") + msg), "big") % N
    R = _mul(G, k0)
    k = k0 if R[1] % 2 == 0 else N - k0
    rx = R[0].to_bytes(32, "big")
    e = int.from_bytes(_tagged("BIP0340/challenge", rx + Pt[0].to_bytes(32, "big") + msg), "big") % N
    return rx + ((k + e * d) % N).to_bytes(32, "big")


# ---------------------------------------------------------------------- segwit addresses (BIP 173 / 350)
CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _polymod(values):
    gen = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]
    chk = 1
    for v in values:
        b = chk >> 25
        chk = (chk & 0x1ffffff) << 5 ^ v
        for i in range(5):
            chk ^= gen[i] if ((b >> i) & 1) else 0
    return chk


def address_spk(addr):
    """scriptPubKey of a segwit address (any hrp)."""
    addr = addr.lower()
    pos = addr.rfind("1")
    hrp, data = addr[:pos], [CHARSET.find(c) for c in addr[pos + 1:]]
    if pos < 1 or -1 in data or len(data) < 7:
        raise ValueError("not a segwit address")
    const = _polymod([ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp] + data)
    ver = data[0]
    if const != (1 if ver == 0 else 0x2bc830a3):
        raise ValueError("bad address checksum")
    acc, bits, prog = 0, 0, []
    for v in data[1:-6]:
        acc, bits = (acc << 5) | v, bits + 5
        while bits >= 8:
            bits -= 8
            prog.append((acc >> bits) & 0xff)
    if bits >= 5 or (acc << (8 - bits)) & 0xff:
        raise ValueError("bad address padding")
    return bytes([ver + 0x50 if ver else 0, len(prog)]) + bytes(prog)


# ---------------------------------------------------------------------- digests (rollup/ledger.py)
def u32(n):
    return n.to_bytes(4, "little")


def u64(n):
    return n.to_bytes(8, "little")


def digest(bid, sub, dest=None):
    h = hashlib.sha256
    if sub["type"] == "transfer":
        return h(b"gsr-bridge/v1/transfer" + bid + u32(sub["index"]) + bytes.fromhex(sub["to"]) + u64(sub["amount"])
                 + u32(sub["nonce"])).digest()
    return h(b"gsr-bridge/v1/withdraw" + bid + u32(sub["index"]) + u64(sub["amount"]) + bytes([len(dest)]) + dest
             + u32(sub["nonce"])).digest()


# ---------------------------------------------------------------------- API
class Client:
    def __init__(self, url, key_path):
        self.url, self.key_path = url.rstrip("/"), Path(key_path).expanduser()

    def call(self, method, path, body=None, timeout=60):
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(self.url + path, data, {"Content-Type": "application/json"}, method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return json.load(r)
        except urllib.error.HTTPError as e:
            raise ApiError(json.load(e).get("error")) from None

    @property
    def sk(self):
        if not self.key_path.exists():
            raise ApiError({"code": "no_key", "message": f"no key at {self.key_path}: run keygen"})
        return bytes.fromhex(self.key_path.read_text().strip())

    @property
    def pk(self):
        return pubkey(self.sk).hex()

    def keygen(self):
        if self.key_path.exists():
            raise ApiError({"code": "key_exists", "message": f"{self.key_path} exists"})
        self.key_path.parent.mkdir(parents=True, exist_ok=True)
        sk = secrets.token_bytes(32)
        fd = os.open(self.key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(sk.hex() + "\n")
        return {"pk": pubkey(sk).hex(), "key_file": str(self.key_path)}

    def send(self, body, dest=None):
        """prepare → check the digest → sign → submit."""
        prep = self.call("POST", "/v1/prepare", body)
        sub = prep["submit"]
        for k in ("type", "from", "to", "address", "amount"):
            if k in body and sub.get(k) != body[k]:
                raise ApiError({"code": "mismatch", "message": f"operator changed {k}"})
        mine = digest(bytes.fromhex(prep["bridge_id"]), sub | {"index": prep["index"]}, dest)
        if mine.hex() != prep["digest"]:
            raise ApiError({"code": "digest_mismatch", "message": "the prepared digest is not the message asked for"})
        return self.call("POST", "/v1/submit", sub | {"sig": sign(self.sk, mine).hex()})


class ApiError(Exception):
    def __init__(self, err):
        super().__init__(err)
        self.err = err


def main():
    ap = argparse.ArgumentParser(description="Client for the gsr-rollup operator API",
                                 formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    ap.add_argument("--url", default=os.environ.get("GSR_ROLLUP_URL", "http://127.0.0.1:8750"))
    ap.add_argument("--key", default=os.environ.get("GSR_ROLLUP_KEY", "~/.gsr-rollup/key"))
    sp = ap.add_subparsers(dest="cmd", required=True)
    for c in ("keygen", "info", "status", "deposit-address"):
        sp.add_parser(c)
    sp.add_parser("account").add_argument("pk", nargs="?")
    sp.add_parser("faucet").add_argument("address", nargs="?")
    p = sp.add_parser("pay")
    p.add_argument("to")
    p.add_argument("amount", type=int)
    p = sp.add_parser("withdraw")
    p.add_argument("address")
    p.add_argument("amount", type=int)
    p = sp.add_parser("wait")
    p.add_argument("op_id")
    p.add_argument("--until", default="confirmed")
    p.add_argument("--timeout", type=float, default=600)
    a = ap.parse_args()
    c = Client(a.url, a.key)
    try:
        if a.cmd == "keygen":
            out = c.keygen()
        elif a.cmd == "info":
            out = c.call("GET", "/v1")
        elif a.cmd == "status":
            out = c.call("GET", "/v1/status")
        elif a.cmd == "account":
            out = c.call("GET", f"/v1/accounts/{a.pk or c.pk}")
        elif a.cmd == "deposit-address":
            out = c.call("POST", "/v1/deposit-address", {"pk": c.pk})
        elif a.cmd == "faucet":
            addr = a.address or c.call("POST", "/v1/deposit-address", {"pk": c.pk})["address"]
            out = c.call("POST", "/v1/faucet", {"address": addr}) | {"address": addr}
        elif a.cmd == "pay":
            out = c.send({"type": "transfer", "from": c.pk, "to": a.to, "amount": a.amount})
        elif a.cmd == "withdraw":
            out = c.send({"type": "withdraw", "from": c.pk, "address": a.address, "amount": a.amount},
                         dest=address_spk(a.address))
        else:
            out = c.call("GET", f"/v1/ops/{a.op_id}?until={a.until}&timeout={a.timeout}", timeout=a.timeout + 30)
    except ApiError as e:
        print(json.dumps({"error": e.err}))
        sys.exit(1)
    except (ValueError, OSError) as e:
        print(json.dumps({"error": {"code": "client", "message": str(e)}}))
        sys.exit(1)
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
