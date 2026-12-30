"""Gas of the recoverable registry on Anvil, and a light-client check of its commitment slot.

Guardian cost to clean up after a stolen key with n pending changes by the thief:
  individual rejection : 2 approvals per pending change + 2 approvals for the recovery
  batch invalidation   : 2 approvals for the recovery, whatever n is
Writes results/gas_registry.csv.
"""
import csv
import os
import shutil
import signal
import subprocess
import time
from pathlib import Path

from eth_utils import keccak

from eth_index import Chain, Reader
from signed_entry import account, make_body

ROOT = Path(__file__).resolve().parents[1]
ART = ROOT / "contracts" / "out" / "ManifestRegistry.sol" / "ManifestRegistry.json"
RES = ROOT / "results"
ANVIL = shutil.which("anvil") or os.path.expanduser("~/.foundry/bin/anvil")
PORT = 8548


def main():
    proc = subprocess.Popen([ANVIL, "--port", str(PORT), "--silent"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(2)
    rows = []
    try:
        ch = Chain(f"http://127.0.0.1:{PORT}")
        w3 = ch.w3
        c, rc = ch.deploy(ART)
        rows.append(("deploy", "-", 0, rc.gasUsed))
        owner, new = 1, 2
        gs = [ch.accounts[6], ch.accounts[7], ch.accounts[8]]
        sig_fp = keccak(b"creator C2PA signing key")

        def body(v, url):
            salt = keccak(sig_fp + v.to_bytes(32, "big"))
            return make_body(ch.accounts[owner], salt, v, [url], keccak(b"manifest"))

        def advance(sec):
            w3.provider.make_request("evm_increaseTime", [sec])
            ch.mine(1)

        for n in (1, 5, 20):
            for batch in (True, False):
                salt = keccak(f"salt-{n}-{batch}".encode())
                r = ch.send(c.functions.register(salt, body(1, "https://storage-a.example.org/m/x.c2pa"), gs, 86400, batch), owner)
                ident = bytes(c.functions.idOf(ch.accounts[owner], salt).call())
                if n == 1 and batch:
                    rows.append(("register (W = 24 h)", "-", 0, r.gasUsed))
                    # light-client check: the commitment is one storage slot
                    slot = int.from_bytes(keccak(ident + b"\x00" * 20 + b"\x00" * 32), "big")
                    h = ch.head()
                    pr = Reader(ch, c).get_proof([slot], h)
                    v = Reader.verify_proof(pr, c.address, ch.state_root(h))
                    assert v[slot].to_bytes(32, "big") == bytes(c.functions.commitmentOf(ident).call())
                pids, prop_gas = [], []
                for i in range(n):  # the thief proposes n redirects with the stolen key
                    rr = ch.send(c.functions.propose(ident, body(90 + i, f"https://evil.example/{i}")), owner)
                    prop_gas.append(rr.gasUsed)
                    pids.append(i)
                if n == 1 and batch:
                    rows.append(("propose (delayed)", "-", 0, prop_gas[0]))
                guardian = 0
                fix = body(100, "https://storage-b.example.net/m/x.c2pa")
                for gi in (6, 8):
                    rr = ch.send(c.functions.approveRecover(ident, ch.accounts[new], fix, gs), gi)
                    guardian += rr.gasUsed
                    if n == 1 and batch:
                        rows.append((f"approveRecover ({'1st' if gi == 6 else '2nd'})", "-", 0, rr.gasUsed))
                if not batch:
                    for pid in pids:
                        for gi in (6, 7):
                            rr = ch.send(c.functions.approveReject(ident, pid, gs), gi)
                            guardian += rr.gasUsed
                            if n == 1:
                                rows.append((f"approveReject ({'1st' if gi == 6 else '2nd'})", "-", 0, rr.gasUsed))
                rows.append(("guardian total", "batch" if batch else "individual", n, guardian))
                if n == 1 and batch:
                    # a legit delayed update by the new key, then execute after W
                    rr = ch.send(c.functions.propose(ident, body(101, "https://storage-c.example.com/m/x.c2pa")), new)
                    advance(86400)
                    re = ch.send(c.functions.execute(ident, 0 + n), 3)
                    rows.append(("execute (after W)", "-", 0, re.gasUsed))
            # immediate mode for comparison
        salt = keccak(b"immediate")
        r = ch.send(c.functions.register(salt, body(1, "https://storage-a.example.org/m/y.c2pa"), gs, 0, True), owner)
        rows.append(("register (W = 0)", "-", 0, r.gasUsed))
        ident = bytes(c.functions.idOf(ch.accounts[owner], salt).call())
        rr = ch.send(c.functions.propose(ident, body(2, "https://storage-b.example.net/m/y.c2pa")), owner)
        rows.append(("propose (immediate)", "-", 0, rr.gasUsed))
    finally:
        proc.send_signal(signal.SIGTERM)
        proc.wait()
    with open(RES / "gas_registry.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["operation", "mode", "pending", "gas_used"])
        w.writerows(rows)
    for r in rows:
        print(f"{r[0]:26s} {r[1]:10s} n={r[2]:2d}  {r[3]:>9,d}")


if __name__ == "__main__":
    main()
