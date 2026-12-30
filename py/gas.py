"""Measure the gas of registration and update on Anvil (receipt gasUsed = what the sender pays for).

Writes results/gas.csv. Two contracts are compared:
  ManifestIndex    : URLs kept in storage (readable by a light client through eth_getProof)
  ManifestIndexLog : only keccak(URLs) in storage, URLs in event logs (cheaper, but depends on log history)
"""
import csv
from pathlib import Path

from eth_utils import keccak

from eth_index import ARTIFACT, ARTIFACT_LOG, Chain

OUT = Path(__file__).resolve().parents[1] / "results"
OUT.mkdir(exist_ok=True)

UUID = "0b6e2a0c-1f7e-4c55-9d3a-6f1e2b7c9a10"
URL_A = f"https://storage-a.example.org/manifests/{UUID}.c2pa"   # 81 bytes
URL_B = f"https://storage-b.example.net/m/{UUID}.c2pa"            # 73 bytes
URL_SHORT = "ipfs://bafy-short-cid-x"                              # 23 bytes (inline string)


def run():
    ch = Chain()
    rows = []
    for name, art in (("ManifestIndex", ARTIFACT), ("ManifestIndexLog", ARTIFACT_LOG)):
        c, rc = ch.deploy(art)
        rows.append((name, "deploy", "-", 0, rc.gasUsed))
        for label, first, second in (
            ("1 URL (81 B) -> 1 URL (73 B)", URL_A, URL_B),
            ("1 URL (81 B) -> 2 URLs (155 B)", URL_A, URL_A + "\n" + URL_B),
            ("short (23 B) -> short (23 B)", URL_SHORT, URL_SHORT.replace("x", "y")),
        ):
            key = keccak(f"{name}|{label}".encode())
            r1 = ch.send(c.functions.register(key, keccak(b"m1"), first), 1)
            r2 = ch.send(c.functions.update(key, keccak(b"m1"), second, 2), 1)
            r3 = ch.send(c.functions.update(key, keccak(b"m1"), first, 3), 1)
            rows.append((name, "register", label, len(first.encode()), r1.gasUsed))
            rows.append((name, "update (1st)", label, len(second.encode()), r2.gasUsed))
            rows.append((name, "update (2nd)", label, len(first.encode()), r3.gasUsed))
    with open(OUT / "gas.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["contract", "operation", "case", "urls_bytes", "gas_used"])
        w.writerows(rows)
    for r in rows:
        print(f"{r[0]:18s} {r[1]:13s} {r[2]:32s} {r[3]:4d} B  {r[4]:>8,d} gas")


if __name__ == "__main__":
    run()
