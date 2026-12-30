"""Squatting a soft-binding key, end to end: from the distributed image to the reader's decision.

squat.py showed (scenario B) that an attacker who computes the PDQ value of a published image can register
that key first, and that the attacker's manifest, once handed to the reader, passes validation for the
re-compressed (b) and down-scaled (c) images. This script runs the whole path for the same 20 victims:

  1  the attacker registers key = keccak(PDQ value of the published image) on ManifestIndex (Anvil),
     pointing to its own manifest (signed with the c2pa-python test credential, carrying the victim's label
     and PDQ value); the victim's later register() for the same key reverts
  2  the reader computes the PDQ value of the distributed image (b)/(c) itself
  3  exact-match lookup: index.get(keccak(PDQ)) on the chain
  4  fetch the manifest from the URL in the entry and check its hash against the entry
  5  validate with c2pa-python (only assertion.dataHash.mismatch tolerated, signer trusted) and check that the
     soft-binding value in the manifest is within 31 bits of the image's PDQ value

For comparison, a nearest-neighbour index (keys kept as PDQ values, nearest key within tau bits) is also
evaluated for tau = 31 and 48 in step 3. Output: results/squat_e2e.csv, results/squat_e2e.json
"""
from __future__ import annotations

import base64
import csv
import io
import json
import os
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

import c2pa
import numpy as np
from eth_utils import keccak

from eth_index import Chain

ROOT = Path(__file__).resolve().parents[1]
RES = ROOT / "results"
E2E = ROOT / "e2e"
sys.path.insert(0, str(E2E))
from build_dataset import SB_ALG, decode, make_signer, pdq_bits  # noqa: E402
from jpeg_jumbf import strip  # noqa: E402
from run_e2e import Verifier  # noqa: E402

ANVIL = shutil.which("anvil") or os.path.expanduser("~/.foundry/bin/anvil")
PORT = 8551
IDX = ROOT / "contracts" / "out" / "ManifestIndex.sol" / "ManifestIndex.json"
OWNER, ATTACKER = 1, 2
N_VICTIMS = 20


def ham(a: np.ndarray, b: np.ndarray) -> int:
    return int(np.unpackbits(a ^ b).sum())


def main():
    cat = json.loads((E2E / "data" / "catalog.json").read_text())
    regs = cat["registered"]
    victims = regs[:N_VICTIMS]
    dist = {d["name"]: d for d in cat["distributed"]}
    signer = make_signer()
    ctx = c2pa.Context.from_dict({"builder": {"thumbnail": {"enabled": False}}})
    attacker_img = strip((E2E / "data" / regs[-25]["signed"]).read_bytes())[0]

    # attacker's manifests, one per victim, kept at the attacker's storage
    storage, evil = {}, {}
    for i, r in enumerate(victims):
        man = {"label": r["label"], "claim_generator_info": [{"name": "attacker", "version": "1"}], "title": "x",
               "assertions": [
                   {"label": "c2pa.actions", "data": {"actions": [{"action": "c2pa.created",
                    "digitalSourceType": "http://cv.iptc.org/newscodes/digitalsourcetype/digitalCapture"}]}},
                   {"label": "c2pa.soft-binding", "data": {"alg": SB_ALG, "blocks": [
                       {"scope": {}, "value": base64.b64encode(bytes.fromhex(r["soft_binding"])).decode()}]}}]}
        store = bytes(c2pa.Builder(json.dumps(man), context=ctx).sign(signer, "image/jpeg",
                                                                      io.BytesIO(attacker_img), io.BytesIO()))
        url = f"https://evil.example/{i}.c2pa"
        storage[url] = store
        evil[r["label"]] = (keccak(store), url)

    proc = subprocess.Popen([ANVIL, "--port", str(PORT), "--silent"], stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)
    time.sleep(2)
    rows = []
    try:
        ch = Chain(f"http://127.0.0.1:{PORT}")
        idx, _ = ch.deploy(IDX)
        victim_reverted = 0
        for r in victims:
            k = keccak(bytes.fromhex(r["soft_binding"]))   # computed from the published image
            h, url = evil[r["label"]]
            tx = idx.functions.register(k, h, url).transact({"from": ch.accounts[ATTACKER]})
            assert ch.w3.eth.wait_for_transaction_receipt(tx).status == 1
            try:
                idx.functions.register(k, keccak(b"victim"), "https://storage-a.example.org/v.c2pa").call(
                    {"from": ch.accounts[OWNER]})
            except Exception:
                victim_reverted += 1
        keys_pdq = [np.frombuffer(bytes.fromhex(r["soft_binding"]), np.uint8) for r in victims]
        for r in victims:
            for var in "bc":
                d = dist[f"{r['name']}.{var}"]
                x = (E2E / "data" / d["path"]).read_bytes()
                q = pdq_bits(decode(x))                                   # step 2
                row = dict(victim=r["name"], variant=var, pdq_dist_to_key=ham(q, keys_pdq[victims.index(r)]))
                # step 3, exact match on the chain
                found = idx.functions.get(keccak(q.tobytes())).call()
                targets = {"exact": (found[0], found[4]) if found[1] != "0x" + "0" * 40 else None}
                # step 3, nearest-neighbour index (for comparison)
                dd = [ham(q, kp) for kp in keys_pdq]
                jn = int(np.argmin(dd))
                for tau in (31, 48):
                    targets[f"nn{tau}"] = evil[victims[jn]["label"]] if dd[jn] <= tau else None
                for name, tgt in targets.items():
                    if tgt is None:
                        row[name] = "not_found"
                        continue
                    h, url = tgt
                    store = storage[url]                                  # step 4
                    if keccak(store) != bytes(h):
                        row[name] = "hash_mismatch"
                        continue
                    label = next(lb for lb, v in evil.items() if v[1] == url)   # the manifest's own label
                    v = Verifier(cat)
                    ok, why = v.c2pa_ok(d, label, store, x)               # step 5
                    if not ok:
                        row[name] = f"rejected:{why}"
                        continue
                    _, sb = v.manifest_meta(label, store, x)
                    row[name] = "accepted" if ham(sb, q) <= 31 else "binding_mismatch"
                rows.append(row)
    finally:
        proc.send_signal(signal.SIGTERM)
        proc.wait()

    with open(RES / "squat_e2e.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    out = dict(victims=N_VICTIMS, attacker_registered=N_VICTIMS, victim_register_reverted=victim_reverted)
    for var in "bc":
        rs = [r for r in rows if r["variant"] == var]
        out[var] = {m: {s: sum(r[m] == s for r in rs) for s in sorted({r[m] for r in rs})}
                    for m in ("exact", "nn31", "nn48")}
        out[var]["pdq_dist_median"] = float(np.median([r["pdq_dist_to_key"] for r in rs]))
    (RES / "squat_e2e.json").write_text(json.dumps(out, indent=1, ensure_ascii=False))
    print(json.dumps(out, indent=1, ensure_ascii=False))


if __name__ == "__main__":
    main()
