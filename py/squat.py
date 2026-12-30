"""H2-5: squatting and front-running on a first-come Ethereum index, and what a reader then accepts.

On a fresh Anvil chain with automine off, for each of the 320 registered manifests of the end-to-end
data set (e2e/data/catalog.json):
  A  ManifestIndex, key = keccak(manifest label). The registrant's register() waits in the public
     mempool; the attacker reads it with txpool_content, copies the key, and sends its own register()
     with a higher priority fee. One block is mined.
  B  ManifestIndex, key = keccak(PDQ soft-binding value). The attacker needs no mempool: anyone who has
     the published image can compute the key, so the attacker registers it first.
  C  ManifestCommit, key = keccak(owner, salt). The attacker copies salt and body from the mempool and
     outbids, as in A.
  0  Control: A without an attacker.
Then, for 20 victims, the attacker's own manifest (signed with a trusted credential, carrying the
victim's label and the victim's PDQ value, made over a different image) is checked by the reader of
e2e/run_e2e.py against the victim's distributed images (a)(b)(c).
Also: the share of distributed images whose PDQ value equals the registered value exactly, i.e. that an
exact-match key could find without a nearest-neighbour search.

Output: results/squat.csv, results/squat_summary.json
"""
from __future__ import annotations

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
from build_dataset import SB_ALG, make_signer  # noqa: E402
from jpeg_jumbf import strip  # noqa: E402
from run_e2e import Verifier  # noqa: E402

ANVIL = shutil.which("anvil") or os.path.expanduser("~/.foundry/bin/anvil")
PORT = 8550
IDX = ROOT / "contracts" / "out" / "ManifestIndex.sol" / "ManifestIndex.json"
COM = ROOT / "contracts" / "out" / "ManifestCommit.sol" / "ManifestCommit.json"
GWEI = 10 ** 9
OWNER, ATTACKER = 1, 2


def rpc(ch, method, params=None):
    r = ch.w3.provider.make_request(method, params or [])
    if "error" in r:
        raise RuntimeError(r["error"])
    return r.get("result")


def send(ch, fn, sender, tip_gwei):
    # A front-runner outbids on both the tip and the fee cap (Anvil orders its pool by the fee cap).
    return fn.transact({"from": ch.accounts[sender], "maxPriorityFeePerGas": tip_gwei * GWEI,
                        "maxFeePerGas": (100 + 20 * tip_gwei) * GWEI, "gas": 400_000})


def pending_calls(ch, contract):
    """What an attacker watching the public mempool sees: decoded calls to `contract`."""
    pool = rpc(ch, "txpool_content")["pending"]
    out = []
    for by_nonce in pool.values():
        for tx in by_nonce.values():
            if tx["to"] and tx["to"].lower() == contract.address.lower():
                fn, args = contract.decode_function_input(tx["input"])
                out.append((fn.fn_name, args))
    return out


def status(ch, h):
    return ch.w3.eth.get_transaction_receipt(h).status


def main():
    cat = json.loads((E2E / "data" / "catalog.json").read_text())
    regs = cat["registered"]
    stores = {r["label"]: (E2E / "data" / r["store"]).read_bytes() for r in regs}
    proc = subprocess.Popen([ANVIL, "--port", str(PORT), "--silent", "--order", "fees"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(2)
    rows = []
    try:
        ch = Chain(f"http://127.0.0.1:{PORT}")
        idx, _ = ch.deploy(IDX)
        com, _ = ch.deploy(COM)
        rpc(ch, "evm_setAutomine", [False])
        evil_hash, evil_url = keccak(b"attacker manifest"), "https://evil.example/m.c2pa"
        for i, r in enumerate(regs):
            label, h = r["label"], keccak(stores[r["label"]])
            url = f"https://storage-a.example.org/manifests/{label[9:]}.c2pa"
            k_label = keccak(label.encode())
            k_pdq = keccak(bytes.fromhex(r["soft_binding"]) + i.to_bytes(4, "big"))  # unique per manifest

            # 0: control
            k0 = keccak(b"control" + k_label)
            t0 = send(ch, idx.functions.register(k0, h, url), OWNER, 1)
            rpc(ch, "evm_mine")
            rows.append(dict(scenario="0", key="label (no attacker)", i=i, owner_ok=status(ch, t0), attacker_ok="",
                             registrant=idx.functions.get(k0).call()[1] == ch.accounts[OWNER]))

            # A: front-running a label key
            ta = send(ch, idx.functions.register(k_label, h, url), OWNER, 1)
            seen = [a for n, a in pending_calls(ch, idx) if n == "register"]
            tx_att = send(ch, idx.functions.register(seen[0]["key"], evil_hash, evil_url), ATTACKER, 5)
            rpc(ch, "evm_mine")
            rows.append(dict(scenario="A", key="manifest label", i=i, owner_ok=status(ch, ta),
                             attacker_ok=status(ch, tx_att),
                             registrant=idx.functions.get(k_label).call()[1] == ch.accounts[OWNER]))

            # B: squatting a soft-binding key before the registrant (no mempool needed)
            tb_att = send(ch, idx.functions.register(k_pdq, evil_hash, evil_url), ATTACKER, 1)
            rpc(ch, "evm_mine")
            tb = send(ch, idx.functions.register(k_pdq, h, url), OWNER, 1)
            rpc(ch, "evm_mine")
            rows.append(dict(scenario="B", key="PDQ soft-binding value", i=i, owner_ok=status(ch, tb),
                             attacker_ok=status(ch, tb_att),
                             registrant=idx.functions.get(k_pdq).call()[1] == ch.accounts[OWNER]))

            # C: front-running a self-certifying key
            salt = keccak(b"salt" + k_label)
            body = json.dumps({"label": label, "urls": [url], "hash": h.hex(), "version": 1}).encode()
            tc = send(ch, com.functions.commit(salt, body), OWNER, 1)
            seen = [a for n, a in pending_calls(ch, com) if n == "commit"]
            tc_att = send(ch, com.functions.commit(seen[0]["salt"], b'{"evil":1}'), ATTACKER, 5)
            rpc(ch, "evm_mine")
            k_owner = com.functions.keyOf(ch.accounts[OWNER], salt).call()
            rows.append(dict(scenario="C", key="keccak(owner, salt)", i=i, owner_ok=status(ch, tc),
                             attacker_ok=status(ch, tc_att),
                             registrant=com.functions.commitmentOf(k_owner).call() == keccak(body)))
    finally:
        proc.send_signal(signal.SIGTERM)
        proc.wait()

    # What the reader accepts once the attacker owns the entry (20 victims)
    ver = Verifier(cat)
    signer = make_signer()
    ctx = c2pa.Context.from_dict({"builder": {"thumbnail": {"enabled": False}}})
    attacker_img = strip((E2E / "data" / regs[-25]["signed"]).read_bytes())[0]  # an image the attacker owns
    dist = {d["name"]: d for d in cat["distributed"]}
    reader_rows = []
    for r in regs[:20]:
        man = {"label": r["label"], "claim_generator_info": [{"name": "attacker", "version": "1"}], "title": "x",
               "assertions": [
                   {"label": "c2pa.actions", "data": {"actions": [{"action": "c2pa.created",
                    "digitalSourceType": "http://cv.iptc.org/newscodes/digitalsourcetype/digitalCapture"}]}},
                   {"label": "c2pa.soft-binding", "data": {"alg": SB_ALG, "blocks": [
                       {"scope": {}, "value": __import__("base64").b64encode(bytes.fromhex(r["soft_binding"])).decode()}]}}]}
        out = io.BytesIO()
        evil_store = bytes(c2pa.Builder(json.dumps(man), context=ctx).sign(signer, "image/jpeg",
                                                                           io.BytesIO(attacker_img), out))
        same_label = json.loads(c2pa.Reader("image/jpeg", io.BytesIO(out.getvalue())).json())["active_manifest"] == r["label"]
        for var in "abc":
            d = dist[f"{r['name']}.{var}"]
            x = (E2E / "data" / d["path"]).read_bytes()
            v = Verifier(cat)  # fresh cache: the attacker's manifest reuses the victim's label
            ok, why = v.c2pa_ok(d, r["label"], evil_store, x)
            _, sb = v.manifest_meta(r["label"], evil_store, x) if ok else (None, None)
            q = np.frombuffer(bytes.fromhex(d["pdq"]), np.uint8)
            bind = ok and int(np.unpackbits(sb ^ q).sum()) <= 31
            reader_rows.append(dict(victim=r["name"], variant=var, same_label=same_label, c2pa_ok=ok,
                                    failures=why, binding_ok=bind, accepted=bool(ok and bind)))

    exact = {}
    sb = {r["label"]: r["soft_binding"] for r in regs}
    for var in "abc":
        ds = [d for d in cat["distributed"] if d["cls"] == "reg" and d["variant"] == var]
        exact[var] = sum(d["pdq"] == sb[d["true_label"]] for d in ds) / len(ds)

    with open(RES / "squat.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    summ = {}
    for sc in "0ABC":
        rs = [r for r in rows if r["scenario"] == sc]
        summ[sc] = dict(key=rs[0]["key"], n=len(rs), owner_tx_ok=sum(r["owner_ok"] == 1 for r in rs),
                        attacker_tx_ok=sum(r["attacker_ok"] == 1 for r in rs),
                        owner_holds_entry=sum(bool(r["registrant"]) for r in rs))
    rd = {var: dict(n=sum(1 for r in reader_rows if r["variant"] == var),
                    accepted=sum(r["accepted"] for r in reader_rows if r["variant"] == var),
                    same_label=sum(r["same_label"] for r in reader_rows if r["variant"] == var),
                    failures=sorted({r["failures"] for r in reader_rows if r["variant"] == var and r["failures"]}))
          for var in "abc"}
    out = dict(chain=summ, reader=rd, exact_key_lookup_share=exact)
    (RES / "squat_summary.json").write_text(json.dumps(out, indent=1, ensure_ascii=False))
    print(json.dumps(out, indent=1, ensure_ascii=False))


if __name__ == "__main__":
    main()
