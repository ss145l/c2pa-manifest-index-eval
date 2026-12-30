#!/usr/bin/env python3
"""Recover the C2PA manifest of an image whose embedded manifest was removed, from the index on
Ethereum mainnet, using only public RPCs and the storage location the index points to.

  1 match     compute the image's PDQ value; candidate keys are the registered keys (from the
              ManifestIndex Registered logs) within Hamming distance tau
  2 index     verified read of the nearest candidate's entry (state proofs against a finalized
              state root that two RPCs report alike)
  3 fetch     download the manifest store from the URL in the entry
  4 verify    keccak256(store) must equal the hash in the entry; put the store back into the image
              and validate it with c2pa-python (trusting the test CA of e2e/)
  5 attach    report the manifest as the image's

Usage: python3 retrieve.py samples/sns/sample01.jpg [more images]   (or --all for samples/sns/*)
       --deployments run/deployments.json  --tau 31
Needs: c2pa-python, pdqhash, opencv-python-headless, numpy, eth-utils, rlp, trie
"""
from __future__ import annotations

import argparse
import io
import json
import sys
import urllib.request
from pathlib import Path

import c2pa
import cv2
import numpy as np
import pdqhash
from eth_utils import keccak

from reader import ENDPOINTS, TOPIC_REGISTERED, agreed_finalized, logs, read_index

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "e2e"))
from jpeg_jumbf import insert  # noqa: E402


def pdq(path: Path) -> int:
    bgr = cv2.imdecode(np.frombuffer(path.read_bytes(), np.uint8), cv2.IMREAD_COLOR)
    h, _ = pdqhash.compute(cv2.cvtColor(bgr, cv2.COLOR_BGR2RGB))
    return int.from_bytes(np.packbits(h.astype(np.uint8)).tobytes(), "big")


def fetch(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "c2pa-manifest-index-eval/1.0"})
    with urllib.request.urlopen(req, timeout=20) as r:
        return r.read()


def main(a):
    dep = json.loads(Path(a.deployments).read_text())
    eps = dict(ENDPOINTS) if not a.endpoints else json.loads(Path(a.endpoints).read_text())
    block, root, _ = agreed_finalized(eps)
    idx = dep["ManifestIndex"]["address"]
    ctx = c2pa.Context.from_dict({"trust": {"trust_anchors": (HERE.parent / "e2e" / "test_intermediate_ca.pem").read_text()}})
    keys, src = None, None
    for n, u in eps.items():  # stage 1 candidates: any RPC that serves the logs
        try:
            keys = sorted({ev["topics"][1] for ev in logs(u, idx, TOPIC_REGISTERED, dep["ManifestIndex"]["block"], block)})
            src = n
            break
        except Exception:
            continue
    if keys is None:
        sys.exit("no RPC returned the Registered logs")
    print(f"finalized block {block}; {len(keys)} registered keys (logs from {src})")
    images = sorted((HERE / "samples" / "sns").glob("*.jpg")) if a.all else [Path(p) for p in a.images]
    results = []
    for img in images:
        h = pdq(img)
        dist = sorted((bin(h ^ int(k, 16)).count("1"), k) for k in keys)
        row = dict(image=img.name, nearest_distance=dist[0][0] if dist else None)
        cand = [k for d, k in dist if d <= a.tau]
        if not cand:
            row["outcome"] = "no_candidate"
            results.append(row)
            print(row)
            continue
        key = bytes.fromhex(cand[0][2:])
        entry = None
        for n, u in eps.items():  # stage 2: the first RPC whose proofs verify
            try:
                entry, size = read_index(u, idx, key, block, root)
                row.update(index_rpc=n, proof_bytes=size)
                break
            except Exception:
                continue
        if entry is None:
            row["outcome"] = "fail_index"
        else:
            row.update(version=entry.version, url=entry.urls[0])
            try:
                store = fetch(entry.urls[0])
            except Exception as e:
                row["outcome"] = f"fail_storage ({type(e).__name__})"
                results.append(row)
                print(row)
                continue
            if keccak(store) != entry.manifest_hash:
                row["outcome"] = "fail_verify (hash)"
            else:
                r = c2pa.Reader("image/jpeg", io.BytesIO(img.read_bytes()), manifest_data=store, context=ctx)
                label = json.loads(r.json())["active_manifest"]
                st = json.loads(r.detailed_json())["manifests"][label]["assertion_store"]
                start = st["c2pa.hash.data"]["exclusions"][0]["start"]
                full = insert(img.read_bytes(), store, start)
                r = c2pa.Reader("image/jpeg", io.BytesIO(full), context=ctx)
                fails = json.loads(r.json())["validation_results"]["activeManifest"]["failure"]
                state = r.get_validation_state()
                row.update(validation=state, title=json.loads(r.json())["manifests"][label]["title"])
                row["outcome"] = "recovered" if state == "Trusted" and not fails else "fail_verify (c2pa)"
        results.append(row)
        print(row)
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "retrieve.json").write_text(json.dumps(dict(block=block, root="0x" + root.hex(), results=results),
                                                  indent=1, ensure_ascii=False) + "\n")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("images", nargs="*")
    ap.add_argument("--all", action="store_true")
    ap.add_argument("--deployments", default=str(HERE / "run" / "deployments.json"))
    ap.add_argument("--tau", type=int, default=31)
    ap.add_argument("--endpoints")
    ap.add_argument("--out", default=str(HERE.parent / "results" / "mainnet_index"))
    main(ap.parse_args())
