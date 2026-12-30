"""Matching stage with an invisible watermark instead of the PDQ fingerprint.

Each registered original gets a DWT-DCT-SVD watermark carrying its own 32-bit identifier and a 32-bit
check value (wm.py, strength 72), then is stored as JPEG quality 95: that file plays the role of
variant (a). (b) and (c) are made from it exactly as in build_dataset.py. Images without a manifest
(BSDS500 test images and the unregistered burst frames) are the same files as in the PDQ experiment
and carry no watermark. A candidate is accepted only if the check value matches, so the watermark
gives at most one candidate per image.

Output: results/wm_matching.csv (one row per image) and a summary on stdout.
Usage: python3 wm_experiment.py [--data data2 --out wm_matching2.csv]
"""
from __future__ import annotations

import csv
import json
from collections import defaultdict
from pathlib import Path

import cv2
import numpy as np

import wm
from build_dataset import decode, jpeg_bytes, variant_b, variant_c

HERE = Path(__file__).resolve().parent
DATA = HERE / "data"
RES = HERE.parent / "results"
STRENGTH = 72


def main(DATA=DATA, out="wm_matching.csv"):
    cat = json.loads((DATA / "catalog.json").read_text())
    regs = cat["registered"]
    rows = []
    for i, r in enumerate(regs):
        ident = 0x10000 + i
        orig = decode((DATA / "dist" / f"{r['name']}.a.jpg").read_bytes())  # pixels of the unsigned original
        marked = wm.embed(orig, ident, STRENGTH)
        a = jpeg_bytes(marked, 95)
        p = wm.psnr(orig, decode(a))
        for var, data in (("a", a), ("b", variant_b(a)), ("c", variant_c(a))):
            got, scale = wm.decode(decode(data), STRENGTH)
            rows.append(dict(name=f"{r['name']}.{var}", cls="reg-video" if r["name"].startswith("video-") else "reg-bsds",
                             variant=var, ok=int(got == ident), wrong=int(got is not None and got != ident),
                             scale=scale or "", psnr=round(p, 2), video=r.get("video") or ""))
    for d in cat["distributed"]:
        if d["cls"] in ("neg", "near"):
            got, scale = wm.decode(decode((DATA / d["path"]).read_bytes()), STRENGTH)
            rows.append(dict(name=d["name"], cls=d["cls"], variant=d["variant"], ok=0, wrong=int(got is not None),
                             scale=scale or "", psnr="", video=d.get("video") or ""))
    with open(RES / out, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    agg = defaultdict(lambda: [0, 0, 0])
    for r in rows:
        k = (r["cls"], r["variant"])
        agg[k][0] += 1
        agg[k][1] += r["ok"]
        agg[k][2] += r["wrong"]
    for k in sorted(agg):
        n, ok, wrong = agg[k]
        print(f"{k[0]:10s} {k[1]}  n={n:4d}  decoded own id {ok/n:6.3f}  accepted a wrong/any id {wrong/n:6.3f}")
    ps = [r["psnr"] for r in rows if r["variant"] == "a" and r["psnr"] != ""]
    print("PSNR of (a) against the unmarked original: median", round(float(np.median(ps)), 1), "min", round(min(ps), 1))


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default="data")
    ap.add_argument("--out", default="wm_matching.csv")
    a = ap.parse_args()
    main(HERE / a.data, a.out)
