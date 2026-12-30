"""Confidence intervals with the video as the resampling unit (frames of one video are not independent).

run_corr.py resamples distributed images. The 87 registered video frames come from 4 videos, and the
misattribution rate differs strongly between videos (Table 9), so an image-level bootstrap understates the
uncertainty. Here the per-image exact rates of run_corr.py are recomputed and resampled by video:
  cluster bootstrap: draw 4 videos with replacement, pool all their frames, B = 2000 (also reports how
  many distinct resampled values exist, since only 4^4 = 256 ordered draws are possible).
Rows: registered video frames (b) at tau = 48 and 31 with N = 3, every c, both rules, and the
near-duplicate images (b) at tau = 31 (fallback and hold, c = 0). Output: results/video_ci.csv
"""
from __future__ import annotations

import csv
import json

import numpy as np

import run_corr as R

B = 2000


def per_image(cat, D, order, dtop, code, bind, tau, N, c, rule):
    elig = (dtop <= tau) & (np.arange(R.TOP)[None, :] < N)
    cm = np.where(elig, np.where((code <= 2) & (bind > tau), R.FAIL_BIND, code), 0)
    return np.array([R.exact_rates([cd for cd in cm[i] if cd], R.F, c, rule) if elig[i].any() else (0.0, 0.0)
                     for i in range(len(cat["distributed"]))])


def main():
    cat = json.loads((R.DATA / "catalog.json").read_text())
    dist = cat["distributed"]
    D, order, dtop, code, bind, labels = R.candidate_codes(cat)
    grp = np.array([R.group_of(d) for d in dist])
    var = np.array([d["variant"] for d in dist])
    vid = np.array([d.get("video") or "" for d in dist])
    rng = np.random.default_rng(20261226)
    rows = []
    cases = [("reg-video", tau, 3, c, rule) for tau in (48, 31) for c in R.CS for rule in ("fallback", "hold")]
    cases += [("near", 31, 3, 0.0, "fallback"), ("near", 31, 3, 0.0, "hold")]
    for g, tau, N, c, rule in cases:
        ex = per_image(cat, D, order, dtop, code, bind, tau, N, c, rule)
        idx = np.where((grp == g) & (var == "b"))[0]
        vids = sorted(set(vid[idx]))
        sums = np.array([ex[idx[vid[idx] == v], 1].sum() for v in vids])
        cnts = np.array([(vid[idx] == v).sum() for v in vids])
        draw = rng.integers(len(vids), size=(B, len(vids)))
        m = sums[draw].sum(1) / cnts[draw].sum(1)
        img = rng.integers(len(idx), size=(B, len(idx)))
        mi = ex[idx, 1][img].mean(1)
        rows.append(dict(group=g, variant="b", tau=tau, N=N, c=c, rule=rule, n_img=len(idx), n_videos=len(vids),
                         misrecovered=float(ex[idx, 1].mean()),
                         img_lo=float(np.quantile(mi, .025)), img_hi=float(np.quantile(mi, .975)),
                         video_lo=float(np.quantile(m, .025)), video_hi=float(np.quantile(m, .975)),
                         per_video="; ".join(f"{v}={s / n:.4f}" for v, s, n in zip(vids, sums, cnts)),
                         distinct_resampled_values=int(len(np.unique(np.round(m, 6))))))
    with open(R.RES / "video_ci.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    for r in rows:
        print(r)


if __name__ == "__main__":
    main()
