"""Baseline experiments: results that follow from the model, checked against what the implementation measured.

  1. recovery = 1 - p^k (independent stuck responders)              <- results/summary.json (model_fit)
  2. HTTP reflection time: first of k mirrors syncing every DELTA s   F(t) = 1 - (1 - t/DELTA)^k
                                                                      <- results/summary.json (reflection)
  3. time at which the own Ethereum node overtakes HTTP = first t at which the measured finality-delay CDF
     exceeds 1 - p^k                                                  <- results/boundary.csv, eth_cache.pkl
  4. operator outage: strict HTTP lookups fail exactly when the outage is at least T
                                                                      <- results/summary.json (e4)
  5. misattribution under a fallback rule: closed form vs simulation  <- results/corr_meta.json
Output: results/baseline.json
"""
from __future__ import annotations

import json
import pickle
from pathlib import Path

import numpy as np
import pandas as pd

RES = Path(__file__).resolve().parents[1] / "results"


def main():
    s = json.loads((RES / "summary.json").read_text())
    out = {"model_fit": s["model_fit"]}
    refl = []
    for name, (med, p95) in s["reflection"].items():
        if not name.startswith("HTTP delta="):
            continue
        d = int(name.split("delta=")[1].split("s")[0])
        k = int(name.split("k=")[1])
        refl.append(dict(delta=d, k=k, median=round(med, 1), median_theory=round(d * (1 - 0.5 ** (1 / k)), 1),
                         p95=round(p95, 1), p95_theory=round(d * (1 - 0.05 ** (1 / k)), 1)))
    out["reflection"] = refl
    meta = pickle.load(open(RES / "eth_cache.pkl", "rb"))["meta"]
    delays = np.array([meta["boundary_slots"][j] * 12 for j in sorted(meta["boundary_slots"])]) / 60
    grid = np.arange(0, 30.01, 0.5)
    cdf = np.array([(delays <= t).mean() for t in grid])
    cross = []
    for _, r in pd.read_csv(RES / "boundary.csv").iterrows():
        above = cdf > r.plateau_http
        pred = float(grid[np.argmax(above)]) if above.any() else None
        meas = None if pd.isna(r.t_star_min) else float(r.t_star_min)
        cross.append(dict(p=r.p, k=int(r.k), measured_min=meas, predicted_min=pred))
    out["crossover"] = cross
    out["crossover_agree"] = sum(c["measured_min"] == c["predicted_min"] for c in cross)
    out["finality_min"] = dict(min=float(delays.min()), median=float(np.median(delays)), max=float(delays.max()),
                               n=int(len(delays)))
    out["outage"] = [dict(T=e["T"], outage_s=e["outage_s"], ok=e["strict_lookup_ok"],
                          predicted_ok=e["outage_s"] < e["T"]) for e in s["e4"]]
    out["outage_agree"] = sum(o["ok"] == o["predicted_ok"] for o in out["outage"])
    if (RES / "corr_meta.json").exists():
        cm = json.loads((RES / "corr_meta.json").read_text())
        out["corr_closed_form_vs_sim"] = dict(max_abs_diff_mis=cm["max_abs_diff_mis"],
                                              max_abs_diff_rec=cm["max_abs_diff_rec"], reps=cm["reps"])
    (RES / "baseline.json").write_text(json.dumps(out, indent=1, ensure_ascii=False))
    print(json.dumps({k: v for k, v in out.items() if k not in ("crossover", "outage")}, indent=1, ensure_ascii=False))
    print("crossover agree", out["crossover_agree"], "/", len(cross), "; outage agree", out["outage_agree"], "/",
          len(out["outage"]))


if __name__ == "__main__":
    main()
