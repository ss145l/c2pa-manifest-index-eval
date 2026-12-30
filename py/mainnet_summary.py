"""Summarise results/mainnet/ (from mainnet_observe.py) into results/mainnet/summary.json."""
from __future__ import annotations

import json
import statistics as st
import sys
from pathlib import Path

import numpy as np
import pandas as pd

D = Path(sys.argv[1] if len(sys.argv) > 1 else Path(__file__).resolve().parents[1] / "results" / "mainnet")


def q(x, p):
    return float(np.quantile(np.asarray(x, float), p)) if len(x) else None


def main():
    out = {}
    lag = pd.read_csv(D / "lag.csv")
    lag["ok"] = lag.error.isna()
    t0, t1 = lag.t.min(), lag.t.max()
    out["window"] = dict(start_utc=pd.to_datetime(t0, unit="s").isoformat(), end_utc=pd.to_datetime(t1, unit="s").isoformat(),
                         minutes=round((t1 - t0) / 60, 1), rounds=int(lag["round"].nunique()))
    ok = lag[lag.ok].copy()
    best = ok.groupby("round").latest.max().rename("best")
    bestf = ok.groupby("round").finalized.max().rename("bestf")
    ok = ok.join(best, on="round").join(bestf, on="round")
    ok["behind"] = ok.best - ok.latest
    ok["behind_f"] = ok.bestf - ok.finalized
    eps = {}
    for n, g in lag.groupby("endpoint"):
        gg = ok[ok.endpoint == n]
        errs = g[~g.ok].error.str.split(":").str[0].value_counts().to_dict()
        eps[n] = dict(samples=int(len(g)), error_rate=round(1 - g.ok.mean(), 4), errors=errs,
                      behind_ge1=round(float((gg.behind >= 1).mean()), 4) if len(gg) else None,
                      behind_ge2=round(float((gg.behind >= 2).mean()), 4) if len(gg) else None,
                      behind_max=int(gg.behind.max()) if len(gg) else None,
                      finalized_behind_median=float(gg.behind_f.median()) if len(gg) else None,
                      finalized_behind_max=int(gg.behind_f.max()) if len(gg) else None,
                      rtt_ms_median=round(float(gg.rtt_ms.median()), 1) if len(gg) else None)
    out["endpoints"] = eps
    allr = lag.join(best, on="round")
    # a sample is "not up to date" if it failed or its latest block is >= 2 behind the best of the round
    stale = (~allr.ok) | ((allr.best - allr.latest) >= 2)
    out["p_all_endpoints"] = dict(failed_or_behind2=round(float(stale.mean()), 4), failed=round(float((~allr.ok).mean()), 4),
                                  behind2_of_ok=round(float(((ok.behind >= 2)).mean()), 4))
    fin = pd.read_csv(D / "finality.csv")
    if len(fin):
        m = fin.finality_delay_s / 60
        out["finality"] = dict(blocks=int(len(fin)), min_min=round(float(m.min()), 2), median_min=round(float(m.median()), 2),
                               p95_min=round(q(m, .95), 2), max_min=round(float(m.max()), 2),
                               events=int(fin.finalized_seen.nunique()),
                               seen_delay_s_median=round(float(fin.seen_delay_s.median()), 1),
                               seen_delay_s_min=round(float(fin.seen_delay_s.min()), 1))
        bl = sorted(fin.block)
        out["finality"]["first_block"], out["finality"]["last_block"] = int(bl[0]), int(bl[-1])
    # block production: missed slots between consecutive seen blocks
    seen = ok.drop_duplicates("latest").sort_values("latest")
    gaps = np.diff(seen.latest_ts.values)[np.diff(seen.latest.values) == 1]
    out["block_interval"] = dict(pairs=int(len(gaps)), share_12s=round(float((gaps == 12).mean()), 4) if len(gaps) else None,
                                 max_s=int(gaps.max()) if len(gaps) else None)
    pr = pd.read_csv(D / "proofs.csv")
    out["proof_success_by_endpoint"] = pr.groupby("endpoint").ok.mean().round(3).to_dict()
    pok = pr[pr.ok == 1]
    tg = {}
    for n, g in pok.groupby("target"):
        tg[n] = dict(samples=int(len(g)), account_nodes_median=float(g.account_nodes.median()),
                     account_bytes_median=float(g.account_bytes.median()), storage_bytes_median=float(g.storage_bytes.median()),
                     total_bytes_median=float(g.total_bytes.median()), total_bytes_min=int(g.total_bytes.min()),
                     total_bytes_max=int(g.total_bytes.max()), verify_ms_median=round(float(g.verify_ms.median()), 2),
                     fetch_ms_median=round(float(g.fetch_ms.median()), 0), fetch_ms_p95=round(q(g.fetch_ms, .95), 0))
    out["proofs"] = tg
    out["proof_fetch_ms_by_endpoint"] = pok.groupby("endpoint").fetch_ms.median().round(0).to_dict()
    roots = [json.loads(l) for l in (D / "roots.jsonl").read_text().splitlines() if l.strip()]
    out["state_roots"] = dict(rounds=len(roots), all_agree=all(r["agree"] == r["asked"] for r in roots),
                              asked_median=st.median(r["asked"] for r in roots) if roots else None)
    (D / "summary.json").write_text(json.dumps(out, indent=1, ensure_ascii=False))
    print(json.dumps(out, indent=1, ensure_ascii=False))


if __name__ == "__main__":
    main()
