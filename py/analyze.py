"""Summaries for the report: model fit, hypothesis tables, operator outage, reflection time, overheads."""
from __future__ import annotations

import json
import pickle
import time
from pathlib import Path

import numpy as np
import pandas as pd

from eth_index import finalized_block, SLOT_SECONDS
from http_index import Client, HttpEntry, Operator

RES = Path(__file__).resolve().parents[1] / "results"
DELTA = 300
df = pd.read_csv(RES / "mc_E1_E2_E3.csv")
meta = pickle.load(open(RES / "eth_cache.pkl", "rb"))["meta"]
bu = meta["bu"]
out = {}


def vis(mode, t):
    """Fraction of identifiers whose update is visible in `mode` t seconds after its block."""
    if mode == "latest":
        return np.ones(len(bu))
    return np.array([finalized_block(bu[j] + t // SLOT_SECONDS) >= bu[j] for j in sorted(bu)], float)


def model(row):
    p, k, t, meth = row.p, row.k, row.t, row.method
    fam = meth.split("-")[0]
    if fam == "HTTP":
        q = (1 - p) * min(1.0, t / DELTA)
        return 1 - (1 - q) ** k
    mode = meth.split("-")[1]
    v = vis(mode, t)
    if fam == "ETHfull":
        return v.mean()
    return np.mean(1 - (1 - (1 - p) * v) ** k)


# ---- 1. model fit on E1, old storage lost
e1 = df[df.exp == "E1"].copy()
lost = e1[e1.storage == "lost"].copy()
lost["model"] = lost.apply(model, axis=1)
lost["err"] = lost.recovered - lost.model
fit = lost.groupby(lost.method.str.split("-").str[0]).err.agg(
    max_abs=lambda s: s.abs().max(), rmse=lambda s: float(np.sqrt((s ** 2).mean())), cells="size")
out["model_fit"] = fit.round(4).to_dict(orient="index")
print("== model fit (old storage lost, E1) ==\n", fit.round(4))

# ---- 2. H2-2: does Ethereum depend on p once the update is final?
h22 = lost[(lost.t == 86400) & (lost.k == 3)].pivot_table(index="p", columns="method", values="recovered")
print("\n== recovery at t=24h, k=3, old storage lost ==\n", h22.round(3))
out["h22_t24h_k3"] = h22.round(3).to_dict()

# chart series: recovery vs t at p=.5, k=3
c1 = lost[(lost.p == .5) & (lost.k == 3)].pivot_table(index="t", columns="method", values="recovered")
out["chart_t"] = c1.round(4).reset_index().to_dict(orient="records")
print("\n== recovery vs t (p=.5, k=3, lost) ==\n", c1.round(3))

# chart series: model fit vs p at t=24h
c2 = lost[(lost.t == 86400) & lost.k.isin([1, 3, 8]) & lost.method.isin(["HTTP-T1h", "ETHlc-finalized"])]
out["chart_p"] = c2[["method", "p", "k", "recovered", "model"]].round(4).to_dict(orient="records")

# ---- 3. H2-1: old storage alive
alive = e1[(e1.storage == "alive")]
h21 = alive[(alive.k == 3) & alive.t.isin([300, 86400])].pivot_table(
    index=["method"], columns=["t", "p"], values="recovered")
print("\n== old storage alive: recovery (k=3) ==\n", h21.round(3).to_string())
out["h21"] = {f"{m}|{t}|{p}": round(v, 4) for (m), r in h21.iterrows() for (t, p), v in r.items()}
print("min recovery with old storage alive, per method:\n", alive.groupby("method").recovered.min().round(3))

# ---- 4. E2: adaptive policy
e2 = df[df.exp == "E2"]
c3 = e2[(e2.p == .5) & (e2.k == 1)].pivot_table(index="t", columns=["method", "policy"], values="recovered")
print("\n== E2 recovery (p=.5, k=1) ==\n", c3.round(3).to_string())
out["chart_adaptive"] = e2[(e2.p == .5) & (e2.k == 1) & (e2.policy == "adaptive")][
    ["method", "t", "recovered", "mean_queries"]].round(4).to_dict(orient="records")
q = e2[(e2.policy == "adaptive") & (e2.k == 1)].groupby(["method", "p"]).mean_queries.mean().unstack()
print("\nmean queries, adaptive, k=1:\n", q.round(2))
out["adaptive_queries"] = q.round(2).to_dict()

# ---- 5. E3 adversaries
e3a = df[df.exp == "E3a"]
t3a = e3a[(e3a.storage == "lost")].pivot_table(index="method", columns=["m", "k"], values="misrecovered", aggfunc="max")
print("\n== E3a misrecovery (max over t), old storage lost ==\n", t3a.round(3).to_string())
r3a = e3a[(e3a.storage == "lost") & (e3a.k == 3) & (e3a.m == .3)].pivot_table(index="method", columns="t", values=["recovered", "misrecovered"])
print(r3a.round(3).to_string())
out["e3a"] = e3a[(e3a.k == 3) & (e3a.m == .3)][["method", "t", "storage", "recovered", "misrecovered", "fail_index", "fail_storage"]].round(4).to_dict(orient="records")
e3b = df[df.exp == "E3b"]
t3b = e3b.pivot_table(index=["attack", "method"], columns="storage", values=["recovered", "misrecovered"], aggfunc="mean")
print("\n== E3b operator equivocation (mean over k, t) ==\n", t3b.round(3).to_string())
out["e3b"] = {f"{a}|{m}|{s}|{v}": round(x, 4) for (a, m), r in t3b.iterrows() for (v, s), x in r.items()}
e3c = df[df.exp == "E3c"]
t3c = e3c[e3c.t == 300].pivot_table(index=["method", "hash_check"], columns="p", values="misrecovered")
print("\n== E3c hijacked old storage, misrecovery (t=5min, k=3) ==\n", t3c.round(3).to_string())
out["e3c"] = e3c[["method", "hash_check", "p", "t", "recovered", "misrecovered", "fail_verify"]].round(4).to_dict(orient="records")

# ---- 6. E4 operator outage (HTTP only), real signatures and expiry
op = Operator(b"outage")
cl = Client(op.pub)
snap = op.sign_snapshot({"k": HttpEntry("k", ("u",), b"\0" * 32, 1)}, 1)
rows = []
for T in (900, 3600, 86400):
    for D in (0, 600, 1800, 7200, 43200, 172800):
        ts = op.sign_timestamp(snap, signed_at=-D, expiry_seconds=T)  # last signature before the outage
        e, why = cl.check(snap, ts, "k", now=0)
        rows.append({"T": T, "outage_s": D, "strict_lookup_ok": e is not None, "reason": why or ""})
e4 = pd.DataFrame(rows)
print("\n== E4 operator outage: does a strict client still accept the index? ==\n",
      e4.pivot_table(index="T", columns="outage_s", values="strict_lookup_ok"))
out["e4"] = rows

# ---- 7. reflection time
rng = np.random.default_rng(7)
refl = {}
for d in (60, 300, 900):
    for k in (1, 3, 5):
        x = rng.uniform(0, d, size=(200000, k)).min(axis=1)
        refl[f"HTTP delta={d}s k={k}"] = (float(np.median(x)), float(np.quantile(x, .95)))
slots = np.array(sorted(meta["boundary_slots"].values())) * SLOT_SECONDS
refl["ETH finalized (measured, 32 slot positions)"] = (float(np.median(slots)), float(np.quantile(slots, .95)))
refl["ETH latest"] = (0.0, 0.0)
print("\n== reflection time after publication/inclusion: (median s, 95th pct s) ==")
for k, v in refl.items():
    print(f"  {k:45s} {v[0]:7.0f} {v[1]:7.0f}")
out["reflection"] = refl
out["finality_slots"] = {"min": int(slots.min() / 12), "max": int(slots.max() / 12)}

# ---- 8. overheads
out["lc_proof_bytes_median"] = float(np.median(meta["proof_bytes"]))
out["lc_verify_ms_median"] = float(np.median(meta["verify_ms"]))
from world import World
w = World()
op2 = Operator()
entries = {a.ident: HttpEntry(a.ident, (a.new_url,), w.h(a.true_bytes), 2) for a in w.assets}
s = op2.sign_snapshot(entries, 1)
ts = op2.sign_timestamp(s, 0, 3600)
cl2 = Client(op2.pub)
t0 = time.perf_counter()
for _ in range(200):
    cl2._ok.clear()
    cl2.check(s, ts, w.assets[0].ident, now=1)
out["http_verify_ms"] = (time.perf_counter() - t0) / 200 * 1e3
out["http_snapshot_bytes_32"] = len(s.payload)
out["http_bytes_per_entry"] = len(s.payload) / 32
print(f"\nLC proof {out['lc_proof_bytes_median']:.0f} B, verify {out['lc_verify_ms_median']:.2f} ms | "
      f"HTTP snapshot {len(s.payload)} B for 32 entries ({len(s.payload)/32:.0f} B/entry), verify {out['http_verify_ms']:.2f} ms")
json.dump(out, open(RES / "summary.json", "w"), indent=1, default=str)
