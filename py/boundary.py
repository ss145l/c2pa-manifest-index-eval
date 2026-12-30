"""Where does the Ethereum index start to beat the replicated HTTP index after an update?

Old storage lost, so a reader must get the new entry. Fine time grid (every 30 s, 0-30 min).
  ETH own node, finalized : recovered iff t >= finality delay of the update's slot position.
                            The 32 delays are the ones measured on the real Anvil chain (chain_run.py).
  ETH light client, final.: as above, and at least one of k responders is not stuck (stuck nodes cannot
                            serve a proof for the finalized block; measured in chain_run.py).
  HTTP (T = 1 h)          : real Ed25519 snapshots and timestamps (http_index.py); a healthy mirror syncs
                            every DELTA = 300 s at a random phase, a stuck one never after the update.
Output: results/boundary_curve.csv (p = 0.5, k = 3) and results/boundary.csv (t* per p, k).
"""
from __future__ import annotations

import csv
import math
import pickle
from pathlib import Path

import numpy as np

from http_index import Client, HttpEntry, Operator

RES = Path(__file__).resolve().parents[1] / "results"
DELTA, TAU, T_EXP = 300, 60, 3600
N = 4000


def main():
    meta = pickle.load(open(RES / "eth_cache.pkl", "rb"))["meta"]
    delays = np.array([meta["boundary_slots"][j] * 12 for j in sorted(meta["boundary_slots"])])
    op = Operator()
    cl = Client(op.pub)
    s1 = op.sign_snapshot({"k": HttpEntry("k", ("old",), b"\x01" * 32, 1)}, 1)
    s2 = op.sign_snapshot({"k": HttpEntry("k", ("new",), b"\x01" * 32, 2)}, 2)

    def http_trial(t, p, k, rng):
        best = 0
        for _ in range(k):
            if rng.random() < p:
                s = -rng.uniform(0, DELTA)
            else:
                phi = rng.uniform(0, DELTA)
                s = phi + DELTA * math.floor((t - phi) / DELTA) if phi <= t else phi - DELTA
            sa = TAU * math.floor(s / TAU) if s < 0 else max(0, TAU * math.floor(s / TAU))
            snap = s2 if s >= 0 else s1
            e, _ = cl.check(snap, op.sign_timestamp(snap, sa, T_EXP), "k", now=t)
            if e is not None:
                best = max(best, e.version)
        return best == 2

    grid = list(range(0, 1801, 30))
    rows_curve, rows_b = [], []
    for p, k in [(p, k) for p in (0.1, 0.3, 0.5, 0.7, 0.9) for k in (1, 3, 5)]:
        rng = np.random.default_rng(int(p * 100) * 10 + k)
        tstar = None
        for t in grid:
            http = np.mean([http_trial(t, p, k, rng) for _ in range(N)])
            j = rng.integers(len(delays), size=N)
            own = np.mean(t >= delays[j])
            alive = 1 - (rng.random((N, k)) < p).all(1)
            lc = np.mean((t >= delays[j]) & alive)
            if (p, k) == (0.5, 3):
                rows_curve.append(dict(t_min=t / 60, method="ETH自前ノード(finalized)", recovered=round(own, 4)))
                rows_curve.append(dict(t_min=t / 60, method="ETHライトクライアント(finalized)", recovered=round(lc, 4)))
                rows_curve.append(dict(t_min=t / 60, method="HTTP索引(T=1h)", recovered=round(http, 4)))
            if tstar is None and t > 0 and own > http:
                tstar = t
        rows_b.append(dict(p=p, k=k, plateau_http=round(1 - p ** k, 4), t_star_min=tstar / 60 if tstar else None))
        print(f"p={p} k={k}: HTTP plateau {1-p**k:.3f}, ETH own node ahead from t = {tstar/60 if tstar else None} min")
    for name, rows in (("boundary_curve.csv", rows_curve), ("boundary.csv", rows_b)):
        with open(RES / name, "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=list(rows[0]))
            w.writeheader()
            w.writerows(rows)
    print("finality delay (min):", delays.min() / 60, np.median(delays) / 60, delays.max() / 60)


if __name__ == "__main__":
    main()
