"""Relaxed operator-misbehaviour conditions: some of the k = 3 mirrors are run by honest third parties.

In fair.py (F7, F8, F10) the misbehaving operator controls every mirror the victim asks and also the
origin the victim's own copy (H3) syncs from, and the misbehaviour starts before the update is published.
The zeros of H1-H3 and the ones of E1/E2 in those rows therefore follow from the setting.

Here h of the 3 mirrors (h = 0, 1, 2, 3) are run by third parties that copy the snapshot and timestamp the
operator publishes to everybody else, every DELTA s. The operator still serves the victim directly and still
controls the origin the victim's own copy syncs from.
  F7  redirect : the operator shows the victim entries that point to the attacker's manifest (version 99)
  F8  withhold : the operator keeps showing the victim the old version
  F10 outage   : the operator was down before the update, so nothing new was ever published; an honest
                 mirror can only copy the old snapshot, whose timestamp has expired
h = 0 reproduces fair.py.

Symmetric adversary for the light client: E1 also asks 3 outside nodes run by others (public RPC providers).
With the same power over the victim's outside sources, the attacker controls 3 - h of E1's nodes. A
controlled node cannot forge a proof against the trusted finalized root; whatever it returns (nothing, an old
state, a forged value) fails verification, which is what a stuck node of fair.py does. So E1 is run with the
3 - h controlled nodes stuck and the h others healthy. E2 reads its own node, which syncs from the
peer-to-peer network, and is run unchanged (an eclipse attack on it is not modelled).

Output: results/fair_honest.csv
"""
from __future__ import annotations

import csv
import sys
import zlib
from pathlib import Path

import numpy as np

import experiment as X
import fair as F
import optimal as O

RES = Path(__file__).resolve().parents[1] / "results"
CONDS = [("F7", "redirect"), ("F8", "withhold"), ("F10", "outage_before")]


def lookup(method, sc, j, rng, honest):
    a = X._G["world"].assets[j]
    t = sc["t"]
    if method == "E2":
        v = X._G["cache"][(j, t, "finalized", "healthy", "rpc")]
        return (v[1], v[2], v[3])
    if method == "E1":
        got = []
        for i in range(F.K):
            v = X._G["cache"][(j, t, "finalized", "healthy" if i < honest else "stuck", "lc")]
            if v[0] == "ok":
                got.append((v[1], v[2], v[3]))
        return max(got, key=lambda e: e[0]) if got else None
    sc_h = dict(sc, adv="none") if sc["adv"] in ("redirect", "withhold") else sc
    if method == "H1":
        fresh = []
        for i in range(F.K):
            sn, ts = F.http_pair("mirror", "healthy", sc_h if i < honest else sc, rng, O.S["h1"])
            e, _ = X._G["client"].check(sn, ts, a.ident, now=t)
            if e is not None:
                fresh.append((e.version, e.urls, e.manifest_hash))
        return max(fresh, key=lambda e: e[0]) if fresh else None
    key = O.S["pc"]["meta"]["ids"][j][2]
    pairs = [F.http_pair("mirror", "healthy", sc_h if i < honest else sc, rng, O.S["h2"]) for i in range(F.K)]
    if method == "H3":
        pairs.append(F.http_pair("own", "healthy", sc, rng, O.S["h2"]))
    fresh, stale = [], []
    for sn, ts in pairs:
        r = O.h2_check(sn, ts, a, key, t)
        if r is not None:
            (fresh if r[1] else stale).append(r[0])
    pool = fresh or (stale if method == "H3" else [])
    return max(pool, key=lambda e: e[0]) if pool else None


def main(n=4000):
    X._init()
    O.init()
    world = X._G["world"]
    rows = []
    for cid, adv in CONDS:
        sc = dict(p=0, storage="lost", adv=adv, t=7200)
        for h in range(F.K + 1):
            for m in ("H1", "H2", "H3", "E1", "E2"):
                rng = np.random.default_rng(zlib.crc32(f"honest:{cid}:{h}:{m}".encode()))
                counts = dict.fromkeys(X.OUTCOMES, 0)
                for _ in range(n):
                    j = int(rng.integers(len(world.assets)))
                    e = lookup(m, sc, j, rng, h)
                    if e is None:
                        counts["fail_index"] += 1
                        continue
                    counts[world.finish(world.assets[j], e[1], e[2], sc["storage"])] += 1
                rows.append(dict(cond=cid, adv=adv, honest_mirrors=h, method=m, n=n,
                                 **{k: v / n for k, v in counts.items()}))
    with open(RES / "fair_honest.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    return rows


if __name__ == "__main__":
    rows = main(int(sys.argv[1]) if len(sys.argv) > 1 else 4000)
    import pandas as pd
    df = pd.DataFrame(rows)
    print(df.pivot_table(index=["cond", "honest_mirrors"], columns="method", values="recovered").round(3).to_string())
    print(df.pivot_table(index=["cond", "honest_mirrors"], columns="method", values="misrecovered").round(3).to_string())
