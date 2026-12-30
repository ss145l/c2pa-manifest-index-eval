"""Fair comparison of the two index designs (oracle condition: the reader already has the identifier).

HTTP side gets the countermeasures a careful operator would deploy, so that only the ledger itself can
explain a remaining difference:
  H1  HTTP basic          : operator-signed snapshot + timestamp (expiry T = 1 h), k = 3 mirrors,
                            largest version among unexpired answers.
  H2  H1 + registrant sig : every entry is signed by its registrant, identifier is self-certifying
                            (signed_entry.py). Entries the operator forged are rejected.
  H3  H2 + local cache    : the reader also keeps its own copy, synced from the operator's origin every
                            DELTA_C s (random phase), and if no unexpired authentic entry is available it
                            uses the newest authentic entry it holds, expired or not.
Ethereum side (finalized block only; latest-block reads are not used because reorg risk is not modelled):
  E1  light client        : k = 3 nodes, storage proof checked against a trusted finalized state root.
  E2  own node            : eth_call on the finalized block of the reader's own node.
Pairs with the same trust in third-party responders: H2 <-> E1 (k outside responders, every answer
verified), H3 <-> E2 (the reader runs its own copy).

Conditions (old storage lost unless noted; t = time of reading after the update was submitted):
  F1  normal                                   t = 2 h
  F2  half of the responders stuck before the update (p = .5)
  F3  90 % stuck (p = .9)
  F4-F6  t = 5 / 15 / 30 min after the update, p = 0
  F7  operator serves the victim forged entries that point to the attacker's manifest
  F8  operator keeps serving the victim the old version (withholding / freeze)
  F9  operator goes down 10 min after publishing the update; read at t = 24 h
  F10 operator is down when the registrant moves the manifest (update cannot be published)
  F11 old storage hijacked, p = .5
The adversarial operator targets the victim's requests to the origin and to the mirrors it runs.
Ethereum answers come from the real reads cached by chain_run.py; HTTP answers are produced here with
real Ed25519 operator signatures and real registrant signatures (EIP-191).

Output: results/fair.csv, results/fair_time.csv
"""
from __future__ import annotations

import csv
import math
import sys
import time
import zlib
from pathlib import Path

import numpy as np

import experiment as X
import optimal as O

RES = Path(__file__).resolve().parents[1] / "results"
K = 3
T_HTTP = 3600
DELTA_C = 300          # the reader's own copy syncs from the origin this often
OUTAGE_AT = 600        # F9: operator goes down this long after publishing
OUTAGE_LEAD = 3600     # F10: operator went down this long before the update
METHODS = ["H1", "H2", "H3", "E1", "E2"]
OUTCOMES = X.OUTCOMES


def last_sync(t, period, rng, until=None):
    """Time of the last successful sync at or before t (random phase), syncs stop at `until`."""
    horizon = t if until is None else min(t, until)
    phi = rng.uniform(0, period)
    return phi + period * math.floor((horizon - phi) / period) if phi <= horizon else phi - period


def http_pair(source, rtype, sc, rng, snaps):
    """(snapshot, timestamp) one HTTP source hands the victim. source: 'mirror' or 'own'."""
    op, t, adv = X._G["op"], sc["t"], sc["adv"]
    if adv in ("redirect", "withhold"):
        sn = snaps["red"] if adv == "redirect" else snaps["old"]
        return sn, op.sign_timestamp(sn, X.signed_at(max(t - rng.uniform(0, X.DELTA), 0.0)), T_HTTP)
    if adv == "outage_before":
        s = -OUTAGE_LEAD - rng.uniform(0, X.DELTA)
        return snaps["old"], op.sign_timestamp(snaps["old"], X.signed_at(s), T_HTTP)
    period = DELTA_C if source == "own" else X.DELTA
    until = OUTAGE_AT if adv == "outage_after" else None
    if source == "mirror" and rtype == "stuck":
        s = -rng.uniform(0, X.DELTA)
    else:
        s = last_sync(t, period, rng, until)
    sa = X.signed_at(s)
    sn = snaps["new"] if sa >= 0 else snaps["old"]
    return sn, op.sign_timestamp(sn, sa, T_HTTP)


def lookup(method, sc, j, rng):
    a = X._G["world"].assets[j]
    t = sc["t"]
    stuck = [rng.random() < sc["p"] for _ in range(K)]
    if method == "E2":
        v = X._G["cache"][(j, t, "finalized", "healthy", "rpc")]
        return (v[1], v[2], v[3])
    if method == "E1":
        got = []
        for s in stuck:
            v = X._G["cache"][(j, t, "finalized", "stuck" if s else "healthy", "lc")]
            if v[0] == "ok":
                got.append((v[1], v[2], v[3]))
        return max(got, key=lambda e: e[0]) if got else None
    if method == "H1":
        fresh = []
        for s in stuck:
            sn, ts = http_pair("mirror", "stuck" if s else "healthy", sc, rng, O.S["h1"])
            e, _ = X._G["client"].check(sn, ts, a.ident, now=t)
            if e is not None:
                fresh.append((e.version, e.urls, e.manifest_hash))
        return max(fresh, key=lambda e: e[0]) if fresh else None
    key = O.S["pc"]["meta"]["ids"][j][2]
    pairs = [http_pair("mirror", "stuck" if s else "healthy", sc, rng, O.S["h2"]) for s in stuck]
    if method == "H3":
        pairs.append(http_pair("own", "healthy", sc, rng, O.S["h2"]))
    fresh, stale = [], []
    for sn, ts in pairs:
        r = O.h2_check(sn, ts, a, key, t)
        if r is not None:
            (fresh if r[1] else stale).append(r[0])
    pool = fresh or (stale if method == "H3" else [])
    return max(pool, key=lambda e: e[0]) if pool else None


def run_cell(method, sc, n, seed):
    rng = np.random.default_rng(seed)
    world = X._G["world"]
    counts = dict.fromkeys(OUTCOMES, 0)
    for _ in range(n):
        j = int(rng.integers(len(world.assets)))
        e = lookup(method, sc, j, rng)
        if e is None:
            counts["fail_index"] += 1
            continue
        counts[world.finish(world.assets[j], e[1], e[2], sc["storage"])] += 1
    return {k: v / n for k, v in counts.items()}


CONDITIONS = [
    ("F1", "正常", dict(p=0, storage="lost", adv="none", t=7200)),
    ("F2", "照会先の半数が更新前で停止", dict(p=.5, storage="lost", adv="none", t=7200)),
    ("F3", "照会先の9割が更新前で停止", dict(p=.9, storage="lost", adv="none", t=7200)),
    ("F4", "更新から5分後", dict(p=0, storage="lost", adv="none", t=300)),
    ("F5", "更新から15分後", dict(p=0, storage="lost", adv="none", t=900)),
    ("F6", "更新から30分後", dict(p=0, storage="lost", adv="none", t=1800)),
    ("F7", "運営者が偽の項目を見せる", dict(p=0, storage="lost", adv="redirect", t=7200)),
    ("F8", "運営者が旧版を見せ続ける", dict(p=0, storage="lost", adv="withhold", t=7200)),
    ("F9", "更新の公開後に運営者が停止", dict(p=0, storage="lost", adv="outage_after", t=86400)),
    ("F10", "運営者の停止中に保存先を移す", dict(p=0, storage="lost", adv="outage_before", t=7200)),
    ("F11", "旧保存先の乗っ取り（p＝0.5）", dict(p=.5, storage="hijacked", adv="none", t=7200)),
]


def main(n=4000):
    X._init()
    O.init()
    t0 = time.time()
    rows = []
    for cid, name, sc in CONDITIONS:
        for m in METHODS:
            scm = dict(sc)
            if m.startswith("E") and scm["adv"] != "none":
                scm["adv"] = "none"       # no operator exists on the chain side
            r = run_cell(m, scm, n, zlib.crc32(f"{cid}:{m}".encode()))
            rows.append(dict(cond=cid, name=name, method=m, **sc, n=n, **r))
    with open(RES / "fair.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    trows = []
    for p in (0.0, 0.5):
        for t in X.T_GRID[:6]:
            for m in METHODS:
                sc = dict(p=p, storage="lost", adv="none", t=t)
                r = run_cell(m, sc, n, zlib.crc32(f"time:{p}:{t}:{m}".encode()))
                trows.append(dict(method=m, p=p, t=t, n=n, **r))
    with open(RES / "fair_time.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(trows[0]))
        w.writeheader()
        w.writerows(trows)
    print(f"{len(rows) + len(trows)} cells x {n} trials in {time.time() - t0:.0f}s")
    return rows, trows


if __name__ == "__main__":
    rows, trows = main(int(sys.argv[1]) if len(sys.argv) > 1 else 4000)
    import pandas as pd
    df = pd.DataFrame(rows)
    print(df.pivot_table(index=["cond", "name"], columns="method", values="recovered", sort=False).round(3).to_string())
    print(df.pivot_table(index=["cond"], columns="method", values="misrecovered", sort=False).round(3).to_string())
    print(pd.DataFrame(trows).pivot_table(index=["p", "t"], columns="method", values="recovered").round(3).to_string())
