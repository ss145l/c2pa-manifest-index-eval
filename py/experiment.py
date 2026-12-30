"""Part B: oracle-condition Monte Carlo over (p, k, t, old storage, adversary, policy).

Each trial: pick an identifier j (and with it the update's slot position), draw the type of every
responder the client asks (stuck with prob p, malicious with prob m, else healthy), collect the
answers, pick an entry, then run stages 3-5. Ethereum answers come from the real reads cached by
chain_run.py; HTTP answers are produced here with real Ed25519 signing and expiry checks.

HTTP timing (u = 0 is when the operator publishes the new snapshot):
  operator re-signs the timestamp every TAU s (and at u); mirrors sync every DELTA s, random phase.
  healthy mirror : has the new snapshot iff its first sync after u happened before t.
  stuck mirror   : last synced at -a, a ~ U(0, DELTA); serves that old pair until it expires.
  malicious mirror: cannot forge; replays the freshest pre-update pair (freeze attack).
  operator equivocation: the operator itself serves the victim a different, freshly signed view.
"""
from __future__ import annotations

import csv
import itertools
import math
import pickle
import sys
import time
import zlib
from multiprocessing import Pool
from pathlib import Path

import numpy as np

from eth_index import finalized_block
from http_index import Client, HttpEntry, Operator
from world import World

RES = Path(__file__).resolve().parents[1] / "results"
DELTA = 300   # mirror replication interval (s)
TAU = 60      # timestamp re-signing interval (s)
K_MAX = 16    # query budget for the adaptive policy
OUTCOMES = ["recovered", "misrecovered", "fail_index", "fail_storage", "fail_verify", "fail_binding"]

_G = {}


def _init():
    with open(RES / "eth_cache.pkl", "rb") as f:
        d = pickle.load(f)
    world = World()
    op = Operator()
    old = {a.ident: HttpEntry(a.ident, (a.old_url,), world.h(a.true_bytes), 1) for a in world.assets}
    new = {a.ident: HttpEntry(a.ident, (a.new_url,), world.h(a.true_bytes), 2) for a in world.assets}
    red = {a.ident: HttpEntry(a.ident, (a.evil_url,), world.h(a.evil_bytes), 99) for a in world.assets}
    _G.update(cache=d["cache"], meta=d["meta"], world=world, op=op, client=Client(op.pub),
              snap_old=op.sign_snapshot(old, 1), snap_new=op.sign_snapshot(new, 2),
              snap_red=op.sign_snapshot(red, 3))


def signed_at(s: float) -> int:
    """Signing time of the newest timestamp available at time s (grid of TAU, plus one at u = 0)."""
    g = TAU * math.floor(s / TAU)
    return max(0, g) if s >= 0 else g


# ---------------------------------------------------------------- HTTP answers
def http_answer(rtype, t, T, adv, rng):
    op, snap_old, snap_new = _G["op"], _G["snap_old"], _G["snap_new"]
    if adv in ("equiv_withhold", "equiv_redirect"):
        snap = snap_old if adv == "equiv_withhold" else _G["snap_red"]
        s = t - rng.uniform(0, DELTA) if rtype != "stuck" else -rng.uniform(0, DELTA)
        return snap, op.sign_timestamp(snap, signed_at(max(s, 0.0)), T)
    if rtype == "healthy":
        phi = rng.uniform(0, DELTA)
        s = phi + DELTA * math.floor((t - phi) / DELTA) if phi <= t else phi - DELTA
    elif rtype == "stuck":
        s = -rng.uniform(0, DELTA)
    else:  # malicious: freshest pre-update pair
        s = -1e-6
    sa = signed_at(s)
    snap = snap_new if sa >= 0 else snap_old
    return snap, op.sign_timestamp(snap, sa, T)


# ---------------------------------------------------------------- one lookup
def lookup(cfg, j, rng):
    """Stage 2. Returns (entry tuple (version, urls, hash) or None, queries used)."""
    meth, t, p, m = cfg["method"], cfg["t"], cfg["p"], cfg["m"]
    fam = meth.split("-")[0]
    if fam == "ETHfull":
        mode = meth.split("-")[1]
        v = _G["cache"][(j, t, mode, "healthy", "rpc")]
        return (v[1], v[2], v[3]), 0
    k = cfg["k"]
    budget = K_MAX if cfg["policy"] == "adaptive" else k
    need = k if cfg["policy"] == "adaptive" else None
    accepted, used = [], 0
    ident = _G["world"].assets[j].ident
    while used < budget and (need is None or len(accepted) < need):
        used += 1
        u = rng.random()
        rtype = "stuck" if u < p else ("malicious" if u < p + m else "healthy")
        if fam == "HTTP":
            T = cfg["T"]
            snap, ts = http_answer(rtype, t, T, cfg["adv"], rng)
            e, why = _G["client"].check(snap, ts, ident, now=t)
            if e is not None:
                accepted.append((e.version, 0, e.urls, e.manifest_hash))
        else:  # ETHrpc / ETHlc
            mode = meth.split("-")[1]
            path = "rpc" if fam == "ETHrpc" else "lc"
            v = _G["cache"][(j, t, mode, rtype, path)]
            if v[0] == "ok":
                accepted.append((v[1], v[4], v[2], v[3]))
    if not accepted:
        return None, used
    if fam == "ETHrpc":  # trust the answer that claims the newest block
        best = max(accepted, key=lambda x: (x[1], x[0]))
    else:                # largest per-key version
        best = max(accepted, key=lambda x: x[0])
    return (best[0], best[2], best[3]), used


def run_cell(cfg, n, seed):
    if not _G:
        _init()
    rng = np.random.default_rng(seed)
    world = _G["world"]
    counts = dict.fromkeys(OUTCOMES, 0)
    q_total, stale_used = 0, 0
    for _ in range(n):
        j = int(rng.integers(len(world.assets)))
        a = world.assets[j]
        entry, used = lookup(cfg, j, rng)
        q_total += used
        if entry is None:
            counts["fail_index"] += 1
            continue
        version, urls, mh = entry
        stale_used += version == 1
        counts[world.finish(a, urls, mh, cfg["storage"], cfg.get("hash_check", True))] += 1
    row = dict(cfg)
    row.update(n=n, **{k: v / n for k, v in counts.items()}, mean_queries=q_total / n, stale_entry=stale_used / n)
    return row


# ---------------------------------------------------------------- experiment grids
T_GRID = [60, 300, 900, 1800, 3600, 7200, 21600, 86400, 172800]
HTTP_T = {"HTTP-T15m": 900, "HTTP-T1h": 3600, "HTTP-T24h": 86400}


def base(method, **kw):
    cfg = dict(method=method, p=0.0, m=0.0, k=1, t=3600, storage="lost", adv="none", policy="fixed",
               hash_check=True, T=HTTP_T.get(method, 0))
    cfg.update(kw)
    return cfg


def grid_e1():
    """Honest failures only. H2-1, H2-2, H2-4 and the 1 - p^k model."""
    meths = ["HTTP-T1h", "ETHrpc-latest", "ETHrpc-finalized", "ETHlc-latest", "ETHlc-finalized",
             "ETHfull-latest", "ETHfull-finalized"]
    for meth, p, k, t, st in itertools.product(meths, [0, .1, .3, .5, .7, .9], [1, 2, 3, 5, 8], T_GRID,
                                               ["alive", "lost"]):
        yield "E1", base(meth, p=p, k=k, t=t, storage=st)


def grid_e2():
    """Expiry window T and an adaptive client that keeps asking when it can tell an answer is stale."""
    meths = ["HTTP-T15m", "HTTP-T1h", "HTTP-T24h", "ETHlc-latest", "ETHlc-finalized", "ETHrpc-latest"]
    for meth, pol, p, k, t in itertools.product(meths, ["fixed", "adaptive"], [.3, .5, .7, .9], [1, 3], T_GRID):
        yield "E2", base(meth, policy=pol, p=p, k=k, t=t)


def grid_e3():
    """Adversaries: malicious responders, operator equivocation, hijacked old storage."""
    meths = ["HTTP-T1h", "HTTP-T15m", "ETHrpc-latest", "ETHlc-latest", "ETHlc-finalized"]
    for meth, mm, k, t, st in itertools.product(meths, [.1, .3, .5], [1, 3, 5], [300, 3600, 86400], ["alive", "lost"]):
        yield "E3a", base(meth, m=mm, k=k, t=t, storage=st, adv="mal_responders")
    for meth, adv, k, t, st in itertools.product(["HTTP-T1h", "HTTP-T15m", "ETHlc-latest", "ETHlc-finalized"],
                                                 ["equiv_withhold", "equiv_redirect"], [1, 3, 5],
                                                 [300, 3600, 86400], ["alive", "lost"]):
        a = adv if meth.startswith("HTTP") else "none"  # no operator exists on the chain side
        yield "E3b", dict(base(meth, k=k, t=t, storage=st, adv=a), attack=adv)
    for meth, hc, p, t in itertools.product(["HTTP-T1h", "ETHlc-latest", "ETHlc-finalized", "ETHrpc-latest"],
                                            [True, False], [0, .5, .9], [300, 3600]):
        yield "E3c", base(meth, p=p, k=3, t=t, storage="hijacked", hash_check=hc)


def _job(args):
    exp, cfg, n, seed = args
    r = run_cell(cfg, n, seed)
    r["exp"] = exp
    return r


def main(which, n):
    grids = {"E1": grid_e1, "E2": grid_e2, "E3": grid_e3}
    jobs = []
    for w in which:
        for i, (exp, cfg) in enumerate(grids[w]()):
            jobs.append((exp, cfg, n, zlib.crc32(f"{exp}:{i}".encode())))  # reproducible seeds
    t0 = time.time()
    with Pool(2, initializer=_init) as pool:
        rows = pool.map(_job, jobs, chunksize=20)
    keys = ["exp", "method", "policy", "p", "m", "k", "t", "T", "storage", "adv", "attack", "hash_check", "n",
            *OUTCOMES, "stale_entry", "mean_queries"]
    out = RES / f"mc_{'_'.join(which)}.csv"
    with open(out, "w", newline="") as f:
        wr = csv.DictWriter(f, fieldnames=keys, extrasaction="ignore")
        wr.writeheader()
        for r in rows:
            r.setdefault("attack", "")
            wr.writerow(r)
    print(f"{len(rows)} cells x {n} trials -> {out.name} in {time.time()-t0:.0f}s")


if __name__ == "__main__":
    which = sys.argv[1].split(",") if len(sys.argv) > 1 else ["E1", "E2", "E3"]
    n = int(sys.argv[2]) if len(sys.argv) > 2 else 1000
    main(which, n)
