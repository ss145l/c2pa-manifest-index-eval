"""Scenario comparison of the proposed design against the earlier designs (oracle condition).

Designs (every reader keeps asking, up to K_MAX responders, so each design gets its best policy):
  H1  HTTP index signed by the operator, timestamp expiry T = 1 h; needs 3 accepted answers, takes the
      largest version; rejects expired answers.
  H2  H1 strengthened: every entry is signed by its registrant and the identifier is self-certifying.
      If no unexpired answer arrives, falls back to authentic expired entries.
  H2-16  H2 that always asks all 16 responders and takes the largest version (no stop rule).
  E1  Ethereum, whole entry in storage, first-come registration, light client at the latest block.
  P   Proposed: self-certifying identifier, one-slot commitment on chain, registrant-signed body read
      from the Committed event (any RPC node) or a mirror; light client at the latest block. If no fresh
      body is found, falls back to the newest authentic body (safe: the manifest hash pins the content).
Ablations: P-nofb (no fallback), P-mirror (body only from mirrors, which go stale independently of RPCs).

Responder types per query: stuck with prob p, malicious with prob m, otherwise healthy.
"""
from __future__ import annotations

import csv
import json
import math
import pickle
import sys
import time
import zlib
from pathlib import Path

import numpy as np
from eth_utils import keccak

import experiment as X
from http_index import Signed, canon
from signed_entry import account, authentic, make_body, parse, sign_body

RES = Path(__file__).resolve().parents[1] / "results"
K_MAX = 16
K_HTTP = 3           # accepted answers an HTTP reader collects before taking the largest version
T_HTTP = 3600
OUTAGE_LEAD = 3600   # S9: operator went down this long before the registrant tried to move the manifest
MIRROR_LAG = 60      # mirrors copy new bodies from chain events at most this many seconds late
OUTCOMES = X.OUTCOMES

S = {}


def init():
    if S:
        return
    X._init()
    pc = pickle.load(open(RES / "p_cache.pkl", "rb"))
    world = X._G["world"]
    attacker = account(15)
    evil_bodies, h2 = {}, {}
    for a in world.assets:
        oi, salt, key = pc["meta"]["ids"][a.j]
        eb = make_body(attacker.address, salt, 99, [a.evil_url], world.h(a.evil_bytes))
        evil_bodies[a.j] = (eb, sign_body(eb, attacker))
    # H2 operator: snapshots whose entries carry the registrant's body and signature
    op = X._G["op"]

    def snap(which, version):
        ents = {}
        for a in world.assets:
            b, s = evil_bodies[a.j] if which == "red" else pc["bodies"][a.j][which]
            ents[a.ident] = {"body": b.hex(), "sig": s.hex()}
        p = canon({"type": "snapshot", "version": version, "entries": ents})
        return Signed(p, op._sk.sign(p))
    S.update(pc=pc, world=world, evil=evil_bodies, op=op,
             h2={"old": snap("v1", 11), "new": snap("v2", 12), "red": snap("red", 13)},
             h1={"old": X._G["snap_old"], "new": X._G["snap_new"], "red": X._G["snap_red"]})


# ------------------------------------------------------------------ HTTP (H1, H2)
def http_pair(rtype, t, adv, rng, snaps):
    op = S["op"]
    if adv == "outage":  # operator offline since OUTAGE_LEAD before the update: the update never got published
        sa = X.signed_at(-OUTAGE_LEAD - 1e-6)
        return snaps["old"], op.sign_timestamp(snaps["old"], sa, T_HTTP)
    if adv in ("equiv_withhold", "equiv_redirect"):
        sn = snaps["old"] if adv == "equiv_withhold" else snaps["red"]
        return sn, op.sign_timestamp(sn, X.signed_at(max(t - rng.uniform(0, X.DELTA), 0.0)), T_HTTP)
    if rtype == "healthy":
        phi = rng.uniform(0, X.DELTA)
        s = phi + X.DELTA * math.floor((t - phi) / X.DELTA) if phi <= t else phi - X.DELTA
    elif rtype == "stuck":
        s = -rng.uniform(0, X.DELTA)
    else:
        s = -1e-6
    sa = X.signed_at(s)
    sn = snaps["new"] if sa >= 0 else snaps["old"]
    return sn, op.sign_timestamp(sn, sa, T_HTTP)


_h2memo = {}


def h2_check(sn, ts, a, key, now):
    """Operator checks as H1, plus the registrant signature. Returns (entry, fresh) or None."""
    cl = X._G["client"]
    if not cl._sig_ok(ts) or not cl._sig_ok(sn):
        return None
    t = cl._parse(ts)
    if t["snapshot_sha256"] != __import__("hashlib").sha256(sn.payload).hexdigest():
        return None
    mk = (sn.payload, a.ident)
    if mk not in _h2memo:
        e = cl._parse(sn)["entries"].get(a.ident)
        b, s = bytes.fromhex(e["body"]), bytes.fromhex(e["sig"])
        _h2memo[mk] = parse(b) if authentic(b, s, key) else None
    ent = _h2memo[mk]
    if ent is None:
        return None
    return ent, t["expires"] > now


def lookup_http(design, sc, j, rng):
    a = S["world"].assets[j]
    key = S["pc"]["meta"]["ids"][j][2]
    fresh, stale, used = [], [], 0
    snaps = S["h1"] if design == "H1" else S["h2"]
    need = K_MAX if design == "H2-16" else K_HTTP
    while used < K_MAX and len(fresh) < need:
        used += 1
        u = rng.random()
        rtype = "stuck" if u < sc["p"] else ("malicious" if u < sc["p"] + sc["m"] else "healthy")
        sn, ts = http_pair(rtype, sc["t"], sc["adv"], rng, snaps)
        if design == "H1":
            e, why = X._G["client"].check(sn, ts, a.ident, now=sc["t"])
            if e is not None:
                fresh.append((e.version, e.urls, e.manifest_hash))
        else:
            r = h2_check(sn, ts, a, key, sc["t"])
            if r is not None:
                (fresh if r[1] else stale).append(r[0])
    pool = fresh or stale
    if not pool:
        return None, used
    return max(pool, key=lambda x: x[0]), used


# ------------------------------------------------------------------ Ethereum (E1, P)
def lookup_e1(sc, j, rng):
    used = 0
    while used < K_MAX:
        used += 1
        u = rng.random()
        rtype = "stuck" if u < sc["p"] else ("malicious" if u < sc["p"] + sc["m"] else "healthy")
        v = X._G["cache"][(j, sc["t"], "latest", rtype, "lc")]
        if v[0] == "ok":
            return (v[1], v[2], v[3]), used
    return None, used


def lookup_p(design, sc, j, rng):
    pc, key = S["pc"], S["pc"]["meta"]["ids"][j][2]
    bodies = pc["bodies"][j]
    commit, cands, used = None, [], 0

    def draw():
        u = rng.random()
        return "stuck" if u < sc["p"] else ("malicious" if u < sc["p"] + sc["m"] else "healthy")

    def match():
        for b, s in cands:
            if commit is not None and keccak(b) == commit:
                return b
        return None

    if design in ("P", "P-nofb"):   # body from the event log of the same RPC node
        while used < K_MAX:
            used += 1
            rtype = draw()
            v = pc["cache"][(j, sc["t"], rtype)]
            if v[0] == "ok":
                commit = v[1]
            cands.append({"healthy": bodies["v2"], "stuck": bodies["v1"], "malicious": S["evil"][j]}[rtype])
            if match() is not None:
                break
    else:                            # P-mirror: commitment from RPCs, body from independent mirrors
        while used < K_MAX and commit is None:
            used += 1
            v = pc["cache"][(j, sc["t"], draw())]
            if v[0] == "ok":
                commit = v[1]
        m_used = 0
        while m_used < K_MAX and match() is None:
            m_used += 1
            rtype = draw()
            if rtype == "healthy":
                cands.append(bodies["v2"] if sc["t"] >= rng.uniform(0, MIRROR_LAG) else bodies["v1"])
            else:
                cands.append(bodies["v1"] if rtype == "stuck" else S["evil"][j])
        used += m_used
    b = match()
    if b is not None:
        return parse(b), used
    if design == "P-nofb":
        return None, used
    auth = [parse(b) for b, s in cands if authentic(b, s, key)]
    if not auth:
        return None, used
    return max(auth, key=lambda x: x[0]), used


def run_cell(design, sc, n, seed):
    init()
    rng = np.random.default_rng(seed)
    world = S["world"]
    counts = dict.fromkeys(OUTCOMES, 0)
    q = 0
    for _ in range(n):
        j = int(rng.integers(len(world.assets)))
        a = world.assets[j]
        if sc.get("squat") and design in ("H1", "E1"):
            # first-come registration: the attacker registered the victim's identifier first
            entry, used = (99, (a.evil_url,), world.h(a.evil_bytes)), 1
        elif design in ("H1", "H2", "H2-16"):
            entry, used = lookup_http(design, sc, j, rng)
        elif design == "E1":
            entry, used = lookup_e1(sc, j, rng)
        else:
            entry, used = lookup_p(design, sc, j, rng)
        q += used
        if entry is None:
            counts["fail_index"] += 1
            continue
        fp = world.creator_fp if S.get("signer_binding") else None
        counts[world.finish(a, entry[1], entry[2], sc["storage"], signer_fp=fp)] += 1
    return {k: v / n for k, v in counts.items()} | {"mean_queries": q / n}


SCENARIOS = [
    ("S1", "正常", dict(p=0, m=0, storage="lost", adv="none", t=1800)),
    ("S2", "古い照会先が7割", dict(p=.7, m=0, storage="lost", adv="none", t=1800)),
    ("S3", "古い照会先が9割、旧保存先は生存", dict(p=.9, m=0, storage="alive", adv="none", t=1800)),
    ("S4", "悪意ある照会先が3割", dict(p=0, m=.3, storage="lost", adv="mal", t=1800)),
    ("S5", "運営者が攻撃者のマニフェストへ向ける", dict(p=0, m=0, storage="lost", adv="equiv_redirect", t=1800)),
    ("S6", "運営者が旧版を見せる", dict(p=0, m=0, storage="lost", adv="equiv_withhold", t=1800)),
    ("S7", "旧保存先の乗っ取り、古い照会先が5割", dict(p=.5, m=0, storage="hijacked", adv="none", t=1800)),
    ("S8", "識別子の横取り（先に登録される）", dict(p=0, m=0, storage="lost", adv="none", t=1800, squat=True)),
    ("S9", "運営者が止まっている間に移動", dict(p=0, m=0, storage="lost", adv="outage", t=7200)),
]
DESIGNS = ["H1", "H2", "H2-16", "E1", "P", "P-nofb", "P-mirror"]


def main(n=4000, signer_binding=False):
    init()
    S["signer_binding"] = signer_binding
    rows = []
    t0 = time.time()
    for sid, name, sc in SCENARIOS:
        for d in DESIGNS:
            scd = dict(sc)
            if d in ("E1", "P", "P-nofb", "P-mirror") and scd["adv"] in ("equiv_redirect", "equiv_withhold", "outage"):
                scd["adv"] = "none"      # no operator exists on the chain side
            r = run_cell(d, scd, n, zlib.crc32(f"{sid}:{d}".encode()))
            rows.append({"scenario": sid, "name": name, "design": d, **{k: sc[k] for k in ("p", "m", "storage", "adv", "t")}, **r})
    # p sweep (old storage lost, t = 30 min)
    for p in (0, .1, .3, .5, .7, .8, .9):
        for d in ("H1", "H2", "H2-16", "E1", "P", "P-mirror"):
            sc = dict(p=p, m=0, storage="lost", adv="none", t=1800)
            r = run_cell(d, sc, n, zlib.crc32(f"sweep:{p}:{d}".encode()))
            rows.append({"scenario": "sweep", "name": f"p={p}", "design": d, **sc, **r})
    keys = ["scenario", "name", "design", "p", "m", "storage", "adv", "t", *OUTCOMES, "mean_queries"]
    with open(RES / ("optimal_signer.csv" if signer_binding else "optimal.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=keys)
        w.writeheader()
        w.writerows(rows)
    print(f"{len(rows)} cells x {n} trials in {time.time()-t0:.0f}s")
    return rows


if __name__ == "__main__":
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 4000
    rows = main(n, signer_binding="--signer-binding" in sys.argv)
    import pandas as pd
    df = pd.DataFrame(rows)
    sc = df[df.scenario != "sweep"]
    print(sc.pivot_table(index=["scenario", "name"], columns="design", values="recovered").round(3).to_string())
    print(sc.pivot_table(index=["scenario"], columns="design", values="misrecovered").round(3).to_string())
    print(sc.pivot_table(index=["scenario"], columns="design", values="mean_queries").round(2).to_string())
    print(df[df.scenario == "sweep"].pivot_table(index="p", columns="design", values="recovered").round(3).to_string())
