"""Additional evaluation: when does a failure to fetch turn into a misattribution?

Data: data2 (BSDS500 300 + four videos: vtest, dudek, david, faceocc2; real C2PA manifests, PDQ).
Stage 1 (matching) gives each distributed image its candidates: registered manifests within Hamming
distance tau of PDQ(x), nearest first, at most N. For every (image, candidate) the rest of the pipeline is
computed once with real data: index entry from an operator-signed HTTP snapshot (Ed25519 checked),
manifest fetched and its keccak checked against the entry, C2PA validation with c2pa-python (variant (a):
store put back, Trusted required; (b)(c): only assertion.dataHash.mismatch allowed), soft-binding check.

Fetch failures are then injected per recovery session. Each candidate's fetch (index or storage) fails
with the same marginal probability f; failures of different candidates are correlated through a common
shock: with probability c all candidates share one failure draw, otherwise each draws its own.
  c = 1   common failure of the whole index (one shared snapshot / proof root, or one shared host)
  c = 0   independent failures per candidate (each manifest on its own storage host)
  0<c<1   partially correlated failures
Rules: fallback (a failed fetch moves on to the next candidate) and hold (a failed fetch stops: no
answer). A candidate that is fetched but fails verification always moves on to the next one.

Two numbers per cell:
  exact : expected rates given the candidate lists (closed form over the failure model)
  sim   : Monte Carlo with common random numbers (same draws for both rules and every N, tau, c)
Uncertainty over images: cluster bootstrap over distributed images (B = 2000), and per video.

Output: results/corr.csv (rates), results/corr_diff.csv (paired fallback - hold), results/corr_video.csv,
        results/corr_matching.csv, results/corr_meta.json
Usage: python3 run_corr.py [--reps 50]
"""
from __future__ import annotations

import argparse
import csv
import json
import time
from collections import defaultdict
from pathlib import Path

import numpy as np
from eth_utils import keccak

import run_e2e as E
from http_index import Client, HttpEntry, Operator

HERE = Path(__file__).resolve().parent
DATA = HERE / "data2"
RES = HERE.parent / "results"
F = 0.125                 # marginal fetch-failure probability (= 0.5^3, the C1 condition of run_e2e)
CS = [0.0, 0.25, 0.5, 0.75, 1.0]
TAUS = [24, 31, 48]
NS = [1, 3, 5, 10]
TOP = 10
B = 2000
PASS_OK, PASS_WRONG, FAIL_VERIFY, FAIL_BIND = 1, 2, 3, 4


def group_of(d):
    if d["cls"] == "reg":
        return "reg-video" if d.get("video") else "reg-bsds"
    return d["cls"]


def candidate_codes(cat):
    """For every image: top-10 registered manifests by distance, their distances and pipeline codes."""
    regs = cat["registered"]
    labels = [r["label"] for r in regs]
    stores = {r["label"]: (DATA / r["store"]).read_bytes() for r in regs}
    db = np.stack([np.frombuffer(bytes.fromhex(r["soft_binding"]), np.uint8) for r in regs])
    dist = cat["distributed"]
    q = np.stack([np.frombuffer(bytes.fromhex(d["pdq"]), np.uint8) for d in dist])
    D = E.popcount_rows(q[:, None, :] ^ db[None, :, :])
    order = np.argsort(D, axis=1, kind="stable")[:, :TOP]
    dtop = np.take_along_axis(D, order, axis=1)

    # stage 2-3 once per label, with real signatures and hashes
    op = Operator()
    cl = Client(op.pub)
    url = lambda l: f"https://storage-b.example.net/m/{l[9:]}.c2pa"
    snap = op.sign_snapshot({l: HttpEntry(l, (url(l),), keccak(stores[l]), 2) for l in labels}, 2)
    ts = op.sign_timestamp(snap, 0, 3600)
    entry_ok = {}
    for l in labels:
        e, _ = cl.check(snap, ts, l, now=60)
        entry_ok[l] = e is not None and keccak(stores[l]) == e.manifest_hash

    ver = E.Verifier(cat)
    code = np.zeros(order.shape, np.int8)
    bind = np.full(order.shape, 999, np.int16)
    t0 = time.time()
    for i, d in enumerate(dist):
        x = (DATA / d["path"]).read_bytes()
        for pos in range(TOP):
            if dtop[i, pos] > max(TAUS):
                break
            lab = labels[order[i, pos]]
            assert entry_ok[lab]
            ok, _ = ver.c2pa_ok(d, lab, stores[lab], x)
            if not ok:
                code[i, pos] = FAIL_VERIFY
                continue
            _, sb = ver.manifest_meta(lab, stores[lab], x)
            bind[i, pos] = int(np.unpackbits(sb ^ q[i]).sum())
            code[i, pos] = PASS_OK if lab == d["true_label"] else PASS_WRONG
    print(f"pipeline for {int((dtop <= max(TAUS)).sum())} (image, candidate) pairs in {time.time()-t0:.0f}s, "
          f"{ver.n_calls} C2PA validations, median {np.median(ver.ms):.2f} ms")
    return D, order, dtop, code, bind, labels


def exact_rates(codes, fail, c, rule):
    """Expected (recovered, misrecovered) for one image's candidate codes (FAIL_BIND already applied)."""
    def walk_common(all_fail):
        if all_fail:
            return 0.0, 0.0
        for cd in codes:
            if cd == PASS_OK:
                return 1.0, 0.0
            if cd == PASS_WRONG:
                return 0.0, 1.0
        return 0.0, 0.0

    rc_f, mc_f = walk_common(True)
    rc_s, mc_s = walk_common(False)
    common = (fail * rc_f + (1 - fail) * rc_s, fail * mc_f + (1 - fail) * mc_s)
    reach, rec, mis = 1.0, 0.0, 0.0     # independent failures, sequential
    for cd in codes:
        if cd in (PASS_OK, PASS_WRONG):
            hit = reach * (1 - fail)
            rec += hit if cd == PASS_OK else 0.0
            mis += hit if cd == PASS_WRONG else 0.0
            reach = reach * fail if rule == "fallback" else 0.0
        else:  # fetched (prob 1-fail) but failed verification -> move on; fetch failed -> rule decides
            reach = reach * (1 - fail) + (reach * fail if rule == "fallback" else 0.0)
    return c * common[0] + (1 - c) * rec, c * common[1] + (1 - c) * mis


def simulate(codes_mat, elig, z0, zc, u, c, rule):
    """Vectorized over (images, reps). Returns arrays recovered, misrecovered of shape (n_img, R)."""
    n, R = z0.shape
    shock = u < c
    done = np.zeros((n, R), bool)
    rec = np.zeros((n, R), bool)
    mis = np.zeros((n, R), bool)
    for pos in range(codes_mat.shape[1]):
        act = ~done & elig[:, pos][:, None]
        failed = np.where(shock, z0, zc[:, :, pos])
        cd = codes_mat[:, pos][:, None]
        fetched = act & ~failed
        rec |= fetched & (cd == PASS_OK)
        mis |= fetched & (cd == PASS_WRONG)
        done |= fetched & ((cd == PASS_OK) | (cd == PASS_WRONG))
        if rule == "hold":
            done |= act & failed
    return rec, mis


def boot_ci(per_image, groups_idx, rng):
    """Cluster bootstrap over images: mean and 95 % interval."""
    x = per_image[groups_idx]
    if len(x) == 0:
        return np.nan, np.nan, np.nan
    bs = rng.integers(len(x), size=(B, len(x)))
    m = x[bs].mean(1)
    return float(x.mean()), float(np.quantile(m, .025)), float(np.quantile(m, .975))


def main(reps):
    cat = json.loads((DATA / "catalog.json").read_text())
    dist = cat["distributed"]
    D, order, dtop, code, bind, labels = candidate_codes(cat)
    n = len(dist)
    grp = np.array([group_of(d) for d in dist])
    var = np.array([d["variant"] for d in dist])
    vid = np.array([d.get("video") or "" for d in dist])
    rng = np.random.default_rng(20261218)
    z0 = rng.random((n, reps)) < F                 # common draw
    zc = rng.random((n, reps, TOP)) < F            # per-candidate draws (by rank in the top-10 list)
    u = rng.random((n, reps))                      # which sessions get the common shock (coupled over c)

    rows, diffs, vrows, mrows = [], [], [], []
    brng = np.random.default_rng(7)
    for tau in TAUS:
        for i_n, N in enumerate(NS):
            elig = (dtop <= tau) & (np.arange(TOP)[None, :] < N)
            cm = np.where(elig, np.where((code <= 2) & (bind > tau), FAIL_BIND, code), 0)
            for c in CS:
                per = {}
                for rule in ("fallback", "hold"):
                    if N == 1 and rule == "hold":
                        continue
                    ex = np.array([exact_rates([cd for cd in cm[i] if cd], F, c, rule) if elig[i].any() else (0.0, 0.0)
                                   for i in range(n)])
                    srec, smis = simulate(cm, elig, z0, zc, u, c, rule)
                    per[rule] = ex
                    for g in ("reg-bsds", "reg-video", "near", "neg"):
                        for v in ("a", "b", "c"):
                            idx = np.where((grp == g) & (var == v))[0]
                            if len(idx) == 0:
                                continue
                            r_m, r_lo, r_hi = boot_ci(ex[:, 0], idx, brng)
                            m_m, m_lo, m_hi = boot_ci(ex[:, 1], idx, brng)
                            rows.append(dict(tau=tau, N=N, c=c, rule=rule, group=g, variant=v, n_img=len(idx),
                                             recovered=r_m, rec_lo=r_lo, rec_hi=r_hi,
                                             misrecovered=m_m, mis_lo=m_lo, mis_hi=m_hi,
                                             sim_recovered=float(srec[idx].mean()), sim_misrecovered=float(smis[idx].mean()),
                                             no_candidate=float((~elig[idx].any(1)).mean())))
                            if g in ("reg-video", "near"):
                                for vv in sorted(set(vid[idx])):
                                    jdx = idx[vid[idx] == vv]
                                    vrows.append(dict(tau=tau, N=N, c=c, rule=rule, group=g, variant=v, video=vv,
                                                      n_img=len(jdx), recovered=float(ex[jdx, 0].mean()),
                                                      misrecovered=float(ex[jdx, 1].mean())))
                if "hold" in per:
                    d_rec = per["fallback"][:, 0] - per["hold"][:, 0]
                    d_mis = per["fallback"][:, 1] - per["hold"][:, 1]
                    for g in ("reg-bsds", "reg-video", "near"):
                        for v in ("a", "b", "c"):
                            idx = np.where((grp == g) & (var == v))[0]
                            if len(idx) == 0:
                                continue
                            a1, a2, a3 = boot_ci(d_rec, idx, brng)
                            b1, b2, b3 = boot_ci(d_mis, idx, brng)
                            diffs.append(dict(tau=tau, N=N, c=c, group=g, variant=v, n_img=len(idx),
                                              d_recovered=a1, d_rec_lo=a2, d_rec_hi=a3,
                                              d_misrecovered=b1, d_mis_lo=b2, d_mis_hi=b3))
        # matching structure at this tau
        for g in ("reg-bsds", "reg-video", "near", "neg"):
            for v in ("a", "b", "c"):
                idx = np.where((grp == g) & (var == v))[0]
                if len(idx) == 0:
                    continue
                for vv in (sorted(set(vid[idx])) if g in ("reg-video", "near") else [""]):
                    jdx = idx[vid[idx] == vv] if vv else idx
                    true_rank = []
                    for i in jdx:
                        lab = dist[i]["true_label"]
                        ranks = [p for p in range(TOP) if dtop[i, p] <= tau and labels[order[i, p]] == lab]
                        true_rank.append(ranks[0] if ranks else -1)
                    true_rank = np.array(true_rank)
                    n_within = (dtop[jdx] <= tau).sum(1)
                    wrong_within = np.array([sum(1 for p in range(TOP) if dtop[i, p] <= tau and
                                                 labels[order[i, p]] != dist[i]["true_label"]) for i in jdx])
                    mrows.append(dict(tau=tau, group=g, variant=v, video=vv, n_img=len(jdx),
                                      true_found=float((true_rank >= 0).mean()) if g.startswith("reg") else np.nan,
                                      true_rank1=float((true_rank == 0).mean()) if g.startswith("reg") else np.nan,
                                      any_wrong=float((wrong_within > 0).mean()),
                                      mean_candidates=float(n_within.mean())))
        print(f"tau {tau} done")

    for name, rr in (("corr.csv", rows), ("corr_diff.csv", diffs), ("corr_video.csv", vrows), ("corr_matching.csv", mrows)):
        with open(RES / name, "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=list(rr[0]))
            w.writeheader()
            w.writerows(rr)
    # agreement between closed form and simulation
    a = np.array([[r["misrecovered"], r["sim_misrecovered"], r["recovered"], r["sim_recovered"]] for r in rows])
    meta = dict(f=F, reps=reps, bootstrap=B, n_images=n, n_registered=len(labels),
                videos={v: int(((vid == v) & (grp == "reg-video") & (var == "a")).sum()) for v in sorted(set(vid)) if v},
                max_abs_diff_mis=float(np.abs(a[:, 0] - a[:, 1]).max()),
                max_abs_diff_rec=float(np.abs(a[:, 2] - a[:, 3]).max()))
    (RES / "corr_meta.json").write_text(json.dumps(meta, indent=1))
    print(json.dumps(meta, indent=1))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--reps", type=int, default=50)
    main(ap.parse_args().reps)
