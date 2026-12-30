"""Steps 3-4 of the revised plan: end-to-end recovery from real matching results.

Pipeline for each distributed image x (all stages are real computations):
  (1) matching   PDQ(x) against the soft-binding database (one value per registered manifest);
                 candidates = manifests within Hamming distance tau, nearest first, at most N
  (2) index      look the candidate's identifier up in the Ethereum index (Anvil, real reads) or the
                 replicated HTTP index (real Ed25519 snapshots/timestamps)
  (3) storage    fetch the manifest store from the URLs the index returned
  (4) verify     keccak(store) == hash in the index, then C2PA validation with c2pa-python:
                   variant (a): put the store back at the offset its c2pa.hash.data names, then the
                                whole file must validate as Trusted (hard binding included)
                   variants (b)(c): claim signature validated and signer trusted; the only failure
                                allowed is assertion.dataHash.mismatch (the pixels were re-encoded)
  (5) binding    the PDQ value in the signed c2pa.soft-binding assertion is within tau of PDQ(x)
The first candidate that passes all five stages is accepted. Accepting a manifest whose label is
not the image's true label is a misrecovery; for images with no manifest, accepting anything is.

Index conditions
  C0 normal   : old storage alive, every responder healthy
  C1 degraded : old storage lost, each responder stuck before the update with prob p = 0.5, k = 3
Read time is t = 2 h after the update for all methods.

Usage: python3 run_e2e.py [--reps 30]
"""
from __future__ import annotations

import argparse
import base64
import csv
import io
import json
import math
import os
import shutil
import signal
import subprocess
import sys
import time
import zlib
from collections import Counter, defaultdict
from pathlib import Path

import c2pa
import numpy as np
from eth_utils import keccak

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "py"))
from eth_index import Chain, Reader, finalized_block, SLOT_SECONDS  # noqa: E402
from http_index import Client, HttpEntry, Operator  # noqa: E402
from jpeg_jumbf import insert  # noqa: E402

DATA = HERE / "data"
RES = HERE.parent / "results"
ANVIL = shutil.which("anvil") or os.path.expanduser("~/.foundry/bin/anvil")
PORT = 8549
T_READ = 7200          # seconds after the update
HTTP_T = 3600          # timestamp expiry
DELTA, TAU_SIGN = 300, 60
TAUS = [8, 16, 24, 31, 40, 48, 56]
NS = [1, 3]
POLICIES = ["fallback", "hold"]  # hold: stop when the index or the storage cannot be reached
OUTCOMES = ["recovered", "misrecovered", "no_candidate", "fail_index", "fail_storage", "fail_verify",
            "fail_binding"]


def popcount_rows(a: np.ndarray) -> np.ndarray:
    return np.unpackbits(a, axis=-1).sum(-1)


class Verifier:
    """Stage 4 and 5 inputs, cached by (image, manifest)."""

    def __init__(self, cat):
        anchors = (HERE / "test_intermediate_ca.pem").read_text()
        self.ctx = c2pa.Context.from_dict({"trust": {"trust_anchors": anchors}})
        self.cache = {}
        self.meta = {}  # label -> (exclusion start, soft-binding bits)
        self.n_calls = 0
        self.ms = []

    def manifest_meta(self, label, store, x):
        if label not in self.meta:
            r = c2pa.Reader("image/jpeg", io.BytesIO(x), manifest_data=store, context=self.ctx)
            st = json.loads(r.detailed_json())["manifests"][label]["assertion_store"]
            sb = np.frombuffer(base64.b64decode(st["c2pa.soft-binding"]["blocks"][0]["value"]), np.uint8)
            self.meta[label] = (st["c2pa.hash.data"]["exclusions"][0]["start"], sb)
        return self.meta[label]

    def c2pa_ok(self, img, label, store, x) -> tuple[bool, str]:
        key = (img["name"], label)
        if key not in self.cache:
            t0 = time.perf_counter()
            self.n_calls += 1
            try:
                if img["variant"] == "a":
                    start, _ = self.manifest_meta(label, store, x)
                    full = insert(x, store, start)
                    r = c2pa.Reader("image/jpeg", io.BytesIO(full), context=self.ctx)
                    vr = json.loads(r.json())["validation_results"]["activeManifest"]
                    fails = [f["code"] for f in vr["failure"]]
                    ok = r.get_validation_state() == "Trusted" and not fails
                else:
                    r = c2pa.Reader("image/jpeg", io.BytesIO(x), manifest_data=store, context=self.ctx)
                    vr = json.loads(r.json())["validation_results"]["activeManifest"]
                    fails = [f["code"] for f in vr["failure"]]
                    succ = {s["code"] for s in vr["success"]}
                    ok = (set(fails) <= {"assertion.dataHash.mismatch"}
                          and {"claimSignature.validated", "signingCredential.trusted"} <= succ)
                self.cache[key] = (ok, ",".join(sorted(set(fails))))
            except c2pa.C2paError as e:
                self.cache[key] = (False, type(e).__name__)
            self.ms.append((time.perf_counter() - t0) * 1e3)
        return self.cache[key]


# ------------------------------------------------------------------ index back ends
class EthIndex:
    """Real chain: register v1 (old storage), update to v2 (new storage), read at t = 2 h."""

    def __init__(self, cat, old_url, new_url, stores):
        self.proc = subprocess.Popen([ANVIL, "--port", str(PORT), "--silent", "--timestamp", "1800000000",
                                      "--slots-in-an-epoch", "32"], stdout=subprocess.DEVNULL,
                                     stderr=subprocess.DEVNULL)
        time.sleep(2)
        ch = Chain(f"http://127.0.0.1:{PORT}")
        c, _ = ch.deploy()
        rd = Reader(ch, c)
        regs = cat["registered"]
        gas_reg, gas_upd = [], []
        for r in regs:
            rc = ch.send(c.functions.register(keccak(r["label"].encode()), keccak(stores[r["label"]]),
                                              old_url(r["label"])), 1)
            gas_reg.append(rc.gasUsed)
        ch.mine(200)  # registrations finalized long before the update
        first_update = ch.head() + 1
        for r in regs:
            rc = ch.send(c.functions.update(keccak(r["label"].encode()), keccak(stores[r["label"]]),
                                            new_url(r["label"]), 2), 1)
            gas_upd.append(rc.gasUsed)
        last_update = ch.head()
        ch.mine(T_READ // SLOT_SECONDS)
        head = ch.head()
        B = finalized_block(head)
        assert B >= last_update
        root = ch.state_root(B)
        hs = first_update - 1  # a stuck node's head
        self.healthy, self.stuck, self.own = {}, {}, {}
        for r in regs:
            k = keccak(r["label"].encode())
            ev, _ = rd.verified_read(k, B, root)
            self.healthy[r["label"]] = (ev.version, ev.urls, ev.manifest_hash)
            own = rd.call(k, B)
            self.own[r["label"]] = (own.version, own.urls, own.manifest_hash)
            stale_proofs = {}

            def prover(slots, k=k, cache=stale_proofs):
                if tuple(slots) not in cache:
                    cache[tuple(slots)] = rd.get_proof(list(slots), hs)
                return cache[tuple(slots)]
            try:
                ev2, _ = rd.verified_read(k, B, root, prover=prover)
                self.stuck[r["label"]] = (ev2.version, ev2.urls, ev2.manifest_hash)
            except Exception as e:  # the stuck node's proof does not match the trusted root
                self.stuck[r["label"]] = None
        self.gas = dict(register=int(np.median(gas_reg)), update=int(np.median(gas_upd)))
        self.proc.send_signal(signal.SIGTERM)
        self.proc.wait()

    def lookup(self, label, path, p, k, rng):
        if path == "own":
            return self.own[label]
        got = []
        for _ in range(k):
            v = self.stuck[label] if rng.random() < p else self.healthy[label]
            if v is not None:
                got.append(v)
        return max(got, key=lambda e: e[0]) if got else None


class HttpIndex:
    def __init__(self, cat, old_url, new_url, stores):
        self.op = Operator()
        self.client = Client(self.op.pub)
        regs = cat["registered"]
        e1 = {r["label"]: HttpEntry(r["label"], (old_url(r["label"]),), keccak(stores[r["label"]]), 1) for r in regs}
        e2 = {r["label"]: HttpEntry(r["label"], (new_url(r["label"]),), keccak(stores[r["label"]]), 2) for r in regs}
        self.s1, self.s2 = self.op.sign_snapshot(e1, 1), self.op.sign_snapshot(e2, 2)
        self.snapshot_bytes = len(self.s2.payload)
        self._memo = {}

    def _check(self, snap, ts, label):
        key = (id(snap), id(ts), label)
        if key not in self._memo:
            self._memo[key] = self.client.check(snap, ts, label, now=T_READ)
        return self._memo[key]

    def lookup(self, label, p, k, rng):
        got = []
        for _ in range(k):
            if rng.random() < p:   # stuck: last synced before the update
                s = -rng.uniform(0, DELTA)
                snap = self.s1
            else:                   # healthy: synced at most DELTA ago
                s = T_READ - rng.uniform(0, DELTA)
                snap = self.s2
            ts = self.op.sign_timestamp(snap, TAU_SIGN * math.floor(s / TAU_SIGN), HTTP_T)
            e, _ = self._check(snap, ts, label)
            if e is not None:
                got.append((e.version, e.urls, e.manifest_hash))
        return max(got, key=lambda e: e[0]) if got else None


# ------------------------------------------------------------------ the pipeline
def main(reps: int):
    cat = json.loads((DATA / "catalog.json").read_text())
    regs = cat["registered"]
    labels = [r["label"] for r in regs]
    stores = {r["label"]: (DATA / r["store"]).read_bytes() for r in regs}
    old_url = lambda l: f"https://storage-a.example.org/manifests/{l[9:]}.c2pa"
    new_url = lambda l: f"https://storage-b.example.net/m/{l[9:]}.c2pa"
    db = np.stack([np.frombuffer(bytes.fromhex(r["soft_binding"]), np.uint8) for r in regs])

    dist = cat["distributed"]
    imgs = {d["name"]: (DATA / d["path"]).read_bytes() for d in dist}
    q = np.stack([np.frombuffer(bytes.fromhex(d["pdq"]), np.uint8) for d in dist])
    D = popcount_rows(q[:, None, :] ^ db[None, :, :])  # images x registered
    order = np.argsort(D, axis=1, kind="stable")

    t0 = time.time()
    eth = EthIndex(cat, old_url, new_url, stores)
    http = HttpIndex(cat, old_url, new_url, stores)
    print(f"index set up in {time.time()-t0:.0f}s; gas {eth.gas}; HTTP snapshot {http.snapshot_bytes} B")
    ver = Verifier(cat)

    def fetch(urls, storage):
        for u in urls:
            if u.startswith("https://storage-b."):
                return stores[labels_by_suffix[u.split("/")[-1][:-5]]]
            if u.startswith("https://storage-a.") and storage == "alive":
                return stores[labels_by_suffix[u.split("/")[-1][:-5]]]
        return None
    labels_by_suffix = {l[9:]: l for l in labels}

    methods = ["ETH-own", "ETH-lc", "HTTP-T1h"]
    conds = {"C0": dict(storage="alive", p=0.0, k=3), "C1": dict(storage="lost", p=0.5, k=3)}
    rows, match_rows = [], []
    bind_d = {}  # (image, label) -> Hamming distance to the signed soft-binding value

    # stage 1 statistics (independent of the index)
    for tau in TAUS:
        for i, d in enumerate(dist):
            within = int((D[i] <= tau).sum())
            true = d["true_label"]
            nearest = labels[order[i, 0]]
            match_rows.append(dict(tau=tau, name=d["name"], cls=d["cls"], variant=d["variant"],
                                   n_within=within, top1_correct=int(true is not None and D[i, order[i, 0]] <= tau
                                                                    and nearest == true),
                                   true_within=int(true is not None and D[i, labels.index(true)] <= tau),
                                   d_true=int(D[i, labels.index(true)]) if true else -1,
                                   d_nearest=int(D[i, order[i, 0]])))

    for cname, cond in conds.items():
        R = 1 if cond["p"] == 0 else reps
        for meth in methods:
            for tau in TAUS:
                for N, policy in [(n, pol) for n in NS for pol in POLICIES if not (n == 1 and pol == "hold")]:
                    counts = defaultdict(Counter)
                    rng = np.random.default_rng(zlib.crc32(f"{cname}:{meth}:{tau}:{N}".encode()))  # same draws for both policies
                    for rep in range(R):
                        for i, d in enumerate(dist):
                            cands = [labels[j] for j in order[i, :N] if D[i, j] <= tau]
                            sub = d["cls"] + ("-video" if d["name"].startswith("video-") else "-bsds" if d["cls"] == "reg" else "")
                            grp = (sub, d["variant"])
                            if not cands:
                                counts[grp]["no_candidate"] += 1
                                continue
                            outcome = None
                            x = imgs[d["name"]]
                            for lab in cands:
                                if meth == "ETH-own":
                                    e = eth.lookup(lab, "own", 0, 0, rng)
                                elif meth == "ETH-lc":
                                    e = eth.lookup(lab, "lc", cond["p"], cond["k"], rng)
                                else:
                                    e = http.lookup(lab, cond["p"], cond["k"], rng)
                                if e is None:
                                    stage = "fail_index"
                                else:
                                    got = fetch(e[1], cond["storage"])
                                    if got is None:
                                        stage = "fail_storage"
                                    elif keccak(got) != e[2]:
                                        stage = "fail_verify"
                                    else:
                                        ok, _ = ver.c2pa_ok(d, lab, got, x)
                                        if not ok:
                                            stage = "fail_verify"
                                        else:
                                            bk = (i, lab)
                                            if bk not in bind_d:
                                                _, sb = ver.manifest_meta(lab, got, x)
                                                q_i = np.frombuffer(bytes.fromhex(d["pdq"]), np.uint8)
                                                bind_d[bk] = int(np.unpackbits(sb ^ q_i).sum())
                                            if bind_d[bk] > tau:
                                                stage = "fail_binding"
                                            else:
                                                stage = "recovered" if lab == d["true_label"] else "misrecovered"
                                if stage in ("recovered", "misrecovered"):
                                    outcome = stage
                                    break
                                if outcome is None:
                                    outcome = stage  # keep the first candidate's failure stage
                                if policy == "hold" and stage in ("fail_index", "fail_storage"):
                                    break
                            counts[grp][outcome] += 1
                    for (cls, var), c in counts.items():
                        n = sum(c.values())
                        rows.append(dict(cond=cname, method=meth, tau=tau, N=N, policy=policy, cls=cls, variant=var, n=n,
                                         **{o: c[o] / n for o in OUTCOMES}))
        print(f"{cname} done ({time.time()-t0:.0f}s, {ver.n_calls} C2PA validations)")

    with open(RES / "e2e.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["cond", "method", "tau", "N", "policy", "cls", "variant", "n", *OUTCOMES])
        w.writeheader()
        w.writerows(rows)
    with open(RES / "e2e_matching.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(match_rows[0]))
        w.writeheader()
        w.writerows(match_rows)
    fails = Counter(v[1] for v in ver.cache.values() if not v[0])
    meta = dict(gas=eth.gas, http_snapshot_bytes=http.snapshot_bytes, n_registered=len(regs),
                n_distributed=len(dist), store_bytes_median=int(np.median([len(s) for s in stores.values()])),
                c2pa_validations=ver.n_calls, c2pa_ms_median=round(float(np.median(ver.ms)), 1),
                c2pa_failure_codes=dict(fails), reps=reps, t_read=T_READ, http_expiry=HTTP_T)
    (RES / "e2e_meta.json").write_text(json.dumps(meta, indent=1))
    print(json.dumps(meta, indent=1))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--reps", type=int, default=30)
    main(ap.parse_args().reps)
