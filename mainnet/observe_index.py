#!/usr/bin/env python3
"""Read the deployed index contracts through six public RPCs, as a light client would.

Each round, for one sample (in turn), every RPC is asked for
  index   the ManifestIndex entry with state proofs (eth_getProof), checked against the agreed root
  commit  the ManifestCommit commitment with a state proof
  loghead the ManifestIndexLog head with a state proof, and the URL list from its event logs (eth_getLogs)
and the answer is compared with what the registrant last wrote (version, manifest hash, URL).

Usage: python3 observe_index.py --run run --duration 7200 --every 300 --out ../results/mainnet_index
Output: observe.csv (one row per round, RPC and read), roots.jsonl, summary.json
"""
from __future__ import annotations

import argparse
import csv
import json
import statistics as st
import time
from pathlib import Path

from eth_utils import keccak

GAP = 2.0  # seconds between two reads from the same RPC, to stay under public rate limits

from reader import (ENDPOINTS, agreed_finalized, read_commit, read_index, read_log_head, timed,
                    urls_from_log)

HERE = Path(__file__).resolve().parent


def expected(run: Path, samples: list, block: int) -> dict:
    """What each sample's entry should be at `block`: the latest successful write at or before it."""
    txs = [json.loads(l) for l in (run / "txs.jsonl").read_text().splitlines() if l.strip()]
    out = {}
    for s in samples:
        rows = [t for t in txs if t.get("sample") == s["name"] and t["status"] == 1 and t["block"] <= block
                and t.get("contract_name") == "ManifestIndex"]
        if rows:
            v = max(t["version"] for t in rows)
            cfg = json.loads((run / "config_used.json").read_text())
            out[s["name"]] = dict(version=v, url=f"{cfg['raw_base']}/v{v}/{s['name']}.c2pa")
    return out


def main(a):
    run = Path(a.run)
    dep = json.loads((run / "deployments.json").read_text())
    samples = json.loads((HERE / "samples" / "samples.json").read_text())
    entries = run / "entries"
    eps = dict(ENDPOINTS) if not a.endpoints else json.loads(Path(a.endpoints).read_text())
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    first_block = min(d["block"] for d in dep.values())
    f = (out / "observe.csv").open("w", newline="")
    w = csv.DictWriter(f, fieldnames=["round", "t", "block", "endpoint", "read", "sample", "ok", "correct", "ms",
                                      "proof_bytes", "version", "error"])
    w.writeheader()
    t_end, rnd = time.time() + a.duration, 0
    while True:
        t0 = time.time()
        try:
            block, root, roots = agreed_finalized(eps)
        except Exception as e:
            print("no agreed finalized root:", e)
            time.sleep(a.every)
            continue
        with (out / "roots.jsonl").open("a") as g:
            g.write(json.dumps(dict(round=rnd, t=t0, block=block, root="0x" + root.hex(), reported=roots)) + "\n")
        exp = expected(run, samples, block)
        s = samples[rnd % len(samples)]
        key = bytes.fromhex(s["key"][2:])
        e = exp.get(s["name"])
        for name, url in eps.items():
            time.sleep(GAP)
            res, ms, err = timed(read_index, url, dep["ManifestIndex"]["address"], key, block, root)
            ok = res is not None
            corr = ok and e is not None and res[0].version == e["version"] and res[0].urls == (e["url"],) \
                and res[0].manifest_hash.hex() == s["manifest_keccak"][2:]
            w.writerow(dict(round=rnd, t=t0, block=block, endpoint=name, read="index", sample=s["name"], ok=int(ok),
                            correct=int(bool(corr)), ms=round(ms, 1), proof_bytes=res[1] if ok else "",
                            version=res[0].version if ok else "", error=err or ""))
            # ManifestCommit: the commitment must equal keccak(body) of the latest signed entry
            if e is not None:
                body = json.loads((entries / f"{s['name']}.v{e['version']}.json").read_text())
                ckey = bytes.fromhex(body["key"][2:])
                time.sleep(GAP)
                res, ms, err = timed(read_commit, url, dep["ManifestCommit"]["address"], ckey, block, root)
                ok = res is not None
                corr = ok and res[0] == keccak(body["body"].encode())
                w.writerow(dict(round=rnd, t=t0, block=block, endpoint=name, read="commit", sample=s["name"], ok=int(ok),
                                correct=int(bool(corr)), ms=round(ms, 1), proof_bytes=res[1] if ok else "",
                                version=e["version"] if corr else "", error=err or ""))
            # ManifestIndexLog: verified head, then the URL list from the logs
            time.sleep(GAP)
            res, ms, err = timed(read_log_head, url, dep["ManifestIndexLog"]["address"], key, block, root)
            urls, ms2, err2 = (None, 0.0, None)
            if res is not None:
                urls, ms2, err2 = timed(urls_from_log, url, dep["ManifestIndexLog"]["address"], key, res[0],
                                        first_block, block)
            ok = urls is not None
            corr = ok and e is not None and urls == e["url"]
            w.writerow(dict(round=rnd, t=t0, block=block, endpoint=name, read="loghead", sample=s["name"], ok=int(ok),
                            correct=int(bool(corr)), ms=round(ms + ms2, 1), proof_bytes=res[1] if res else "",
                            version=res[0]["version"] if res else "", error=err or err2 or ""))
        f.flush()
        print(time.strftime("%H:%M:%S"), f"round {rnd} block {block} sample {s['name']}")
        rnd += 1
        if time.time() + a.every > t_end:
            break
        time.sleep(max(0, a.every - (time.time() - t0)))
    f.close()
    summarize(out)


def summarize(out: Path):
    rows = list(csv.DictReader((out / "observe.csv").open()))
    summ = {}
    for ep in sorted({r["endpoint"] for r in rows}):
        for rd in ("index", "commit", "loghead"):
            rs = [r for r in rows if r["endpoint"] == ep and r["read"] == rd]
            if not rs:
                continue
            okr = [r for r in rs if r["ok"] == "1"]
            errs = {}
            for r in rs:
                if r["error"]:
                    k = r["error"].split(":")[0]
                    errs[k] = errs.get(k, 0) + 1
            summ.setdefault(ep, {})[rd] = dict(
                reads=len(rs), ok=len(okr), correct=sum(r["correct"] == "1" for r in rs),
                ms_median=round(st.median(float(r["ms"]) for r in okr), 1) if okr else None,
                proof_bytes=sorted({int(r["proof_bytes"]) for r in okr if r["proof_bytes"]}), errors=errs)
    (out / "summary.json").write_text(json.dumps(summ, indent=1) + "\n")
    print(json.dumps(summ, indent=1))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--run", default=str(HERE / "run"))
    ap.add_argument("--duration", type=float, default=7200)
    ap.add_argument("--every", type=float, default=300)
    ap.add_argument("--endpoints", help="JSON file {name: url}, instead of the six public RPCs")
    ap.add_argument("--out", default=str(HERE.parent / "results" / "mainnet_index"))
    ap.add_argument("--gap", type=float, default=GAP, help="seconds between reads from one RPC")
    a = ap.parse_args()
    GAP = a.gap
    main(a)
