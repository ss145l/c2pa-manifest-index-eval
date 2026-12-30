#!/usr/bin/env python3
"""Measure how far behind public RPC endpoints are, to set p and t from data (plan step 3).

Every INTERVAL seconds, ask each endpoint for its latest block number. An endpoint is "behind" in a
sample when its block number is lower than the highest one seen in that round by THRESHOLD blocks or
more. p is then the fraction of (endpoint, round) samples that are behind.

Usage:
  python3 rpc_lag.py --urls urls.txt --interval 12 --duration 86400 --out lag.csv
  (urls.txt: one RPC URL per line; lines starting with # are skipped)

Only the Python standard library is used.
"""
import argparse
import csv
import json
import statistics
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor


def block_number(url: str, timeout: float) -> int | None:
    req = urllib.request.Request(url, data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "eth_blockNumber", "params": []}).encode(),
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return int(json.loads(r.read())["result"], 16)
    except Exception:
        return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--urls", required=True)
    ap.add_argument("--interval", type=float, default=12.0)
    ap.add_argument("--duration", type=float, default=3600.0)
    ap.add_argument("--threshold", type=int, default=1, help="blocks behind the best endpoint to count as behind")
    ap.add_argument("--timeout", type=float, default=5.0)
    ap.add_argument("--out", default="lag.csv")
    a = ap.parse_args()
    urls = [u.strip() for u in open(a.urls) if u.strip() and not u.startswith("#")]
    end = time.time() + a.duration
    rows = []
    with ThreadPoolExecutor(len(urls)) as ex:
        while time.time() < end:
            t0 = time.time()
            nums = list(ex.map(lambda u: block_number(u, a.timeout), urls))
            best = max([n for n in nums if n is not None], default=None)
            for u, n in zip(urls, nums):
                rows.append({"time": round(t0, 3), "url": u, "block": n if n is not None else "",
                             "lag": (best - n) if (n is not None and best is not None) else "",
                             "error": int(n is None)})
            time.sleep(max(0.0, a.interval - (time.time() - t0)))
    with open(a.out, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["time", "url", "block", "lag", "error"])
        w.writeheader()
        w.writerows(rows)
    print(f"{len(rows)} samples -> {a.out}")
    ok = [r for r in rows if r["lag"] != ""]
    behind = [r for r in ok if r["lag"] >= a.threshold]
    print(f"p (behind by >= {a.threshold} block) = {len(behind) / max(1, len(ok)):.3f}; error rate = {sum(r['error'] for r in rows) / max(1, len(rows)):.3f}")
    for u in urls:
        lags = [r["lag"] for r in ok if r["url"] == u]
        if lags:
            print(f"  {u}: p = {sum(l >= a.threshold for l in lags) / len(lags):.3f}, median lag {statistics.median(lags)} blocks, max {max(lags)}")


if __name__ == "__main__":
    main()
