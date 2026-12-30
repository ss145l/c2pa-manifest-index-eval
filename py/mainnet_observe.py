"""Read-only measurements on Ethereum mainnet through public RPC endpoints (no key, no ETH).

What the development chain cannot show, measured on the real network:
  1  finality delay: for every block first seen as `latest` during the run, the wall-clock time from its
     timestamp until the first moment any endpoint reports `finalized` >= that block
  2  RPC lag: every POLL seconds every endpoint is asked for its latest and finalized block; an endpoint
     is behind in a round when its latest block is lower than the highest latest block of that round
  3  state proofs: every PROOF_EVERY seconds, at the finalized block, eth_getProof for three contracts with
     small to large storage, in the same shape as one verified read of the thesis (4 slots, then 3 slots).
     The state root comes from the finalized header, checked to agree across endpoints. Proof size, fetch
     time and the CPU time of the Merkle-Patricia verification (eth_index.Reader.verify_proof) are kept
     apart (on Anvil the 4.4 ms included the local RPC round trips).

Usage: python3 mainnet_observe.py --duration 3600 --out ../results/mainnet
       python3 mainnet_observe.py --duration 86400 --poll 12 --proof-every 600 --out ../results/mainnet_24h
       (--endpoints FILE: one "name url" per line, to replace the six default endpoints)
Only reads; the wall clock of this machine is compared with block timestamps (checked by the
first-seen delay, which must be small and positive).
"""
from __future__ import annotations

import argparse
import csv
import json
import statistics as st
import threading
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from eth_index import Reader

ENDPOINTS = {
    "publicnode": "https://ethereum-rpc.publicnode.com",
    "llamarpc": "https://eth.llamarpc.com",
    "drpc": "https://eth.drpc.org",
    "1rpc": "https://1rpc.io/eth",
    "flashbots": "https://rpc.flashbots.net",
    "tenderly": "https://mainnet.gateway.tenderly.co",
}
# contracts whose storage tries range from small to large; slots 0..6 (empty slots give exclusion proofs)
TARGETS = {
    "deposit": "0x00000000219ab540356cBB839Cbe05303d7705Fa",   # beacon deposit contract, ~65 slots
    "weth": "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2",      # WETH9, large balance mapping
    "usdc": "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",      # USDC proxy, very large storage
}
POLL = 4.0
PROOF_EVERY = 120.0
TIMEOUT = 8.0


def rpc(url, method, params, timeout=TIMEOUT):
    req = urllib.request.Request(url, data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": method,
                                                       "params": params}).encode(),
                                 headers={"Content-Type": "application/json", "User-Agent": "rq2-thesis/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        out = json.loads(r.read())
    if "error" in out:
        raise RuntimeError(str(out["error"])[:120])
    return out["result"]


def head_pair(url):
    t0 = time.time()
    lat = rpc(url, "eth_getBlockByNumber", ["latest", False])
    fin = rpc(url, "eth_getBlockByNumber", ["finalized", False])
    return dict(t=t0, rtt_ms=(time.time() - t0) * 1e3, latest=int(lat["number"], 16),
                latest_ts=int(lat["timestamp"], 16), finalized=int(fin["number"], 16))


class Run:
    def __init__(self, out: Path, duration: float):
        self.out, self.duration = out, duration
        self.lock = threading.Lock()
        self.block_ts, self.first_seen, self.fin_time = {}, {}, {}
        self.fin_max = None
        out.mkdir(parents=True, exist_ok=True)
        self.f_lag = open(out / "lag.csv", "w", newline="")
        self.w_lag = csv.writer(self.f_lag)
        self.w_lag.writerow(["round", "t", "endpoint", "rtt_ms", "latest", "latest_ts", "finalized", "error"])
        self.f_pr = open(out / "proofs.csv", "w", newline="")
        self.w_pr = csv.writer(self.f_pr)
        self.w_pr.writerow(["t", "endpoint", "target", "block", "account_nodes", "account_bytes", "storage_bytes",
                            "total_bytes", "fetch_ms", "verify_ms", "ok", "error"])

    # ---------------------------------------------------------------- heads and finality
    def poll_round(self, k, pool):
        futs = {n: pool.submit(head_pair, u) for n, u in ENDPOINTS.items()}
        res = {}
        for n, f in futs.items():
            try:
                res[n] = f.result(timeout=TIMEOUT + 2)
            except Exception as e:
                res[n] = dict(error=type(e).__name__ + ":" + str(e)[:80])
        now = time.time()
        with self.lock:
            for n, r in res.items():
                if "error" in r:
                    self.w_lag.writerow([k, f"{now:.3f}", n, "", "", "", "", r["error"]])
                    continue
                self.w_lag.writerow([k, f"{r['t']:.3f}", n, f"{r['rtt_ms']:.1f}", r["latest"], r["latest_ts"],
                                     r["finalized"], ""])
                self.block_ts[r["latest"]] = r["latest_ts"]
                self.first_seen.setdefault(r["latest"], r["t"])
                f = r["finalized"]
                if self.fin_max is None:
                    self.fin_max = f
                elif f > self.fin_max:
                    for b in range(self.fin_max + 1, f + 1):
                        self.fin_time.setdefault(b, r["t"])
                    self.fin_max = f
            self.f_lag.flush()

    # ---------------------------------------------------------------- state proofs
    def proof_round(self):
        prim = ENDPOINTS["publicnode"]
        try:
            fin = int(rpc(prim, "eth_getBlockByNumber", ["finalized", False])["number"], 16)
        except Exception:
            return
        roots = {}
        for n, u in ENDPOINTS.items():
            try:
                roots[n] = rpc(u, "eth_getBlockByNumber", [hex(fin), False])["stateRoot"]
            except Exception:
                pass
        if not roots:
            return
        vals = list(roots.values())
        root = max(set(vals), key=vals.count)
        agree = vals.count(root)
        (self.out / "roots.jsonl").open("a").write(json.dumps(dict(t=time.time(), block=fin, root=root,
                                                                    agree=agree, asked=len(roots))) + "\n")
        rb = bytes.fromhex(root[2:])
        for n, u in ENDPOINTS.items():
            for tname, addr in TARGETS.items():
                row = [f"{time.time():.3f}", n, tname, fin]
                try:
                    t0 = time.perf_counter()
                    p1 = rpc(u, "eth_getProof", [addr, ["0x%064x" % s for s in (0, 1, 2, 3)], hex(fin)], 15)
                    p2 = rpc(u, "eth_getProof", [addr, ["0x%064x" % s for s in (4, 5, 6)], hex(fin)], 15)
                    fetch = (time.perf_counter() - t0) * 1e3
                    ms = []
                    for _ in range(5):
                        t1 = time.perf_counter()
                        Reader.verify_proof(p1, addr, rb)
                        Reader.verify_proof(p2, addr, rb)
                        ms.append((time.perf_counter() - t1) * 1e3)
                    acc = sum(len(bytes.fromhex(x[2:])) for x in p1["accountProof"])
                    sto = sum(len(bytes.fromhex(x[2:])) for p in (p1, p2) for sp in p["storageProof"]
                              for x in sp["proof"])
                    total = acc + sum(len(bytes.fromhex(x[2:])) for x in p2["accountProof"]) + sto
                    row += [len(p1["accountProof"]), acc, sto, total, f"{fetch:.1f}", f"{st.median(ms):.3f}", 1, ""]
                except Exception as e:
                    row += ["", "", "", "", "", "", 0, type(e).__name__ + ":" + str(e)[:80]]
                with self.lock:
                    self.w_pr.writerow(row)
                    self.f_pr.flush()

    def proof_loop(self, stop):
        while not stop.is_set():
            self.proof_round()
            stop.wait(PROOF_EVERY)

    # ---------------------------------------------------------------- main loop and summary
    def run(self):
        stop = threading.Event()
        th = threading.Thread(target=self.proof_loop, args=(stop,), daemon=True)
        th.start()
        t_end = time.time() + self.duration
        k = 0
        with ThreadPoolExecutor(len(ENDPOINTS)) as pool:
            while time.time() < t_end:
                t0 = time.time()
                self.poll_round(k, pool)
                k += 1
                self.dump_finality()
                time.sleep(max(0.0, POLL - (time.time() - t0)))
        stop.set()
        th.join(timeout=60)
        self.dump_finality()
        self.f_lag.close()
        self.f_pr.close()

    def dump_finality(self):
        with self.lock:
            t_start = min(self.first_seen.values()) if self.first_seen else 0
            rows = []
            for b, tf in sorted(self.fin_time.items()):
                if b in self.block_ts and b in self.first_seen and self.first_seen[b] > t_start + POLL:
                    rows.append((b, self.block_ts[b], f"{self.first_seen[b]:.3f}", f"{tf:.3f}",
                                 f"{self.first_seen[b] - self.block_ts[b]:.1f}", f"{tf - self.block_ts[b]:.1f}"))
        with open(self.out / "finality.csv", "w", newline="") as f:
            w = csv.writer(f)
            w.writerow(["block", "block_ts", "first_seen", "finalized_seen", "seen_delay_s", "finality_delay_s"])
            w.writerows(rows)


def main():
    global POLL, PROOF_EVERY
    ap = argparse.ArgumentParser()
    ap.add_argument("--duration", type=float, default=3600)
    ap.add_argument("--out", default=str(Path(__file__).resolve().parents[1] / "results" / "mainnet"))
    ap.add_argument("--poll", type=float, default=POLL, help="seconds between rounds of head queries (12 for long runs)")
    ap.add_argument("--proof-every", type=float, default=PROOF_EVERY, help="seconds between rounds of state proofs")
    ap.add_argument("--endpoints", help='file with one "name url" per line')
    a = ap.parse_args()
    POLL, PROOF_EVERY = a.poll, a.proof_every
    if a.endpoints:
        ENDPOINTS.clear()
        for line in Path(a.endpoints).read_text().splitlines():
            if line.strip() and not line.startswith("#"):
                name, url = line.split()[:2]
                ENDPOINTS[name] = url
        if "publicnode" not in ENDPOINTS:
            raise SystemExit("the endpoint list needs a line named publicnode (used for the finalized block of the proofs)")
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "settings.json").write_text(json.dumps(dict(start_utc=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                                                       duration_s=a.duration, poll_s=POLL, proof_every_s=PROOF_EVERY,
                                                       endpoints=ENDPOINTS, targets=TARGETS), indent=1))
    Run(out, a.duration).run()


if __name__ == "__main__":
    main()
