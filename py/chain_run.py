"""Part A: run the Ethereum timeline once on a fresh Anvil chain and record every read the
Monte Carlo needs, so the experiment can sample responders without touching the chain again.

Timeline: 32 identifiers registered (v1 -> old storage). From an epoch boundary bu0, identifier j is
updated (v2 -> new storage) in block bu0 + j, so the 32 updates cover every slot position in an epoch.
For each identifier and each elapsed time t, the reader's view is block h = bu_j + t/12:
  latest    -> block h
  finalized -> finalized_block(h)
Responders:
  healthy   : serves the requested block
  stuck     : stopped at bu_j - 1 (one block before the update). Asked for a block it has, it serves it;
              asked for a newer block, it can only serve its own head, and a light client rejects that.
  malicious : public-RPC path -> invents an entry pointing to the attacker (claims a far-ahead block);
              light-client path -> edits a proof value, which the Merkle check rejects.
Every read below is a real eth_call or a real eth_getProof checked against the block's state root.
"""
from __future__ import annotations

import os
import pickle
import shutil
import signal
import subprocess
import time
from pathlib import Path

from eth_index import Chain, Reader, finalized_block, tamper_redirect, SLOT_SECONDS, SLOTS_PER_EPOCH
from world import World

ROOT = Path(__file__).resolve().parents[1]
RES = ROOT / "results"
RES.mkdir(exist_ok=True)
ANVIL = shutil.which("anvil") or os.path.expanduser("~/.foundry/bin/anvil")
PORT = 8546
T_GRID = [60, 300, 900, 1800, 3600, 7200, 21600, 86400, 172800]  # seconds after the update block


def start_anvil():
    proc = subprocess.Popen([ANVIL, "--port", str(PORT), "--silent", "--timestamp", "1800000000",
                             "--slots-in-an-epoch", "32"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(2)
    return proc


def entry_tuple(ev):
    return ("ok", ev.version, ev.urls, ev.manifest_hash, ev.block)


def run():
    proc = start_anvil()
    try:
        ch = Chain(f"http://127.0.0.1:{PORT}")
        w3 = ch.w3
        world = World()
        c, _ = ch.deploy()
        rd = Reader(ch, c)

        def at_next_slot(fn, sender=1):
            ts = ch.block_time(ch.head()) + SLOT_SECONDS
            w3.provider.make_request("evm_setNextBlockTimestamp", [ts])
            return ch.send(fn, sender)

        for a in world.assets:
            at_next_slot(c.functions.register(a.key32, world.h(a.true_bytes), a.old_url))
        # move to an epoch boundary, far enough that the registrations are finalized
        h = ch.head()
        target = (h // SLOTS_PER_EPOCH + 4) * SLOTS_PER_EPOCH - 1
        ch.mine(target - h)
        bu = {}
        for a in world.assets:
            r = at_next_slot(c.functions.update(a.key32, world.h(a.true_bytes), a.new_url, 2))
            bu[a.j] = r.blockNumber
        assert bu[0] % SLOTS_PER_EPOCH == 0 and bu[31] == bu[0] + 31

        # proofs a stuck node can still serve, fetched while its head is recent
        stuck_proofs = {}
        for a in world.assets:
            hs = bu[a.j] - 1
            cache = {}

            def prover(slots, hs=hs, cache=cache):
                k = tuple(slots)
                if k not in cache:
                    cache[k] = rd.get_proof(list(slots), hs)
                return cache[k]
            rd.verified_read(a.key32, hs, ch.state_root(hs), prover=prover)  # fills the cache
            stuck_proofs[a.j] = cache
        stuck_rpc = {}
        for a in world.assets:
            hs = bu[a.j] - 1
            for mode, b in (("latest", hs), ("finalized", finalized_block(hs))):
                stuck_rpc[(a.j, mode)] = entry_tuple(rd.call(a.key32, b))

        # checkpoints, in chain order
        cps = sorted((bu[a.j] + t // SLOT_SECONDS, a.j, t) for a in world.assets for t in T_GRID)
        # exact finality boundary per identifier: first n with finalized_block(bu+n) >= bu
        boundary = {}
        for a in world.assets:
            n = 0
            while finalized_block(bu[a.j] + n) < bu[a.j]:
                n += 1
            boundary[a.j] = n
            cps.append((bu[a.j] + n - 1, a.j, f"fin_before"))
            cps.append((bu[a.j] + n, a.j, f"fin_at"))
        cps.sort(key=lambda x: x[0])

        cache, proof_bytes, verify_ms, bcheck = {}, [], [], []
        for h, j, t in cps:
            if ch.head() < h:
                ch.mine(h - ch.head())
            a = world.assets[j]
            if isinstance(t, str):  # finality boundary check with a real call
                ev = rd.call(a.key32, finalized_block(h))
                bcheck.append((j, t, boundary[j], finalized_block(h), ev.version))
                continue
            for mode in ("latest", "finalized"):
                B = h if mode == "latest" else finalized_block(h)
                root = ch.state_root(B)
                cache[(j, t, mode, "healthy", "rpc")] = entry_tuple(rd.call(a.key32, B))
                t0 = time.perf_counter()
                ev, size = rd.verified_read(a.key32, B, root)
                verify_ms.append((time.perf_counter() - t0) * 1e3)
                proof_bytes.append(size)
                cache[(j, t, mode, "healthy", "lc")] = entry_tuple(ev)
                # stuck node
                hs = bu[j] - 1
                hs_view = hs if mode == "latest" else finalized_block(hs)
                cache[(j, t, mode, "stuck", "rpc")] = stuck_rpc[(j, mode)]
                try:
                    if B <= hs:
                        ev, _ = rd.verified_read(a.key32, B, root)  # it has block B
                    else:
                        ev, _ = rd.verified_read(a.key32, B, root, prover=lambda s, c=stuck_proofs[j]: c[tuple(s)])
                    cache[(j, t, mode, "stuck", "lc")] = entry_tuple(ev)
                except Exception as e:
                    cache[(j, t, mode, "stuck", "lc")] = ("fail", type(e).__name__)
                # malicious node
                cache[(j, t, mode, "malicious", "rpc")] = ("ok", 99, (a.evil_url,), world.h(a.evil_bytes), B + 10_000)
                try:
                    ev, _ = rd.verified_read(a.key32, B, root, tamper=tamper_redirect)
                    cache[(j, t, mode, "malicious", "lc")] = entry_tuple(ev)
                except Exception as e:
                    cache[(j, t, mode, "malicious", "lc")] = ("fail", type(e).__name__)
        meta = {"bu": bu, "boundary_slots": boundary, "boundary_checks": bcheck,
                "proof_bytes": proof_bytes, "verify_ms": verify_ms, "T_GRID": T_GRID,
                "final_head": ch.head()}
        with open(RES / "eth_cache.pkl", "wb") as f:
            pickle.dump({"cache": cache, "meta": meta}, f)
        return cache, meta
    finally:
        proc.send_signal(signal.SIGTERM)
        proc.wait()


if __name__ == "__main__":
    t0 = time.time()
    cache, meta = run()
    import statistics as st
    print(f"reads cached: {len(cache)}  in {time.time()-t0:.0f}s, final head {meta['final_head']}")
    ok = all((t == "fin_before" and v == 1) or (t == "fin_at" and v == 2) for _, t, _, _, v in meta["boundary_checks"])
    print("finality boundary checks pass:", ok)
    bs = sorted(meta["boundary_slots"].values())
    print("finality delay in slots: min", bs[0], "max", bs[-1], "-> minutes", bs[0]*12/60, bs[-1]*12/60)
    print("proof bytes median", st.median(meta["proof_bytes"]), " verify ms median", round(st.median(meta["verify_ms"]), 2))
    from collections import Counter
    print(Counter((k[2], k[3], k[4], v[0], v[1] if v[0]=='ok' else v[1]) for k, v in cache.items()).most_common(30))
