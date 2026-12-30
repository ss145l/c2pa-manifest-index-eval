"""Proposed design on a fresh Anvil chain: ManifestCommit + registrant-signed bodies.

Same timeline as chain_run.py: 32 identifiers, each updated in its own block across one epoch.
Records, for every identifier and elapsed time t, what a light client gets from a healthy, a stuck
and a malicious RPC node when it asks for the one-slot commitment at the latest block. Also measures
gas, proof size and verification time, and checks that Python's key derivation matches the contract.
"""
from __future__ import annotations

import json
import os
import pickle
import shutil
import signal
import subprocess
import time
from pathlib import Path

from eth_utils import keccak

from eth_index import Chain, Reader, SLOT_SECONDS, SLOTS_PER_EPOCH
from signed_entry import account, key_of, make_body, sign_body
from world import World

ROOT = Path(__file__).resolve().parents[1]
RES = ROOT / "results"
ART = ROOT / "contracts" / "out" / "ManifestCommit.sol" / "ManifestCommit.json"
ANVIL = shutil.which("anvil") or os.path.expanduser("~/.foundry/bin/anvil")
PORT = 8547
T_GRID = [60, 300, 900, 1800, 3600, 7200, 21600, 86400, 172800]


def u256(x: int) -> bytes:
    return x.to_bytes(32, "big")


def run():
    proc = subprocess.Popen([ANVIL, "--port", str(PORT), "--silent", "--timestamp", "1800000000",
                             "--slots-in-an-epoch", "32"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(2)
    try:
        ch = Chain(f"http://127.0.0.1:{PORT}")
        w3 = ch.w3
        world = World()
        c, _ = ch.deploy(ART)
        rd = Reader(ch, c)

        def send_at_next_slot(fn, sender):
            ts = ch.block_time(ch.head()) + SLOT_SECONDS
            w3.provider.make_request("evm_setNextBlockTimestamp", [ts])
            return ch.send(fn, sender)

        ids, bodies, gas = {}, {}, []
        for a in world.assets:
            oi = 1 + a.j % 9                      # owners: Anvil accounts 1..9
            owner = account(oi)
            assert owner.address == ch.accounts[oi]
            salt = keccak(f"salt-{a.j}".encode())
            key = key_of(owner.address, salt)
            assert bytes(c.functions.keyOf(owner.address, salt).call()) == key
            b1 = make_body(owner.address, salt, 1, [a.old_url], world.h(a.true_bytes))
            b2 = make_body(owner.address, salt, 2, [a.new_url], world.h(a.true_bytes))
            ids[a.j] = (oi, salt, key)
            bodies[a.j] = {"v1": (b1, sign_body(b1, owner)), "v2": (b2, sign_body(b2, owner))}
            r = send_at_next_slot(c.functions.commit(salt, b1), oi)
            gas.append(("ManifestCommit", "register (commit + body event)", len(b1), r.gasUsed))
        # epoch-aligned updates, one per block
        h = ch.head()
        ch.mine((h // SLOTS_PER_EPOCH + 4) * SLOTS_PER_EPOCH - 1 - h)
        bu = {}
        for a in world.assets:
            oi, salt, key = ids[a.j]
            r = send_at_next_slot(c.functions.commit(salt, bodies[a.j]["v2"][0]), oi)
            bu[a.j] = r.blockNumber
            gas.append(("ManifestCommit", "update (commit + body event)", len(bodies[a.j]["v2"][0]), r.gasUsed))
        assert bu[0] % SLOTS_PER_EPOCH == 0 and bu[31] == bu[0] + 31
        # cheapest variant, for the cost table only
        for i in range(4):
            s2 = keccak(f"hash-only-{i}".encode())
            r1 = ch.send(c.functions.commitHash(s2, keccak(b"v1")), 1)
            r2 = ch.send(c.functions.commitHash(s2, keccak(b"v2")), 1)
            gas.append(("ManifestCommit", "register (commitHash only)", 0, r1.gasUsed))
            gas.append(("ManifestCommit", "update (commitHash only)", 0, r2.gasUsed))

        slot = {j: int.from_bytes(keccak(ids[j][2] + u256(0)), "big") for j in ids}
        # a stuck node can only prove its own head (bu - 1); fetch while that state is recent
        stuck_proof = {j: rd.get_proof([slot[j]], bu[j] - 1) for j in ids}

        def verified_commit(j, B, root, proof=None, tamper=False):
            p = proof if proof is not None else rd.get_proof([slot[j]], B)
            if tamper:
                p = json.loads(json.dumps(p))
                p["storageProof"][0]["value"] = hex(int.from_bytes(keccak(b"attacker"), "big"))
            v = Reader.verify_proof(p, rd.addr, root)
            return u256(v[slot[j]]), rd.proof_size(p)

        cache, sizes, ms = {}, [], []
        cps = sorted((bu[j] + t // SLOT_SECONDS, j, t) for j in ids for t in T_GRID)
        for hh, j, t in cps:
            if ch.head() < hh:
                ch.mine(hh - ch.head())
            root = ch.state_root(hh)
            t0 = time.perf_counter()
            val, size = verified_commit(j, hh, root)
            ms.append((time.perf_counter() - t0) * 1e3)
            sizes.append(size)
            cache[(j, t, "healthy")] = ("ok", val)
            for rtype, kw in (("stuck", {"proof": stuck_proof[j]}), ("malicious", {"tamper": True})):
                try:
                    v, _ = verified_commit(j, hh, root, **kw)
                    cache[(j, t, rtype)] = ("ok", v)
                except Exception as e:
                    cache[(j, t, rtype)] = ("fail", type(e).__name__)
        meta = {"bu": bu, "proof_bytes": sizes, "verify_ms": ms, "gas": gas, "ids": ids}
        with open(RES / "p_cache.pkl", "wb") as f:
            pickle.dump({"cache": cache, "bodies": bodies, "meta": meta}, f)
        return cache, bodies, meta
    finally:
        proc.send_signal(signal.SIGTERM)
        proc.wait()


if __name__ == "__main__":
    import statistics as st
    from collections import Counter
    t0 = time.time()
    cache, bodies, meta = run()
    print(f"reads: {len(cache)} in {time.time()-t0:.0f}s")
    ok = all(v[1] == keccak(bodies[j]["v2"][0]) for (j, t, r), v in cache.items() if r == "healthy")
    print("healthy reads return keccak(body v2):", ok)
    print(Counter((k[2], v[0]) for k, v in cache.items()))
    print("proof bytes median", st.median(meta["proof_bytes"]), "verify ms median", round(st.median(meta["verify_ms"]), 2))
    g = {}
    for name, op, n, used in meta["gas"]:
        g.setdefault(op, []).append((n, used))
    for op, v in g.items():
        print(f"{op:34s} body {st.median(x[0] for x in v):5.0f} B  gas median {st.median(x[1] for x in v):8,.0f}  min {min(x[1] for x in v):,} max {max(x[1] for x in v):,}")
