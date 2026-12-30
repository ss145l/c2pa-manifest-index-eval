"""Run the thesis contracts on a fork of Ethereum mainnet (no key, no ETH spent) and compare the gas
with a fresh local Anvil chain, operation by operation.

The fork starts from the latest finalized mainnet block, so the contracts run under the rules and the
state of the real network at that block. Both chains run the same sequence:
  ManifestIndex    : deploy, then for 3 URL cases register / update / update   (as gas.py)
  ManifestIndexLog : the same                                                   (as gas.py)
  ManifestCommit   : deploy, then commit(salt, body v1) and commit(salt, body v2) for the 32 signed bodies
                     of chain_run_p.py (registrant-signed bodies, self-certifying keys)
Every value read back from the contracts is checked. Output: results/fork_check.csv, results/fork_check.json
Usage: python3 fork_check.py [--fork-url https://ethereum-rpc.publicnode.com]
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import shutil
import signal
import statistics as st
import subprocess
import time
from pathlib import Path

from eth_utils import keccak

import gas as G
from eth_index import ARTIFACT, ARTIFACT_LOG, Chain
from signed_entry import key_of, make_body
from world import World

ROOT = Path(__file__).resolve().parents[1]
RES = ROOT / "results"
ART_COMMIT = ROOT / "contracts" / "out" / "ManifestCommit.sol" / "ManifestCommit.json"
ANVIL = shutil.which("anvil") or os.path.expanduser("~/.foundry/bin/anvil")


def start(port, fork_url=None, block=None):
    cmd = [ANVIL, "--port", str(port), "--silent"]
    if fork_url:
        cmd += ["--fork-url", fork_url, "--fork-block-number", str(block)]
    p = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(60):
        time.sleep(1)
        try:
            return p, Chain(f"http://127.0.0.1:{port}")
        except Exception:
            continue
    p.kill()
    raise RuntimeError("anvil did not start")


def sequence(ch):
    rows = []
    for name, art in (("ManifestIndex", ARTIFACT), ("ManifestIndexLog", ARTIFACT_LOG)):
        c, rc = ch.deploy(art)
        rows.append((name, "deploy", "-", rc.gasUsed, True))
        for label, first, second in (
            ("1 URL (81 B) -> 1 URL (73 B)", G.URL_A, G.URL_B),
            ("1 URL (81 B) -> 2 URLs (155 B)", G.URL_A, G.URL_A + "\n" + G.URL_B),
            ("short (23 B) -> short (23 B)", G.URL_SHORT, G.URL_SHORT.replace("x", "y")),
        ):
            key = keccak(f"{name}|{label}".encode())
            r1 = ch.send(c.functions.register(key, keccak(b"m1"), first), 1)
            r2 = ch.send(c.functions.update(key, keccak(b"m1"), second, 2), 1)
            r3 = ch.send(c.functions.update(key, keccak(b"m1"), first, 3), 1)
            ok = True
            if name == "ManifestIndex":
                got = c.functions.get(key).call()
                ok = got[2] == 3 and got[4] == first and got[1] == ch.accounts[1]
            for op, r in (("register", r1), ("update (1st)", r2), ("update (2nd)", r3)):
                rows.append((name, op, label, r.gasUsed, ok and r.status == 1))
    world = World()
    c, rc = ch.deploy(ART_COMMIT)
    rows.append(("ManifestCommit", "deploy", "-", rc.gasUsed, True))
    for a in world.assets:
        oi = 1 + a.j % 9
        owner = ch.accounts[oi]
        salt = keccak(f"salt-{a.j}".encode())
        b1 = make_body(owner, salt, 1, [a.old_url], world.h(a.true_bytes))
        b2 = make_body(owner, salt, 2, [a.new_url], world.h(a.true_bytes))
        r1 = ch.send(c.functions.commit(salt, b1), oi)
        r2 = ch.send(c.functions.commit(salt, b2), oi)
        k = key_of(owner, salt)
        ok = bytes(c.functions.keyOf(owner, salt).call()) == k and bytes(c.functions.commitmentOf(k).call()) == keccak(b2)
        rows.append(("ManifestCommit", "register (commit + body event)", f"asset {a.j}", r1.gasUsed, ok and r1.status == 1))
        rows.append(("ManifestCommit", "update (commit + body event)", f"asset {a.j}", r2.gasUsed, ok and r2.status == 1))
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--fork-url", default="https://ethereum-rpc.publicnode.com")
    a = ap.parse_args()
    from mainnet_observe import rpc
    fin = rpc(a.fork_url, "eth_getBlockByNumber", ["finalized", False])
    block = int(fin["number"], 16)
    out = {}
    for tag, port, fork in (("local", 8560, None), ("mainnet_fork", 8561, a.fork_url)):
        proc, ch = start(port, fork, block)
        try:
            out[tag] = dict(chain_id=ch.w3.eth.chain_id, head=ch.head(), rows=sequence(ch))
        finally:
            proc.send_signal(signal.SIGTERM)
            proc.wait()
    rows = []
    for (n, op, case, g_local, ok_l), (_, _, _, g_fork, ok_f) in zip(out["local"]["rows"], out["mainnet_fork"]["rows"]):
        rows.append(dict(contract=n, operation=op, case=case, gas_local=g_local, gas_fork=g_fork,
                         diff=g_fork - g_local, ok_local=ok_l, ok_fork=ok_f))
    with open(RES / "fork_check.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    summ = dict(fork_block=block, fork_block_timestamp=int(fin["timestamp"], 16), fork_url=a.fork_url,
                chain_id_fork=out["mainnet_fork"]["chain_id"], chain_id_local=out["local"]["chain_id"],
                anvil=subprocess.run([ANVIL, "--version"], capture_output=True, text=True).stdout.splitlines()[0],
                all_ok=all(r["ok_local"] and r["ok_fork"] for r in rows),
                max_abs_diff=max(abs(r["diff"]) for r in rows), ops={})
    for key in sorted({(r["contract"], r["operation"]) for r in rows}):
        rs = [r for r in rows if (r["contract"], r["operation"]) == key]
        summ["ops"][" / ".join(key)] = dict(n=len(rs), local_median=st.median(r["gas_local"] for r in rs),
                                           fork_median=st.median(r["gas_fork"] for r in rs))
    (RES / "fork_check.json").write_text(json.dumps(summ, indent=1, ensure_ascii=False))
    print(json.dumps(summ, indent=1, ensure_ascii=False))


if __name__ == "__main__":
    main()
