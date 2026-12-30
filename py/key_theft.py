"""What happens when the registration key is stolen (the thief does not have the C2PA signing key).

K1 Reader side (real signatures, all 32 identifiers). The thief commits a new body with the stolen key.
   Readers:
     P      : proposed design as before (identifier = keccak(owner, salt), salt opaque)
     P+S    : identifier also commits to the C2PA signer: salt = keccak(signerFp . nonce); the manifest
              must be signed by that signer
     P+S+H  : P+S, and on failure walk back through the identifier's authentic history, newest first
   Thief's moves: (a) point to the thief's own manifest, (b) point to another photo's genuine manifest by
   the same creator, (c) point to a dead URL, (d) rewrite the signer fingerprint to the thief's own.

K2 Control side (event-time Monte Carlo of the ManifestRegistry rules, tested in Foundry).
   Modes: immediate (W = 0), individual rejection (W), batch invalidation (W).
   Detection delay D ~ Exp(mean 1 h) with monitoring, Exp(mean 7 days) without.
   Each guardian answers after Exp(mean 4 h); an action needs 2 of 3, so it completes at the 2nd answer.
   Thief: one redirect at t = 0, or a new one every hour until the key is replaced.
   Horizon 30 days. Exposure = hours during which the thief's body is the effective commitment.
"""
from __future__ import annotations

import csv
import json
import sys
from pathlib import Path

import numpy as np
from eth_account import Account
from eth_account.messages import encode_defunct
from eth_utils import keccak, to_checksum_address

from signed_entry import account, key_of, sign_body
from world import World, _raw

RES = Path(__file__).resolve().parents[1] / "results"


# ------------------------------------------------------------------ K1
def ident96(owner: str, salt: bytes) -> bytes:
    return key_of(owner, salt)[:12]


def body_s(owner, signer_fp, nonce, version, urls, mh, salt=None):
    salt = salt if salt is not None else keccak(signer_fp + nonce)
    o = {"id": ident96(owner, salt).hex(), "owner": to_checksum_address(owner), "salt": salt.hex(),
         "signer_fp": signer_fp.hex(), "nonce": nonce.hex(), "version": version, "urls": list(urls),
         "manifest_hash": mh.hex()}
    return json.dumps(o, sort_keys=True, separators=(",", ":")).encode()


def accept(body, sig, expected_id, bind_signer):
    """Authentic for this identifier? Returns (urls, manifest_hash, signer_fp or None) or None."""
    o = json.loads(body)
    if Account.recover_message(encode_defunct(primitive=keccak(body)), signature=sig) != o["owner"]:
        return None
    salt = bytes.fromhex(o["salt"])
    if bind_signer and salt != keccak(bytes.fromhex(o["signer_fp"]) + bytes.fromhex(o["nonce"])):
        return None
    if ident96(o["owner"], salt) != expected_id:
        return None
    return tuple(o["urls"]), bytes.fromhex(o["manifest_hash"]), (bytes.fromhex(o["signer_fp"]) if bind_signer else None), o["version"]


def k1():
    w = World()
    thief_fp = keccak(_raw(w.attacker.public_key()))
    rows = []
    for move in ("a", "b", "c", "d"):
        for reader in ("P", "P+S", "P+S+H"):
            counts = {}
            for a in w.assets:
                owner = account(1 + a.j % 9)              # the stolen key
                nonce = keccak(f"nonce-{a.j}".encode())
                fp = w.creator_fp
                ident = ident96(owner.address, keccak(fp + nonce))
                hist = []
                for v, url in ((1, a.old_url), (2, a.new_url)):  # legit history; v2 is current before the theft
                    b = body_s(owner.address, fp, nonce, v, [url], w.h(a.true_bytes))
                    hist.append((b, sign_body(b, owner)))
                other = w.assets[(a.j + 1) % len(w.assets)]
                if move == "a":
                    tb = body_s(owner.address, fp, nonce, 3, [a.evil_url], w.h(a.evil_bytes))
                elif move == "b":
                    tb = body_s(owner.address, fp, nonce, 3, [other.new_url], w.h(other.true_bytes))
                elif move == "c":
                    tb = body_s(owner.address, fp, nonce, 3, ["https://dead.example/x"], w.h(a.true_bytes))
                else:  # the thief claims its own signer; keeps the old salt so the plain identifier still matches
                    tb = body_s(owner.address, thief_fp, nonce, 3, [a.evil_url], w.h(a.evil_bytes), salt=keccak(fp + nonce))
                hist.append((tb, sign_body(tb, owner)))  # the chain's commitment now points at this body
                bind = reader != "P"
                order = list(reversed(hist)) if reader == "P+S+H" else [hist[-1]]
                out = "fail_index"
                for b, s in order:
                    acc = accept(b, s, ident, bind)
                    if acc is None:
                        out = "fail_index"
                        continue
                    out = w.finish(a, acc[0], acc[1], "lost", signer_fp=acc[2])
                    if out in ("recovered", "misrecovered"):
                        break
                counts[out] = counts.get(out, 0) + 1
            n = len(w.assets)
            rows.append({"move": move, "reader": reader, "recovered": counts.get("recovered", 0) / n,
                         "misrecovered": counts.get("misrecovered", 0) / n, **{k: v / n for k, v in counts.items()}})
    with open(RES / "key_theft_reader.csv", "w", newline="") as f:
        keys = ["move", "reader", "recovered", "misrecovered", "fail_index", "fail_storage", "fail_verify", "fail_binding"]
        wr = csv.DictWriter(f, fieldnames=keys, extrasaction="ignore")
        wr.writeheader()
        for r in rows:
            wr.writerow({k: r.get(k, 0) for k in keys})
    return rows


# ------------------------------------------------------------------ K2
HORIZON = 720.0
GUARD_MEAN = 4.0


def second_of_three(rng):
    return np.sort(rng.exponential(GUARD_MEAN, 3))[1]


def union_len(iv):
    tot, cur_s, cur_e = 0.0, None, None
    for s, e in sorted(iv):
        s, e = max(0.0, s), min(HORIZON, e)
        if e <= s:
            continue
        if cur_e is None or s > cur_e:
            if cur_e is not None:
                tot += cur_e - cur_s
            cur_s, cur_e = s, e
        else:
            cur_e = max(cur_e, e)
    if cur_e is not None:
        tot += cur_e - cur_s
    return tot


def k2_trial(mode, W, mon_mean, repeat, rng):
    D = rng.exponential(mon_mean)
    t_rot = D + second_of_three(rng)            # 2 of 3 guardians replace the key and restore the body
    subs = list(np.arange(0.0, t_rot, 1.0)) if repeat else [0.0]
    approvals, iv, late = 2, [], 0
    if mode == "immediate":
        iv.append((0.0, t_rot))
    elif mode == "batch":
        if W < t_rot:                            # the first redirect matures before the key is replaced
            iv.append((W, t_rot))
    else:                                        # individual rejection
        for s in subs:
            rej = max(D, s) + second_of_three(rng)
            approvals += 2
            ex = s + W
            if ex < rej:                         # matured before its rejection
                if ex < t_rot:
                    iv.append((ex, t_rot))
                else:                            # goes through after the recovery: needs another fix
                    late += 1
                    approvals += 2
                    iv.append((ex, ex + second_of_three(rng)))
    expo = union_len(iv)
    return expo > 0, expo, approvals, late > 0


def k2(n=20000, seed=11):
    rng = np.random.default_rng(seed)
    rows = []
    for mon_name, mon_mean in (("monitored", 1.0), ("unmonitored", 168.0)):
        for repeat in (False, True):
            for mode, Ws in (("immediate", [0.0]), ("individual", [1.0, 6.0, 24.0, 72.0]), ("batch", [1.0, 6.0, 24.0, 72.0])):
                for W in Ws:
                    succ = expo = appr = late = 0.0
                    for _ in range(n):
                        s, e, a, l = k2_trial(mode, W, mon_mean, repeat, rng)
                        succ += s
                        expo += e
                        appr += a
                        late += l
                    rows.append({"monitoring": mon_name, "thief": "repeat" if repeat else "once", "mode": mode,
                                 "W_h": W, "attack_effective": succ / n, "exposure_h": expo / n,
                                 "approvals": appr / n, "after_recovery": late / n})
    with open(RES / "key_theft_control.csv", "w", newline="") as f:
        wr = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        wr.writeheader()
        wr.writerows(rows)
    return rows


if __name__ == "__main__":
    import pandas as pd
    r1 = pd.DataFrame(k1())
    print(r1.pivot_table(index="move", columns="reader", values=["recovered", "misrecovered"]).round(3).to_string())
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 20000
    r2 = pd.DataFrame(k2(n))
    pd.set_option("display.width", 200)
    print(r2.round(3).to_string())
