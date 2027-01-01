"""Light-client reads of the deployed index contracts through public RPCs.

The reader trusts only the state root of a finalized block that at least two RPCs report alike.
Every value comes with an eth_getProof answer that is checked against that root (Merkle Patricia
proofs, the same code as py/eth_index.py), so a single RPC cannot make the reader accept a wrong entry.
"""
from __future__ import annotations

import json
import sys
import time
import urllib.request
from collections import Counter
from pathlib import Path

from eth_utils import keccak, to_checksum_address

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "py"))
from eth_index import EntryView, Reader, entry_base_slot, _u256  # noqa: E402

TIMEOUT = 15
ENDPOINTS = {
    "publicnode": "https://ethereum-rpc.publicnode.com",
    "llamarpc": "https://eth.llamarpc.com",
    "drpc": "https://eth.drpc.org",
    "1rpc": "https://1rpc.io/eth",
    "flashbots": "https://rpc.flashbots.net",
    "tenderly": "https://mainnet.gateway.tenderly.co",
}
TOPIC_REGISTERED = "0x" + keccak(text="Registered(bytes32,address,bytes32,string)").hex()
TOPIC_PUBLISHED = "0x" + keccak(text="Published(bytes32,uint64,bytes32,string)").hex()
TOPIC_COMMITTED = "0x" + keccak(text="Committed(bytes32,bytes32,bytes)").hex()


def rpc(url: str, method: str, params, timeout=TIMEOUT):
    req = urllib.request.Request(url, data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": method,
                                                       "params": params}).encode(),
                                 headers={"Content-Type": "application/json",
                                          "User-Agent": "c2pa-manifest-index-eval/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        out = json.loads(r.read())
    if "error" in out:
        raise RuntimeError(str(out["error"])[:160])
    return out["result"]


def agreed_finalized(endpoints: dict) -> tuple[int, bytes, dict]:
    """The highest block that at least two answering RPCs report as finalized (the second-highest
    report, so that one lagging RPC does not pull the block back), and its state root, which at
    least two RPCs must report alike. Returns (number, state_root, {name: root or None})."""
    heads = {}
    for n, u in endpoints.items():
        try:
            heads[n] = int(rpc(u, "eth_getBlockByNumber", ["finalized", False])["number"], 16)
        except Exception as e:
            heads[n] = None
    nums = [h for h in heads.values() if h is not None]
    if len(nums) < 2:
        raise RuntimeError("fewer than two RPCs answered")
    num = sorted(nums, reverse=True)[1]
    roots = {}
    for n, u in endpoints.items():
        if heads[n] is None:
            roots[n] = None
            continue
        try:
            roots[n] = rpc(u, "eth_getBlockByNumber", [hex(num), False])["stateRoot"]
        except Exception:
            roots[n] = None
    root, votes = Counter(r for r in roots.values() if r).most_common(1)[0]
    if votes < 2:
        raise RuntimeError("no state root reported by two RPCs")
    return num, bytes.fromhex(root[2:]), roots


def _shim(address: str) -> Reader:
    r = Reader.__new__(Reader)
    r.addr = to_checksum_address(address)
    return r


def prover(url: str, address: str, block: int):
    return lambda slots: rpc(url, "eth_getProof", [to_checksum_address(address), ["0x%064x" % s for s in slots],
                                                   hex(block)])


def read_index(url: str, address: str, key: bytes, block: int, root: bytes) -> tuple[EntryView, int]:
    """Verified read of one ManifestIndex entry. Returns (entry, proof bytes)."""
    return _shim(address).verified_read(key, block, root, prover=prover(url, address, block))


def read_commit(url: str, address: str, key: bytes, block: int, root: bytes) -> tuple[bytes, int]:
    """Verified read of the ManifestCommit commitment for `key`. Returns (commitment, proof bytes)."""
    sh = _shim(address)
    slot = entry_base_slot(key)
    p = prover(url, address, block)([slot])
    v = Reader.verify_proof(p, sh.addr, root)
    return _u256(v[slot]), Reader.proof_size(sh, p)


def read_log_head(url: str, address: str, key: bytes, block: int, root: bytes) -> tuple[dict, int]:
    """Verified read of the ManifestIndexLog head (hash, registrant, version, urls hash)."""
    sh = _shim(address)
    base = entry_base_slot(key)
    p = prover(url, address, block)([base, base + 1, base + 2])
    v = Reader.verify_proof(p, sh.addr, root)
    packed = v[base + 1]
    return dict(manifest_hash=_u256(v[base]),
                registrant=to_checksum_address((packed & ((1 << 160) - 1)).to_bytes(20, "big")),
                version=(packed >> 160) & ((1 << 64) - 1), urls_hash=_u256(v[base + 2])), Reader.proof_size(sh, p)


def logs(url: str, address: str, topic0: str, from_block: int, to_block: int, key: bytes | None = None) -> list:
    topics = [topic0] + (["0x" + key.hex()] if key is not None else [])
    return rpc(url, "eth_getLogs", [{"address": to_checksum_address(address), "fromBlock": hex(from_block),
                                     "toBlock": hex(to_block), "topics": topics}], timeout=30)


def decode_string_tail(data_hex: str, n_static: int) -> str:
    """Decode the last `string` of an event's data, after n_static 32-byte words before its offset."""
    d = bytes.fromhex(data_hex[2:])
    off = int.from_bytes(d[32 * n_static:32 * n_static + 32], "big")
    ln = int.from_bytes(d[off:off + 32], "big")
    return d[off + 32:off + 32 + ln].decode()


def urls_from_log(url: str, address: str, key: bytes, head: dict, from_block: int, to_block: int) -> str:
    """The URL list of the head's version, taken from the event logs and checked against the head."""
    for ev in logs(url, address, TOPIC_PUBLISHED, from_block, to_block, key):
        d = bytes.fromhex(ev["data"][2:])
        version = int.from_bytes(d[0:32], "big")
        if version == head["version"]:
            urls = decode_string_tail(ev["data"], 2)
            if keccak(urls.encode()) == head["urls_hash"]:
                return urls
    raise LookupError("no log entry matches the verified head")


def timed(fn, *a, **k):
    t0 = time.perf_counter()
    try:
        return fn(*a, **k), (time.perf_counter() - t0) * 1e3, None
    except Exception as e:
        return None, (time.perf_counter() - t0) * 1e3, f"{type(e).__name__}:{str(e)[:120]}"
