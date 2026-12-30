"""Ethereum side of RQ2: the ManifestIndex contract on a local Anvil chain, and three ways to read it.

Read paths
  own node      : the reader runs its own synced node (no third party).
  public RPC    : the reader asks third-party RPC endpoints and trusts what they return (eth_call).
  light client  : the reader asks third-party RPC endpoints for eth_getProof and checks the Merkle
                  proofs against a state root it trusts. The trusted root stands in for a sync-committee
                  light client (e.g. Helios); here it is taken from the honest chain.

Finality
  'latest'    : the newest block.
  'finalized' : Casper FFG under full participation. A block in epoch N is finalized when epoch N+2
                ends, i.e. 64-95 slots (12.8-19.0 min) after it is included. Slot = block here.
"""
from __future__ import annotations

import json
import time
from dataclasses import dataclass
from pathlib import Path

import rlp
from eth_utils import keccak, to_checksum_address
from trie import HexaryTrie
from web3 import Web3

ROOT = Path(__file__).resolve().parents[1]
ARTIFACT = ROOT / "contracts" / "out" / "ManifestIndex.sol" / "ManifestIndex.json"
ARTIFACT_LOG = ROOT / "contracts" / "out" / "ManifestIndex.sol" / "ManifestIndexLog.json"

SLOT_SECONDS = 12
SLOTS_PER_EPOCH = 32


def finalized_block(head: int) -> int:
    """Highest finalized block when the chain head is `head` (one block per slot, full participation)."""
    return max(0, SLOTS_PER_EPOCH * (head // SLOTS_PER_EPOCH - 2))


@dataclass(frozen=True)
class EntryView:
    """An index entry as a reader sees it."""
    manifest_hash: bytes
    registrant: str
    version: int
    updated_at: int
    urls: tuple[str, ...]
    block: int  # block the answer refers to


def _u256(x: int) -> bytes:
    return x.to_bytes(32, "big")


def entry_base_slot(key: bytes) -> int:
    # mapping(bytes32 => Entry) at slot 0  ->  keccak256(key . uint256(0))
    return int.from_bytes(keccak(key + _u256(0)), "big")


class Chain:
    def __init__(self, rpc: str = "http://127.0.0.1:8545"):
        self.w3 = Web3(Web3.HTTPProvider(rpc, request_kwargs={"timeout": 60}))
        assert self.w3.is_connected(), "start anvil first"
        self.accounts = self.w3.eth.accounts

    # ---- chain control (Anvil) ----
    def mine(self, n: int, interval: int = SLOT_SECONDS):
        if n > 0:
            self.w3.provider.make_request("anvil_mine", [hex(n), hex(interval)])

    def head(self) -> int:
        return self.w3.eth.block_number

    def state_root(self, block: int) -> bytes:
        return bytes(self.w3.eth.get_block(block)["stateRoot"])

    def block_time(self, block: int) -> int:
        return self.w3.eth.get_block(block)["timestamp"]

    # ---- deployment and writes ----
    def deploy(self, artifact: Path = ARTIFACT, sender: int = 0):
        art = json.loads(artifact.read_text())
        c = self.w3.eth.contract(abi=art["abi"], bytecode=art["bytecode"]["object"])
        tx = c.constructor().transact({"from": self.accounts[sender]})
        rcpt = self.w3.eth.wait_for_transaction_receipt(tx)
        return self.w3.eth.contract(address=rcpt.contractAddress, abi=art["abi"]), rcpt

    def send(self, fn, sender: int):
        tx = fn.transact({"from": self.accounts[sender]})
        rcpt = self.w3.eth.wait_for_transaction_receipt(tx)
        assert rcpt.status == 1, "transaction reverted"
        return rcpt


class Reader:
    """Reads one entry of ManifestIndex at a given block, by eth_call or by verified proof."""

    def __init__(self, chain: Chain, contract):
        self.chain = chain
        self.c = contract
        self.addr = contract.address

    # ---- public RPC / own node: plain eth_call ----
    def call(self, key: bytes, block: int) -> EntryView:
        mh, reg, ver, upd, urls = self.c.functions.get(key).call(block_identifier=block)
        return EntryView(bytes(mh), reg, ver, upd, tuple(u for u in urls.split("\n") if u), block)

    # ---- light client: eth_getProof + Merkle-Patricia verification ----
    def get_proof(self, slots: list[int], block: int) -> dict:
        r = self.chain.w3.provider.make_request(
            "eth_getProof", [self.addr, ["0x%064x" % s for s in slots], hex(block)])
        if "error" in r:
            raise RuntimeError(r["error"])
        return r["result"]

    def proof_size(self, proof: dict) -> int:
        n = sum(len(bytes.fromhex(x[2:])) for x in proof["accountProof"])
        for sp in proof["storageProof"]:
            n += sum(len(bytes.fromhex(x[2:])) for x in sp["proof"])
        return n

    @staticmethod
    def verify_proof(proof: dict, address: str, state_root: bytes) -> dict[int, int]:
        """Return {slot: value} after checking every node against state_root. Raises on mismatch."""
        acct_nodes = [rlp.decode(bytes.fromhex(x[2:])) for x in proof["accountProof"]]
        acct_rlp = HexaryTrie.get_from_proof(state_root, keccak(bytes.fromhex(address[2:])), acct_nodes)
        if not acct_rlp:
            raise ValueError("account not in state")
        nonce, balance, storage_root, code_hash = rlp.decode(acct_rlp)
        out = {}
        for sp in proof["storageProof"]:
            slot = int(sp["key"], 16)
            nodes = [rlp.decode(bytes.fromhex(x[2:])) for x in sp["proof"]]
            raw = HexaryTrie.get_from_proof(storage_root, keccak(_u256(slot)), nodes)
            val = int.from_bytes(rlp.decode(raw), "big") if raw else 0
            if val != int(sp["value"], 16):
                raise ValueError("storage value does not match proof")
            out[slot] = val
        return out

    def verified_read(self, key: bytes, block: int, state_root: bytes, served_block: int | None = None,
                      tamper=None, prover=None) -> tuple[EntryView, int]:
        """Read the entry with proofs served at `served_block` (a lagging node serves its own head)
        and verify them against `state_root` (what the light client trusts). `tamper` lets a
        malicious node edit the proof before it is checked; `prover(slots)` replaces the node
        entirely (used for a lagging node whose proofs were fetched earlier). Returns (entry, proof bytes)."""
        sb = block if served_block is None else served_block
        if prover is None:
            prover = lambda slots: self.get_proof(slots, sb)
        base = entry_base_slot(key)
        p1 = prover([base, base + 1, base + 2, base + 3])
        if tamper:
            p1 = tamper(p1)
        v = self.verify_proof(p1, self.addr, state_root)
        size = self.proof_size(p1)
        mh = _u256(v[base])
        packed = v[base + 1]
        registrant = to_checksum_address((packed & ((1 << 160) - 1)).to_bytes(20, "big"))
        version = (packed >> 160) & ((1 << 64) - 1)
        updated = v[base + 2]
        s = v[base + 3]
        if s & 1 == 0:  # short string, stored inline
            ln = (s & 0xFF) // 2
            data = _u256(s)[:ln]
        else:  # long string: data at keccak(slot)...
            ln = (s - 1) // 2
            start = int.from_bytes(keccak(_u256(base + 3)), "big")
            nslots = (ln + 31) // 32
            p2 = prover([start + i for i in range(nslots)])
            v2 = self.verify_proof(p2, self.addr, state_root)
            size += self.proof_size(p2)
            data = b"".join(_u256(v2[start + i]) for i in range(nslots))[:ln]
        urls = tuple(u for u in data.decode().split("\n") if u)
        return EntryView(mh, registrant, version, updated, urls, block), size


def tamper_redirect(proof: dict) -> dict:
    """A malicious RPC node claims a different value for the first slot (manifest hash)."""
    p = json.loads(json.dumps(proof))
    p["storageProof"][0]["value"] = hex(int.from_bytes(keccak(b"attacker-manifest"), "big"))
    return p


if __name__ == "__main__":
    # smoke test against a running anvil
    ch = Chain()
    c, _ = ch.deploy()
    rd = Reader(ch, c)
    key = keccak(b"urn:c2pa:test")
    url = "https://storage-a.example.org/manifests/0b6e2a0c-1f7e-4c55-9d3a-6f1e2b7c9a10.c2pa"
    ch.send(c.functions.register(key, keccak(b"m"), url), 1)
    h = ch.head()
    print("call   :", rd.call(key, h))
    t0 = time.perf_counter()
    ev, size = rd.verified_read(key, h, ch.state_root(h))
    print("proof  :", ev, size, "bytes", f"{(time.perf_counter()-t0)*1e3:.1f} ms")
    try:
        rd.verified_read(key, h, ch.state_root(h), tamper=tamper_redirect)
        print("tamper : NOT detected")
    except Exception as e:
        print("tamper : detected ->", type(e).__name__, e)
    ch.mine(1)
    try:
        rd.verified_read(key, h + 1, ch.state_root(h + 1), served_block=h - 1)
        print("stale  : NOT detected")
    except Exception as e:
        print("stale  : detected ->", type(e).__name__, e)
