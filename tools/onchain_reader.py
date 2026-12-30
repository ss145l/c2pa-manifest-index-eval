#!/usr/bin/env python3
"""Proposed reader against a real node (Sepolia or local): commitment by storage proof, body from logs.

  python3 onchain_reader.py --rpc URL --contract 0x... --key 0x<32-byte key>   (ManifestCommit)

Steps: take the latest block's state root, fetch eth_getProof for the commitment slot and check it
against that root, then fetch the Committed events for the key and keep the body whose keccak256
equals the proven commitment. The state root here comes from the same RPC; a real light client
(for example Helios) would supply a root checked against the sync committee instead.
"""
import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "py"))
from eth_utils import keccak  # noqa: E402
from web3 import Web3  # noqa: E402

from eth_index import Reader  # noqa: E402

TOPIC = "0x" + keccak(b"Committed(bytes32,bytes32,bytes)").hex()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rpc", required=True)
    ap.add_argument("--contract", required=True)
    ap.add_argument("--key", required=True)
    ap.add_argument("--from-block", type=int, default=0)
    a = ap.parse_args()
    w3 = Web3(Web3.HTTPProvider(a.rpc))
    key = bytes.fromhex(a.key.removeprefix("0x"))
    addr = Web3.to_checksum_address(a.contract)
    blk = w3.eth.get_block("latest")
    slot = int.from_bytes(keccak(key + b"\x00" * 32), "big")
    proof = w3.provider.make_request("eth_getProof", [addr, ["0x%064x" % slot], hex(blk["number"])])["result"]
    commit = Reader.verify_proof(proof, addr, bytes(blk["stateRoot"]))[slot].to_bytes(32, "big")
    print(f"block {blk['number']}: proven commitment {commit.hex()}")
    logs = w3.eth.get_logs({"address": addr, "fromBlock": a.from_block, "toBlock": blk["number"],
                            "topics": [TOPIC, "0x" + key.hex()]})
    for lg in reversed(logs):
        data = bytes(lg["data"])
        c = data[:32]
        off = int.from_bytes(data[32:64], "big")
        n = int.from_bytes(data[off:off + 32], "big")
        body = data[off + 32: off + 32 + n]
        if keccak(body) == commit:
            print("body matches the commitment:")
            print(json.dumps(json.loads(body), indent=1, ensure_ascii=False))
            return
    print("no body in the logs matches the proven commitment (try a mirror, or an earlier --from-block)")


if __name__ == "__main__":
    main()
