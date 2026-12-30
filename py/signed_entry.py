"""Registrant-signed index entries with self-certifying identifiers (proposed design).

key   = keccak256(abi.encode(owner, salt))      -- the identifier embedded in the image / manifest
body  = canonical JSON {key, owner, salt, version, urls, manifest_hash}
sig   = owner's Ethereum signature (EIP-191) over keccak256(body)

Three separate checks, each answering one question:
  authentic? -> sig recovers `owner` and keyOf(owner, salt) == key       (who wrote it)
  fresh?     -> keccak256(body) == commitment read from the chain        (is it the latest)
  intact?    -> keccak256(manifest bytes) == manifest_hash in the body   (is the content the same)
"""
from __future__ import annotations

import json
from functools import lru_cache

from eth_account import Account
from eth_account.messages import encode_defunct
from eth_utils import keccak, to_checksum_address

Account.enable_unaudited_hdwallet_features()
MNEMONIC = "test test test test test test test test test test test junk"  # Anvil's default accounts


@lru_cache(maxsize=None)
def account(i: int):
    return Account.from_mnemonic(MNEMONIC, account_path=f"m/44'/60'/0'/0/{i}")


def key_of(owner: str, salt: bytes) -> bytes:
    return keccak(b"\x00" * 12 + bytes.fromhex(owner[2:]) + salt)


def make_body(owner: str, salt: bytes, version: int, urls, manifest_hash: bytes) -> bytes:
    obj = {"key": key_of(owner, salt).hex(), "owner": to_checksum_address(owner), "salt": salt.hex(),
           "version": version, "urls": list(urls), "manifest_hash": manifest_hash.hex()}
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def sign_body(body: bytes, acct) -> bytes:
    return bytes(acct.sign_message(encode_defunct(primitive=keccak(body))).signature)


@lru_cache(maxsize=100_000)
def authentic(body: bytes, sig: bytes, expected_key: bytes) -> bool:
    try:
        obj = json.loads(body)
        signer = Account.recover_message(encode_defunct(primitive=keccak(body)), signature=sig)
        return (signer == obj["owner"] and bytes.fromhex(obj["key"]) == expected_key
                and key_of(obj["owner"], bytes.fromhex(obj["salt"])) == expected_key)
    except Exception:
        return False


@lru_cache(maxsize=100_000)
def parse(body: bytes):
    o = json.loads(body)
    return o["version"], tuple(o["urls"]), bytes.fromhex(o["manifest_hash"])


if __name__ == "__main__":
    owner, attacker = account(1), account(9)
    salt = keccak(b"photo-1")
    k = key_of(owner.address, salt)
    b = make_body(owner.address, salt, 1, ["https://a/x"], b"\x01" * 32)
    s = sign_body(b, owner)
    print("owner-signed body authentic :", authentic(b, s, k))
    print("attacker-signed same body   :", authentic(b, sign_body(b, attacker), k))
    evil = make_body(attacker.address, salt, 99, ["https://evil/x"], b"\x02" * 32)
    print("attacker body for victim key:", authentic(evil, sign_body(evil, attacker), k))
