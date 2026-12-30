"""Manifests, storage servers and the 5-stage recovery pipeline shared by both index types.

Stages (as in the revised plan): (1) image matching -> identifier [skipped under the oracle condition],
(2) index lookup -> entry, (3) fetch from storage, (4) verify hash and signature, (5) check that the
manifest belongs to this image (label = identifier, soft-binding value = value extracted from the image).

The manifests here are stand-ins for C2PA manifest stores: signed JSON with the two fields stage 5
needs. Hash, signature and binding checks are real; the C2PA container format is not used yet.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from eth_utils import keccak

N_KEYS = 32


def _sk(seed: str) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(hashlib.sha256(seed.encode()).digest())


def _raw(pk: Ed25519PublicKey) -> bytes:
    return pk.public_bytes(Encoding.Raw, PublicFormat.Raw)


@dataclass(frozen=True)
class Asset:
    j: int
    ident: str          # manifest identifier, e.g. urn:c2pa:<uuid>
    key32: bytes        # index key = keccak(identifier)
    soft_binding: str   # value a watermark / fingerprint extractor returns for the distributed image
    true_bytes: bytes   # the genuine manifest
    evil_bytes: bytes   # attacker's manifest: same label, copied soft-binding value, attacker's valid signature
    old_url: str
    new_url: str
    evil_url: str


def make_manifest(ident: str, soft_binding: str, signer: Ed25519PrivateKey, note: str) -> bytes:
    claim = {"label": ident, "soft_binding": {"alg": "phash64", "value": soft_binding},
             "assertion": note, "signer": _raw(signer.public_key()).hex()}
    p = json.dumps(claim, sort_keys=True, separators=(",", ":")).encode()
    return json.dumps({"claim": claim, "sig": signer.sign(p).hex()}, sort_keys=True).encode()


class World:
    def __init__(self, n: int = N_KEYS):
        self.creator = _sk("creator")
        self.attacker = _sk("attacker")  # holds a certificate that verifiers trust: signatures alone do not stop it
        self.trust = {_raw(self.creator.public_key()), _raw(self.attacker.public_key())}
        self.assets = []
        for j in range(n):
            uuid = hashlib.sha256(f"asset-{j}".encode()).hexdigest()[:32]
            ident = f"urn:c2pa:{uuid[:8]}-{uuid[8:12]}-{uuid[12:16]}-{uuid[16:20]}-{uuid[20:32]}"
            sb = hashlib.sha256(f"phash-{j}".encode()).hexdigest()[:16]
            self.assets.append(Asset(
                j, ident, keccak(ident.encode()), sb,
                make_manifest(ident, sb, self.creator, "created by the photographer"),
                make_manifest(ident, sb, self.attacker, "attacker's manifest for another image"),
                f"https://storage-a.example.org/manifests/{uuid}.c2pa",
                f"https://storage-b.example.net/m/{uuid}.c2pa",
                f"https://evil.example/m/{uuid}.c2pa",
            ))
        self._sig_cache: dict[bytes, bool] = {}
        self.creator_fp = keccak(_raw(self.creator.public_key()))   # fingerprint of the C2PA signer
        self._by_url = {x.new_url: x.true_bytes for x in self.assets}  # other photos' genuine manifests

    @staticmethod
    def h(b: bytes) -> bytes:
        return keccak(b)

    def fetch(self, a: Asset, url: str, old_storage: str) -> bytes | None:
        """old_storage in {'alive', 'lost', 'hijacked'}."""
        if url == a.new_url:
            return a.true_bytes
        if url == a.old_url:
            return {"alive": a.true_bytes, "lost": None, "hijacked": a.evil_bytes}[old_storage]
        if url == a.evil_url:
            return a.evil_bytes
        return self._by_url.get(url)

    def signature_ok(self, b: bytes) -> bool:
        if b not in self._sig_cache:
            try:
                m = json.loads(b)
                claim = m["claim"]
                pk = bytes.fromhex(claim["signer"])
                p = json.dumps(claim, sort_keys=True, separators=(",", ":")).encode()
                Ed25519PublicKey.from_public_bytes(pk).verify(bytes.fromhex(m["sig"]), p)
                self._sig_cache[b] = pk in self.trust
            except (InvalidSignature, ValueError, KeyError):
                self._sig_cache[b] = False
        return self._sig_cache[b]

    def finish(self, a: Asset, urls, manifest_hash: bytes, old_storage: str, hash_check: bool = True,
               signer_fp: bytes | None = None) -> str:
        """Stages 3-5 for an entry the index returned. Returns the outcome label.
        signer_fp: if given, the manifest must be signed by this C2PA signer (identifier-bound signer)."""
        got = None
        for u in urls:
            got = self.fetch(a, u, old_storage)
            if got is not None:
                break
        if got is None:
            return "fail_storage"
        if hash_check and self.h(got) != manifest_hash:
            return "fail_verify"
        if not self.signature_ok(got):
            return "fail_verify"
        claim = json.loads(got)["claim"]
        if signer_fp is not None and keccak(bytes.fromhex(claim["signer"])) != signer_fp:
            return "fail_verify"
        if claim["label"] != a.ident or claim["soft_binding"]["value"] != a.soft_binding:
            return "fail_binding"
        return "recovered" if got == a.true_bytes else "misrecovered"
