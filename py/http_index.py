"""Replicated HTTP side of RQ2: an operator-signed index served by mirrors, with TUF-style freshness.

The operator signs two documents with an Ed25519 key that clients pin:
  snapshot  : every entry (key -> urls, manifest hash, per-key version, update time) + snapshot version
  timestamp : hash and version of the current snapshot, signing time, expiry (= signing time + T)
The operator re-signs the timestamp every `tau` seconds. Mirrors copy both documents every `delta`
seconds. A client accepts a (snapshot, timestamp) pair only if both signatures verify, the timestamp
has not expired, and it names that snapshot. Among k accepted answers it takes the largest per-key
version. Within the expiry window an old but validly signed snapshot cannot be told apart from the
current one; that is the property the experiment probes.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from functools import lru_cache

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


def canon(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


@dataclass(frozen=True)
class Signed:
    payload: bytes
    sig: bytes


@dataclass(frozen=True)
class HttpEntry:
    key: str
    urls: tuple[str, ...]
    manifest_hash: bytes
    version: int


class Operator:
    def __init__(self, seed: bytes = b"operator"):
        self._sk = Ed25519PrivateKey.from_private_bytes(hashlib.sha256(seed).digest())
        self.pub = self._sk.public_key()
        self._ts_cache: dict = {}

    def sign_snapshot(self, entries: dict[str, HttpEntry], snapshot_version: int) -> Signed:
        body = {
            "type": "snapshot",
            "version": snapshot_version,
            "entries": {k: {"urls": list(e.urls), "hash": e.manifest_hash.hex(), "version": e.version}
                        for k, e in entries.items()},
        }
        p = canon(body)
        return Signed(p, self._sk.sign(p))

    def sign_timestamp(self, snapshot: Signed, signed_at: int, expiry_seconds: int) -> Signed:
        ck = (snapshot.payload, signed_at, expiry_seconds)
        if ck not in self._ts_cache:
            body = {
                "type": "timestamp",
                "snapshot_sha256": hashlib.sha256(snapshot.payload).hexdigest(),
                "signed_at": signed_at,
                "expires": signed_at + expiry_seconds,
            }
            p = canon(body)
            self._ts_cache[ck] = Signed(p, self._sk.sign(p))
        return self._ts_cache[ck]


class Client:
    """Verifies mirror answers. Signature checks are memoized by document bytes (same bytes, same result)."""

    def __init__(self, operator_pub: Ed25519PublicKey):
        self.pub = operator_pub
        self._ok: dict[tuple[bytes, bytes], bool] = {}
        self._parsed: dict[bytes, dict] = {}

    def _sig_ok(self, d: Signed) -> bool:
        k = (d.payload, d.sig)
        if k not in self._ok:
            try:
                self.pub.verify(d.sig, d.payload)
                self._ok[k] = True
            except InvalidSignature:
                self._ok[k] = False
        return self._ok[k]

    def _parse(self, d: Signed) -> dict:
        if d.payload not in self._parsed:
            self._parsed[d.payload] = json.loads(d.payload)
        return self._parsed[d.payload]

    def check(self, snapshot: Signed, timestamp: Signed, key: str, now: int):
        """Return (entry, None) or (None, reason). reason in {'bad_sig', 'expired', 'mismatch', 'no_entry'}."""
        if not self._sig_ok(timestamp):
            return None, "bad_sig"
        ts = self._parse(timestamp)
        if ts["expires"] <= now:
            return None, "expired"
        if ts["snapshot_sha256"] != hashlib.sha256(snapshot.payload).hexdigest():
            return None, "mismatch"
        if not self._sig_ok(snapshot):
            return None, "bad_sig"
        e = self._parse(snapshot)["entries"].get(key)
        if e is None:
            return None, "no_entry"
        return HttpEntry(key, tuple(e["urls"]), bytes.fromhex(e["hash"]), e["version"]), None


if __name__ == "__main__":
    op = Operator()
    cl = Client(op.pub)
    e1 = HttpEntry("k", ("https://old/x",), b"\x01" * 32, 1)
    e2 = HttpEntry("k", ("https://new/x",), b"\x01" * 32, 2)
    s1, s2 = op.sign_snapshot({"k": e1}, 1), op.sign_snapshot({"k": e2}, 2)
    T = 3600
    old_ts = op.sign_timestamp(s1, signed_at=0, expiry_seconds=T)
    print("old snapshot, 10 min later :", cl.check(s1, old_ts, "k", now=600))
    print("old snapshot, 2 h later    :", cl.check(s1, old_ts, "k", now=7200))
    forged = Signed(s2.payload.replace(b"https://new/x", b"https://evil/x"), s2.sig)
    print("forged snapshot            :", cl.check(forged, op.sign_timestamp(forged, 0, T), "k", now=10))
