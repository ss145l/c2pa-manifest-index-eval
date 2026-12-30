#!/usr/bin/env python3
"""Make the public samples for the mainnet experiment.

The images are drawn by this script (no third-party pictures), so they can be published with the
repository. Each image is signed with a real C2PA manifest (c2pa-python, the test certificate in
e2e/), and then split into what the experiment needs:

  samples/original/<name>.jpg  the signed image (manifest store embedded)
  samples/sns/<name>.jpg       the same image with the manifest store removed, as after an upload to
                               a service that strips metadata (pixels unchanged)
  samples/v1/<name>.c2pa       the manifest store at its first storage location
  samples/v2/<name>.c2pa       the same bytes at the location it is moved to (the update)
  samples/samples.json         name, PDQ value (the index key), keccak256 of the manifest store

Usage: python3 make_samples.py [--n 8]
Needs: c2pa-python, pdqhash, opencv-python-headless, numpy, eth-utils
"""
from __future__ import annotations

import argparse
import base64
import io
import json
import sys
from pathlib import Path

import c2pa
import cv2
import numpy as np
import pdqhash
from eth_utils import keccak

HERE = Path(__file__).resolve().parent
E2E = HERE.parent / "e2e"
sys.path.insert(0, str(E2E))
from jpeg_jumbf import insert, strip  # noqa: E402

SB_ALG = "rq2.experimental.pdq"  # not a registered C2PA soft-binding algorithm name
W, H, Q = 640, 480, 85


def draw(seed: int) -> np.ndarray:
    """A procedurally drawn scene: a two-colour gradient sky, hills and a few shapes."""
    rng = np.random.default_rng(1000 + seed)
    c1, c2 = rng.integers(40, 255, 3), rng.integers(0, 200, 3)
    t = np.linspace(0, 1, H)[:, None, None]
    img = ((1 - t) * c1 + t * c2).astype(np.uint8).repeat(W, axis=1)
    for k in range(3):
        y0 = int(H * (0.45 + 0.15 * k)) + int(rng.integers(-30, 30))
        amp, freq, ph = rng.uniform(10, 50), rng.uniform(1, 4), rng.uniform(0, 6.3)
        xs = np.arange(W)
        ys = (y0 + amp * np.sin(xs / W * freq * 6.283 + ph)).astype(int)
        col = tuple(int(v) for v in rng.integers(0, 180, 3))
        pts = np.concatenate([np.stack([xs, ys], 1), [[W - 1, H - 1], [0, H - 1]]]).astype(np.int32)
        cv2.fillPoly(img, [pts], col, lineType=cv2.LINE_AA)
    for _ in range(int(rng.integers(3, 8))):
        col = tuple(int(v) for v in rng.integers(0, 256, 3))
        if rng.random() < 0.5:
            cv2.circle(img, (int(rng.integers(0, W)), int(rng.integers(0, H // 2))), int(rng.integers(15, 70)),
                       col, -1, cv2.LINE_AA)
        else:
            x, y = int(rng.integers(0, W - 80)), int(rng.integers(H // 3, H - 60))
            cv2.rectangle(img, (x, y), (x + int(rng.integers(30, 120)), y + int(rng.integers(30, 90))), col, -1)
    return img


def jpeg(img: np.ndarray) -> bytes:
    ok, b = cv2.imencode(".jpg", img, [cv2.IMWRITE_JPEG_QUALITY, Q])
    assert ok
    return b.tobytes()


def pdq_hex(jpg: bytes) -> str:
    bgr = cv2.imdecode(np.frombuffer(jpg, np.uint8), cv2.IMREAD_COLOR)
    h, _ = pdqhash.compute(cv2.cvtColor(bgr, cv2.COLOR_BGR2RGB))
    return np.packbits(h.astype(np.uint8)).tobytes().hex()


def main(n: int):
    info = c2pa.C2paSignerInfo(alg=b"es256", sign_cert=(E2E / "es256_certs.pem").read_bytes(),
                               private_key=(E2E / "es256_private.key").read_bytes(), ta_url=None)
    signer = c2pa.Signer.from_info(info)
    ctx = c2pa.Context.from_dict({"trust": {"trust_anchors": (E2E / "test_intermediate_ca.pem").read_text()}})
    out = HERE / "samples"
    for d in ("original", "sns", "v1", "v2"):
        (out / d).mkdir(parents=True, exist_ok=True)
    rows = []
    for i in range(n):
        name = f"sample{i + 1:02d}"
        raw = jpeg(draw(i))
        pdq = pdq_hex(raw)
        manifest = {
            "claim_generator_info": [{"name": "c2pa-manifest-index-eval", "version": "1.0"}],
            "title": f"{name}.jpg",
            "assertions": [
                {"label": "c2pa.actions", "data": {"actions": [{
                    "action": "c2pa.created",
                    "digitalSourceType": "http://cv.iptc.org/newscodes/digitalsourcetype/algorithmicMedia"}]}},
                {"label": "c2pa.soft-binding", "data": {"alg": SB_ALG, "blocks": [
                    {"scope": {}, "value": base64.b64encode(bytes.fromhex(pdq)).decode()}]}},
            ],
        }
        b = c2pa.Builder(json.dumps(manifest), context=ctx)
        signed = io.BytesIO()
        store = bytes(b.sign(signer, "image/jpeg", io.BytesIO(raw), signed))
        signed = signed.getvalue()
        sns, offset, jumbf = strip(signed)
        assert jumbf == store, "the stripped JUMBF must equal the manifest store"
        assert pdq_hex(sns) == pdq, "removing the manifest must not change the pixels"
        (out / "original" / f"{name}.jpg").write_bytes(signed)
        (out / "sns" / f"{name}.jpg").write_bytes(sns)
        (out / "v1" / f"{name}.c2pa").write_bytes(store)
        (out / "v2" / f"{name}.c2pa").write_bytes(store)
        # the stored manifest must validate once it is put back into the stripped image at the
        # start of its hard-binding exclusion (as the reader in retrieve.py does)
        r = c2pa.Reader("image/jpeg", io.BytesIO(sns), manifest_data=store, context=ctx)
        label = json.loads(r.json())["active_manifest"]
        start = json.loads(r.detailed_json())["manifests"][label]["assertion_store"]["c2pa.hash.data"]["exclusions"][0]["start"]
        assert start == offset
        full = insert(sns, store, start)
        assert full == signed, "putting the manifest store back must give the signed file byte for byte"
        r = c2pa.Reader("image/jpeg", io.BytesIO(full), context=ctx)
        fails = json.loads(r.json())["validation_results"]["activeManifest"]["failure"]
        state = r.get_validation_state()
        assert state == "Trusted" and not fails, (state, fails)
        rows.append(dict(name=name, key="0x" + pdq, manifest_keccak="0x" + keccak(store).hex(),
                         manifest_bytes=len(store), strip_offset=offset, validation=state))
        print(name, state, len(store), "bytes")
    (out / "samples.json").write_text(json.dumps(rows, indent=1) + "\n")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=8)
    main(ap.parse_args().n)
