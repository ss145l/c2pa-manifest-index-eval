"""Step 1 of the revised plan: build the samples for the end-to-end (non-oracle) experiment.

Registered originals (signed with real C2PA manifests, PDQ value in a c2pa.soft-binding assertion)
  bsds   : BSDS500 train + val, 300 distinct scenes
  video  : every 40th frame of vtest.avi (static camera, people walking), 20 frames
Distributed images made from each registered original
  (a) the signed file with only the C2PA APP11 segments removed (all other bytes identical)
  (b) re-encoded as JPEG quality 75
  (c) downscaled to 50 % (INTER_AREA) and re-encoded as JPEG quality 75
Images that have no manifest (the correct answer is "nothing")
  neg    : BSDS500 test, 200 unrelated scenes, variants (b) and (c)
  near   : frames +1, +2, +5, +10 after each registered video frame, variants (b) and (c)
           (burst-like shots of the same scene, never registered)

With several --video files (data2: vtest, dudek, david, faceocc2, tree), names carry the video's stem
(video-<stem>-<frame>, near-<stem>-<frame>+<d>) and every video and near entry records its "video".

Usage: python3 build_dataset.py --bsds <BSDS500/data/images> --video <vtest.avi> [<more videos>] --out data
"""
from __future__ import annotations

import argparse
import base64
import io
import json
import os
from pathlib import Path

import c2pa
import cv2
import numpy as np
import pdqhash

from jpeg_jumbf import strip

HERE = Path(__file__).resolve().parent
SB_ALG = "rq2.experimental.pdq"  # not a registered C2PA soft-binding algorithm name
JPEG_Q = 75
VIDEO_STEP, VIDEO_FIRST = 40, 20
NEAR_OFFSETS = (1, 2, 5, 10)


def pdq_bits(bgr: np.ndarray) -> np.ndarray:
    h, _ = pdqhash.compute(cv2.cvtColor(bgr, cv2.COLOR_BGR2RGB))
    return np.packbits(h.astype(np.uint8))


def jpeg_bytes(bgr: np.ndarray, q: int = JPEG_Q) -> bytes:
    ok, b = cv2.imencode(".jpg", bgr, [cv2.IMWRITE_JPEG_QUALITY, q])
    assert ok
    return b.tobytes()


def decode(b: bytes) -> np.ndarray:
    return cv2.imdecode(np.frombuffer(b, np.uint8), cv2.IMREAD_COLOR)


def variant_b(b: bytes) -> bytes:
    return jpeg_bytes(decode(b))


def variant_c(b: bytes) -> bytes:
    x = decode(b)
    return jpeg_bytes(cv2.resize(x, None, fx=0.5, fy=0.5, interpolation=cv2.INTER_AREA))


def make_signer() -> c2pa.Signer:
    info = c2pa.C2paSignerInfo(alg=b"es256", sign_cert=(HERE / "es256_certs.pem").read_bytes(),
                               private_key=(HERE / "es256_private.key").read_bytes(), ta_url=None)
    return c2pa.Signer.from_info(info)


def sign(jpeg: bytes, title: str, signer, ctx) -> tuple[bytes, bytes]:
    """Return (signed JPEG, manifest store bytes)."""
    sb = base64.b64encode(pdq_bits(decode(jpeg)).tobytes()).decode()
    manifest = {
        "claim_generator_info": [{"name": "rq2-e2e", "version": "0.1"}],
        "title": title,
        "assertions": [
            {"label": "c2pa.actions", "data": {"actions": [{
                "action": "c2pa.created",
                "digitalSourceType": "http://cv.iptc.org/newscodes/digitalsourcetype/digitalCapture"}]}},
            {"label": "c2pa.soft-binding", "data": {"alg": SB_ALG, "blocks": [{"scope": {}, "value": sb}]}},
        ],
    }
    b = c2pa.Builder(json.dumps(manifest), context=ctx)
    out = io.BytesIO()
    store = b.sign(signer, "image/jpeg", io.BytesIO(jpeg), out)
    return out.getvalue(), bytes(store)


def read_frames(video: Path) -> list:
    cap = cv2.VideoCapture(str(video))
    frames = []
    while True:
        ok, fr = cap.read()
        if not ok:
            break
        frames.append(fr)
    return frames


def main(bsds: Path, videos: list[Path], out: Path):
    out.mkdir(parents=True, exist_ok=True)
    (out / "signed").mkdir(exist_ok=True)
    (out / "store").mkdir(exist_ok=True)
    (out / "dist").mkdir(exist_ok=True)
    ctx = c2pa.Context.from_dict({"builder": {"thumbnail": {"enabled": False}}})
    signer = make_signer()

    originals = []  # (name, jpeg bytes)
    for split in ("train", "val"):
        for f in sorted(os.listdir(bsds / split)):
            if f.endswith(".jpg"):
                originals.append((f"bsds-{split}-{f[:-4]}", (bsds / split / f).read_bytes()))
    multi = len(videos) > 1
    vids = {}  # stem -> (frames, registered frame numbers, name prefix)
    for v in videos:
        frames = read_frames(v)
        reg_frames = list(range(VIDEO_FIRST, len(frames) - max(NEAR_OFFSETS), VIDEO_STEP))
        tag = f"{v.stem}-" if multi else ""
        vids[v.stem] = (frames, reg_frames, tag)
        for i in reg_frames:
            originals.append((f"video-{tag}{i:04d}", jpeg_bytes(frames[i], 95)))  # the camera's own JPEG
    video_of = {f"video-{tag}{i:04d}": stem for stem, (_, rf, tag) in vids.items() for i in rf}

    registered, dist = [], []

    def add_dist(name, cls, var, data, true_label, near_of=None, video=None):
        p = out / "dist" / f"{name}.{var}.jpg"
        p.write_bytes(data)
        dist.append(dict(name=f"{name}.{var}", cls=cls, variant=var, path=str(p.relative_to(out)),
                         true_label=true_label, near_of=near_of, video=video,
                         pdq=pdq_bits(decode(data)).tobytes().hex()))

    for name, jpeg in originals:
        signed, store = sign(jpeg, name, signer, ctx)
        rd = c2pa.Reader("image/jpeg", io.BytesIO(signed))
        label = json.loads(rd.json())["active_manifest"]
        det = json.loads(rd.detailed_json())["manifests"][label]["assertion_store"]
        start = det["c2pa.hash.data"]["exclusions"][0]["start"]
        stripped, off, jumbf = strip(signed)
        assert jumbf == store and off == start, name
        (out / "signed" / f"{name}.jpg").write_bytes(signed)
        (out / "store" / f"{name}.c2pa").write_bytes(store)
        sb = base64.b64decode(det["c2pa.soft-binding"]["blocks"][0]["value"]).hex()
        vid = video_of.get(name)
        registered.append(dict(name=name, label=label, soft_binding=sb, store=f"store/{name}.c2pa",
                               signed=f"signed/{name}.jpg", exclusion_start=start, store_bytes=len(store),
                               video=vid))
        add_dist(name, "reg", "a", stripped, label, video=vid)
        add_dist(name, "reg", "b", variant_b(stripped), label, video=vid)
        add_dist(name, "reg", "c", variant_c(stripped), label, video=vid)
        print(f"signed {name}: {label} store {len(store)} B")

    for f in sorted(os.listdir(bsds / "test")):
        if f.endswith(".jpg"):
            b = (bsds / "test" / f).read_bytes()
            for var, fn in (("b", variant_b), ("c", variant_c)):
                add_dist(f"neg-{f[:-4]}", "neg", var, fn(b), None)
    by_frame = {r["name"]: r for r in registered}
    for stem, (frames, reg_frames, tag) in vids.items():
        for i in reg_frames:
            for d in NEAR_OFFSETS:
                b = jpeg_bytes(frames[i + d], 95)
                sib = by_frame[f"video-{tag}{i:04d}"]["label"]
                for var, fn in (("b", variant_b), ("c", variant_c)):
                    add_dist(f"near-{tag}{i:04d}+{d}", "near", var, fn(b), None, near_of=sib, video=stem)

    reg_by_video = {stem: rf for stem, (_, rf, _) in vids.items()}
    cat = dict(soft_binding_alg=SB_ALG, jpeg_quality=JPEG_Q, registered=registered, distributed=dist,
               video_registered_frames=reg_by_video if multi else next(iter(reg_by_video.values())),
               near_offsets=list(NEAR_OFFSETS))
    (out / "catalog.json").write_text(json.dumps(cat, indent=1))
    print(f"{len(registered)} registered, {len(dist)} distributed images -> {out/'catalog.json'}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--bsds", type=Path, required=True)
    ap.add_argument("--video", type=Path, nargs="+", required=True)
    ap.add_argument("--out", type=Path, default=HERE / "data")
    a = ap.parse_args()
    main(a.bsds, a.video, a.out)
