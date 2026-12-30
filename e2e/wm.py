"""DWT-DCT-SVD invisible watermark carrying a 32-bit identifier plus a 32-bit check value.

The imwatermark package imports its RivaGAN model (torch) at import time; that model is not used here,
so a placeholder module stands in for torch. Decoding tries a few scales because a downscaled copy
moves the DWT/DCT blocks; the 32-bit check keeps a wrong identifier from being accepted.
"""
from __future__ import annotations

import hashlib
import sys
import types

import cv2
import numpy as np

sys.modules.setdefault("torch", types.ModuleType("torch"))
sys.modules.setdefault("onnxruntime", types.ModuleType("onnxruntime"))
from imwatermark import WatermarkDecoder, WatermarkEncoder  # noqa: E402

METHOD = "dwtDctSvd"
BITS = 64
SCALES = (1.0, 2.0, 1.5, 4 / 3)
STRENGTH = 36  # imwatermark default for the U channel; larger is more robust and less invisible


def payload(ident: int) -> bytes:
    b = ident.to_bytes(4, "big")
    return b + hashlib.sha256(b"rq2-wm" + b).digest()[:4]


def check(p: bytes) -> int | None:
    if len(p) == 8 and hashlib.sha256(b"rq2-wm" + p[:4]).digest()[:4] == p[4:]:
        return int.from_bytes(p[:4], "big")
    return None


def embed(bgr: np.ndarray, ident: int, strength: int | None = None) -> np.ndarray:
    enc = WatermarkEncoder()
    enc.set_watermark("bytes", payload(ident))
    return enc.encode(bgr, METHOD, scales=[0, strength or STRENGTH, 0])


def decode(bgr: np.ndarray, strength: int | None = None) -> tuple[int | None, float | None]:
    """Return (identifier, scale used) or (None, None)."""
    dec = WatermarkDecoder("bytes", BITS)
    h, w = bgr.shape[:2]
    for s in SCALES:
        img = bgr if s == 1.0 else cv2.resize(bgr, (round(w * s), round(h * s)), interpolation=cv2.INTER_CUBIC)
        if min(img.shape[:2]) < 256:
            continue
        try:
            ident = check(bytes(dec.decode(img, METHOD, scales=[0, strength or STRENGTH, 0])))
        except Exception:
            ident = None
        if ident is not None:
            return ident, s
    return None, None


def psnr(a: np.ndarray, b: np.ndarray) -> float:
    return cv2.PSNR(a, b)
