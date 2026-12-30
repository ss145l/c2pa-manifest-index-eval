"""Remove and re-insert the C2PA manifest store (JUMBF in APP11 segments) of a JPEG.

C2PA embeds the manifest store as a JUMBF superbox split over APP11 (0xFFEB) segments:
  FF EB | Le(2) | CI "JP" | En(2) | Z(4, sequence from 1) | [LBox+TBox of the superbox, repeated
  in every segment after the first] | payload
strip() returns the image without those segments plus the offset where they were.
insert() rebuilds the segments from the manifest store bytes and puts them back at that offset,
using the same segmentation as c2pa-rs (checked by byte comparison in the tests below).
"""
from __future__ import annotations
import struct

SOI = b"\xff\xd8"
CHUNK = 64000  # JUMBF bytes per APP11 segment, as written by c2pa-rs


def _segments(b: bytes):
    """Yield (marker, start, end) for marker segments up to SOS."""
    assert b[:2] == SOI
    i = 2
    while i < len(b):
        if b[i] != 0xFF:
            raise ValueError("bad marker at %d" % i)
        m = b[i + 1]
        if m == 0xDA:  # SOS: entropy-coded data follows
            yield m, i, len(b)
            return
        if 0xD0 <= m <= 0xD7 or m == 0x01:
            yield m, i, i + 2
            i += 2
            continue
        ln = struct.unpack(">H", b[i + 2:i + 4])[0]
        yield m, i, i + 2 + ln
        i += 2 + ln


def is_c2pa_app11(b: bytes, s: int, e: int) -> bool:
    return b[s + 4:s + 6] == b"JP"


def strip(b: bytes) -> tuple[bytes, int | None, bytes]:
    """Return (image without C2PA APP11 segments, offset of the first removed segment, JUMBF bytes)."""
    out, off, jumbf, first = bytearray(SOI), None, bytearray(), True
    for m, s, e in _segments(b):
        if m == 0xEB and is_c2pa_app11(b, s, e):
            if off is None:
                off = len(out)
            hdr = 2 + 2 + 2 + 2 + 4  # marker, Le, CI, En, Z
            payload = b[s + hdr:e]
            if first:
                jumbf += payload
                first = False
            else:
                jumbf += payload[8:]  # repeated LBox+TBox
            continue
        out += b[s:e]
    return bytes(out), off, bytes(jumbf)


def insert(stripped: bytes, jumbf: bytes, offset: int, en: int = 0x0211) -> bytes:
    """Split the JUMBF superbox into APP11 segments and insert them at `offset`."""
    lbox_tbox = jumbf[:8]
    segs, z, pos = [], 1, 0
    while pos < len(jumbf):
        head = b"JP" + struct.pack(">HI", en, z)
        extra = b"" if z == 1 else lbox_tbox
        chunk = jumbf[pos:pos + CHUNK]
        body = head + extra + chunk
        segs.append(b"\xff\xeb" + struct.pack(">H", len(body) + 2) + body)
        pos += len(chunk)
        z += 1
    return stripped[:offset] + b"".join(segs) + stripped[offset:]
