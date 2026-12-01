#!/usr/bin/env python3
"""Generate crisp HEF desktop icons (.png, .ico, macOS .iconset) using Python stdlib only.
Copyright (c) 2026 Seregon. SPDX-License-Identifier: GPL-3.0-only
"""
import argparse
import math
import os
import struct
import zlib


def clamp_u8(v: float) -> int:
    return 0 if v < 0.0 else (255 if v > 255.0 else int(v + 0.5))


def lerp(a: float, b: float, t: float) -> float:
    return a + (b - a) * t


def sd_rounded_box(px: float, py: float, bx: float, by: float, r: float) -> float:
    qx = abs(px) - bx + r
    qy = abs(py) - by + r
    return math.hypot(max(qx, 0.0), max(qy, 0.0)) + min(max(qx, qy), 0.0) - r


def sd_hexagon(px: float, py: float, r: float) -> float:
    # Pointy-top hexagon signed distance
    kx, ky, kz = -0.866025404, 0.5, 0.577350269
    ax, ay = abs(px), abs(py)
    dot = 2.0 * min(kx * ax + ky * ay, 0.0)
    ax -= dot * kx
    ay -= dot * ky
    ax -= max(-kz * r, min(kz * r, ax))
    ay -= r
    d = math.hypot(ax, ay)
    return -d if ay < 0.0 else d


def sd_segment(px: float, py: float, ax: float, ay: float, bx: float, by: float) -> float:
    pax, pay = px - ax, py - ay
    bax, bay = bx - ax, by - ay
    denom = bax * bax + bay * bay
    h = 0.0 if denom == 0.0 else max(0.0, min(1.0, (pax * bax + pay * bay) / denom))
    return math.hypot(pax - bax * h, pay - bay * h)


def blend(dst, src):
    sa = src[3] / 255.0
    if sa <= 0.0:
        return dst
    da = dst[3] / 255.0
    oa = sa + da * (1.0 - sa)
    if oa <= 1e-6:
        return (0, 0, 0, 0)
    r = (src[0] * sa + dst[0] * da * (1.0 - sa)) / oa
    g = (src[1] * sa + dst[1] * da * (1.0 - sa)) / oa
    b = (src[2] * sa + dst[2] * da * (1.0 - sa)) / oa
    return (clamp_u8(r), clamp_u8(g), clamp_u8(b), clamp_u8(oa * 255.0))


def render_rgba(size: int) -> bytes:
    aa = 1.6 / size
    out = bytearray(size * size * 4)
    for y in range(size):
        ny = ((y + 0.5) / size) * 2.0 - 1.0
        for x in range(size):
            nx = ((x + 0.5) / size) * 2.0 - 1.0
            pix = (0, 0, 0, 0)

            # Rounded dark slate card
            d_box = sd_rounded_box(nx, ny, 0.90, 0.90, 0.36)
            cov_box = max(0.0, min(1.0, 0.5 - d_box / aa))
            if cov_box > 0.0:
                t = max(0.0, min(1.0, (nx + ny + 2.0) * 0.25))
                bg = (
                    clamp_u8(lerp(13, 30, t)),
                    clamp_u8(lerp(20, 41, t)),
                    clamp_u8(lerp(38, 66, t)),
                    clamp_u8(cov_box * 255.0),
                )
                pix = blend(pix, bg)

                # Outer cyan border ring
                d_border = abs(d_box + 0.025) - 0.025
                cov_b = max(0.0, min(1.0, 0.5 - d_border / aa)) * cov_box
                if cov_b > 0.0:
                    pix = blend(pix, (56, 189, 248, clamp_u8(cov_b * 230.0)))

                # Hexagon outline with cyan -> emerald gradient
                d_hex = sd_hexagon(nx, ny, 0.60)
                if d_hex < 0.0:
                    cov_in = max(0.0, min(1.0, 0.5 - d_hex / aa))
                    pix = blend(pix, (9, 14, 26, clamp_u8(cov_in * 190.0)))

                d_ring = abs(d_hex) - 0.048
                cov_r = max(0.0, min(1.0, 0.5 - d_ring / aa))
                if cov_r > 0.0:
                    gt = max(0.0, min(1.0, (nx + ny + 1.4) / 2.8))
                    rc = clamp_u8(lerp(56, 52, gt))
                    gc = clamp_u8(lerp(189, 211, gt))
                    bc = clamp_u8(lerp(248, 153, gt))
                    pix = blend(pix, (rc, gc, bc, clamp_u8(cov_r * 255.0)))

                # Crisp geometric "H" (white) and "E" (emerald) strokes
                stroke = 0.056
                dh = min(
                    sd_segment(nx, ny, -0.34, -0.24, -0.34, 0.24),
                    sd_segment(nx, ny, -0.34, 0.00, -0.10, 0.00),
                    sd_segment(nx, ny, -0.10, -0.24, -0.10, 0.24),
                ) - stroke
                cov_h = max(0.0, min(1.0, 0.5 - dh / aa))
                if cov_h > 0.0:
                    pix = blend(pix, (248, 250, 252, clamp_u8(cov_h * 255.0)))

                de = min(
                    sd_segment(nx, ny, 0.08, -0.24, 0.08, 0.24),
                    sd_segment(nx, ny, 0.08, -0.24, 0.34, -0.24),
                    sd_segment(nx, ny, 0.08, 0.00, 0.28, 0.00),
                    sd_segment(nx, ny, 0.08, 0.24, 0.34, 0.24),
                ) - stroke
                cov_e = max(0.0, min(1.0, 0.5 - de / aa))
                if cov_e > 0.0:
                    pix = blend(pix, (52, 211, 153, clamp_u8(cov_e * 255.0)))

            idx = (y * size + x) * 4
            out[idx] = pix[0]
            out[idx + 1] = pix[1]
            out[idx + 2] = pix[2]
            out[idx + 3] = pix[3]
    return bytes(out)


def encode_png(size: int, rgba: bytes) -> bytes:
    def chunk(ctype: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", crc)

    raw = bytearray()
    stride = size * 4
    for y in range(size):
        raw.append(0)  # filter type None
        raw.extend(rgba[y * stride : (y + 1) * stride])

    ihdr = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", ihdr)
        + chunk(b"IDAT", zlib.compress(bytes(raw), 9))
        + chunk(b"IEND", b"")
    )


def encode_ico(entries):
    # entries: list of (size, png_bytes)
    header = struct.pack("<HHH", 0, 1, len(entries))
    offset = 6 + 16 * len(entries)
    dir_bytes = bytearray()
    body = bytearray()
    for size, png_data in entries:
        dim = 0 if size >= 256 else size
        dir_bytes.extend(struct.pack("<BBBBHHII", dim, dim, 0, 0, 1, 32, len(png_data), offset))
        body.extend(png_data)
        offset += len(png_data)
    return header + bytes(dir_bytes) + bytes(body)


def main() -> None:
    ap = argparse.ArgumentParser(description="Generate HEF desktop icon assets")
    ap.add_argument("--out-dir", required=True, help="Output directory")
    ap.add_argument("--iconset", action="store_true", help="Also emit macOS hef.iconset")
    args = ap.parse_args()

    os.makedirs(args.out_dir, exist_ok=True)
    sizes = [16, 32, 48, 64, 128, 256]
    if args.iconset:
        sizes.append(512)

    pngs = {}
    for s in sizes:
        rgba = render_rgba(s)
        pngs[s] = encode_png(s, rgba)
        with open(os.path.join(args.out_dir, f"hef-{s}.png"), "wb") as f:
            f.write(pngs[s])

    ico_entries = [(s, pngs[s]) for s in (16, 32, 48, 64, 128, 256)]
    with open(os.path.join(args.out_dir, "hef.ico"), "wb") as f:
        f.write(encode_ico(ico_entries))

    if args.iconset:
        iset = os.path.join(args.out_dir, "hef.iconset")
        os.makedirs(iset, exist_ok=True)
        mapping = {
            "icon_16x16.png": 16,
            "icon_16x16@2x.png": 32,
            "icon_32x32.png": 32,
            "icon_32x32@2x.png": 64,
            "icon_128x128.png": 128,
            "icon_128x128@2x.png": 256,
            "icon_256x256.png": 256,
            "icon_256x256@2x.png": 512,
            "icon_512x512.png": 512,
        }
        for name, sz in mapping.items():
            with open(os.path.join(iset, name), "wb") as f:
                f.write(pngs[sz])


if __name__ == "__main__":
    main()
