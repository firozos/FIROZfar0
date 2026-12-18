#!/usr/bin/env python3
"""
PhantomVFS Phase 4: Offline Delta Patcher (.pvfsdiff)
Designed for giant monolithic game archives (.rpf, .psarc, .big) on loose dumps or PC,
so delta materialization NEVER blocks game boot on PS5!

Format (.pvfsdiff):
  - Magic: b"PVFD" (4 bytes)
  - Version: uint32 LE (1)
  - Chunk size: uint32 LE (default 65536)
  - Base size: uint64 LE
  - Target size: uint64 LE
  - Base SHA-256: 32 bytes
  - Target SHA-256: 32 bytes
  - Op count: uint32 LE
  - Stream of ops (zlib-compressed):
      OP_COPY (0): base_chunk_idx (uint32) + length (uint32)
      OP_DATA (1): length (uint32) + raw literal bytes
"""
import argparse
import hashlib
import os
import struct
import sys
import zlib
from typing import Dict, List, Tuple

MAGIC = b"PVFD"
VERSION = 1
HDR_FMT = "<4sIIQQ32s32sI"
HDR_SIZE = struct.calcsize(HDR_FMT)


def sha256_file(path: str) -> Tuple[bytes, int]:
    h = hashlib.sha256()
    total = 0
    with open(path, "rb") as f:
        while True:
            b = f.read(1024 * 1024)
            if not b:
                break
            h.update(b)
            total += len(b)
    return h.digest(), total


def create_delta(base_path: str, target_path: str, out_patch: str, chunk_size: int = 65536) -> None:
    base_sha, base_size = sha256_file(base_path)
    target_sha, target_size = sha256_file(target_path)

    # Index base file chunks by SHA-256 digest
    base_index: Dict[bytes, int] = {}
    with open(base_path, "rb") as bf:
        idx = 0
        while True:
            chunk = bf.read(chunk_size)
            if not chunk:
                break
            d = hashlib.sha256(chunk).digest()
            if d not in base_index:
                base_index[d] = idx
            idx += 1

    ops_buf = bytearray()
    op_count = 0
    copied_bytes = 0
    literal_bytes = 0

    with open(target_path, "rb") as tf:
        while True:
            chunk = tf.read(chunk_size)
            if not chunk:
                break
            d = hashlib.sha256(chunk).digest()
            if d in base_index:
                ops_buf += struct.pack("<BII", 0, base_index[d], len(chunk))
                copied_bytes += len(chunk)
            else:
                ops_buf += struct.pack("<BI", 1, len(chunk)) + chunk
                literal_bytes += len(chunk)
            op_count += 1

    compressed_ops = zlib.compress(bytes(ops_buf), level=6)
    header = struct.pack(
        HDR_FMT, MAGIC, VERSION, chunk_size, base_size, target_size, base_sha, target_sha, op_count
    )

    tmp_out = out_patch + ".tmp"
    with open(tmp_out, "wb") as pf:
        pf.write(header)
        pf.write(compressed_ops)
        pf.flush()
        os.fsync(pf.fileno())
    os.replace(tmp_out, out_patch)

    print(
        f"[PVFS-DELTA] Created {out_patch}: {os.path.getsize(out_patch)} bytes "
        f"(reused={copied_bytes} B, changed={literal_bytes} B)"
    )


def apply_delta(base_path: str, patch_path: str, out_target: str) -> None:
    with open(patch_path, "rb") as pf:
        hdr_bytes = pf.read(HDR_SIZE)
        if len(hdr_bytes) != HDR_SIZE:
            raise ValueError("Truncated .pvfsdiff header")
        magic, ver, chunk_size, base_size, target_size, base_sha, target_sha, op_count = struct.unpack(
            HDR_FMT, hdr_bytes
        )
        if magic != MAGIC or ver != VERSION:
            raise ValueError("Invalid .pvfsdiff magic/version")
        ops_raw = zlib.decompress(pf.read())

    actual_base_sha, actual_base_size = sha256_file(base_path)
    if actual_base_size != base_size or actual_base_sha != base_sha:
        raise ValueError("Base archive SHA-256 mismatch! Refusing to patch wrong game version.")

    tmp_out = out_target + ".tmp"
    out_hasher = hashlib.sha256()
    written = 0
    pos = 0

    with open(base_path, "rb") as bf, open(tmp_out, "wb") as of:
        for _ in range(op_count):
            op = ops_raw[pos]
            pos += 1
            if op == 0:
                base_idx, length = struct.unpack_from("<II", ops_raw, pos)
                pos += 8
                bf.seek(base_idx * chunk_size)
                data = bf.read(length)
            elif op == 1:
                (length,) = struct.unpack_from("<I", ops_raw, pos)
                pos += 4
                data = ops_raw[pos : pos + length]
                pos += length
            else:
                raise ValueError(f"Unknown delta op: {op}")
            of.write(data)
            out_hasher.update(data)
            written += len(data)
        of.flush()
        os.fsync(of.fileno())

    if written != target_size or out_hasher.digest() != target_sha:
        os.unlink(tmp_out)
        raise ValueError("Output SHA-256 verification failed!")

    os.replace(tmp_out, out_target)
    print(f"[PVFS-DELTA] Applied cleanly -> {out_target} ({written} B, SHA-256 verified!)")


def main() -> int:
    parser = argparse.ArgumentParser(description="PhantomVFS Offline Delta Patcher (.pvfsdiff)")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_create = sub.add_parser("create", help="Create .pvfsdiff from base and modded archive")
    p_create.add_argument("--base", required=True)
    p_create.add_argument("--target", required=True)
    p_create.add_argument("--out", required=True)
    p_create.add_argument("--chunk-size", type=int, default=65536)

    p_apply = sub.add_parser("apply", help="Apply .pvfsdiff atomically with SHA-256 verification")
    p_apply.add_argument("--base", required=True)
    p_apply.add_argument("--patch", required=True)
    p_apply.add_argument("--out", required=True)

    args = parser.parse_args()
    if args.cmd == "create":
        create_delta(args.base, args.target, args.out, args.chunk_size)
    elif args.cmd == "apply":
        apply_delta(args.base, args.patch, args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
