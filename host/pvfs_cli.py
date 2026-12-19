#!/usr/bin/env python3
"""
PhantomVFS Stage 2: Hardened Live UDP I/O Telemetry Inspector (PC / Linux / macOS / Termux)
Zero external dependencies — uses Python 3 standard library only.

Features:
- Decodes compact binary pvfs_telemetry_pkt_t packets on UDP port 9942
- Strictly enforces path_len <= 256 and HDR_SIZE + path_len <= len(data) (BUG-042)
- Sanitizes control characters and ANSI escape sequences before terminal output
- Filters by file extension (e.g. --ext .locres,.pak,.ttf,.bnk)
- Highlights Kraken/APR hardware reads (APR_BYPASS)
- Exports unique discovered game paths to JSON (--export-tree paths.json)
"""
import argparse
import json
import socket
import struct
import sys
import time
from typing import Dict, Set, Tuple

PVFS_UDP_MAGIC = 0x544C5650  # "PVLT"
HDR_FMT = "<IIQIHHBBBB"
HDR_SIZE = struct.calcsize(HDR_FMT)  # 28 bytes
MAX_PATH_LEN = 256

OP_NAMES = {
    1: "OPEN",
    2: "STAT",
    3: "GETDENTS",
    4: "APR",
}

RES_NAMES = {
    0: "PASSTHROUGH",
    1: "REDIRECTED",
    2: "INJECTED",
    3: "WHITEOUT",
    4: "NOT_FOUND",
    5: "APR_BYPASS",
}

ABI_NAMES = {
    1: "PS5",
    2: "PS4",
}

COLORS = {
    "PASSTHROUGH": "\033[90m",
    "REDIRECTED":  "\033[92m",
    "INJECTED":    "\033[96m",
    "WHITEOUT":    "\033[95m",
    "NOT_FOUND":   "\033[33m",
    "APR_BYPASS":  "\033[1;93;41m",  # Bold yellow on red background
    "RESET":       "\033[0m",
}


def sanitize_terminal_text(text: str) -> str:
    """Escape C0/C1 control bytes and ESC sequences to prevent terminal injection (BUG-042)."""
    out = []
    for ch in text:
        code = ord(ch)
        if code < 0x20 or code == 0x7F or (0x80 <= code <= 0x9F):
            out.append(f"\\x{code:02x}")
        else:
            out.append(ch)
    return "".join(out)


def decode_packet(data: bytes) -> Dict[str, object]:
    if len(data) < HDR_SIZE:
        raise ValueError(f"Packet too short: {len(data)} < {HDR_SIZE}")
    magic, seq, ts_us, tid, lat_ns, path_len, op, res, abi, _pad = struct.unpack(
        HDR_FMT, data[:HDR_SIZE]
    )
    if magic != PVFS_UDP_MAGIC:
        raise ValueError(f"Invalid magic: 0x{magic:08X}")
    if path_len > MAX_PATH_LEN:
        raise ValueError(f"Invalid path_len: {path_len} > {MAX_PATH_LEN}")
    if HDR_SIZE + path_len > len(data):
        raise ValueError(f"Truncated packet: {HDR_SIZE + path_len} > {len(data)}")

    raw_path = data[HDR_SIZE : HDR_SIZE + path_len]
    decoded = raw_path.decode("utf-8", errors="replace").rstrip("\x00")
    path = sanitize_terminal_text(decoded)
    return {
        "seq": seq,
        "timestamp_us": ts_us,
        "tid": tid,
        "latency_ns": lat_ns,
        "op": OP_NAMES.get(op, f"OP({op})"),
        "result": RES_NAMES.get(res, f"RES({res})"),
        "abi": ABI_NAMES.get(abi, "UNK"),
        "path": path,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="PhantomVFS Live UDP I/O Inspector")
    parser.add_argument("--bind", default="0.0.0.0", help="Bind IP (default: 0.0.0.0)")
    parser.add_argument("--port", type=int, default=9942, help="UDP port (default: 9942)")
    parser.add_argument("--ext", default="", help="Comma-separated extensions (e.g. .locres,.pak,.ttf)")
    parser.add_argument("--export-tree", default="", help="Export discovered paths to JSON on exit")
    parser.add_argument("--max-packets", type=int, default=0, help="Stop after N packets (0 = unlimited)")
    parser.add_argument("--no-color", action="store_true", help="Disable ANSI colors")
    args = parser.parse_args()

    exts: Tuple[str, ...] = tuple(
        e.strip().lower() for e in args.ext.split(",") if e.strip()
    )

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((args.bind, args.port))
    print(f"[PhantomVFS] Listening for live PS5 I/O telemetry on udp://{args.bind}:{args.port} ...")
    if exts:
        print(f"[PhantomVFS] Extension filter active: {', '.join(exts)}")

    discovered: Set[str] = set()
    apr_paths: Set[str] = set()
    total_pkts = 0
    t_start = time.monotonic()

    try:
        while True:
            data, _addr = sock.recvfrom(2048)
            try:
                ev = decode_packet(data)
            except ValueError:
                continue

            path = str(ev["path"])
            if exts and not path.lower().endswith(exts):
                continue

            total_pkts += 1
            discovered.add(path)
            res = str(ev["result"])
            if res == "APR_BYPASS":
                apr_paths.add(path)

            c_start = "" if args.no_color else COLORS.get(res, "")
            c_end = "" if args.no_color else COLORS["RESET"]
            print(
                f"#{ev['seq']:06d} [{ev['abi']}] [T:{ev['tid']:04x}] "
                f"{ev['op']:<8s} {c_start}{res:<11s}{c_end} "
                f"{ev['latency_ns']:>5d}ns  {path}"
            )
            sys.stdout.flush()

            if args.max_packets > 0 and total_pkts >= args.max_packets:
                break
    except KeyboardInterrupt:
        pass
    finally:
        sock.close()
        elapsed = max(time.monotonic() - t_start, 0.001)
        print(
            f"\n[PhantomVFS] Captured {total_pkts} events ({total_pkts/elapsed:.1f} ev/s) | "
            f"Unique paths: {len(discovered)} | APR/Kraken alerts: {len(apr_paths)}"
        )
        if args.export_tree:
            report = {
                "total_events": total_pkts,
                "unique_paths": sorted(discovered),
                "apr_bypass_paths": sorted(apr_paths),
            }
            with open(args.export_tree, "w", encoding="utf-8") as f:
                json.dump(report, f, indent=2, ensure_ascii=False)
            print(f"[PhantomVFS] Exported path tree to {args.export_tree}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
