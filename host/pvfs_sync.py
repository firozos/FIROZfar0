#!/usr/bin/env python3
"""
PhantomVFS Phase 3: Zero-FTP Live LAN Folder Watcher & Sync Client (PC / Linux / macOS / Termux)
Watches a local mod directory (containing app0/ or patch0/), detects file saves in real time,
uploads ONLY modified files to phantom-daemon's HTTP API, and triggers an atomic A/B Hot-Reload!
"""
import argparse
import hashlib
import json
import os
import sys
import time
import urllib.request
from typing import Dict


def file_digest(path: str) -> str:
    h = hashlib.blake2b(digest_size=16)
    with open(path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def scan_folder(root_dir: str) -> Dict[str, str]:
    snapshot: Dict[str, str] = {}
    for dirpath, _dirnames, filenames in os.walk(root_dir):
        for fn in filenames:
            if fn.startswith("."):
                continue
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, root_dir).replace("\\", "/")
            snapshot[rel] = file_digest(full)
    return snapshot


def upload_file(base_url: str, layer_id: str, rel_path: str, full_path: str) -> dict:
    with open(full_path, "rb") as f:
        data = f.read()
    req = urllib.request.Request(
        f"{base_url}/api/sync/upload",
        data=data,
        method="POST",
        headers={
            "Content-Type": "application/octet-stream",
            "X-PVFS-Path": rel_path,
            "X-PVFS-Layer": layer_id,
        },
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read().decode("utf-8"))


def trigger_reload(base_url: str) -> dict:
    req = urllib.request.Request(f"{base_url}/api/reload", data=b"", method="POST")
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read().decode("utf-8"))


def sync_once(root_dir: str, base_url: str, layer_id: str, prev: Dict[str, str]) -> Dict[str, str]:
    curr = scan_folder(root_dir)
    changed = [rel for rel, dig in curr.items() if prev.get(rel) != dig]
    if changed:
        t0 = time.monotonic()
        for rel in changed:
            full = os.path.join(root_dir, rel)
            res = upload_file(base_url, layer_id, rel, full)
            print(f"[SYNC] Uploaded {rel} ({res.get('bytes', 0)} B, xxh64={res.get('hash', '?')})")
        r = trigger_reload(base_url)
        dt_ms = (time.monotonic() - t0) * 1000.0
        print(f"[SYNC] Atomic A/B Hot-Reload complete! epoch={r.get('epoch')} ({dt_ms:.1f} ms)")
    return curr


def main() -> int:
    parser = argparse.ArgumentParser(description="PhantomVFS Live LAN Mod Sync")
    parser.add_argument("--dir", required=True, help="Local mod folder containing app0/ or patch0/")
    parser.add_argument("--ps5", required=True, help="PS5 host:port (e.g. 192.168.1.50:8088)")
    parser.add_argument("--layer", default="01_live_sync", help="Target layer ID")
    parser.add_argument("--interval", type=float, default=0.5, help="Poll interval seconds")
    parser.add_argument("--once", action="store_true", help="Sync once and exit")
    args = parser.parse_args()

    base_url = f"http://{args.ps5}" if not args.ps5.startswith("http") else args.ps5
    prev: Dict[str, str] = {}

    if args.once:
        sync_once(args.dir, base_url, args.layer, prev)
        return 0

    print(f"[PhantomVFS] Watching '{args.dir}' -> {base_url} (layer={args.layer}) ...")
    try:
        while True:
            prev = sync_once(args.dir, base_url, args.layer, prev)
            time.sleep(args.interval)
    except KeyboardInterrupt:
        print("\n[PhantomVFS] Live Sync stopped.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
