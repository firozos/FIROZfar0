#!/usr/bin/env python3
"""
PhantomVFS Stage 2: Zero-FTP Live LAN Folder Watcher & Sync Client (PC / Linux / macOS / Termux)
Watches a local mod directory (containing app0/ or patch0/), detects file saves and deletions
in real time, uploads/deletes via phantom-daemon's HTTP API, and triggers an atomic A/B Hot-Reload!
"""
import argparse
import hashlib
import json
import os
import sys
import time
import urllib.error
import urllib.request
from typing import Dict, Optional

MAX_UPLOAD_BYTES = 16 * 1024 * 1024  # 16 MB server cap


def is_managed_rel_path(rel_path: str) -> bool:
    return rel_path.startswith("app0/") or rel_path.startswith("patch0/")


def file_digest(path: str) -> Optional[str]:
    try:
        st = os.stat(path)
        if st.st_size > MAX_UPLOAD_BYTES:
            print(
                f"[SYNC][WARN] Skipping oversized file ({st.st_size} B > {MAX_UPLOAD_BYTES} B): {path}",
                file=sys.stderr,
            )
            return None
        h = hashlib.blake2b(digest_size=16)
        with open(path, "rb") as f:
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                h.update(chunk)
        return h.hexdigest()
    except OSError as exc:
        print(f"[SYNC][WARN] Could not read {path} ({exc}); will retry on next scan", file=sys.stderr)
        return None


def scan_folder(root_dir: str) -> Dict[str, str]:
    snapshot: Dict[str, str] = {}
    if not os.path.isdir(root_dir):
        return snapshot
    for dirpath, dirnames, filenames in os.walk(root_dir):
        # Skip hidden directories
        dirnames[:] = [d for d in dirnames if not d.startswith(".")]
        for fn in filenames:
            if fn.startswith("."):
                continue
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, root_dir).replace("\\", "/")
            if not is_managed_rel_path(rel):
                continue
            dig = file_digest(full)
            if dig is not None:
                snapshot[rel] = dig
    return snapshot


def _build_headers(extra: Dict[str, str], token: str = "") -> Dict[str, str]:
    hdrs = dict(extra)
    if token:
        hdrs["X-PVFS-Token"] = token
    return hdrs


def upload_file(
    base_url: str, layer_id: str, rel_path: str, full_path: str, token: str = ""
) -> dict:
    st = os.stat(full_path)
    if st.st_size > MAX_UPLOAD_BYTES:
        raise ValueError(f"File exceeds {MAX_UPLOAD_BYTES} byte upload cap: {rel_path}")
    with open(full_path, "rb") as f:
        data = f.read()
    req = urllib.request.Request(
        f"{base_url}/api/sync/upload",
        data=data,
        method="POST",
        headers=_build_headers(
            {
                "Content-Type": "application/octet-stream",
                "X-PVFS-Path": rel_path,
                "X-PVFS-Layer": layer_id,
            },
            token=token,
        ),
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read().decode("utf-8"))


def delete_file(base_url: str, layer_id: str, rel_path: str, token: str = "") -> dict:
    req = urllib.request.Request(
        f"{base_url}/api/sync/delete",
        data=b"",
        method="POST",
        headers=_build_headers(
            {
                "X-PVFS-Path": rel_path,
                "X-PVFS-Layer": layer_id,
            },
            token=token,
        ),
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read().decode("utf-8"))


def trigger_reload(base_url: str, token: str = "") -> dict:
    req = urllib.request.Request(
        f"{base_url}/api/reload",
        data=b"",
        method="POST",
        headers=_build_headers({}, token=token),
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read().decode("utf-8"))


def sync_once(
    root_dir: str,
    base_url: str,
    layer_id: str,
    prev: Dict[str, str],
    token: str = "",
) -> Dict[str, str]:
    curr = scan_folder(root_dir)
    changed = sorted(rel for rel, dig in curr.items() if prev.get(rel) != dig)
    deleted = sorted(set(prev.keys()) - set(curr.keys()))

    if not changed and not deleted:
        return curr

    result_snap = dict(prev)
    any_mutated = False
    t0 = time.monotonic()

    for rel in changed:
        full = os.path.join(root_dir, rel)
        try:
            res = upload_file(base_url, layer_id, rel, full, token=token)
            print(f"[SYNC] Uploaded {rel} ({res.get('bytes', 0)} B, xxh64={res.get('hash', '?')})")
            result_snap[rel] = curr[rel]
            any_mutated = True
        except (
            urllib.error.URLError,
            urllib.error.HTTPError,
            OSError,
            TimeoutError,
            ValueError,
            json.JSONDecodeError,
        ) as exc:
            print(f"[SYNC][WARN] Upload failed for {rel}: {exc}", file=sys.stderr)

    for rel in deleted:
        try:
            delete_file(base_url, layer_id, rel, token=token)
            print(f"[SYNC] Deleted {rel}")
            result_snap.pop(rel, None)
            any_mutated = True
        except (
            urllib.error.URLError,
            urllib.error.HTTPError,
            OSError,
            TimeoutError,
            json.JSONDecodeError,
        ) as exc:
            print(f"[SYNC][WARN] Delete failed for {rel}: {exc}", file=sys.stderr)

    if any_mutated:
        try:
            r = trigger_reload(base_url, token=token)
            dt_ms = (time.monotonic() - t0) * 1000.0
            print(f"[SYNC] Atomic A/B Hot-Reload complete! epoch={r.get('epoch')} ({dt_ms:.1f} ms)")
        except (
            urllib.error.URLError,
            urllib.error.HTTPError,
            OSError,
            TimeoutError,
            json.JSONDecodeError,
        ) as exc:
            print(f"[SYNC][WARN] Hot-Reload trigger failed: {exc}", file=sys.stderr)

    return result_snap


def main() -> int:
    parser = argparse.ArgumentParser(description="PhantomVFS Live LAN Mod Sync")
    parser.add_argument("--dir", required=True, help="Local mod folder containing app0/ or patch0/")
    parser.add_argument("--ps5", required=True, help="PS5 host:port (e.g. 192.168.1.50:8088)")
    parser.add_argument("--layer", default="01_live_sync", help="Target layer ID")
    parser.add_argument("--token", default="", help="Optional X-PVFS-Token auth header")
    parser.add_argument("--interval", type=float, default=0.5, help="Poll interval seconds")
    parser.add_argument("--once", action="store_true", help="Sync once and exit")
    args = parser.parse_args()

    base_url = f"http://{args.ps5}" if not args.ps5.startswith("http") else args.ps5
    prev: Dict[str, str] = {}

    if args.once:
        sync_once(args.dir, base_url, args.layer, prev, token=args.token)
        return 0

    print(f"[PhantomVFS] Watching '{args.dir}' -> {base_url} (layer={args.layer}) ...")
    backoff = args.interval
    try:
        while True:
            try:
                prev = sync_once(args.dir, base_url, args.layer, prev, token=args.token)
                backoff = args.interval
            except Exception as exc:  # pragma: no cover - defensive watch loop guard
                print(f"[SYNC][WARN] Watch tick error: {exc}", file=sys.stderr)
                backoff = min(backoff * 2.0, 10.0)
            time.sleep(backoff)
    except KeyboardInterrupt:
        print("\n[PhantomVFS] Live Sync stopped.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
