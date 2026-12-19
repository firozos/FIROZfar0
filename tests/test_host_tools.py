#!/usr/bin/env python3
"""
PhantomVFS Stage 2 Host Tools Comprehensive Unit Test Suite
Covers: BUG-040 (pvfs_delta_offline.py), BUG-041 (pvfs_sync.py), BUG-042 (pvfs_cli.py)
"""
import hashlib
import http.server
import json
import os
import struct
import sys
import tempfile
import threading
import unittest
import zlib

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(REPO_ROOT, "host"))

import pvfs_cli
import pvfs_delta_offline
import pvfs_sync


class _MockSyncHandler(http.server.BaseHTTPRequestHandler):
    events = []

    def log_message(self, format, *args):  # noqa: A002
        pass

    def do_POST(self):  # noqa: N802
        clen = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(clen) if clen > 0 else b""
        rel = self.headers.get("X-PVFS-Path", "")
        layer = self.headers.get("X-PVFS-Layer", "")
        self.__class__.events.append((self.path, layer, rel, len(body)))
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        if self.path == "/api/sync/upload":
            payload = json.dumps({"ok": True, "bytes": len(body), "hash": "deadbeef"}).encode()
        elif self.path == "/api/reload":
            payload = json.dumps({"ok": True, "epoch": 1}).encode()
        else:
            payload = json.dumps({"ok": True}).encode()
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


class TestPvfsCli(unittest.TestCase):
    def test_valid_packet_and_ansi_sanitization(self):
        raw_path = b"/app0/\x1b[31mRED\x07\x7f.pak"
        hdr = struct.pack(
            pvfs_cli.HDR_FMT, pvfs_cli.PVFS_UDP_MAGIC, 7, 1234, 42, 99, len(raw_path), 1, 1, 1, 0
        )
        ev = pvfs_cli.decode_packet(hdr + raw_path)
        self.assertEqual(ev["seq"], 7)
        self.assertEqual(ev["op"], "OPEN")
        self.assertEqual(ev["result"], "REDIRECTED")
        self.assertNotIn("\x1b", ev["path"])
        self.assertNotIn("\x07", ev["path"])
        self.assertIn("\\x1b[31mRED\\x07\\x7f.pak", ev["path"])

    def test_reject_forged_path_len(self):
        hdr = struct.pack(
            pvfs_cli.HDR_FMT, pvfs_cli.PVFS_UDP_MAGIC, 1, 100, 1, 10, 65535, 1, 1, 1, 0
        )
        with self.assertRaises(ValueError):
            pvfs_cli.decode_packet(hdr + b"/app0/test.pak")

    def test_reject_truncated_path(self):
        hdr = struct.pack(
            pvfs_cli.HDR_FMT, pvfs_cli.PVFS_UDP_MAGIC, 1, 100, 1, 10, 50, 1, 1, 1, 0
        )
        with self.assertRaises(ValueError):
            pvfs_cli.decode_packet(hdr + b"/app0/short")


class TestPvfsDeltaOffline(unittest.TestCase):
    def test_roundtrip_create_and_apply(self):
        with tempfile.TemporaryDirectory(prefix="pvfs_ut_delta_") as td:
            base_f = os.path.join(td, "base.bin")
            target_f = os.path.join(td, "target.bin")
            patch_f = os.path.join(td, "diff.pvfsdiff")
            out_f = os.path.join(td, "out.bin")

            base_data = b"A" * 65536 + b"B" * 65536
            target_data = b"A" * 65536 + b"C" * 65536
            with open(base_f, "wb") as f:
                f.write(base_data)
            with open(target_f, "wb") as f:
                f.write(target_data)

            pvfs_delta_offline.create_delta(base_f, target_f, patch_f, chunk_size=65536)
            pvfs_delta_offline.apply_delta(base_f, patch_f, out_f)
            with open(out_f, "rb") as f:
                self.assertEqual(f.read(), target_data)
            self.assertFalse(os.path.exists(out_f + ".tmp"))

    def test_truncated_ops_raises_valueerror_and_cleans_tmp(self):
        with tempfile.TemporaryDirectory(prefix="pvfs_ut_delta_") as td:
            base_f = os.path.join(td, "base.bin")
            patch_f = os.path.join(td, "bad.pvfsdiff")
            out_f = os.path.join(td, "out.bin")
            with open(base_f, "wb") as f:
                f.write(b"X" * 1024)
            sha = hashlib.sha256(b"X" * 1024).digest()
            hdr = struct.pack(
                pvfs_delta_offline.HDR_FMT,
                pvfs_delta_offline.MAGIC,
                pvfs_delta_offline.VERSION,
                64,
                1024,
                1024,
                sha,
                sha,
                5,
            )
            with open(patch_f, "wb") as f:
                f.write(hdr + zlib.compress(b""))

            with self.assertRaises(ValueError):
                pvfs_delta_offline.apply_delta(base_f, patch_f, out_f)
            self.assertFalse(os.path.exists(out_f + ".tmp"))

    def test_zlib_bomb_rejected_and_sha_checked_before_decompress(self):
        with tempfile.TemporaryDirectory(prefix="pvfs_ut_delta_") as td:
            base_f = os.path.join(td, "base.bin")
            wrong_f = os.path.join(td, "wrong.bin")
            bomb_f = os.path.join(td, "bomb.pvfsdiff")
            out_f = os.path.join(td, "out.bin")

            with open(base_f, "wb") as f:
                f.write(b"A" * 1024)
            with open(wrong_f, "wb") as f:
                f.write(b"B" * 16)
            base_sha = hashlib.sha256(b"A" * 1024).digest()
            bomb_ops = zlib.compress(b"\x00" * (10 * 1024 * 1024), level=9)
            hdr = struct.pack(
                pvfs_delta_offline.HDR_FMT,
                pvfs_delta_offline.MAGIC,
                pvfs_delta_offline.VERSION,
                64,
                1024,
                1024,
                base_sha,
                base_sha,
                1,
            )
            with open(bomb_f, "wb") as f:
                f.write(hdr + bomb_ops)

            # Wrong base fails fast BEFORE decompress
            with self.assertRaisesRegex(ValueError, "Base archive SHA-256 mismatch"):
                pvfs_delta_offline.apply_delta(wrong_f, bomb_f, out_f)

            # Matching base hits bounded zlib max_length cap!
            with self.assertRaisesRegex(ValueError, "safety decompression cap"):
                pvfs_delta_offline.apply_delta(base_f, bomb_f, out_f)
            self.assertFalse(os.path.exists(out_f + ".tmp"))

    def test_chunk_size_zero_rejected(self):
        with tempfile.TemporaryDirectory(prefix="pvfs_ut_delta_") as td:
            base_f = os.path.join(td, "base.bin")
            patch_f = os.path.join(td, "zero.pvfsdiff")
            out_f = os.path.join(td, "out.bin")
            with open(base_f, "wb") as f:
                f.write(b"A" * 16)
            sha = hashlib.sha256(b"A" * 16).digest()
            hdr = struct.pack(
                pvfs_delta_offline.HDR_FMT,
                pvfs_delta_offline.MAGIC,
                pvfs_delta_offline.VERSION,
                0,
                16,
                16,
                sha,
                sha,
                0,
            )
            with open(patch_f, "wb") as f:
                f.write(hdr + zlib.compress(b""))
            with self.assertRaises(ValueError):
                pvfs_delta_offline.apply_delta(base_f, patch_f, out_f)


class TestPvfsSync(unittest.TestCase):
    def test_scan_filters_non_managed_and_sync_handles_upload_and_delete(self):
        _MockSyncHandler.events = []
        server = http.server.HTTPServer(("127.0.0.1", 0), _MockSyncHandler)
        port = server.server_address[1]
        th = threading.Thread(target=server.serve_forever, daemon=True)
        th.start()

        try:
            with tempfile.TemporaryDirectory(prefix="pvfs_ut_sync_") as td:
                os.makedirs(os.path.join(td, "app0"), exist_ok=True)
                # Root file outside app0/patch0 must be ignored
                with open(os.path.join(td, "README.txt"), "wb") as f:
                    f.write(b"ignored")
                f1 = os.path.join(td, "app0", "sub.locres")
                with open(f1, "wb") as f:
                    f.write(b"persian_v1")

                base_url = f"http://127.0.0.1:{port}"
                snap1 = pvfs_sync.sync_once(td, base_url, "layer0", {})
                self.assertEqual(list(snap1.keys()), ["app0/sub.locres"])
                self.assertEqual(_MockSyncHandler.events[0][:3], ("/api/sync/upload", "layer0", "app0/sub.locres"))
                self.assertEqual(_MockSyncHandler.events[1][0], "/api/reload")

                # Delete file and verify /api/sync/delete + /api/reload called
                os.unlink(f1)
                _MockSyncHandler.events = []
                snap2 = pvfs_sync.sync_once(td, base_url, "layer0", snap1)
                self.assertEqual(snap2, {})
                self.assertEqual(_MockSyncHandler.events[0][:3], ("/api/sync/delete", "layer0", "app0/sub.locres"))
                self.assertEqual(_MockSyncHandler.events[1][0], "/api/reload")
        finally:
            server.shutdown()
            server.server_close()

    def test_network_error_does_not_crash_and_preserves_retry_state(self):
        with tempfile.TemporaryDirectory(prefix="pvfs_ut_sync_") as td:
            os.makedirs(os.path.join(td, "app0"), exist_ok=True)
            f1 = os.path.join(td, "app0", "a.txt")
            with open(f1, "wb") as f:
                f.write(b"hello")
            snap1 = pvfs_sync.scan_folder(td)

            # Unreachable server on upload: does NOT raise URLError, keeps empty snap to retry
            snap_err_up = pvfs_sync.sync_once(td, "http://127.0.0.1:1", "layer0", {})
            self.assertEqual(snap_err_up, {})

            # Unreachable server on delete: does NOT raise URLError, keeps deleted entry to retry!
            os.unlink(f1)
            snap_err_del = pvfs_sync.sync_once(td, "http://127.0.0.1:1", "layer0", snap1)
            self.assertIn("app0/a.txt", snap_err_del)


if __name__ == "__main__":
    unittest.main()
