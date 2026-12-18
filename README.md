# PhantomVFS v1.0 (Universal PS5 LayeredFS + Live LAN Sync)

A firmware-agnostic, non-destructive Virtual File System middleware for jailbroken PlayStation 5 consoles (FW 2.xx–13.60+ via `ps5-payload-sdk` & `ps5-payload-elfldr`).

## Complete Architecture (All 5 Phases Delivered & Verified)
- **Phase -1 (`spike_poc/`)**: 100-line PS5 hardware probes for `SCM_RIGHTS` (Plan A vs Plan B) and 16KB GOT `mprotect`.
- **Phase 0 (`core/` — `libphantom_core.a`)**: Pure ISO C11 OS-independent core:
  - `pvfs_hash`: Standalone `xxHash64` (case-sensitive & case-insensitive).
  - `pvfs_path`: Zero-malloc single-pass normalizer for `/app0` and `/patch0`.
  - `pvfs_manifest`: Fixed-size A/B Ping-Pong Arena with 100% `PROT_READ` Seqlock (`slot_seq[2]` on isolated 64-byte cache lines), 64-byte naturally aligned `pvfs_entry_t`, per-slot atomic `CASE_INSENSITIVE` flags, and layer-priority deduplication.
  - `pvfs_fdtable`: 256-slot reference-counted directory pool with strict `AT_FDCWD` guard and `STATE_READING_VIRTUAL_ONLY` for purely virtual folders (`~mods`).
  - `pvfs_dirmerge`: `getdents` merge state machine with internal Whiteout EOF loop and PS5 64-bit / PS4 `freebsd11` ABI dirent emitters.
  - `pvfs_ps4_abi`: Zero-malloc `param.sfo` (PS4 `CUSA*`) and `param.json` (PS5 `PPSA*`) Title ID parsers.
  - `pvfs_ring`: Lock-free MPSC telemetry ring buffer.
- **Phase 1 (`hook/` + `host/pvfs_cli.py`)**: Hybrid Universal GOT Walker (XOM-safe, bounded Value-Matching, 16KB `mprotect` + `KMEM_UNPROT`), Read-Only POSIX / `sceKernel*` / `libSceApr` (`APR_BYPASS`) live UDP telemetry.
- **Phase 2 (`daemon/src/manifest_builder.c`, `fd_broker.c`, `hook/src/ipc_client.c`)**: Full LayeredFS redirection via Bind-Connect-Unlink + 4-socket `SOCK_SEQPACKET` `SCM_RIGHTS` pool, `.pvfs_hide` Whiteout, `_P.pak` injection, `~mods` purely virtual directories, strict `EROFS` write guard, and rwlock-protected catalog.
- **Phase 3 (`cache_cas.c`, `watchdog.c`, `web_api.c`, `host/pvfs_sync.py`)**: Atomic `xxHash64` CAS NVMe cache with LRU eviction, Boot-Loop Watchdog + `L1+R1` emergency bypass, hardened HTTP/1.1 Mobile Dashboard (with live layer ON/OFF toggles), and sub-second Live LAN Sync (`pvfs_sync.py`).
- **Phase 4 (`daemon/src/main.c`, `platform_ps5_sdk.c`, `host/pvfs_delta_offline.py`)**: Universal `phantom-daemon` executable, PS4 Compat ABI support, and SHA-256 verified offline `.pvfsdiff` delta patcher for giant archives (`.rpf`, `.psarc`).

## Build & Run All Automated Tests (Linux / Termux / CI)
```bash
make clean && make all spike-check test-all
```
