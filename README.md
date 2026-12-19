# PhantomVFS v2.0 (Commercial Standalone PS5 LayeredFS + Live LAN Sync)

A firmware-agnostic, non-destructive Virtual File System middleware for jailbroken PlayStation 5 consoles (FW 2.xx–13.60+ via `ps5-payload-sdk` & `ps5-payload-elfldr`).

## Standalone `kstuff`-Only Operation (Zero `etaHEN` Required)
`phantom-daemon.elf` embeds `phantom-hook.fself` (a `kstuff`-compatible FSELF PRX) and includes a built-in standalone PRX injector (`daemon/src/prx_injector.c`):
- **Default mode (`standalone_kstuff`):** Works natively on consoles running **ONLY `kstuff` + `elfldr`** without `etaHEN`. When a game launches, the daemon stages `/mnt/sandbox/<TID>/tmp/.pvfs_hook.prx` (`0755`), loads it strictly once per game PID via dynamic `libkernel` resolution (zero hardcoded firmware offsets), and immediately unlinks the temporary file.
- **Optional `etaHEN` mode (`--deploy-etahen`):** If you prefer `etaHEN`'s game plugin loader instead of built-in injection, pass `--deploy-etahen`. `module_start()` is strictly idempotent so double-injection is always prevented.

## Mod Folder Layout (`/data/firoz/`)
```text
/data/firoz/
├── <TitleID>/                 # e.g. PPSA01234 or CUSA00419 (auto-created on launch)
│   ├── app0/                  # Drop-in base layer (priority 10)
│   ├── patch0/                # Drop-in patch layer
│   ├── layers/                # Optional multi-layer directories
│   │   ├── 20_persian_sub/app0/...
│   │   └── 30_hd_textures/app0/...
│   └── game_info.txt
└── .phantom/                  # Internal CAS cache, watchdog state, empty vdir
```
- Create a zero-byte `<filename>.pvfs_hide` file to whiteout (hide) any base game file.
- Place purely virtual directories (e.g. `app0/Content/Paks/~mods/`) to inject `_P.pak` files even when `~mods` does not exist in the base game.

## Web Dashboard & Hardware Boot Diagnostics
- **Mobile/LAN Dashboard:** `http://<PS5_IP>:8088/` (configurable via `--port <N>` and optional `--token <secret>`).
- **Diagnostics API:** `GET /api/status` reports live `"diagnostics"` (`injector_mode`, `last_injected_pid`, `last_inject_rc`, `ipc_connected`, `ipc_mode`, `abi`, `got_slots_patched`, `kmem_unprot_calls`, `watchdog_decision`).
- **Quick Hardware Self-Test:** Run `phantom-daemon.elf --selftest` (takes `< 1s`) to verify writable storage, `SHM_ANON` arena, atomic CAS cache, Watchdog state persistence, UDP wakeup bind, and Web API startup.
- **Emergency Safe Mode:** Hold `L1 + R1` during game launch to bypass all mods cleanly, or reset the Boot-Loop Watchdog from the Web Dashboard.

## Host Tools (`host/`)
- `host/pvfs_sync.py`: Zero-FTP Live LAN Sync watcher (`--dir <mod_dir> --ps5 <IP>:8088 --layer <name>`). Supports file uploads, deletions (`/api/sync/delete`), 16 MB upload guard, and automatic A/B Hot-Reload.
- `host/pvfs_cli.py`: Live UDP I/O Telemetry Inspector (port `9942`, highlights `APR_BYPASS`, sanitizes ANSI control sequences).
- `host/pvfs_delta_offline.py`: SHA-256 verified offline `.pvfsdiff` archive patcher (`create` / `apply`) with bounded zlib decompression.

## Build & Verification
```bash
# Linux / CI (ASan + UBSan + Real TSan + Python unittest + --selftest)
make clean && make all spike-check test-all

# PS5 Cross-Compile (requires ps5-payload-sdk)
make ps5-all
```
