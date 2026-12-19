#if defined(__linux__)
#define _GNU_SOURCE
#elif !defined(__PROSPERO__) && !defined(__PS5__) && !defined(__FreeBSD__)
#define _POSIX_C_SOURCE 200809L
#endif
#include "pvfs_daemon.h"
#include "pvfs_hash.h"
#include "pvfs_ps4_abi.h"

#ifdef PVFS_HAS_EMBEDDED_PRX
#include "embedded_prx.h"
#endif

#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t g_stop = 0;

static void on_signal(int sig) {
    (void)sig;
    g_stop = 1;
}

static bool is_game_title_id(const char *name) {
    if (!name || strlen(name) < 9U) return false;
    return (strncmp(name, "PPSA", 4) == 0 || strncmp(name, "CUSA", 4) == 0);
}

static const char *decision_to_str(pvfs_boot_decision_t dec) {
    if (dec == PVFS_BOOT_BYPASS_EMERGENCY) return "BYPASS_EMERGENCY";
    if (dec == PVFS_BOOT_BYPASS_WATCHDOG)  return "BYPASS_WATCHDOG";
    return "NORMAL";
}

/*
 * Optional etaHEN game_plugins deployment — ONLY invoked when user explicitly
 * passes --deploy-etahen. Default commercial mode is standalone kstuff-only
 * injection via pvfs_injector_t (zero etaHEN dependency, zero double-inject!).
 */
static void deploy_embedded_prx_for_title(const char *title_id) {
#ifdef PVFS_HAS_EMBEDDED_PRX
    (void)mkdir("/data/etaHEN", 0755);
    (void)mkdir("/data/etaHEN/game_plugins", 0755);

    char dir_path[PVFS_MAX_PATH], prx_path[PVFS_MAX_PATH], tmp_path[PVFS_MAX_PATH];
    snprintf(dir_path, sizeof(dir_path), "/data/etaHEN/game_plugins/%.32s", title_id);
    snprintf(prx_path, sizeof(prx_path), "/data/etaHEN/game_plugins/%.32s/phantom-hook.prx", title_id);
    snprintf(tmp_path, sizeof(tmp_path), "/data/etaHEN/game_plugins/%.32s/.phantom-hook.prx.tmp", title_id);
    (void)mkdir(dir_path, 0755);

    uint64_t expected_hash = pvfs_xxh64(phantom_hook_prx, (size_t)phantom_hook_prx_len, PVFS_HASH_SEED);
    struct stat st;
    if (stat(prx_path, &st) == 0 && (uint64_t)st.st_size == (uint64_t)phantom_hook_prx_len) {
        int rfd = open(prx_path, O_RDONLY | O_CLOEXEC);
        if (rfd >= 0) {
            uint8_t *existing = (uint8_t *)malloc((size_t)phantom_hook_prx_len);
            if (existing) {
                size_t got = 0U;
                while (got < (size_t)phantom_hook_prx_len) {
                    ssize_t r = read(rfd, existing + got, (size_t)phantom_hook_prx_len - got);
                    if (r <= 0) break;
                    got += (size_t)r;
                }
                close(rfd);
                if (got == (size_t)phantom_hook_prx_len &&
                    pvfs_xxh64(existing, got, PVFS_HASH_SEED) == expected_hash) {
                    free(existing);
                    return;
                }
                free(existing);
            } else {
                close(rfd);
            }
        }
    }

    int fd = open(tmp_path, O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0755);
    if (fd >= 0) {
        size_t rem = (size_t)phantom_hook_prx_len;
        const unsigned char *p = phantom_hook_prx;
        bool ok = true;
        while (rem > 0U) {
            ssize_t w = write(fd, p, rem);
            if (w < 0) {
                if (errno == EINTR) continue;
                ok = false;
                break;
            }
            p += (size_t)w;
            rem -= (size_t)w;
        }
        if (ok && fsync(fd) != 0) ok = false;
        close(fd);
        if (ok) {
            if (rename(tmp_path, prx_path) != 0) {
                unlink(tmp_path);
            }
        } else {
            unlink(tmp_path);
        }
    }
#else
    (void)title_id;
#endif
}

static void extract_json_title_name(const char *meta_dir, char *out_name, size_t cap) {
    out_name[0] = '\0';
    char pjson[PVFS_MAX_PATH];
    snprintf(pjson, sizeof(pjson), "%.900s/param.json", meta_dir);
    int fd = open(pjson, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return;

    char buf[8192];
    ssize_t n = read(fd, buf, sizeof(buf) - 1U);
    close(fd);
    if (n <= 0) return;
    buf[n] = '\0';

    const char *needle = "\"titleName\"";
    const char *p = strstr(buf, needle);
    if (!p) return;
    p += strlen(needle);
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    if (*p != ':') return;
    p++;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    if (*p != '"') return;
    p++;
    size_t i = 0;
    while (p[i] && p[i] != '"' && i + 1U < cap) {
        out_name[i] = p[i];
        i++;
    }
    out_name[i] = '\0';
}

static void prepare_game_folder(
    const char *firoz_root,
    const char *title_id,
    const char *meta_dir,
    bool deploy_etahen
) {
    char game_dir[PVFS_MAX_PATH], app0_dir[PVFS_MAX_PATH], patch0_dir[PVFS_MAX_PATH], info_file[PVFS_MAX_PATH];
    snprintf(game_dir,   sizeof(game_dir),   "%.850s/%.32s",               firoz_root, title_id);
    snprintf(app0_dir,   sizeof(app0_dir),   "%.850s/%.32s/app0",          firoz_root, title_id);
    snprintf(patch0_dir, sizeof(patch0_dir), "%.850s/%.32s/patch0",        firoz_root, title_id);
    snprintf(info_file,  sizeof(info_file),  "%.850s/%.32s/game_info.txt", firoz_root, title_id);

    (void)mkdir(game_dir, 0755);
    (void)mkdir(app0_dir, 0755);
    (void)mkdir(patch0_dir, 0755);

    struct stat st;
    if (stat(info_file, &st) != 0) {
        char gname[256] = {0};
        if (meta_dir) {
            extract_json_title_name(meta_dir, gname, sizeof(gname));
        }
        int fd = open(info_file, O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0644);
        if (fd >= 0) {
            char txt[512];
            int n = snprintf(txt, sizeof(txt),
                             "Title ID: %s\nGame: %s\nDrop modded files into app0/ or patch0/\n",
                             title_id, (gname[0] != '\0') ? gname : "Installed Title");
            if (n > 0) {
                size_t wlen = ((size_t)n < sizeof(txt)) ? (size_t)n : (sizeof(txt) - 1U);
                ssize_t wr = write(fd, txt, wlen);
                (void)wr;
            }
            close(fd);
        }
    }

    if (deploy_etahen) {
        deploy_embedded_prx_for_title(title_id);
    }
}

static void scan_installed_games_dir(const char *firoz_root, const char *sys_dir, bool deploy_etahen) {
    DIR *dp = opendir(sys_dir);
    if (!dp) return;

    struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
        if (!is_game_title_id(de->d_name)) continue;
        char meta_path[PVFS_MAX_PATH];
        snprintf(meta_path, sizeof(meta_path), "%.850s/%.64s", sys_dir, de->d_name);
        prepare_game_folder(firoz_root, de->d_name, meta_path, deploy_etahen);
    }
    closedir(dp);
}

static void autodiscover_installed_games(const char *firoz_root, bool deploy_etahen) {
    scan_installed_games_dir(firoz_root, "/user/appmeta", deploy_etahen);
    scan_installed_games_dir(firoz_root, "/user/app", deploy_etahen);
    scan_installed_games_dir(firoz_root, "/mnt/ext0/user/app", deploy_etahen);
    scan_installed_games_dir(firoz_root, "/mnt/ext1/user/app", deploy_etahen);
}

static int cmp_layer_prio(const void *a, const void *b) {
    const pvfs_layer_cfg_t *la = (const pvfs_layer_cfg_t *)a;
    const pvfs_layer_cfg_t *lb = (const pvfs_layer_cfg_t *)b;
    if (la->priority < lb->priority) return -1;
    if (la->priority > lb->priority) return 1;
    return strcmp(la->id, lb->id);
}

static uint32_t discover_layers_for_title(
    const char *firoz_root,
    const char *title_id,
    pvfs_layer_cfg_t *out_layers,
    uint32_t max_layers
) {
    uint32_t count = 0U;
    if (max_layers == 0U) return 0U;

    memset(&out_layers[count], 0, sizeof(out_layers[count]));
    snprintf(out_layers[count].id, sizeof(out_layers[count].id), "firoz_mods");
    snprintf(out_layers[count].root_dir, sizeof(out_layers[count].root_dir),
             "%.850s/%.32s", firoz_root, title_id);
    out_layers[count].priority = 10U;
    out_layers[count].enabled  = true;
    count++;

    char layers_dir[PVFS_MAX_PATH];
    snprintf(layers_dir, sizeof(layers_dir), "%.850s/%.32s/layers", firoz_root, title_id);
    DIR *dp = opendir(layers_dir);
    if (dp) {
        struct dirent *de;
        uint8_t next_prio = 20U;
        while ((de = readdir(dp)) != NULL && count < max_layers) {
            if (de->d_name[0] == '.') continue;
            char sub[PVFS_MAX_PATH];
            int sn = snprintf(sub, sizeof(sub), "%.900s/%.100s", layers_dir, de->d_name);
            if (sn <= 0 || (size_t)sn >= sizeof(sub)) continue;
            struct stat st;
            if (stat(sub, &st) != 0 || !S_ISDIR(st.st_mode)) continue;

            pvfs_layer_cfg_t *lc = &out_layers[count];
            memset(lc, 0, sizeof(*lc));
            snprintf(lc->id, sizeof(lc->id), "%.127s", de->d_name);
            snprintf(lc->root_dir, sizeof(lc->root_dir), "%s", sub);

            char *endp = NULL;
            unsigned long pval = strtoul(de->d_name, &endp, 10);
            if (endp && endp != de->d_name && pval <= 255UL) {
                lc->priority = (uint8_t)pval;
            } else {
                lc->priority = next_prio;
                if (next_prio < 250U) next_prio += 5U;
            }
            lc->enabled = true;
            count++;
        }
        closedir(dp);
    }

    if (count > 1U) {
        qsort(out_layers, count, sizeof(pvfs_layer_cfg_t), cmp_layer_prio);
    }
    return count;
}

static bool detect_running_sandbox(
    char *out_title_id,
    size_t tid_cap,
    char *out_sock_path,
    size_t sock_cap,
    char *out_sandbox_dir,
    size_t sbox_cap
) {
    DIR *dp = opendir("/mnt/sandbox");
    if (!dp) return false;

    bool found = false;
    struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
        if (!is_game_title_id(de->d_name)) continue;
        char tmp_dir[PVFS_MAX_PATH];
        snprintf(tmp_dir, sizeof(tmp_dir), "/mnt/sandbox/%.64s/tmp", de->d_name);
        struct stat st;
        if (stat(tmp_dir, &st) == 0 && S_ISDIR(st.st_mode)) {
            size_t copy_n = 9U;
            if (copy_n >= tid_cap) copy_n = tid_cap - 1U;
            memcpy(out_title_id, de->d_name, copy_n);
            out_title_id[copy_n] = '\0';
            snprintf(out_sock_path, sock_cap, "/mnt/sandbox/%.64s/tmp/.pvfs_ipc", de->d_name);
            if (out_sandbox_dir && sbox_cap > 0U) {
                snprintf(out_sandbox_dir, sbox_cap, "/mnt/sandbox/%.64s", de->d_name);
            }
            found = true;
            break;
        }
    }
    closedir(dp);
    return found;
}

static int create_shm_arena(const char *internal_dir, size_t arena_size, void **out_map) {
    int fd = -1;
#if defined(__linux__)
    (void)internal_dir;
    fd = memfd_create("pvfs_arena", MFD_CLOEXEC);
#elif defined(__FreeBSD__) || defined(__PROSPERO__) || defined(__PS5__)
#ifdef SHM_ANON
    fd = shm_open(SHM_ANON, O_RDWR, 0600);
#endif
    if (fd < 0 && internal_dir && internal_dir[0] != '\0') {
        char fallback[PVFS_MAX_PATH];
        snprintf(fallback, sizeof(fallback), "%.900s/.arena_shm", internal_dir);
        fd = open(fallback, O_CREAT | O_RDWR | O_TRUNC | O_CLOEXEC, 0600);
        if (fd >= 0) unlink(fallback);
    }
#else
    if (internal_dir && internal_dir[0] != '\0') {
        char fallback[PVFS_MAX_PATH];
        snprintf(fallback, sizeof(fallback), "%.900s/.arena_shm", internal_dir);
        fd = open(fallback, O_CREAT | O_RDWR | O_TRUNC | O_CLOEXEC, 0600);
        if (fd >= 0) unlink(fallback);
    }
#endif
    if (fd < 0) return -1;
    if (ftruncate(fd, (off_t)arena_size) != 0) {
        close(fd);
        return -1;
    }
    void *m = mmap(NULL, arena_size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (m == MAP_FAILED) {
        close(fd);
        return -1;
    }
    *out_map = m;
    return fd;
}

static int open_wakeup_udp_socket(uint16_t port) {
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) return -1;
    int opt = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    int fl = fcntl(s, F_GETFL, 0);
    if (fl >= 0) (void)fcntl(s, F_SETFL, fl | O_NONBLOCK);

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(port);
    if (bind(s, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(s);
        return -1;
    }
    return s;
}

static void drain_wakeup_udp(int udp_fd) {
    if (udp_fd < 0) return;
    pvfs_wakeup_pkt_t pkt;
    while (recv(udp_fd, &pkt, sizeof(pkt), MSG_DONTWAIT) > 0) {
        /* Drain pending wakeup datagrams */
    }
}

/*
 * Stage 2 Hardware Boot Self-Test (--selftest):
 * Verifies internal folders, SHM_ANON/SHM arena, CAS atomic write, Watchdog state,
 * UDP wakeup bind, and Web API startup in <1s with a clear pass/fail hardware report.
 */
static int run_hardware_selftest(const char *firoz_root, bool deploy_etahen) {
    int fails = 0;
    printf("=== PhantomVFS Hardware Boot Self-Test ===\n");
    printf("  Root: %s | Mode: %s\n",
           firoz_root, deploy_etahen ? "etahen_plugin" : "standalone_kstuff");

    /* 1. Internal folders */
    char internal_dir[PVFS_MAX_PATH], staging_dir[PVFS_MAX_PATH], state_dir[PVFS_MAX_PATH], empty_dir[PVFS_MAX_PATH];
    snprintf(internal_dir, sizeof(internal_dir), "%.900s/.phantom",         firoz_root);
    snprintf(staging_dir,  sizeof(staging_dir),  "%.900s/.phantom/staging", firoz_root);
    snprintf(state_dir,    sizeof(state_dir),    "%.900s/.phantom/state",   firoz_root);
    snprintf(empty_dir,    sizeof(empty_dir),    "%.900s/.phantom/empty",   firoz_root);

    (void)mkdir(firoz_root, 0755);
    (void)mkdir(internal_dir, 0755);
    (void)mkdir(empty_dir, 0755);
    struct stat st;
    if (stat(internal_dir, &st) == 0 && S_ISDIR(st.st_mode)) {
        printf("  [PASS] Internal directories writable (%s)\n", internal_dir);
    } else {
        printf("  [FAIL] Internal directories not writable (%s)\n", internal_dir);
        fails++;
    }

    /* 2. SHM_ANON / SHM Arena */
    size_t arena_size = 1024U * 1024U;
    void *arena_mem = NULL;
    int shm_fd = create_shm_arena(internal_dir, arena_size, &arena_mem);
    if (shm_fd >= 0 && arena_mem && pvfs_arena_init(arena_mem, arena_size, 0U) == PVFS_OK) {
        printf("  [PASS] SHM Arena created & initialized (%zu KB)\n", arena_size / 1024U);
    } else {
        printf("  [FAIL] SHM Arena creation failed\n");
        fails++;
    }

    /* 3. CAS Cache atomic write */
    pvfs_cache_t cache;
    if (pvfs_cache_init(&cache, staging_dir, 64ULL * 1024ULL * 1024ULL) == 0) {
        const char probe[] = "PVFS_SELFTEST_CAS_OK";
        uint64_t h = 0ULL;
        char bpath[PVFS_MAX_PATH] = {0};
        if (pvfs_cache_put_atomic(&cache, probe, sizeof(probe) - 1U, &h, bpath, sizeof(bpath)) == 0 &&
            pvfs_cache_has_blob(&cache, h, NULL, 0U)) {
            printf("  [PASS] CAS Cache atomic write (xxh64=%016llx)\n", (unsigned long long)h);
            (void)unlink(bpath);
        } else {
            printf("  [FAIL] CAS Cache atomic write failed\n");
            fails++;
        }
    } else {
        printf("  [FAIL] CAS Cache init failed\n");
        fails++;
    }

    /* 4. Watchdog state persistence */
    pvfs_watchdog_t wd;
    if (pvfs_watchdog_init(&wd, state_dir) == 0 &&
        pvfs_watchdog_reset(&wd, "SELFTEST0") == 0 &&
        pvfs_watchdog_on_boot(&wd, "SELFTEST0", false, (int64_t)time(NULL)) == PVFS_BOOT_NORMAL &&
        pvfs_watchdog_on_heartbeat(&wd, "SELFTEST0") == 0) {
        printf("  [PASS] Watchdog state persistence & heartbeat clear\n");
        (void)pvfs_watchdog_reset(&wd, "SELFTEST0");
    } else {
        printf("  [FAIL] Watchdog state persistence failed\n");
        fails++;
    }

    /* 5. UDP Wakeup bind */
    int ufd = open_wakeup_udp_socket(0U);
    if (ufd >= 0) {
        printf("  [PASS] UDP wakeup socket bind\n");
        close(ufd);
    } else {
        printf("  [FAIL] UDP wakeup socket bind failed\n");
        fails++;
    }

    /* 6. Web API startup */
    pvfs_manifest_catalog_t cat;
    pvfs_catalog_init(&cat);
    pvfs_web_server_t web;
    memset(&web, 0, sizeof(web));
    web.listen_fd = -1;
    web.arena = (pvfs_arena_header_t *)arena_mem;
    web.catalog = &cat;
    web.cache = &cache;
    web.watchdog = &wd;
    snprintf(web.mods_root, sizeof(web.mods_root), "%s", firoz_root);
    pvfs_diag_state_t diag;
    memset(&diag, 0, sizeof(diag));
    snprintf(diag.injector_mode, sizeof(diag.injector_mode), "%s",
             deploy_etahen ? "etahen_plugin" : "standalone_kstuff");
    snprintf(diag.ipc_mode, sizeof(diag.ipc_mode), "PLAN_A_SCM");
    snprintf(diag.abi, sizeof(diag.abi), "PS5_NATIVE");
    snprintf(diag.watchdog_decision, sizeof(diag.watchdog_decision), "NORMAL");
    diag.last_injected_pid = -1;
    web.diag = diag;

    if (pvfs_web_start(&web, 0U) == 0 && web.bound_port > 0U) {
        printf("  [PASS] Web API started (ephemeral port %u)\n", (unsigned)web.bound_port);
        pvfs_web_stop(&web);
    } else {
        printf("  [FAIL] Web API startup failed\n");
        fails++;
    }

    pvfs_catalog_free(&cat);
    pvfs_cache_destroy(&cache);
    if (arena_mem) munmap(arena_mem, arena_size);
    if (shm_fd >= 0) close(shm_fd);

    printf("=== Self-Test Result: %s (failures=%d) ===\n",
           (fails == 0) ? "ALL CHECKS PASSED" : "FAILED", fails);
    fflush(stdout);
    return (fails == 0) ? 0 : 1;
}

int main(int argc, char **argv) {
    const char *firoz_root = "/data/firoz";
    const char *auth_token = "";
    uint64_t    cache_mb   = 8192ULL;
    uint16_t    web_port   = 8088U;
    bool        web_port_explicit = false;
    bool        deploy_etahen = false;
    bool        run_selftest  = false;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--root") == 0 && i + 1 < argc) {
            firoz_root = argv[++i];
        } else if (strcmp(argv[i], "--max-cache-mb") == 0 && i + 1 < argc) {
            cache_mb = strtoull(argv[++i], NULL, 10);
        } else if ((strcmp(argv[i], "--port") == 0 || strcmp(argv[i], "--web-port") == 0) && i + 1 < argc) {
            web_port = (uint16_t)strtoul(argv[++i], NULL, 10);
            web_port_explicit = true;
        } else if (strcmp(argv[i], "--token") == 0 && i + 1 < argc) {
            auth_token = argv[++i];
        } else if (strcmp(argv[i], "--deploy-etahen") == 0) {
            deploy_etahen = true;
        } else if (strcmp(argv[i], "--selftest") == 0) {
            run_selftest = true;
        } else if (strcmp(argv[i], "--version") == 0) {
            printf("PhantomVFS daemon v2.0.0 (Standalone kstuff-Only + /data/firoz)\n");
            return 0;
        }
    }

    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
    signal(SIGPIPE, SIG_IGN);

    if (run_selftest) {
        return run_hardware_selftest(firoz_root, deploy_etahen);
    }

    (void)mkdir(firoz_root, 0755);

    char internal_dir[PVFS_MAX_PATH], staging_dir[PVFS_MAX_PATH], state_dir[PVFS_MAX_PATH], empty_dir[PVFS_MAX_PATH];
    snprintf(internal_dir, sizeof(internal_dir), "%.900s/.phantom",         firoz_root);
    snprintf(staging_dir,  sizeof(staging_dir),  "%.900s/.phantom/staging", firoz_root);
    snprintf(state_dir,    sizeof(state_dir),    "%.900s/.phantom/state",   firoz_root);
    snprintf(empty_dir,    sizeof(empty_dir),    "%.900s/.phantom/empty",   firoz_root);

    (void)mkdir(internal_dir, 0755);
    (void)mkdir(empty_dir, 0755);

    pvfs_cache_t cache;
    (void)pvfs_cache_init(&cache, staging_dir, cache_mb * 1024ULL * 1024ULL);

    pvfs_watchdog_t wd;
    (void)pvfs_watchdog_init(&wd, state_dir);

    pvfs_injector_t injector;
    pvfs_injector_init(&injector, deploy_etahen, NULL);

    autodiscover_installed_games(firoz_root, deploy_etahen);

    size_t arena_size = 16U * 1024U * 1024U;
    void *arena_mem = NULL;
    int shm_fd = create_shm_arena(internal_dir, arena_size, &arena_mem);
    if (shm_fd < 0) {
        pvfs_cache_destroy(&cache);
        return 1;
    }
    (void)pvfs_arena_init(arena_mem, arena_size, 0U);

    pvfs_manifest_catalog_t cat;
    pvfs_catalog_init(&cat);

    pvfs_layer_cfg_t active_layers[PVFS_MAX_LAYERS];
    memset(active_layers, 0, sizeof(active_layers));

    pvfs_diag_state_t diag;
    memset(&diag, 0, sizeof(diag));
    snprintf(diag.injector_mode, sizeof(diag.injector_mode), "%s",
             deploy_etahen ? "etahen_plugin" : "standalone_kstuff");
    snprintf(diag.ipc_mode, sizeof(diag.ipc_mode), "PLAN_A_SCM");
    snprintf(diag.abi, sizeof(diag.abi), "PS5_NATIVE");
    snprintf(diag.watchdog_decision, sizeof(diag.watchdog_decision), "NORMAL");
    diag.last_injected_pid = -1;

    pvfs_web_server_t web;
    memset(&web, 0, sizeof(web));
    web.listen_fd = -1;
    snprintf(web.mods_root, sizeof(web.mods_root), "%s", firoz_root);
    if (auth_token && auth_token[0] != '\0') {
        snprintf(web.auth_token, sizeof(web.auth_token), "%s", auth_token);
    }
    web.arena    = (pvfs_arena_header_t *)arena_mem;
    web.catalog  = &cat;
    web.cache    = &cache;
    web.watchdog = &wd;
    web.diag     = diag;

    bool web_started = false;
    if (pvfs_web_start(&web, web_port) == 0) {
        web_started = true;
        printf("[FIROZ-VFS] Web Dashboard listening on port %u\n", (unsigned)web.bound_port);
        fflush(stdout);
    } else if (web_port_explicit) {
        fprintf(stderr, "[FIROZ-VFS] Warning: failed to bind web port %u\n", (unsigned)web_port);
    }

    int wakeup_fd = open_wakeup_udp_socket(PVFS_WAKEUP_PORT);
    printf("[FIROZ-VFS] Ready (%s mode)! Mod root: %s\n", diag.injector_mode, firoz_root);
    fflush(stdout);

    char handled_sandbox[PVFS_MAX_PATH] = {0};

    while (!g_stop) {
        char active_tid[32] = {0};
        char sock_path[PVFS_MAX_PATH] = {0};
        char sandbox_dir[PVFS_MAX_PATH] = {0};

        if (!detect_running_sandbox(active_tid, sizeof(active_tid),
                                    sock_path, sizeof(sock_path),
                                    sandbox_dir, sizeof(sandbox_dir))) {
            handled_sandbox[0] = '\0';
            if (wakeup_fd >= 0) {
                struct pollfd wpfd = { .fd = wakeup_fd, .events = POLLIN, .revents = 0 };
                if (poll(&wpfd, 1, 50) > 0) {
                    drain_wakeup_udp(wakeup_fd);
                }
            } else {
                struct timespec poll_sleep = { .tv_sec = 0, .tv_nsec = 50000000L };
                nanosleep(&poll_sleep, NULL);
            }
            continue;
        }

        if (handled_sandbox[0] != '\0' && strcmp(handled_sandbox, sandbox_dir) == 0) {
            struct timespec poll_sleep = { .tv_sec = 0, .tv_nsec = 100000000L };
            nanosleep(&poll_sleep, NULL);
            continue;
        }
        snprintf(handled_sandbox, sizeof(handled_sandbox), "%s", sandbox_dir);

        pvfs_boot_decision_t dec = pvfs_watchdog_on_boot(
            &wd, active_tid, pvfs_platform_is_l1_r1_held(), (int64_t)time(NULL));
        snprintf(diag.watchdog_decision, sizeof(diag.watchdog_decision), "%s", decision_to_str(dec));
        snprintf(diag.abi, sizeof(diag.abi), "%s",
                 (strncmp(active_tid, "CUSA", 4) == 0) ? "PS4_COMPAT" : "PS5_NATIVE");
        pvfs_web_update_diag(&web, &diag);

        if (dec != PVFS_BOOT_NORMAL) {
            printf("[FIROZ-VFS] Safe Mode / Bypass (%s) active for %s\n",
                   diag.watchdog_decision, active_tid);
            continue;
        }

        /* Bind IPC socket IMMEDIATELY before disk scan (even for 0-mod games so Live LAN Sync works) */
        pvfs_broker_t broker;
        int brc = pvfs_broker_init(&broker, sock_path, shm_fd, empty_dir, &cat, PVFS_IPC_POOL_DEFAULT);
        if (brc != 0) {
            continue;
        }
        broker.watchdog = &wd;
        snprintf(broker.title_id, sizeof(broker.title_id), "%.31s", active_tid);
        snprintf(broker.sandbox_dir, sizeof(broker.sandbox_dir), "%s", sandbox_dir);

        prepare_game_folder(firoz_root, active_tid, NULL, deploy_etahen);

        uint32_t layer_count = discover_layers_for_title(
            firoz_root, active_tid, active_layers, PVFS_MAX_LAYERS);
        char game_mods_root[PVFS_MAX_PATH];
        snprintf(game_mods_root, sizeof(game_mods_root), "%.850s/%.32s", firoz_root, active_tid);
        pvfs_web_set_session(&web, active_tid, game_mods_root, active_layers, layer_count);

        (void)pvfs_manifest_build_and_publish(
            (pvfs_arena_header_t *)arena_mem, &cat, active_layers, layer_count, 0U);

        /* Standalone kstuff-only PRX injection (no etaHEN required!) */
#ifdef PVFS_HAS_EMBEDDED_PRX
        if (!deploy_etahen) {
            int injected_pid = -1;
            int irc = pvfs_injector_inject_sandbox(
                &injector, active_tid, sandbox_dir,
                phantom_hook_prx, (size_t)phantom_hook_prx_len, &injected_pid);
            diag.last_injected_pid = injector.last_injected_pid;
            diag.last_inject_rc    = irc;
            pvfs_web_update_diag(&web, &diag);
            if (irc != 0) {
                printf("[FIROZ-VFS] Standalone PRX inject for %s (pid=%d) returned rc=%d\n",
                       active_tid, injected_pid, irc);
            }
        }
#else
        (void)injector;
#endif

        printf("[FIROZ-VFS] Serving %u modded entries (%u layers) for %s\n",
               cat.entry_count, layer_count, active_tid);
        (void)pvfs_broker_serve_one_session(&broker);

        diag.ipc_connected     = (atomic_load_explicit(&broker.ipc_connected, memory_order_acquire) != 0U);
        diag.kmem_unprot_calls = atomic_load_explicit(&broker.kmem_unprot_calls, memory_order_relaxed);
        pvfs_web_update_diag(&web, &diag);
        pvfs_broker_close(&broker);
    }

    if (wakeup_fd >= 0) close(wakeup_fd);
    if (web_started) pvfs_web_stop(&web);
    pvfs_catalog_free(&cat);
    pvfs_cache_destroy(&cache);
    munmap(arena_mem, arena_size);
    close(shm_fd);
    return 0;
}
