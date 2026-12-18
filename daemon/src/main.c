#define _GNU_SOURCE
#include "pvfs_daemon.h"
#include "pvfs_ps4_abi.h"

#ifdef PVFS_HAS_EMBEDDED_PRX
#include "embedded_prx.h"
#endif

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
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

static void deploy_embedded_prx_for_title(const char *title_id) {
#ifdef PVFS_HAS_EMBEDDED_PRX
    (void)mkdir("/data/etaHEN", 0755);
    (void)mkdir("/data/etaHEN/game_plugins", 0755);

    char dir_path[PVFS_MAX_PATH], prx_path[PVFS_MAX_PATH];
    snprintf(dir_path, sizeof(dir_path), "/data/etaHEN/game_plugins/%.32s", title_id);
    snprintf(prx_path, sizeof(prx_path), "/data/etaHEN/game_plugins/%.32s/phantom-hook.prx", title_id);
    (void)mkdir(dir_path, 0755);

    struct stat st;
    if (stat(prx_path, &st) == 0 && (unsigned int)st.st_size == phantom_hook_prx_len) {
        return;
    }

    int fd = open(prx_path, O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0755);
    if (fd >= 0) {
        size_t rem = (size_t)phantom_hook_prx_len;
        const unsigned char *p = phantom_hook_prx;
        while (rem > 0U) {
            ssize_t w = write(fd, p, rem);
            if (w <= 0) break;
            p += (size_t)w;
            rem -= (size_t)w;
        }
        close(fd);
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
    while (*p == ' ' || *p == '\t' || *p == ':') p++;
    if (*p != '"') return;
    p++;
    size_t i = 0;
    while (p[i] && p[i] != '"' && i + 1U < cap) {
        out_name[i] = p[i];
        i++;
    }
    out_name[i] = '\0';
}

static void prepare_game_folder(const char *firoz_root, const char *title_id, const char *meta_dir) {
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
            if (n > 0) { ssize_t wr = write(fd, txt, (size_t)n); (void)wr; }
            close(fd);
        }
    }

    deploy_embedded_prx_for_title(title_id);
}

static void scan_installed_games_dir(const char *firoz_root, const char *sys_dir) {
    DIR *dp = opendir(sys_dir);
    if (!dp) return;

    struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
        if (!is_game_title_id(de->d_name)) continue;
        char meta_path[PVFS_MAX_PATH];
        snprintf(meta_path, sizeof(meta_path), "%.850s/%.64s", sys_dir, de->d_name);
        prepare_game_folder(firoz_root, de->d_name, meta_path);
    }
    closedir(dp);
}

static void autodiscover_installed_games(const char *firoz_root) {
    scan_installed_games_dir(firoz_root, "/user/appmeta");
    scan_installed_games_dir(firoz_root, "/user/app");
    scan_installed_games_dir(firoz_root, "/mnt/ext0/user/app");
    scan_installed_games_dir(firoz_root, "/mnt/ext1/user/app");
}

static bool detect_running_sandbox(char *out_title_id, size_t tid_cap, char *out_sock_path, size_t sock_cap) {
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
            found = true;
            break;
        }
    }
    closedir(dp);
    return found;
}

static int create_shm_arena(size_t arena_size, void **out_map) {
#if defined(__linux__)
    int fd = memfd_create("pvfs_arena", 0);
#else
    int fd = open("/tmp/.pvfs_arena_shm", O_CREAT | O_RDWR | O_TRUNC | O_CLOEXEC, 0600);
    if (fd >= 0) unlink("/tmp/.pvfs_arena_shm");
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

int main(int argc, char **argv) {
    const char *firoz_root = "/data/firoz";
    uint64_t    cache_mb   = 8192ULL;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--root") == 0 && i + 1 < argc) {
            firoz_root = argv[++i];
        } else if (strcmp(argv[i], "--max-cache-mb") == 0 && i + 1 < argc) {
            cache_mb = strtoull(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--version") == 0) {
            printf("PhantomVFS daemon v1.0.0 (All-in-One /data/firoz)\n");
            return 0;
        }
    }

    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
    signal(SIGPIPE, SIG_IGN);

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

    autodiscover_installed_games(firoz_root);
    printf("[FIROZ-VFS] Ready! Folders & plugins prepared in %s\n", firoz_root);

    size_t arena_size = 16U * 1024U * 1024U;
    void *arena_mem = NULL;
    int shm_fd = create_shm_arena(arena_size, &arena_mem);
    if (shm_fd < 0) return 1;
    (void)pvfs_arena_init(arena_mem, arena_size, 0U);

    pvfs_manifest_catalog_t cat;
    pvfs_catalog_init(&cat);

    struct timespec poll_sleep = { .tv_sec = 0, .tv_nsec = 50000000L }; /* 50ms */
    while (!g_stop) {
        char active_tid[32] = {0};
        char sock_path[PVFS_MAX_PATH] = {0};

        if (!detect_running_sandbox(active_tid, sizeof(active_tid), sock_path, sizeof(sock_path))) {
            nanosleep(&poll_sleep, NULL);
            continue;
        }

        prepare_game_folder(firoz_root, active_tid, NULL);

        pvfs_boot_decision_t dec = pvfs_watchdog_on_boot(
            &wd, active_tid, pvfs_platform_is_l1_r1_held(), (int64_t)time(NULL));
        if (dec != PVFS_BOOT_NORMAL) {
            printf("[FIROZ-VFS] Safe Mode / Bypass active for %s\n", active_tid);
            nanosleep(&poll_sleep, NULL);
            continue;
        }

        pvfs_layer_cfg_t layer;
        memset(&layer, 0, sizeof(layer));
        snprintf(layer.id, sizeof(layer.id), "firoz_mods");
        snprintf(layer.root_dir, sizeof(layer.root_dir), "%.850s/%.32s", firoz_root, active_tid);
        layer.priority = 10;
        layer.enabled  = true;

        (void)pvfs_manifest_build_and_publish(
            (pvfs_arena_header_t *)arena_mem, &cat, &layer, 1U, 0U);

        if (cat.entry_count > 0U) {
            pvfs_broker_t broker;
            if (pvfs_broker_init(&broker, sock_path, shm_fd, empty_dir, &cat, PVFS_IPC_POOL_DEFAULT) == 0) {
                broker.watchdog = &wd;
                snprintf(broker.title_id, sizeof(broker.title_id), "%.31s", active_tid);
                printf("[FIROZ-VFS] Serving %u modded entries for %s\n", cat.entry_count, active_tid);
                (void)pvfs_broker_serve_one_session(&broker);
                pvfs_broker_close(&broker);
            }
        }
        nanosleep(&poll_sleep, NULL);
    }

    pvfs_catalog_free(&cat);
    munmap(arena_mem, arena_size);
    close(shm_fd);
    return 0;
}
