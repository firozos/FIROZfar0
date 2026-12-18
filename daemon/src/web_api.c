/*
 * PhantomVFS Phase 3/4: Hardened HTTP/1.1 Web API & Mobile Dashboard Server
 * Audit Fixes Applied:
 * - Loops recv() until \r\n\r\n header terminator (no partial-header bugs)
 * - Restricts header parsing strictly to [req, header_end) (never scans body)
 * - Rejects leading '/', '\', '..', and enforces app0/ or patch0/ prefix on uploads
 * - Atomic write (.pvfs_tmp -> full write loop -> fsync -> rename) for synced layer files
 * - Thread-safe rwlock read on catalog->conflicts & live layer ON/OFF toggle endpoint
 */
#define _POSIX_C_SOURCE 200809L
#include "pvfs_daemon.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>

static const char *g_dashboard_html =
    "<!DOCTYPE html><html lang='fa' dir='rtl'><head><meta charset='utf-8'>"
    "<meta name='viewport' content='width=device-width,initial-scale=1'>"
    "<title>PhantomVFS v1.0 Control</title>"
    "<style>body{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;margin:0;padding:16px}"
    ".card{background:#1e293b;border-radius:12px;padding:16px;margin-bottom:14px;box-shadow:0 4px 12px #0004}"
    "h1{margin:0 0 10px;font-size:1.3rem;color:#38bdf8}button{background:#0ea5e9;color:#fff;border:0;"
    "padding:9px 14px;border-radius:8px;font-weight:700;cursor:pointer;margin:4px}"
    ".off{background:#475569}.row{display:flex;justify-content:space-between;align-items:center;"
    "padding:8px 0;border-bottom:1px solid #334155}pre{background:#020617;padding:12px;border-radius:8px;"
    "overflow:auto;direction:ltr;font-size:.82rem}</style></head>"
    "<body><div class='card'><h1>PhantomVFS v1.0 — داشبورد کنترل PS5</h1>"
    "<button onclick='reloadMods()'>بارگذاری مجدد آنی (Hot-Reload)</button>"
    "<button onclick='resetWd()'>ریست حالت امن Watchdog</button></div>"
    "<div class='card'><div id='layers'></div></div>"
    "<div class='card'><pre id='st'>در حال دریافت وضعیت...</pre></div>"
    "<script>async function load(){const r=await fetch('/api/status');const d=await r.json();"
    "document.getElementById('st').textContent=JSON.stringify(d,null,2);"
    "const el=document.getElementById('layers');el.innerHTML='';"
    "(d.layers||[]).forEach(l=>{const row=document.createElement('div');row.className='row';"
    "row.innerHTML=`<span><b>${l.id}</b> (اولویت ${l.priority})</span>"
    "<button class='${l.enabled?'':'off'}' onclick=\"toggleLayer('${l.id}')\">${l.enabled?'فعال':'غیرفعال'}</button>`;"
    "el.appendChild(row);});}"
    "async function toggleLayer(id){await fetch('/api/layer/toggle',{method:'POST',headers:{'X-PVFS-Layer':id}});load();}"
    "async function reloadMods(){await fetch('/api/reload',{method:'POST'});load();}"
    "async function resetWd(){await fetch('/api/watchdog/reset',{method:'POST'});load();}load();</script></body></html>";

static void send_all(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t rem = len;
    while (rem > 0U) {
        ssize_t w = send(fd, p, rem, 0);
        if (w <= 0) {
            if (w < 0 && errno == EINTR) continue;
            break;
        }
        p += (size_t)w;
        rem -= (size_t)w;
    }
}

static void send_http(int fd, int code, const char *status, const char *ctype, const char *body, size_t blen) {
    char hdr[512];
    int n = snprintf(hdr, sizeof(hdr),
                     "HTTP/1.1 %d %s\r\nContent-Type: %s\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n",
                     code, status, ctype, blen);
    if (n > 0) {
        send_all(fd, hdr, (size_t)n);
        if (body && blen > 0U) {
            send_all(fd, body, blen);
        }
    }
}

static void mkdirs_parent(const char *filepath) {
    char tmp[PVFS_MAX_PATH];
    snprintf(tmp, sizeof(tmp), "%s", filepath);
    for (char *p = tmp + 1; *p; ++p) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(tmp, 0755);
            *p = '/';
        }
    }
}

static int write_file_atomic(const char *dst_file, const uint8_t *data, size_t len) {
    char tmp_path[PVFS_MAX_PATH];
    int tn = snprintf(tmp_path, sizeof(tmp_path), "%.990s.pvfs_tmp", dst_file);
    if (tn <= 0 || (size_t)tn >= sizeof(tmp_path)) return -ENAMETOOLONG;

    int fd = open(tmp_path, O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return -errno;

    size_t rem = len;
    const uint8_t *ptr = data;
    while (rem > 0U) {
        ssize_t w = write(fd, ptr, rem);
        if (w < 0) {
            if (errno == EINTR) continue;
            int e = errno;
            close(fd);
            unlink(tmp_path);
            return -e;
        }
        ptr += (size_t)w;
        rem -= (size_t)w;
    }
    if (fsync(fd) != 0) {
        int e = errno;
        close(fd);
        unlink(tmp_path);
        return -e;
    }
    close(fd);
    if (rename(tmp_path, dst_file) != 0) {
        int e = errno;
        unlink(tmp_path);
        return -e;
    }
    return 0;
}

/* Strictly bounded to [hdr_start, hdr_end) — never scans request body! */
static void extract_header_val(
    const char *hdr_start,
    const char *hdr_end,
    const char *hdr_name,
    char *out,
    size_t cap
) {
    out[0] = '\0';
    size_t hlen = strlen(hdr_name);
    const char *p = hdr_start;
    while (p + hlen <= hdr_end) {
        if (strncasecmp(p, hdr_name, hlen) == 0 && (p == hdr_start || *(p - 1) == '\n')) {
            p += hlen;
            while (p < hdr_end && (*p == ' ' || *p == '\t')) p++;
            size_t i = 0;
            while (p < hdr_end && *p != '\r' && *p != '\n' && i + 1U < cap) {
                out[i++] = *p++;
            }
            out[i] = '\0';
            return;
        }
        p++;
    }
}

static bool is_safe_rel_mod_path(const char *rel) {
    if (!rel || rel[0] == '\0' || rel[0] == '/') return false;
    if (strstr(rel, "..") != NULL || strchr(rel, '\\') != NULL) return false;
    if (strncmp(rel, "app0/", 5) != 0 && strncmp(rel, "patch0/", 7) != 0) return false;
    return true;
}

static void handle_client(pvfs_web_server_t *srv, int cfd) {
    char req_buf[8192];
    size_t total_rx = 0U;
    const char *hdr_end = NULL;

    /* Loop recv() until complete HTTP headers (\r\n\r\n) arrive */
    while (total_rx + 1U < sizeof(req_buf)) {
        ssize_t r = recv(cfd, req_buf + total_rx, sizeof(req_buf) - 1U - total_rx, 0);
        if (r <= 0) break;
        total_rx += (size_t)r;
        req_buf[total_rx] = '\0';
        hdr_end = strstr(req_buf, "\r\n\r\n");
        if (hdr_end) break;
    }
    if (!hdr_end) {
        send_http(cfd, 400, "Bad Request", "text/plain", "Incomplete headers", 18U);
        return;
    }

    char method[16] = {0}, path[256] = {0};
    if (sscanf(req_buf, "%15s %255s", method, path) != 2) {
        send_http(cfd, 400, "Bad Request", "text/plain", "Bad Request", 11U);
        return;
    }

    if (strcmp(method, "GET") == 0 && strcmp(path, "/") == 0) {
        send_http(cfd, 200, "OK", "text/html; charset=utf-8", g_dashboard_html, strlen(g_dashboard_html));
        return;
    }

    if (strcmp(method, "GET") == 0 && strcmp(path, "/api/status") == 0) {
        uint64_t epoch = srv->arena ? atomic_load_explicit(&srv->arena->active_gen, memory_order_acquire) : 0ULL;
        uint64_t cache_b = srv->cache ? pvfs_cache_total_bytes(srv->cache) : 0ULL;
        pvfs_watchdog_state_t wst = {0};
        if (srv->watchdog) {
            (void)pvfs_watchdog_get_state(srv->watchdog, srv->title_id, &wst);
        }

        uint32_t conflicts = 0U;
        if (srv->catalog) {
            if (srv->catalog->lock_init) pthread_rwlock_rdlock(&srv->catalog->lock);
            conflicts = srv->catalog->conflict_count;
            if (srv->catalog->lock_init) pthread_rwlock_unlock(&srv->catalog->lock);
        }

        char json[4096];
        int pos = snprintf(json, sizeof(json),
                           "{\"title_id\":\"%s\",\"epoch\":%llu,\"cache_bytes\":%llu,"
                           "\"conflicts\":%u,\"watchdog\":{\"crashes\":%u,\"safe_mode\":%s},\"layers\":[",
                           srv->title_id,
                           (unsigned long long)epoch,
                           (unsigned long long)cache_b,
                           conflicts,
                           wst.consecutive_crashes,
                           wst.safe_mode_active ? "true" : "false");
        for (uint32_t i = 0; i < srv->layer_count && pos > 0 && (size_t)pos + 200U < sizeof(json); ++i) {
            pos += snprintf(json + pos, sizeof(json) - (size_t)pos,
                            "%s{\"id\":\"%s\",\"priority\":%u,\"enabled\":%s}",
                            (i > 0U) ? "," : "",
                            srv->layers[i].id,
                            (unsigned)srv->layers[i].priority,
                            srv->layers[i].enabled ? "true" : "false");
        }
        pos += snprintf(json + pos, sizeof(json) - (size_t)pos, "]}\n");
        send_http(cfd, 200, "OK", "application/json", json, (size_t)pos);
        return;
    }

    if (strcmp(method, "POST") == 0 && strcmp(path, "/api/layer/toggle") == 0) {
        char layer_id[128];
        extract_header_val(req_buf, hdr_end, "X-PVFS-Layer:", layer_id, sizeof(layer_id));
        bool found = false;
        for (uint32_t i = 0; i < srv->layer_count; ++i) {
            if (strcmp(srv->layers[i].id, layer_id) == 0) {
                srv->layers[i].enabled = !srv->layers[i].enabled;
                found = true;
                break;
            }
        }
        if (found) {
            (void)pvfs_manifest_build_and_publish(
                srv->arena, srv->catalog, srv->layers, srv->layer_count, srv->arena_flags);
            send_http(cfd, 200, "OK", "application/json", "{\"ok\":true}\n", 12U);
        } else {
            send_http(cfd, 404, "Not Found", "application/json", "{\"ok\":false}\n", 13U);
        }
        return;
    }

    if (strcmp(method, "POST") == 0 && strcmp(path, "/api/reload") == 0) {
        pvfs_status_t st = pvfs_manifest_build_and_publish(
            srv->arena, srv->catalog, srv->layers, srv->layer_count, srv->arena_flags);
        uint64_t epoch = srv->arena ? atomic_load_explicit(&srv->arena->active_gen, memory_order_acquire) : 0ULL;
        char json[128];
        int jn = snprintf(json, sizeof(json), "{\"ok\":%s,\"epoch\":%llu}\n",
                          (st == PVFS_OK) ? "true" : "false", (unsigned long long)epoch);
        send_http(cfd, (st == PVFS_OK) ? 200 : 500, "OK", "application/json", json, (size_t)jn);
        return;
    }

    if (strcmp(method, "POST") == 0 && strcmp(path, "/api/watchdog/reset") == 0) {
        if (srv->watchdog) (void)pvfs_watchdog_reset(srv->watchdog, srv->title_id);
        send_http(cfd, 200, "OK", "application/json", "{\"ok\":true}\n", 12U);
        return;
    }

    if (strcmp(method, "POST") == 0 && strcmp(path, "/api/sync/upload") == 0) {
        char rel_path[256], clen_s[32], layer_id[128];
        extract_header_val(req_buf, hdr_end, "X-PVFS-Path:", rel_path, sizeof(rel_path));
        extract_header_val(req_buf, hdr_end, "X-PVFS-Layer:", layer_id, sizeof(layer_id));
        extract_header_val(req_buf, hdr_end, "Content-Length:", clen_s, sizeof(clen_s));

        size_t content_len = (size_t)strtoull(clen_s, NULL, 10);
        if (!is_safe_rel_mod_path(rel_path) || content_len > 16U * 1024U * 1024U) {
            send_http(cfd, 400, "Bad Request", "application/json", "{\"ok\":false}\n", 13U);
            return;
        }

        const char *body_start = hdr_end + 4;
        size_t already = (size_t)((req_buf + total_rx) - body_start);

        uint8_t *payload = (uint8_t *)malloc(content_len > 0U ? content_len : 1U);
        if (!payload) {
            send_http(cfd, 500, "OOM", "application/json", "{\"ok\":false}\n", 13U);
            return;
        }
        size_t copied = (already < content_len) ? already : content_len;
        if (copied > 0U) memcpy(payload, body_start, copied);
        while (copied < content_len) {
            ssize_t r = recv(cfd, payload + copied, content_len - copied, 0);
            if (r <= 0) break;
            copied += (size_t)r;
        }
        if (copied != content_len) {
            free(payload);
            send_http(cfd, 400, "Bad Request", "application/json", "{\"ok\":false,\"err\":\"truncated\"}\n", 31U);
            return;
        }

        uint64_t hash = 0ULL;
        char blob_path[PVFS_MAX_PATH] = {0};
        int crc = srv->cache ? pvfs_cache_put_atomic(srv->cache, payload, copied, &hash, blob_path, sizeof(blob_path)) : 0;

        const char *target_root = (srv->layer_count > 0U) ? srv->layers[0].root_dir : srv->mods_root;
        for (uint32_t i = 0; i < srv->layer_count; ++i) {
            if (layer_id[0] != '\0' && strcmp(srv->layers[i].id, layer_id) == 0) {
                target_root = srv->layers[i].root_dir;
                break;
            }
        }
        char dst_file[PVFS_MAX_PATH];
        snprintf(dst_file, sizeof(dst_file), "%.700s/%.255s", target_root, rel_path);
        mkdirs_parent(dst_file);

        int wrc = write_file_atomic(dst_file, payload, copied);
        free(payload);

        char json[256];
        int jn = snprintf(json, sizeof(json), "{\"ok\":%s,\"hash\":\"%016llx\",\"bytes\":%zu}\n",
                          (crc == 0 && wrc == 0) ? "true" : "false",
                          (unsigned long long)hash, copied);
        send_http(cfd, (crc == 0 && wrc == 0) ? 200 : 500, "OK", "application/json", json, (size_t)jn);
        return;
    }

    send_http(cfd, 404, "Not Found", "application/json", "{\"error\":\"not_found\"}\n", 22U);
}

static void *web_thread_fn(void *arg) {
    pvfs_web_server_t *srv = (pvfs_web_server_t *)arg;
    while (atomic_load_explicit(&srv->running, memory_order_acquire) != 0U) {
        int cfd = accept(srv->listen_fd, NULL, NULL);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            break;
        }
        struct timeval tv = { .tv_sec = 3, .tv_usec = 0 };
        (void)setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        (void)setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        handle_client(srv, cfd);
        close(cfd);
    }
    return NULL;
}

int pvfs_web_start(pvfs_web_server_t *srv, uint16_t port) {
    if (!srv) return -EINVAL;
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) return -errno;

    int opt = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons(port);

    if (bind(s, (struct sockaddr *)&addr, sizeof(addr)) < 0 || listen(s, 8) < 0) {
        int e = errno;
        close(s);
        return -e;
    }

    socklen_t alen = sizeof(addr);
    if (getsockname(s, (struct sockaddr *)&addr, &alen) == 0) {
        srv->bound_port = ntohs(addr.sin_port);
    }

    srv->listen_fd = s;
    atomic_store_explicit(&srv->running, 1U, memory_order_release);
    if (pthread_create(&srv->thread, NULL, web_thread_fn, srv) != 0) {
        close(s);
        srv->listen_fd = -1;
        atomic_store_explicit(&srv->running, 0U, memory_order_release);
        return -EAGAIN;
    }
    return 0;
}

void pvfs_web_stop(pvfs_web_server_t *srv) {
    if (!srv) return;
    if (atomic_exchange_explicit(&srv->running, 0U, memory_order_acq_rel) == 0U) return;
    if (srv->listen_fd >= 0) {
        shutdown(srv->listen_fd, SHUT_RDWR);
        close(srv->listen_fd);
        srv->listen_fd = -1;
    }
    pthread_join(srv->thread, NULL);
}
