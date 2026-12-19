/*
 * PhantomVFS Phase 3/4: Hardened HTTP/1.1 Web API & Mobile Dashboard Server
 * Stage 1 Remediation:
 * - BUG-019: state_lock mutex guarding title_id/mods_root/layers; poll() + close listen_fd after join
 * - BUG-020: Full JSON escaping, XSS-free DOM APIs (textContent/addEventListener), strict
 *            Content-Length validation, X-PVFS-Layer sanitization, non-empty target_root guard,
 *            optional X-PVFS-Token auth, conflict_details[] in /api/status, POST /api/sync/delete
 * - BUG-037: Per-segment is_safe_rel_mod_path (allows foo..bar.pak, rejects '..' & trailing '/'),
 *            exact HTTP reason phrases ("500 Internal Server Error"), dynamic JSON buffer
 */
#if !defined(__PROSPERO__) && !defined(__PS5__) && !defined(__FreeBSD__)
#define _POSIX_C_SOURCE 200809L
#endif
#include "pvfs_daemon.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>

/* 100% XSS-free dashboard using textContent & addEventListener (zero innerHTML / inline onclick) */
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
    "<button id='btnReload' type='button'>بارگذاری مجدد آنی (Hot-Reload)</button>"
    "<button id='btnResetWd' type='button'>ریست حالت امن Watchdog</button></div>"
    "<div class='card'><div id='layers'></div></div>"
    "<div class='card'><pre id='st'>در حال دریافت وضعیت...</pre></div>"
    "<script>"
    "async function load(){const r=await fetch('/api/status');const d=await r.json();"
    "document.getElementById('st').textContent=JSON.stringify(d,null,2);"
    "const el=document.getElementById('layers');el.replaceChildren();"
    "(d.layers||[]).forEach(l=>{const row=document.createElement('div');row.className='row';"
    "const lbl=document.createElement('span');const b=document.createElement('b');b.textContent=String(l.id||'');"
    "lbl.appendChild(b);lbl.appendChild(document.createTextNode(' (اولویت '+String(l.priority)+')'));"
    "const btn=document.createElement('button');btn.type='button';if(!l.enabled)btn.className='off';"
    "btn.textContent=l.enabled?'فعال':'غیرفعال';"
    "btn.addEventListener('click',()=>toggleLayer(String(l.id||'')));"
    "row.appendChild(lbl);row.appendChild(btn);el.appendChild(row);});}"
    "async function toggleLayer(id){await fetch('/api/layer/toggle',{method:'POST',headers:{'X-PVFS-Layer':id}});load();}"
    "async function reloadMods(){await fetch('/api/reload',{method:'POST'});load();}"
    "async function resetWd(){await fetch('/api/watchdog/reset',{method:'POST'});load();}"
    "document.getElementById('btnReload').addEventListener('click',reloadMods);"
    "document.getElementById('btnResetWd').addEventListener('click',resetWd);"
    "load();</script></body></html>";

/* Growable JSON string builder */
typedef struct {
    char  *buf;
    size_t len;
    size_t cap;
    bool   oom;
} jbuf_t;

static void jbuf_init(jbuf_t *jb, size_t init_cap) {
    jb->buf = (char *)malloc(init_cap);
    jb->len = 0U;
    jb->cap = jb->buf ? init_cap : 0U;
    jb->oom = (jb->buf == NULL);
    if (jb->buf) jb->buf[0] = '\0';
}

static void jbuf_free(jbuf_t *jb) {
    free(jb->buf);
    jb->buf = NULL;
    jb->len = 0U;
    jb->cap = 0U;
}

static bool jbuf_reserve(jbuf_t *jb, size_t extra) {
    if (jb->oom) return false;
    if (jb->len + extra + 1U <= jb->cap) return true;
    size_t ncap = (jb->cap == 0U) ? 4096U : jb->cap;
    while (ncap < jb->len + extra + 1U) {
        if (ncap > (16U * 1024U * 1024U)) {
            jb->oom = true;
            return false;
        }
        ncap *= 2U;
    }
    char *nb = (char *)realloc(jb->buf, ncap);
    if (!nb) {
        jb->oom = true;
        return false;
    }
    jb->buf = nb;
    jb->cap = ncap;
    return true;
}

static void jbuf_append_raw(jbuf_t *jb, const char *s) {
    if (!s || jb->oom) return;
    size_t n = strlen(s);
    if (!jbuf_reserve(jb, n)) return;
    memcpy(jb->buf + jb->len, s, n);
    jb->len += n;
    jb->buf[jb->len] = '\0';
}

static void jbuf_append_u64(jbuf_t *jb, uint64_t v) {
    char tmp[32];
    snprintf(tmp, sizeof(tmp), "%llu", (unsigned long long)v);
    jbuf_append_raw(jb, tmp);
}

static void jbuf_append_i64(jbuf_t *jb, int64_t v) {
    char tmp[32];
    snprintf(tmp, sizeof(tmp), "%lld", (long long)v);
    jbuf_append_raw(jb, tmp);
}

static void jbuf_append_json_str(jbuf_t *jb, const char *s) {
    jbuf_append_raw(jb, "\"");
    if (s) {
        for (const unsigned char *p = (const unsigned char *)s; *p != '\0'; ++p) {
            unsigned char c = *p;
            if (c == '"') {
                jbuf_append_raw(jb, "\\\"");
            } else if (c == '\\') {
                jbuf_append_raw(jb, "\\\\");
            } else if (c == '\b') {
                jbuf_append_raw(jb, "\\b");
            } else if (c == '\f') {
                jbuf_append_raw(jb, "\\f");
            } else if (c == '\n') {
                jbuf_append_raw(jb, "\\n");
            } else if (c == '\r') {
                jbuf_append_raw(jb, "\\r");
            } else if (c == '\t') {
                jbuf_append_raw(jb, "\\t");
            } else if (c < 0x20U || c == '<' || c == '>' || c == '&') {
                char esc[8];
                snprintf(esc, sizeof(esc), "\\u%04x", (unsigned)c);
                jbuf_append_raw(jb, esc);
            } else {
                if (jbuf_reserve(jb, 1U)) {
                    jb->buf[jb->len++] = (char)c;
                    jb->buf[jb->len] = '\0';
                }
            }
        }
    }
    jbuf_append_raw(jb, "\"");
}

static void send_all(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t rem = len;
    while (rem > 0U) {
        ssize_t w = send(fd, p, rem, MSG_NOSIGNAL);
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
        size_t hlen = ((size_t)n < sizeof(hdr)) ? (size_t)n : (sizeof(hdr) - 1U);
        send_all(fd, hdr, hlen);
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
static bool extract_header_val(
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
            /* Trim trailing spaces/tabs */
            while (i > 0U && (out[i - 1U] == ' ' || out[i - 1U] == '\t')) {
                i--;
            }
            out[i] = '\0';
            return true;
        }
        p++;
    }
    return false;
}

/* Per-segment path validator (BUG-037): allows foo..bar.pak, rejects '..'/'.'/empty/trailing '/' */
static bool is_safe_rel_mod_path(const char *rel) {
    if (!rel || rel[0] == '\0' || rel[0] == '/') return false;
    if (strncmp(rel, "app0/", 5) != 0 && strncmp(rel, "patch0/", 7) != 0) return false;

    size_t len = strlen(rel);
    if (len == 0U || rel[len - 1U] == '/') return false;

    const char *p = rel;
    while (*p != '\0') {
        const char *seg_start = p;
        while (*p != '\0' && *p != '/') {
            unsigned char c = (unsigned char)*p;
            if (c < 0x20U || c == 0x7FU || c == '\\') return false;
            p++;
        }
        size_t seg_len = (size_t)(p - seg_start);
        if (seg_len == 0U) return false; /* double slash */
        if (seg_len == 1U && seg_start[0] == '.') return false;
        if (seg_len == 2U && seg_start[0] == '.' && seg_start[1] == '.') return false;
        if (*p == '/') p++;
    }
    return true;
}

static bool is_safe_layer_id(const char *layer_id) {
    if (!layer_id) return false;
    if (layer_id[0] == '\0') return true; /* empty means default layer */
    if (strstr(layer_id, "..") != NULL) return false;
    for (const unsigned char *p = (const unsigned char *)layer_id; *p != '\0'; ++p) {
        if (*p == '/' || *p == '\\' || *p < 0x20U || *p == 0x7FU) return false;
    }
    return true;
}

static bool parse_strict_content_length(const char *s, size_t *out_len) {
    if (!s || s[0] < '0' || s[0] > '9') return false;
    errno = 0;
    char *end = NULL;
    unsigned long long val = strtoull(s, &end, 10);
    if (errno == ERANGE || !end || *end != '\0') return false;
    if (val > (16ULL * 1024ULL * 1024ULL)) return false;
    *out_len = (size_t)val;
    return true;
}

static bool check_auth_token(pvfs_web_server_t *srv, const char *req_buf, const char *hdr_end) {
    char expected[128] = {0};
    if (srv->state_lock_init) pthread_mutex_lock(&srv->state_lock);
    snprintf(expected, sizeof(expected), "%s", srv->auth_token);
    if (srv->state_lock_init) pthread_mutex_unlock(&srv->state_lock);

    if (expected[0] == '\0') return true; /* auth optional when unconfigured */

    char provided[128] = {0};
    if (!extract_header_val(req_buf, hdr_end, "X-PVFS-Token:", provided, sizeof(provided))) {
        return false;
    }
    return (strcmp(provided, expected) == 0);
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
        char tid_copy[32] = {0};
        pvfs_layer_cfg_t layers_copy[PVFS_MAX_LAYERS];
        pvfs_diag_state_t diag_copy;
        memset(&diag_copy, 0, sizeof(diag_copy));
        uint32_t lcount = 0U;

        if (srv->state_lock_init) pthread_mutex_lock(&srv->state_lock);
        snprintf(tid_copy, sizeof(tid_copy), "%s", srv->title_id);
        diag_copy = srv->diag;
        if (srv->layers && srv->layer_count > 0U) {
            lcount = (srv->layer_count <= PVFS_MAX_LAYERS) ? srv->layer_count : PVFS_MAX_LAYERS;
            memcpy(layers_copy, srv->layers, lcount * sizeof(pvfs_layer_cfg_t));
        }
        if (srv->state_lock_init) pthread_mutex_unlock(&srv->state_lock);

        uint64_t epoch = srv->arena ? atomic_load_explicit(&srv->arena->active_gen, memory_order_acquire) : 0ULL;
        uint64_t cache_b = srv->cache ? pvfs_cache_total_bytes(srv->cache) : 0ULL;
        pvfs_watchdog_state_t wst = {0};
        if (srv->watchdog && tid_copy[0] != '\0') {
            (void)pvfs_watchdog_get_state(srv->watchdog, tid_copy, &wst);
        }

        uint32_t conflict_count = 0U;
        pvfs_conflict_t *conflicts_copy = NULL;
        if (srv->catalog) {
            if (srv->catalog->lock_init) pthread_rwlock_rdlock(&srv->catalog->lock);
            conflict_count = srv->catalog->conflict_count;
            if (conflict_count > PVFS_MAX_CONFLICTS) conflict_count = PVFS_MAX_CONFLICTS;
            if (conflict_count > 0U) {
                conflicts_copy = (pvfs_conflict_t *)malloc(conflict_count * sizeof(pvfs_conflict_t));
                if (conflicts_copy) {
                    memcpy(conflicts_copy, srv->catalog->conflicts, conflict_count * sizeof(pvfs_conflict_t));
                } else {
                    conflict_count = 0U;
                }
            }
            if (srv->catalog->lock_init) pthread_rwlock_unlock(&srv->catalog->lock);
        }

        jbuf_t jb;
        jbuf_init(&jb, 8192U);
        jbuf_append_raw(&jb, "{\"title_id\":");
        jbuf_append_json_str(&jb, tid_copy);
        jbuf_append_raw(&jb, ",\"epoch\":");
        jbuf_append_u64(&jb, epoch);
        jbuf_append_raw(&jb, ",\"cache_bytes\":");
        jbuf_append_u64(&jb, cache_b);
        jbuf_append_raw(&jb, ",\"conflicts\":");
        jbuf_append_u64(&jb, conflict_count);
        jbuf_append_raw(&jb, ",\"conflict_details\":[");
        for (uint32_t i = 0; i < conflict_count; ++i) {
            if (i > 0U) jbuf_append_raw(&jb, ",");
            jbuf_append_raw(&jb, "{\"path\":");
            jbuf_append_json_str(&jb, conflicts_copy[i].norm_path);
            jbuf_append_raw(&jb, ",\"winner\":");
            jbuf_append_json_str(&jb, conflicts_copy[i].winner_layer);
            jbuf_append_raw(&jb, ",\"loser\":");
            jbuf_append_json_str(&jb, conflicts_copy[i].loser_layer);
            jbuf_append_raw(&jb, "}");
        }
        free(conflicts_copy);

        jbuf_append_raw(&jb, "],\"watchdog\":{\"crashes\":");
        jbuf_append_u64(&jb, wst.consecutive_crashes);
        jbuf_append_raw(&jb, ",\"safe_mode\":");
        jbuf_append_raw(&jb, wst.safe_mode_active ? "true" : "false");
        jbuf_append_raw(&jb, "},\"layers\":[");
        for (uint32_t i = 0; i < lcount; ++i) {
            if (i > 0U) jbuf_append_raw(&jb, ",");
            jbuf_append_raw(&jb, "{\"id\":");
            jbuf_append_json_str(&jb, layers_copy[i].id);
            jbuf_append_raw(&jb, ",\"priority\":");
            jbuf_append_u64(&jb, layers_copy[i].priority);
            jbuf_append_raw(&jb, ",\"enabled\":");
            jbuf_append_raw(&jb, layers_copy[i].enabled ? "true" : "false");
            jbuf_append_raw(&jb, "}");
        }
        jbuf_append_raw(&jb, "],\"diagnostics\":{\"injector_mode\":");
        jbuf_append_json_str(&jb, diag_copy.injector_mode[0] ? diag_copy.injector_mode : "standalone_kstuff");
        jbuf_append_raw(&jb, ",\"last_injected_pid\":");
        jbuf_append_i64(&jb, diag_copy.last_injected_pid);
        jbuf_append_raw(&jb, ",\"last_inject_rc\":");
        jbuf_append_i64(&jb, diag_copy.last_inject_rc);
        jbuf_append_raw(&jb, ",\"ipc_connected\":");
        jbuf_append_raw(&jb, diag_copy.ipc_connected ? "true" : "false");
        jbuf_append_raw(&jb, ",\"ipc_mode\":");
        jbuf_append_json_str(&jb, diag_copy.ipc_mode[0] ? diag_copy.ipc_mode : "PLAN_A_SCM");
        jbuf_append_raw(&jb, ",\"abi\":");
        jbuf_append_json_str(&jb, diag_copy.abi[0] ? diag_copy.abi : "PS5_NATIVE");
        jbuf_append_raw(&jb, ",\"got_slots_patched\":");
        jbuf_append_u64(&jb, diag_copy.got_slots_patched);
        jbuf_append_raw(&jb, ",\"kmem_unprot_calls\":");
        jbuf_append_u64(&jb, diag_copy.kmem_unprot_calls);
        jbuf_append_raw(&jb, ",\"watchdog_decision\":");
        jbuf_append_json_str(&jb, diag_copy.watchdog_decision[0] ? diag_copy.watchdog_decision : "NORMAL");
        jbuf_append_raw(&jb, "}}\n");

        if (jb.oom || !jb.buf) {
            send_http(cfd, 500, "Internal Server Error", "application/json", "{\"ok\":false}\n", 13U);
        } else {
            send_http(cfd, 200, "OK", "application/json", jb.buf, jb.len);
        }
        jbuf_free(&jb);
        return;
    }

    /* Mutating POST endpoints check optional X-PVFS-Token */
    if (strcmp(method, "POST") == 0 && !check_auth_token(srv, req_buf, hdr_end)) {
        send_http(cfd, 401, "Unauthorized", "application/json", "{\"ok\":false,\"err\":\"unauthorized\"}\n", 34U);
        return;
    }

    if (strcmp(method, "POST") == 0 && strcmp(path, "/api/layer/toggle") == 0) {
        char layer_id[128];
        (void)extract_header_val(req_buf, hdr_end, "X-PVFS-Layer:", layer_id, sizeof(layer_id));
        if (layer_id[0] == '\0' || !is_safe_layer_id(layer_id)) {
            send_http(cfd, 400, "Bad Request", "application/json", "{\"ok\":false}\n", 13U);
            return;
        }

        bool found = false;
        pvfs_layer_cfg_t layers_copy[PVFS_MAX_LAYERS];
        uint32_t lcount = 0U;
        uint32_t aflags = 0U;

        if (srv->state_lock_init) pthread_mutex_lock(&srv->state_lock);
        for (uint32_t i = 0; i < srv->layer_count; ++i) {
            if (strcmp(srv->layers[i].id, layer_id) == 0) {
                srv->layers[i].enabled = !srv->layers[i].enabled;
                found = true;
                break;
            }
        }
        if (found && srv->layers && srv->layer_count > 0U) {
            lcount = (srv->layer_count <= PVFS_MAX_LAYERS) ? srv->layer_count : PVFS_MAX_LAYERS;
            memcpy(layers_copy, srv->layers, lcount * sizeof(pvfs_layer_cfg_t));
            aflags = srv->arena_flags;
        }
        if (srv->state_lock_init) pthread_mutex_unlock(&srv->state_lock);

        if (found) {
            pvfs_status_t st = pvfs_manifest_build_and_publish(
                srv->arena, srv->catalog, layers_copy, lcount, aflags);
            if (st == PVFS_OK) {
                send_http(cfd, 200, "OK", "application/json", "{\"ok\":true}\n", 12U);
            } else {
                send_http(cfd, 500, "Internal Server Error", "application/json", "{\"ok\":false}\n", 13U);
            }
        } else {
            send_http(cfd, 404, "Not Found", "application/json", "{\"ok\":false}\n", 13U);
        }
        return;
    }

    if (strcmp(method, "POST") == 0 && strcmp(path, "/api/reload") == 0) {
        pvfs_layer_cfg_t layers_copy[PVFS_MAX_LAYERS];
        uint32_t lcount = 0U;
        uint32_t aflags = 0U;

        if (srv->state_lock_init) pthread_mutex_lock(&srv->state_lock);
        if (srv->layers && srv->layer_count > 0U) {
            lcount = (srv->layer_count <= PVFS_MAX_LAYERS) ? srv->layer_count : PVFS_MAX_LAYERS;
            memcpy(layers_copy, srv->layers, lcount * sizeof(pvfs_layer_cfg_t));
        }
        aflags = srv->arena_flags;
        if (srv->state_lock_init) pthread_mutex_unlock(&srv->state_lock);

        pvfs_status_t st = pvfs_manifest_build_and_publish(
            srv->arena, srv->catalog, lcount > 0U ? layers_copy : NULL, lcount, aflags);
        uint64_t epoch = srv->arena ? atomic_load_explicit(&srv->arena->active_gen, memory_order_acquire) : 0ULL;
        char json[128];
        int jn = snprintf(json, sizeof(json), "{\"ok\":%s,\"epoch\":%llu}\n",
                          (st == PVFS_OK) ? "true" : "false", (unsigned long long)epoch);
        send_http(cfd,
                  (st == PVFS_OK) ? 200 : 500,
                  (st == PVFS_OK) ? "OK" : "Internal Server Error",
                  "application/json",
                  json,
                  (jn > 0 && (size_t)jn < sizeof(json)) ? (size_t)jn : 0U);
        return;
    }

    if (strcmp(method, "POST") == 0 && strcmp(path, "/api/watchdog/reset") == 0) {
        char tid_copy[32] = {0};
        if (srv->state_lock_init) pthread_mutex_lock(&srv->state_lock);
        snprintf(tid_copy, sizeof(tid_copy), "%s", srv->title_id);
        if (srv->state_lock_init) pthread_mutex_unlock(&srv->state_lock);

        if (srv->watchdog && tid_copy[0] != '\0') {
            (void)pvfs_watchdog_reset(srv->watchdog, tid_copy);
        }
        send_http(cfd, 200, "OK", "application/json", "{\"ok\":true}\n", 12U);
        return;
    }

    if (strcmp(method, "POST") == 0 && strcmp(path, "/api/sync/delete") == 0) {
        char rel_path[256], layer_id[128];
        (void)extract_header_val(req_buf, hdr_end, "X-PVFS-Path:", rel_path, sizeof(rel_path));
        (void)extract_header_val(req_buf, hdr_end, "X-PVFS-Layer:", layer_id, sizeof(layer_id));

        if (!is_safe_rel_mod_path(rel_path) || !is_safe_layer_id(layer_id)) {
            send_http(cfd, 400, "Bad Request", "application/json", "{\"ok\":false}\n", 13U);
            return;
        }

        char target_root[PVFS_MAX_PATH] = {0};
        if (srv->state_lock_init) pthread_mutex_lock(&srv->state_lock);
        if (srv->layer_count > 0U && srv->layers) {
            snprintf(target_root, sizeof(target_root), "%s", srv->layers[0].root_dir);
            for (uint32_t i = 0; i < srv->layer_count; ++i) {
                if (layer_id[0] != '\0' && strcmp(srv->layers[i].id, layer_id) == 0) {
                    snprintf(target_root, sizeof(target_root), "%s", srv->layers[i].root_dir);
                    break;
                }
            }
        } else {
            snprintf(target_root, sizeof(target_root), "%s", srv->mods_root);
        }
        if (srv->state_lock_init) pthread_mutex_unlock(&srv->state_lock);

        if (target_root[0] == '\0') {
            send_http(cfd, 400, "Bad Request", "application/json", "{\"ok\":false,\"err\":\"no_root\"}\n", 29U);
            return;
        }

        char dst_file[PVFS_MAX_PATH];
        int dn = snprintf(dst_file, sizeof(dst_file), "%.700s/%.255s", target_root, rel_path);
        if (dn <= 0 || (size_t)dn >= sizeof(dst_file)) {
            send_http(cfd, 400, "Bad Request", "application/json", "{\"ok\":false}\n", 13U);
            return;
        }

        int rc = unlink(dst_file);
        if (rc == 0 || errno == ENOENT) {
            send_http(cfd, 200, "OK", "application/json", "{\"ok\":true}\n", 12U);
        } else {
            send_http(cfd, 500, "Internal Server Error", "application/json", "{\"ok\":false}\n", 13U);
        }
        return;
    }

    if (strcmp(method, "POST") == 0 && strcmp(path, "/api/sync/upload") == 0) {
        char rel_path[256], clen_s[32], layer_id[128];
        (void)extract_header_val(req_buf, hdr_end, "X-PVFS-Path:", rel_path, sizeof(rel_path));
        (void)extract_header_val(req_buf, hdr_end, "X-PVFS-Layer:", layer_id, sizeof(layer_id));
        bool has_clen = extract_header_val(req_buf, hdr_end, "Content-Length:", clen_s, sizeof(clen_s));

        size_t content_len = 0U;
        if (!has_clen || !parse_strict_content_length(clen_s, &content_len) ||
            !is_safe_rel_mod_path(rel_path) || !is_safe_layer_id(layer_id)) {
            send_http(cfd, 400, "Bad Request", "application/json", "{\"ok\":false}\n", 13U);
            return;
        }

        char target_root[PVFS_MAX_PATH] = {0};
        if (srv->state_lock_init) pthread_mutex_lock(&srv->state_lock);
        if (srv->layer_count > 0U && srv->layers) {
            snprintf(target_root, sizeof(target_root), "%s", srv->layers[0].root_dir);
            for (uint32_t i = 0; i < srv->layer_count; ++i) {
                if (layer_id[0] != '\0' && strcmp(srv->layers[i].id, layer_id) == 0) {
                    snprintf(target_root, sizeof(target_root), "%s", srv->layers[i].root_dir);
                    break;
                }
            }
        } else {
            snprintf(target_root, sizeof(target_root), "%s", srv->mods_root);
        }
        if (srv->state_lock_init) pthread_mutex_unlock(&srv->state_lock);

        if (target_root[0] == '\0') {
            send_http(cfd, 400, "Bad Request", "application/json", "{\"ok\":false,\"err\":\"no_root\"}\n", 29U);
            return;
        }

        const char *body_start = hdr_end + 4;
        size_t already = (size_t)((req_buf + total_rx) - body_start);

        uint8_t *payload = (uint8_t *)malloc(content_len > 0U ? content_len : 1U);
        if (!payload) {
            send_http(cfd, 500, "Internal Server Error", "application/json", "{\"ok\":false}\n", 13U);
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

        char dst_file[PVFS_MAX_PATH];
        snprintf(dst_file, sizeof(dst_file), "%.700s/%.255s", target_root, rel_path);
        mkdirs_parent(dst_file);

        int wrc = write_file_atomic(dst_file, payload, copied);
        free(payload);

        char json[256];
        int jn = snprintf(json, sizeof(json), "{\"ok\":%s,\"hash\":\"%016llx\",\"bytes\":%zu}\n",
                          (crc == 0 && wrc == 0) ? "true" : "false",
                          (unsigned long long)hash, copied);
        send_http(cfd,
                  (crc == 0 && wrc == 0) ? 200 : 500,
                  (crc == 0 && wrc == 0) ? "OK" : "Internal Server Error",
                  "application/json",
                  json,
                  (jn > 0 && (size_t)jn < sizeof(json)) ? (size_t)jn : 0U);
        return;
    }

    send_http(cfd, 404, "Not Found", "application/json", "{\"error\":\"not_found\"}\n", 22U);
}

static void *web_thread_fn(void *arg) {
    pvfs_web_server_t *srv = (pvfs_web_server_t *)arg;
    /* BUG-019: Use local copy of listen_fd + poll() so pvfs_web_stop() never races listen_fd */
    int lfd = srv->listen_fd;
    while (atomic_load_explicit(&srv->running, memory_order_acquire) != 0U) {
        struct pollfd pfd = { .fd = lfd, .events = POLLIN, .revents = 0 };
        int pr = poll(&pfd, 1, 100);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (pr == 0) continue;
        if ((pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) break;
        if ((pfd.revents & POLLIN) == 0) continue;

        int cfd = accept(lfd, NULL, NULL);
        if (cfd < 0) {
            if (errno == EINTR || errno == EAGAIN) continue;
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

void pvfs_web_set_session(
    pvfs_web_server_t *srv,
    const char *title_id,
    const char *mods_root,
    pvfs_layer_cfg_t *layers,
    uint32_t layer_count
) {
    if (!srv) return;
    if (srv->state_lock_init) pthread_mutex_lock(&srv->state_lock);
    if (title_id) {
        snprintf(srv->title_id, sizeof(srv->title_id), "%s", title_id);
    }
    if (mods_root) {
        snprintf(srv->mods_root, sizeof(srv->mods_root), "%s", mods_root);
    }
    srv->layers = layers;
    srv->layer_count = layer_count;
    if (srv->state_lock_init) pthread_mutex_unlock(&srv->state_lock);
}

int pvfs_web_start(pvfs_web_server_t *srv, uint16_t port) {
    if (!srv) return -EINVAL;
    if (!srv->state_lock_init) {
        pthread_mutex_init(&srv->state_lock, NULL);
        srv->state_lock_init = true;
    }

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
    /* BUG-019: Join worker thread BEFORE closing listen_fd so TSan sees zero race on listen_fd */
    pthread_join(srv->thread, NULL);
    if (srv->listen_fd >= 0) {
        close(srv->listen_fd);
        srv->listen_fd = -1;
    }
    if (srv->state_lock_init) {
        pthread_mutex_destroy(&srv->state_lock);
        srv->state_lock_init = false;
    }
}

void pvfs_web_update_diag(pvfs_web_server_t *srv, const pvfs_diag_state_t *diag) {
    if (!srv || !diag) return;
    if (srv->state_lock_init) pthread_mutex_lock(&srv->state_lock);
    srv->diag = *diag;
    if (srv->state_lock_init) pthread_mutex_unlock(&srv->state_lock);
}
