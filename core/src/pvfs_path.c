#include "pvfs_path.h"
#include <string.h>
#include <strings.h>

static inline char fold_char(char c, bool fold_lower) {
    if (fold_lower && c >= 'A' && c <= 'Z') {
        return (char)(c + 32);
    }
    return c;
}

static pvfs_status_t append_segment(
    char *out_buf,
    size_t out_cap,
    size_t *pos,
    const char *seg,
    size_t seg_len,
    bool fold_lower
) {
    if (seg_len == 0U || (seg_len == 1U && seg[0] == '.')) {
        return PVFS_OK;
    }
    if (seg_len == 2U && seg[0] == '.' && seg[1] == '.') {
        /* Pop last segment without escaping root "/" */
        if (*pos > 1U) {
            size_t p = *pos;
            while (p > 1U && out_buf[p - 1U] != '/') {
                p--;
            }
            if (p > 1U && out_buf[p - 1U] == '/') {
                p--;
            }
            *pos = (p == 0U) ? 1U : p;
        }
        return PVFS_OK;
    }

    size_t need_slash = (*pos > 1U) ? 1U : 0U;
    if (*pos + need_slash + seg_len + 1U > out_cap) {
        return PVFS_ERR_NAMETOOLONG;
    }
    if (need_slash) {
        out_buf[(*pos)++] = '/';
    }
    for (size_t i = 0; i < seg_len; ++i) {
        out_buf[(*pos)++] = fold_char(seg[i], fold_lower);
    }
    return PVFS_OK;
}

static pvfs_status_t feed_path(
    char *out_buf,
    size_t out_cap,
    size_t *pos,
    const char *src,
    bool fold_lower
) {
    const char *p = src;
    while (*p != '\0') {
        while (*p == '/') {
            p++;
        }
        if (*p == '\0') {
            break;
        }
        const char *start = p;
        while (*p != '\0' && *p != '/') {
            p++;
        }
        pvfs_status_t st = append_segment(out_buf, out_cap, pos, start, (size_t)(p - start), fold_lower);
        if (st != PVFS_OK) {
            return st;
        }
    }
    return PVFS_OK;
}

pvfs_status_t pvfs_path_normalize(
    const char *base_dir,
    const char *input_path,
    char *out_buf,
    size_t out_cap,
    size_t *out_len,
    bool fold_lower
) {
    if (!input_path || !out_buf || out_cap < 2U) {
        return PVFS_ERR_INVAL;
    }
    if (input_path[0] == '\0') {
        return PVFS_ERR_NOENT;
    }

    out_buf[0] = '/';
    size_t pos = 1U;

    if (input_path[0] != '/') {
        if (base_dir && base_dir[0] != '\0') {
            pvfs_status_t st = feed_path(out_buf, out_cap, &pos, base_dir, fold_lower);
            if (st != PVFS_OK) return st;
        }
    }

    pvfs_status_t st = feed_path(out_buf, out_cap, &pos, input_path, fold_lower);
    if (st != PVFS_OK) return st;

    out_buf[pos] = '\0';
    if (out_len) {
        *out_len = pos;
    }
    return PVFS_OK;
}

bool pvfs_path_is_managed(const char *norm_path) {
    if (!norm_path || norm_path[0] != '/') {
        return false;
    }
    if (strncasecmp(norm_path, "/app0", 5) == 0 && (norm_path[5] == '\0' || norm_path[5] == '/')) {
        return true;
    }
    if (strncasecmp(norm_path, "/patch0", 7) == 0 && (norm_path[7] == '\0' || norm_path[7] == '/')) {
        return true;
    }
    return false;
}

pvfs_status_t pvfs_path_parent(
    const char *norm_path,
    char *out_parent,
    size_t out_cap,
    size_t *out_len
) {
    if (!norm_path || !out_parent || out_cap < 2U || norm_path[0] != '/') {
        return PVFS_ERR_INVAL;
    }
    const char *last_slash = strrchr(norm_path, '/');
    if (!last_slash || last_slash == norm_path) {
        out_parent[0] = '/';
        out_parent[1] = '\0';
        if (out_len) *out_len = 1U;
        return PVFS_OK;
    }
    size_t len = (size_t)(last_slash - norm_path);
    if (len + 1U > out_cap) {
        return PVFS_ERR_NAMETOOLONG;
    }
    memcpy(out_parent, norm_path, len);
    out_parent[len] = '\0';
    if (out_len) *out_len = len;
    return PVFS_OK;
}

const char *pvfs_path_basename(const char *norm_path) {
    if (!norm_path) return "";
    const char *last_slash = strrchr(norm_path, '/');
    if (!last_slash) return norm_path;
    return (*(last_slash + 1) == '\0') ? "/" : (last_slash + 1);
}
