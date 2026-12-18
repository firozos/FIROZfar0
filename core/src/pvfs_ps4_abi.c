#include "pvfs_ps4_abi.h"
#include <string.h>

static uint32_t rd32_le(const uint8_t *p) {
    uint32_t v = 0;
    memcpy(&v, p, sizeof(v));
    return v;
}

static uint16_t rd16_le(const uint8_t *p) {
    uint16_t v = 0;
    memcpy(&v, p, sizeof(v));
    return v;
}

/*
 * Parses Sony PSF/SFO binary header (magic "\x00PSF") and extracts TITLE_ID (e.g. CUSA00419).
 * Strictly bounds-checked against len (fuzz-safe, zero malloc).
 */
bool pvfs_parse_title_id_from_sfo(const uint8_t *sfo_buf, size_t len, char *out_id, size_t out_cap) {
    if (!sfo_buf || !out_id || out_cap < 10U || len < 20U) return false;
    if (sfo_buf[0] != 0x00 || sfo_buf[1] != 'P' || sfo_buf[2] != 'S' || sfo_buf[3] != 'F') {
        return false;
    }

    uint32_t key_table_off  = rd32_le(sfo_buf + 8U);
    uint32_t data_table_off = rd32_le(sfo_buf + 12U);
    uint32_t entry_count    = rd32_le(sfo_buf + 16U);

    if (entry_count > 1024U || (size_t)20U + (size_t)entry_count * 16U > len) {
        return false;
    }

    for (uint32_t i = 0; i < entry_count; ++i) {
        const uint8_t *ent = sfo_buf + 20U + (size_t)i * 16U;
        uint16_t key_off  = rd16_le(ent + 0U);
        uint32_t data_len = rd32_le(ent + 4U);
        uint32_t data_off = rd32_le(ent + 12U);

        size_t abs_key  = (size_t)key_table_off + (size_t)key_off;
        size_t abs_data = (size_t)data_table_off + (size_t)data_off;
        if (abs_key + 9U > len || abs_data >= len) continue;

        if (strncmp((const char *)(sfo_buf + abs_key), "TITLE_ID", 9U) == 0) {
            size_t avail = len - abs_data;
            size_t copy_n = (data_len < avail) ? (size_t)data_len : avail;
            if (copy_n >= out_cap) copy_n = out_cap - 1U;
            size_t j = 0;
            while (j < copy_n && sfo_buf[abs_data + j] != '\0') {
                out_id[j] = (char)sfo_buf[abs_data + j];
                j++;
            }
            out_id[j] = '\0';
            return (j >= 9U);
        }
    }
    return false;
}

bool pvfs_parse_title_id_from_json(const char *json_buf, size_t len, char *out_id, size_t out_cap) {
    if (!json_buf || !out_id || out_cap < 10U || len < 16U) return false;
    const char *needle = "\"titleId\"";
    size_t nlen = strlen(needle);

    for (size_t i = 0; i + nlen < len; ++i) {
        if (memcmp(json_buf + i, needle, nlen) == 0) {
            size_t p = i + nlen;
            while (p < len && (json_buf[p] == ' ' || json_buf[p] == '\t' || json_buf[p] == ':')) p++;
            if (p < len && json_buf[p] == '"') {
                p++;
                size_t j = 0;
                while (p < len && json_buf[p] != '"' && j + 1U < out_cap) {
                    out_id[j++] = json_buf[p++];
                }
                out_id[j] = '\0';
                return (j >= 9U);
            }
        }
    }
    return false;
}
