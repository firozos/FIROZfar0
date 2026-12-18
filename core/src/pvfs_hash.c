#include "pvfs_hash.h"
#include <string.h>

static const uint64_t PRIME64_1 = 11400714785074694791ULL;
static const uint64_t PRIME64_2 = 14029467366897019727ULL;
static const uint64_t PRIME64_3 =  1609587929392839161ULL;
static const uint64_t PRIME64_4 =  9650029242287828579ULL;
static const uint64_t PRIME64_5 =  2870177450012600261ULL;

static inline uint64_t rotl64(uint64_t x, int r) {
    return (x << r) | (x >> (64 - r));
}

static inline uint64_t read64_le(const uint8_t *p) {
    uint64_t v = 0;
    memcpy(&v, p, sizeof(v));
    return v;
}

static inline uint32_t read32_le(const uint8_t *p) {
    uint32_t v = 0;
    memcpy(&v, p, sizeof(v));
    return v;
}

static inline uint64_t xxh64_round(uint64_t acc, uint64_t input) {
    acc += input * PRIME64_2;
    acc = rotl64(acc, 31);
    acc *= PRIME64_1;
    return acc;
}

static inline uint64_t xxh64_merge_round(uint64_t acc, uint64_t val) {
    val = xxh64_round(0, val);
    acc ^= val;
    acc = acc * PRIME64_1 + PRIME64_4;
    return acc;
}

static inline uint64_t xxh64_avalanche(uint64_t h) {
    h ^= h >> 33;
    h *= PRIME64_2;
    h ^= h >> 29;
    h *= PRIME64_3;
    h ^= h >> 32;
    return h;
}

uint64_t pvfs_xxh64(const void *data, size_t len, uint64_t seed) {
    const uint8_t *p = (const uint8_t *)data;
    const uint8_t *end = p + len;
    uint64_t h64;

    if (len >= 32U) {
        const uint8_t *limit = end - 32U;
        uint64_t v1 = seed + PRIME64_1 + PRIME64_2;
        uint64_t v2 = seed + PRIME64_2;
        uint64_t v3 = seed + 0;
        uint64_t v4 = seed - PRIME64_1;

        do {
            v1 = xxh64_round(v1, read64_le(p));      p += 8;
            v2 = xxh64_round(v2, read64_le(p));      p += 8;
            v3 = xxh64_round(v3, read64_le(p));      p += 8;
            v4 = xxh64_round(v4, read64_le(p));      p += 8;
        } while (p <= limit);

        h64 = rotl64(v1, 1) + rotl64(v2, 7) + rotl64(v3, 12) + rotl64(v4, 18);
        h64 = xxh64_merge_round(h64, v1);
        h64 = xxh64_merge_round(h64, v2);
        h64 = xxh64_merge_round(h64, v3);
        h64 = xxh64_merge_round(h64, v4);
    } else {
        h64 = seed + PRIME64_5;
    }

    h64 += (uint64_t)len;

    while (p + 8 <= end) {
        uint64_t k1 = xxh64_round(0, read64_le(p));
        h64 ^= k1;
        h64 = rotl64(h64, 27) * PRIME64_1 + PRIME64_4;
        p += 8;
    }

    if (p + 4 <= end) {
        h64 ^= (uint64_t)read32_le(p) * PRIME64_1;
        h64 = rotl64(h64, 23) * PRIME64_2 + PRIME64_3;
        p += 4;
    }

    while (p < end) {
        h64 ^= (uint64_t)(*p) * PRIME64_5;
        h64 = rotl64(h64, 11) * PRIME64_1;
        p++;
    }

    return xxh64_avalanche(h64);
}

uint64_t pvfs_xxh64_ci(const char *str, size_t len, uint64_t seed) {
    /* Stack buffer for fast path (paths are <= PVFS_MAX_PATH = 1024). */
    uint8_t buf[1024];
    if (len <= sizeof(buf)) {
        for (size_t i = 0; i < len; ++i) {
            uint8_t c = (uint8_t)str[i];
            buf[i] = (c >= 'A' && c <= 'Z') ? (uint8_t)(c + 32U) : c;
        }
        return pvfs_xxh64(buf, len, seed);
    }
    /* Fallback for unusually long strings: streaming fold byte-by-byte. */
    uint64_t h64 = seed + PRIME64_5 + (uint64_t)len;
    for (size_t i = 0; i < len; ++i) {
        uint8_t c = (uint8_t)str[i];
        if (c >= 'A' && c <= 'Z') c = (uint8_t)(c + 32U);
        h64 ^= (uint64_t)c * PRIME64_5;
        h64 = rotl64(h64, 11) * PRIME64_1;
    }
    return xxh64_avalanche(h64);
}
