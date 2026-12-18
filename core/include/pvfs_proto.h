#pragma once
#include <stdint.h>
#include <stddef.h>

#define PVFS_UDP_MAGIC 0x544C5650U /* "PVLT" */
#define PVFS_UDP_PORT  9942U

typedef enum {
    PVFS_EV_OPEN     = 1,
    PVFS_EV_STAT     = 2,
    PVFS_EV_GETDENTS = 3,
    PVFS_EV_APR      = 4
} pvfs_event_op_t;

typedef enum {
    PVFS_RES_PASSTHROUGH = 0,
    PVFS_RES_REDIRECTED  = 1,
    PVFS_RES_INJECTED    = 2,
    PVFS_RES_WHITEOUT    = 3,
    PVFS_RES_NOT_FOUND   = 4,
    PVFS_RES_APR_BYPASS  = 5 /* Asset read via Kraken/APR hardware path (telemetry alert) */
} pvfs_event_result_t;

typedef struct {
    uint32_t magic;
    uint32_t seq;
    uint64_t timestamp_us;
    uint32_t tid;
    uint16_t latency_ns;
    uint16_t path_len;
    uint8_t  op;
    uint8_t  result;
    uint8_t  abi_profile;
    uint8_t  pad;
    char     path[256]; /* Wire length: offsetof(pvfs_telemetry_pkt_t, path) + path_len */
} pvfs_telemetry_pkt_t;

_Static_assert(offsetof(pvfs_telemetry_pkt_t, path) == 28, "telemetry header must be 28 bytes");
