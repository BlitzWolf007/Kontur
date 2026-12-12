#pragma once

#ifndef __VMLINUX_H__
#include <linux/types.h>
#endif

#include "hist.h"

#define KONTUR_BLK_NUM_DURATION_BUCKETS KONTUR_HIST_BUCKETS

/*
 * Block-device request statistics per process. A request is attributed to the
 * process that submitted it (block_rq_insert runs in the submitter's context).
 * Requests whose submitter is not a tracked process are not counted.
 */
typedef struct kontur_blk_stats {
    __u64 duration_hist[KONTUR_BLK_NUM_DURATION_BUCKETS]; /* issue -> completion */
    __u64 requests;
    __u64 bytes;
    __u64 errors;
    __u64 total_ns;
} kontur_blk_stats_t;
