#pragma once

/*
 * Public page-fault event and statistics ABI shared by the BPF program and
 * the userspace observer. vmlinux.h provides integer types in BPF builds;
 * userspace builds get them from linux/types.h.
 */
#ifndef __VMLINUX_H__
#include <linux/types.h>
#endif

#include "hist.h"

#define KONTUR_PAGE_FAULT_NUM_DURATION_BUCKETS KONTUR_HIST_BUCKETS

typedef enum kontur_page_fault_kind {
    KONTUR_PAGE_FAULT_KIND_MINOR = 0,
    KONTUR_PAGE_FAULT_KIND_MAJOR = 1,
    KONTUR_PAGE_FAULT_KIND_UNCLASSIFIED = 2,
} kontur_page_fault_kind_t;

typedef struct kontur_page_fault_stats {
    __u64 faults;
    __u64 minor_faults;
    __u64 major_faults;
    __u64 unclassified_faults;
    __u64 duration_hist[KONTUR_PAGE_FAULT_NUM_DURATION_BUCKETS];
    __u64 tracking_failures;
    __u64 ringbuf_drops;
} kontur_page_fault_stats_t;

/* One record for each resolved tracked user-mode page fault. */
typedef struct kontur_page_fault_event {
    __u64 ts_ns;
    __u64 duration_ns;
    __u64 address;
    __u64 ip;
    __u64 error_code;
    __u32 pid;
    __u32 tid;
    __u32 duration_bucket;
    __u8 kind; /* KONTUR_PAGE_FAULT_KIND_* */
} kontur_page_fault_event_t;
