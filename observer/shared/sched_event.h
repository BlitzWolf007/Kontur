#pragma once

#ifndef __VMLINUX_H__
#include <linux/types.h>
#endif

#define KONTUR_SCHED_NUM_DURATION_BUCKETS 5

typedef enum kontur_sched_event_type {
    KONTUR_SCHED_EVENT_RUNQ  = 0, /* time spent waiting in runqueue */
    KONTUR_SCHED_EVENT_ONCPU = 1, /* time spent running on CPU */
} kontur_sched_event_type_t;

typedef struct kontur_sched_stats {
    __u64 runq_hist[KONTUR_SCHED_NUM_DURATION_BUCKETS];
    __u64 oncpu_hist[KONTUR_SCHED_NUM_DURATION_BUCKETS];
    __u64 switches;
    __u64 preemptions;
    __u64 ringbuf_drops;
} kontur_sched_stats_t;

typedef struct kontur_sched_event {
    __u64 ts_ns;
    __u64 duration_ns;
    __u32 pid;
    __u32 tid;
    __u32 cpu;
    __u32 duration_bucket;
    __u8 type;      /* KONTUR_SCHED_EVENT_* */
    __u8 preempted; /* valid for KONTUR_SCHED_EVENT_ONCPU */
} kontur_sched_event_t;
