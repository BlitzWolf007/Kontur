#pragma once

#ifndef __VMLINUX_H__
#include <linux/types.h>
#endif

#include "hist.h"

#define KONTUR_SCHED_NUM_DURATION_BUCKETS KONTUR_HIST_BUCKETS

typedef enum kontur_sched_event_type {
    KONTUR_SCHED_EVENT_RUNQ  = 0, /* time spent waiting in runqueue */
    KONTUR_SCHED_EVENT_ONCPU = 1, /* time spent running on CPU */
} kontur_sched_event_type_t;

/* Per-process scheduler statistics. All fields are __u64 counters. */
typedef struct kontur_sched_stats {
    __u64 runq_hist[KONTUR_SCHED_NUM_DURATION_BUCKETS];    /* ready, waiting for a CPU */
    __u64 oncpu_hist[KONTUR_SCHED_NUM_DURATION_BUCKETS];   /* one on-CPU stretch */
    __u64 offcpu_hist[KONTUR_SCHED_NUM_DURATION_BUCKETS];  /* switched out -> switched in */
    __u64 runq_ns;             /* total time threads were runnable but not running */
    __u64 oncpu_ns;            /* total on-CPU time (CPU time) */
    __u64 offcpu_blocked_ns;   /* switched out sleeping: waiting for event/IO/lock */
    __u64 offcpu_runnable_ns;  /* switched out but still runnable (preempted/yield) */
    __u64 switches;
    __u64 preemptions;
    __u64 migrations;
    __u64 threads_started;
    __u64 threads_exited;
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

/* Thread lifecycle (sched_process_fork for new threads, sched_process_exit). */
typedef enum kontur_thread_event_type {
    KONTUR_THREAD_START = 1,
    KONTUR_THREAD_EXIT  = 2,
} kontur_thread_event_type_t;

typedef struct kontur_thread_event {
    __u64 ts_ns;
    __u32 pid;  /* tgid */
    __u32 tid;
    __u32 type; /* KONTUR_THREAD_* */
    __u32 _pad;
} kontur_thread_event_t;
