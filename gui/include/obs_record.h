/*
 * obs_record.h - the measurement records the dashboard works with.
 *
 * The eBPF collector (src/collector/) turns kernel counters into one
 * obs_interval per observed process per sampling interval, and obs_event
 * records for individual happenings (thread start/exit, slow syscalls, ...).
 * Everything downstream (MetricStore, rules, diagnosis, panels) reads these.
 * There is no shared memory or other IPC: producer and consumer live in the
 * same process.
 *
 * Time bases:
 *   - ts_ns is CLOCK_MONOTONIC (same clock as bpf_ktime_get_ns()).
 *   - wall_ts_s is CLOCK_REALTIME seconds.
 *
 * Counters/histograms in struct obs_interval describe ONE sampling interval
 * (a delta), except cpu_time_ms (cumulative) and rss_bytes (snapshot).
 */
#pragma once

#include <stdint.h>
#include <string.h>
#include <time.h>

#define OBS_COMM_LEN        16
#define OBS_LABEL_LEN       32
#define OBS_TOPN            8      /* per-syscall rows per interval            */

/* ---- Histograms --------------------------------------------------------- */
/*
 * All duration histograms share ONE bucket layout (1-2-5 steps), identical to
 * observer/shared/hist.h. Bucket i holds durations d with
 * upper[i-1] <= d < upper[i] (lower bound 0 for i=0). The last bucket is the
 * overflow bucket (upper = UINT64_MAX).
 *
 * The 1-2-5 layout lines up exactly with the assignment's 5 required buckets:
 *   <10us  = buckets 0..3     <100us = 4..6     <1ms = 7..9
 *   <10ms  = 10..12           >=10ms = 13..22
 */
#define OBS_HIST_BUCKETS    23u

enum obs_hist_kind {
	OBS_H_SYSCALL = 0,  /* syscall duration (entry -> exit)                 */
	OBS_H_RUNNABLE,     /* runnable delay: ready but waiting for a CPU      */
	OBS_H_OFFCPU,       /* off-CPU duration (switched out -> in)            */
	OBS_H_IO,           /* read/write operation duration                    */
	OBS_H_PAGEFAULT,    /* page fault handling time                         */
	OBS_H_BLOCKIO,      /* block request issue -> completion                */
	OBS_H_KINDS
};

static const uint64_t obs_hist_upper_ns[OBS_HIST_BUCKETS] = {
	1000ULL,        2000ULL,        5000ULL,         /* <1us <2us <5us     */
	10000ULL,       20000ULL,       50000ULL,        /* <10us <20us <50us  */
	100000ULL,      200000ULL,      500000ULL,       /* <100us ...         */
	1000000ULL,     2000000ULL,     5000000ULL,      /* <1ms ...           */
	10000000ULL,    20000000ULL,    50000000ULL,     /* <10ms ...          */
	100000000ULL,   200000000ULL,   500000000ULL,    /* <100ms ...         */
	1000000000ULL,  2000000000ULL,  5000000000ULL,   /* <1s ...            */
	10000000000ULL,                                  /* <10s               */
	UINT64_MAX                                       /* overflow           */
};

/* ---- valid_mask bits ---------------------------------------------------- */
/*
 * A bit is set only for metrics that are really collected. The GUI greys out
 * panels whose bit is clear, so a probe that failed to attach (older kernel,
 * missing tracepoint) simply makes its panels unavailable.
 */
#define OBS_V_SYSCALL       (1ULL << 0)  /* syscall_* + OBS_H_SYSCALL      */
#define OBS_V_CPU           (1ULL << 1)  /* cpu_time_ms, cpu_percent_x100  */
#define OBS_V_RSS           (1ULL << 2)  /* rss_bytes                      */
#define OBS_V_CTXSW         (1ULL << 3)  /* ctx_switches                   */
#define OBS_V_MIGRATION     (1ULL << 4)  /* cpu_migrations                 */
#define OBS_V_RUNNABLE      (1ULL << 5)  /* runnable_delay_ns + hist       */
#define OBS_V_OFFCPU        (1ULL << 6)  /* off_cpu_* + hist               */
#define OBS_V_PAGEFAULT     (1ULL << 7)  /* page_faults_* + hist           */
#define OBS_V_SYSCALL_TOP   (1ULL << 8)  /* top[] per-syscall table        */
#define OBS_V_IO            (1ULL << 9)  /* read/write bytes+ops + hist    */
#define OBS_V_BLOCKIO       (1ULL << 10) /* block_io_requests + hist       */
#define OBS_V_THREADS       (1ULL << 11) /* thread counts + events         */

enum obs_role { OBS_ROLE_UNKNOWN = 0, OBS_ROLE_PRODUCER = 1, OBS_ROLE_CONSUMER = 2 };

/* ---- Records ------------------------------------------------------------ */

struct obs_syscall_entry {
	uint32_t nr;        /* x86_64 syscall number (0 = unused row)           */
	uint32_t _pad;
	uint64_t count;
	uint64_t total_ns;
	uint64_t max_ns;
	uint64_t errors;
};

/* One record per observed process per sampling interval. */
struct obs_interval {
	uint64_t seq;       /* running number of this record (all targets)       */
	uint64_t ts_ns;     /* CLOCK_MONOTONIC, end of interval                  */
	uint64_t wall_ts_s; /* CLOCK_REALTIME seconds                            */
	uint64_t interval_ns; /* real length of the interval                     */
	uint64_t valid_mask;  /* OBS_V_* bits                                    */

	int32_t  pid;
	uint32_t role;      /* enum obs_role                                     */
	char     comm[OBS_COMM_LEN];
	char     label[OBS_LABEL_LEN]; /* free text e.g. "market-data/shm"       */

	/* syscalls (required part) */
	uint64_t syscall_count;
	uint64_t syscall_errors;
	uint64_t syscall_unmatched;
	uint64_t syscall_start_failures;
	uint64_t syscall_total_ns;      /* sum of durations, all threads         */

	/* CPU / scheduler */
	uint64_t cpu_time_ms;           /* CUMULATIVE                            */
	uint32_t cpu_percent_x100;      /* 1234 = 12.34 %, can exceed 100 (SMP)  */
	uint32_t threads_alive;
	uint64_t ctx_switches;
	uint64_t cpu_migrations;
	uint64_t runnable_delay_ns;     /* total runnable wait this interval     */
	uint64_t off_cpu_runnable_ns;   /* switched out, still runnable          */
	uint64_t off_cpu_blocked_ns;    /* switched out, waiting for event/IO    */

	/* memory */
	uint64_t rss_bytes;             /* SNAPSHOT                              */
	uint64_t page_faults_minor;
	uint64_t page_faults_major;

	/* I/O */
	uint64_t read_bytes;
	uint64_t write_bytes;
	uint64_t read_ops;
	uint64_t write_ops;
	uint64_t io_errors;
	uint64_t block_io_requests;

	/* thread lifecycle counters for this interval */
	uint32_t threads_started;
	uint32_t threads_exited;

	uint64_t hist[OBS_H_KINDS][OBS_HIST_BUCKETS];

	uint32_t top_n;                 /* valid rows in top[]                   */
	uint32_t _pad2;
	struct obs_syscall_entry top[OBS_TOPN];
};

enum obs_event_type {
	OBS_EV_THREAD_START = 1,
	OBS_EV_THREAD_EXIT  = 2,
	OBS_EV_SLOW_SYSCALL = 3,   /* syscall_nr, duration_ns; flags bit0 = failed */
	OBS_EV_PAGE_FAULT   = 4    /* duration_ns; flags bit1 = major fault        */
};

#define OBS_EVF_FAILED      (1u << 0)
#define OBS_EVF_MAJOR       (1u << 1)

/* One discrete happening (not a 1 Hz aggregate). */
struct obs_event {
	uint64_t seq;
	uint64_t ts_ns;     /* CLOCK_MONOTONIC                                   */
	int32_t  pid;
	int32_t  tid;
	uint32_t type;      /* enum obs_event_type                               */
	uint32_t syscall_nr;     /* OBS_EV_SLOW_SYSCALL                          */
	uint64_t duration_ns;    /* OBS_EV_SLOW_SYSCALL / OBS_EV_PAGE_FAULT      */
	uint32_t flags;          /* OBS_EVF_*                                    */
	uint32_t _pad;
};

/* ---- Helpers ------------------------------------------------------------ */

static inline uint64_t obs_now_ns(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static inline uint64_t obs_wall_ns(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_REALTIME, &ts);
	return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

/* Index of the histogram bucket a duration falls into. */
static inline uint32_t obs_hist_bucket(uint64_t ns)
{
	uint32_t i;
	for (i = 0; i < OBS_HIST_BUCKETS - 1; i++)
		if (ns < obs_hist_upper_ns[i])
			return i;
	return OBS_HIST_BUCKETS - 1;
}
