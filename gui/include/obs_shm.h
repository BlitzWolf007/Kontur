/*
 * obs_shm.h - PLACEHOLDER shared-memory contract between the eBPF observer
 * (C, writer) and the ImGui dashboard (C++, reader).
 *
 * STATUS: DRAFT v0. Nothing here is final until both sides agree. When agreed,
 * move this file to a location both directories include (e.g. observer/) and
 * bump OBS_SHM_VERSION on every layout change.
 *
 * Rules that keep it safe to share between C and C++:
 *   - POD only, fixed-width integers, no pointers, no floats/doubles.
 *   - Everything is little-endian, native alignment (same host only).
 *   - Single writer (the observer), any number of read-only readers.
 *   - Lock-free: per-record seqlock + a global write sequence number.
 *
 * Time bases:
 *   - ts_ns is CLOCK_MONOTONIC (same clock as bpf_ktime_get_ns()).
 *   - wall_ts_s is CLOCK_REALTIME seconds (what the JSON "timestamp" holds).
 *
 * Counters/histograms in struct obs_interval describe ONE sampling interval
 * (a delta), except cpu_time_ms (cumulative) and rss_bytes (snapshot).
 */
#pragma once

#include <stdint.h>
#include <string.h>
#include <time.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/stat.h>

#ifdef __cplusplus
extern "C" {
#endif

#define OBS_SHM_NAME        "/obs_metrics"
#define OBS_SHM_MAGIC       0x4F42535F4D455452ULL /* "OBS_METR" */
#define OBS_SHM_VERSION     1u

#define OBS_RING_CAP        600u   /* intervals kept (10 min @ 1 Hz, all pids) */
#define OBS_EVENT_CAP       1024u  /* thread lifecycle events kept             */
#define OBS_COMM_LEN        16
#define OBS_LABEL_LEN       32
#define OBS_TOPN            8      /* per-syscall rows per interval            */

/* ---- Histograms --------------------------------------------------------- */
/*
 * All duration histograms share ONE bucket layout (1-2-5 steps). Bucket i
 * holds durations d with  upper[i-1] <= d < upper[i]  (lower bound 0 for i=0).
 * The last bucket is the overflow bucket (upper = UINT64_MAX).
 *
 * The 1-2-5 layout lines up exactly with the assignment's 5 required buckets:
 *   <10us  = buckets 0..3     <100us = 4..6     <1ms = 7..9
 *   <10ms  = 10..12           >=10ms = 13..22
 * so the required JSON line can be derived by summing ranges.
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

/* Reference bucket lookup (the eBPF side may use its own faster version). */
static inline uint32_t obs_hist_bucket(uint64_t ns)
{
	uint32_t i;
	for (i = 0; i < OBS_HIST_BUCKETS - 1; i++)
		if (ns < obs_hist_upper_ns[i])
			return i;
	return OBS_HIST_BUCKETS - 1;
}

/* ---- valid_mask bits ---------------------------------------------------- */
/*
 * The observer sets a bit only for metrics it really collects. The GUI greys
 * out panels whose bit is clear, so the dashboard works with the required
 * syscall-only observer and "lights up" as bonus features are implemented.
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
/* bit 12 is reserved (was "latency alert events"). Alerts are NOT produced by
 * the observer: the GUI builds and checks all alerts itself from the interval
 * records (see rules.cpp). The observer only has to publish measurements. */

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
	uint64_t lock;      /* seqlock (odd while being written); do not touch   */
	uint64_t seq;       /* global sequence number of this record             */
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
	OBS_EV_THREAD_EXIT  = 2
	/* 3 reserved (was latency alert; alerts live in the GUI now) */
};

struct obs_event {
	uint64_t lock;      /* seqlock                                           */
	uint64_t seq;
	uint64_t ts_ns;     /* CLOCK_MONOTONIC                                   */
	int32_t  pid;
	int32_t  tid;
	uint32_t type;      /* enum obs_event_type                               */
	uint32_t syscall_nr;     /* reserved, 0                                  */
	uint64_t duration_ns;    /* reserved, 0                                  */
	uint32_t flags;          /* reserved, 0                                  */
	uint32_t _pad;
};

/* ---- Segment layout ----------------------------------------------------- */

struct obs_header {
	uint64_t magic;         /* written LAST by writer init                   */
	uint32_t version;
	uint32_t header_size;
	uint32_t interval_size; /* sizeof(struct obs_interval)                   */
	uint32_t ring_cap;
	uint32_t event_size;    /* sizeof(struct obs_event)                      */
	uint32_t event_cap;
	uint32_t hist_buckets;
	uint32_t hist_kinds;
	int32_t  writer_pid;
	uint32_t _pad;
	uint64_t writer_epoch;  /* changes on every writer start (detect restart)*/
	uint64_t mono_to_wall_ns; /* realtime_ns - monotonic_ns at writer init   */
	uint64_t heartbeat_ns;  /* CLOCK_MONOTONIC of last publish               */
	uint64_t hist_upper_ns[OBS_HIST_BUCKETS];

	/* Hot counters on their own cache lines (avoid false sharing). */
	uint64_t write_seq __attribute__((aligned(64)));       /* intervals published */
	uint64_t event_write_seq __attribute__((aligned(64))); /* events published   */
};

struct obs_shm {
	struct obs_header   hdr;
	struct obs_interval ring[OBS_RING_CAP];
	struct obs_event    events[OBS_EVENT_CAP];
};

#ifdef __cplusplus
static_assert(sizeof(struct obs_syscall_entry) == 40, "obs_syscall_entry layout");
static_assert(sizeof(struct obs_event) == 56, "obs_event layout");
#else
_Static_assert(sizeof(struct obs_syscall_entry) == 40, "obs_syscall_entry layout");
_Static_assert(sizeof(struct obs_event) == 56, "obs_event layout");
#endif

/* ---- Helpers (header-only, usable from C and C++) ------------------------ */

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

/* WRITER: create/reset the segment. Returns mapping or NULL (errno set). */
static inline struct obs_shm *obs_shm_create(void)
{
	size_t len = sizeof(struct obs_shm);
	struct obs_shm *shm;
	int fd = shm_open(OBS_SHM_NAME, O_CREAT | O_RDWR, 0644);

	if (fd < 0)
		return NULL;
	if (ftruncate(fd, (off_t)len) < 0) {
		close(fd);
		return NULL;
	}
	shm = (struct obs_shm *)mmap(NULL, len, PROT_READ | PROT_WRITE,
				     MAP_SHARED, fd, 0);
	close(fd);
	if (shm == (struct obs_shm *)MAP_FAILED)
		return NULL;

	/* Invalidate for any attached reader, then rebuild. */
	__atomic_store_n(&shm->hdr.magic, 0, __ATOMIC_RELEASE);
	memset(shm, 0, len);
	shm->hdr.version = OBS_SHM_VERSION;
	shm->hdr.header_size = (uint32_t)sizeof(struct obs_header);
	shm->hdr.interval_size = (uint32_t)sizeof(struct obs_interval);
	shm->hdr.ring_cap = OBS_RING_CAP;
	shm->hdr.event_size = (uint32_t)sizeof(struct obs_event);
	shm->hdr.event_cap = OBS_EVENT_CAP;
	shm->hdr.hist_buckets = OBS_HIST_BUCKETS;
	shm->hdr.hist_kinds = OBS_H_KINDS;
	shm->hdr.writer_pid = (int32_t)getpid();
	shm->hdr.writer_epoch = obs_now_ns();
	shm->hdr.mono_to_wall_ns = obs_wall_ns() - obs_now_ns();
	shm->hdr.heartbeat_ns = obs_now_ns();
	memcpy(shm->hdr.hist_upper_ns, obs_hist_upper_ns, sizeof(obs_hist_upper_ns));
	__atomic_store_n(&shm->hdr.magic, OBS_SHM_MAGIC, __ATOMIC_RELEASE);
	return shm;
}

/* WRITER: remove the name (mappings stay valid for existing readers). */
static inline void obs_shm_destroy(struct obs_shm *shm)
{
	if (shm)
		munmap(shm, sizeof(*shm));
	shm_unlink(OBS_SHM_NAME);
}

/* READER: map read-only. Returns NULL if the segment does not exist (yet). */
static inline const struct obs_shm *obs_shm_open_ro(void)
{
	struct stat st;
	const struct obs_shm *shm;
	int fd = shm_open(OBS_SHM_NAME, O_RDONLY, 0);

	if (fd < 0)
		return NULL;
	if (fstat(fd, &st) < 0 || (size_t)st.st_size < sizeof(struct obs_shm)) {
		close(fd);
		return NULL;
	}
	shm = (const struct obs_shm *)mmap(NULL, sizeof(struct obs_shm),
					   PROT_READ, MAP_SHARED, fd, 0);
	close(fd);
	return shm == (const struct obs_shm *)MAP_FAILED ? NULL : shm;
}

/* READER: 1 if magic/version/sizes match this build. */
static inline int obs_shm_compatible(const struct obs_shm *shm)
{
	return __atomic_load_n(&shm->hdr.magic, __ATOMIC_ACQUIRE) == OBS_SHM_MAGIC &&
	       shm->hdr.version == OBS_SHM_VERSION &&
	       shm->hdr.interval_size == sizeof(struct obs_interval) &&
	       shm->hdr.event_size == sizeof(struct obs_event) &&
	       shm->hdr.ring_cap == OBS_RING_CAP &&
	       shm->hdr.event_cap == OBS_EVENT_CAP &&
	       shm->hdr.hist_buckets == OBS_HIST_BUCKETS &&
	       shm->hdr.hist_kinds == OBS_H_KINDS;
}

/*
 * WRITER: publish one interval record (rec->lock/seq are overwritten).
 * Seqlock protocol: lock odd while writing; write_seq released afterwards.
 */
static inline void obs_publish_interval(struct obs_shm *shm,
					const struct obs_interval *rec)
{
	uint64_t seq = shm->hdr.write_seq;
	struct obs_interval *slot = &shm->ring[seq % OBS_RING_CAP];
	uint64_t l = slot->lock;

	__atomic_store_n(&slot->lock, l + 1, __ATOMIC_RELAXED);
	__atomic_thread_fence(__ATOMIC_RELEASE);
	memcpy((char *)slot + sizeof(uint64_t), (const char *)rec + sizeof(uint64_t),
	       sizeof(*slot) - sizeof(uint64_t));
	slot->seq = seq;
	__atomic_store_n(&slot->lock, l + 2, __ATOMIC_RELEASE);
	shm->hdr.heartbeat_ns = obs_now_ns();
	__atomic_store_n(&shm->hdr.write_seq, seq + 1, __ATOMIC_RELEASE);
}

/* WRITER: publish one event. */
static inline void obs_publish_event(struct obs_shm *shm,
				     const struct obs_event *ev)
{
	uint64_t seq = shm->hdr.event_write_seq;
	struct obs_event *slot = &shm->events[seq % OBS_EVENT_CAP];
	uint64_t l = slot->lock;

	__atomic_store_n(&slot->lock, l + 1, __ATOMIC_RELAXED);
	__atomic_thread_fence(__ATOMIC_RELEASE);
	memcpy((char *)slot + sizeof(uint64_t), (const char *)ev + sizeof(uint64_t),
	       sizeof(*slot) - sizeof(uint64_t));
	slot->seq = seq;
	__atomic_store_n(&slot->lock, l + 2, __ATOMIC_RELEASE);
	__atomic_store_n(&shm->hdr.event_write_seq, seq + 1, __ATOMIC_RELEASE);
}

/* READER: copy record number `seq`. 0 = ok, -1 = overwritten/torn (skip it). */
static inline int obs_read_interval(const struct obs_shm *shm, uint64_t seq,
				    struct obs_interval *out)
{
	const struct obs_interval *slot = &shm->ring[seq % OBS_RING_CAP];
	uint64_t l1 = __atomic_load_n(&slot->lock, __ATOMIC_ACQUIRE);
	uint64_t l2;

	if (l1 & 1)
		return -1;
	memcpy(out, slot, sizeof(*out));
	__atomic_thread_fence(__ATOMIC_ACQUIRE);
	l2 = __atomic_load_n(&slot->lock, __ATOMIC_RELAXED);
	if (l1 != l2 || out->seq != seq)
		return -1;
	return 0;
}

static inline int obs_read_event(const struct obs_shm *shm, uint64_t seq,
				 struct obs_event *out)
{
	const struct obs_event *slot = &shm->events[seq % OBS_EVENT_CAP];
	uint64_t l1 = __atomic_load_n(&slot->lock, __ATOMIC_ACQUIRE);
	uint64_t l2;

	if (l1 & 1)
		return -1;
	memcpy(out, slot, sizeof(*out));
	__atomic_thread_fence(__ATOMIC_ACQUIRE);
	l2 = __atomic_load_n(&slot->lock, __ATOMIC_RELAXED);
	if (l1 != l2 || out->seq != seq)
		return -1;
	return 0;
}

#ifdef __cplusplus
}
#endif
