#pragma once

/* vmlinux.h must precede libbpf headers because it supplies kernel types. */
#include "vmlinux.h"

#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>

#include "hist.h"

/*
 * Constants
 */

#define KONTUR_NSEC_PER_USEC 1000ULL
#define KONTUR_NSEC_PER_MSEC 1000000ULL

/*
 * Runtime configuration (set by userspace before load; defined in observer.c)
 */

/* Track every process (true) or only those listed in filtered_pids (false). */
extern const volatile bool track_all_pids;
/* Per-call events (ring buffers) are only emitted for calls at least this slow. */
extern const volatile __u64 event_min_ns;
/* Emit one ring-buffer event per scheduler on-CPU / runqueue stretch (very chatty). */
extern const volatile bool emit_sched_events;
/* Emit one ring-buffer event per read/write syscall (chatty; slow calls already
 * show up in the syscall ring). */
extern const volatile bool emit_io_events;

/*
 * PID tracking
 */

typedef struct kontur_filtered_pids_map {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, __u32);
    __type(value, __u8);
} kontur_filtered_pids_map_t;

extern kontur_filtered_pids_map_t filtered_pids SEC(".maps");

static __always_inline __u32 current_pid(void)
{
    return bpf_get_current_pid_tgid() >> 32;
}

static __always_inline __u32 current_tid(void)
{
    return (__u32)bpf_get_current_pid_tgid();
}

static __always_inline bool should_track(__u32 pid)
{
    if (track_all_pids)
        return true;

    return bpf_map_lookup_elem(&filtered_pids, &pid) != NULL;
}

/*
 * Per-process statistics: one PERCPU_HASH entry per tracked tgid.
 * Declares  type *fn(__u32 pid)  returning the (created on demand) entry.
 * The zero value lives in a global so it never touches the 512-byte BPF stack.
 */
#define KONTUR_STATS_FOR(fn, map, type)                                       \
    static const type fn##_zero;                                              \
    static __always_inline type *fn(__u32 pid)                                \
    {                                                                         \
        type *s = bpf_map_lookup_elem(&map, &pid);                            \
        if (s)                                                                \
            return s;                                                         \
        bpf_map_update_elem(&map, &pid, &fn##_zero, BPF_NOEXIST);             \
        return bpf_map_lookup_elem(&map, &pid);                               \
    }

/*
 * Duration buckets
 *
 * duration_bucket(): the five assignment buckets (kept for the event fields).
 * hist_bucket():     the 23-bucket 1-2-5 layout used by every histogram
 *                    (see shared/hist.h).
 */

static __always_inline __u32 duration_bucket(__u64 ns)
{
    if (ns < 10 * KONTUR_NSEC_PER_USEC)
        return 0;
    if (ns < 100 * KONTUR_NSEC_PER_USEC)
        return 1;
    if (ns < 1 * KONTUR_NSEC_PER_MSEC)
        return 2;
    if (ns < 10 * KONTUR_NSEC_PER_MSEC)
        return 3;
    return 4; /* >= 10ms */
}

static __always_inline __u32 hist_bucket(__u64 ns)
{
    if (ns < 10000ULL) {
        if (ns < 1000ULL) return 0;
        if (ns < 2000ULL) return 1;
        if (ns < 5000ULL) return 2;
        return 3;
    }
    if (ns < 1000000ULL) {
        if (ns < 20000ULL) return 4;
        if (ns < 50000ULL) return 5;
        if (ns < 100000ULL) return 6;
        if (ns < 200000ULL) return 7;
        if (ns < 500000ULL) return 8;
        return 9;
    }
    if (ns < 10000000ULL) {
        if (ns < 2000000ULL) return 10;
        if (ns < 5000000ULL) return 11;
        return 12;
    }
    if (ns < 20000000ULL) return 13;
    if (ns < 50000000ULL) return 14;
    if (ns < 100000000ULL) return 15;
    if (ns < 200000000ULL) return 16;
    if (ns < 500000000ULL) return 17;
    if (ns < 1000000000ULL) return 18;
    if (ns < 2000000000ULL) return 19;
    if (ns < 5000000000ULL) return 20;
    if (ns < 10000000000ULL) return 21;
    return 22;
}
