#pragma once

/* vmlinux.h must precede libbpf headers because it supplies kernel types. */
#include "vmlinux.h"

#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>

/*
 * Constants
 */

#define KONTUR_NSEC_PER_USEC 1000ULL
#define KONTUR_NSEC_PER_MSEC 1000000ULL

/*
 * PID tracking
 */

extern const volatile bool track_all_pids;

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
 * Duration buckets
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
