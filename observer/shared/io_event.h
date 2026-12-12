#pragma once

/*
 * Public I/O event and statistics ABI shared by the BPF programs and the
 * userspace observer. vmlinux.h provides integer types in BPF builds;
 * userspace builds get them from linux/types.h.
 */
#ifndef __VMLINUX_H__
#include <linux/types.h>
#endif

#include "hist.h"

#define KONTUR_IO_NUM_DURATION_BUCKETS KONTUR_HIST_BUCKETS

typedef enum kontur_io_direction {
    KONTUR_IO_DIRECTION_READ = 0,
    KONTUR_IO_DIRECTION_WRITE = 1,
} kontur_io_direction_t;

typedef struct kontur_io_stats {
    __u64 read_bytes;
    __u64 write_bytes;
    __u64 read_operations;
    __u64 write_operations;
    __u64 errors;
    __u64 duration_hist[KONTUR_IO_NUM_DURATION_BUCKETS];
    __u64 start_failures;
    __u64 ringbuf_drops;
} kontur_io_stats_t;

/* One record for each completed tracked I/O syscall. */
typedef struct kontur_io_event {
    __u64 ts_ns;
    __u64 duration_ns;
    __u64 bytes;
    __u32 pid;
    __u32 tid;
    __s32 fd;
    __s64 syscall_nr;
    __s64 ret;
    __u8 direction; /* KONTUR_IO_DIRECTION_* */
} kontur_io_event_t;
