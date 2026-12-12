#include "common.h"
#include "io_event.h"
#include <bpf/bpf_tracing.h>

/*
 * I/O syscall accounting for the native x86-64 syscall ABI.
 *
 * Bytes are taken from the successful syscall return value, so vectored I/O
 * is handled without walking user-provided iovec arrays.  The FD is retained
 * in the event stream as a process-local resource identifier; resolving it to
 * a path/socket identity is deliberately left to a userspace consumer.
 */

typedef struct kontur_inflight_io {
    __u64 start_ns;
    __s64 syscall_nr;
    __s32 fd;
    __u8 direction;
} kontur_inflight_io_t;

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 16384);
    __type(key, __u64); /* pid_tgid */
    __type(value, kontur_inflight_io_t);
} io_inflight SEC(".maps");

/* Per-process statistics (key: tgid), one copy per CPU. */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_HASH);
    __uint(max_entries, 4096);
    __type(key, __u32);
    __type(value, kontur_io_stats_t);
} io_stats_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 21); /* 2 MiB */
} io_events SEC(".maps");

KONTUR_STATS_FOR(io_stats_for, io_stats_map, kontur_io_stats_t)

/*
 * Syscall numbers from arch/x86/entry/syscalls/syscall_64.tbl.
 * Only calls whose return value represents transferred bytes are included.
 */
static __always_inline bool classify_io_syscall(__s64 nr, __u64 *args,
                                                __u8 *direction, __s32 *fd)
{
    switch (nr) {
    case 0:   /* read */
    case 17:  /* pread64 */
    case 19:  /* readv */
    case 45:  /* recvfrom */
    case 47:  /* recvmsg */
    case 295: /* preadv */
    case 327: /* preadv2 */
        *direction = KONTUR_IO_DIRECTION_READ;
        *fd = (__s32)args[0];
        return true;

    case 1:   /* write */
    case 18:  /* pwrite64 */
    case 20:  /* writev */
    case 44:  /* sendto */
    case 46:  /* sendmsg */
    case 296: /* pwritev */
    case 328: /* pwritev2 */
        *direction = KONTUR_IO_DIRECTION_WRITE;
        *fd = (__s32)args[0];
        return true;

    case 40:  /* sendfile: out_fd, in_fd, ... */
        *direction = KONTUR_IO_DIRECTION_WRITE;
        *fd = (__s32)args[0];
        return true;

    case 275: /* splice: fd_in, off_in, fd_out, ... */
        *direction = KONTUR_IO_DIRECTION_WRITE;
        *fd = (__s32)args[2];
        return true;

    case 276: /* tee: fd_in, fd_out, ... */
        *direction = KONTUR_IO_DIRECTION_WRITE;
        *fd = (__s32)args[1];
        return true;

    case 326: /* copy_file_range: fd_in, off_in, fd_out, ... */
        *direction = KONTUR_IO_DIRECTION_WRITE;
        *fd = (__s32)args[2];
        return true;

    default:
        return false;
    }
}

SEC("raw_tp/sys_enter")
int handle_io_sys_enter(struct bpf_raw_tracepoint_args *ctx)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = pid_tgid >> 32;

    if (!should_track(pid))
        return 0;

    struct pt_regs *regs = (struct pt_regs *)ctx->args[0];
    __u64 args[6] = {
        PT_REGS_PARM1_CORE_SYSCALL(regs),
        PT_REGS_PARM2_CORE_SYSCALL(regs),
        PT_REGS_PARM3_CORE_SYSCALL(regs),
        PT_REGS_PARM4_CORE_SYSCALL(regs),
        PT_REGS_PARM5_CORE_SYSCALL(regs),
        PT_REGS_PARM6_CORE_SYSCALL(regs),
    };

    __s64 syscall_nr = (__s64)ctx->args[1];
    kontur_inflight_io_t state = {};

    if (!classify_io_syscall(syscall_nr, args, &state.direction, &state.fd))
        return 0;

    state.start_ns = bpf_ktime_get_ns();
    state.syscall_nr = syscall_nr;

    if (bpf_map_update_elem(&io_inflight, &pid_tgid, &state, BPF_ANY) != 0) {
        kontur_io_stats_t *st = io_stats_for(pid);
        if (st)
            st->start_failures++;
    }

    return 0;
}

SEC("raw_tp/sys_exit")
int handle_io_sys_exit(struct bpf_raw_tracepoint_args *ctx)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = pid_tgid >> 32;

    if (!should_track(pid))
        return 0;

    kontur_inflight_io_t *state = bpf_map_lookup_elem(&io_inflight, &pid_tgid);
    if (!state)
        return 0;

    kontur_io_stats_t *st = io_stats_for(pid);
    __u64 now = bpf_ktime_get_ns();
    __u64 duration = now > state->start_ns ? now - state->start_ns : 0;
    __s64 ret = (__s64)ctx->args[1];

    if (st) {
        st->duration_hist[hist_bucket(duration)]++;
        if (ret < 0) {
            st->errors++;
        }

        /* Count completed attempts; only successful returns contribute bytes. */
        if (state->direction == KONTUR_IO_DIRECTION_READ) {
            st->read_operations++;
            if (ret > 0)
                st->read_bytes += (__u64)ret;
        } else {
            st->write_operations++;
            if (ret > 0)
                st->write_bytes += (__u64)ret;
        }
    }

    if (emit_io_events) {
        kontur_io_event_t *ev = bpf_ringbuf_reserve(&io_events, sizeof(*ev), 0);
        if (!ev) {
            if (st)
                st->ringbuf_drops++;
        } else {
            ev->ts_ns = state->start_ns;
            ev->duration_ns = duration;
            ev->bytes = ret > 0 ? (__u64)ret : 0;
            ev->pid = pid;
            ev->tid = (__u32)pid_tgid;
            ev->fd = state->fd;
            ev->syscall_nr = state->syscall_nr;
            ev->ret = ret;
            ev->direction = state->direction;
            bpf_ringbuf_submit(ev, 0);
        }
    }

    bpf_map_delete_elem(&io_inflight, &pid_tgid);
    return 0;
}

SEC("tracepoint/sched/sched_process_exit")
int handle_io_thread_exit(void *ctx)
{
    (void)ctx;
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    bpf_map_delete_elem(&io_inflight, &pid_tgid);
    return 0;
}
