#include "common.h"
#include "syscall_event.h"
#include <bpf/bpf_tracing.h>

/**
 * In-flight syscall state.
 */

typedef struct kontur_inflight_syscall {
    __u64 start_ns;
    __s64 syscall_nr;
    __u64 args[6];
} kontur_inflight_syscall_t;

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);
    __type(key, __u64);
    __type(value, kontur_inflight_syscall_t);
} inflight SEC(".maps");

/**
 * Completed syscall events.
 */

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, kontur_syscall_stats_t);
} stats SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 21); /* 2 MiB */
} syscall_events SEC(".maps");

/**
 * Helpers
 */

static __always_inline kontur_syscall_stats_t *this_cpu_stats(void)
{
    __u32 zero = 0;
    return bpf_map_lookup_elem(&stats, &zero);
}

/**
 * Tracing
 */

SEC("raw_tp/sys_enter")
int handle_sys_enter(struct bpf_raw_tracepoint_args *ctx)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = pid_tgid >> 32;

    if (!should_track(pid))
        return 0;

    struct pt_regs *regs = (struct pt_regs *)ctx->args[0];
    kontur_inflight_syscall_t state = {};

    state.start_ns   = bpf_ktime_get_ns();
    state.syscall_nr = (__s64)ctx->args[1];

    state.args[0] = PT_REGS_PARM1_CORE_SYSCALL(regs);
    state.args[1] = PT_REGS_PARM2_CORE_SYSCALL(regs);
    state.args[2] = PT_REGS_PARM3_CORE_SYSCALL(regs);
    state.args[3] = PT_REGS_PARM4_CORE_SYSCALL(regs);
    state.args[4] = PT_REGS_PARM5_CORE_SYSCALL(regs);
    state.args[5] = PT_REGS_PARM6_CORE_SYSCALL(regs);

    if (bpf_map_update_elem(&inflight, &pid_tgid, &state, BPF_ANY) != 0) {
        kontur_syscall_stats_t *st = this_cpu_stats();
        if (st)
            st->start_failures++;
    }
    return 0;
}

SEC("raw_tp/sys_exit")
int handle_sys_exit(struct bpf_raw_tracepoint_args *ctx)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = pid_tgid >> 32;

    if (!should_track(pid))
        return 0;

    kontur_syscall_stats_t *st = this_cpu_stats();
    kontur_inflight_syscall_t *state = bpf_map_lookup_elem(&inflight, &pid_tgid);
    if (!state) {
        if (st)
            st->unmatched_exits++;
        return 0;
    }

    __u64 now = bpf_ktime_get_ns();
    __u64 duration = now > state->start_ns ? now - state->start_ns : 0;
    __u32 bucket = duration_bucket(duration);
    __s64 ret = (__s64)ctx->args[1];

    if (st) {
        st->duration_hist[bucket]++;
        if (ret < 0)
            st->errors++;
    }

    kontur_syscall_event_t *ev = bpf_ringbuf_reserve(&syscall_events, sizeof(*ev), 0);
    if (!ev) {
        if (st)
            st->ringbuf_drops++;
        bpf_map_delete_elem(&inflight, &pid_tgid);
        return 0;
    }

    ev->ts_ns           = state->start_ns;
    ev->duration_ns     = duration;
    ev->pid             = pid;
    ev->tid             = (__u32)pid_tgid;
    ev->syscall_nr      = state->syscall_nr;
    ev->ret             = ret;

    __builtin_memcpy(ev->args, state->args, sizeof(ev->args));

    bpf_ringbuf_submit(ev, 0);
    bpf_map_delete_elem(&inflight, &pid_tgid);
    return 0;
}

/**
 * Cleanup
 */

SEC("tracepoint/sched/sched_process_exit")
int handle_thread_exit(void *ctx)
{
    (void)ctx;
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    bpf_map_delete_elem(&inflight, &pid_tgid);
    return 0;
}
