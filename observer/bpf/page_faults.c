#include "common.h"
#include "page_fault_event.h"
#include <bpf/bpf_tracing.h>

/*
 * x86 user page-fault tracepoint context.  The first four fields are the
 * standard tracepoint header; the remaining fields match the
 * x86_exceptions trace event in include/asm/trace/exceptions.h.
 */
typedef struct kontur_page_fault_user_ctx {
    __u16 common_type;
    __u8 common_flags;
    __u8 common_preempt_count;
    __s32 common_pid;
    unsigned long address;
    unsigned long ip;
    unsigned long error_code;
} kontur_page_fault_user_ctx_t;

/* VM_FAULT_* values from include/linux/mm_types.h. */
#define KONTUR_VM_FAULT_MAJOR       0x000004U
#define KONTUR_VM_FAULT_ERROR_MASK  0x000073U
#define KONTUR_VM_FAULT_RETRY       0x000400U

typedef struct kontur_inflight_page_fault {
    __u64 start_ns;
    __u64 address;
    __u64 ip;
    __u64 error_code;
} kontur_inflight_page_fault_t;

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 16384);
    __type(key, __u64); /* pid_tgid */
    __type(value, kontur_inflight_page_fault_t);
} page_fault_inflight SEC(".maps");

/* Per-process statistics (key: tgid), one copy per CPU. */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_HASH);
    __uint(max_entries, 4096);
    __type(key, __u32);
    __type(value, kontur_page_fault_stats_t);
} page_fault_stats_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 21); /* 2 MiB */
} page_fault_events SEC(".maps");

KONTUR_STATS_FOR(page_fault_stats_for, page_fault_stats_map, kontur_page_fault_stats_t)

SEC("tracepoint/exceptions/page_fault_user")
int handle_user_page_fault(kontur_page_fault_user_ctx_t *ctx)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = pid_tgid >> 32;

    if (!should_track(pid))
        return 0;

    kontur_page_fault_stats_t *st = page_fault_stats_for(pid);
    if (st)
        st->faults++;

    /* A second fault on the same thread means the previous one was not paired. */
    if (bpf_map_lookup_elem(&page_fault_inflight, &pid_tgid) && st)
        st->unclassified_faults++;

    kontur_inflight_page_fault_t state = {
        .start_ns = bpf_ktime_get_ns(),
        .address = ctx->address,
        .ip = ctx->ip,
        .error_code = ctx->error_code,
    };

    if (bpf_map_update_elem(&page_fault_inflight, &pid_tgid, &state,
                            BPF_ANY) != 0) {
        if (st)
            st->tracking_failures++;
    }

    return 0;
}

/*
 * handle_mm_fault() returns VM_FAULT_MAJOR when the fault required storage
 * I/O.  Pairing it with the user-fault tracepoint gives us classification
 * without counting kernel-mode faults.  VM_FAULT_RETRY is not final: keep the
 * pending state until a retry resolves the same user fault.
 */
SEC("fexit/handle_mm_fault")
int BPF_PROG(handle_mm_fault_exit, struct vm_area_struct *vma,
             unsigned long address, unsigned int flags, vm_fault_t ret)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = pid_tgid >> 32;

    if (!should_track(pid))
        return 0;

    kontur_inflight_page_fault_t *state =
        bpf_map_lookup_elem(&page_fault_inflight, &pid_tgid);
    if (!state || state->address != address)
        return 0;

    if (ret & KONTUR_VM_FAULT_RETRY)
        return 0;

    __u64 now = bpf_ktime_get_ns();
    __u64 duration = now > state->start_ns ? now - state->start_ns : 0;
    __u32 bucket = duration_bucket(duration);
    __u8 kind = KONTUR_PAGE_FAULT_KIND_UNCLASSIFIED;
    kontur_page_fault_stats_t *st = page_fault_stats_for(pid);

    if (ret & KONTUR_VM_FAULT_MAJOR) {
        kind = KONTUR_PAGE_FAULT_KIND_MAJOR;
        if (st)
            st->major_faults++;
    } else if (!(ret & KONTUR_VM_FAULT_ERROR_MASK)) {
        kind = KONTUR_PAGE_FAULT_KIND_MINOR;
        if (st)
            st->minor_faults++;
    } else if (st) {
        st->unclassified_faults++;
    }

    if (st)
        st->duration_hist[hist_bucket(duration)]++;

    /* Events only for the interesting faults: major, or slow (>= event_min_ns). */
    if (kind == KONTUR_PAGE_FAULT_KIND_MAJOR || duration >= event_min_ns) {
        kontur_page_fault_event_t *ev =
            bpf_ringbuf_reserve(&page_fault_events, sizeof(*ev), 0);
        if (!ev) {
            if (st)
                st->ringbuf_drops++;
        } else {
            ev->ts_ns = state->start_ns;
            ev->duration_ns = duration;
            ev->address = state->address;
            ev->ip = state->ip;
            ev->error_code = state->error_code;
            ev->pid = pid;
            ev->tid = (__u32)pid_tgid;
            ev->duration_bucket = bucket;
            ev->kind = kind;
            bpf_ringbuf_submit(ev, 0);
        }
    }

    bpf_map_delete_elem(&page_fault_inflight, &pid_tgid);
    return 0;
}

SEC("tracepoint/sched/sched_process_exit")
int handle_page_fault_thread_exit(void *ctx)
{
    (void)ctx;
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = pid_tgid >> 32;
    kontur_inflight_page_fault_t *state =
        bpf_map_lookup_elem(&page_fault_inflight, &pid_tgid);

    if (state) {
        kontur_page_fault_stats_t *st = page_fault_stats_for(pid);
        if (st)
            st->unclassified_faults++;
        bpf_map_delete_elem(&page_fault_inflight, &pid_tgid);
    }

    return 0;
}
