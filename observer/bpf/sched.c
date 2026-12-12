#include "common.h"
#include <bpf/bpf_tracing.h>
#include "sched_event.h"

/* Wakeup timestamp keyed by TID */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, __u32);
	__type(value, __u64);
} wakeup_ts SEC(".maps");

/* Switch-in timestamp keyed by TID */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, __u32);
	__type(value, __u64);
} oncpu_ts SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, kontur_sched_stats_t);
} sched_stats SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 21); /* 2 MiB */
} sched_events SEC(".maps");

static __always_inline kontur_sched_stats_t *this_cpu_sched_stats(void)
{
	__u32 zero = 0;
	return bpf_map_lookup_elem(&sched_stats, &zero);
}

static __always_inline void emit_sched_event(__u64 ts, __u64 duration,
					     __u32 pid, __u32 tid, __u32 bucket,
					     __u8 type, __u8 preempted)
{
	kontur_sched_event_t *ev =
		bpf_ringbuf_reserve(&sched_events, sizeof(*ev), 0);
	if (!ev) {
		kontur_sched_stats_t *st = this_cpu_sched_stats();
		if (st)
			st->ringbuf_drops++;
		return;
	}

	ev->ts_ns = ts;
	ev->duration_ns = duration;
	ev->pid = pid;
	ev->tid = tid;
	ev->cpu = bpf_get_smp_processor_id();
	ev->duration_bucket = bucket;
	ev->type = type;
	ev->preempted = preempted;

	bpf_ringbuf_submit(ev, 0);
}

static __always_inline int record_wakeup(struct task_struct *p)
{
	__u32 pid = p->tgid;
	__u32 tid = p->pid;

	if (pid == 0 || !should_track(pid))
		return 0;

	__u64 now = bpf_ktime_get_ns();
	bpf_map_update_elem(&wakeup_ts, &tid, &now, BPF_ANY);
	return 0;
}

SEC("tp_btf/sched_wakeup")
int BPF_PROG(handle_sched_wakeup, struct task_struct *p)
{
	return record_wakeup(p);
}

SEC("tp_btf/sched_wakeup_new")
int BPF_PROG(handle_sched_wakeup_new, struct task_struct *p)
{
	return record_wakeup(p);
}

SEC("tp_btf/sched_switch")
int BPF_PROG(handle_sched_switch, bool preempt, struct task_struct *prev,
	     struct task_struct *next)
{
	__u64 now = bpf_ktime_get_ns();
	kontur_sched_stats_t *st = this_cpu_sched_stats();

	/* 1. Outgoing thread: compute on-CPU runtime */
	__u32 prev_pid = prev->tgid;
	__u32 prev_tid = prev->pid;

	if (prev_pid != 0 && should_track(prev_pid)) {
		__u64 *start = bpf_map_lookup_elem(&oncpu_ts, &prev_tid);
		if (start) {
			__u64 duration = now > *start ? now - *start : 0;
			__u32 bucket = duration_bucket(duration);

			if (st) {
				st->oncpu_hist[bucket]++;
				st->switches++;
				if (preempt)
					st->preemptions++;
			}

			emit_sched_event(*start, duration, prev_pid, prev_tid,
					 bucket, KONTUR_SCHED_EVENT_ONCPU,
					 preempt ? 1 : 0);
			bpf_map_delete_elem(&oncpu_ts, &prev_tid);
		}

		/* If preempted, prev goes straight back to the runqueue without a wakeup */
		if (preempt)
			bpf_map_update_elem(&wakeup_ts, &prev_tid, &now,
					    BPF_ANY);
	}

	/* 2. Incoming thread: compute runqueue latency and start on-CPU timer */
	__u32 next_pid = next->tgid;
	__u32 next_tid = next->pid;

	if (next_pid != 0 && should_track(next_pid)) {
		__u64 *woke = bpf_map_lookup_elem(&wakeup_ts, &next_tid);
		if (woke) {
			__u64 runq_ns = now > *woke ? now - *woke : 0;
			__u32 bucket = duration_bucket(runq_ns);

			if (st)
				st->runq_hist[bucket]++;

			emit_sched_event(*woke, runq_ns, next_pid, next_tid,
					 bucket, KONTUR_SCHED_EVENT_RUNQ, 0);
			bpf_map_delete_elem(&wakeup_ts, &next_tid);
		}

		bpf_map_update_elem(&oncpu_ts, &next_tid, &now, BPF_ANY);
	}

	return 0;
}

/*
 * Cleanup
 */

SEC("tp_btf/sched_process_exit")
int BPF_PROG(handle_sched_exit, struct task_struct *p)
{
	__u32 tid = p->pid;
	bpf_map_delete_elem(&wakeup_ts, &tid);
	bpf_map_delete_elem(&oncpu_ts, &tid);
	return 0;
}
