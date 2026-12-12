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

/* Why and since when a thread is off the CPU, keyed by TID */
typedef struct kontur_offcpu_state {
	__u64 ts;      /* switch-out time */
	__u8 blocked;  /* 1: went to sleep (waiting for event/IO/lock), 0: still runnable */
	__u8 woken;    /* 1: sleep time already accounted at wakeup */
} kontur_offcpu_state_t;

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, __u32);
	__type(value, kontur_offcpu_state_t);
} offcpu_state SEC(".maps");

/* Per-process statistics (key: tgid), one copy per CPU. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_HASH);
	__uint(max_entries, 4096);
	__type(key, __u32);
	__type(value, kontur_sched_stats_t);
} sched_stats SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 21); /* 2 MiB */
} sched_events SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 18); /* 256 KiB, thread start/exit only */
} thread_events SEC(".maps");

KONTUR_STATS_FOR(sched_stats_for, sched_stats, kontur_sched_stats_t)

/* Kernels before 5.14 call the field task_struct::state. */
struct task_struct___old {
	long state;
} __attribute__((preserve_access_index));

static __always_inline long task_state(struct task_struct *t)
{
	struct task_struct___old *old = (void *)t;

	if (bpf_core_field_exists(t->__state))
		return BPF_CORE_READ(t, __state);
	return BPF_CORE_READ(old, state);
}

static __always_inline void emit_sched_event(__u32 pid, __u64 ts, __u64 duration,
					     __u32 tid, __u32 bucket,
					     __u8 type, __u8 preempted)
{
	if (!emit_sched_events)
		return;

	kontur_sched_event_t *ev =
		bpf_ringbuf_reserve(&sched_events, sizeof(*ev), 0);
	if (!ev) {
		kontur_sched_stats_t *st = sched_stats_for(pid);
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

static __always_inline void emit_thread_event(__u32 pid, __u32 tid, __u32 type)
{
	kontur_thread_event_t *ev =
		bpf_ringbuf_reserve(&thread_events, sizeof(*ev), 0);
	if (!ev)
		return;

	ev->ts_ns = bpf_ktime_get_ns();
	ev->pid = pid;
	ev->tid = tid;
	ev->type = type;
	ev->_pad = 0;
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

	/* The thread was sleeping: the sleep ends now (what follows is runqueue wait). */
	kontur_offcpu_state_t *oc = bpf_map_lookup_elem(&offcpu_state, &tid);
	if (oc && oc->blocked && !oc->woken) {
		kontur_sched_stats_t *st = sched_stats_for(pid);
		if (st && now > oc->ts)
			st->offcpu_blocked_ns += now - oc->ts;
		oc->woken = 1;
	}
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

	/* 1. Outgoing thread: compute on-CPU runtime */
	__u32 prev_pid = prev->tgid;
	__u32 prev_tid = prev->pid;

	if (prev_pid != 0 && should_track(prev_pid)) {
		kontur_sched_stats_t *st = sched_stats_for(prev_pid);
		__u64 *start = bpf_map_lookup_elem(&oncpu_ts, &prev_tid);
		if (start) {
			__u64 duration = now > *start ? now - *start : 0;

			if (st) {
				st->oncpu_hist[hist_bucket(duration)]++;
				st->oncpu_ns += duration;
				st->switches++;
				if (preempt)
					st->preemptions++;
			}

			emit_sched_event(prev_pid, *start, duration, prev_tid,
					 duration_bucket(duration),
					 KONTUR_SCHED_EVENT_ONCPU,
					 preempt ? 1 : 0);
			bpf_map_delete_elem(&oncpu_ts, &prev_tid);
		}

		/*
		 * Why is it leaving? A non-zero state means it is going to sleep
		 * (blocked); state 0 means it is still runnable (preempted or
		 * sched_yield) and goes straight back to the runqueue without a wakeup.
		 */
		kontur_offcpu_state_t oc = {};
		oc.ts = now;
		oc.blocked = task_state(prev) != 0;
		bpf_map_update_elem(&offcpu_state, &prev_tid, &oc, BPF_ANY);

		if (!oc.blocked)
			bpf_map_update_elem(&wakeup_ts, &prev_tid, &now, BPF_ANY);
	}

	/* 2. Incoming thread: compute runqueue latency and start on-CPU timer */
	__u32 next_pid = next->tgid;
	__u32 next_tid = next->pid;

	if (next_pid != 0 && should_track(next_pid)) {
		kontur_sched_stats_t *st = sched_stats_for(next_pid);
		__u64 *woke = bpf_map_lookup_elem(&wakeup_ts, &next_tid);
		if (woke) {
			__u64 runq_ns = now > *woke ? now - *woke : 0;

			if (st) {
				st->runq_hist[hist_bucket(runq_ns)]++;
				st->runq_ns += runq_ns;
			}

			emit_sched_event(next_pid, *woke, runq_ns, next_tid,
					 duration_bucket(runq_ns),
					 KONTUR_SCHED_EVENT_RUNQ, 0);
			bpf_map_delete_elem(&wakeup_ts, &next_tid);
		}

		kontur_offcpu_state_t *oc = bpf_map_lookup_elem(&offcpu_state, &next_tid);
		if (oc) {
			__u64 off = now > oc->ts ? now - oc->ts : 0;

			if (st) {
				st->offcpu_hist[hist_bucket(off)]++;
				if (!oc->blocked)
					st->offcpu_runnable_ns += off;
				else if (!oc->woken)
					st->offcpu_blocked_ns += off; /* never saw the wakeup */
			}
			bpf_map_delete_elem(&offcpu_state, &next_tid);
		}

		bpf_map_update_elem(&oncpu_ts, &next_tid, &now, BPF_ANY);
	}

	return 0;
}

SEC("tp_btf/sched_migrate_task")
int BPF_PROG(handle_sched_migrate, struct task_struct *p, int dest_cpu)
{
	(void)dest_cpu;
	__u32 pid = p->tgid;

	if (pid == 0 || !should_track(pid))
		return 0;

	kontur_sched_stats_t *st = sched_stats_for(pid);
	if (st)
		st->migrations++;
	return 0;
}

/* A new thread of a tracked process (a fork of a whole new process has a new tgid). */
SEC("tp_btf/sched_process_fork")
int BPF_PROG(handle_sched_fork, struct task_struct *parent, struct task_struct *child)
{
	(void)parent;
	__u32 pid = child->tgid;

	if (pid == 0 || !should_track(pid))
		return 0;

	kontur_sched_stats_t *st = sched_stats_for(pid);
	if (st)
		st->threads_started++;
	emit_thread_event(pid, child->pid, KONTUR_THREAD_START);
	return 0;
}

/*
 * Cleanup (and thread exit accounting)
 */

SEC("tp_btf/sched_process_exit")
int BPF_PROG(handle_sched_exit, struct task_struct *p)
{
	__u32 pid = p->tgid;
	__u32 tid = p->pid;

	bpf_map_delete_elem(&wakeup_ts, &tid);
	bpf_map_delete_elem(&oncpu_ts, &tid);
	bpf_map_delete_elem(&offcpu_state, &tid);

	if (pid != 0 && should_track(pid)) {
		kontur_sched_stats_t *st = sched_stats_for(pid);
		if (st)
			st->threads_exited++;
		emit_thread_event(pid, tid, KONTUR_THREAD_EXIT);
	}
	return 0;
}
