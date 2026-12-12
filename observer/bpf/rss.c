#include "common.h"
#include <bpf/bpf_tracing.h>

/*
 * Resident memory (RSS) without /proc.
 *
 * The kernel keeps per-mm page counters (file, anonymous, shmem). We read them
 * whenever a thread of a tracked process is switched out and remember the
 * latest total (in pages) per process. Userspace multiplies by the page size.
 *
 * The counters are percpu_counters: the value read here can be off by up to a
 * few hundred KiB per CPU (updates are batched). That is fine for a snapshot.
 * A process that never gets switched out keeps its last reported value.
 */

enum { RSS_FILE = 0, RSS_ANON = 1, RSS_SHMEM = 3 };

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, __u32);   /* tgid */
	__type(value, __u64); /* resident pages */
} rss_by_pid SEC(".maps");

static __always_inline __s64 rss_counter(struct mm_struct *mm, int member)
{
	__s64 v = 0;

	switch (member) {
	case RSS_FILE:
		bpf_core_read(&v, sizeof(v), &mm->rss_stat[RSS_FILE].count);
		break;
	case RSS_ANON:
		bpf_core_read(&v, sizeof(v), &mm->rss_stat[RSS_ANON].count);
		break;
	default:
		bpf_core_read(&v, sizeof(v), &mm->rss_stat[RSS_SHMEM].count);
		break;
	}
	return v > 0 ? v : 0;
}

SEC("tp_btf/sched_switch")
int BPF_PROG(handle_rss_sample, bool preempt, struct task_struct *prev,
	     struct task_struct *next)
{
	__u32 pid = prev->tgid;

	if (!should_track(pid))
		return 0;

	struct mm_struct *mm = prev->mm;
	if (!mm)
		return 0; /* kernel thread */

	__u64 pages = rss_counter(mm, RSS_FILE) + rss_counter(mm, RSS_ANON) +
		      rss_counter(mm, RSS_SHMEM);
	bpf_map_update_elem(&rss_by_pid, &pid, &pages, BPF_ANY);
	return 0;
}
