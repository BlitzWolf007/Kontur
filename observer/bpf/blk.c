#include "common.h"
#include "blk_event.h"
#include <bpf/bpf_tracing.h>

/*
 * Block-device request latency.
 *
 * block_rq_insert runs in the context of the process that submitted the
 * request, so that is where we learn who to blame. block_rq_issue marks the
 * moment the request goes to the device, block_rq_complete (possibly in an
 * interrupt, on any CPU) closes it. The request pointer is the key that
 * correlates the three; it is unique while the request is in flight.
 *
 * Requests submitted by untracked tasks (for example kernel writeback threads
 * flushing a tracked process's dirty pages) cannot be attributed and are not
 * counted.
 */

typedef struct kontur_blk_inflight {
	__u64 start_ns; /* insert time, moved to issue time by block_rq_issue */
	__u32 pid;
	__u32 _pad;
} kontur_blk_inflight_t;

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, __u64); /* struct request * */
	__type(value, kontur_blk_inflight_t);
} blk_inflight SEC(".maps");

/* Per-process statistics (key: tgid), one copy per CPU. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_HASH);
	__uint(max_entries, 4096);
	__type(key, __u32);
	__type(value, kontur_blk_stats_t);
} blk_stats_map SEC(".maps");

KONTUR_STATS_FOR(blk_stats_for, blk_stats_map, kontur_blk_stats_t)

SEC("tp_btf/block_rq_insert")
int BPF_PROG(handle_blk_insert, struct request *rq)
{
	__u32 pid = current_pid();

	if (pid == 0 || !should_track(pid))
		return 0;

	__u64 key = (__u64)rq;
	kontur_blk_inflight_t in = {};
	in.start_ns = bpf_ktime_get_ns();
	in.pid = pid;
	bpf_map_update_elem(&blk_inflight, &key, &in, BPF_ANY);
	return 0;
}

SEC("tp_btf/block_rq_issue")
int BPF_PROG(handle_blk_issue, struct request *rq)
{
	__u64 key = (__u64)rq;
	__u64 now = bpf_ktime_get_ns();
	kontur_blk_inflight_t *in = bpf_map_lookup_elem(&blk_inflight, &key);

	if (in) {
		in->start_ns = now;
		return 0;
	}

	/* No insert seen (for example the request bypassed the I/O scheduler). */
	__u32 pid = current_pid();
	if (pid == 0 || !should_track(pid))
		return 0;

	kontur_blk_inflight_t fresh = {};
	fresh.start_ns = now;
	fresh.pid = pid;
	bpf_map_update_elem(&blk_inflight, &key, &fresh, BPF_ANY);
	return 0;
}

SEC("tp_btf/block_rq_complete")
int BPF_PROG(handle_blk_complete, struct request *rq, blk_status_t error,
	     unsigned int nr_bytes)
{
	__u64 key = (__u64)rq;
	kontur_blk_inflight_t *in = bpf_map_lookup_elem(&blk_inflight, &key);

	if (!in)
		return 0;

	__u64 now = bpf_ktime_get_ns();
	__u64 duration = now > in->start_ns ? now - in->start_ns : 0;
	kontur_blk_stats_t *st = blk_stats_for(in->pid);

	if (st) {
		st->duration_hist[hist_bucket(duration)]++;
		st->requests++;
		st->bytes += nr_bytes;
		st->total_ns += duration;
		if (error)
			st->errors++;
	}

	bpf_map_delete_elem(&blk_inflight, &key);
	return 0;
}
