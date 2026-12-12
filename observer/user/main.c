/*
 * observer - per-process kernel-side observer (eBPF + libbpf).
 *
 *   observer [options] PID [PID...]
 *
 * Loads the programs from ../bpf, attaches them, and once per interval prints
 * one JSON line per observed process (required syscall statistics plus the
 * extra metrics from observer/README.md). Individual happenings (thread
 * start/exit, slow syscalls, slow page faults) are printed as they occur as
 * lines with a different "event" value.
 *
 * Needs root (or CAP_BPF + CAP_PERFMON + CAP_SYS_RESOURCE).
 */
#define _GNU_SOURCE
#include <errno.h>
#include <getopt.h>
#include <limits.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <time.h>
#include <unistd.h>
#include <linux/types.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "blk_event.h"
#include "hist.h"
#include "io_event.h"
#include "page_fault_event.h"
#include "sched_event.h"
#include "syscall_event.h"

#include "observer.skel.h"

#define MAX_TARGETS 64
#define NR_TABLE 512 /* per-syscall tables are indexed by x86_64 syscall number */
#define TOP_N 5

/* ------------------------------------------------------------------------ */
/* Configuration and logging                                                 */
/* ------------------------------------------------------------------------ */

struct config {
	unsigned interval_ms;   /* sampling period */
	unsigned duration_s;    /* 0 = until interrupted */
	unsigned slow_us;       /* emit an event for syscalls / faults at least this slow; 0 = off */
	FILE *out;              /* JSON output */
	FILE *log;              /* diagnostics log (optional) */
	int verbosity;          /* -1 quiet, 0 normal, 1 -v, 2 -vv */
};

static struct config cfg = {
	.interval_ms = 1000,
	.slow_us = 10000,
	.verbosity = 0,
};

static volatile sig_atomic_t stopping;

static void on_signal(int sign)
{
	(void)sign;
	stopping = 1;
}

/* level: 0 = errors/warnings, 1 = info (-v), 2 = debug (-vv). */
static void logmsg(int level, const char *fmt, ...)
{
	static const char *const names[] = {"error", "info", "debug"};
	char msg[512];
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(msg, sizeof(msg), fmt, ap);
	va_end(ap);

	if (level == 0 ? cfg.verbosity >= 0 : cfg.verbosity >= level)
		fprintf(stderr, "observer: %s\n", msg);
	if (cfg.log) {
		fprintf(cfg.log, "%lld [%s] %s\n", (long long)time(NULL), names[level], msg);
		fflush(cfg.log);
	}
}

static __u64 now_ns(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (__u64)ts.tv_sec * 1000000000ULL + (__u64)ts.tv_nsec;
}

/* ------------------------------------------------------------------------ */
/* Probe groups: a group the kernel rejects is skipped, the rest keep working */
/* ------------------------------------------------------------------------ */

enum {
	G_SYSCALLS, G_SCHED, G_MIGRATE, G_THREADS, G_IO, G_FAULTS, G_BLOCK, G_MEMORY, G_COUNT
};

static const struct group {
	const char *name;
	const char *progs[5]; /* NULL-terminated */
} groups[G_COUNT] = {
	[G_SYSCALLS] = {"syscalls", {"handle_sys_enter", "handle_sys_exit", "handle_thread_exit", NULL}},
	[G_SCHED]    = {"scheduler", {"handle_sched_wakeup", "handle_sched_wakeup_new",
				      "handle_sched_switch", "handle_sched_exit", NULL}},
	[G_MIGRATE]  = {"migrations", {"handle_sched_migrate", NULL}},
	[G_THREADS]  = {"threads", {"handle_sched_fork", NULL}},
	[G_IO]       = {"io", {"handle_io_sys_enter", "handle_io_sys_exit", "handle_io_thread_exit", NULL}},
	[G_FAULTS]   = {"pagefaults", {"handle_user_page_fault", "handle_mm_fault_exit",
				       "handle_page_fault_thread_exit", NULL}},
	[G_BLOCK]    = {"blockio", {"handle_blk_insert", "handle_blk_issue", "handle_blk_complete", NULL}},
	[G_MEMORY]   = {"memory", {"handle_rss_sample", NULL}},
};

static unsigned active_groups;
static struct bpf_link *links[64];
static int nlinks;

static struct observer_bpf *load_groups(unsigned mask, int *err)
{
	struct observer_bpf *skel = observer_bpf__open();
	int g, p;

	if (!skel) {
		*err = -errno;
		return NULL;
	}
	skel->rodata->track_all_pids = false;
	skel->rodata->event_min_ns = cfg.slow_us ? (__u64)cfg.slow_us * 1000ULL : UINT64_MAX;
	skel->rodata->emit_sched_events = false;
	skel->rodata->emit_io_events = false;

	for (g = 0; g < G_COUNT; g++)
		for (p = 0; groups[g].progs[p]; p++) {
			struct bpf_program *prog =
				bpf_object__find_program_by_name(skel->obj, groups[g].progs[p]);
			if (prog)
				bpf_program__set_autoload(prog, (mask >> g) & 1);
		}

	*err = observer_bpf__load(skel);
	if (*err) {
		observer_bpf__destroy(skel);
		return NULL;
	}
	return skel;
}

static struct observer_bpf *load_and_attach(void)
{
	const unsigned all = (1u << G_COUNT) - 1;
	struct observer_bpf *skel;
	unsigned mask = all;
	int err, g, p;

	skel = load_groups(all, &err);
	if (!skel) {
		if (err == -EPERM) {
			logmsg(0, "the kernel refused to load the programs (%s). Run as root or with "
				  "CAP_BPF+CAP_PERFMON+CAP_SYS_RESOURCE.", strerror(-err));
			return NULL;
		}
		logmsg(0, "loading all probe groups failed (%s); trying them one by one", strerror(-err));
		mask = 0;
		for (g = 0; g < G_COUNT; g++) {
			struct observer_bpf *t = load_groups(1u << g, &err);

			if (t) {
				observer_bpf__destroy(t);
				mask |= 1u << g;
			} else {
				logmsg(0, "probe group '%s' unavailable: %s", groups[g].name, strerror(-err));
			}
		}
		if (!mask)
			return NULL;
		skel = load_groups(mask, &err);
		if (!skel) {
			logmsg(0, "cannot load the working groups together: %s", strerror(-err));
			return NULL;
		}
	}

	active_groups = 0;
	for (g = 0; g < G_COUNT; g++) {
		struct bpf_link *mine[8];
		int n = 0;
		bool ok = (mask >> g) & 1;

		for (p = 0; ok && groups[g].progs[p]; p++) {
			struct bpf_program *prog =
				bpf_object__find_program_by_name(skel->obj, groups[g].progs[p]);
			struct bpf_link *l = prog ? bpf_program__attach(prog) : NULL;

			if (!l) {
				logmsg(0, "probe group '%s': cannot attach %s: %s", groups[g].name,
				       groups[g].progs[p], strerror(errno));
				ok = false;
				break;
			}
			mine[n++] = l;
		}
		if (!ok) {
			while (n--)
				bpf_link__destroy(mine[n]);
			continue;
		}
		for (p = 0; p < n; p++)
			links[nlinks++] = mine[p];
		active_groups |= 1u << g;
		logmsg(1, "probe group '%s' attached", groups[g].name);
	}
	if (!active_groups) {
		observer_bpf__destroy(skel);
		return NULL;
	}
	return skel;
}

static bool has(int g) { return (active_groups >> g) & 1; }

/* ------------------------------------------------------------------------ */
/* Syscall names                                                             */
/* ------------------------------------------------------------------------ */

static const char *const syscall_names[NR_TABLE] = {
	[0] = "read", [1] = "write", [2] = "open", [3] = "close", [4] = "stat", [5] = "fstat",
	[6] = "lstat", [7] = "poll", [8] = "lseek", [9] = "mmap", [10] = "mprotect",
	[11] = "munmap", [12] = "brk", [13] = "rt_sigaction", [14] = "rt_sigprocmask",
	[16] = "ioctl", [17] = "pread64", [18] = "pwrite64", [19] = "readv", [20] = "writev",
	[21] = "access", [22] = "pipe", [23] = "select", [24] = "sched_yield", [25] = "mremap",
	[28] = "madvise", [29] = "shmget", [30] = "shmat", [31] = "shmctl", [32] = "dup",
	[35] = "nanosleep", [39] = "getpid", [41] = "socket", [42] = "connect", [43] = "accept",
	[44] = "sendto", [45] = "recvfrom", [46] = "sendmsg", [47] = "recvmsg", [48] = "shutdown",
	[49] = "bind", [50] = "listen", [54] = "setsockopt", [55] = "getsockopt", [56] = "clone",
	[57] = "fork", [59] = "execve", [60] = "exit", [61] = "wait4", [62] = "kill",
	[72] = "fcntl", [74] = "fsync", [78] = "getdents", [79] = "getcwd", [89] = "readlink",
	[96] = "gettimeofday", [186] = "gettid", [202] = "futex", [203] = "sched_setaffinity",
	[217] = "getdents64", [228] = "clock_gettime", [229] = "clock_getres",
	[230] = "clock_nanosleep", [231] = "exit_group", [232] = "epoll_wait", [233] = "epoll_ctl",
	[257] = "openat", [262] = "newfstatat", [270] = "pselect6", [271] = "ppoll",
	[281] = "epoll_pwait", [288] = "accept4", [290] = "eventfd2", [291] = "epoll_create1",
	[292] = "dup3", [293] = "pipe2", [299] = "recvmmsg", [307] = "sendmmsg",
	[318] = "getrandom", [334] = "rseq",
};

static void json_syscall_name(FILE *f, unsigned nr)
{
	if (nr < NR_TABLE && syscall_names[nr])
		fprintf(f, "\"%s\"", syscall_names[nr]);
	else
		fprintf(f, "\"nr_%u\"", nr);
}

/* ------------------------------------------------------------------------ */
/* Targets                                                                   */
/* ------------------------------------------------------------------------ */

struct snapshot {
	kontur_syscall_stats_t sys;
	kontur_sched_stats_t sched;
	kontur_io_stats_t io;
	kontur_page_fault_stats_t pf;
	kontur_blk_stats_t blk;
};

struct nr_row {
	__u32 pid, nr;
	__u64 count, total_ns, errors, max_ns;
};

struct target {
	pid_t pid;
	bool alive;
	struct snapshot prev;
	__u64 prev_ts;
	__u64 cpu_ns;                /* cumulative on-CPU time */
	__u64 last_runnable_ns;      /* evidence attached to slow-syscall alerts */
	__u64 prev_cnt[NR_TABLE], prev_tot[NR_TABLE], prev_err[NR_TABLE];
};

static struct target targets[MAX_TARGETS];
static int ntargets;
static int ncpus;
static long page_size;

static struct target *find_target(__u32 pid)
{
	int i;

	for (i = 0; i < ntargets; i++)
		if ((__u32)targets[i].pid == pid)
			return &targets[i];
	return NULL;
}

/* Sum a per-CPU hash value over all CPUs. `words` = size of the value in __u64. */
static void read_percpu(int fd, const void *key, size_t words, void *out)
{
	__u64 *buf = calloc((size_t)ncpus * words, sizeof(__u64));
	__u64 *sum = out;
	size_t i;
	int c;

	memset(out, 0, words * sizeof(__u64));
	if (!buf)
		return;
	if (bpf_map_lookup_elem(fd, key, buf) == 0)
		for (c = 0; c < ncpus; c++)
			for (i = 0; i < words; i++)
				sum[i] += buf[(size_t)c * words + i];
	free(buf);
}

static void take_snapshot(struct observer_bpf *skel, __u32 pid, struct snapshot *s)
{
	read_percpu(bpf_map__fd(skel->maps.stats), &pid, sizeof(s->sys) / 8, &s->sys);
	read_percpu(bpf_map__fd(skel->maps.sched_stats), &pid, sizeof(s->sched) / 8, &s->sched);
	read_percpu(bpf_map__fd(skel->maps.io_stats_map), &pid, sizeof(s->io) / 8, &s->io);
	read_percpu(bpf_map__fd(skel->maps.page_fault_stats_map), &pid, sizeof(s->pf) / 8, &s->pf);
	read_percpu(bpf_map__fd(skel->maps.blk_stats_map), &pid, sizeof(s->blk) / 8, &s->blk);
}

/* a - b for structs made only of __u64 counters (clamped at 0). */
static void sub_words(void *dst, const void *a, const void *b, size_t words)
{
	__u64 *d = dst;
	const __u64 *x = a, *y = b;
	size_t i;

	for (i = 0; i < words; i++)
		d[i] = x[i] >= y[i] ? x[i] - y[i] : 0;
}

/* ------------------------------------------------------------------------ */
/* JSON output                                                               */
/* ------------------------------------------------------------------------ */

/* Assignment buckets: <10us, <100us, <1ms, <10ms, >=10ms from the 23 fine ones. */
static void coarse_hist(const __u64 *fine, __u64 out[5])
{
	static const int edge[6] = {0, 4, 7, 10, 13, KONTUR_HIST_BUCKETS};
	int b, i;

	for (b = 0; b < 5; b++) {
		out[b] = 0;
		for (i = edge[b]; i < edge[b + 1]; i++)
			out[b] += fine[i];
	}
}

static void json_hist(const char *key, const __u64 *h, int n)
{
	int i;

	fprintf(cfg.out, ",\"%s\":[", key);
	for (i = 0; i < n; i++)
		fprintf(cfg.out, "%s%llu", i ? "," : "", (unsigned long long)h[i]);
	fputc(']', cfg.out);
}

static __u64 hist_total(const __u64 *h)
{
	__u64 t = 0;
	int i;

	for (i = 0; i < KONTUR_HIST_BUCKETS; i++)
		t += h[i];
	return t;
}

static int cmp_total_desc(const void *a, const void *b)
{
	const struct nr_row *x = a, *y = b;

	return (x->total_ns < y->total_ns) - (x->total_ns > y->total_ns);
}

static int cmp_max_desc(const void *a, const void *b)
{
	const struct nr_row *x = a, *y = b;

	return (x->max_ns < y->max_ns) - (x->max_ns > y->max_ns);
}

static void json_rows(const char *key, const struct nr_row *rows, int n)
{
	int i;

	fprintf(cfg.out, ",\"%s\":[", key);
	for (i = 0; i < n && i < TOP_N; i++) {
		fprintf(cfg.out, "%s{\"name\":", i ? "," : "");
		json_syscall_name(cfg.out, rows[i].nr);
		fprintf(cfg.out, ",\"nr\":%u,\"count\":%llu,\"total_us\":%llu,\"max_us\":%llu,\"errors\":%llu}",
			rows[i].nr, (unsigned long long)rows[i].count,
			(unsigned long long)(rows[i].total_ns / 1000), (unsigned long long)(rows[i].max_ns / 1000),
			(unsigned long long)rows[i].errors);
	}
	fputc(']', cfg.out);
}

static void emit_sample(struct observer_bpf *skel, struct target *t, __u64 now,
			const struct nr_row *table, int ntable)
{
	struct snapshot cur, d;
	struct nr_row rows[NR_TABLE];
	__u64 coarse[5], interval_ns = now - t->prev_ts;
	__u64 pages = 0;
	__u32 pid = (__u32)t->pid;
	int nrows = 0, i;

	take_snapshot(skel, pid, &cur);
	sub_words(&d.sys, &cur.sys, &t->prev.sys, sizeof(d.sys) / 8);
	sub_words(&d.sched, &cur.sched, &t->prev.sched, sizeof(d.sched) / 8);
	sub_words(&d.io, &cur.io, &t->prev.io, sizeof(d.io) / 8);
	sub_words(&d.pf, &cur.pf, &t->prev.pf, sizeof(d.pf) / 8);
	sub_words(&d.blk, &cur.blk, &t->prev.blk, sizeof(d.blk) / 8);

	for (i = 0; i < ntable; i++) {
		struct nr_row r = table[i];

		if (r.pid != pid || r.nr >= NR_TABLE)
			continue;
		struct nr_row dr = r;

		dr.count = r.count >= t->prev_cnt[r.nr] ? r.count - t->prev_cnt[r.nr] : 0;
		dr.total_ns = r.total_ns >= t->prev_tot[r.nr] ? r.total_ns - t->prev_tot[r.nr] : 0;
		dr.errors = r.errors >= t->prev_err[r.nr] ? r.errors - t->prev_err[r.nr] : 0;
		t->prev_cnt[r.nr] = r.count;
		t->prev_tot[r.nr] = r.total_ns;
		t->prev_err[r.nr] = r.errors;
		if (dr.count)
			rows[nrows++] = dr;
	}
	if (has(G_MEMORY)) {
		bpf_map_lookup_elem(bpf_map__fd(skel->maps.rss_by_pid), &pid, &pages);
	}

	t->cpu_ns += d.sched.oncpu_ns;
	t->last_runnable_ns = d.sched.runq_ns;

	fprintf(cfg.out, "{\"timestamp\":%lld,\"event\":\"sample\",\"pid\":%d,\"interval_ms\":%llu",
		(long long)time(NULL), t->pid, (unsigned long long)(interval_ns / 1000000ULL));

	/* ---- required: syscalls ---- */
	fprintf(cfg.out, ",\"syscall_count\":%llu,\"syscall_errors\":%llu,\"unmatched_exits\":%llu,"
			 "\"start_failures\":%llu",
		(unsigned long long)hist_total(d.sys.duration_hist), (unsigned long long)d.sys.errors,
		(unsigned long long)d.sys.unmatched_exits, (unsigned long long)d.sys.start_failures);
	coarse_hist(d.sys.duration_hist, coarse);
	json_hist("syscall_duration_histogram", coarse, 5);
	json_hist("syscall_duration_histogram_us", d.sys.duration_hist, KONTUR_HIST_BUCKETS);

	/* ---- CPU, scheduler ---- */
	fprintf(cfg.out, ",\"cpu_time_ms\":%llu,\"cpu_percent\":%.2f",
		(unsigned long long)(t->cpu_ns / 1000000ULL),
		interval_ns ? 100.0 * (double)d.sched.oncpu_ns / (double)interval_ns : 0.0);
	fprintf(cfg.out, ",\"rss_bytes\":%llu,\"context_switches\":%llu,\"cpu_migrations\":%llu",
		(unsigned long long)(pages * (__u64)page_size), (unsigned long long)d.sched.switches,
		(unsigned long long)d.sched.migrations);
	fprintf(cfg.out, ",\"preemptions\":%llu,\"threads_started\":%llu,\"threads_exited\":%llu",
		(unsigned long long)d.sched.preemptions, (unsigned long long)d.sched.threads_started,
		(unsigned long long)d.sched.threads_exited);
	fprintf(cfg.out, ",\"runnable_delay_ms\":%.3f", (double)d.sched.runq_ns / 1e6);
	json_hist("runnable_delay_histogram_us", d.sched.runq_hist, KONTUR_HIST_BUCKETS);
	fprintf(cfg.out, ",\"off_cpu_time_ms\":%.3f,\"off_cpu_blocked_ms\":%.3f,\"off_cpu_runnable_ms\":%.3f",
		(double)(d.sched.offcpu_blocked_ns + d.sched.offcpu_runnable_ns) / 1e6,
		(double)d.sched.offcpu_blocked_ns / 1e6, (double)d.sched.offcpu_runnable_ns / 1e6);
	json_hist("off_cpu_histogram_us", d.sched.offcpu_hist, KONTUR_HIST_BUCKETS);

	/* ---- memory ---- */
	fprintf(cfg.out, ",\"page_faults\":%llu,\"minor_page_faults\":%llu,\"major_page_faults\":%llu",
		(unsigned long long)(d.pf.minor_faults + d.pf.major_faults + d.pf.unclassified_faults),
		(unsigned long long)(d.pf.minor_faults + d.pf.unclassified_faults),
		(unsigned long long)d.pf.major_faults);
	json_hist("page_fault_duration_histogram_us", d.pf.duration_hist, KONTUR_HIST_BUCKETS);

	/* ---- I/O ---- */
	fprintf(cfg.out, ",\"read_bytes\":%llu,\"write_bytes\":%llu,\"read_operations\":%llu,"
			 "\"write_operations\":%llu,\"io_errors\":%llu",
		(unsigned long long)d.io.read_bytes, (unsigned long long)d.io.write_bytes,
		(unsigned long long)d.io.read_operations, (unsigned long long)d.io.write_operations,
		(unsigned long long)d.io.errors);
	json_hist("io_duration_histogram_us", d.io.duration_hist, KONTUR_HIST_BUCKETS);
	fprintf(cfg.out, ",\"block_io_requests\":%llu,\"block_io_bytes\":%llu",
		(unsigned long long)d.blk.requests, (unsigned long long)d.blk.bytes);
	json_hist("block_io_latency_histogram_us", d.blk.duration_hist, KONTUR_HIST_BUCKETS);

	/* ---- per-syscall breakdown ---- */
	qsort(rows, nrows, sizeof(rows[0]), cmp_total_desc);
	json_rows("top_syscalls", rows, nrows);
	qsort(rows, nrows, sizeof(rows[0]), cmp_max_desc);
	json_rows("slowest_syscalls", rows, nrows);

	fprintf(cfg.out, ",\"dropped_events\":%llu}\n",
		(unsigned long long)(d.sys.ringbuf_drops + d.sched.ringbuf_drops + d.io.ringbuf_drops +
				     d.pf.ringbuf_drops));
	fflush(cfg.out);

	t->prev = cur;
	t->prev_ts = now;
}

/* ------------------------------------------------------------------------ */
/* Ring buffer events                                                        */
/* ------------------------------------------------------------------------ */

static int on_thread_event(void *ctx, void *data, size_t sz)
{
	const kontur_thread_event_t *e = data;

	(void)ctx;
	if (sz < sizeof(*e))
		return 0;
	fprintf(cfg.out, "{\"timestamp\":%lld,\"event\":\"%s\",\"pid\":%u,\"tid\":%u}\n",
		(long long)time(NULL), e->type == KONTUR_THREAD_START ? "thread_start" : "thread_exit",
		e->pid, e->tid);
	fflush(cfg.out);
	return 0;
}

/* Latency alert: which syscall, how long, and was the process short of CPU. */
static int on_syscall_event(void *ctx, void *data, size_t sz)
{
	const kontur_syscall_event_t *e = data;
	struct target *t;

	(void)ctx;
	if (sz < sizeof(*e))
		return 0;
	t = find_target(e->pid);
	fprintf(cfg.out, "{\"timestamp\":%lld,\"event\":\"slow_syscall\",\"pid\":%u,\"tid\":%u,\"syscall\":",
		(long long)time(NULL), e->pid, e->tid);
	json_syscall_name(cfg.out, (unsigned)e->syscall_nr);
	fprintf(cfg.out, ",\"duration_us\":%llu,\"ret\":%lld,\"threshold_us\":%u,"
			 "\"runnable_delay_ms_last_interval\":%.3f}\n",
		(unsigned long long)(e->duration_ns / 1000), (long long)e->ret, cfg.slow_us,
		t ? (double)t->last_runnable_ns / 1e6 : 0.0);
	fflush(cfg.out);
	logmsg(2, "slow syscall pid=%u tid=%u nr=%lld %lluus", e->pid, e->tid, (long long)e->syscall_nr,
	       (unsigned long long)(e->duration_ns / 1000));
	return 0;
}

static int on_fault_event(void *ctx, void *data, size_t sz)
{
	const kontur_page_fault_event_t *e = data;

	(void)ctx;
	if (sz < sizeof(*e))
		return 0;
	fprintf(cfg.out, "{\"timestamp\":%lld,\"event\":\"slow_page_fault\",\"pid\":%u,\"tid\":%u,"
			 "\"duration_us\":%llu,\"major\":%s}\n",
		(long long)time(NULL), e->pid, e->tid, (unsigned long long)(e->duration_ns / 1000),
		e->kind == KONTUR_PAGE_FAULT_KIND_MAJOR ? "true" : "false");
	fflush(cfg.out);
	return 0;
}

/* ------------------------------------------------------------------------ */
/* Main                                                                      */
/* ------------------------------------------------------------------------ */

static int libbpf_log(enum libbpf_print_level lvl, const char *fmt, va_list ap)
{
	char msg[1024];

	if (lvl == LIBBPF_DEBUG && cfg.verbosity < 2)
		return 0;
	vsnprintf(msg, sizeof(msg), fmt, ap);
	msg[strcspn(msg, "\n")] = 0;
	logmsg(lvl == LIBBPF_WARN ? 0 : lvl == LIBBPF_INFO ? 1 : 2, "libbpf: %s", msg);
	return 0;
}

/*
 * Some kernels (WSL2's) run BPF syscall probes with a `current` task whose pid
 * is not the process that made the syscall, so filtering by pid matches nothing
 * and every counter stays zero. Detect that once, up front, by counting our own
 * getpid() calls: on a healthy kernel the count rises, on a broken one it does not.
 * Returns 1 when filtering works.
 */
static int pid_filter_works(struct observer_bpf *skel)
{
	__u32 me = (__u32)getpid();
	__u8 one = 1;
	kontur_syscall_stats_t before, after;
	unsigned long long a = 0, b = 0;
	int i;

	if (bpf_map_update_elem(bpf_map__fd(skel->maps.filtered_pids), &me, &one, BPF_ANY))
		return 1; /* can't tell; don't block the run */
	read_percpu(bpf_map__fd(skel->maps.stats), &me, sizeof(before) / 8, &before);
	for (i = 0; i < 200000; i++)
		(void)getpid();
	read_percpu(bpf_map__fd(skel->maps.stats), &me, sizeof(after) / 8, &after);
	bpf_map_delete_elem(bpf_map__fd(skel->maps.filtered_pids), &me);
	bpf_map_delete_elem(bpf_map__fd(skel->maps.stats), &me);

	for (i = 0; i < KONTUR_HIST_BUCKETS; i++) {
		a += before.duration_hist[i];
		b += after.duration_hist[i];
	}
	return b > a;
}

static void usage(const char *argv0)
{
	fprintf(stderr,
		"usage: %s [options] PID [PID...]\n"
		"  -i, --interval-ms N   sampling interval in ms (default 1000)\n"
		"  -d, --duration S      stop after S seconds (default: until Ctrl-C or all targets exit)\n"
		"  -o, --output FILE     write JSON lines to FILE (default stdout)\n"
		"  -a, --alert-us N      report syscalls / page faults slower than N us as events\n"
		"                        (default 10000, 0 disables)\n"
		"  -l, --log FILE        diagnostics log file\n"
		"  -v / -vv              more diagnostics on stderr, -q only errors\n",
		argv0);
}

int main(int argc, char **argv)
{
	static const struct option longopts[] = {
		{"interval-ms", required_argument, NULL, 'i'}, {"duration", required_argument, NULL, 'd'},
		{"output", required_argument, NULL, 'o'},      {"alert-us", required_argument, NULL, 'a'},
		{"log", required_argument, NULL, 'l'},         {"help", no_argument, NULL, 'h'},
		{0},
	};
	struct observer_bpf *skel = NULL;
	struct ring_buffer *rb = NULL;
	struct rlimit rl = {RLIM_INFINITY, RLIM_INFINITY};
	const char *outpath = NULL, *logpath = NULL;
	__u64 start, next;
	int opt, i, ret = 1, err;

	cfg.out = stdout;
	while ((opt = getopt_long(argc, argv, "i:d:o:a:l:vqh", longopts, NULL)) != -1) {
		switch (opt) {
		case 'i': cfg.interval_ms = (unsigned)strtoul(optarg, NULL, 10); break;
		case 'd': cfg.duration_s = (unsigned)strtoul(optarg, NULL, 10); break;
		case 'o': outpath = optarg; break;
		case 'a': cfg.slow_us = (unsigned)strtoul(optarg, NULL, 10); break;
		case 'l': logpath = optarg; break;
		case 'v': cfg.verbosity++; break;
		case 'q': cfg.verbosity = -1; break;
		default: usage(argv[0]); return opt == 'h' ? 0 : 1;
		}
	}
	if (cfg.interval_ms < 10 || optind >= argc || argc - optind > MAX_TARGETS) {
		usage(argv[0]);
		return 1;
	}
	if (outpath && !(cfg.out = fopen(outpath, "w"))) {
		perror(outpath);
		return 1;
	}
	if (logpath && !(cfg.log = fopen(logpath, "a"))) {
		perror(logpath);
		return 1;
	}

	for (i = optind; i < argc; i++) {
		char *end;
		long v = strtol(argv[i], &end, 10);

		if (*end || v <= 0 || v > INT_MAX) {
			fprintf(stderr, "bad PID '%s'\n", argv[i]);
			return 1;
		}
		if (kill((pid_t)v, 0) && errno == ESRCH) {
			fprintf(stderr, "no such process: %ld\n", v);
			return 1;
		}
		targets[ntargets].pid = (pid_t)v;
		targets[ntargets].alive = true;
		ntargets++;
	}

	ncpus = libbpf_num_possible_cpus();
	if (ncpus <= 0) {
		logmsg(0, "cannot determine the number of CPUs");
		return 1;
	}
	page_size = sysconf(_SC_PAGESIZE);
	libbpf_set_print(libbpf_log);
	setrlimit(RLIMIT_MEMLOCK, &rl); /* kernels before 5.11 charge BPF memory to memlock */

	skel = load_and_attach();
	if (!skel) {
		logmsg(0, "no BPF probe could be loaded");
		goto out;
	}

	rb = ring_buffer__new(bpf_map__fd(skel->maps.syscall_events), on_syscall_event, NULL, NULL);
	if (!rb) {
		logmsg(0, "cannot create the ring buffer: %s", strerror(errno));
		goto out;
	}
	ring_buffer__add(rb, bpf_map__fd(skel->maps.thread_events), on_thread_event, NULL);
	ring_buffer__add(rb, bpf_map__fd(skel->maps.page_fault_events), on_fault_event, NULL);

	signal(SIGINT, on_signal);
	signal(SIGTERM, on_signal);

	start = now_ns();
	for (i = 0; i < ntargets; i++) {
		__u32 key = (__u32)targets[i].pid;
		__u8 one = 1;

		if (bpf_map_update_elem(bpf_map__fd(skel->maps.filtered_pids), &key, &one, BPF_ANY)) {
			logmsg(0, "cannot track pid %d: %s", targets[i].pid, strerror(errno));
			goto out;
		}
		targets[i].prev_ts = start;
	}

	/* One header line describing the histogram layout, so the numbers are self-explanatory. */
	fprintf(cfg.out, "{\"timestamp\":%lld,\"event\":\"start\",\"pids\":[", (long long)time(NULL));
	for (i = 0; i < ntargets; i++)
		fprintf(cfg.out, "%s%d", i ? "," : "", targets[i].pid);
	fprintf(cfg.out, "],\"interval_ms\":%u,\"alert_us\":%u,\"probe_groups\":[", cfg.interval_ms, cfg.slow_us);
	for (i = 0, err = 0; i < G_COUNT; i++)
		if (has(i))
			fprintf(cfg.out, "%s\"%s\"", err++ ? "," : "", groups[i].name);
	fprintf(cfg.out, "],\"syscall_duration_histogram_bounds_us\":[10,100,1000,10000],"
			 "\"histogram_us_bounds\":[1,2,5,10,20,50,100,200,500,1000,2000,5000,10000,20000,50000,"
			 "100000,200000,500000,1000000,2000000,5000000,10000000]}\n");
	fflush(cfg.out);
	logmsg(1, "watching %d process(es), interval %u ms", ntargets, cfg.interval_ms);

	if (!pid_filter_works(skel))
		logmsg(0, "WARNING: this kernel attributes BPF syscall events to the wrong pid, so filtering by pid "
			  "matches nothing and EVERY counter stays zero. This is a property of the kernel "
			  "(observed on WSL2), not of the observer. Run it in the course VM, which uses a "
			  "normal Linux kernel, and the counts are real.");

	next = start + (__u64)cfg.interval_ms * 1000000ULL;
	while (!stopping) {
		__u64 now = now_ns();
		int wait_ms;

		if (now < next) {
			__u64 left = (next - now) / 1000000ULL;

			wait_ms = left > 100 ? 100 : (int)left + 1;
			ring_buffer__poll(rb, wait_ms);
			continue;
		}

		/* One pass over the per-syscall table for all targets, then reset the max counters. */
		{
			static struct nr_row table[4096];
			int ntable = 0;
			int fd = bpf_map__fd(skel->maps.syscall_by_nr);
			int fdmax = bpf_map__fd(skel->maps.syscall_max_by_nr);
			kontur_pid_nr_key_t k, nk;
			bool first = true;
			__u64 *zeros = calloc((size_t)ncpus, sizeof(__u64));
			bool all_gone = true;

			while (zeros && ntable < 4096 && bpf_map_get_next_key(fd, first ? NULL : &k, &nk) == 0) {
				__u64 *pc;
				struct nr_row *r = &table[ntable];
				int c;

				first = false;
				k = nk;
				if (!find_target(nk.pid))
					continue;
				pc = calloc((size_t)ncpus * 3, sizeof(__u64));
				if (!pc)
					break;
				r->pid = nk.pid;
				r->nr = nk.nr;
				r->count = r->total_ns = r->errors = r->max_ns = 0;
				if (bpf_map_lookup_elem(fd, &nk, pc) == 0) {
					for (c = 0; c < ncpus; c++) {
						r->count += pc[(size_t)c * 3];
						r->total_ns += pc[(size_t)c * 3 + 1];
						r->errors += pc[(size_t)c * 3 + 2];
					}
					read_percpu(fdmax, &nk, 1, &r->max_ns);
					bpf_map_update_elem(fdmax, &nk, zeros, BPF_ANY);
					ntable++;
				}
				free(pc);
			}
			free(zeros);

			for (i = 0; i < ntargets; i++) {
				if (!targets[i].alive)
					continue;
				emit_sample(skel, &targets[i], now, table, ntable);
				if (kill(targets[i].pid, 0) && errno == ESRCH) {
					targets[i].alive = false;
					logmsg(1, "pid %d exited", targets[i].pid);
				} else {
					all_gone = false;
				}
			}
			if (all_gone) {
				logmsg(1, "all observed processes exited");
				break;
			}
		}

		next += (__u64)cfg.interval_ms * 1000000ULL;
		if (next < now)
			next = now + (__u64)cfg.interval_ms * 1000000ULL;
		if (cfg.duration_s && now - start >= (__u64)cfg.duration_s * 1000000000ULL)
			break;
	}
	ret = 0;

out:
	ring_buffer__free(rb);
	while (nlinks--)
		bpf_link__destroy(links[nlinks]);
	observer_bpf__destroy(skel);
	if (cfg.out != stdout)
		fclose(cfg.out);
	if (cfg.log)
		fclose(cfg.log);
	return ret;
}
