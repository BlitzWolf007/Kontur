#include "data/metric_store.h"

#include <algorithm>
#include <cstdio>
#include <cstring>

std::string ProcessData::name() const {
	char b[96];
	snprintf(b, sizeof b, "%s (%d)", comm.empty() ? "?" : comm.c_str(), pid);
	return b;
}

std::string ProcessData::legend() const {
	std::string base = comm.empty() ? "?" : comm;
	if (!label.empty()) base = label + " " + base;
	char b[160];
	snprintf(b, sizeof b, "%s [%d]", base.c_str(), pid);
	return b;
}

void MetricStore::reset() {
	pids.clear();
	events.clear();
	tnow = 0;
	total_samples = 0;
}

void MetricStore::add(const obs_interval &r) {
	ProcessData &p = pids[r.pid];
	p.pid = r.pid;
	p.comm.assign(r.comm, strnlen(r.comm, OBS_COMM_LEN));
	p.label.assign(r.label, strnlen(r.label, OBS_LABEL_LEN));
	p.role = r.role;
	p.mask = r.valid_mask;
	Sample s;
	s.r = r;
	s.end_s = (double)r.ts_ns * 1e-9;
	s.duration_s = r.interval_ns ? (double)r.interval_ns * 1e-9 : 1.0;
	p.s.push_back(s);
	if (p.s.size() > kMaxSamples)
		p.s.erase(p.s.begin(), p.s.begin() + (p.s.size() - kMaxSamples));
	tnow = std::max(tnow, s.end_s);
	total_samples++;
}

void MetricStore::add_event(const obs_event &e) {
	events.push_back({e, (double)e.ts_ns * 1e-9});
	if (events.size() > kMaxEvents)
		events.erase(events.begin(), events.begin() + (events.size() - kMaxEvents));
	tnow = std::max(tnow, (double)e.ts_ns * 1e-9);
}

uint64_t hist_total(const uint64_t *h) {
	uint64_t t = 0;
	for (unsigned i = 0; i < OBS_HIST_BUCKETS; i++) t += h[i];
	return t;
}

double hist_quantile_ns(const uint64_t *h, const uint64_t *upper, double q) {
	uint64_t total = hist_total(h);
	if (!total) return 0;
	double target = q * (double)total, cum = 0;
	for (unsigned i = 0; i < OBS_HIST_BUCKETS; i++) {
		double next = cum + (double)h[i];
		if (h[i] && next >= target) {
			double lo = i ? (double)upper[i - 1] : 0.0;
			if (upper[i] == UINT64_MAX) return lo;  // overflow bucket: lower bound
			double hi = (double)upper[i];
			double f = (target - cum) / (double)h[i];
			return lo + f * (hi - lo);
		}
		cum = next;
	}
	return (double)upper[OBS_HIST_BUCKETS - 2];
}

std::string fmt_ns(double ns) {
	char b[32];
	if (ns < 1e3) snprintf(b, sizeof b, "%.0fns", ns);
	else if (ns < 1e6) snprintf(b, sizeof b, "%.1fus", ns / 1e3);
	else if (ns < 1e9) snprintf(b, sizeof b, "%.2fms", ns / 1e6);
	else snprintf(b, sizeof b, "%.2fs", ns / 1e9);
	return b;
}

std::string fmt_count(double v) {
	char b[32];
	if (v < 1e3) snprintf(b, sizeof b, "%.0f", v);
	else if (v < 1e6) snprintf(b, sizeof b, "%.1fK", v / 1e3);
	else if (v < 1e9) snprintf(b, sizeof b, "%.2fM", v / 1e6);
	else snprintf(b, sizeof b, "%.2fG", v / 1e9);
	return b;
}

std::string fmt_bytes(double v) {
	char b[32];
	if (v < 1024) snprintf(b, sizeof b, "%.0f B", v);
	else if (v < 1024 * 1024) snprintf(b, sizeof b, "%.1f KB", v / 1024);
	else if (v < 1024.0 * 1024 * 1024) snprintf(b, sizeof b, "%.1f MB", v / (1024 * 1024));
	else snprintf(b, sizeof b, "%.2f GB", v / (1024.0 * 1024 * 1024));
	return b;
}

const char *hist_kind_name(int k) {
	static const char *n[OBS_H_KINDS] = {"Syscall duration", "Runnable delay (waiting for CPU)",
					     "Off-CPU duration", "I/O operation duration",
					     "Page-fault duration", "Block I/O latency"};
	return (k >= 0 && k < OBS_H_KINDS) ? n[k] : "?";
}

const char *syscall_name(uint32_t nr) {
	struct E { uint32_t nr; const char *n; };
	static const E t[] = {
	    {0, "read"}, {1, "write"}, {2, "open"}, {3, "close"}, {4, "stat"}, {5, "fstat"},
	    {7, "poll"}, {8, "lseek"}, {9, "mmap"}, {10, "mprotect"}, {11, "munmap"}, {12, "brk"},
	    {13, "rt_sigaction"}, {14, "rt_sigprocmask"}, {16, "ioctl"}, {17, "pread64"},
	    {18, "pwrite64"}, {19, "readv"}, {20, "writev"}, {21, "access"}, {22, "pipe"},
	    {23, "select"}, {24, "sched_yield"}, {28, "madvise"}, {35, "nanosleep"}, {39, "getpid"},
	    {41, "socket"}, {42, "connect"}, {43, "accept"}, {44, "sendto"}, {45, "recvfrom"},
	    {46, "sendmsg"}, {47, "recvmsg"}, {48, "shutdown"}, {49, "bind"}, {50, "listen"},
	    {53, "socketpair"}, {54, "setsockopt"}, {55, "getsockopt"}, {56, "clone"}, {57, "fork"},
	    {59, "execve"}, {60, "exit"}, {61, "wait4"}, {62, "kill"}, {72, "fcntl"},
	    {78, "getdents"}, {96, "gettimeofday"}, {186, "gettid"}, {202, "futex"},
	    {203, "sched_setaffinity"}, {204, "sched_getaffinity"}, {213, "epoll_create"},
	    {217, "getdents64"}, {228, "clock_gettime"}, {230, "clock_nanosleep"},
	    {231, "exit_group"}, {232, "epoll_wait"}, {233, "epoll_ctl"}, {257, "openat"},
	    {262, "newfstatat"}, {270, "pselect6"}, {271, "ppoll"}, {281, "epoll_pwait"},
	    {288, "accept4"}, {290, "eventfd2"}, {291, "epoll_create1"}, {293, "pipe2"},
	    {299, "recvmmsg"}, {307, "sendmmsg"}, {318, "getrandom"}, {334, "rseq"}, {435, "clone3"}};
	for (const E &e : t)
		if (e.nr == nr) return e.n;
	static char ring[8][24];
	static int idx = 0;
	char *b = ring[idx++ & 7];
	snprintf(b, 24, "sys_%u", nr);
	return b;
}
