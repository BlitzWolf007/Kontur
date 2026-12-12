// mock_observer - stands in for the real eBPF observer so the dashboard can be
// developed and demoed without root/eBPF. It writes into the SAME shared
// memory segment, using the SAME obs_shm.h, one record per target per second.
//
// Simulated targets (so the Compare tab has something to compare):
//   md-shm-consumer    few syscalls (futex), tiny latencies
//   md-unix-consumer   many recv/epoll syscalls
//   md-net-consumer    many syscalls, slower (TCP loopback)
//   md-net-producer    sendto-heavy
// A scripted 90 s timeline repeats: [40..52) burst of updates, [65..73) CPU
// starvation (scheduler delay, slow syscalls). The first live seconds also
// simulate start-up page faults, block I/O and thread creation.
//
// usage: mock_observer [--interval-ms N] [--prefill SECONDS] [--phase SECONDS] [--required-only]
//   --phase N       : start the 90 s script N seconds in (e.g. 36 reaches the burst quickly)
//   --required-only : only report what the REQUIRED observer reports (syscall
//                     stats); the dashboard greys out everything else.
#include <algorithm>
#include <cmath>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <random>
#include <vector>

#include "obs_shm.h"

static volatile sig_atomic_t g_stop;
static void on_sig(int) { g_stop = 1; }

struct SysMix { uint32_t nr; double weight, median_ns, sigma, err_frac; };

struct Target {
	int pid; const char *comm; const char *label; uint32_t role;
	double rate;      // syscalls / second at steady state
	double cpu;       // baseline cpu %
	double ctx;       // context switches / s
	double io_frac;   // fraction of syscalls that are read/write I/O
	double blocked_med_ns;  // typical blocked (off-CPU) time
	std::vector<SysMix> mix;
	uint64_t cpu_time_ms = 0;
};

static std::mt19937_64 g(12345);
static double phi(double z) { return 0.5 * std::erfc(-z / std::sqrt(2.0)); }
static uint64_t pois(double mean) {
	if (mean <= 0) return 0;
	std::poisson_distribution<long long> pd(mean);
	return (uint64_t)pd(g);
}
static double unif(double a, double b) { return std::uniform_real_distribution<double>(a, b)(g); }

// Spread n lognormal(median, sigma) durations over the shared buckets.
// Returns the expected mean duration (ns) via *mean_ns.
static uint64_t add_lognormal(uint64_t *h, double n, double median, double sigma, double *mean_ns = nullptr) {
	double mu = std::log(median), prev = 0;
	uint64_t cnt = 0;
	for (unsigned b = 0; b < OBS_HIST_BUCKETS; b++) {
		double cdf = (b == OBS_HIST_BUCKETS - 1) ? 1.0 : phi((std::log((double)obs_hist_upper_ns[b]) - mu) / sigma);
		uint64_t c = pois(n * (cdf - prev));
		prev = cdf;
		h[b] += c;
		cnt += c;
	}
	if (mean_ns) *mean_ns = median * std::exp(sigma * sigma / 2);
	return cnt;
}

static double bucket_max_ns(const uint64_t *h) {
	for (int b = (int)OBS_HIST_BUCKETS - 1; b >= 0; b--)
		if (h[b]) {
			double hi = b == (int)OBS_HIST_BUCKETS - 1 ? 2e10 : (double)obs_hist_upper_ns[b];
			double lo = b ? (double)obs_hist_upper_ns[b - 1] : 0;
			return lo + unif(0.3, 1.0) * (hi - lo);
		}
	return 0;
}

int main(int argc, char **argv) {
	int interval_ms = 1000, prefill = 90, phase_off = 0;
	bool required_only = false;
	for (int i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "--interval-ms") && i + 1 < argc) interval_ms = atoi(argv[++i]);
		else if (!strcmp(argv[i], "--prefill") && i + 1 < argc) prefill = atoi(argv[++i]);
		else if (!strcmp(argv[i], "--phase") && i + 1 < argc) phase_off = atoi(argv[++i]);
		else if (!strcmp(argv[i], "--required-only")) required_only = true;
		else { fprintf(stderr, "usage: %s [--interval-ms N] [--prefill SECONDS] [--phase SECONDS] [--required-only]\n", argv[0]); return 1; }
	}
	if (interval_ms < 10) interval_ms = 10;
	if (prefill < 0) prefill = 0;
	if (prefill > (int)OBS_RING_CAP / 4 - 1) prefill = (int)OBS_RING_CAP / 4 - 1;

	obs_shm *shm = obs_shm_create();
	if (!shm) { perror("obs_shm_create (shm_open)"); return 1; }
	signal(SIGINT, on_sig);
	signal(SIGTERM, on_sig);

	std::vector<Target> T = {
	    {41001, "md-shm-consumer", "market-data/shm", OBS_ROLE_CONSUMER, 2500, 55, 900, 0.0, 1.8e6,
	     {{202, 0.85, 1800, 1.1, 0.0}, {24, 0.10, 400, 0.5, 0}, {35, 0.05, 55000, 0.3, 0}}},
	    {41002, "md-unix-consumer", "market-data/unix", OBS_ROLE_CONSUMER, 42000, 78, 5200, 0.55, 90e3,
	     {{45, 0.46, 2400, 0.8, 0.002}, {232, 0.30, 3500, 1.2, 0}, {202, 0.12, 2200, 1.0, 0}, {0, 0.12, 1200, 0.7, 0}}},
	    {41003, "md-net-consumer", "market-data/net", OBS_ROLE_CONSUMER, 31000, 84, 7800, 0.5, 130e3,
	     {{45, 0.50, 4800, 0.9, 0.004}, {232, 0.28, 6500, 1.3, 0}, {202, 0.12, 2600, 1.1, 0}, {0, 0.10, 1500, 0.8, 0}}},
	    {41004, "md-net-producer", "market-data/net", OBS_ROLE_PRODUCER, 29000, 62, 3000, 0.88, 70e3,
	     {{44, 0.72, 5200, 0.8, 0.001}, {1, 0.16, 1600, 0.6, 0}, {202, 0.12, 2500, 1.0, 0}}},
	};

	fprintf(stderr, "mock_observer: writing to shm %s (interval %d ms, prefill %d s%s). Ctrl-C to stop.\n",
		OBS_SHM_NAME, interval_ms, prefill, required_only ? ", required-only" : "");

	const uint64_t start_mono = obs_now_ns();
	uint64_t next = start_mono;
	for (long long step = -prefill; !g_stop; step++) {
		bool live = step >= 0;
		double ph = std::fmod((double)(step + phase_off) + 90000.0, 90.0);
		bool burst = ph >= 40 && ph < 52;
		bool starve = ph >= 65 && ph < 73;
		long long since_start = live ? step : -1;
		uint64_t ts = live ? obs_now_ns() : start_mono - (uint64_t)(-step) * (uint64_t)interval_ms * 1000000ULL;
		double dt = interval_ms / 1000.0;

		for (Target &t : T) {
			obs_interval r;
			memset(&r, 0, sizeof r);
			r.ts_ns = ts;
			r.wall_ts_s = (obs_wall_ns() - (obs_now_ns() - ts)) / 1000000000ULL;
			r.interval_ns = (uint64_t)interval_ms * 1000000ULL;
			r.pid = t.pid;
			r.role = t.role;
			snprintf(r.comm, sizeof r.comm, "%s", t.comm);
			snprintf(r.label, sizeof r.label, "%s", t.label);
			r.valid_mask = OBS_V_SYSCALL;
			if (!required_only)
				r.valid_mask |= OBS_V_CPU | OBS_V_RSS | OBS_V_CTXSW | OBS_V_MIGRATION | OBS_V_RUNNABLE |
						OBS_V_OFFCPU | OBS_V_PAGEFAULT | OBS_V_SYSCALL_TOP | OBS_V_IO |
						OBS_V_BLOCKIO | OBS_V_THREADS;

			std::normal_distribution<double> noise(1.0, 0.04);
			double rate_mul = (burst ? 3.0 : 1.0) * (starve ? 0.55 : 1.0) * std::max(0.5, noise(g));
			double lat_mul = (burst ? 1.25 : 1.0) * (starve ? 2.5 : 1.0);

			// ---- syscalls ----
			std::vector<obs_syscall_entry> top;
			for (const SysMix &m : t.mix) {
				uint64_t h[OBS_HIST_BUCKETS] = {0};
				double mean = 0;
				double n = t.rate * dt * rate_mul * m.weight;
				uint64_t cnt = add_lognormal(h, n, m.median_ns * lat_mul, m.sigma, &mean);
				if (starve) cnt += add_lognormal(h, n * 0.015, 4.0e6, 0.7);  // scheduler stalls leak into syscalls
				if (burst && m.nr == 202) cnt += add_lognormal(h, n * 0.002, 600e3, 0.6);
				cnt = 0;
				for (unsigned b = 0; b < OBS_HIST_BUCKETS; b++) cnt += h[b];
				for (unsigned b = 0; b < OBS_HIST_BUCKETS; b++) r.hist[OBS_H_SYSCALL][b] += h[b];
				obs_syscall_entry e;
				memset(&e, 0, sizeof e);
				e.nr = m.nr;
				e.count = cnt;
				e.total_ns = (uint64_t)((double)cnt * mean * (starve ? 1.4 : 1.0));
				e.max_ns = (uint64_t)bucket_max_ns(h);
				e.errors = pois((double)cnt * m.err_frac);
				r.syscall_count += cnt;
				r.syscall_errors += e.errors;
				r.syscall_total_ns += e.total_ns;
				top.push_back(e);
			}
			std::sort(top.begin(), top.end(), [](const obs_syscall_entry &a, const obs_syscall_entry &b) { return a.total_ns > b.total_ns; });
			r.top_n = (uint32_t)std::min<size_t>(top.size(), OBS_TOPN);
			for (uint32_t i = 0; i < r.top_n; i++) r.top[i] = top[i];

			// ---- scheduler ----
			double cpu = std::min(99.0, t.cpu * (starve ? 0.6 : 1.0) * (burst ? 1.15 : 1.0) * noise(g));
			r.cpu_percent_x100 = (uint32_t)(cpu * 100);
			t.cpu_time_ms += (uint64_t)(cpu / 100.0 * dt * 1000.0);
			r.cpu_time_ms = t.cpu_time_ms;
			r.threads_alive = t.role == OBS_ROLE_CONSUMER ? 2 : 3;
			double ctx = t.ctx * rate_mul * (starve ? 2.0 : 1.0) * dt;
			r.ctx_switches = pois(ctx);
			r.cpu_migrations = pois(ctx * (starve ? 0.2 : 0.04));

			double rq_med = starve ? 10e3 : 0.6e3, rq_mean = 0;
			uint64_t rq_n = add_lognormal(r.hist[OBS_H_RUNNABLE], (double)r.ctx_switches * 0.7, rq_med, 1.0, &rq_mean);
			r.runnable_delay_ns = (uint64_t)((double)rq_n * rq_mean);
			if (starve) {  // a few long waits for a CPU: the real signature of starvation
				double tm = 0;
				uint64_t k = add_lognormal(r.hist[OBS_H_RUNNABLE], (double)rq_n * 0.005, 1.0e6, 0.6, &tm);
				r.runnable_delay_ns += (uint64_t)((double)k * tm);
			}
			double bl_mean = 0;
			uint64_t bl_n = add_lognormal(r.hist[OBS_H_OFFCPU], (double)r.ctx_switches * 0.8, t.blocked_med_ns, 1.4, &bl_mean);
			r.off_cpu_blocked_ns = (uint64_t)((double)bl_n * bl_mean);
			double or_mean = 0;
			uint64_t or_n = add_lognormal(r.hist[OBS_H_OFFCPU], (double)r.ctx_switches * 0.2, rq_med, 1.0, &or_mean);
			r.off_cpu_runnable_ns = (uint64_t)((double)or_n * or_mean);

			// ---- memory ----
			bool startup = since_start >= 0 && since_start < 4;
			r.rss_bytes = (uint64_t)((8.0 + (live ? std::min(24.0, 0.05 * (double)step) : 2.0) + (startup ? since_start * 3.0 : 0)) * 1048576.0);
			r.page_faults_minor = pois(startup ? 20000.0 / (1 + since_start) : 6.0 * dt);
			r.page_faults_major = startup && since_start < 2 ? pois(40) : 0;
			add_lognormal(r.hist[OBS_H_PAGEFAULT], (double)r.page_faults_minor, 700, 0.5);
			add_lognormal(r.hist[OBS_H_PAGEFAULT], (double)r.page_faults_major, 4e6, 0.6);

			// ---- I/O ----
			uint64_t ops = pois((double)r.syscall_count * t.io_frac);
			(t.role == OBS_ROLE_CONSUMER ? r.read_ops : r.write_ops) = ops;
			(t.role == OBS_ROLE_CONSUMER ? r.read_bytes : r.write_bytes) = ops * 32;
			r.io_errors = pois((double)ops * 0.00002);
			add_lognormal(r.hist[OBS_H_IO], (double)ops, 2500 * lat_mul, 0.8);
			if (t.role == OBS_ROLE_PRODUCER && startup && since_start < 2) {
				r.block_io_requests = pois(40);
				add_lognormal(r.hist[OBS_H_BLOCKIO], (double)r.block_io_requests, 400e3, 0.7);
			}
			r.threads_started = since_start == 0 ? r.threads_alive : 0;

			obs_publish_interval(shm, &r);

			// ---- events ----
			auto ev = [&](uint32_t type, uint32_t nr, uint64_t dur, uint32_t flags) {
				obs_event e;
				memset(&e, 0, sizeof e);
				e.ts_ns = ts - (uint64_t)(unif(0, 0.9) * 1e9 * dt);
				e.pid = t.pid;
				e.tid = t.pid + (int)(g() % 3);
				e.type = type; e.syscall_nr = nr; e.duration_ns = dur; e.flags = flags;
				obs_publish_event(shm, &e);
			};
			if (since_start == 0)
				for (uint32_t i = 0; i < r.threads_alive; i++) ev(OBS_EV_THREAD_START, 0, 0, 0);
			if (!required_only) {
				if (burst && (int)ph == 40 && t.role == OBS_ROLE_PRODUCER)
					ev(OBS_EV_THREAD_START, 0, 0, 0);
			}
		}

		if (live) {
			next += (uint64_t)interval_ms * 1000000ULL;
			uint64_t now = obs_now_ns();
			if (next > now) {
				struct timespec d = {(time_t)((next - now) / 1000000000ULL), (long)((next - now) % 1000000000ULL)};
				nanosleep(&d, nullptr);
			}
			if (step % 10 == 0) fprintf(stderr, "\rmock_observer: t=%llds phase=%2.0f %s    ", step, ph, burst ? "[burst]" : starve ? "[CPU starvation]" : "");
		}
	}
	fprintf(stderr, "\nmock_observer: stopping, removing shm.\n");
	obs_shm_destroy(shm);
	return 0;
}
