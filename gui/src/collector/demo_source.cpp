#include "collector/demo_source.h"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstring>

namespace {
double phi(double z) { return 0.5 * std::erfc(-z / std::sqrt(2.0)); }
}  // namespace

const std::vector<DemoSource::Target> &DemoSource::targets() {
	static const std::vector<Target> t = {
	    {41001, "md-shm-consumer", "market-data/shm", OBS_ROLE_CONSUMER},
	    {41002, "md-unix-consumer", "market-data/unix", OBS_ROLE_CONSUMER},
	    {41003, "md-net-consumer", "market-data/net", OBS_ROLE_CONSUMER},
	    {41004, "md-net-producer", "market-data/net", OBS_ROLE_PRODUCER},
	};
	return t;
}

DemoSource::DemoSource(const Options &o) : opt_(o) {
	params_ = {
	    {2500, 55, 900, 0.0, 1.8e6,
	     {{202, 0.85, 1800, 1.1, 0.0}, {24, 0.10, 400, 0.5, 0}, {35, 0.05, 55000, 0.3, 0}}},
	    {42000, 78, 5200, 0.55, 90e3,
	     {{45, 0.46, 2400, 0.8, 0.002}, {232, 0.30, 3500, 1.2, 0}, {202, 0.12, 2200, 1.0, 0}, {0, 0.12, 1200, 0.7, 0}}},
	    {31000, 84, 7800, 0.5, 130e3,
	     {{45, 0.50, 4800, 0.9, 0.004}, {232, 0.28, 6500, 1.3, 0}, {202, 0.12, 2600, 1.1, 0}, {0, 0.10, 1500, 0.8, 0}}},
	    {29000, 62, 3000, 0.88, 70e3,
	     {{44, 0.72, 5200, 0.8, 0.001}, {1, 0.16, 1600, 0.6, 0}, {202, 0.12, 2500, 1.0, 0}}},
	};
}

double DemoSource::unif(double a, double b) { return std::uniform_real_distribution<double>(a, b)(g_); }

uint64_t DemoSource::pois(double mean) {
	if (mean <= 0) return 0;
	std::poisson_distribution<long long> pd(mean);
	return (uint64_t)pd(g_);
}

// Spread n lognormal(median, sigma) durations over the histogram buckets.
uint64_t DemoSource::add_lognormal(uint64_t *h, double n, double median, double sigma, double *mean_ns) {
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

double DemoSource::bucket_max_ns(const uint64_t *h) {
	for (int b = (int)OBS_HIST_BUCKETS - 1; b >= 0; b--)
		if (h[b]) {
			double hi = b == (int)OBS_HIST_BUCKETS - 1 ? 2e10 : (double)obs_hist_upper_ns[b];
			double lo = b ? (double)obs_hist_upper_ns[b - 1] : 0;
			return lo + unif(0.3, 1.0) * (hi - lo);
		}
	return 0;
}

void DemoSource::tick(long long step, uint64_t ts, std::vector<obs_interval> &recs, std::vector<obs_event> &evs) {
	const bool live = step >= 0;
	const double ph = std::fmod((double)(step + opt_.phase_offset_s) + 90000.0, 90.0);
	const bool burst = ph >= 40 && ph < 52;
	const bool starve = ph >= 65 && ph < 73;
	const long long since_start = live ? step : -1;
	const double dt = opt_.interval_ms / 1000.0;
	const uint64_t wall_now_s = obs_wall_ns() / 1000000000ULL;
	const uint64_t mono_now = obs_now_ns();

	for (size_t ti = 0; ti < targets().size(); ti++) {
		const Target &tg = targets()[ti];
		Params &t = params_[ti];

		obs_interval r;
		memset(&r, 0, sizeof r);
		r.seq = ++seq_;
		r.ts_ns = ts;
		r.wall_ts_s = wall_now_s - (mono_now > ts ? (mono_now - ts) / 1000000000ULL : 0);
		r.interval_ns = (uint64_t)opt_.interval_ms * 1000000ULL;
		r.pid = tg.pid;
		r.role = tg.role;
		snprintf(r.comm, sizeof r.comm, "%s", tg.comm);
		snprintf(r.label, sizeof r.label, "%s", tg.label);
		r.valid_mask = OBS_V_SYSCALL;
		if (!opt_.required_only)
			r.valid_mask |= OBS_V_CPU | OBS_V_RSS | OBS_V_CTXSW | OBS_V_MIGRATION | OBS_V_RUNNABLE | OBS_V_OFFCPU |
					OBS_V_PAGEFAULT | OBS_V_SYSCALL_TOP | OBS_V_IO | OBS_V_BLOCKIO | OBS_V_THREADS;

		std::normal_distribution<double> noise(1.0, 0.04);
		double rate_mul = (burst ? 3.0 : 1.0) * (starve ? 0.55 : 1.0) * std::max(0.5, noise(g_));
		double lat_mul = (burst ? 1.25 : 1.0) * (starve ? 2.5 : 1.0);

		// ---- syscalls ----
		std::vector<obs_syscall_entry> top;
		for (const Mix &m : t.mix) {
			uint64_t h[OBS_HIST_BUCKETS] = {0};
			double mean = 0;
			double n = t.rate * dt * rate_mul * m.weight;
			add_lognormal(h, n, m.median_ns * lat_mul, m.sigma, &mean);
			if (starve) add_lognormal(h, n * 0.015, 4.0e6, 0.7);  // scheduler stalls leak into syscalls
			if (burst && m.nr == 202) add_lognormal(h, n * 0.002, 600e3, 0.6);
			uint64_t cnt = 0;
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
		double cpu = std::min(99.0, t.cpu * (starve ? 0.6 : 1.0) * (burst ? 1.15 : 1.0) * noise(g_));
		r.cpu_percent_x100 = (uint32_t)(cpu * 100);
		t.cpu_time_ms += (uint64_t)(cpu / 100.0 * dt * 1000.0);
		r.cpu_time_ms = t.cpu_time_ms;
		r.threads_alive = tg.role == OBS_ROLE_CONSUMER ? 2 : 3;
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
		(tg.role == OBS_ROLE_CONSUMER ? r.read_ops : r.write_ops) = ops;
		(tg.role == OBS_ROLE_CONSUMER ? r.read_bytes : r.write_bytes) = ops * 32;
		r.io_errors = pois((double)ops * 0.00002);
		add_lognormal(r.hist[OBS_H_IO], (double)ops, 2500 * lat_mul, 0.8);
		if (tg.role == OBS_ROLE_PRODUCER && startup && since_start < 2) {
			r.block_io_requests = pois(40);
			add_lognormal(r.hist[OBS_H_BLOCKIO], (double)r.block_io_requests, 400e3, 0.7);
		}
		r.threads_started = since_start == 0 ? r.threads_alive : 0;
		recs.push_back(r);

		// ---- events ----
		auto ev = [&](uint32_t type, uint32_t nr, uint64_t dur, uint32_t flags) {
			obs_event e;
			memset(&e, 0, sizeof e);
			e.seq = ++seq_;
			e.ts_ns = ts - (uint64_t)(unif(0, 0.9) * 1e9 * dt);
			e.pid = tg.pid;
			e.tid = tg.pid + (int)(g_() % 3);
			e.type = type; e.syscall_nr = nr; e.duration_ns = dur; e.flags = flags;
			evs.push_back(e);
		};
		if (since_start == 0)
			for (uint32_t i = 0; i < r.threads_alive; i++) ev(OBS_EV_THREAD_START, 0, 0, 0);
		if (!opt_.required_only) {
			if (burst && (int)ph == 40 && tg.role == OBS_ROLE_PRODUCER) ev(OBS_EV_THREAD_START, 0, 0, 0);
			if (starve && (int)ph == 66) ev(OBS_EV_SLOW_SYSCALL, 202, (uint64_t)unif(2e6, 6e6), 0);
			if (startup && since_start == 0) ev(OBS_EV_PAGE_FAULT, 0, (uint64_t)unif(2e6, 8e6), OBS_EVF_MAJOR);
		}
	}
}
