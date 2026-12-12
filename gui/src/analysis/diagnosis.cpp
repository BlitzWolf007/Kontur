#include "analysis/diagnosis.h"

#include <algorithm>
#include <cmath>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <limits>
#include <vector>

namespace {

const double kNaN = std::numeric_limits<double>::quiet_NaN();

bool is_diffable(RMetric m) {
	if (metric_info(m).kind != RKind::Sample) return false;
	// "vs trailing average" metrics are derived from the past, meaningless for a diff.
	return m != RMetric::SYSCALLS_VS_AVG && m != RMetric::P99_VS_AVG && m != RMetric::CTX_VS_AVG &&
	       m != RMetric::CPU_VS_AVG;
}

double mval(const ProcessData &p, size_t idx, RMetric m) { return RuleEngine::metric_value(p, idx, m); }

std::string sfmt(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
std::string sfmt(const char *fmt, ...) {
	char b[320];
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(b, sizeof b, fmt, ap);
	va_end(ap);
	return b;
}

std::string fus(double us) { return fmt_ns(us * 1e3); }  // microseconds -> "4.5ms"

double ratio(double a, double b) {
	if (std::isnan(a) || std::isnan(b) || b <= 1e-9) return kNaN;
	return a / b;
}
double median_of(std::vector<double> v) {
	if (v.empty()) return kNaN;
	std::nth_element(v.begin(), v.begin() + v.size() / 2, v.end());
	return v[v.size() / 2];
}
double clamp01(double v) { return v < 0 ? 0 : v > 1 ? 1 : v; }

}  // namespace

// =========================================================== 1. Baseline

Baseline::Baseline() {
	for (int i = 0; i < (int)RMetric::COUNT; i++) mean[i] = sd[i] = kNaN;
}

size_t sample_at(const ProcessData &p, double t) {
	size_t lo = 0, hi = p.s.size();
	while (lo < hi) {
		size_t mid = (lo + hi) / 2;
		if (p.s[mid].end_s < t - 1e-6) lo = mid + 1; else hi = mid;
	}
	return p.s.empty() ? 0 : std::min(lo, p.s.size() - 1);
}

Baseline make_baseline(const ProcessData &p, size_t onset_idx) {
	Baseline b;
	if (onset_idx < Baseline::kGapBeforeOnset + Baseline::kMinSamples || onset_idx >= p.s.size()) return b;
	b.i1 = onset_idx - Baseline::kGapBeforeOnset;
	b.i0 = b.i1 > Baseline::kMaxSamples ? b.i1 - Baseline::kMaxSamples : 0;
	if (b.i1 - b.i0 < Baseline::kMinSamples) return b;
	b.t0 = p.s[b.i0].end_s;
	b.t1 = p.s[b.i1 - 1].end_s;
	b.ok = true;
	for (int mi = 0; mi < (int)RMetric::COUNT; mi++) {
		RMetric m = (RMetric)mi;
		if (!is_diffable(m)) continue;
		std::vector<double> v;
		for (size_t i = b.i0; i < b.i1; i++) {
			double x = mval(p, i, m);
			if (!std::isnan(x)) v.push_back(x);
		}
		if (v.size() < Baseline::kMinSamples) continue;
		// Median and MAD, not mean and sd: an earlier incident inside the window must not drag "normal" up.
		const double med = median_of(v);
		for (double &x : v) x = std::fabs(x - med);
		b.mean[mi] = med;
		b.sd[mi] = 1.4826 * median_of(v);
	}
	return b;
}

// ====================================================== 2. Histogram shape

namespace {

double bucket_lo_ns(unsigned b) { return b == 0 ? 500.0 : (double)obs_hist_upper_ns[b - 1]; }
double bucket_center_ns(unsigned b) {
	double lo = bucket_lo_ns(b);
	double hi = b + 1 < OBS_HIST_BUCKETS ? (double)obs_hist_upper_ns[b] : lo * 2;
	return std::sqrt(lo * hi);
}

}  // namespace

HistShape classify_hist(const uint64_t *h) {
	HistShape s;
	const uint64_t total = hist_total(h);
	if (total < 20) {
		s.label = "Too few calls";
		s.meaning = "Fewer than 20 calls in this second, so no shape can be judged.";
		return s;
	}
	s.p50_us = hist_quantile_ns(h, obs_hist_upper_ns, 0.5) / 1e3;
	s.p99_us = hist_quantile_ns(h, obs_hist_upper_ns, 0.99) / 1e3;
	s.p999_us = hist_quantile_ns(h, obs_hist_upper_ns, 0.999) / 1e3;

	double f[OBS_HIST_BUCKETS];
	for (unsigned b = 0; b < OBS_HIST_BUCKETS; b++) f[b] = (double)h[b] / (double)total;

	// Two clusters: two separate peaks (>= 5% each, >= 4 buckets apart ~ a decade)
	// with a clear valley between them.
	unsigned m1 = 0;
	for (unsigned b = 1; b < OBS_HIST_BUCKETS; b++) if (f[b] > f[m1]) m1 = b;
	int best = -1;
	double best_f = 0;
	unsigned valley_at = 0;
	for (unsigned b = 0; b < OBS_HIST_BUCKETS; b++) {
		bool peak = f[b] >= 0.05 && (b == 0 || f[b] >= f[b - 1]) && (b + 1 == OBS_HIST_BUCKETS || f[b] >= f[b + 1]);
		if (!peak || b == m1) continue;
		unsigned d = b > m1 ? b - m1 : m1 - b;
		if (d < 4) continue;
		unsigned lo = std::min(b, m1), hi = std::max(b, m1);
		double valley = 1;
		unsigned vat = lo;
		for (unsigned k = lo + 1; k < hi; k++) if (f[k] < valley) { valley = f[k]; vat = k; }
		if (valley <= 0.5 * std::min(f[b], f[m1]) && f[b] > best_f) { best = (int)b; best_f = f[b]; valley_at = vat; }
	}
	if (best >= 0) {
		unsigned lo = std::min((unsigned)best, m1), hi = std::max((unsigned)best, m1);
		s.kind = ShapeKind::TwoClusters;
		s.label = "Two clusters";
		s.fast_us = bucket_center_ns(lo) / 1e3;
		s.slow_us = bucket_center_ns(hi) / 1e3;
		double share = 0;
		for (unsigned b = valley_at; b < OBS_HIST_BUCKETS; b++) share += f[b];
		s.slow_share = share;
		s.meaning = sfmt("Two separate groups: a fast path around %s and a slow path around %s (%.0f%% of calls). "
				 "Typical when only some calls hit a lock, an I/O wait or a network round trip.",
				 fus(s.fast_us).c_str(), fus(s.slow_us).c_str(), 100.0 * share);
		return s;
	}
	if (s.p99_us / std::max(s.p50_us, 1e-3) >= 6 || s.p999_us / std::max(s.p50_us, 1e-3) >= 30) {
		s.kind = ShapeKind::HeavyTail;
		s.label = "Heavy tail";
		s.meaning = sfmt("Most calls are fast (p50 %s) but a few are far slower (p99.9 %s). Typical of occasional "
				 "stalls: waiting for a CPU, a lock, or one slow dependency.",
				 fus(s.p50_us).c_str(), fus(s.p999_us).c_str());
		return s;
	}
	s.kind = ShapeKind::Tight;
	s.label = "Tight";
	s.meaning = sfmt("Almost all calls take about the same time (p50 %s, p99 %s): predictable.", fus(s.p50_us).c_str(),
			 fus(s.p99_us).c_str());
	return s;
}

std::string describe_shift(const uint64_t *normal, const uint64_t *bad) {
	if (hist_total(normal) < 20 || hist_total(bad) < 20) return "Not enough calls to compare the two distributions.";
	double a50 = hist_quantile_ns(normal, obs_hist_upper_ns, 0.5), b50 = hist_quantile_ns(bad, obs_hist_upper_ns, 0.5);
	double a99 = hist_quantile_ns(normal, obs_hist_upper_ns, 0.99), b99 = hist_quantile_ns(bad, obs_hist_upper_ns, 0.99);
	double r50 = b50 / std::max(a50, 1.0), r99 = b99 / std::max(a99, 1.0);
	if (r50 >= 2)
		return sfmt("The whole distribution shifted right: the typical call is %.1fx slower (p50 %s -> %s). That points "
			    "to a system-wide cause (CPU contention, throttling, a slower dependency), not a rare stall.",
			    r50, fmt_ns(a50).c_str(), fmt_ns(b50).c_str());
	if (r99 >= 3)
		return sfmt("Tail event: the typical call barely changed (p50 x%.1f) but the slow calls got much slower "
			    "(p99 %s -> %s, x%.0f). A rare stall hit some calls while most were fine.",
			    r50, fmt_ns(a99).c_str(), fmt_ns(b99).c_str(), r99);
	return sfmt("The distribution shape did not change much (p50 x%.1f, p99 x%.1f).", r50, r99);
}

// =============================================================== 3. Blame

Blame blame_of(const Sample &s) {
	Blame b;
	const obs_interval &r = s.r;
	const double dt = s.duration_s > 0 ? s.duration_s : 1.0;
	b.have_cpu = (r.valid_mask & OBS_V_CPU) != 0;
	b.have_runnable = (r.valid_mask & OBS_V_RUNNABLE) != 0;
	b.have_blocked = (r.valid_mask & OBS_V_OFFCPU) != 0;
	if (!b.have_cpu && !b.have_runnable && !b.have_blocked) return b;
	double threads = 1;
	if ((r.valid_mask & OBS_V_THREADS) && r.threads_alive > 0) threads = r.threads_alive;
	else if (b.have_cpu) threads = std::max(1.0, std::ceil(r.cpu_percent_x100 / 100.0 / 100.0));
	b.budget_s = threads * dt;
	if (b.have_cpu) b.on_cpu_s = r.cpu_percent_x100 / 100.0 / 100.0 * dt;
	if (b.have_runnable) b.runnable_s = (double)r.runnable_delay_ns / 1e9;
	if (b.have_blocked) b.blocked_s = (double)r.off_cpu_blocked_ns / 1e9;
	b.in_syscall_s = (double)r.syscall_total_ns / 1e9;
	double used = b.on_cpu_s + b.runnable_s + b.blocked_s;
	if (used > b.budget_s) b.budget_s = used;  // overlapping measurements: widen the budget
	b.other_s = b.budget_s - used;
	b.valid = true;
	return b;
}

Blame blame_mean(const ProcessData &p, size_t i0, size_t i1) {
	Blame m;
	size_t n = 0;
	for (size_t i = i0; i < i1 && i < p.s.size(); i++) {
		Blame b = blame_of(p.s[i]);
		if (!b.valid) continue;
		m.have_cpu = b.have_cpu; m.have_runnable = b.have_runnable; m.have_blocked = b.have_blocked;
		m.budget_s += b.budget_s; m.on_cpu_s += b.on_cpu_s; m.runnable_s += b.runnable_s;
		m.blocked_s += b.blocked_s; m.other_s += b.other_s; m.in_syscall_s += b.in_syscall_s;
		n++;
	}
	if (!n) return m;
	double k = 1.0 / (double)n;
	m.budget_s *= k; m.on_cpu_s *= k; m.runnable_s *= k; m.blocked_s *= k; m.other_s *= k; m.in_syscall_s *= k;
	m.valid = true;
	return m;
}

// ========================================================== 4. First movers

namespace {
struct MoverSpec { RMetric m; double floor; };
const MoverSpec kMovers[] = {
    {RMetric::P99_US, 30},          {RMetric::SLOW_1MS_PCT, 0.2},   {RMetric::SYSCALLS_PER_S, 100},
    {RMetric::ERROR_PCT, 0.5},      {RMetric::CPU_PCT, 5},          {RMetric::RUNNABLE_PCT, 0.3},
    {RMetric::CTX_PER_S, 200},      {RMetric::MIGR_PER_S, 30},      {RMetric::PF_MAJOR_PER_S, 1},
    {RMetric::PF_MINOR_PER_S, 200}, {RMetric::RSS_MB, 2},           {RMetric::BLOCKIO_P99_US, 1000},
    {RMetric::IO_P99_US, 50},       {RMetric::OFFCPU_BLOCKED_PCT, 1},
};
}  // namespace

std::vector<FirstMover> first_movers(const ProcessData &p, const Baseline &b, size_t onset_idx) {
	std::vector<FirstMover> out;
	if (!b.ok || onset_idx >= p.s.size()) return out;
	const size_t end = std::min(onset_idx + 2, p.s.size() - 1);
	const double onset_t = p.s[onset_idx].end_s;
	for (const MoverSpec &sp : kMovers) {
		double mean = b.m(sp.m), sd = b.sd[(int)sp.m];
		if (std::isnan(mean) || std::isnan(sd)) continue;
		// "Left its normal range": far in absolute terms (4 sd, noise floor) and big in relative terms (50%).
		auto outside = [&](double v, bool *up) {
			if (std::isnan(v)) return false;
			double dev = std::fabs(v - mean);
			*up = v > mean;
			return dev >= 4 * std::max({sd, 0.05 * std::fabs(mean), sp.floor}) &&
			       dev >= 0.5 * std::max(std::fabs(mean), sp.floor);
		};
		for (size_t k = b.i1; k <= end; k++) {
			bool up = true, up2 = true;
			double v = mval(p, k, sp.m);
			if (!outside(v, &up)) continue;
			if (k < end && (!outside(mval(p, k + 1, sp.m), &up2) || up2 != up)) continue;  // must persist
			FirstMover m;
			m.metric = sp.m;
			m.name = metric_info(sp.m).name;
			m.unit = metric_info(sp.m).unit;
			m.t = p.s[k].end_s;
			m.lead_s = onset_t - m.t;
			m.normal = mean;
			m.then = v;
			m.up = up;
			out.push_back(m);
			break;
		}
	}
	std::stable_sort(out.begin(), out.end(), [](const FirstMover &a, const FirstMover &c) { return a.t < c.t; });
	return out;
}

// ========================================================== 5. Hypotheses

namespace {

bool is_blocking_syscall(const char *n) {
	static const char *k[] = {"futex", "epoll_wait", "epoll_pwait", "poll", "ppoll", "select", "pselect6",
				  "recvfrom", "recvmsg", "recvmmsg", "read", "accept", "accept4", "nanosleep",
				  "clock_nanosleep", "wait4", "pause", "semop", "mq_receive"};
	for (const char *s : k) if (!strcmp(n, s)) return true;
	return false;
}

const char *verdict_for(const Hypothesis &h) {
	if (!h.measured) return "cannot tell";
	return h.score >= 0.55 ? "likely" : h.score >= 0.25 ? "possible" : h.score >= 0.10 ? "unlikely" : "ruled out";
}

}  // namespace

std::vector<Hypothesis> rank_hypotheses(const HypothesisInput &in) {
	std::vector<Hypothesis> out;
	if (!in.p || in.idx >= in.p->s.size()) return out;
	const ProcessData &p = *in.p;
	const obs_interval &r = p.s[in.idx].r;
	const bool hb = in.base && in.base->ok;
	auto W = [&](RMetric m) { return mval(p, in.idx, m); };
	auto B = [&](RMetric m) { return hb ? in.base->m(m) : kNaN; };
	auto have = [&](uint64_t bit) { return (r.valid_mask & bit) == bit; };
	auto add = [&](Hypothesis &h) {
		h.score = clamp01(h.score);
		h.verdict = verdict_for(h);
		if (h.for_.empty() && h.against.empty()) h.against.push_back("no supporting evidence in the available metrics");
		out.push_back(h);
	};
	auto unmeasured = [&](const char *name, const char *idea, const char *needs) {
		Hypothesis h;
		h.name = name; h.idea = idea; h.measured = false;
		h.against.push_back(std::string("the observer does not report ") + needs);
		add(h);
	};

	const double p99 = W(RMetric::P99_US), p99b = B(RMetric::P99_US);
	const double lat_ratio = ratio(p99, p99b);
	const double run = W(RMetric::RUNNABLE_PCT), runb = B(RMetric::RUNNABLE_PCT);
	uint32_t slow_nr = 0;
	uint64_t slow_ns = 0;
	for (uint32_t i = 0; i < r.top_n && i < OBS_TOPN; i++)
		if (r.top[i].max_ns > slow_ns) { slow_ns = r.top[i].max_ns; slow_nr = r.top[i].nr; }
	const char *slow_name = slow_ns ? syscall_name(slow_nr) : "";

	// ---- CPU starvation: threads are ready but the scheduler gives them no core.
	if (!have(OBS_V_RUNNABLE)) {
		unmeasured("CPU starvation", "Threads are ready to run but wait for a free core.", "runnable delay");
	} else {
		Hypothesis h;
		h.name = "CPU starvation";
		h.idea = "Threads are ready to run but wait for a free core (other work is using the CPUs).";
		h.score += 0.65 * clamp01((run - std::max(std::isnan(runb) ? 0.0 : runb, 0.1)) / 4.0);
		if (run >= 1) h.for_.push_back(sfmt("threads were ready-but-waiting for a CPU %.1f%% of the time%s", run,
						   std::isnan(runb) ? "" : sfmt(" (normal %.1f%%)", runb).c_str()));
		else h.against.push_back(sfmt("waiting for a CPU is only %.2f%% of the time", run));
		double rp99 = W(RMetric::RUNNABLE_P99_US);
		if (!std::isnan(rp99) && rp99 >= 1000) { h.score += 0.2; h.for_.push_back(sfmt("single waits for a CPU reached p99 %s", fus(rp99).c_str())); }
		double cx = ratio(W(RMetric::CTX_PER_S), B(RMetric::CTX_PER_S));
		if (!std::isnan(cx) && cx >= 1.5) { h.score += 0.15; h.for_.push_back(sfmt("context switches are %.1fx normal", cx)); }
		double mg = ratio(W(RMetric::MIGR_PER_S), B(RMetric::MIGR_PER_S));
		if (!std::isnan(mg) && mg >= 2) { h.score += 0.1; h.for_.push_back(sfmt("CPU migrations are %.1fx normal", mg)); }
		add(h);
	}

	// ---- Blocked on something external: IPC peer, network, lock, timer.
	if (!have(OBS_V_SYSCALL)) {
		unmeasured("Blocked on an external wait", "Calls sleep until a peer, socket or lock responds.", "syscall latency");
	} else {
		Hypothesis h;
		h.name = "Blocked on an external wait";
		h.idea = "Calls sleep inside the kernel until a peer, socket, lock or timer responds; the CPU is not the limit.";
		bool elevated = (!std::isnan(lat_ratio) && lat_ratio >= 2) || p99 >= 1000;
		if (!elevated) {
			h.score = 0.05;
			h.against.push_back(sfmt("syscall latency is not elevated (p99 %s)", fus(p99).c_str()));
		} else {
			h.score = 0.45;
			h.for_.push_back(sfmt("syscall p99 is %s%s", fus(p99).c_str(),
					      std::isnan(lat_ratio) ? "" : sfmt(" (%.1fx normal)", lat_ratio).c_str()));
			const bool cpu_wait = !std::isnan(run) && run >= 1;
			if (cpu_wait) {
				h.score -= 0.35;
				h.against.push_back(sfmt("waiting for a CPU (%.1f%%) already explains the slowness", run));
			} else if (!std::isnan(run)) {
				h.for_.push_back(sfmt("CPU wait is low (%.2f%%), so the delay is not the scheduler", run));
			}
			if (slow_ns && is_blocking_syscall(slow_name)) {
				if (!cpu_wait) {
					h.score += 0.3;
					h.for_.push_back(sfmt("slowest call was %s (%s), a call that blocks by design", slow_name, fmt_ns((double)slow_ns).c_str()));
				}
			} else if (slow_ns) {
				h.against.push_back(sfmt("slowest call was %s, not a typical blocking call", slow_name));
			}
			double bl = W(RMetric::OFFCPU_BLOCKED_PCT), blb = B(RMetric::OFFCPU_BLOCKED_PCT);
			double blr = ratio(bl, blb);
			if (!std::isnan(blr) && blr >= 2 && bl >= 5) { h.score += 0.2; h.for_.push_back(sfmt("threads spent %.0f%% of their time blocked (normal %.0f%%)", bl, blb)); }
			double cpt = W(RMetric::CPU_PER_THREAD_PCT);
			if (!std::isnan(cpt) && cpt >= 95) { h.score -= 0.2; h.against.push_back(sfmt("threads are running flat out (%.0f%% each)", cpt)); }
		}
		add(h);
	}

	// ---- Failing syscalls
	if (!have(OBS_V_SYSCALL)) {
		unmeasured("Failing syscalls", "Many calls return errors (retries, resets, timeouts).", "syscall errors");
	} else {
		Hypothesis h;
		h.name = "Failing syscalls";
		h.idea = "Many calls return errors (retries, connection resets, timeouts) and the error path is slow.";
		double e = W(RMetric::ERROR_PCT), eb = B(RMetric::ERROR_PCT);
		h.score = clamp01((e - (std::isnan(eb) ? 0 : eb)) / 5.0);
		if (e >= 1) {
			h.for_.push_back(sfmt("%.1f%% of syscalls failed%s", e, std::isnan(eb) ? "" : sfmt(" (normal %.1f%%)", eb).c_str()));
			uint32_t enr = 0; uint64_t emax = 0;
			for (uint32_t i = 0; i < r.top_n && i < OBS_TOPN; i++) if (r.top[i].errors > emax) { emax = r.top[i].errors; enr = r.top[i].nr; }
			if (emax) h.for_.push_back(sfmt("most errors came from %s (%llu this second)", syscall_name(enr), (unsigned long long)emax));
		} else {
			h.against.push_back(sfmt("only %.2f%% of syscalls failed", e));
		}
		add(h);
	}

	// ---- Memory pressure / paging
	if (!have(OBS_V_PAGEFAULT)) {
		unmeasured("Memory pressure / paging", "Memory had to be fetched from disk or newly mapped.", "page faults");
	} else {
		Hypothesis h;
		h.name = "Memory pressure / paging";
		h.idea = "Memory had to be fetched from disk (major faults) or was mapped in bulk (fault storm), stalling threads.";
		double pm = W(RMetric::PF_MAJOR_PER_S), pn = W(RMetric::PF_MINOR_PER_S), pnb = B(RMetric::PF_MINOR_PER_S);
		h.score += 0.7 * clamp01(pm / 50.0);
		if (pm >= 1) h.for_.push_back(sfmt("%.0f major page faults per second (each one reads from disk)", pm));
		else h.against.push_back("no major page faults (nothing was read back from disk)");
		double pr = ratio(pn, pnb);
		if (!std::isnan(pr) && pr >= 3 && pn >= 1000) { h.score += 0.2; h.for_.push_back(sfmt("minor page faults are %.1fx normal (%.0f/s)", pr, pn)); }
		double gr = W(RMetric::RSS_GROWTH_MB_MIN);
		if (!std::isnan(gr) && gr >= 20) { h.score += 0.2; h.for_.push_back(sfmt("memory is growing %.0f MB/min", gr)); }
		add(h);
	}

	// ---- Slow disk
	if (!have(OBS_V_BLOCKIO) && !have(OBS_V_IO)) {
		unmeasured("Slow disk / block I/O", "Disk requests take long and threads wait for them.", "block I/O or I/O latency");
	} else {
		Hypothesis h;
		h.name = "Slow disk / block I/O";
		h.idea = "Disk requests take long and the threads wait for them.";
		double blk = W(RMetric::BLOCKIO_P99_US), iop = W(RMetric::IO_P99_US), iob = B(RMetric::IO_P99_US);
		if (!std::isnan(blk)) h.score += 0.7 * clamp01(blk / 50000.0);
		if (!std::isnan(blk) && blk >= 10000) h.for_.push_back(sfmt("disk requests took p99 %s", fus(blk).c_str()));
		else if (r.block_io_requests == 0) h.against.push_back("no block I/O requests this second");
		else h.against.push_back(sfmt("disk requests are fast (p99 %s)", fus(blk).c_str()));
		double ir = ratio(iop, iob);
		if (!std::isnan(ir) && ir >= 5 && iop >= 1000) { h.score += 0.3; h.for_.push_back(sfmt("read/write calls are %.1fx slower than normal (p99 %s)", ir, fus(iop).c_str())); }
		add(h);
	}

	// ---- CPU-bound
	{
		double cpt = W(RMetric::CPU_PER_THREAD_PCT), cpu = W(RMetric::CPU_PCT), cpb = B(RMetric::CPU_PCT);
		if (std::isnan(cpt)) {
			unmeasured("CPU-bound work", "The process itself is the bottleneck: its threads run flat out.", "CPU and thread counts");
		} else {
			Hypothesis h;
			h.name = "CPU-bound work";
			h.idea = "The process itself is the bottleneck: its threads run flat out, nobody else is taking the CPU.";
			h.score = clamp01((cpt - 70) / 25.0);
			if (cpt >= 90) h.for_.push_back(sfmt("each thread used %.0f%% of a core (%.0f%% in total)", cpt, cpu));
			else h.against.push_back(sfmt("threads are only %.0f%% busy: there is spare CPU", cpt));
			double cr = ratio(cpu, cpb);
			if (!std::isnan(cr) && cr >= 1.5 && cpt >= 70) { h.score += 0.15; h.for_.push_back(sfmt("CPU use is %.1fx normal", cr)); }
			if (!std::isnan(run) && run >= 1 && cpt >= 90) h.against.push_back("it also waits for CPU, so this may be starvation rather than its own load");
			add(h);
		}
	}

	// ---- Traffic surge
	if (!have(OBS_V_SYSCALL)) {
		unmeasured("Traffic surge", "More work arrived, so calls queue behind each other.", "syscall counts");
	} else {
		Hypothesis h;
		h.name = "Traffic surge";
		h.idea = "More work arrived than usual, so calls queue behind each other and latency grows with load.";
		double sr = ratio(W(RMetric::SYSCALLS_PER_S), B(RMetric::SYSCALLS_PER_S));
		if (std::isnan(sr)) {
			h.score = 0;
			h.against.push_back("no baseline to compare the call rate with yet");
		} else {
			h.score = clamp01((sr - 1.0) / 2.0);
			if (sr >= 1.8) h.for_.push_back(sfmt("call rate is %.1fx normal (%s/s)", sr, fmt_count(W(RMetric::SYSCALLS_PER_S)).c_str()));
			else h.against.push_back(sfmt("call rate is about normal (%.1fx)", sr));
		}
		add(h);
	}

	// ---- Stall / hang
	if (!have(OBS_V_SYSCALL) && !in.target_silent) {
		unmeasured("Stall or hang", "The process stopped making progress.", "syscall counts");
	} else {
		Hypothesis h;
		h.name = "Stall or hang";
		h.idea = "The process stopped making progress (deadlock, blocked peer, crash, lost attachment).";
		double sr = ratio(W(RMetric::SYSCALLS_PER_S), B(RMetric::SYSCALLS_PER_S));
		if (in.target_silent) {
			h.score = 1.0;
			h.for_.push_back("the target stopped reporting: hung, exited, or the observer lost it");
		} else if (!std::isnan(sr) && sr <= 0.6) {
			h.score = clamp01((0.6 - sr) / 0.5);
			h.for_.push_back(sfmt("throughput dropped to %.0f%% of normal", 100 * sr));
		} else {
			h.against.push_back(std::isnan(sr) ? "no baseline to compare throughput with yet"
				: sr > 1.2 ? sfmt("throughput is up (%.0f%% of normal), not down", 100 * sr)
					   : sfmt("throughput is normal (%.0f%% of baseline)", 100 * sr));
		}
		add(h);
	}

	// ---- Measurement problem (only when it applies)
	double loss = W(RMetric::DATA_LOSS_PER_S);
	if (!std::isnan(loss) && loss > 0) {
		Hypothesis h;
		h.name = "Observer missed events";
		h.idea = "The numbers may be too low because the observer could not match some syscall entries and exits.";
		h.score = clamp01(0.3 + loss / 100.0);
		h.for_.push_back(sfmt("%.0f events per second were not matched/started", loss));
		add(h);
	}

	std::stable_sort(out.begin(), out.end(), [](const Hypothesis &a, const Hypothesis &b) {
		if (a.measured != b.measured) return a.measured;
		return a.score > b.score;
	});
	return out;
}

// ========================================================== 6. Moment diff

double moment_mean(const ProcessData &p, RMetric m, double t0, double t1) {
	if (p.s.empty()) return kNaN;
	double sum = 0;
	size_t c = 0;
	for (size_t i = sample_at(p, t0 - 1e-6); i < p.s.size() && p.s[i].end_s <= t1 + 1e-6; i++) {
		if (p.s[i].end_s < t0 - 1e-6) continue;
		double v = mval(p, i, m);
		if (!std::isnan(v)) { sum += v; c++; }
	}
	if (c) return sum / (double)c;
	// empty range: the sample nearest to the middle
	size_t i = sample_at(p, 0.5 * (t0 + t1));
	return mval(p, i, m);
}

std::vector<DiffRow> diff_moments(const ProcessData &p, double a0, double a1, double b0, double b1) {
	std::vector<DiffRow> out;
	for (int mi = 0; mi < (int)RMetric::COUNT; mi++) {
		RMetric m = (RMetric)mi;
		if (!is_diffable(m)) continue;
		DiffRow d;
		d.metric = m;
		d.name = metric_info(m).name;
		d.unit = metric_info(m).unit;
		d.a = moment_mean(p, m, a0, a1);
		d.b = moment_mean(p, m, b0, b1);
		d.valid = !std::isnan(d.a) && !std::isnan(d.b);
		if (d.valid) {
			d.delta = d.b - d.a;
			d.pct = std::fabs(d.a) > 1e-9 ? d.delta / std::fabs(d.a) * 100.0 : (std::fabs(d.delta) < 1e-9 ? 0.0 : kNaN);
		}
		out.push_back(d);
	}
	return out;
}

// ========================================================= 7. One incident

Diagnosis diagnose(const ProcessData &p, const DiagnosisInput &in) {
	Diagnosis d;
	if (p.s.empty()) return d;
	d.valid = true;
	d.onset_t = in.onset_t;
	d.onset_idx = sample_at(p, in.onset_t);
	const size_t end_idx = in.end_t < 0 ? p.s.size() - 1 : std::max(d.onset_idx, sample_at(p, in.end_t));
	d.base = make_baseline(p, d.onset_idx);

	// Worst sample: the most extreme value of the metric that triggered the main alert.
	d.worst_idx = end_idx;
	{
		double bestv = kNaN;
		size_t from = d.onset_idx >= 2 ? d.onset_idx - 2 : 0;
		for (size_t i = from; i <= end_idx; i++) {
			double v = mval(p, i, in.primary);
			if (std::isnan(v)) continue;
			if (std::isnan(bestv) || (in.primary_greater ? v > bestv : v < bestv)) { bestv = v; d.worst_idx = i; }
		}
	}
	d.worst_t = p.s[d.worst_idx].end_s;

	d.p99_normal_us = d.base.ok ? d.base.m(RMetric::P99_US) : kNaN;
	d.p99_worst_us = mval(p, d.worst_idx, RMetric::P99_US);

	// Histogram shapes: baseline range merged versus the worst second.
	uint64_t hn[OBS_HIST_BUCKETS] = {0};
	if (d.base.ok)
		for (size_t i = d.base.i0; i < d.base.i1; i++)
			for (unsigned b = 0; b < OBS_HIST_BUCKETS; b++) hn[b] += p.s[i].r.hist[OBS_H_SYSCALL][b];
	const uint64_t *hw = p.s[d.worst_idx].r.hist[OBS_H_SYSCALL];
	d.shape_normal = classify_hist(hn);
	d.shape_worst = classify_hist(hw);
	d.shift_text = d.base.ok ? describe_shift(hn, hw) : "No baseline yet, so the shape cannot be compared.";

	if (d.base.ok) d.blame_normal = blame_mean(p, d.base.i0, d.base.i1);
	d.blame_worst = blame_of(p.s[d.worst_idx]);

	d.movers = first_movers(p, d.base, d.onset_idx);
	if (!d.base.ok) {
		d.mover_sentence = "Not enough history before the incident (needs about 20 s) to tell which metric moved first.";
	} else if (d.movers.empty()) {
		d.mover_sentence = "No metric clearly left its normal range before the alert fired.";
	} else {
		// group metrics that changed in the same second: their order cannot be told apart at 1 Hz
		struct Group { double t; double lead; std::vector<const FirstMover *> m; };
		std::vector<Group> groups;
		for (const FirstMover &m : d.movers) {
			if (groups.empty() || m.t - groups.back().t >= 0.5) groups.push_back({m.t, m.lead_s, {}});
			groups.back().m.push_back(&m);
		}
		auto names = [](const Group &g) {
			std::string n;
			for (size_t i = 0; i < g.m.size() && i < 3; i++) n += (i ? " + " : "") + g.m[i]->name;
			if (g.m.size() > 3) n += sfmt(" + %zu more", g.m.size() - 3);
			return n;
		};
		std::string s = "Order of change: ";
		for (size_t i = 0; i < groups.size() && i < 4; i++) {
			if (i) s += " -> ";
			s += sfmt("[%s] (%s%.0f s)", names(groups[i]).c_str(), groups[i].lead >= 0.5 ? "-" : "+", std::fabs(groups[i].lead));
		}
		if (groups.size() == 1)
			s += ". They all changed within the same second, so their order cannot be resolved at this sampling rate.";
		else
			s += sfmt(". %s moved first.", names(groups[0]).c_str());
		d.mover_sentence = s;
	}

	HypothesisInput hi;
	hi.p = &p;
	hi.idx = d.worst_idx;
	hi.base = &d.base;
	hi.target_silent = in.target_silent;
	d.hypotheses = rank_hypotheses(hi);

	if (d.base.ok) {
		const double bt0 = d.base.t0, bt1 = d.base.t1;
		d.diff = diff_moments(p, bt0, bt1, d.worst_t, d.worst_t);
	}

	// ---- plain-language headline and summary
	const Hypothesis *top = nullptr;
	for (const Hypothesis &h : d.hypotheses) if (h.measured && h.score >= 0.25) { top = &h; break; }
	std::string lat;
	if (!std::isnan(d.p99_worst_us)) {
		double lr = ratio(d.p99_worst_us, d.p99_normal_us);
		if (std::isnan(lr)) lat = sfmt("Syscall p99 was %s.", fus(d.p99_worst_us).c_str());
		else if (lr >= 1.5) lat = sfmt("Syscall p99 reached %s (%.*fx the normal %s).", fus(d.p99_worst_us).c_str(), lr < 10 ? 1 : 0, lr, fus(d.p99_normal_us).c_str());
		else lat = sfmt("Syscall p99 stayed near normal (%s, normal %s).", fus(d.p99_worst_us).c_str(), fus(d.p99_normal_us).c_str());
	}
	if (top) {
		d.headline = sfmt("%s cause: %s", top->score >= 0.55 ? "Likely" : "Possible", top->name.c_str());
		if (!top->for_.empty()) d.headline += " - " + top->for_[0];
		d.headline += ".";
		if (!lat.empty()) d.headline += " " + lat;
	} else {
		d.headline = "Unusual behaviour, but the available metrics do not point to a clear cause.";
		if (!lat.empty()) d.headline += " " + lat;
	}
	d.summary.push_back(d.mover_sentence);
	if (d.base.ok) d.summary.push_back(d.shift_text);
	if (d.blame_worst.valid && d.blame_worst.budget_s > 0) {
		auto pct = [](double x, double tot) { return tot > 0 ? 100.0 * x / tot : 0.0; };
		const Blame &w = d.blame_worst, &n = d.blame_normal;
		std::string s = sfmt("In the worst second the threads spent %.0f%% running", pct(w.on_cpu_s, w.budget_s));
		if (w.have_runnable) s += sfmt(", %.1f%% waiting for a CPU", pct(w.runnable_s, w.budget_s));
		if (w.have_blocked) s += sfmt(", %.1f%% blocked", pct(w.blocked_s, w.budget_s));
		if (n.valid && n.have_runnable) s += sfmt(" (normally %.1f%% waiting for a CPU)", pct(n.runnable_s, n.budget_s));
		d.summary.push_back(s + ".");
	}
	return d;
}
