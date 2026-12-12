#include "analysis/rules.h"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <limits>

#include "imgui.h"
#include "obs_record.h"
#include "ui/panels.h"

namespace {

const double kNaN = std::numeric_limits<double>::quiet_NaN();

const MetricInfo kInfo[(int)RMetric::COUNT] = {
    // --- syscall latency ---
    {"Syscall latency p50", "us", OBS_V_SYSCALL, RKind::Sample, "Median syscall duration (bucket estimate)."},
    {"Syscall latency p99", "us", OBS_V_SYSCALL, RKind::Sample, "99% of syscalls were at most this slow; 1% were slower."},
    {"Syscall latency p99.9", "us", OBS_V_SYSCALL, RKind::Sample, "99.9% of syscalls were at most this slow (extreme tail)."},
    {"Jitter ratio (p99.9 / p50)", "x", OBS_V_SYSCALL, RKind::Sample, "How much worse the extreme tail is than the typical case. Large = erratic."},
    {"Slow calls >= 1 ms (share)", "%", OBS_V_SYSCALL, RKind::Sample, "Percentage of syscalls that took 1 ms or more (exact: bucket boundary)."},
    {"Slow calls >= 10 ms (share)", "%", OBS_V_SYSCALL, RKind::Sample, "Percentage of syscalls that took 10 ms or more (the assignment's last bucket)."},
    {"Slow calls >= 10 ms (count per s)", "/s", OBS_V_SYSCALL, RKind::Sample, "How many syscalls per second took 10 ms or more."},
    {"Slowest single syscall", "us", OBS_V_SYSCALL_TOP, RKind::Sample, "Longest single call of this interval (largest max among the per-syscall rows)."},
    // --- throughput / errors / data quality ---
    {"Syscalls per second", "/s", OBS_V_SYSCALL, RKind::Sample, "Completed syscalls divided by the interval length."},
    {"Syscall error rate", "%", OBS_V_SYSCALL, RKind::Sample, "Failed syscalls as a percentage of all syscalls."},
    {"Syscall errors per second", "/s", OBS_V_SYSCALL, RKind::Sample, "Absolute count of failed syscalls per second."},
    {"Time spent inside syscalls", "%", OBS_V_SYSCALL, RKind::Sample, "Summed syscall duration over wall time (summed over threads, can exceed 100)."},
    {"Observer data loss per second", "/s", OBS_V_SYSCALL, RKind::Sample, "Unmatched syscall exits + failed starts: the observer missed events, so numbers may be too low."},
    // --- CPU / scheduler ---
    {"CPU utilisation", "%", OBS_V_CPU, RKind::Sample, "100% = one full core; can exceed 100 with several threads."},
    {"CPU per thread", "%", OBS_V_CPU | OBS_V_THREADS, RKind::Sample, "CPU % divided by live threads. Near 100 = threads are pinned busy (CPU-bound)."},
    {"Time waiting for a CPU (runnable)", "%", OBS_V_RUNNABLE, RKind::Sample, "Share of the interval threads were ready but had no CPU (summed over threads)."},
    {"Runnable delay p99", "us", OBS_V_RUNNABLE, RKind::Sample, "99th percentile of single waits for a CPU."},
    {"Blocked (off-CPU) time", "%", OBS_V_OFFCPU, RKind::Sample, "Share of the interval threads slept waiting for an event/IO (summed over threads)."},
    {"Context switches per second", "/s", OBS_V_CTXSW, RKind::Sample, "How often threads were switched off a CPU."},
    {"CPU migrations per second", "/s", OBS_V_MIGRATION, RKind::Sample, "Threads moved to another core."},
    // --- memory ---
    {"Resident memory (RSS)", "MB", OBS_V_RSS, RKind::Sample, "Real RAM used (snapshot)."},
    {"RSS growth (trailing 30-60 s)", "MB/min", OBS_V_RSS, RKind::Sample, "Slope of memory use over the last up to 60 samples (needs 30+). Positive and steady = leak."},
    {"Major page faults per second", "/s", OBS_V_PAGEFAULT, RKind::Sample, "Faults that needed disk I/O. Normally 0 in steady state."},
    {"Minor page faults per second", "/s", OBS_V_PAGEFAULT, RKind::Sample, "Faults resolved in memory."},
    // --- I/O ---
    {"I/O throughput (read+write)", "MB/s", OBS_V_IO, RKind::Sample, "Bytes read plus written per second."},
    {"I/O errors per second", "/s", OBS_V_IO, RKind::Sample, "Failed read/write operations."},
    {"I/O operation latency p99", "us", OBS_V_IO, RKind::Sample, "99th percentile of single read/write operations."},
    {"Block I/O latency p99", "us", OBS_V_BLOCKIO, RKind::Sample, "99th percentile of disk requests (issue to completion)."},
    // --- threads ---
    {"Threads alive", "threads", OBS_V_THREADS, RKind::Sample, "Live threads of the process. Use '<' to catch threads dying."},
    {"Thread churn per second", "/s", OBS_V_THREADS, RKind::Sample, "Threads started plus exited per second. Steady state should be 0."},
    // --- relative to own history ---
    {"Syscalls/s vs trailing average", "x", OBS_V_SYSCALL, RKind::Sample, "Current rate divided by the mean of the previous 60 samples (needs 10+). 3 = triple the usual, 0.2 = collapsed."},
    {"p99 latency vs trailing average", "x", OBS_V_SYSCALL, RKind::Sample, "Current p99 divided by the mean p99 of the previous 60 samples."},
    {"Context switches vs trailing average", "x", OBS_V_CTXSW, RKind::Sample, "Current rate divided by the mean of the previous 60 samples."},
    {"CPU vs trailing average", "x", OBS_V_CPU, RKind::Sample, "Current CPU % divided by the mean of the previous 60 samples."},
    // --- time driven ---
    {"Target silent (no new record)", "s", 0, RKind::Target, "Seconds since this target's last record. Catches a dead or hung process/observer attachment."},
    // --- link ---
    {"Records lost since last check (link)", "records", 0, RKind::Link, "Global: records the GUI failed to read in time (checked twice per second)."},
    {"Observer silence (heartbeat age)", "s", 0, RKind::Link, "Global: seconds since the observer last published."},
};

double quant_us(const obs_interval &r, int kind, double q) {
	if (!hist_total(r.hist[kind])) return kNaN;
	return hist_quantile_ns(r.hist[kind], obs_hist_upper_ns, q) / 1e3;
}

// Calls in buckets [from, end): bucket 10 = first >= 1 ms, bucket 13 = first >= 10 ms.
uint64_t calls_from_bucket(const obs_interval &r, unsigned from) {
	uint64_t n = 0;
	for (unsigned b = from; b < OBS_HIST_BUCKETS; b++) n += r.hist[OBS_H_SYSCALL][b];
	return n;
}

// Largest max_ns among the per-syscall rows; fills `nr` with that syscall.
uint64_t slowest_call_ns(const obs_interval &r, uint32_t *nr = nullptr) {
	uint64_t best = 0;
	for (uint32_t i = 0; i < r.top_n && i < OBS_TOPN; i++)
		if (r.top[i].max_ns > best) { best = r.top[i].max_ns; if (nr) *nr = r.top[i].nr; }
	return best;
}

// Human-friendly number: 12345 not 1.234e+04; small values keep 4 significant digits.
std::string num(double v) {
	char b[32];
	if (std::fabs(v) >= 1000 && std::fabs(v) < 1e12) snprintf(b, sizeof b, "%.0f", v);
	else snprintf(b, sizeof b, "%.4g", v);
	return b;
}

std::string fmt_wall(uint64_t s) {
	time_t t = (time_t)s;
	struct tm tmv;
	localtime_r(&t, &tmv);
	char b[32];
	strftime(b, sizeof b, "%H:%M:%S", &tmv);
	return b;
}

std::string fmt_wall_full(uint64_t s) {
	time_t t = (time_t)s;
	struct tm tmv;
	localtime_r(&t, &tmv);
	char b[40];
	strftime(b, sizeof b, "%Y-%m-%d %H:%M:%S", &tmv);
	return b;
}

ImVec4 sev_col(RSev s) { return s == RSev::Crit ? ImVec4(1.0f, 0.35f, 0.35f, 1) : ImVec4(1.0f, 0.75f, 0.2f, 1); }
const char *sev_name(RSev s) { return s == RSev::Crit ? "CRIT" : "WARN"; }

}  // namespace

const MetricInfo &metric_info(RMetric m) { return kInfo[(int)m]; }

RuleEngine::RuleEngine() {
	if (!load()) {
		load_defaults();
		save();  // write obs_rules.cfg so it can be edited by hand
	}
}

int RuleEngine::add_rule() {
	Rule r;
	r.id = next_id_++;
	r.name = "new rule";
	r.metric = RMetric::P99_US;
	r.threshold = 1000;
	rules.push_back(r);
	dirty = true;
	return r.id;
}

void RuleEngine::load_defaults() {
	rules.clear();
	auto add = [&](const char *name, RMetric m, bool gt, double thr, RSev s, int n) {
		Rule r;
		r.id = next_id_++;
		r.name = name;
		r.metric = m;
		r.greater = gt;
		r.threshold = thr;
		r.sev = s;
		r.for_n = n;
		rules.push_back(r);
	};
	// ---- latency ----
	add("p99 syscall latency high", RMetric::P99_US, true, 1000, RSev::Warn, 2);
	add("p99 syscall latency critical", RMetric::P99_US, true, 10000, RSev::Crit, 2);
	add("p99.9 syscall latency critical", RMetric::P999_US, true, 10000, RSev::Crit, 2);
	add("Tail jitter (p99.9 / p50)", RMetric::JITTER_RATIO, true, 150, RSev::Warn, 3);
	add("Slow calls >= 1 ms (share)", RMetric::SLOW_1MS_PCT, true, 1, RSev::Warn, 2);
	add("Slow calls >= 10 ms (share)", RMetric::SLOW_10MS_PCT, true, 0.1, RSev::Warn, 2);
	add("Slow calls >= 10 ms (share) critical", RMetric::SLOW_10MS_PCT, true, 1, RSev::Crit, 2);
	add("A single call took > 50 ms", RMetric::MAX_SYSCALL_US, true, 50000, RSev::Warn, 1);
	add("p99 regression vs own baseline", RMetric::P99_VS_AVG, true, 3, RSev::Warn, 2);
	// ---- throughput / errors / data quality ----
	add("Syscall error rate", RMetric::ERROR_PCT, true, 1, RSev::Warn, 2);
	add("Syscall error rate critical", RMetric::ERROR_PCT, true, 5, RSev::Crit, 2);
	add("Syscall rate spike", RMetric::SYSCALLS_VS_AVG, true, 2.5, RSev::Warn, 1);
	add("Throughput collapse", RMetric::SYSCALLS_VS_AVG, false, 0.3, RSev::Crit, 3);
	add("Observer is missing events", RMetric::DATA_LOSS_PER_S, true, 0, RSev::Warn, 2);
	// ---- CPU / scheduler ----
	add("Starved of CPU (runnable wait)", RMetric::RUNNABLE_PCT, true, 1, RSev::Warn, 2);
	add("Starved of CPU critical", RMetric::RUNNABLE_PCT, true, 5, RSev::Crit, 2);
	add("Long waits for a CPU (runnable p99)", RMetric::RUNNABLE_P99_US, true, 2000, RSev::Warn, 2);
	add("Threads pinned at 100% CPU", RMetric::CPU_PER_THREAD_PCT, true, 95, RSev::Warn, 10);
	add("Context-switch storm", RMetric::CTX_VS_AVG, true, 2.5, RSev::Warn, 2);
	add("Core hopping (migrations)", RMetric::MIGR_PER_S, true, 500, RSev::Warn, 3);
	// ---- memory ----
	add("Major page faults in steady state", RMetric::PF_MAJOR_PER_S, true, 0, RSev::Warn, 3);
	add("Memory leak suspected", RMetric::RSS_GROWTH_MB_MIN, true, 50, RSev::Warn, 5);
	add("Memory use very high", RMetric::RSS_MB, true, 4096, RSev::Crit, 1);
	// ---- I/O ----
	add("I/O errors", RMetric::IO_ERR_PER_S, true, 5, RSev::Warn, 2);
	add("Slow disk requests (block I/O p99)", RMetric::BLOCKIO_P99_US, true, 50000, RSev::Warn, 2);
	// ---- threads ----
	add("Thread churn", RMetric::THREAD_CHURN_PER_S, true, 5, RSev::Warn, 2);
	// ---- health ----
	add("Target went silent", RMetric::TARGET_SILENT_S, true, 5, RSev::Crit, 1);
	add("Observer silent", RMetric::G_HEARTBEAT_AGE_S, true, 3, RSev::Crit, 1);
	add("Records lost (GUI too slow)", RMetric::G_LOST_DELTA, true, 0, RSev::Warn, 1);
	dirty = true;
	state_.clear();
}

bool RuleEngine::save() {
	FILE *f = fopen(cfg_path.c_str(), "w");
	if (!f) {
		status_msg = "cannot write " + cfg_path;
		return false;
	}
	fprintf(f, "# obs_gui rules v2: R|enabled|sev|metric|op|threshold|for_n|pid|name\n");
	for (const Rule &r : rules) {
		std::string n = r.name;
		std::replace(n.begin(), n.end(), '|', '/');
		std::replace(n.begin(), n.end(), '\n', ' ');
		fprintf(f, "R|%d|%d|%d|%c|%.10g|%d|%d|%s\n", r.enabled ? 1 : 0, (int)r.sev, (int)r.metric,
			r.greater ? '>' : '<', r.threshold, r.for_n, r.pid, n.c_str());
	}
	fclose(f);
	dirty = false;
	status_msg = "saved " + std::to_string(rules.size()) + " rules to " + cfg_path;
	return true;
}

bool RuleEngine::load() {
	FILE *f = fopen(cfg_path.c_str(), "r");
	if (!f) return false;
	std::vector<Rule> loaded;
	char line[512];
	// The metric numbering changed in v2; an older file would be misread, so set it aside.
	if (!fgets(line, sizeof line, f) || strncmp(line, "# obs_gui rules v2", 18) != 0) {
		fclose(f);
		std::string bak = cfg_path + ".old";
		rename(cfg_path.c_str(), bak.c_str());
		status_msg = "old rules file moved to " + bak + "; defaults loaded";
		return false;
	}
	while (fgets(line, sizeof line, f)) {
		if (line[0] != 'R' || line[1] != '|') continue;
		int en, sev, met, forn, pid;
		char op;
		double thr;
		int consumed = 0;
		if (sscanf(line, "R|%d|%d|%d|%c|%lf|%d|%d|%n", &en, &sev, &met, &op, &thr, &forn, &pid, &consumed) < 7 ||
		    consumed == 0)
			continue;
		if (met < 0 || met >= (int)RMetric::COUNT) continue;
		Rule r;
		r.id = next_id_++;
		r.enabled = en != 0;
		r.sev = sev == 1 ? RSev::Crit : RSev::Warn;
		r.metric = (RMetric)met;
		r.greater = op != '<';
		r.threshold = thr;
		r.for_n = std::max(1, forn);
		r.pid = pid;
		r.name = line + consumed;
		while (!r.name.empty() && (r.name.back() == '\n' || r.name.back() == '\r')) r.name.pop_back();
		loaded.push_back(r);
	}
	fclose(f);
	if (loaded.empty()) return false;
	rules = loaded;
	state_.clear();
	dirty = false;
	status_msg = "loaded " + std::to_string(rules.size()) + " rules from " + cfg_path;
	return true;
}

void RuleEngine::reset_state() {
	state_.clear();
	last_seq_.clear();
}

double RuleEngine::metric_value(const ProcessData &p, size_t idx, RMetric m) {
	const Sample &s = p.s[idx];
	const obs_interval &r = s.r;
	const MetricInfo &mi = metric_info(m);
	if (mi.need_mask && (r.valid_mask & mi.need_mask) != mi.need_mask) return kNaN;
	const double dt = s.duration_s > 0 ? s.duration_s : 1.0;
	auto baseline = [&](RMetric base) {
		size_t n = std::min<size_t>(60, idx);
		if (n < 10) return kNaN;
		double sum = 0;
		size_t c = 0;
		for (size_t i = idx - n; i < idx; i++) {
			double v = metric_value(p, i, base);
			if (!std::isnan(v)) { sum += v; c++; }
		}
		return c >= 5 ? sum / (double)c : kNaN;
	};
	auto ratio = [&](RMetric base) {
		double cur = metric_value(p, idx, base), b = baseline(base);
		if (std::isnan(cur) || std::isnan(b) || b <= 0) return kNaN;
		return cur / b;
	};
	const double wall_ns = dt * 1e9;
	switch (m) {
	case RMetric::P50_US: return quant_us(r, OBS_H_SYSCALL, 0.5);
	case RMetric::P99_US: return quant_us(r, OBS_H_SYSCALL, 0.99);
	case RMetric::P999_US: return quant_us(r, OBS_H_SYSCALL, 0.999);
	case RMetric::JITTER_RATIO: {
		double a = quant_us(r, OBS_H_SYSCALL, 0.5), b = quant_us(r, OBS_H_SYSCALL, 0.999);
		return (std::isnan(a) || std::isnan(b) || a <= 0) ? kNaN : b / a;
	}
	case RMetric::SLOW_1MS_PCT:
		return r.syscall_count ? 100.0 * (double)calls_from_bucket(r, 10) / (double)hist_total(r.hist[OBS_H_SYSCALL]) : kNaN;
	case RMetric::SLOW_10MS_PCT:
		return r.syscall_count ? 100.0 * (double)calls_from_bucket(r, 13) / (double)hist_total(r.hist[OBS_H_SYSCALL]) : kNaN;
	case RMetric::SLOW_10MS_PER_S: return (double)calls_from_bucket(r, 13) / dt;
	case RMetric::MAX_SYSCALL_US: return r.top_n ? (double)slowest_call_ns(r) / 1e3 : kNaN;
	case RMetric::SYSCALLS_PER_S: return (double)r.syscall_count / dt;
	case RMetric::ERROR_PCT: return r.syscall_count ? 100.0 * (double)r.syscall_errors / (double)r.syscall_count : 0.0;
	case RMetric::ERRORS_PER_S: return (double)r.syscall_errors / dt;
	case RMetric::SYSCALL_TIME_PCT: return 100.0 * (double)r.syscall_total_ns / wall_ns;
	case RMetric::DATA_LOSS_PER_S: return (double)(r.syscall_unmatched + r.syscall_start_failures) / dt;
	case RMetric::CPU_PCT: return r.cpu_percent_x100 / 100.0;
	case RMetric::CPU_PER_THREAD_PCT: return r.threads_alive ? (r.cpu_percent_x100 / 100.0) / r.threads_alive : kNaN;
	case RMetric::RUNNABLE_PCT: return 100.0 * (double)r.runnable_delay_ns / wall_ns;
	case RMetric::RUNNABLE_P99_US: return quant_us(r, OBS_H_RUNNABLE, 0.99);
	case RMetric::OFFCPU_BLOCKED_PCT: return 100.0 * (double)r.off_cpu_blocked_ns / wall_ns;
	case RMetric::CTX_PER_S: return (double)r.ctx_switches / dt;
	case RMetric::MIGR_PER_S: return (double)r.cpu_migrations / dt;
	case RMetric::RSS_MB: return (double)r.rss_bytes / 1048576.0;
	case RMetric::RSS_GROWTH_MB_MIN: {
		size_t n = std::min<size_t>(60, idx);
		if (n < 30) return kNaN;
		const Sample &o = p.s[idx - n];
		if (!(o.r.valid_mask & OBS_V_RSS) || s.end_s <= o.end_s) return kNaN;
		return ((double)r.rss_bytes - (double)o.r.rss_bytes) / 1048576.0 / (s.end_s - o.end_s) * 60.0;
	}
	case RMetric::PF_MAJOR_PER_S: return (double)r.page_faults_major / dt;
	case RMetric::PF_MINOR_PER_S: return (double)r.page_faults_minor / dt;
	case RMetric::IO_MB_PER_S: return (double)(r.read_bytes + r.write_bytes) / 1048576.0 / dt;
	case RMetric::IO_ERR_PER_S: return (double)r.io_errors / dt;
	case RMetric::IO_P99_US: return quant_us(r, OBS_H_IO, 0.99);
	case RMetric::BLOCKIO_P99_US: return quant_us(r, OBS_H_BLOCKIO, 0.99);
	case RMetric::THREADS_ALIVE: return (double)r.threads_alive;
	case RMetric::THREAD_CHURN_PER_S: return (double)(r.threads_started + r.threads_exited) / dt;
	case RMetric::SYSCALLS_VS_AVG: return ratio(RMetric::SYSCALLS_PER_S);
	case RMetric::P99_VS_AVG: return ratio(RMetric::P99_US);
	case RMetric::CTX_VS_AVG: return ratio(RMetric::CTX_PER_S);
	case RMetric::CPU_VS_AVG: return ratio(RMetric::CPU_PCT);
	default: return kNaN;
	}
}

std::string RuleEngine::evidence(const ProcessData &p, size_t idx) {
	const obs_interval &r = p.s[idx].r;
	const double dt = p.s[idx].duration_s > 0 ? p.s[idx].duration_s : 1.0;
	std::string out;
	char b[160];
	auto add = [&](const char *fmt, double a, double c = 0) {
		snprintf(b, sizeof b, fmt, a, c);
		if (!out.empty()) out += ", ";
		out += b;
	};
	auto val = [&](RMetric m) { return metric_value(p, idx, m); };
	double p99 = val(RMetric::P99_US), slow10 = val(RMetric::SLOW_10MS_PER_S);
	double run = val(RMetric::RUNNABLE_PCT), err = val(RMetric::ERROR_PCT);
	double cpu = val(RMetric::CPU_PCT), cpt = val(RMetric::CPU_PER_THREAD_PCT);
	double ctx = val(RMetric::CTX_PER_S), pfm = val(RMetric::PF_MAJOR_PER_S);
	double blk = val(RMetric::BLOCKIO_P99_US);
	if (!std::isnan(p99)) out += "p99 " + fmt_ns(p99 * 1e3);
	if (!std::isnan(slow10) && slow10 > 0) add("%.0f calls/s >=10ms", slow10);
	uint32_t nr = 0;
	uint64_t mx = slowest_call_ns(r, &nr);
	if (mx) {
		if (!out.empty()) out += ", ";
		out += std::string("slowest ") + syscall_name(nr) + " " + fmt_ns((double)mx);
	}
	if (!std::isnan(cpu)) add("CPU %.0f%%", cpu);
	if (!std::isnan(run)) add("runnable %.1f%%", run);
	if (!std::isnan(ctx)) add("ctx %.0f/s", ctx);
	if (err > 0) add("errors %.1f%%", err);
	if (r.valid_mask & OBS_V_RSS) add("RSS %.0f MB", (double)r.rss_bytes / 1048576.0);
	(void)dt;

	// Heuristic cause, ordered by how specific the evidence is.
	const char *why = nullptr;
	if (!std::isnan(err) && err >= 5) why = "likely cause: failing syscalls (errors dominate)";
	else if (!std::isnan(run) && run >= 1) why = "likely cause: CPU starvation (threads ready but no core)";
	else if (!std::isnan(pfm) && pfm > 0) why = "likely cause: paging / disk (major page faults)";
	else if (!std::isnan(blk) && blk >= 10000) why = "likely cause: slow disk (block I/O latency)";
	else if (!std::isnan(cpt) && cpt >= 95) why = "likely cause: CPU-bound threads (pinned at 100%)";
	else if (!std::isnan(p99) && p99 >= 1000) why = "likely cause: blocked inside syscalls (IPC / network / lock wait), CPU is not the issue";
	if (why) out += std::string("; ") + why;
	return out;
}

void RuleEngine::emit(bool fired, const Rule &r, int pid, const std::string &target, double value,
		      double t, uint64_t wall_s, const std::string &text, bool live) {
	RuleLogEntry e;
	e.t = t;
	e.wall_s = wall_s;
	e.fired = fired;
	e.sev = r.sev;
	e.rule_id = r.id;
	e.rule_name = r.name;
	e.pid = pid;
	e.target = target;
	e.value = value;
	e.text = text;
	log.push_back(e);
	if (log.size() > kMaxLog) log.erase(log.begin(), log.begin() + (log.size() - kMaxLog));
	if (log_to_file && live) {
		if (FILE *f = fopen(log_path.c_str(), "a")) {
			fprintf(f, "%s %-7s %-4s [%s] %s: %s\n", fmt_wall_full(wall_s).c_str(), fired ? "FIRED" : "CLEARED",
				sev_name(r.sev), r.name.c_str(), target.c_str(), text.c_str());
			fclose(f);
		}
	}
}

void RuleEngine::step(const Rule &r, int pid, const std::string &target, double value, double t,
		      uint64_t wall_s, bool live, const std::string &evidence) {
	State &s = state_[{r.id, pid}];
	s.sev = r.sev;
	s.rule_name = r.name;
	s.target = target;
	s.metric = r.metric;
	s.greater = r.greater;
	s.threshold = r.threshold;
	const MetricInfo &mi = metric_info(r.metric);
	bool violated = r.greater ? value > r.threshold : value < r.threshold;
	if (violated) {
		s.bad++;
		s.good = 0;
		s.last = value;
		if (s.active) s.peak = r.greater ? std::max(s.peak, value) : std::min(s.peak, value);
		if (!s.active && s.bad >= std::max(1, r.for_n)) {
			char b[256];
			snprintf(b, sizeof b, "%s = %s %s %s %s %s (held %d sample%s)", mi.name, num(value).c_str(), mi.unit,
				 r.greater ? ">" : "<", num(r.threshold).c_str(), mi.unit, s.bad, s.bad == 1 ? "" : "s");
			std::string text = b;
			if (!evidence.empty()) text += " | " + evidence;
			s.active = true;
			s.since_t = t;
			s.since_wall = wall_s;
			s.peak = value;
			s.text = text;
			emit(true, r, pid, target, value, t, wall_s, text, live);
		}
	} else {
		s.good++;
		s.bad = 0;
		s.last = value;
		if (s.active && s.good >= kClearSamples) {
			char b[256];
			snprintf(b, sizeof b, "%s back to %s %s (threshold %s %s); peak was %s, lasted %.0fs", mi.name,
				 num(value).c_str(), mi.unit, r.greater ? ">" : "<", num(r.threshold).c_str(),
				 num(s.peak).c_str(), t - s.since_t);
			s.active = false;
			emit(false, r, pid, target, value, t, wall_s, b, live);
		}
	}
}

void RuleEngine::evaluate(const MetricStore &st, const LinkStatus &rs) {
	if (rs.restarts != seen_restarts_) {
		seen_restarts_ = rs.restarts;
		reset_state();
	}
	// Forget state of rules that were deleted or disabled.
	for (auto it = state_.begin(); it != state_.end();) {
		bool keep = false;
		for (const Rule &r : rules)
			if (r.id == it->first.first && r.enabled) { keep = true; break; }
		it = keep ? std::next(it) : state_.erase(it);
	}

	const uint64_t now_mono = obs_now_ns();
	for (const auto &kv : st.pids) {
		const ProcessData &p = kv.second;
		uint64_t &next = last_seq_[p.pid];
		uint64_t newest = next;
		size_t first = p.s.size();
		while (first > 0 && p.s[first - 1].r.seq >= next) first--;
		for (size_t i = first; i < p.s.size(); i++) {
			const Sample &s = p.s[i];
			bool live = now_mono - s.r.ts_ns < 5ULL * 1000000000ULL;
			for (const Rule &r : rules) {
				if (!r.enabled || metric_info(r.metric).kind != RKind::Sample) continue;
				if (r.pid != 0 && r.pid != p.pid) continue;
				double v = metric_value(p, i, r.metric);
				if (std::isnan(v)) continue;
				bool violated = r.greater ? v > r.threshold : v < r.threshold;
				// Evidence is only built when this sample can actually fire the rule.
				std::string ev;
				if (violated && live) ev = evidence(p, i);
				step(r, p.pid, p.name(), v, s.end_s, s.r.wall_ts_s, live, ev);
			}
			newest = std::max(newest, s.r.seq + 1);
		}
		next = newest;
	}

	// Global (link health) rules: twice per second.
	double now = (double)now_mono * 1e-9;
	if (now - last_global_t_ >= 0.5) {
		last_global_t_ = now;
		uint64_t delta = rs.overruns >= last_overruns_ ? rs.overruns - last_overruns_ : 0;
		last_overruns_ = rs.overruns;
		uint64_t wall = obs_wall_ns() / 1000000000ULL;
		for (const Rule &r : rules) {
			if (!r.enabled || metric_info(r.metric).kind != RKind::Link) continue;
			double v = r.metric == RMetric::G_LOST_DELTA ? (double)delta : rs.heartbeat_age_s;
			if (r.metric == RMetric::G_HEARTBEAT_AGE_S && (!rs.connected || v < 0)) continue;
			step(r, 0, "observer link", v, now, wall, true);
		}
		// Per-target liveness: how long since each target last reported.
		for (const Rule &r : rules) {
			if (!r.enabled || metric_info(r.metric).kind != RKind::Target) continue;
			for (const auto &kv : st.pids) {
				const ProcessData &p = kv.second;
				if (p.s.empty() || (r.pid != 0 && r.pid != p.pid)) continue;
				double age = now - p.s.back().end_s;
				if (age < 0) age = 0;
				step(r, p.pid, p.name(), age, now, wall, true);
			}
		}
	}
}

std::vector<ActiveAlert> RuleEngine::active() const {
	std::vector<ActiveAlert> out;
	for (const auto &kv : state_) {
		const State &s = kv.second;
		if (!s.active) continue;
		out.push_back({kv.first.first, s.rule_name, kv.first.second, s.target, s.sev, s.since_t,
			       s.since_wall, s.last, s.peak, s.text, s.metric, s.greater, s.threshold});
	}
	std::sort(out.begin(), out.end(), [](const ActiveAlert &a, const ActiveAlert &b) {
		if (a.sev != b.sev) return a.sev == RSev::Crit;
		return a.since_t > b.since_t;
	});
	return out;
}

int RuleEngine::n_active(RSev sev) const {
	int n = 0;
	for (const auto &kv : state_)
		if (kv.second.active && kv.second.sev == sev) n++;
	return n;
}

// ------------------------------------------------------------------ UI
void draw_rules(MetricStore &st, UiState &ui) {
	RuleEngine &re = ui.rules;
	if (re.dirty && !ImGui::IsAnyItemActive()) re.save();

	ImGui::TextWrapped(
	    "A rule watches one metric on every new sample. It FIRES when the condition holds for N samples in a row, "
	    "and CLEARS after %d good samples in a row (so a value hovering at the threshold does not flap). "
	    "Every fire/clear is written to the log below and, for live data, to a text file.",
	    RuleEngine::kClearSamples);

	if (ImGui::Button("Add rule")) re.add_rule();
	ImGui::SameLine();
	if (ImGui::Button("Restore defaults")) re.load_defaults();
	ImGui::SameLine();
	if (ImGui::Button("Save now")) re.save();
	ImGui::SameLine();
	if (ImGui::Button("Reload from file")) {
		if (!re.load()) re.status_msg = "nothing to load from " + re.cfg_path;
	}
	ImGui::SameLine();
	ImGui::Checkbox("Write log file", &re.log_to_file);
	ImGui::SameLine();
	ImGui::TextDisabled("%s", re.log_to_file ? re.log_path.c_str() : "(file logging off)");
	if (!re.status_msg.empty()) ImGui::TextDisabled("%s", re.status_msg.c_str());

	// ---- active alerts ----
	std::vector<ActiveAlert> act = re.active();
	ImGui::SeparatorText("Active alerts");
	if (act.empty()) {
		ImGui::TextColored(ImVec4(.4f, 1, .5f, 1), "None. All enabled rules are within limits.");
	} else if (ImGui::BeginTable("active", 6, ImGuiTableFlags_RowBg | ImGuiTableFlags_Borders | ImGuiTableFlags_SizingStretchProp)) {
		ImGui::TableSetupColumn("level");
		ImGui::TableSetupColumn("rule");
		ImGui::TableSetupColumn("target");
		ImGui::TableSetupColumn("since");
		ImGui::TableSetupColumn("now");
		ImGui::TableSetupColumn("detail");
		ImGui::TableHeadersRow();
		for (const ActiveAlert &a : act) {
			ImGui::TableNextRow();
			ImGui::TableNextColumn(); ImGui::TextColored(sev_col(a.sev), "%s", sev_name(a.sev));
			ImGui::TableNextColumn(); ImGui::Text("%s", a.rule_name.c_str());
			ImGui::TableNextColumn(); ImGui::Text("%s", a.target.c_str());
			ImGui::TableNextColumn(); ImGui::Text("%s (%.0fs ago)", fmt_wall(a.since_wall).c_str(), st.tnow - a.since_t > 0 ? st.tnow - a.since_t : 0.0);
			ImGui::TableNextColumn(); ImGui::Text("%s (peak %s)", num(a.value).c_str(), num(a.peak).c_str());
			ImGui::TableNextColumn(); ImGui::TextWrapped("%s", a.text.c_str());
		}
		ImGui::EndTable();
	}

	// ---- rule editor ----
	ImGui::SeparatorText("Rules");
	int to_delete = -1;
	if (ImGui::BeginTable("rules", 9, ImGuiTableFlags_RowBg | ImGuiTableFlags_Borders | ImGuiTableFlags_SizingStretchProp)) {
		ImGui::TableSetupColumn("on", ImGuiTableColumnFlags_WidthFixed, 30);
		ImGui::TableSetupColumn("name", ImGuiTableColumnFlags_WidthStretch, 2.2f);
		ImGui::TableSetupColumn("metric", ImGuiTableColumnFlags_WidthStretch, 2.2f);
		ImGui::TableSetupColumn("if", ImGuiTableColumnFlags_WidthFixed, 44);
		ImGui::TableSetupColumn("threshold", ImGuiTableColumnFlags_WidthStretch, 1.0f);
		ImGui::TableSetupColumn("level", ImGuiTableColumnFlags_WidthFixed, 70);
		ImGui::TableSetupColumn("for N samples", ImGuiTableColumnFlags_WidthStretch, 0.9f);
		ImGui::TableSetupColumn("applies to", ImGuiTableColumnFlags_WidthStretch, 1.8f);
		ImGui::TableSetupColumn("", ImGuiTableColumnFlags_WidthFixed, 30);
		ImGui::TableHeadersRow();
		for (size_t i = 0; i < re.rules.size(); i++) {
			Rule &r = re.rules[i];
			const MetricInfo &mi = metric_info(r.metric);
			ImGui::PushID(r.id);
			ImGui::TableNextRow();
			ImGui::TableNextColumn();
			if (ImGui::Checkbox("##on", &r.enabled)) re.dirty = true;
			ImGui::TableNextColumn();
			ImGui::SetNextItemWidth(-1);
			char nb[96];
			snprintf(nb, sizeof nb, "%s", r.name.c_str());
			if (ImGui::InputText("##name", nb, sizeof nb)) { r.name = nb; re.dirty = true; }
			ImGui::TableNextColumn();
			ImGui::SetNextItemWidth(-1);
			if (ImGui::BeginCombo("##metric", mi.name)) {
				for (int m = 0; m < (int)RMetric::COUNT; m++) {
					char lbl[160];
					snprintf(lbl, sizeof lbl, "%s [%s]", kInfo[m].name, kInfo[m].unit);
					if (ImGui::Selectable(lbl, m == (int)r.metric)) { r.metric = (RMetric)m; re.dirty = true; if (kInfo[m].kind == RKind::Link) r.pid = 0; }
					if (ImGui::IsItemHovered()) ImGui::SetTooltip("%s", kInfo[m].help);
				}
				ImGui::EndCombo();
			}
			if (ImGui::IsItemHovered()) ImGui::SetTooltip("%s", mi.help);
			ImGui::TableNextColumn();
			ImGui::SetNextItemWidth(-1);
			int op = r.greater ? 0 : 1;
			if (ImGui::Combo("##op", &op, ">\0<\0")) { r.greater = op == 0; re.dirty = true; }
			ImGui::TableNextColumn();
			ImGui::SetNextItemWidth(-1);
			if (ImGui::InputDouble("##thr", &r.threshold, 0, 0, "%.4g")) re.dirty = true;
			if (ImGui::IsItemHovered()) ImGui::SetTooltip("unit: %s", mi.unit);
			ImGui::TableNextColumn();
			ImGui::SetNextItemWidth(-1);
			int sv = (int)r.sev;
			if (ImGui::Combo("##sev", &sv, "warn\0crit\0")) { r.sev = (RSev)sv; re.dirty = true; }
			ImGui::TableNextColumn();
			ImGui::SetNextItemWidth(-1);
			if (ImGui::InputInt("##for", &r.for_n, 0, 0)) { r.for_n = std::max(1, r.for_n); re.dirty = true; }
			if (ImGui::IsItemHovered()) ImGui::SetTooltip("Consecutive samples the condition must hold before the rule fires.");
			ImGui::TableNextColumn();
			ImGui::SetNextItemWidth(-1);
			if (mi.kind == RKind::Link) {
				ImGui::TextDisabled("observer link");
			} else {
				std::string cur = r.pid == 0 ? "all targets" : (st.pids.count(r.pid) ? st.pids.at(r.pid).legend() : "pid " + std::to_string(r.pid) + " (not seen)");
				if (ImGui::BeginCombo("##scope", cur.c_str())) {
					if (ImGui::Selectable("all targets", r.pid == 0)) { r.pid = 0; re.dirty = true; }
					for (auto &kv : st.pids)
						if (ImGui::Selectable(kv.second.legend().c_str(), r.pid == kv.first)) { r.pid = kv.first; re.dirty = true; }
					ImGui::EndCombo();
				}
			}
			ImGui::TableNextColumn();
			if (ImGui::SmallButton("x")) to_delete = (int)i;
			if (ImGui::IsItemHovered()) ImGui::SetTooltip("Delete this rule");
			ImGui::PopID();
		}
		ImGui::EndTable();
	}
	if (to_delete >= 0) { re.rules.erase(re.rules.begin() + to_delete); re.dirty = true; }

	// ---- log ----
	ImGui::SeparatorText("Rule log (newest first)");
	static bool show_fired = true, show_cleared = true, show_warn = true, show_crit = true, only_sel = false;
	ImGui::Checkbox("fired", &show_fired); ImGui::SameLine();
	ImGui::Checkbox("cleared", &show_cleared); ImGui::SameLine();
	ImGui::Checkbox("warn", &show_warn); ImGui::SameLine();
	ImGui::Checkbox("crit", &show_crit); ImGui::SameLine();
	ImGui::Checkbox("only selected target", &only_sel); ImGui::SameLine();
	if (ImGui::SmallButton("Clear log")) re.log.clear();
	ImGui::SameLine();
	ImGui::TextDisabled("click a row to mark that moment on the time plots");
	if (ImGui::BeginTable("rlog", 6, ImGuiTableFlags_RowBg | ImGuiTableFlags_Borders | ImGuiTableFlags_ScrollY | ImGuiTableFlags_SizingStretchProp, ImVec2(0, 260))) {
		ImGui::TableSetupColumn("time", ImGuiTableColumnFlags_WidthFixed, 80);
		ImGui::TableSetupColumn("event", ImGuiTableColumnFlags_WidthFixed, 70);
		ImGui::TableSetupColumn("level", ImGuiTableColumnFlags_WidthFixed, 50);
		ImGui::TableSetupColumn("rule", ImGuiTableColumnFlags_WidthStretch, 1.5f);
		ImGui::TableSetupColumn("target", ImGuiTableColumnFlags_WidthStretch, 1.5f);
		ImGui::TableSetupColumn("detail", ImGuiTableColumnFlags_WidthStretch, 3.5f);
		ImGui::TableSetupScrollFreeze(0, 1);
		ImGui::TableHeadersRow();
		for (size_t i = re.log.size(); i-- > 0;) {
			const RuleLogEntry &e = re.log[i];
			if ((e.fired && !show_fired) || (!e.fired && !show_cleared)) continue;
			if ((e.sev == RSev::Warn && !show_warn) || (e.sev == RSev::Crit && !show_crit)) continue;
			if (only_sel && e.pid != ui.sel_pid) continue;
			ImGui::TableNextRow();
			ImGui::TableNextColumn();
			char lbl[40];
			snprintf(lbl, sizeof lbl, "%s##%zu", fmt_wall(e.wall_s).c_str(), i);
			if (ImGui::Selectable(lbl, ui.sel_event_t == e.t, ImGuiSelectableFlags_SpanAllColumns)) ui.sel_event_t = e.t;
			ImGui::TableNextColumn();
			if (e.fired) ImGui::TextColored(sev_col(e.sev), "FIRED"); else ImGui::TextDisabled("cleared");
			ImGui::TableNextColumn(); ImGui::TextColored(sev_col(e.sev), "%s", sev_name(e.sev));
			ImGui::TableNextColumn(); ImGui::Text("%s", e.rule_name.c_str());
			ImGui::TableNextColumn(); ImGui::Text("%s", e.target.c_str());
			ImGui::TableNextColumn(); ImGui::TextWrapped("%s", e.text.c_str());
		}
		ImGui::EndTable();
	}
}
