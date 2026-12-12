#include "collector/collector.h"

#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cstring>

#include "collector/proc_info.h"

static_assert(KONTUR_HIST_BUCKETS == OBS_HIST_BUCKETS, "kernel and GUI histogram layouts must match");

// Everything the sampler remembers about one observed process.
struct Collector::Rt {
	TargetInfo info;
	KernelSnapshot prev{};               // cumulative counters at the previous round
	std::map<uint32_t, SyscallRow> prev_nr;
	uint64_t prev_ts = 0;                // when `prev` was taken
	uint64_t cpu_ns_cum = 0;             // on-CPU time since we started watching
	uint64_t prev_proc_ticks = 0;        // /proc utime+stime, fallback CPU source
	int dead_ticks = 0;
	bool armed = false;                  // pid is in the kernel's filtered_pids map
};

namespace {

// a - b for a struct made only of u64 counters (clamped: a pid reused by a new process restarts at 0).
template <class T>
T sub(const T &a, const T &b) {
	static_assert(sizeof(T) % 8 == 0, "counter structs are arrays of u64");
	constexpr size_t W = sizeof(T) / 8;
	uint64_t x[W], y[W];
	std::memcpy(x, &a, sizeof a);
	std::memcpy(y, &b, sizeof b);
	for (size_t i = 0; i < W; i++) x[i] = x[i] >= y[i] ? x[i] - y[i] : 0;
	T out;
	std::memcpy(&out, x, sizeof out);
	return out;
}

void copy_hist(uint64_t *dst, const __u64 *src) {
	for (unsigned i = 0; i < OBS_HIST_BUCKETS; i++) dst[i] = src[i];
}

uint32_t guess_role(const std::string &comm) {
	if (comm.find("producer") != std::string::npos) return OBS_ROLE_PRODUCER;
	if (comm.find("consumer") != std::string::npos) return OBS_ROLE_CONSUMER;
	return OBS_ROLE_UNKNOWN;
}

}  // namespace

// ---- lifecycle --------------------------------------------------------------

void Collector::start(const CollectorOptions &o) {
	stop();
	opt_ = o;
	if (opt_.interval_ms < 50) opt_.interval_ms = 50;
	{
		std::lock_guard<std::mutex> lk(mu_);
		uint32_t restarts = st_.restarts;
		st_ = LinkStatus{};
		st_.restarts = restarts;
		rec_q_.clear();
		ev_q_.clear();
		last_beat_ns_ = 0;
		last_watch_scan_ns_ = 0;
		for (auto &t : targets_) {
			t->prev = KernelSnapshot{};
			t->prev_nr.clear();
			t->prev_ts = 0;
			t->cpu_ns_cum = 0;
			t->prev_proc_ticks = 0;
			t->dead_ticks = 0;
			t->armed = false;
			t->info.alive = true;
			t->info.probes_armed = false;
			t->info.samples = 0;
		}
	}
	running_ = true;
	sampler_ = std::thread(opt_.demo ? &Collector::run_demo : &Collector::run_ebpf, this);
}

void Collector::stop() {
	running_ = false;
	cv_.notify_all();
	if (sampler_.joinable()) sampler_.join();
}

void Collector::restart() {
	CollectorOptions o = opt_;
	stop();
	{
		std::lock_guard<std::mutex> lk(mu_);
		st_.restarts++;
	}
	start(o);
}

void Collector::sleep_until(uint64_t deadline) {
	for (;;) {
		uint64_t n = obs_now_ns();
		if (!running_ || n >= deadline) return;
		std::unique_lock<std::mutex> lk(mu_);
		cv_.wait_for(lk, std::chrono::nanoseconds(deadline - n), [&] { return !running_.load(); });
	}
}

void Collector::set_fail(const std::string &msg, bool needs_priv) {
	std::lock_guard<std::mutex> lk(mu_);
	st_.mode = LinkStatus::Mode::Failed;
	st_.connected = false;
	st_.needs_privileges = needs_priv;
	st_.message = msg;
}

// ---- GUI-facing ---------------------------------------------------------------

void Collector::poll(MetricStore &store) {
	std::deque<obs_interval> rq;
	std::deque<obs_event> eq;
	{
		std::lock_guard<std::mutex> lk(mu_);
		rq.swap(rec_q_);
		eq.swap(ev_q_);
		st_.records += rq.size();
		st_.events += eq.size();
	}
	for (const obs_interval &r : rq) store.add(r);
	for (const obs_event &e : eq) store.add_event(e);
}

LinkStatus Collector::status() const {
	std::lock_guard<std::mutex> lk(mu_);
	LinkStatus s = st_;
	s.targets = (int)targets_.size();
	if (last_beat_ns_) s.heartbeat_age_s = (double)(obs_now_ns() - last_beat_ns_) / 1e9;
	return s;
}

void Collector::add_target(const TargetSpec &spec) {
	if (opt_.demo || spec.pid <= 0) return;
	std::lock_guard<std::mutex> lk(mu_);
	for (auto &t : targets_)
		if (t->info.spec.pid == spec.pid) return;
	ignored_.erase(spec.pid);
	auto t = std::make_shared<Rt>();
	t->info.spec = spec;
	ProcStat ps = read_proc_stat(spec.pid);
	t->info.comm = ps.comm;
	if (t->info.spec.role == OBS_ROLE_UNKNOWN) t->info.spec.role = guess_role(ps.comm);
	targets_.push_back(std::move(t));
}

void Collector::remove_target(int pid) {
	std::shared_ptr<Rt> gone;
	{
		std::lock_guard<std::mutex> lk(mu_);
		for (auto it = targets_.begin(); it != targets_.end(); ++it)
			if ((*it)->info.spec.pid == pid) {
				gone = *it;
				targets_.erase(it);
				break;
			}
		if (gone) ignored_.insert(pid);
		if (gone) pending_untrack_.push_back(pid);
	}
}

void Collector::add_watch(const std::string &pattern) {
	if (pattern.empty()) return;
	std::lock_guard<std::mutex> lk(mu_);
	if (std::find(watches_.begin(), watches_.end(), pattern) == watches_.end()) watches_.push_back(pattern);
	last_watch_scan_ns_ = 0;  // scan on the next round
}

void Collector::remove_watch(const std::string &pattern) {
	std::lock_guard<std::mutex> lk(mu_);
	watches_.erase(std::remove(watches_.begin(), watches_.end(), pattern), watches_.end());
}

std::vector<TargetInfo> Collector::targets() const {
	std::lock_guard<std::mutex> lk(mu_);
	std::vector<TargetInfo> out;
	for (auto &t : targets_) out.push_back(t->info);
	return out;
}

std::vector<std::string> Collector::watches() const {
	std::lock_guard<std::mutex> lk(mu_);
	return watches_;
}

// ---- queues -----------------------------------------------------------------------

void Collector::push_record(const obs_interval &r) {
	std::lock_guard<std::mutex> lk(mu_);
	rec_q_.push_back(r);
	while (rec_q_.size() > 20000) { rec_q_.pop_front(); st_.overruns++; }
}

void Collector::push_event(obs_event e) {
	std::lock_guard<std::mutex> lk(mu_);
	// Thread start/exit are rare and always kept. Slow syscalls / page faults can
	// arrive in the hundreds of thousands per second under load: cap what the GUI keeps.
	if (e.type == OBS_EV_SLOW_SYSCALL || e.type == OBS_EV_PAGE_FAULT) {
		uint64_t now = obs_now_ns();
		if (now - ev_budget_ts_ >= 1000000000ULL) { ev_budget_ts_ = now; ev_budget_ = 0; }
		if (++ev_budget_ > 200) { st_.overruns++; return; }
	}
	e.seq = ++ev_seq_;
	ev_q_.push_back(e);
	while (ev_q_.size() > 20000) { ev_q_.pop_front(); st_.overruns++; }
}

// ---- eBPF worker -----------------------------------------------------------------------

void Collector::run_ebpf() {
	BpfSession *s = new BpfSession;
	std::string err;
	BpfSession::Result res = s->open(opt_.slow_ns, err);
	if (res != BpfSession::Result::Ok) {
		delete s;
		if (res == BpfSession::Result::NoPermission)
			set_fail("The kernel refused to load the eBPF programs (" + err.substr(0, err.find('\n')) +
			         "). Loading needs CAP_BPF + CAP_PERFMON: run via run_ebpf.sh, or use --demo.", true);
		else
			set_fail(err, false);
		return;
	}
	session_ = s;
	{
		std::lock_guard<std::mutex> lk(mu_);
		st_.mode = LinkStatus::Mode::Ebpf;
		st_.connected = true;
		st_.probes = s->probes();
	}
	if (!s->pid_filter_works()) {
		std::lock_guard<std::mutex> lk(mu_);
		st_.message = "This kernel attributes BPF syscall events to the wrong pid, so filtering by pid matches "
			      "nothing and every counter stays at 0. This is a property of the kernel (observed on WSL2), "
			      "not of the observer. Run it in the course VM, which uses a normal Linux kernel, and the "
			      "numbers are real.";
	}
	s->set_event_sink([this](const obs_event &e) { push_event(e); });
	poller_ = std::thread([this] {
		while (running_) session_->poll_events(100);
	});

	const uint64_t period = (uint64_t)opt_.interval_ms * 1000000ULL;
	uint64_t next = obs_now_ns() + period;
	while (running_) {
		sleep_until(next);
		if (!running_) break;
		uint64_t now = obs_now_ns();
		if (now - last_watch_scan_ns_ >= 2000000000ULL) {
			last_watch_scan_ns_ = now;
			scan_watches();
		}
		sample_round(now);
		next += period;
		if (next < now) next = now + period;
	}
	if (poller_.joinable()) poller_.join();
	session_ = nullptr;
	delete s;
}

void Collector::scan_watches() {
	std::vector<std::string> pats;
	{
		std::lock_guard<std::mutex> lk(mu_);
		pats = watches_;
	}
	if (pats.empty()) return;
	const int self = (int)getpid();
	for (const ProcEntry &p : list_processes()) {
		if (p.pid == self) continue;
		for (const std::string &pat : pats) {
			if (p.comm.compare(0, pat.size(), pat) != 0) continue;  // name STARTS with the pattern ("md-" must not match systemd-*)
			bool known;
			{
				std::lock_guard<std::mutex> lk(mu_);
				known = ignored_.count(p.pid) > 0;
				for (auto &t : targets_) known |= t->info.spec.pid == p.pid;
			}
			if (!known) {
				TargetSpec sp;
				sp.pid = p.pid;
				add_target(sp);
				std::lock_guard<std::mutex> lk(mu_);
				for (auto &t : targets_)
					if (t->info.spec.pid == p.pid) t->info.from_watch = true;
			}
			break;
		}
	}
}

obs_interval Collector::build(Rt &t, uint64_t now, const KernelSnapshot &cur, const std::vector<SyscallRow> &rows,
                              const ProcStat &ps) {
	const BpfSession &s = *session_;
	obs_interval r;
	std::memset(&r, 0, sizeof r);
	r.seq = ++seq_;
	r.ts_ns = now;
	r.wall_ts_s = obs_wall_ns() / 1000000000ULL;
	r.interval_ns = now - t.prev_ts;
	r.pid = t.info.spec.pid;
	r.role = t.info.spec.role;
	std::snprintf(r.comm, sizeof r.comm, "%s", ps.comm.c_str());
	std::snprintf(r.label, sizeof r.label, "%s", t.info.spec.label.c_str());

	// Resident memory: from the kernel's mm counters via eBPF when that probe is
	// up and has seen the process; otherwise (and for the thread count) /proc.
	r.valid_mask |= OBS_V_RSS;
	uint64_t pages = s.has("memory") ? s.rss_pages(r.pid) : 0;
	r.rss_bytes = pages ? pages * (uint64_t)sysconf(_SC_PAGESIZE) : ps.rss_bytes;
	r.threads_alive = (uint32_t)ps.threads;

	if (s.has("syscalls")) {
		auto d = sub(cur.sys, t.prev.sys);
		r.valid_mask |= OBS_V_SYSCALL | OBS_V_SYSCALL_TOP;
		copy_hist(r.hist[OBS_H_SYSCALL], d.duration_hist);
		for (unsigned b = 0; b < OBS_HIST_BUCKETS; b++) r.syscall_count += d.duration_hist[b];
		r.syscall_total_ns = d.total_ns;
		r.syscall_errors = d.errors;
		r.syscall_unmatched = d.unmatched_exits;
		r.syscall_start_failures = d.start_failures;

		std::vector<obs_syscall_entry> top;
		for (const SyscallRow &row : rows) {
			const SyscallRow &p = t.prev_nr[row.nr];
			obs_syscall_entry e{};
			e.nr = row.nr;
			e.count = row.count >= p.count ? row.count - p.count : 0;
			e.total_ns = row.total_ns >= p.total_ns ? row.total_ns - p.total_ns : 0;
			e.errors = row.errors >= p.errors ? row.errors - p.errors : 0;
			e.max_ns = row.max_ns;
			if (e.count) top.push_back(e);
		}
		std::sort(top.begin(), top.end(), [](const obs_syscall_entry &a, const obs_syscall_entry &b) { return a.total_ns > b.total_ns; });
		r.top_n = (uint32_t)std::min<size_t>(top.size(), OBS_TOPN);
		for (uint32_t i = 0; i < r.top_n; i++) r.top[i] = top[i];
		t.prev_nr.clear();
		for (const SyscallRow &row : rows) t.prev_nr[row.nr] = row;
	}

	const long hz = clock_ticks_per_second();
	const uint64_t proc_ticks = ps.utime_ticks + ps.stime_ticks;
	if (s.has("scheduler")) {
		auto d = sub(cur.sched, t.prev.sched);
		r.valid_mask |= OBS_V_CPU | OBS_V_CTXSW | OBS_V_RUNNABLE | OBS_V_OFFCPU;
		t.cpu_ns_cum += d.oncpu_ns;
		r.cpu_time_ms = t.cpu_ns_cum / 1000000ULL;
		r.cpu_percent_x100 = r.interval_ns ? (uint32_t)(d.oncpu_ns * 10000ULL / r.interval_ns) : 0;
		r.ctx_switches = d.switches;
		r.runnable_delay_ns = d.runq_ns;
		r.off_cpu_blocked_ns = d.offcpu_blocked_ns;
		r.off_cpu_runnable_ns = d.offcpu_runnable_ns;
		r.threads_exited = (uint32_t)d.threads_exited;
		copy_hist(r.hist[OBS_H_RUNNABLE], d.runq_hist);
		copy_hist(r.hist[OBS_H_OFFCPU], d.offcpu_hist);
		if (s.has("migrations")) {
			r.valid_mask |= OBS_V_MIGRATION;
			r.cpu_migrations = d.migrations;
		}
		if (s.has("threads")) {
			r.valid_mask |= OBS_V_THREADS;
			r.threads_started = (uint32_t)d.threads_started;
		}
	} else {
		// Scheduler probes unavailable: fall back to the kernel's own accounting.
		uint64_t dt = proc_ticks >= t.prev_proc_ticks ? proc_ticks - t.prev_proc_ticks : 0;
		uint64_t ns = dt * 1000000000ULL / (uint64_t)hz;
		t.cpu_ns_cum += ns;
		r.valid_mask |= OBS_V_CPU;
		r.cpu_time_ms = t.cpu_ns_cum / 1000000ULL;
		r.cpu_percent_x100 = r.interval_ns ? (uint32_t)(ns * 10000ULL / r.interval_ns) : 0;
	}
	t.prev_proc_ticks = proc_ticks;

	if (s.has("io")) {
		auto d = sub(cur.io, t.prev.io);
		r.valid_mask |= OBS_V_IO;
		r.read_bytes = d.read_bytes;
		r.write_bytes = d.write_bytes;
		r.read_ops = d.read_operations;
		r.write_ops = d.write_operations;
		r.io_errors = d.errors;
		copy_hist(r.hist[OBS_H_IO], d.duration_hist);
	}
	if (s.has("pagefaults")) {
		auto d = sub(cur.pf, t.prev.pf);
		r.valid_mask |= OBS_V_PAGEFAULT;
		r.page_faults_minor = d.minor_faults + d.unclassified_faults;
		r.page_faults_major = d.major_faults;
		copy_hist(r.hist[OBS_H_PAGEFAULT], d.duration_hist);
	}
	if (s.has("blockio")) {
		auto d = sub(cur.blk, t.prev.blk);
		r.valid_mask |= OBS_V_BLOCKIO;
		r.block_io_requests = d.requests;
		copy_hist(r.hist[OBS_H_BLOCKIO], d.duration_hist);
	}
	return r;
}

void Collector::sample_round(uint64_t now) {
	std::vector<int> untrack;
	std::vector<std::shared_ptr<Rt>> ts;
	{
		std::lock_guard<std::mutex> lk(mu_);
		untrack.swap(pending_untrack_);
		ts = targets_;
	}
	for (int pid : untrack) session_->untrack(pid);

	auto table = session_->syscall_table(true);
	uint64_t drops = 0;

	for (auto &t : ts) {
		const int pid = t->info.spec.pid;
		if (!t->armed) {
			if (!session_->track(pid)) continue;
			t->armed = true;
			t->prev_ts = now;
			ProcStat ps = read_proc_stat(pid);
			t->prev_proc_ticks = ps.utime_ticks + ps.stime_ticks;
			std::lock_guard<std::mutex> lk(mu_);
			t->info.probes_armed = true;
			continue;  // first full interval is the next round
		}
		ProcStat ps = read_proc_stat(pid);
		if (!ps.ok) {
			{
				std::lock_guard<std::mutex> lk(mu_);
				t->info.alive = false;
			}
			if (++t->dead_ticks == 3) {  // let the last events drain, then release the kernel state
				session_->untrack(pid);
				t->armed = false;
				std::lock_guard<std::mutex> lk(mu_);
				t->info.probes_armed = false;
			}
			continue;
		}
		t->dead_ticks = 0;

		KernelSnapshot cur = session_->snapshot(pid);
		static const std::vector<SyscallRow> none;
		auto it = table.find((uint32_t)pid);
		obs_interval r = build(*t, now, cur, it == table.end() ? none : it->second, ps);
		drops += (cur.sys.ringbuf_drops - std::min(cur.sys.ringbuf_drops, t->prev.sys.ringbuf_drops)) +
		         (cur.sched.ringbuf_drops - std::min(cur.sched.ringbuf_drops, t->prev.sched.ringbuf_drops)) +
		         (cur.io.ringbuf_drops - std::min(cur.io.ringbuf_drops, t->prev.io.ringbuf_drops)) +
		         (cur.pf.ringbuf_drops - std::min(cur.pf.ringbuf_drops, t->prev.pf.ringbuf_drops));
		t->prev = cur;
		t->prev_ts = now;
		{
			std::lock_guard<std::mutex> lk(mu_);
			t->info.comm = ps.comm;
			t->info.alive = true;
			t->info.samples++;
		}
		push_record(r);
	}
	std::lock_guard<std::mutex> lk(mu_);
	st_.overruns += drops;
	last_beat_ns_ = now;
}

// ---- demo worker -------------------------------------------------------------------------

void Collector::run_demo() {
	DemoSource::Options o;
	o.interval_ms = opt_.interval_ms;
	o.phase_offset_s = opt_.demo_phase_s;
	o.required_only = opt_.demo_required_only;
	DemoSource src(o);
	{
		std::lock_guard<std::mutex> lk(mu_);
		targets_.clear();
		for (const auto &d : DemoSource::targets()) {
			auto t = std::make_shared<Rt>();
			t->info.spec.pid = d.pid;
			t->info.spec.label = d.label;
			t->info.spec.role = d.role;
			t->info.comm = d.comm;
			t->info.probes_armed = true;
			targets_.push_back(t);
		}
		st_.mode = LinkStatus::Mode::Demo;
		st_.connected = true;
		st_.message = "synthetic data (--demo): not measuring anything real";
	}

	const uint64_t period = (uint64_t)opt_.interval_ms * 1000000ULL;
	const uint64_t start = obs_now_ns();
	const int prefill = std::max(0, std::min(opt_.demo_prefill_s, 3000));
	std::vector<obs_interval> recs;
	std::vector<obs_event> evs;
	auto flush = [&] {
		for (auto &r : recs) push_record(r);
		for (auto &e : evs) push_event(e);
		recs.clear();
		evs.clear();
	};
	for (long long step = -prefill; step < 0; step++) {
		src.tick(step, start - (uint64_t)(-step) * period, recs, evs);
		flush();
	}
	for (long long step = 0; running_; step++) {
		sleep_until(start + (uint64_t)step * period);
		if (!running_) break;
		uint64_t now = obs_now_ns();
		src.tick(step, now, recs, evs);
		for (auto &t : recs) {
			std::lock_guard<std::mutex> lk(mu_);
			for (auto &rt : targets_)
				if (rt->info.spec.pid == t.pid) rt->info.samples++;
		}
		flush();
		std::lock_guard<std::mutex> lk(mu_);
		last_beat_ns_ = now;
	}
}
