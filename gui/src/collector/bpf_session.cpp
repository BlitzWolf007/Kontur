#include "collector/bpf_session.h"

#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <sys/resource.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstdarg>
#include <cstdio>
#include <cstring>

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-function"
#pragma GCC diagnostic ignored "-Wunused-parameter"
#pragma GCC diagnostic ignored "-Wmissing-field-initializers"
#include "bpf/observer.skel.h"  // generated at build time by tools/build_bpf.sh
#pragma GCC diagnostic pop

namespace {

// ---- probe groups --------------------------------------------------------

enum Grp { G_SYSCALLS, G_SCHED, G_MIGRATE, G_THREADS, G_IO, G_FAULTS, G_BLOCK, G_MEMORY, G_COUNT };

struct GroupInfo { const char *name, *what; };
const GroupInfo kGroups[G_COUNT] = {
	{"syscalls",   "syscall counts, latency histograms, slow-call events"},
	{"scheduler",  "CPU time, context switches, runnable delay, off-CPU time"},
	{"migrations", "CPU migrations"},
	{"threads",    "thread creation events"},
	{"io",         "read/write bytes, operations and latency"},
	{"pagefaults", "minor/major page faults and handling time"},
	{"blockio",    "block-device requests and latency"},
	{"memory",     "resident memory (RSS) read from the kernel's mm counters"},
};

std::vector<bpf_program *> programs_of(observer_bpf *s, int g) {
	switch (g) {
	case G_SYSCALLS: return {s->progs.handle_sys_enter, s->progs.handle_sys_exit, s->progs.handle_thread_exit};
	case G_SCHED:    return {s->progs.handle_sched_wakeup, s->progs.handle_sched_wakeup_new,
	                         s->progs.handle_sched_switch, s->progs.handle_sched_exit};
	case G_MIGRATE:  return {s->progs.handle_sched_migrate};
	case G_THREADS:  return {s->progs.handle_sched_fork};
	case G_IO:       return {s->progs.handle_io_sys_enter, s->progs.handle_io_sys_exit, s->progs.handle_io_thread_exit};
	case G_FAULTS:   return {s->progs.handle_user_page_fault, s->progs.handle_mm_fault_exit,
	                         s->progs.handle_page_fault_thread_exit};
	case G_BLOCK:    return {s->progs.handle_blk_insert, s->progs.handle_blk_issue, s->progs.handle_blk_complete};
	case G_MEMORY:   return {s->progs.handle_rss_sample};
	}
	return {};
}

// ---- libbpf log capture ----------------------------------------------------
// libbpf prints the verifier log (the actual reason a program is rejected)
// through this callback; we keep the tail so the GUI can show it.

std::string g_log;

int capture_print(enum libbpf_print_level lvl, const char *fmt, va_list ap) {
	if (lvl == LIBBPF_DEBUG) return 0;
	char buf[1024];
	vsnprintf(buf, sizeof buf, fmt, ap);
	g_log += buf;
	if (g_log.size() > 6000) g_log.erase(0, g_log.size() - 4000);
	return 0;
}

std::string log_tail(size_t max_lines = 12) {
	std::string out;
	size_t lines = 0, pos = g_log.size();
	while (pos > 0 && lines <= max_lines) {
		pos = g_log.rfind('\n', pos - 1);
		if (pos == std::string::npos) { pos = 0; break; }
		lines++;
	}
	out = g_log.substr(pos);
	while (!out.empty() && (out.front() == '\n' || out.front() == ' ')) out.erase(0, 1);
	return out;
}

std::string describe(const char *what, int err) {
	std::string s = what;
	s += ": ";
	s += strerror(err);
	std::string tail = log_tail();
	if (!tail.empty()) s += "\n" + tail;
	return s;
}

// Opens + loads the object with only the groups in `mask` enabled.
observer_bpf *load_groups(unsigned mask, uint64_t slow_ns, int &err_no, std::string &err) {
	g_log.clear();
	observer_bpf *s = observer_bpf__open();
	if (!s) { err_no = errno; err = describe("open BPF object", errno); return nullptr; }

	s->rodata->track_all_pids = false;  // only pids put into filtered_pids
	s->rodata->event_min_ns = slow_ns;
	s->rodata->emit_sched_events = false;
	s->rodata->emit_io_events = false;

	for (int g = 0; g < G_COUNT; g++)
		for (bpf_program *p : programs_of(s, g)) bpf_program__set_autoload(p, (mask >> g) & 1);

	int rc = observer_bpf__load(s);
	if (rc) {
		err_no = -rc;
		err = describe("load", -rc);
		observer_bpf__destroy(s);
		return nullptr;
	}
	return s;
}

template <class T>
T read_percpu(int fd, uint32_t key, int ncpu) {
	static_assert(sizeof(T) % 8 == 0, "per-CPU values are arrays of u64");
	constexpr size_t W = sizeof(T) / 8;
	std::vector<uint64_t> buf((size_t)ncpu * W), sum(W, 0);
	T out;
	std::memset(&out, 0, sizeof out);
	if (bpf_map_lookup_elem(fd, &key, buf.data()) != 0) return out;  // no activity yet
	for (int c = 0; c < ncpu; c++)
		for (size_t i = 0; i < W; i++) sum[i] += buf[(size_t)c * W + i];
	std::memcpy(&out, sum.data(), sizeof out);
	return out;
}

}  // namespace

// ---- BpfSession ------------------------------------------------------------

BpfSession::BpfSession() {
	ncpu_ = libbpf_num_possible_cpus();
	if (ncpu_ < 1) ncpu_ = 1;
}

BpfSession::~BpfSession() {
	if (rb_) ring_buffer__free(rb_);
	for (bpf_link *l : links_) bpf_link__destroy(l);
	if (skel_) observer_bpf__destroy(skel_);
}

bool BpfSession::has(const std::string &group) const {
	for (const ProbeStatus &p : probes_)
		if (p.name == group) return p.ok;
	return false;
}

BpfSession::Result BpfSession::open(uint64_t slow_ns, std::string &err) {
	libbpf_set_print(capture_print);
	struct rlimit rl = {RLIM_INFINITY, RLIM_INFINITY};  // pre-5.11 kernels charge BPF memory to memlock
	setrlimit(RLIMIT_MEMLOCK, &rl);

	const unsigned all = (1u << G_COUNT) - 1;
	unsigned active = all;
	int eno = 0;
	std::string why;
	skel_ = load_groups(all, slow_ns, eno, why);

	std::vector<std::string> reasons(G_COUNT);
	if (!skel_) {
		// Only EPERM means "missing capability". EACCES is what the verifier returns
		// when it rejects a program, so that case falls through to per-group loading.
		if (eno == EPERM && getuid() != 0) {
			err = why;
			return Result::NoPermission;
		}
		// Something in the object is rejected. Find out which group, keep the rest.
		active = 0;
		for (int g = 0; g < G_COUNT; g++) {
			int e2 = 0;
			observer_bpf *t = load_groups(1u << g, slow_ns, e2, reasons[g]);
			if (t) { observer_bpf__destroy(t); active |= 1u << g; }
		}
		if (!active) {
			err = "the kernel rejected every probe group.\nwhole object: " + why;
			for (int g = 0; g < G_COUNT; g++) err += std::string("\n[") + kGroups[g].name + "] " + reasons[g];
			return Result::Failed;
		}
		skel_ = load_groups(active, slow_ns, eno, why);
		if (!skel_) { err = why; return Result::Failed; }
	}

	// Attach per group so one missing tracepoint disables only its group.
	for (int g = 0; g < G_COUNT; g++) {
		ProbeStatus ps;
		ps.name = kGroups[g].name;
		ps.what = kGroups[g].what;
		if (!((active >> g) & 1)) {
			ps.detail = "rejected at load time: " + reasons[g];
			probes_.push_back(ps);
			continue;
		}
		std::vector<bpf_link *> mine;
		int attached = 0;
		for (bpf_program *p : programs_of(skel_, g)) {
			g_log.clear();
			bpf_link *l = bpf_program__attach(p);
			if (!l) {
				if (!ps.detail.empty()) ps.detail += "\n";
				ps.detail += describe(bpf_program__name(p), errno);
				continue;
			}
			mine.push_back(l);
			attached++;
		}
		// A cleanup tracepoint can be unreadable (tracefs is often root-only)
		// while the raw_tp programs in the same group attach with CAP_PERFMON.
		// Keep those. Dropping the whole group is what left syscall counts at 0.
		if (attached) links_.insert(links_.end(), mine.begin(), mine.end());
		ps.ok = attached > 0;
		probes_.push_back(ps);
	}

	bool any = false;
	for (const ProbeStatus &p : probes_) any |= p.ok;
	if (!any) {
		err = "BPF programs loaded but none could be attached";
		return Result::Failed;
	}

	rb_ = ring_buffer__new(bpf_map__fd(skel_->maps.syscall_events), on_syscall, this, nullptr);
	if (rb_) {
		ring_buffer__add(rb_, bpf_map__fd(skel_->maps.thread_events), on_thread, this);
		ring_buffer__add(rb_, bpf_map__fd(skel_->maps.page_fault_events), on_fault, this);
	}
	return Result::Ok;
}

bool BpfSession::pid_filter_works() {
	if (!has("syscalls")) return true;  // the test needs those programs; nothing to conclude
	const int me = (int)getpid();

	if (!track(me)) return true;  // the map is not writable; nothing to conclude
	const auto before = snapshot(me);
	for (int i = 0; i < 200000; i++) (void)getpid();
	const auto after = snapshot(me);
	untrack(me);

	uint64_t a = 0, b = 0;
	for (unsigned i = 0; i < KONTUR_HIST_BUCKETS; i++) {
		a += before.sys.duration_hist[i];
		b += after.sys.duration_hist[i];
	}
	return b > a;
}

bool BpfSession::track(int pid) {
	if (!skel_) return false;
	uint32_t key = (uint32_t)pid;
	uint8_t one = 1;
	return bpf_map_update_elem(bpf_map__fd(skel_->maps.filtered_pids), &key, &one, BPF_ANY) == 0;
}

void BpfSession::untrack(int pid) {
	if (!skel_) return;
	uint32_t key = (uint32_t)pid;
	bpf_map_delete_elem(bpf_map__fd(skel_->maps.filtered_pids), &key);
	bpf_map_delete_elem(bpf_map__fd(skel_->maps.rss_by_pid), &key);
	for (bpf_map *m : {skel_->maps.stats, skel_->maps.sched_stats, skel_->maps.io_stats_map,
	                   skel_->maps.page_fault_stats_map, skel_->maps.blk_stats_map})
		bpf_map_delete_elem(bpf_map__fd(m), &key);

	for (bpf_map *m : {skel_->maps.syscall_by_nr, skel_->maps.syscall_max_by_nr}) {
		int fd = bpf_map__fd(m);
		std::vector<kontur_pid_nr_key_t> doomed;
		kontur_pid_nr_key_t k{}, nk{};
		for (bool first = true; bpf_map_get_next_key(fd, first ? nullptr : &k, &nk) == 0; first = false) {
			if (nk.pid == key) doomed.push_back(nk);
			k = nk;
		}
		for (auto &d : doomed) bpf_map_delete_elem(fd, &d);
	}
}

KernelSnapshot BpfSession::snapshot(int pid) const {
	KernelSnapshot s;
	if (!skel_) return s;
	uint32_t k = (uint32_t)pid;
	s.sys = read_percpu<kontur_syscall_stats_t>(bpf_map__fd(skel_->maps.stats), k, ncpu_);
	s.sched = read_percpu<kontur_sched_stats_t>(bpf_map__fd(skel_->maps.sched_stats), k, ncpu_);
	s.io = read_percpu<kontur_io_stats_t>(bpf_map__fd(skel_->maps.io_stats_map), k, ncpu_);
	s.pf = read_percpu<kontur_page_fault_stats_t>(bpf_map__fd(skel_->maps.page_fault_stats_map), k, ncpu_);
	s.blk = read_percpu<kontur_blk_stats_t>(bpf_map__fd(skel_->maps.blk_stats_map), k, ncpu_);
	return s;
}

std::map<uint32_t, std::vector<SyscallRow>> BpfSession::syscall_table(bool reset_max) const {
	std::map<uint32_t, std::vector<SyscallRow>> out;
	if (!skel_) return out;
	int fd = bpf_map__fd(skel_->maps.syscall_by_nr);
	int fdmax = bpf_map__fd(skel_->maps.syscall_max_by_nr);

	std::vector<kontur_pid_nr_key_t> keys;
	kontur_pid_nr_key_t k{}, nk{};
	for (bool first = true; bpf_map_get_next_key(fd, first ? nullptr : &k, &nk) == 0; first = false) {
		keys.push_back(nk);
		k = nk;
	}

	std::vector<uint64_t> zeros((size_t)ncpu_, 0);
	for (const auto &key : keys) {
		std::vector<uint64_t> buf((size_t)ncpu_ * 3, 0);
		if (bpf_map_lookup_elem(fd, &key, buf.data()) != 0) continue;
		SyscallRow r;
		r.nr = key.nr;
		for (int c = 0; c < ncpu_; c++) {
			r.count += buf[(size_t)c * 3 + 0];
			r.total_ns += buf[(size_t)c * 3 + 1];
			r.errors += buf[(size_t)c * 3 + 2];
		}
		std::vector<uint64_t> mx((size_t)ncpu_, 0);
		if (bpf_map_lookup_elem(fdmax, &key, mx.data()) == 0)
			for (uint64_t v : mx) r.max_ns = std::max(r.max_ns, v);
		if (reset_max) bpf_map_update_elem(fdmax, &key, zeros.data(), BPF_ANY);
		out[key.pid].push_back(r);
	}
	return out;
}

uint64_t BpfSession::rss_pages(int pid) const {
	if (!skel_) return 0;
	uint32_t key = (uint32_t)pid;
	uint64_t pages = 0;
	if (bpf_map_lookup_elem(bpf_map__fd(skel_->maps.rss_by_pid), &key, &pages) != 0) return 0;
	return pages;
}

uint64_t BpfSession::kernel_drops() const { return 0; }  // per-process drops are in the stats snapshots

void BpfSession::poll_events(int timeout_ms) {
	if (rb_) ring_buffer__poll(rb_, timeout_ms);
	else { struct timespec ts = {0, (long)timeout_ms * 1000000L}; nanosleep(&ts, nullptr); }
}

int BpfSession::on_syscall(void *ctx, void *data, size_t sz) {
	if (sz < sizeof(kontur_syscall_event_t)) return 0;
	auto *ev = static_cast<const kontur_syscall_event_t *>(data);
	obs_event e{};
	e.ts_ns = ev->ts_ns + ev->duration_ns;
	e.pid = (int32_t)ev->pid;
	e.tid = (int32_t)ev->tid;
	e.type = OBS_EV_SLOW_SYSCALL;
	e.syscall_nr = (uint32_t)ev->syscall_nr;
	e.duration_ns = ev->duration_ns;
	e.flags = ev->ret < 0 ? OBS_EVF_FAILED : 0;
	static_cast<BpfSession *>(ctx)->emit(e);
	return 0;
}

int BpfSession::on_thread(void *ctx, void *data, size_t sz) {
	if (sz < sizeof(kontur_thread_event_t)) return 0;
	auto *ev = static_cast<const kontur_thread_event_t *>(data);
	obs_event e{};
	e.ts_ns = ev->ts_ns;
	e.pid = (int32_t)ev->pid;
	e.tid = (int32_t)ev->tid;
	e.type = ev->type == KONTUR_THREAD_START ? OBS_EV_THREAD_START : OBS_EV_THREAD_EXIT;
	static_cast<BpfSession *>(ctx)->emit(e);
	return 0;
}

int BpfSession::on_fault(void *ctx, void *data, size_t sz) {
	if (sz < sizeof(kontur_page_fault_event_t)) return 0;
	auto *ev = static_cast<const kontur_page_fault_event_t *>(data);
	obs_event e{};
	e.ts_ns = ev->ts_ns + ev->duration_ns;
	e.pid = (int32_t)ev->pid;
	e.tid = (int32_t)ev->tid;
	e.type = OBS_EV_PAGE_FAULT;
	e.duration_ns = ev->duration_ns;
	e.flags = ev->kind == KONTUR_PAGE_FAULT_KIND_MAJOR ? OBS_EVF_MAJOR : 0;
	static_cast<BpfSession *>(ctx)->emit(e);
	return 0;
}
