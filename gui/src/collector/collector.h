// Collector: the data source of the dashboard. It runs the eBPF programs
// (BpfSession), samples their maps once per interval, and hands finished
// records to the GUI thread. No IPC involved: kernel -> maps -> this process.
//
//   sampler thread : every interval, read the per-process counters, compute
//                    the delta since the last round, build one obs_interval
//                    per target (plus /proc data: RSS, threads).
//   poller thread  : drains the kernel ring buffers (slow syscalls, page
//                    faults, thread start/exit) into obs_event records.
//   GUI thread     : calls poll() each frame to move both queues into the
//                    MetricStore. All shared state is behind one mutex.
//
// With CollectorOptions::demo the same interface is fed by DemoSource instead
// (no privileges needed).
#pragma once
#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <vector>

#include "collector/bpf_session.h"
#include "collector/demo_source.h"
#include "collector/proc_info.h"
#include "data/link_status.h"
#include "data/metric_store.h"

struct TargetSpec {
	int pid = 0;
	std::string label;  // optional; the legend falls back to the process name
	uint32_t role = OBS_ROLE_UNKNOWN;
};

struct TargetInfo {
	TargetSpec spec;
	std::string comm;
	bool alive = true;
	bool probes_armed = false;  // kernel is filtering for this pid
	uint64_t samples = 0;
	bool from_watch = false;    // added by a name watch rather than by hand
};

struct CollectorOptions {
	int interval_ms = 1000;
	uint64_t slow_ns = 1000000;  // slow syscall / page fault event threshold
	bool demo = false;
	int demo_prefill_s = 90;
	int demo_phase_s = 0;
	bool demo_required_only = false;
};

class Collector {
public:
	Collector() = default;
	~Collector() { stop(); }
	Collector(const Collector &) = delete;
	Collector &operator=(const Collector &) = delete;

	void start(const CollectorOptions &o);  // returns immediately; loading happens on the worker
	void stop();
	void restart();                         // re-load probes (the caller clears the store)

	// GUI thread, once per frame: moves finished records into the store.
	void poll(MetricStore &store);

	LinkStatus status() const;
	bool demo() const { return opt_.demo; }
	const CollectorOptions &options() const { return opt_; }

	// ---- targets (thread-safe) ----
	void add_target(const TargetSpec &t);
	void remove_target(int pid);
	// Observe every process whose name starts with `pattern` (rescanned every 2 s).
	void add_watch(const std::string &pattern);
	void remove_watch(const std::string &pattern);
	std::vector<TargetInfo> targets() const;
	std::vector<std::string> watches() const;

private:
	struct Rt;  // per-target runtime state (collector.cpp)
	void run_ebpf();
	void run_demo();
	void sample_round(uint64_t now);
	obs_interval build(Rt &t, uint64_t now, const KernelSnapshot &cur, const std::vector<SyscallRow> &rows,
	                   const ProcStat &ps);
	void scan_watches();
	void push_record(const obs_interval &r);
	void push_event(obs_event e);
	void set_fail(const std::string &msg, bool needs_priv);
	void sleep_until(uint64_t deadline_ns);

	CollectorOptions opt_;
	std::atomic<bool> running_{false};
	std::thread sampler_, poller_;
	std::condition_variable cv_;

	mutable std::mutex mu_;  // everything below
	std::vector<std::shared_ptr<Rt>> targets_;
	std::set<int> ignored_;            // removed by hand: not re-added by watches
	std::vector<int> pending_untrack_; // pids whose kernel state the sampler must release
	std::vector<std::string> watches_;
	std::deque<obs_interval> rec_q_;
	std::deque<obs_event> ev_q_;
	LinkStatus st_;
	uint64_t last_beat_ns_ = 0;
	uint64_t last_watch_scan_ns_ = 0;
	uint64_t ev_seq_ = 0;
	int ev_budget_ = 0;  // slow-call/fault events accepted in the current second
	uint64_t ev_budget_ts_ = 0;

	uint64_t seq_ = 0;               // sampler thread only
	BpfSession *session_ = nullptr;  // sampler thread owns; poller thread uses
};
