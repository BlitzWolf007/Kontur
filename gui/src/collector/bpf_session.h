// BpfSession: owns the loaded eBPF object (the skeleton generated from
// observer/bpf/*.c), attaches its programs, and reads its maps / ring buffers.
//
// Probes are split into groups (syscalls, scheduler, ...). If the kernel
// rejects one group (verifier, missing tracepoint) the others still run and the
// GUI greys out only the affected panels.
#pragma once
#include <cstdint>
#include <functional>
#include <map>
#include <string>
#include <vector>

#include "data/link_status.h"
#include "obs_record.h"

// Shared with the BPF side (observer/shared/*.h).
#include "blk_event.h"
#include "io_event.h"
#include "page_fault_event.h"
#include "sched_event.h"
#include "syscall_event.h"

struct observer_bpf;  // generated skeleton (bpf/observer.skel.h)
struct ring_buffer;
struct bpf_link;

// Cumulative counters of one process, summed over all CPUs.
struct KernelSnapshot {
	kontur_syscall_stats_t sys{};
	kontur_sched_stats_t sched{};
	kontur_io_stats_t io{};
	kontur_page_fault_stats_t pf{};
	kontur_blk_stats_t blk{};
};

struct SyscallRow {
	uint32_t nr = 0;
	uint64_t count = 0, total_ns = 0, errors = 0;
	uint64_t max_ns = 0;  // since the previous syscall_table(reset_max=true) call
};

class BpfSession {
public:
	enum class Result { Ok, NoPermission, Failed };

	BpfSession();
	~BpfSession();
	BpfSession(const BpfSession &) = delete;
	BpfSession &operator=(const BpfSession &) = delete;

	// Loads and attaches. slow_ns: syscalls/page faults at least this slow are
	// also reported as individual events. On failure `err` explains why.
	Result open(uint64_t slow_ns, std::string &err);

	const std::vector<ProbeStatus> &probes() const { return probes_; }
	bool has(const std::string &group) const;

	// False when this kernel reports syscall events under a pid that is not the
	// process which made the call (WSL2), so per-process filtering matches
	// nothing. True on a normal kernel, and true when it cannot be determined.
	bool pid_filter_works();

	// Start / stop observing a process (thread group id).
	bool track(int pid);
	void untrack(int pid);

	KernelSnapshot snapshot(int pid) const;
	// Resident pages as last seen by the memory probe (0 if none yet / group unavailable).
	uint64_t rss_pages(int pid) const;
	// Per-syscall counters of all tracked processes, grouped by pid.
	std::map<uint32_t, std::vector<SyscallRow>> syscall_table(bool reset_max) const;

	// Receives events decoded from the kernel ring buffers (poller thread).
	using EventFn = std::function<void(const obs_event &)>;
	void set_event_sink(EventFn f) { sink_ = std::move(f); }
	void poll_events(int timeout_ms);

	// Events the kernel had to drop because a ring buffer was full (all tracked).
	uint64_t kernel_drops() const;

private:
	struct Group;
	void emit(const obs_event &e) const { if (sink_) sink_(e); }
	static int on_syscall(void *ctx, void *data, size_t sz);
	static int on_thread(void *ctx, void *data, size_t sz);
	static int on_fault(void *ctx, void *data, size_t sz);

	observer_bpf *skel_ = nullptr;
	ring_buffer *rb_ = nullptr;
	std::vector<bpf_link *> links_;
	std::vector<ProbeStatus> probes_;
	int ncpu_ = 1;
	EventFn sink_;
};
