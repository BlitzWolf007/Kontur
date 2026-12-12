// Health of the data source (the eBPF collector, or the demo generator).
// Shown in the top bar and consumed by the rules engine (observer-link rules).
#pragma once
#include <cstdint>
#include <string>
#include <vector>

// One group of eBPF programs (syscalls, scheduler, ...) and whether it is running.
struct ProbeStatus {
	std::string name;    // "syscalls"
	std::string what;    // what the user gets from it
	bool ok = false;     // loaded and attached
	std::string detail;  // why not, when !ok (kernel / libbpf message)
};

struct LinkStatus {
	enum class Mode { Starting, Ebpf, Demo, Failed };
	Mode mode = Mode::Starting;
	bool connected = false;       // data is flowing (probes attached, or demo running)
	bool needs_privileges = false;  // eBPF could not be loaded: missing CAP_BPF/CAP_PERFMON
	std::string message;          // reason when !connected
	double heartbeat_age_s = -1;  // seconds since the collector last completed a sampling round
	uint64_t records = 0;         // interval records delivered
	uint64_t events = 0;          // discrete events delivered
	uint64_t overruns = 0;        // lost: kernel ring-buffer drops + GUI queue overflow
	uint32_t restarts = 0;        // collector restarts (history is cleared on each)
	int targets = 0;              // processes being observed
	std::vector<ProbeStatus> probes;
};
