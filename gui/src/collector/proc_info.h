// Small /proc readers: things the kernel probes do not give us (resident
// memory, thread count) and the process list for the target picker.
#pragma once
#include <cstdint>
#include <string>
#include <vector>

struct ProcStat {
	bool ok = false;
	char state = '?';
	std::string comm;
	int threads = 0;
	uint64_t utime_ticks = 0, stime_ticks = 0;  // clock ticks (sysconf(_SC_CLK_TCK) per second)
	uint64_t rss_bytes = 0;
};

// Parses /proc/<pid>/stat. ok=false when the process does not exist (any more).
ProcStat read_proc_stat(int pid);

struct ProcEntry {
	int pid = 0;
	std::string comm;
	std::string cmdline;  // first ~100 characters
	std::string user;
	uint64_t rss_bytes = 0;
	int threads = 0;
};

// All visible processes (not kernel threads), sorted by pid.
std::vector<ProcEntry> list_processes();

long clock_ticks_per_second();
