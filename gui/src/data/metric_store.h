#pragma once
#include <cstdint>
#include <map>
#include <string>
#include <vector>

#include "obs_record.h"

// Sampling window for one process.
struct Sample {
	obs_interval r;          // raw record from the collector
	double end_s = 0;        // monotonic seconds when this window closed
	double duration_s = 1;   // how long the window lasted
};

// History keept for one observed process (keyed by pid in MetricStore).
struct ProcessData {
	int pid = 0;
	std::string comm;
	std::string label;
	uint32_t role = 0;  // OBS_ROLE_PRODUCER / CONSUMER / UNKNOWN
	uint64_t mask = 0;  // valid_mask of the latest sample (which metric groups exist)
	std::vector<Sample> s;  // time series, oldest -> newest (capped at kMaxSamples)

	// For plotting.
	std::string name() const;
	std::string legend() const;  // prefers label, else "comm + [pid]"
};

struct EventRec {
	obs_event e;
	double t = 0;  // monotonic seconds
};

class MetricStore {
public:
	static constexpr size_t kMaxSamples = 3600;
	static constexpr size_t kMaxEvents = 4000;

	void reset();
	void add(const obs_interval &r);
	void add_event(const obs_event &e);

	std::map<int, ProcessData> pids;
	std::vector<EventRec> events;
	double tnow = 0;  // newest sample end_s over all pids
	uint64_t hist_upper_ns[OBS_HIST_BUCKETS] = {}; // 1µs, 2µs, 5µs, …
	size_t total_samples = 0;
};

// Quantile estimate from a log-bucket histogram, linear inside the bucket.
// Returns nanoseconds; 0 if the histogram is empty.
double hist_quantile_ns(const uint64_t *h, const uint64_t *upper, double q);
uint64_t hist_total(const uint64_t *h);


std::string fmt_ns(double ns);
std::string fmt_count(double v);
std::string fmt_bytes(double b);
const char *syscall_name(uint32_t nr);
const char *hist_kind_name(int kind);
