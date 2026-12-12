// DemoSource: synthetic measurements for running the dashboard WITHOUT eBPF
// (no root, other OS, screenshots). It plays a scripted 90 s timeline with four
// fake market-data processes: a burst of updates at 40..52 s and CPU starvation
// at 65..73 s, so the rules engine and diagnosis have something to find.
// Selected with --demo; the real product path is collector.cpp + bpf_session.cpp.
#pragma once
#include <random>
#include <string>
#include <vector>

#include "obs_record.h"

class DemoSource {
public:
	struct Options {
		int interval_ms = 1000;
		int phase_offset_s = 0;       // start the 90 s script this many seconds in
		bool required_only = false;   // report only syscall metrics (tests greyed panels)
	};

	struct Target { int pid; const char *comm, *label; uint32_t role; };
	static const std::vector<Target> &targets();

	explicit DemoSource(const Options &o);

	// Produces one sampling round at (script second) `step`. step < 0 is the
	// pre-history; ts_ns is the end of the interval in CLOCK_MONOTONIC.
	void tick(long long step, uint64_t ts_ns, std::vector<obs_interval> &recs, std::vector<obs_event> &evs);

private:
	struct Mix { uint32_t nr; double weight, median_ns, sigma, err_frac; };
	struct Params {
		double rate, cpu, ctx, io_frac, blocked_med_ns;
		std::vector<Mix> mix;
		uint64_t cpu_time_ms = 0;
	};
	double unif(double a, double b);
	uint64_t pois(double mean);
	uint64_t add_lognormal(uint64_t *h, double n, double median, double sigma, double *mean_ns = nullptr);
	double bucket_max_ns(const uint64_t *h);

	Options opt_;
	std::mt19937_64 g_{12345};
	std::vector<Params> params_;
	uint64_t seq_ = 0;
};
