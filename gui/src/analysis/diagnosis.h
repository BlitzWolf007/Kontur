// Diagnosis: turns raw 1 Hz records into "what happened and what might have
// caused it". Pure analysis: no ImGui, no global state, easy to unit test.
//
// Everything here is evidence-based and says so: each hypothesis lists the
// numbers that support it and the numbers that argue against it. With 1 Hz
// aggregates we can rank likely causes, not prove one.
//
// Layout of this module (diagnosis.cpp):
//   1. Baseline        what "normal" looked like just before the incident
//   2. Histogram shape tight / heavy tail / two clusters + how it changed
//   3. Blame           where the thread-time of one second went
//   4. First movers    which metric left its normal range first
//   5. Hypotheses      ranked causes with evidence for and against
//   6. Moment diff     any two moments side by side
//   7. diagnose()      glue: runs all of the above for one incident
#pragma once
#include <cstdint>
#include <string>
#include <vector>

#include "data/metric_store.h"
#include "analysis/rules.h"

// ---------------------------------------------------------------- 1. Baseline
// Mean and standard deviation of every per-sample metric over a quiet range.
struct Baseline {
	bool ok = false;           // enough history (>= kMinSamples)
	size_t i0 = 0, i1 = 0;     // sample index range [i0, i1)
	double t0 = 0, t1 = 0;     // its time span (monotonic seconds)
	double mean[(int)RMetric::COUNT];
	double sd[(int)RMetric::COUNT];
	static constexpr size_t kMinSamples = 10;
	static constexpr size_t kMaxSamples = 60;
	static constexpr size_t kGapBeforeOnset = 12;  // keep the ramp-up out of "normal"

	Baseline();
	double m(RMetric x) const { return mean[(int)x]; }
};
Baseline make_baseline(const ProcessData &p, size_t onset_idx);

// ------------------------------------------------------- 2. Histogram shape
enum class ShapeKind { Empty, Tight, HeavyTail, TwoClusters };
struct HistShape {
	ShapeKind kind = ShapeKind::Empty;
	std::string label;    // "Tight", "Heavy tail", "Two clusters", "Too few calls"
	std::string meaning;  // one plain sentence
	double p50_us = 0, p99_us = 0, p999_us = 0;
	double fast_us = 0, slow_us = 0, slow_share = 0;  // TwoClusters only
};
HistShape classify_hist(const uint64_t *h);
// Compares a normal histogram with a bad one: "tail event" or "everything slowed".
std::string describe_shift(const uint64_t *normal, const uint64_t *bad);

// ----------------------------------------------------------------- 3. Blame
// Where the thread-time of one interval went. Budget = threads x interval.
struct Blame {
	bool valid = false;
	double budget_s = 0;
	double on_cpu_s = 0, runnable_s = 0, blocked_s = 0, other_s = 0;
	double in_syscall_s = 0;  // overlaps the others: time spent inside syscalls
	bool have_cpu = false, have_runnable = false, have_blocked = false;
};
Blame blame_of(const Sample &s);
Blame blame_mean(const ProcessData &p, size_t i0, size_t i1);

// ------------------------------------------------------------ 4. First movers
struct FirstMover {
	RMetric metric = RMetric::P99_US;
	std::string name, unit;
	double t = 0;           // when it left its normal range (monotonic seconds)
	double lead_s = 0;      // seconds before the incident onset (>= 0 means earlier)
	double normal = 0, then = 0;  // normal mean and value at the time it moved
	bool up = true;
};
std::vector<FirstMover> first_movers(const ProcessData &p, const Baseline &b, size_t onset_idx);

// ------------------------------------------------------------- 5. Hypotheses
struct Hypothesis {
	std::string name;       // "CPU starvation"
	std::string idea;       // one-line explanation of the mechanism
	double score = 0;       // 0..1
	bool measured = true;   // false: the observer does not report what is needed
	std::string verdict;    // "likely", "possible", "ruled out", "cannot tell"
	std::vector<std::string> for_, against;
};
struct HypothesisInput {
	const ProcessData *p = nullptr;
	size_t idx = 0;          // sample to judge (the worst one)
	const Baseline *base = nullptr;
	bool target_silent = false;
};
std::vector<Hypothesis> rank_hypotheses(const HypothesisInput &in);

// ------------------------------------------------------------ 6. Moment diff
struct DiffRow {
	RMetric metric = RMetric::P99_US;
	std::string name, unit;
	double a = 0, b = 0, delta = 0, pct = 0;  // pct = (b - a) / |a| * 100, NaN if a == 0
	bool valid = false;
};
// Mean of a metric over [t0, t1] (monotonic seconds); the nearest sample if the
// range is empty. NaN if the metric is not available there.
double moment_mean(const ProcessData &p, RMetric m, double t0, double t1);
// All comparable metrics for moment A = [a0, a1] versus moment B = [b0, b1].
std::vector<DiffRow> diff_moments(const ProcessData &p, double a0, double a1, double b0, double b1);

// ----------------------------------------------------------- 7. One incident
struct DiagnosisInput {
	double onset_t = 0;
	double end_t = -1;           // < 0: still open
	RMetric primary = RMetric::P99_US;  // metric of the most severe alert
	bool primary_greater = true;
	bool target_silent = false;  // a "target silent" rule is involved
};

struct Diagnosis {
	bool valid = false;          // the target had samples
	Baseline base;               // copy of what "normal" was
	double onset_t = 0, worst_t = 0;
	size_t onset_idx = 0, worst_idx = 0;
	double p99_normal_us = 0, p99_worst_us = 0;
	HistShape shape_normal, shape_worst;
	std::string shift_text;
	Blame blame_normal, blame_worst;
	std::vector<FirstMover> movers;
	std::string mover_sentence;
	std::vector<Hypothesis> hypotheses;
	std::vector<DiffRow> diff;   // normal (baseline mean) vs worst second
	std::string headline;        // one plain sentence for status lines and cards
	std::vector<std::string> summary;  // a few plain sentences for the incident card
};
Diagnosis diagnose(const ProcessData &p, const DiagnosisInput &in);

// Index of the first sample at or after time t (clamped to the last sample).
size_t sample_at(const ProcessData &p, double t);
