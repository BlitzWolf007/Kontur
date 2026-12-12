// Incidents: groups the alerts of one target into a single story.
//
//   rule fires -> (more rules fire) -> all rules clear   ==  one Incident
//
// An incident remembers which rules fired and when, and carries a Diagnosis
// (see diagnosis.h): what moved first, ranked causes, where the time went.
// Also builds the plain-language status ("3 of 4 targets healthy ...").
//
// No ImGui here; the Incidents tab lives in panel_incidents.cpp.
#pragma once
#include <cstdint>
#include <string>
#include <vector>

#include "analysis/diagnosis.h"
#include "data/metric_store.h"
#include "analysis/rules.h"
#include "data/shm_reader.h"

struct IncidentAlert {
	int rule_id = 0;
	std::string rule_name;
	RSev sev = RSev::Warn;
	RMetric metric = RMetric::P99_US;
	bool greater = true;
	double threshold = 0;
	double fired_t = 0;
	double cleared_t = -1;      // < 0: still active
	double peak = 0, last = 0;
	std::string text;           // the sentence the rule log wrote when it fired
};

struct Incident {
	int id = 0;
	int pid = 0;                // 0 = observer link (no per-target diagnosis)
	std::string target;
	bool open = true;
	RSev peak_sev = RSev::Warn;
	double onset_t = 0, end_t = -1;        // monotonic seconds
	uint64_t onset_wall = 0, end_wall = 0; // wall clock seconds
	double closed_mono = 0;                // when it closed (for the merge window)
	double last_diag_mono = 0;
	double last_fire_t = 0;                // newest alert fire time (for joining)
	std::vector<IncidentAlert> alerts;
	Diagnosis diag;                        // refreshed while open, frozen on close

	bool has_active_alerts() const;
	double duration_s(double now_t) const { return (end_t >= 0 ? end_t : now_t) - onset_t; }
	const IncidentAlert *primary() const;  // most severe, then earliest
};

class IncidentBook {
public:
	static constexpr size_t kMaxIncidents = 200;
	static constexpr double kMergeGapS = 10.0;      // re-fire within this reopens the incident
	static constexpr double kJoinWindowS = 30.0;    // an alert joins an open incident if it fires this soon after its last alert
	static constexpr double kDiagEveryS = 1.0;      // refresh cadence for open incidents

	std::vector<Incident> list;  // oldest first

	void update(const MetricStore &, const RuleEngine &);
	void reset() { list.clear(); }
	// Open incident of `pid` that matters most right now: the one with a critical
	// active alert, else the newest. nullptr if none is open.
	const Incident *best_open_for(int pid) const;
	int n_open() const;

private:
	int next_id_ = 1;
	Incident *holder_of(int pid, int rule_id);
	Incident *joinable_for(int pid, double t);
	Incident *recent_closed_for(int pid, double now);
	void refresh(Incident &, const MetricStore &, double now);
};

// ---------------------------------------------------------------- status
enum class Health { Ok, Warn, Crit, Silent };

struct TargetStatus {
	int pid = 0;
	std::string name;          // "market-data/net md-net-consumer [41003]"
	Health health = Health::Ok;
	std::string headline;      // one plain sentence
	std::string short_why;     // "CPU starvation (likely)" for the one-line status
	double p99_us = 0, calls_s = 0, cpu = 0, runnable_pct = 0, age_s = 0;
	bool have_p99 = false, have_cpu = false, have_runnable = false;
	int incident = -1;         // index into IncidentBook::list, -1 = none
};

std::vector<TargetStatus> build_status(const MetricStore &, const IncidentBook &);
// "All 4 targets are healthy." / "2 of 4 targets need attention: ..."
std::string status_sentence(const std::vector<TargetStatus> &, const ReaderStatus &);
Health worst_health(const std::vector<TargetStatus> &);

// Plain-text (markdown-ish) version of one incident, for clipboard and the report.
std::string incident_to_text(const Incident &, double now_t);
std::string fmt_clock(uint64_t wall_s);  // "13:40:44"
const char *sev_word(RSev);               // "CRITICAL" / "warning"
