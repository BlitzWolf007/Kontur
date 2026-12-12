// Rules engine: user-editable alert rules evaluated on every new sample.
//
//   rule = metric + comparison + threshold + severity + "for N samples" + scope
//
// Lifecycle per (rule, target): the condition must hold for N consecutive
// samples to FIRE; it CLEARS after kClearSamples consecutive good samples
// (hysteresis, so a value hovering around the threshold does not flap).
// ALL alerting is done here, in user space, from the interval records alone;
// the observer never raises alerts.
// Every FIRED / CLEARED transition is appended to an in-memory log and
// (for live data) to a text file.
#pragma once
#include <cstdint>
#include <map>
#include <string>
#include <utility>
#include <vector>

#include "data/metric_store.h"
#include "data/shm_reader.h"

enum class RMetric : int {
	// ---- per-sample metrics (evaluated once per new record of a target) ----
	// syscall latency
	P50_US = 0,
	P99_US,
	P999_US,
	JITTER_RATIO,
	SLOW_1MS_PCT,
	SLOW_10MS_PCT,
	SLOW_10MS_PER_S,
	MAX_SYSCALL_US,
	// syscall throughput / errors / observer data quality
	SYSCALLS_PER_S,
	ERROR_PCT,
	ERRORS_PER_S,
	SYSCALL_TIME_PCT,
	DATA_LOSS_PER_S,
	// CPU / scheduler
	CPU_PCT,
	CPU_PER_THREAD_PCT,
	RUNNABLE_PCT,
	RUNNABLE_P99_US,
	OFFCPU_BLOCKED_PCT,
	CTX_PER_S,
	MIGR_PER_S,
	// memory
	RSS_MB,
	RSS_GROWTH_MB_MIN,
	PF_MAJOR_PER_S,
	PF_MINOR_PER_S,
	// I/O
	IO_MB_PER_S,
	IO_ERR_PER_S,
	IO_P99_US,
	BLOCKIO_P99_US,
	// threads
	THREADS_ALIVE,
	THREAD_CHURN_PER_S,
	// relative to the target's own recent past
	SYSCALLS_VS_AVG,
	P99_VS_AVG,
	CTX_VS_AVG,
	CPU_VS_AVG,
	// ---- per-target, time driven (checked twice per second) ----
	TARGET_SILENT_S,
	// ---- global: observer/GUI link (checked twice per second) ----
	G_LOST_DELTA,
	G_HEARTBEAT_AGE_S,
	COUNT
};

enum class RSev : int { Warn = 0, Crit = 1 };

enum class RKind : int { Sample, Target, Link };

struct MetricInfo {
	const char *name;
	const char *unit;
	uint64_t need_mask;  // valid_mask bit(s) required; 0 = none
	RKind kind;
	const char *help;
};
const MetricInfo &metric_info(RMetric m);

struct Rule {
	int id = 0;
	bool enabled = true;
	std::string name;
	RMetric metric = RMetric::P99_US;
	bool greater = true;  // true: value > threshold, false: value < threshold
	double threshold = 0;
	RSev sev = RSev::Warn;
	int for_n = 1;  // consecutive samples needed to fire
	int pid = 0;    // 0 = every target
};

struct RuleLogEntry {
	double t = 0;          // monotonic seconds (sample time)
	uint64_t wall_s = 0;   // wall clock seconds (sample time)
	bool fired = true;     // false = cleared
	RSev sev = RSev::Warn;
	int rule_id = 0;
	std::string rule_name;
	int pid = 0;
	std::string target;
	double value = 0;
	std::string text;
};

struct ActiveAlert {
	int rule_id;
	std::string rule_name;
	int pid;
	std::string target;
	RSev sev;
	double since_t;
	uint64_t since_wall;
	double value, peak;
	std::string text;
	// what the rule measures (lets the incident analysis find the worst sample)
	RMetric metric = RMetric::P99_US;
	bool greater = true;
	double threshold = 0;
};

class RuleEngine {
public:
	static constexpr int kClearSamples = 2;
	static constexpr size_t kMaxLog = 3000;

	RuleEngine();

	std::vector<Rule> rules;
	std::vector<RuleLogEntry> log;
	bool log_to_file = true;
	std::string log_path = "obs_rules.log";
	std::string cfg_path = "obs_rules.cfg";
	bool dirty = false;       // rules edited, config not yet saved
	std::string status_msg;   // last save/load message for the UI

	void load_defaults();
	bool load();
	bool save();
	int add_rule();           // returns the new rule id

	void evaluate(const MetricStore &, const ReaderStatus &);
	void reset_state();

	std::vector<ActiveAlert> active() const;
	int n_active(RSev s) const;

	// Evaluate one metric for sample idx of a process; NaN if not applicable.
	static double metric_value(const ProcessData &p, size_t idx, RMetric m);

	// One-line snapshot of the sample (latency, slowest syscall, CPU, scheduler,
	// errors, memory) plus a heuristic "likely cause". Attached to every alert
	// when it fires, so the log explains itself without opening the plots.
	static std::string evidence(const ProcessData &p, size_t idx);

private:
	struct State {
		int bad = 0, good = 0;
		bool active = false;
		double since_t = 0, last = 0, peak = 0;
		uint64_t since_wall = 0;
		std::string text;
		std::string target;
		RSev sev = RSev::Warn;
		std::string rule_name;
		RMetric metric = RMetric::P99_US;
		bool greater = true;
		double threshold = 0;
	};
	std::map<std::pair<int, int>, State> state_;  // (rule id, pid)
	std::map<int, uint64_t> last_seq_;            // pid -> last evaluated record seq
	uint32_t seen_restarts_ = 0;
	uint64_t last_overruns_ = 0;
	double last_global_t_ = 0;
	int next_id_ = 1;

	void step(const Rule &r, int pid, const std::string &target, double value, double t,
		  uint64_t wall_s, bool live, const std::string &evidence = std::string());
	void emit(bool fired, const Rule &r, int pid, const std::string &target, double value,
		  double t, uint64_t wall_s, const std::string &text, bool live);
};

// ImGui tab: active alerts, rule editor, event log.
struct UiState;
void draw_rules(MetricStore &, UiState &);
