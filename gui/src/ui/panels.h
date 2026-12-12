#pragma once
#include <set>
#include <string>

#include "analysis/incidents.h"
#include "data/metric_store.h"
#include "analysis/rules.h"
#include "data/link_status.h"

class Collector;

// State of the Diff tab. Moments are absolute (monotonic seconds), so a moment
// stays on the same data while time moves on.
struct DiffState {
	int pid = 0;                 // 0 = follow the Target dropdown
	double a_t = -1, a_span = 10;   // moment A: centre and width (a_t < 0: not initialised)
	double b_t = -1, b_span = 5;    // moment B
	bool b_follow_now = true;    // B always ends at the newest sample
	bool sort_by_change = true;
	bool hide_unchanged = true;
};

struct UiState {
	int sel_pid = 0;
	double window_s = 120;
	bool frozen = false;
	// How often the GUI moves new records into the store and redraws (btop-style).
	// Does NOT change how often the collector samples the kernel (--interval-ms).
	int update_ms = 1000;
	double xmin = 0, xmax = 1;        // shared (linked) time axis
	double warn_p99_us = 1000;        // KPI colour thresholds (syscall p99)
	double crit_p99_us = 10000;
	int hist_kind = OBS_H_SYSCALL;    // Latency tab
	double sel_event_t = -1;          // highlighted event time (-1 = none)
	std::set<int> compare;            // pids pinned in the Compare tab
	bool show_demo = false;
	RuleEngine rules;                 // alert rules + log (Rules tab)
	IncidentBook incidents;           // grouped alerts + diagnoses (Incidents tab)
	DiffState diff;                   // Diff tab
	LinkStatus link;                  // latest collector status (set every frame)
	Collector *collector = nullptr;   // the data source (Targets tab drives it)
	int focus_incident = -1;          // Incidents tab: open this incident card
	std::string report_text;          // Compare tab: generated markdown
	std::string report_msg;
	int goto_tab = -1;                // request to select a tab (index), -1 = none
	char export_msg[160] = "";
};

// Tab indices (order of the tabs in main.cpp).
enum Tab { TAB_OVERVIEW = 0, TAB_LATENCY, TAB_SYSCALLS, TAB_SCHED, TAB_IO, TAB_EVENTS, TAB_COMPARE,
	   TAB_INCIDENTS, TAB_DIFF, TAB_RULES, TAB_TARGETS, TAB_COUNT };

// panels.cpp
void draw_overview(MetricStore &, UiState &);
void draw_latency(MetricStore &, UiState &);
void draw_syscalls(MetricStore &, UiState &);
void draw_sched(MetricStore &, UiState &);
void draw_io(MetricStore &, UiState &);
void draw_events(MetricStore &, UiState &);
void draw_compare(MetricStore &, UiState &);
void export_csv(const MetricStore &, UiState &);
// panel_incidents.cpp
void draw_incidents(MetricStore &, UiState &);
// panel_diff.cpp
void draw_diff(MetricStore &, UiState &);
// panel_report.cpp (shown at the bottom of the Compare tab)
void draw_report_section(MetricStore &, UiState &);
// panel_targets.cpp
void draw_targets(MetricStore &, UiState &);
// rules.cpp
void draw_rules(MetricStore &, UiState &);
