// Small presentation helpers shared by the incident, diff and report panels.
#pragma once
#include <cmath>
#include <cstdio>
#include <cstring>
#include <string>

#include "imgui.h"
#include "analysis/incidents.h"
#include "data/metric_store.h"

inline ImVec4 health_col(Health h) {
	switch (h) {
	case Health::Ok: return ImVec4(0.40f, 1.00f, 0.50f, 1);
	case Health::Warn: return ImVec4(1.00f, 0.75f, 0.20f, 1);
	case Health::Crit: return ImVec4(1.00f, 0.35f, 0.35f, 1);
	case Health::Silent: return ImVec4(0.65f, 0.65f, 0.70f, 1);
	}
	return ImVec4(1, 1, 1, 1);
}

inline const char *health_word(Health h) {
	switch (h) {
	case Health::Ok: return "OK";
	case Health::Warn: return "WARN";
	case Health::Crit: return "CRIT";
	case Health::Silent: return "SILENT";
	}
	return "?";
}

inline ImVec4 sev_color(RSev s) { return s == RSev::Crit ? health_col(Health::Crit) : health_col(Health::Warn); }

// A metric value with its unit in a readable form ("4.5ms", "12.3K/s", "18.2 %").
inline std::string fmt_metric(double v, const char *unit) {
	if (std::isnan(v)) return "n/a";
	char b[48];
	if (!strcmp(unit, "us")) return fmt_ns(v * 1e3);
	if (!strcmp(unit, "/s")) return fmt_count(v) + "/s";
	if (!strcmp(unit, "%")) { snprintf(b, sizeof b, "%.2f %%", v); return b; }
	if (!strcmp(unit, "MB")) { snprintf(b, sizeof b, "%.1f MB", v); return b; }
	if (!strcmp(unit, "x")) { snprintf(b, sizeof b, "%.1fx", v); return b; }
	snprintf(b, sizeof b, "%.4g %s", v, unit);
	return b;
}
