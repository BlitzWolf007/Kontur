// Report draft: turns the data on screen into markdown that answers the
// assignment's analysis questions (IPC comparison, shm vs sockets, histogram
// shape of cpu-intensive vs io-intensive) plus the incidents of the session.
//
// It is a DRAFT: every claim is derived from numbers in the selected window and
// printed next to them, so a human can check and edit it before pasting it
// into REPORT.md. No ImGui here; the UI is in panel_compare_report (Compare tab).
#pragma once
#include <set>
#include <string>

#include "analysis/incidents.h"
#include "data/metric_store.h"

std::string build_report(const MetricStore &st, const std::set<int> &pids, double window_s, const IncidentBook &book);

// Writes `text` to `path`; returns an error message, or "" on success.
std::string save_text_file(const std::string &path, const std::string &text);
