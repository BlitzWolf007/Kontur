// Diff tab: put any two moments of one target side by side.
//
//   moment A (default: a minute ago)   versus   moment B (default: now)
//   every comparable metric, its value in A, in B, and the change.
//
// Typical uses: "what is different now than before the deploy?", "what changed
// during that spike?" (the Incidents tab can pre-fill A = normal, B = worst second).
#include <algorithm>
#include <cmath>
#include <cstdio>

#include "imgui.h"
#include "ui/panels.h"
#include "ui/ui_common.h"

namespace {

// Slider that edits an absolute time through "seconds ago".
bool ago_slider(const char *label, double *t, double tnow, double oldest) {
	float ago = (float)std::max(0.0, tnow - *t);
	ImGui::SetNextItemWidth(260);
	if (ImGui::SliderFloat(label, &ago, 0.0f, (float)std::max(1.0, tnow - oldest), "%.0f s ago")) {
		*t = tnow - ago;
		return true;
	}
	return false;
}

std::string range_text(const ProcessData &p, double c, double span) {
	double t0 = c - span / 2, t1 = c + span / 2;
	size_t n = 0;
	for (const Sample &s : p.s) if (s.end_s >= t0 - 1e-6 && s.end_s <= t1 + 1e-6) n++;
	char b[96];
	if (n == 0) snprintf(b, sizeof b, "nearest sample (range holds none)");
	else snprintf(b, sizeof b, "mean of %zu sample%s", n, n == 1 ? "" : "s");
	return b;
}

}  // namespace

void draw_diff(MetricStore &st, UiState &ui) {
	DiffState &d = ui.diff;
	ImGui::TextWrapped("Compare two moments of one target. Pick A (the reference) and B (the moment you are curious about); "
			   "every metric is averaged over the chosen width and shown side by side.");

	// --- target
	int pid = d.pid ? d.pid : ui.sel_pid;
	auto cur = st.pids.find(pid);
	ImGui::SetNextItemWidth(380);
	if (ImGui::BeginCombo("Target##diff", cur != st.pids.end() ? cur->second.legend().c_str() : "(none)")) {
		for (auto &kv : st.pids)
			if (ImGui::Selectable(kv.second.legend().c_str(), kv.first == pid)) { d.pid = kv.first; pid = kv.first; }
		ImGui::EndCombo();
	}
	cur = st.pids.find(pid);
	if (cur == st.pids.end() || cur->second.s.empty()) { ImGui::TextDisabled("No data for this target yet."); return; }
	const ProcessData &p = cur->second;
	const double tnow = p.s.back().end_s, oldest = p.s.front().end_s;

	if (d.a_t < 0) { d.a_t = tnow - 60; d.a_span = 10; }
	if (d.b_follow_now) d.b_t = tnow - d.b_span / 2;
	if (d.b_t < 0) d.b_t = tnow;

	// --- presets
	if (ImGui::SmallButton("A = 1 min ago, B = now")) { d.a_t = tnow - 60; d.a_span = 10; d.b_follow_now = true; d.b_span = 5; }
	ImGui::SameLine();
	if (ImGui::SmallButton("B = selected event (yellow line)") && ui.sel_event_t >= 0) { d.b_t = ui.sel_event_t; d.b_follow_now = false; d.b_span = 3; }
	ImGui::SameLine();
	if (ImGui::SmallButton("Use the newest incident (normal vs worst)")) {
		for (size_t i = ui.incidents.list.size(); i-- > 0;) {
			const Incident &inc = ui.incidents.list[i];
			if (inc.pid != pid || !inc.diag.valid || !inc.diag.base.ok) continue;
			d.a_t = 0.5 * (inc.diag.base.t0 + inc.diag.base.t1);
			d.a_span = std::max(1.0, inc.diag.base.t1 - inc.diag.base.t0);
			d.b_t = inc.diag.worst_t; d.b_span = 0; d.b_follow_now = false;
			break;
		}
	}

	// --- moment A / B
	ImGui::SeparatorText("Moment A (reference)");
	ago_slider("centre##a", &d.a_t, tnow, oldest);
	ImGui::SameLine(); ImGui::SetNextItemWidth(150);
	float aw = (float)d.a_span;
	if (ImGui::SliderFloat("width##a", &aw, 0.0f, 120.0f, "%.0f s")) d.a_span = aw;
	ImGui::SameLine(); ImGui::TextDisabled("%s", range_text(p, d.a_t, d.a_span).c_str());

	ImGui::SeparatorText("Moment B (compare against A)");
	ImGui::Checkbox("always the newest data##bnow", &d.b_follow_now);
	if (!d.b_follow_now) { ImGui::SameLine(); ago_slider("centre##b", &d.b_t, tnow, oldest); }
	ImGui::SameLine(); ImGui::SetNextItemWidth(150);
	float bw = (float)d.b_span;
	if (ImGui::SliderFloat("width##b", &bw, 0.0f, 120.0f, "%.0f s")) d.b_span = bw;
	ImGui::SameLine(); ImGui::TextDisabled("%s", range_text(p, d.b_t, d.b_span).c_str());

	// --- table
	ImGui::SeparatorText("Differences");
	ImGui::Checkbox("sort by size of change", &d.sort_by_change);
	ImGui::SameLine();
	ImGui::Checkbox("hide metrics that changed less than 10%", &d.hide_unchanged);

	std::vector<DiffRow> rows = diff_moments(p, d.a_t - d.a_span / 2, d.a_t + d.a_span / 2, d.b_t - d.b_span / 2, d.b_t + d.b_span / 2);
	rows.erase(std::remove_if(rows.begin(), rows.end(), [&](const DiffRow &r) {
			   if (!r.valid) return true;
			   return d.hide_unchanged && !std::isnan(r.pct) && std::fabs(r.pct) < 10;
		   }), rows.end());
	if (d.sort_by_change)
		std::stable_sort(rows.begin(), rows.end(), [](const DiffRow &a, const DiffRow &b) {
			double x = std::isnan(a.pct) ? 1e9 : std::fabs(a.pct), y = std::isnan(b.pct) ? 1e9 : std::fabs(b.pct);
			return x > y;
		});
	if (rows.empty()) { ImGui::TextDisabled("Nothing differs by 10%% or more (or the observer reports no comparable metrics)."); return; }

	if (ImGui::BeginTable("diffmain", 4, ImGuiTableFlags_RowBg | ImGuiTableFlags_Borders | ImGuiTableFlags_ScrollY | ImGuiTableFlags_SizingStretchProp)) {
		ImGui::TableSetupColumn("metric", ImGuiTableColumnFlags_WidthStretch, 3);
		ImGui::TableSetupColumn("A");
		ImGui::TableSetupColumn("B");
		ImGui::TableSetupColumn("change");
		ImGui::TableSetupScrollFreeze(0, 1);
		ImGui::TableHeadersRow();
		for (const DiffRow &r : rows) {
			ImGui::TableNextRow();
			ImGui::TableNextColumn();
			ImGui::Text("%s", r.name.c_str());
			if (ImGui::IsItemHovered()) ImGui::SetTooltip("%s", metric_info(r.metric).help);
			ImGui::TableNextColumn(); ImGui::Text("%s", fmt_metric(r.a, r.unit.c_str()).c_str());
			ImGui::TableNextColumn(); ImGui::Text("%s", fmt_metric(r.b, r.unit.c_str()).c_str());
			ImGui::TableNextColumn();
			if (std::isnan(r.pct)) ImGui::TextColored(health_col(Health::Crit), "new");
			else ImGui::TextColored(std::fabs(r.pct) >= 200 ? health_col(Health::Crit) : std::fabs(r.pct) >= 50 ? health_col(Health::Warn) : ImVec4(0.8f, 0.8f, 0.8f, 1), "%+.0f%%", r.pct);
		}
		ImGui::EndTable();
	}
}
