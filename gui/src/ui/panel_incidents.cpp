// Incidents tab: readable status of every target, and one card per incident
// with what happened, what moved first, ranked causes, where the time went.
//
//   draw_incidents()          the tab
//     status_section()        "everything healthy" sentence + one row per target
//     incident_card()         one incident, split into small sections below
//       card_header / card_story / card_rules / card_causes / card_blame / card_shape / card_diff
#include <algorithm>
#include <cmath>
#include <cstdio>

#include "imgui.h"
#include "ui/panels.h"
#include "ui/ui_common.h"

namespace {

const ImVec4 kGreen(0.40f, 0.85f, 0.50f, 1), kRed(1.0f, 0.45f, 0.40f, 1), kBlue(0.40f, 0.60f, 1.0f, 1),
    kGrey(0.45f, 0.47f, 0.52f, 1);

// -------------------------------------------------------------- status
void status_section(MetricStore &st, UiState &ui) {
	std::vector<TargetStatus> status = build_status(st, ui.incidents);
	ImGui::SeparatorText("Status now");
	if (status.empty()) { ImGui::TextDisabled("No target has reported yet."); return; }
	ImGui::TextDisabled("Same sentence as the line at the top of the window; one row per target below. Click a row to open its latest incident.");

	if (ImGui::BeginTable("status", 6, ImGuiTableFlags_RowBg | ImGuiTableFlags_Borders | ImGuiTableFlags_SizingStretchProp)) {
		ImGui::TableSetupColumn("state", ImGuiTableColumnFlags_WidthFixed, 70);
		ImGui::TableSetupColumn("target", ImGuiTableColumnFlags_WidthStretch, 2.0f);
		ImGui::TableSetupColumn("what is going on", ImGuiTableColumnFlags_WidthStretch, 5.0f);
		ImGui::TableSetupColumn("p99", ImGuiTableColumnFlags_WidthFixed, 70);
		ImGui::TableSetupColumn("calls/s", ImGuiTableColumnFlags_WidthFixed, 70);
		ImGui::TableSetupColumn("CPU / waiting", ImGuiTableColumnFlags_WidthFixed, 110);
		ImGui::TableHeadersRow();
		for (const TargetStatus &t : status) {
			ImGui::PushID(t.pid);
			ImGui::TableNextRow();
			ImGui::TableNextColumn();
			ImGui::TextColored(health_col(t.health), "%s", health_word(t.health));
			ImGui::TableNextColumn();
			if (ImGui::Selectable(t.name.c_str(), ui.sel_pid == t.pid, ImGuiSelectableFlags_SpanAllColumns)) {
				ui.sel_pid = t.pid;
				if (t.incident >= 0) ui.focus_incident = ui.incidents.list[t.incident].id;
			}
			if (ImGui::IsItemHovered()) ImGui::SetTooltip("Click to select this target and open its latest incident.");
			ImGui::TableNextColumn(); ImGui::TextWrapped("%s", t.headline.c_str());
			ImGui::TableNextColumn(); if (t.have_p99) ImGui::Text("%s", fmt_ns(t.p99_us * 1e3).c_str()); else ImGui::TextDisabled("-");
			ImGui::TableNextColumn(); ImGui::Text("%s", fmt_count(t.calls_s).c_str());
			ImGui::TableNextColumn();
			if (t.have_cpu) ImGui::Text("%.0f%%", t.cpu); else ImGui::TextDisabled("-");
			if (t.have_runnable) { ImGui::SameLine(); ImGui::TextDisabled("/ %.1f%%", t.runnable_pct); }
			ImGui::PopID();
		}
		ImGui::EndTable();
	}
}

// ------------------------------------------------------------ blame bar
void blame_bar(const char *label, const Blame &b) {
	ImGui::AlignTextToFramePadding();
	ImGui::Text("%-14s", label);
	ImGui::SameLine(130);
	if (!b.valid || b.budget_s <= 0) { ImGui::TextDisabled("not available (needs CPU / runnable / off-CPU metrics)"); return; }
	const float w = std::max(120.0f, ImGui::GetContentRegionAvail().x - 20), h = 22;
	ImVec2 p0 = ImGui::GetCursorScreenPos();
	ImGui::Dummy(ImVec2(w, h));
	struct Seg { const char *name; double v; ImVec4 c; };
	const Seg segs[] = {{"running", b.on_cpu_s, ImVec4(0.30f, 0.70f, 0.40f, 1)},
			    {"waiting for CPU", b.runnable_s, ImVec4(0.90f, 0.35f, 0.30f, 1)},
			    {"blocked", b.blocked_s, ImVec4(0.35f, 0.50f, 0.90f, 1)},
			    {"sleeping / other", b.other_s, ImVec4(0.30f, 0.32f, 0.38f, 1)}};
	ImDrawList *dl = ImGui::GetWindowDrawList();
	float x = p0.x;
	for (const Seg &s : segs) {
		float sw = (float)(s.v / b.budget_s) * w;
		if (sw <= 0) continue;
		dl->AddRectFilled(ImVec2(x, p0.y), ImVec2(x + sw, p0.y + h), ImGui::GetColorU32(s.c));
		if (sw > 38) {
			char t[16];
			snprintf(t, sizeof t, "%.0f%%", 100.0 * s.v / b.budget_s);
			dl->AddText(ImVec2(x + 4, p0.y + 3), IM_COL32(255, 255, 255, 235), t);
		}
		x += sw;
	}
	if (ImGui::IsMouseHoveringRect(p0, ImVec2(p0.x + w, p0.y + h))) {
		ImGui::BeginTooltip();
		for (const Seg &s : segs) ImGui::Text("%-18s %6.1f%%  (%.3f thread-s)", s.name, 100.0 * s.v / b.budget_s, s.v);
		ImGui::Separator();
		ImGui::Text("inside syscalls: %.1f%% of the budget (overlaps the groups above)", 100.0 * b.in_syscall_s / b.budget_s);
		ImGui::EndTooltip();
	}
}

void blame_legend() {
	const struct { const char *n; ImVec4 c; } l[] = {{"running", ImVec4(0.30f, 0.70f, 0.40f, 1)},
							 {"waiting for CPU", ImVec4(0.90f, 0.35f, 0.30f, 1)},
							 {"blocked (off-CPU)", ImVec4(0.35f, 0.50f, 0.90f, 1)},
							 {"sleeping / other", ImVec4(0.30f, 0.32f, 0.38f, 1)}};
	ImGui::Dummy(ImVec2(130, 0));
	for (const auto &e : l) { ImGui::SameLine(); ImGui::TextColored(e.c, "[]"); ImGui::SameLine(0, 4); ImGui::TextDisabled("%s", e.n); }
}

// -------------------------------------------------------- card sections
void card_header(Incident &inc, MetricStore &st, UiState &ui) {
	ImGui::TextColored(sev_color(inc.peak_sev), "%s", sev_word(inc.peak_sev));
	ImGui::SameLine();
	if (inc.open)
		ImGui::Text("started %s, still active for %.0f s", fmt_clock(inc.onset_wall).c_str(), inc.duration_s(st.tnow));
	else
		ImGui::Text("%s to %s, lasted %.0f s, resolved", fmt_clock(inc.onset_wall).c_str(), fmt_clock(inc.end_wall).c_str(), inc.duration_s(st.tnow));
	if (ImGui::SmallButton("Mark on plots")) { ui.sel_event_t = inc.onset_t; if (inc.pid) ui.sel_pid = inc.pid; }
	if (ImGui::IsItemHovered()) ImGui::SetTooltip("Draws a yellow line at the start of this incident on the time plots.");
	ImGui::SameLine();
	if (ImGui::SmallButton("Copy as text")) ImGui::SetClipboardText(incident_to_text(inc, st.tnow).c_str());
	if (inc.diag.valid && inc.diag.base.ok) {
		ImGui::SameLine();
		if (ImGui::SmallButton("Open normal-vs-worst in Diff tab")) {
			ui.diff.pid = inc.pid;
			ui.diff.a_t = 0.5 * (inc.diag.base.t0 + inc.diag.base.t1);
			ui.diff.a_span = std::max(1.0, inc.diag.base.t1 - inc.diag.base.t0);
			ui.diff.b_t = inc.diag.worst_t;
			ui.diff.b_span = 0;
			ui.diff.b_follow_now = false;
			ui.goto_tab = TAB_DIFF;
		}
	}
}

void card_story(const Incident &inc) {
	const Diagnosis &d = inc.diag;
	ImGui::SeparatorText("What happened");
	if (!d.valid) {
		const IncidentAlert *pa = inc.primary();
		ImGui::TextWrapped("%s", pa ? pa->text.c_str() : "");
		ImGui::TextDisabled("No per-target diagnosis (link-level alert, or the target has no data).");
		return;
	}
	ImGui::PushStyleColor(ImGuiCol_Text, ImVec4(0.95f, 0.95f, 0.85f, 1));
	ImGui::TextWrapped("%s", d.headline.c_str());
	ImGui::PopStyleColor();
	for (const std::string &line : d.summary) {
		ImGui::Bullet();
		ImGui::TextWrapped("%s", line.c_str());
	}
	if (!d.base.ok) ImGui::TextDisabled("Comparisons with normal need about 20 s of history before the incident; this one started earlier.");
}

void card_rules(const Incident &inc) {
	ImGui::SeparatorText("Rules that fired");
	if (!ImGui::BeginTable("rules", 5, ImGuiTableFlags_RowBg | ImGuiTableFlags_Borders | ImGuiTableFlags_SizingStretchProp)) return;
	ImGui::TableSetupColumn("level", ImGuiTableColumnFlags_WidthFixed, 70);
	ImGui::TableSetupColumn("rule");
	ImGui::TableSetupColumn("fired");
	ImGui::TableSetupColumn("peak value");
	ImGui::TableSetupColumn("state");
	ImGui::TableHeadersRow();
	for (const IncidentAlert &a : inc.alerts) {
		ImGui::TableNextRow();
		ImGui::TableNextColumn(); ImGui::TextColored(sev_color(a.sev), "%s", a.sev == RSev::Crit ? "CRIT" : "WARN");
		ImGui::TableNextColumn(); ImGui::Text("%s", a.rule_name.c_str());
		ImGui::TableNextColumn(); ImGui::Text("+%.0f s", a.fired_t - inc.onset_t);
		ImGui::TableNextColumn(); ImGui::Text("%s", fmt_metric(a.peak, metric_info(a.metric).unit).c_str());
		ImGui::TableNextColumn();
		if (a.cleared_t < 0) ImGui::TextColored(kRed, "active");
		else ImGui::TextDisabled("cleared after %.0f s", a.cleared_t - a.fired_t);
	}
	ImGui::EndTable();
}

void card_causes(const Incident &inc) {
	const Diagnosis &d = inc.diag;
	if (!d.valid) return;
	ImGui::SeparatorText("Most likely causes (ranked, with the evidence)");
	ImGui::TextDisabled("Rule-based reading of kernel metrics. A cause is 'likely' only when several numbers agree; "
			    "it is never proof.");
	bool any_measured = false;
	for (const Hypothesis &h : d.hypotheses) {
		if (!h.measured) continue;
		any_measured = true;
		ImGui::PushID(h.name.c_str());
		const bool strong = h.score >= 0.55, mid = h.score >= 0.25;
		ImGui::PushStyleColor(ImGuiCol_PlotHistogram, strong ? kRed : mid ? health_col(Health::Warn) : kGrey);
		ImGui::ProgressBar((float)h.score, ImVec2(110, 0), "");
		ImGui::PopStyleColor();
		ImGui::SameLine();
		ImGuiTreeNodeFlags fl = mid ? ImGuiTreeNodeFlags_DefaultOpen : 0;
		char title[160];
		snprintf(title, sizeof title, "%s - %s", h.name.c_str(), h.verdict.c_str());
		if (!mid) ImGui::PushStyleColor(ImGuiCol_Text, ImGui::GetStyleColorVec4(ImGuiCol_TextDisabled));
		bool open = ImGui::TreeNodeEx(title, fl);
		if (!mid) ImGui::PopStyleColor();
		if (open) {
			ImGui::TextDisabled("%s", h.idea.c_str());
			for (const std::string &f : h.for_) { ImGui::TextColored(kGreen, "  + for:"); ImGui::SameLine(); ImGui::TextWrapped("%s", f.c_str()); }
			for (const std::string &f : h.against) { ImGui::TextColored(kRed, "  - against:"); ImGui::SameLine(); ImGui::TextWrapped("%s", f.c_str()); }
			ImGui::TreePop();
		}
		ImGui::PopID();
	}
	if (!any_measured) ImGui::TextDisabled("The observer reports too few metrics to rank causes.");
	bool unmeasured = false;
	for (const Hypothesis &h : d.hypotheses) if (!h.measured) unmeasured = true;
	if (unmeasured && ImGui::TreeNode("Cannot judge (the observer does not report what is needed)")) {
		for (const Hypothesis &h : d.hypotheses)
			if (!h.measured) ImGui::BulletText("%s: %s", h.name.c_str(), h.against.empty() ? "" : h.against[0].c_str());
		ImGui::TreePop();
	}
}

void card_blame(const Incident &inc) {
	const Diagnosis &d = inc.diag;
	if (!d.valid || (!d.blame_worst.valid && !d.blame_normal.valid)) return;
	ImGui::SeparatorText("Where did the time go?");
	ImGui::TextDisabled("Each thread has 1 s of time per second. This splits it into running, waiting for a CPU and blocked.");
	blame_bar("normal", d.blame_normal);
	blame_bar("worst second", d.blame_worst);
	blame_legend();
	if (d.blame_worst.valid && d.blame_worst.budget_s > 0)
		ImGui::TextDisabled("Inside syscalls (overlaps the groups): normal %.0f%%, worst %.0f%%.",
				    d.blame_normal.valid && d.blame_normal.budget_s > 0 ? 100.0 * d.blame_normal.in_syscall_s / d.blame_normal.budget_s : 0.0,
				    100.0 * d.blame_worst.in_syscall_s / d.blame_worst.budget_s);
}

void card_shape(const Incident &inc) {
	const Diagnosis &d = inc.diag;
	if (!d.valid) return;
	ImGui::SeparatorText("Shape of the latency distribution");
	auto line = [](const char *when, const HistShape &s) {
		ImGui::TextColored(kBlue, "%-13s", when);
		ImGui::SameLine(130);
		ImGui::TextColored(ImVec4(0.9f, 0.9f, 0.9f, 1), "%s", s.label.c_str());
		ImGui::SameLine();
		ImGui::TextDisabled("- %s", s.meaning.c_str());
	};
	line("normal", d.shape_normal);
	line("worst second", d.shape_worst);
	ImGui::TextWrapped("%s", d.shift_text.c_str());
}

void card_diff(const Incident &inc) {
	const Diagnosis &d = inc.diag;
	if (!d.valid || d.diff.empty()) return;
	ImGui::SeparatorText("What changed (normal vs worst second)");
	std::vector<const DiffRow *> rows;
	for (const DiffRow &r : d.diff)
		if (r.valid && (std::isnan(r.pct) || std::fabs(r.pct) >= 25)) rows.push_back(&r);
	std::sort(rows.begin(), rows.end(), [](const DiffRow *a, const DiffRow *b) {
		double x = std::isnan(a->pct) ? 1e9 : std::fabs(a->pct), y = std::isnan(b->pct) ? 1e9 : std::fabs(b->pct);
		return x > y;
	});
	if (rows.empty()) { ImGui::TextDisabled("No metric changed by more than 25%%."); return; }
	if (!ImGui::BeginTable("diff", 4, ImGuiTableFlags_RowBg | ImGuiTableFlags_Borders | ImGuiTableFlags_SizingStretchProp)) return;
	ImGui::TableSetupColumn("metric", ImGuiTableColumnFlags_WidthStretch, 3);
	ImGui::TableSetupColumn("normal");
	ImGui::TableSetupColumn("worst second");
	ImGui::TableSetupColumn("change");
	ImGui::TableHeadersRow();
	size_t shown = 0;
	for (const DiffRow *r : rows) {
		if (shown++ >= 12) break;
		ImGui::TableNextRow();
		ImGui::TableNextColumn(); ImGui::Text("%s", r->name.c_str());
		ImGui::TableNextColumn(); ImGui::Text("%s", fmt_metric(r->a, r->unit.c_str()).c_str());
		ImGui::TableNextColumn(); ImGui::Text("%s", fmt_metric(r->b, r->unit.c_str()).c_str());
		ImGui::TableNextColumn();
		if (std::isnan(r->pct)) ImGui::TextColored(kRed, "new");
		else ImGui::TextColored(std::fabs(r->pct) >= 200 ? kRed : health_col(Health::Warn), "%+.0f%%", r->pct);
	}
	ImGui::EndTable();
	if (rows.size() > 12) ImGui::TextDisabled("%zu more metrics changed; see the Diff tab.", rows.size() - 12);
}

void incident_card(Incident &inc, MetricStore &st, UiState &ui) {
	card_header(inc, st, ui);
	card_story(inc);
	card_rules(inc);
	card_causes(inc);
	card_blame(inc);
	card_shape(inc);
	card_diff(inc);
}

}  // namespace

void draw_incidents(MetricStore &st, UiState &ui) {
	status_section(st, ui);

	ImGui::SeparatorText("Incidents");
	ImGui::TextWrapped("An incident groups the alerts of one target that belong together: it starts when the first rule fires and ends "
			   "when all of them have cleared. Rules themselves are edited in the Rules tab.");
	static bool only_sel = false, show_resolved = true;
	ImGui::Checkbox("only selected target", &only_sel);
	ImGui::SameLine();
	ImGui::Checkbox("show resolved", &show_resolved);
	ImGui::SameLine();
	if (ImGui::SmallButton("Open Rules tab")) ui.goto_tab = TAB_RULES;
	ImGui::SameLine();
	if (ImGui::SmallButton("Clear history")) ui.incidents.reset();

	size_t shown = 0;
	for (size_t i = ui.incidents.list.size(); i-- > 0;) {
		Incident &inc = ui.incidents.list[i];
		if (only_sel && inc.pid != ui.sel_pid) continue;
		if (!show_resolved && !inc.open) continue;
		shown++;
		ImGui::PushID(inc.id);
		char label[200];
		snprintf(label, sizeof label, "#%d  %s  %s  %s  %s###inc", inc.id, inc.open ? "ACTIVE" : "resolved", sev_word(inc.peak_sev),
			 inc.target.c_str(), fmt_clock(inc.onset_wall).c_str());
		if (inc.open || inc.id == ui.focus_incident) ImGui::SetNextItemOpen(true, inc.id == ui.focus_incident ? ImGuiCond_Always : ImGuiCond_Once);
		ImGui::PushStyleColor(ImGuiCol_Text, inc.open ? sev_color(inc.peak_sev) : ImGui::GetStyleColorVec4(ImGuiCol_Text));
		bool open = ImGui::CollapsingHeader(label);
		ImGui::PopStyleColor();
		if (open) {
			ImGui::Indent();
			incident_card(inc, st, ui);
			ImGui::Unindent();
		}
		ImGui::PopID();
	}
	if (ui.focus_incident >= 0) ui.focus_incident = -1;
	if (!shown) ImGui::TextColored(health_col(Health::Ok), "No incidents so far.");
}
