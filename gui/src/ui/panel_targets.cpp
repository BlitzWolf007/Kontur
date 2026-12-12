// Targets tab: what the eBPF collector observes and how healthy each probe group is.
// Choose processes to measure (picker / name watch), see which kernel programs
// are attached, restart the collector.
#include <algorithm>
#include <cstring>
#include <string>
#include <vector>

#include "collector/collector.h"
#include "imgui.h"
#include "ui/panels.h"

namespace {

const ImVec4 kGood(.4f, 1, .5f, 1), kBad(1, .4f, .3f, 1), kWarn(1, .75f, .25f, 1);

const char *role_name(uint32_t r) { return r == OBS_ROLE_PRODUCER ? "producer" : r == OBS_ROLE_CONSUMER ? "consumer" : "-"; }

bool icontains(const std::string &hay, const char *needle) {
	if (!*needle) return true;
	std::string h = hay, n = needle;
	std::transform(h.begin(), h.end(), h.begin(), ::tolower);
	std::transform(n.begin(), n.end(), n.begin(), ::tolower);
	return h.find(n) != std::string::npos;
}

}  // namespace

void draw_targets(MetricStore &st, UiState &ui) {
	Collector *c = ui.collector;
	if (!c) return;
	const LinkStatus &ls = ui.link;

	// ---- data source -------------------------------------------------------
	ImGui::SeparatorText("Data source");
	switch (ls.mode) {
	case LinkStatus::Mode::Ebpf:
		ImGui::TextColored(kGood, "eBPF: kernel probes attached, measuring live.");
		break;
	case LinkStatus::Mode::Demo:
		ImGui::TextColored(kWarn, "DEMO: synthetic data, nothing real is measured (started with --demo).");
		break;
	case LinkStatus::Mode::Starting:
		ImGui::TextColored(kWarn, "Loading the eBPF programs into the kernel...");
		break;
	case LinkStatus::Mode::Failed:
		ImGui::TextColored(kBad, "The eBPF collector is not running.");
		break;
	}
	if (!ls.message.empty()) ImGui::TextWrapped("%s", ls.message.c_str());
	if (ls.needs_privileges)
		ImGui::TextWrapped("Loading BPF programs needs CAP_BPF, CAP_PERFMON and CAP_SYS_RESOURCE. Start the dashboard with "
				   "./run_ebpf.sh (grants them to a copy of the binary), or run it with sudo. "
				   "Use --demo to explore the UI without privileges.");
	if (ImGui::Button("Restart collector")) {
		c->restart();
		st.reset();
		ui.incidents.reset();  // the rule engine resets itself when the restart counter changes
	}
	ImGui::SameLine();
	ImGui::TextDisabled("Reloads the probes and clears the history shown.");

	if (!ls.probes.empty()) {
		ImGui::Spacing();
		if (ImGui::BeginTable("probes", 3, ImGuiTableFlags_RowBg | ImGuiTableFlags_Borders | ImGuiTableFlags_SizingStretchProp)) {
			ImGui::TableSetupColumn("probe group");
			ImGui::TableSetupColumn("state");
			ImGui::TableSetupColumn("provides");
			ImGui::TableHeadersRow();
			for (const ProbeStatus &p : ls.probes) {
				ImGui::TableNextRow();
				ImGui::TableNextColumn(); ImGui::TextUnformatted(p.name.c_str());
				ImGui::TableNextColumn();
				if (p.ok) ImGui::TextColored(kGood, "attached");
				else {
					ImGui::TextColored(kBad, "unavailable");
					if (ImGui::IsItemHovered() && !p.detail.empty()) ImGui::SetTooltip("%s", p.detail.c_str());
				}
				ImGui::TableNextColumn(); ImGui::TextUnformatted(p.what.c_str());
			}
			ImGui::EndTable();
		}
		for (const ProbeStatus &p : ls.probes)
			if (!p.ok && !p.detail.empty()) {
				ImGui::TextColored(kBad, "%s:", p.name.c_str());
				ImGui::SameLine();
				ImGui::TextWrapped("%s", p.detail.c_str());
			}
		ImGui::TextDisabled("A group that cannot load only greys out its own panels; the others keep working.");
	}

	// ---- observed processes ----------------------------------------------------
	ImGui::SeparatorText("Observed processes");
	std::vector<TargetInfo> ts = c->targets();
	if (ts.empty()) ImGui::TextDisabled("No process selected yet: pick one below, or watch a name.");
	if (!ts.empty() &&
	    ImGui::BeginTable("targets", 7, ImGuiTableFlags_RowBg | ImGuiTableFlags_Borders | ImGuiTableFlags_SizingStretchProp)) {
		for (const char *h : {"pid", "name", "label", "role", "state", "samples", ""}) ImGui::TableSetupColumn(h);
		ImGui::TableHeadersRow();
		for (const TargetInfo &t : ts) {
			ImGui::TableNextRow();
			ImGui::TableNextColumn(); ImGui::Text("%d", t.spec.pid);
			ImGui::TableNextColumn(); ImGui::TextUnformatted(t.comm.c_str());
			ImGui::TableNextColumn(); ImGui::TextUnformatted(t.spec.label.c_str());
			ImGui::TableNextColumn(); ImGui::TextUnformatted(role_name(t.spec.role));
			ImGui::TableNextColumn();
			if (!t.alive) ImGui::TextColored(kBad, "exited");
			else if (!t.probes_armed) ImGui::TextColored(kWarn, "arming");
			else ImGui::TextColored(kGood, "measuring%s", t.from_watch ? " (watch)" : "");
			ImGui::TableNextColumn(); ImGui::Text("%llu", (unsigned long long)t.samples);
			ImGui::TableNextColumn();
			if (!c->demo()) {
				std::string id = "remove##t" + std::to_string(t.spec.pid);
				if (ImGui::SmallButton(id.c_str())) {
					c->remove_target(t.spec.pid);
					st.pids.erase(t.spec.pid);
				}
			}
		}
		ImGui::EndTable();
	}

	if (c->demo()) {
		ImGui::TextDisabled("The demo source has a fixed set of fake processes.");
		return;
	}

	// ---- watch by name -------------------------------------------------------------
	ImGui::SeparatorText("Watch by process name");
	ImGui::TextWrapped("Every process whose name starts with the text is measured automatically, now and whenever a new one "
			   "starts (rescanned every 2 s). Example: \"md-\" for md-shm-consumer, md-net-producer, ...");
	static char watch[64] = "";
	ImGui::SetNextItemWidth(220);
	ImGui::InputText("##watch", watch, sizeof watch);
	ImGui::SameLine();
	if (ImGui::Button("Watch") && watch[0]) {
		c->add_watch(watch);
		watch[0] = 0;
	}
	for (const std::string &w : c->watches()) {
		ImGui::BulletText("%s", w.c_str());
		ImGui::SameLine();
		if (ImGui::SmallButton(("stop##w" + w).c_str())) c->remove_watch(w);
	}

	// ---- process picker --------------------------------------------------------------
	ImGui::SeparatorText("Add a process");
	static std::vector<ProcEntry> procs;
	static double last_scan = -10;
	static char filter[64] = "", label[32] = "";
	static int role = 0, picked = 0;
	if (ImGui::GetTime() - last_scan > 2.0) {
		procs = list_processes();
		last_scan = ImGui::GetTime();
	}
	ImGui::SetNextItemWidth(200);
	ImGui::InputTextWithHint("##flt", "filter by name / command", filter, sizeof filter);
	ImGui::SameLine();
	ImGui::SetNextItemWidth(160);
	ImGui::InputTextWithHint("##lbl", "label (optional)", label, sizeof label);
	ImGui::SameLine();
	ImGui::SetNextItemWidth(120);
	static const char *roles[] = {"role: auto", "producer", "consumer"};
	ImGui::Combo("##role", &role, roles, 3);
	ImGui::SameLine();
	if (ImGui::Button("Add selected") && picked > 0) {
		TargetSpec sp;
		sp.pid = picked;
		sp.label = label;
		sp.role = role == 1 ? OBS_ROLE_PRODUCER : role == 2 ? OBS_ROLE_CONSUMER : OBS_ROLE_UNKNOWN;
		c->add_target(sp);
		label[0] = 0;
		picked = 0;
	}

	if (ImGui::BeginTable("procs", 5,
			      ImGuiTableFlags_RowBg | ImGuiTableFlags_Borders | ImGuiTableFlags_ScrollY | ImGuiTableFlags_SizingStretchProp,
			      ImVec2(0, 260))) {
		for (const char *h : {"pid", "name", "user", "threads", "command"}) ImGui::TableSetupColumn(h);
		ImGui::TableSetupScrollFreeze(0, 1);
		ImGui::TableHeadersRow();
		for (const ProcEntry &p : procs) {
			if (!icontains(p.comm, filter) && !icontains(p.cmdline, filter)) continue;
			ImGui::TableNextRow();
			ImGui::TableNextColumn();
			char id[32];
			snprintf(id, sizeof id, "%d##p", p.pid);
			if (ImGui::Selectable(id, picked == p.pid, ImGuiSelectableFlags_SpanAllColumns)) picked = p.pid;
			ImGui::TableNextColumn(); ImGui::TextUnformatted(p.comm.c_str());
			ImGui::TableNextColumn(); ImGui::TextUnformatted(p.user.c_str());
			ImGui::TableNextColumn(); ImGui::Text("%d", p.threads);
			ImGui::TableNextColumn(); ImGui::TextUnformatted(p.cmdline.c_str());
		}
		ImGui::EndTable();
	}
}
