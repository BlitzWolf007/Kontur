// Report draft section (bottom of the Compare tab): generate, copy and save the
// markdown built by report.cpp.
#include "imgui.h"
#include "ui/panels.h"
#include "analysis/report.h"

void draw_report_section(MetricStore &st, UiState &ui) {
	ImGui::Spacing();
	if (!ImGui::CollapsingHeader("Report draft (markdown for REPORT.md)")) return;
	ImGui::TextWrapped("Builds a draft of the analysis section from the ticked targets and the current window: per-target table, "
			   "IPC comparison, why shm differs, cpu- vs io-intensive histograms, and the incidents of this session. "
			   "Every statement is printed next to the numbers it comes from; check it before you paste it.");
	if (ImGui::Button("Generate")) {
		ui.report_text = build_report(st, ui.compare, ui.window_s, ui.incidents);
		ui.report_msg = "generated " + std::to_string(ui.report_text.size()) + " bytes";
	}
	ImGui::SameLine();
	if (ImGui::Button("Copy to clipboard") && !ui.report_text.empty()) {
		ImGui::SetClipboardText(ui.report_text.c_str());
		ui.report_msg = "copied";
	}
	ImGui::SameLine();
	if (ImGui::Button("Save as report_draft.md") && !ui.report_text.empty()) {
		std::string err = save_text_file("report_draft.md", ui.report_text);
		ui.report_msg = err.empty() ? "saved report_draft.md" : err;
	}
	if (!ui.report_msg.empty()) { ImGui::SameLine(); ImGui::TextDisabled("%s", ui.report_msg.c_str()); }
	if (!ui.report_text.empty())
		ImGui::InputTextMultiline("##report", (char *)ui.report_text.c_str(), ui.report_text.size() + 1,
					  ImVec2(-1, 420), ImGuiInputTextFlags_ReadOnly);
}
