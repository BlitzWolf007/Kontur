// obs_gui - eBPF observer + Dear ImGui / ImPlot dashboard, one process.
// The Collector (src/collector/) loads the kernel probes and samples them; this
// file only draws what it delivers. See --help for options.
#include <GLFW/glfw3.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <set>
#include <vector>

#include "imgui.h"
#include "implot.h"
#include "backends/imgui_impl_glfw.h"
#include "backends/imgui_impl_opengl3.h"
#include "data/metric_store.h"
#include "ui/panels.h"
#include "analysis/report.h"
#include "collector/collector.h"
#include "ui/ui_common.h"

static void apply_style(float scale) {
	ImGui::StyleColorsDark();
	ImGuiStyle &s = ImGui::GetStyle();
	s.WindowRounding = 4; s.FrameRounding = 3; s.ChildRounding = 4; s.TabRounding = 3;
	s.ItemSpacing = ImVec2(8, 6);
	s.Colors[ImGuiCol_WindowBg] = ImVec4(0.07f, 0.075f, 0.09f, 1);
	s.Colors[ImGuiCol_ChildBg] = ImVec4(0.09f, 0.10f, 0.12f, 1);
	s.ScaleAllSizes(scale);
	ImPlot::StyleColorsDark();
	ImPlotStyle &p = ImPlot::GetStyle();
	p.PlotBorderSize = 0;
	p.LineWeight = 1.8f;
	p.Colors[ImPlotCol_PlotBg] = ImVec4(0.05f, 0.055f, 0.07f, 1);
}

// OBS_GUI_SMOKE=1 walks through every tab for a few frames, then exits (crash test).
static int g_frame = 0;
static int g_goto_tab = -1;
static ImGuiTabItemFlags tab_flag(int i) {
	if (g_goto_tab == i) return ImGuiTabItemFlags_SetSelected;
	// OBS_GUI_TAB=7 opens that tab at start (handy for screenshots)
	if (const char *t = getenv("OBS_GUI_TAB")) if (g_frame < 3 && atoi(t) == i) return ImGuiTabItemFlags_SetSelected;
	return (getenv("OBS_GUI_SMOKE") && g_frame / 20 == i) ? ImGuiTabItemFlags_SetSelected : 0;
}

// OBS_GUI_SHOT=/tmp/x.ppm OBS_GUI_SHOT_FRAME=60 writes one frame as PPM and keeps running (debug aid).
static void save_screenshot_if_requested(int w, int h) {
	const char *path = getenv("OBS_GUI_SHOT");
	if (!path || g_frame != (getenv("OBS_GUI_SHOT_FRAME") ? atoi(getenv("OBS_GUI_SHOT_FRAME")) : 60)) return;
	std::vector<unsigned char> px((size_t)w * h * 3);
	glPixelStorei(GL_PACK_ALIGNMENT, 1);
	glReadPixels(0, 0, w, h, GL_RGB, GL_UNSIGNED_BYTE, px.data());
	if (FILE *f = fopen(path, "wb")) {
		fprintf(f, "P6\n%d %d\n255\n", w, h);
		for (int y = h - 1; y >= 0; y--) fwrite(&px[(size_t)y * w * 3], 1, (size_t)w * 3, f);
		fclose(f);
	}
}

static void usage(const char *argv0) {
	printf("usage: %s [options]\n"
	       "  --pid N[:label[:role]]  observe process N (repeatable); role = producer|consumer\n"
	       "  --comm NAME             observe every process whose name starts with NAME (rescanned every 2 s)\n"
	       "  --interval-ms N         sampling interval of the collector (default 1000)\n"
	       "  --slow-us N             also emit an event for syscalls / page faults slower than N us (default 1000)\n"
	       "  --demo                  synthetic data instead of eBPF (no privileges needed)\n"
	       "    --prefill S --phase S --required-only    demo tuning\n"
	       "Loading eBPF needs CAP_BPF+CAP_PERFMON+CAP_SYS_RESOURCE (see run_ebpf.sh).\n", argv0);
}

int main(int argc, char **argv) {
	CollectorOptions copt;
	std::vector<TargetSpec> cli_targets;
	std::vector<std::string> cli_watches;
	for (int i = 1; i < argc; i++) {
		std::string a = argv[i];
		auto next = [&]() -> const char * { return i + 1 < argc ? argv[++i] : (usage(argv[0]), exit(1), nullptr); };
		if (a == "--demo") copt.demo = true;
		else if (a == "--interval-ms") copt.interval_ms = atoi(next());
		else if (a == "--slow-us") copt.slow_ns = (uint64_t)atoll(next()) * 1000ULL;
		else if (a == "--prefill") copt.demo_prefill_s = atoi(next());
		else if (a == "--phase") copt.demo_phase_s = atoi(next());
		else if (a == "--required-only") copt.demo_required_only = true;
		else if (a == "--comm") cli_watches.push_back(next());
		else if (a == "--pid") {
			std::string v = next();  // N[:label[:role]]
			TargetSpec sp;
			size_t c1 = v.find(':');
			sp.pid = atoi(v.substr(0, c1).c_str());
			if (c1 != std::string::npos) {
				size_t c2 = v.find(':', c1 + 1);
				sp.label = v.substr(c1 + 1, c2 == std::string::npos ? std::string::npos : c2 - c1 - 1);
				if (c2 != std::string::npos) {
					std::string r = v.substr(c2 + 1);
					sp.role = r == "producer" ? OBS_ROLE_PRODUCER : r == "consumer" ? OBS_ROLE_CONSUMER : OBS_ROLE_UNKNOWN;
				}
			}
			if (sp.pid <= 0) { usage(argv[0]); return 1; }
			cli_targets.push_back(sp);
		} else { usage(argv[0]); return a == "--help" || a == "-h" ? 0 : 1; }
	}

	// GLFW 3.3 on WSLg: the Wayland backend closes the window right after it opens,
	// X11 (XWayland) is stable. Set OBS_GUI_WAYLAND=1 to keep Wayland.
	if (!getenv("OBS_GUI_WAYLAND") && getenv("DISPLAY")) unsetenv("WAYLAND_DISPLAY");
	if (!glfwInit()) { fprintf(stderr, "glfwInit failed (is a display available? try DISPLAY=:0)\n"); return 1; }
	glfwWindowHint(GLFW_CONTEXT_VERSION_MAJOR, 3);
	glfwWindowHint(GLFW_CONTEXT_VERSION_MINOR, 3);
	glfwWindowHint(GLFW_OPENGL_PROFILE, GLFW_OPENGL_CORE_PROFILE);
	GLFWwindow *win = glfwCreateWindow(1500, 950, "eBPF Observer Dashboard", nullptr, nullptr);
	if (!win) { fprintf(stderr, "cannot create an OpenGL 3.3 window\n"); glfwTerminate(); return 1; }
	glfwMakeContextCurrent(win);
	glfwSwapInterval(1);

	IMGUI_CHECKVERSION();
	ImGui::CreateContext();
	ImPlot::CreateContext();
	ImGuiIO &io = ImGui::GetIO();
	io.IniFilename = nullptr;
	float sx = 1, sy = 1;
	glfwGetWindowContentScale(win, &sx, &sy);
	if (sx < 1) sx = 1;
	io.FontGlobalScale = sx;
	apply_style(sx);
	ImGui_ImplGlfw_InitForOpenGL(win, true);
	ImGui_ImplOpenGL3_Init("#version 330");

	MetricStore store;
	Collector collector;
	for (const TargetSpec &t : cli_targets) collector.add_target(t);
	for (const std::string &w : cli_watches) collector.add_watch(w);
	collector.start(copt);
	UiState ui;
	ui.collector = &collector;
	if (!copt.demo && cli_targets.empty() && cli_watches.empty()) ui.goto_tab = TAB_TARGETS;
	double last_poll_s = 0;

	while (!glfwWindowShouldClose(win)) {
		// Sleep until input or the next update tick (btop-style rate), whichever first.
		double wait_s = ui.update_ms / 1000.0;
		if (wait_s > 0.25) wait_s = 0.25;  // still wake often enough for smooth UI interaction
		if (wait_s < 0.016) wait_s = 0.016;
		glfwWaitEventsTimeout(wait_s);
		g_frame++;
		if (getenv("OBS_GUI_SMOKE") && g_frame > TAB_COUNT * 20 + 5) break;

		const double now_s = glfwGetTime();
		const bool due = (now_s - last_poll_s) * 1000.0 >= (double)ui.update_ms;
		if (!ui.frozen && (due || last_poll_s == 0)) {
			collector.poll(store);
			last_poll_s = now_s;
		}
		ui.link = collector.status();
		if (!ui.frozen) {
			ui.rules.evaluate(store, ui.link);
			ui.incidents.update(store, ui.rules);
		}
		if (store.pids.find(ui.sel_pid) == store.pids.end() && !store.pids.empty())
			ui.sel_pid = store.pids.begin()->first;

		ImGui_ImplOpenGL3_NewFrame();
		ImGui_ImplGlfw_NewFrame();
		ImGui::NewFrame();

		ImGuiViewport *vp = ImGui::GetMainViewport();
		ImGui::SetNextWindowPos(vp->WorkPos);
		ImGui::SetNextWindowSize(vp->WorkSize);
		ImGui::Begin("root", nullptr, ImGuiWindowFlags_NoDecoration | ImGuiWindowFlags_NoMove | ImGuiWindowFlags_NoSavedSettings);

		// ---- status / controls ----
		const LinkStatus &rs = ui.link;
		if (rs.mode == LinkStatus::Mode::Failed) {
			ImGui::TextColored(ImVec4(1, .4f, .3f, 1), rs.needs_privileges ? "NO PERMISSION - eBPF could not be loaded (see Targets tab)"
												       : "COLLECTOR FAILED (see Targets tab)");
		} else if (rs.mode == LinkStatus::Mode::Starting) {
			ImGui::TextColored(ImVec4(1, .6f, .2f, 1), "LOADING eBPF programs...");
		} else if (rs.heartbeat_age_s > 3.0) {
			ImGui::TextColored(ImVec4(1, .4f, .3f, 1), "STALE - collector silent for %.0fs", rs.heartbeat_age_s);
		} else if (rs.mode == LinkStatus::Mode::Demo) {
			ImGui::TextColored(ImVec4(1, .8f, .2f, 1), "DEMO - synthetic data");
		} else {
			int up = 0;
			std::string down;
			for (const ProbeStatus &p : rs.probes) {
				up += p.ok;
				if (!p.ok) down += (down.empty() ? "" : ", ") + p.name;
			}
			ImGui::TextColored(up == (int)rs.probes.size() ? ImVec4(.4f, 1, .5f, 1) : ImVec4(1, .8f, .2f, 1),
					   "LIVE eBPF - %d/%d probe groups%s%s%s, %d target%s", up, (int)rs.probes.size(),
					   down.empty() ? "" : " (unavailable: ", down.c_str(), down.empty() ? "" : ")",
					   rs.targets, rs.targets == 1 ? "" : "s");
		}
		ImGui::SameLine();
		ImGui::TextDisabled("| records %llu events %llu lost %llu restarts %u", (unsigned long long)rs.records,
				    (unsigned long long)rs.events, (unsigned long long)rs.overruns, rs.restarts);

		// Rules summary badge: click to open the Rules tab.
		{
			int nc = ui.rules.n_active(RSev::Crit), nw = ui.rules.n_active(RSev::Warn);
			ImGui::SameLine();
			char b[64];
			if (nc) { snprintf(b, sizeof b, "%d CRITICAL, %d warn##badge", nc, nw); ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.65f, 0.12f, 0.12f, 1)); }
			else if (nw) { snprintf(b, sizeof b, "%d warning%s##badge", nw, nw == 1 ? "" : "s"); ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.65f, 0.45f, 0.05f, 1)); }
			else { snprintf(b, sizeof b, "rules OK##badge"); ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.12f, 0.45f, 0.2f, 1)); }
			if (ImGui::SmallButton(b)) ui.goto_tab = TAB_INCIDENTS;
			ImGui::PopStyleColor();
			if (ImGui::IsItemHovered()) ImGui::SetTooltip("Active rule alerts. Click to open the Incidents tab.");
		}

		// Plain-language status of the whole system (details: Incidents tab).
		{
			std::vector<TargetStatus> ts = build_status(store, ui.incidents);
			Health h = rs.connected && rs.heartbeat_age_s <= 3.0 ? worst_health(ts) : Health::Silent;
			ImGui::PushStyleColor(ImGuiCol_Text, health_col(h));
			ImGui::TextWrapped("%s", status_sentence(ts, rs).c_str());
			ImGui::PopStyleColor();
		}

		ImGui::SetNextItemWidth(380);
		auto cur = store.pids.find(ui.sel_pid);
		if (ImGui::BeginCombo("Target", cur != store.pids.end() ? cur->second.legend().c_str() : "(none)")) {
			for (auto &kv : store.pids)
				if (ImGui::Selectable(kv.second.legend().c_str(), kv.first == ui.sel_pid)) ui.sel_pid = kv.first;
			ImGui::EndCombo();
		}
		ImGui::SameLine();
		ImGui::SetNextItemWidth(110);
		static const double wins[] = {30, 60, 120, 300, 600, 1800};
		static const char *wn[] = {"30 s", "1 min", "2 min", "5 min", "10 min", "30 min"};
		int wi = 2;
		for (int i = 0; i < 6; i++) if (wins[i] == ui.window_s) wi = i;
		if (ImGui::Combo("Window", &wi, wn, 6)) ui.window_s = wins[wi];
		ImGui::SameLine();
		// Update rate (btop-style): how often we collect new data and refresh plots.
		ImGui::SetNextItemWidth(160);
		ImGui::SliderInt("Update", &ui.update_ms, 50, 5000, "%d ms", ImGuiSliderFlags_Logarithmic);
		if (ImGui::IsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled))
			ImGui::SetTooltip(
				"How often the GUI reads new data and refreshes the plots "
				"(same idea as btop's update rate).\n"
				"This does not change how often the kernel counters are sampled.\n"
				"For faster real samples start with e.g.  --interval-ms 100");
		ImGui::SameLine();
		if (ImGui::SmallButton("-##upd"))
			ui.update_ms = ui.update_ms <= 100 ? 50 : ui.update_ms <= 250 ? 100 : ui.update_ms <= 500 ? 250
										: ui.update_ms <= 1000 ? 500
										: ui.update_ms <= 2000 ? 1000
										: 2000;
		if (ImGui::IsItemHovered()) ImGui::SetTooltip("Faster updates: shorter delay (like btop -)");
		ImGui::SameLine();
		if (ImGui::SmallButton("+##upd"))
			ui.update_ms = ui.update_ms >= 2000 ? 5000 : ui.update_ms >= 1000 ? 2000 : ui.update_ms >= 500 ? 1000
										  : ui.update_ms >= 250 ? 500
										  : ui.update_ms >= 100 ? 250
										  : 100;
		if (ImGui::IsItemHovered()) ImGui::SetTooltip("Slower updates: longer delay (like btop +)");
		ImGui::SameLine();
		ImGui::Checkbox("Freeze", &ui.frozen);
		ImGui::SameLine();
		if (ImGui::Button("Export CSV")) export_csv(store, ui);
		if (ui.export_msg[0]) { ImGui::SameLine(); ImGui::TextDisabled("%s", ui.export_msg); }
		ImGui::SameLine();
		ImGui::Checkbox("ImPlot demo", &ui.show_demo);
		static const double kMin = 10.0, kMax1 = 1e5, kMax2 = 1e6;
		if (ImGui::CollapsingHeader("Thresholds (syscall p99, colours on KPI tiles)")) {
			ImGui::SetNextItemWidth(220);
			ImGui::SliderScalar("warn (us)", ImGuiDataType_Double, &ui.warn_p99_us, &kMin, &kMax1, "%.0f", ImGuiSliderFlags_Logarithmic);
			ImGui::SameLine(); ImGui::SetNextItemWidth(220);
			ImGui::SliderScalar("crit (us)", ImGuiDataType_Double, &ui.crit_p99_us, &kMin, &kMax2, "%.0f", ImGuiSliderFlags_Logarithmic);
		}
		if (ui.frozen) ImGui::TextColored(ImVec4(1, .8f, .2f, 1), "FROZEN: ingestion paused; pan/zoom the plots freely. The collector keeps sampling; new records are queued (up to 20000) and shown when you unfreeze.");

		g_goto_tab = ui.goto_tab;
		if (ImGui::BeginTabBar("tabs")) {
			if (ImGui::BeginTabItem("Overview", nullptr, tab_flag(0))) { ImGui::BeginChild("c0"); draw_overview(store, ui); ImGui::EndChild(); ImGui::EndTabItem(); }
			if (ImGui::BeginTabItem("Latency", nullptr, tab_flag(1))) { ImGui::BeginChild("c1"); draw_latency(store, ui); ImGui::EndChild(); ImGui::EndTabItem(); }
			if (ImGui::BeginTabItem("Syscalls", nullptr, tab_flag(2))) { ImGui::BeginChild("c2"); draw_syscalls(store, ui); ImGui::EndChild(); ImGui::EndTabItem(); }
			if (ImGui::BeginTabItem("Scheduler & memory", nullptr, tab_flag(3))) { ImGui::BeginChild("c3"); draw_sched(store, ui); ImGui::EndChild(); ImGui::EndTabItem(); }
			if (ImGui::BeginTabItem("I/O", nullptr, tab_flag(4))) { ImGui::BeginChild("c4"); draw_io(store, ui); ImGui::EndChild(); ImGui::EndTabItem(); }
			if (ImGui::BeginTabItem("Events", nullptr, tab_flag(5))) { draw_events(store, ui); ImGui::EndTabItem(); }
			if (ImGui::BeginTabItem("Compare", nullptr, tab_flag(6))) { ImGui::BeginChild("c6"); draw_compare(store, ui); ImGui::EndChild(); ImGui::EndTabItem(); }
			if (ImGui::BeginTabItem("Incidents", nullptr, tab_flag(TAB_INCIDENTS))) { ImGui::BeginChild("c7"); draw_incidents(store, ui); ImGui::EndChild(); ImGui::EndTabItem(); }
			if (ImGui::BeginTabItem("Diff", nullptr, tab_flag(TAB_DIFF))) { ImGui::BeginChild("c8"); draw_diff(store, ui); ImGui::EndChild(); ImGui::EndTabItem(); }
			if (ImGui::BeginTabItem("Rules", nullptr, tab_flag(TAB_RULES))) { ImGui::BeginChild("c9"); draw_rules(store, ui); ImGui::EndChild(); ImGui::EndTabItem(); }
			if (ImGui::BeginTabItem("Targets", nullptr, tab_flag(TAB_TARGETS))) { ImGui::BeginChild("c10"); draw_targets(store, ui); ImGui::EndChild(); ImGui::EndTabItem(); }
			ImGui::EndTabBar();
			ui.goto_tab = -1;
			g_goto_tab = -1;
		}
		ImGui::End();
		if (ui.show_demo) { ImPlot::ShowDemoWindow(); }

		ImGui::Render();
		int w, h;
		glfwGetFramebufferSize(win, &w, &h);
		glViewport(0, 0, w, h);
		glClearColor(0.07f, 0.075f, 0.09f, 1);
		glClear(GL_COLOR_BUFFER_BIT);
		ImGui_ImplOpenGL3_RenderDrawData(ImGui::GetDrawData());
		save_screenshot_if_requested(w, h);
		glfwSwapBuffers(win);
	}
	if (getenv("OBS_GUI_SMOKE")) {  // print what the analysis produced, for checking without a screen
		for (const Incident &i : ui.incidents.list) printf("%s", incident_to_text(i, store.tnow).c_str());
		std::set<int> all;
		for (const auto &kv : store.pids) all.insert(kv.first);
		printf("\n%s", build_report(store, all, ui.window_s, ui.incidents).c_str());
	}
	collector.stop();
	ImGui_ImplOpenGL3_Shutdown();
	ImGui_ImplGlfw_Shutdown();
	ImPlot::DestroyContext();
	ImGui::DestroyContext();
	glfwDestroyWindow(win);
	glfwTerminate();
	return 0;
}
