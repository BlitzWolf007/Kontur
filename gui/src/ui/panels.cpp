#include "ui/panels.h"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <functional>
#include <vector>

#include "imgui.h"
#include "implot.h"

namespace {

double g_tnow = 0;  // for the "seconds ago" axis formatter
// Right margin so every time plot lines up with the heatmap (which has a colour bar).
const float kPlotRightPad = 80;

struct Win {
	const ProcessData *p = nullptr;
	size_t i0 = 0, n = 0;
	std::vector<double> t;
};

Win make_win(const ProcessData *p, double tnow, double window) {
	Win w;
	w.p = p;
	if (!p) return w;
	size_t i = 0;
	while (i < p->s.size() && p->s[i].end_s < tnow - window) i++;
	w.i0 = i;
	w.n = p->s.size() - i;
	w.t.resize(w.n);
	for (size_t k = 0; k < w.n; k++) w.t[k] = p->s[i + k].end_s;
	return w;
}

template <class F>
std::vector<double> col(const Win &w, F f) {
	std::vector<double> v(w.n);
	for (size_t k = 0; k < w.n; k++) v[k] = f(w.p->s[w.i0 + k]);
	return v;
}

int ago_fmt(double v, char *buf, int size, void *) {
	double d = g_tnow - v;
	if (d < 0.5) return snprintf(buf, size, "now");
	if (d < 120) return snprintf(buf, size, "-%.0fs", d);
	return snprintf(buf, size, "-%.1fm", d / 60);
}

// A plot whose X axis is the shared, linked time axis.
bool time_plot(const char *id, UiState &ui, const char *ylabel, float h, bool ylog = false,
	       ImPlotFlags flags = 0) {
	if (!ImPlot::BeginPlot(id, ImVec2(-kPlotRightPad, h), flags)) return false;
	ImPlot::SetupAxes(nullptr, ylabel, ImPlotAxisFlags_NoLabel, ImPlotAxisFlags_AutoFit);
	ImPlot::SetupAxisFormat(ImAxis_X1, ago_fmt, nullptr);
	ImPlot::SetupAxisLinks(ImAxis_X1, &ui.xmin, &ui.xmax);
	if (ylog) ImPlot::SetupAxisScale(ImAxis_Y1, ImPlotScale_Log10);
	ImPlot::SetupLegend(ImPlotLocation_NorthWest, ImPlotLegendFlags_Horizontal);
	return true;
}

void event_markers(const MetricStore &st, const UiState &ui, int pid) {
	std::vector<double> threads;
	for (const EventRec &e : st.events) {
		if (e.e.pid != pid || e.t < ui.xmin) continue;
		threads.push_back(e.t);
	}
	if (!threads.empty()) {
		ImPlot::SetNextLineStyle(ImVec4(0.6f, 0.6f, 0.6f, 0.5f), 1.0f);
		ImPlot::PlotInfLines("thread start/exit", threads.data(), (int)threads.size());
	}
	std::vector<double> rw, rc;
	for (const RuleLogEntry &e : ui.rules.log) {
		if (!e.fired || e.t < ui.xmin || (e.pid != pid && e.pid != 0)) continue;
		(e.sev == RSev::Crit ? rc : rw).push_back(e.t);
	}
	if (!rw.empty()) {
		ImPlot::SetNextLineStyle(ImVec4(1, 0.75f, 0.2f, 0.7f), 1.5f);
		ImPlot::PlotInfLines("rule fired (warn)", rw.data(), (int)rw.size());
	}
	if (!rc.empty()) {
		ImPlot::SetNextLineStyle(ImVec4(0.9f, 0.3f, 0.9f, 0.8f), 1.5f);
		ImPlot::PlotInfLines("rule fired (crit)", rc.data(), (int)rc.size());
	}
	if (ui.sel_event_t >= 0) {
		ImPlot::SetNextLineStyle(ImVec4(1, 0.9f, 0.1f, 1), 2.5f);
		ImPlot::PlotInfLines("selected event", &ui.sel_event_t, 1);
	}
}

bool need(const ProcessData *p, uint64_t bit, const char *what) {
	if (p && (p->mask & bit)) return true;
	ImGui::TextDisabled("%s: not reported by the observer yet (valid_mask bit clear).", what);
	return false;
}

const ProcessData *sel(MetricStore &st, UiState &ui) {
	auto it = st.pids.find(ui.sel_pid);
	return it == st.pids.end() ? nullptr : &it->second;
}

double rate(const Sample &s, uint64_t v) { return (double)v / s.duration_s; }

// quantile series (ns) of a histogram kind
std::vector<double> qseries(const Win &w, int kind, double q) {
	return col(w, [&](const Sample &s) { return hist_quantile_ns(s.r.hist[kind], obs_hist_upper_ns, q) / 1e3; });
}

ImVec4 tri(double v, double warn, double crit) {
	if (v >= crit) return ImVec4(1.0f, 0.35f, 0.35f, 1);
	if (v >= warn) return ImVec4(1.0f, 0.75f, 0.2f, 1);
	return ImVec4(0.35f, 0.9f, 0.45f, 1);
}

void kpi(const char *id, const char *title, const std::string &value, ImVec4 c, const Win &w,
	 const std::vector<double> &spark) {
	ImGui::BeginChild(id, ImVec2(0, 112), ImGuiChildFlags_Borders);
	ImGui::TextDisabled("%s", title);
	ImGui::SetWindowFontScale(1.7f);
	ImGui::TextColored(c, "%s", value.c_str());
	ImGui::SetWindowFontScale(1.0f);
	if (!spark.empty() && ImPlot::BeginPlot(id, ImVec2(-1, 38), ImPlotFlags_CanvasOnly)) {
		ImPlot::SetupAxes(nullptr, nullptr, ImPlotAxisFlags_NoDecorations | ImPlotAxisFlags_AutoFit,
				  ImPlotAxisFlags_NoDecorations | ImPlotAxisFlags_AutoFit);
		ImPlot::PushStyleColor(ImPlotCol_Line, c);
		ImPlot::PlotLine("##s", w.t.data(), spark.data(), (int)spark.size());
		ImPlot::PopStyleColor();
		ImPlot::EndPlot();
	}
	ImGui::EndChild();
}

void heatmap(const char *id, UiState &ui, const Win &w, int kind, float h) {
	const int B = OBS_HIST_BUCKETS;
	if (w.n == 0) return;
	std::vector<double> m((size_t)B * w.n);
	double vmax = 1;
	for (size_t c = 0; c < w.n; c++)
		for (int b = 0; b < B; b++) {
			double v = std::log10(1.0 + (double)w.p->s[w.i0 + c].r.hist[kind][b]);
			m[(size_t)(B - 1 - b) * w.n + c] = v;  // row 0 is drawn at the top
			vmax = std::max(vmax, v);
		}
	ImPlot::PushColormap(ImPlotColormap_Viridis);
	if (ImPlot::BeginPlot(id, ImVec2(-kPlotRightPad, h))) {
		ImPlot::SetupAxes(nullptr, nullptr, ImPlotAxisFlags_NoLabel, ImPlotAxisFlags_NoGridLines);
		ImPlot::SetupAxisFormat(ImAxis_X1, ago_fmt, nullptr);
		ImPlot::SetupAxisLinks(ImAxis_X1, &ui.xmin, &ui.xmax);
		static const char *labels[] = {"<1us", "<10us", "<100us", "<1ms", "<10ms", "<100ms", "<1s", "<10s"};
		double ticks[8];
		for (int i = 0; i < 8; i++) ticks[i] = 0.5 + (double)(3 * i);  // bucket index 0,3,6.. -> centre
		ImPlot::SetupAxisTicks(ImAxis_Y1, ticks, 8, labels);
		ImPlot::SetupAxisLimits(ImAxis_Y1, 0, B, ImPlotCond_Always);
		ImPlot::SetupAxisLimitsConstraints(ImAxis_Y1, 0, B);
		double t0 = w.t.front(), t1 = w.t.back() + w.p->s[w.i0 + w.n - 1].duration_s;
		ImPlot::PlotHeatmap("##h", m.data(), B, (int)w.n, 0, vmax, nullptr, ImPlotPoint(t0, 0), ImPlotPoint(t1, B));
		ImPlot::EndPlot();
	}
	ImGui::SameLine();
	ImPlot::ColormapScale("log10(1+count)", 0, vmax, ImVec2(kPlotRightPad - 10, h));
	ImPlot::PopColormap();
}

// Aggregate histogram over a window.
void agg_hist(const Win &w, int kind, uint64_t *out) {
	for (unsigned b = 0; b < OBS_HIST_BUCKETS; b++) out[b] = 0;
	for (size_t k = 0; k < w.n; k++)
		for (unsigned b = 0; b < OBS_HIST_BUCKETS; b++) out[b] += w.p->s[w.i0 + k].r.hist[kind][b];
}

void begin_window(MetricStore &st, UiState &ui) {
	g_tnow = st.tnow;
	if (!ui.frozen) { ui.xmax = st.tnow + 0.5; ui.xmin = st.tnow - ui.window_s; }
}

}  // namespace

// ---------------------------------------------------------------- Overview
void draw_overview(MetricStore &st, UiState &ui) {
	begin_window(st, ui);
	const ProcessData *p = sel(st, ui);
	if (!p) { ImGui::TextDisabled("No data for the selected target yet."); return; }
	Win w = make_win(p, st.tnow, ui.window_s);
	if (!w.n) return;
	const Sample &last = p->s.back();
	const obs_interval &r = last.r;

	auto sc = col(w, [](const Sample &s) { return rate(s, s.r.syscall_count); });
	auto p99 = qseries(w, OBS_H_SYSCALL, 0.99);
	auto cpu = col(w, [](const Sample &s) { return s.r.cpu_percent_x100 / 100.0; });
	auto rq = col(w, [](const Sample &s) { return 100.0 * (double)s.r.runnable_delay_ns / (s.duration_s * 1e9); });
	auto cs = col(w, [](const Sample &s) { return rate(s, s.r.ctx_switches); });
	auto rss = col(w, [](const Sample &s) { return (double)s.r.rss_bytes / 1048576.0; });
	auto errp = col(w, [](const Sample &s) {
		return s.r.syscall_count ? 100.0 * (double)s.r.syscall_errors / (double)s.r.syscall_count : 0.0;
	});
	auto share = col(w, [](const Sample &s) { return 100.0 * (double)s.r.syscall_total_ns / (s.duration_s * 1e9); });

	bool vs = p->mask & OBS_V_SYSCALL, vc = p->mask & OBS_V_CPU, vr = p->mask & OBS_V_RUNNABLE;
	bool vx = p->mask & OBS_V_CTXSW, vm = p->mask & OBS_V_RSS;
	ImVec4 grey(0.5f, 0.5f, 0.5f, 1);
	double q99 = hist_quantile_ns(r.hist[OBS_H_SYSCALL], obs_hist_upper_ns, 0.99);
	double q999 = hist_quantile_ns(r.hist[OBS_H_SYSCALL], obs_hist_upper_ns, 0.999);
	double q50 = hist_quantile_ns(r.hist[OBS_H_SYSCALL], obs_hist_upper_ns, 0.50);
	ImVec4 c99 = tri(q99 / 1e3, ui.warn_p99_us, ui.crit_p99_us);
	ImVec4 c999 = tri(q999 / 1e3, ui.warn_p99_us * 2, ui.crit_p99_us * 2);
	ImVec4 blue(0.45f, 0.7f, 1, 1);
	const std::string na = "n/a";

	if (ImGui::BeginTable("kpis", 4, ImGuiTableFlags_SizingStretchSame)) {
		ImGui::TableNextColumn();
		kpi("k_rate", "Syscalls / s", vs ? fmt_count(rate(last, r.syscall_count)) : na, vs ? blue : grey, w, vs ? sc : std::vector<double>());
		ImGui::TableNextColumn();
		kpi("k_p50", "Syscall latency p50 (bucket est.)", vs ? fmt_ns(q50) : na, vs ? blue : grey, w, {});
		ImGui::TableNextColumn();
		kpi("k_p99", "Syscall latency p99 (bucket est.)", vs ? fmt_ns(q99) : na, vs ? c99 : grey, w, vs ? p99 : std::vector<double>());
		ImGui::TableNextColumn();
		kpi("k_p999", "Syscall latency p99.9 (bucket est.)", vs ? fmt_ns(q999) : na, vs ? c999 : grey, w, {});
		ImGui::TableNextColumn();
		char b[32];
		snprintf(b, sizeof b, "%.2f %%", errp.back());
		kpi("k_err", "Syscall error rate", vs ? std::string(b) : na, vs ? tri(errp.back(), 1, 5) : grey, w, vs ? errp : std::vector<double>());
		ImGui::TableNextColumn();
		snprintf(b, sizeof b, "%.1f %%", cpu.back());
		kpi("k_cpu", "CPU utilisation", vc ? std::string(b) : na, vc ? tri(cpu.back(), 70, 95) : grey, w, vc ? cpu : std::vector<double>());
		ImGui::TableNextColumn();
		snprintf(b, sizeof b, "%.2f %%", rq.back());
		kpi("k_rq", "Time waiting for a CPU (runnable)", vr ? std::string(b) : na, vr ? tri(rq.back(), 1, 5) : grey, w, vr ? rq : std::vector<double>());
		ImGui::TableNextColumn();
		kpi("k_cs", "Context switches / s", vx ? fmt_count(cs.back()) : na, vx ? blue : grey, w, vx ? cs : std::vector<double>());
		ImGui::EndTable();
	}
	(void)rss; (void)vm;
	ImGui::TextDisabled("Percentiles come from log-spaced histogram buckets (interpolated), so they are estimates, not exact values.");

	if (vs) {
		heatmap("Syscall latency heatmap##ov", ui, w, OBS_H_SYSCALL, 230);
		if (time_plot("Syscalls per second##ov", ui, "calls/s", 190)) {
			auto er = col(w, [](const Sample &s) { return rate(s, s.r.syscall_errors); });
			ImPlot::PlotShaded("syscalls/s", w.t.data(), sc.data(), (int)w.n, 0);
			ImPlot::PlotLine("syscalls/s", w.t.data(), sc.data(), (int)w.n);
			ImPlot::PlotLine("errors/s", w.t.data(), er.data(), (int)w.n);
			event_markers(st, ui, p->pid);
			ImPlot::EndPlot();
		}
		if (time_plot("Syscall latency percentiles##ov", ui, "us (log)", 190, true)) {
			auto a = qseries(w, OBS_H_SYSCALL, 0.5), b = qseries(w, OBS_H_SYSCALL, 0.99),
			     c = qseries(w, OBS_H_SYSCALL, 0.999);
			for (auto *v : {&a, &b, &c}) for (double &x : *v) x = std::max(x, 0.5);
			ImPlot::PlotLine("p50", w.t.data(), a.data(), (int)w.n);
			ImPlot::PlotLine("p99", w.t.data(), b.data(), (int)w.n);
			ImPlot::PlotLine("p99.9", w.t.data(), c.data(), (int)w.n);
			double warn = ui.warn_p99_us, crit = ui.crit_p99_us;
			ImPlot::SetNextLineStyle(ImVec4(1, 0.75f, 0.2f, 0.6f), 1);
			ImPlot::PlotInfLines("warn", &warn, 1, ImPlotInfLinesFlags_Horizontal);
			ImPlot::SetNextLineStyle(ImVec4(1, 0.3f, 0.3f, 0.6f), 1);
			ImPlot::PlotInfLines("crit", &crit, 1, ImPlotInfLinesFlags_Horizontal);
			ImPlot::EndPlot();
		}
	} else {
		need(p, OBS_V_SYSCALL, "Syscall panels");
	}
	if (vc && time_plot("CPU % and runnable wait %##ov", ui, "%", 160)) {
		ImPlot::PlotLine("cpu %", w.t.data(), cpu.data(), (int)w.n);
		if (vr) ImPlot::PlotLine("waiting for CPU %", w.t.data(), rq.data(), (int)w.n);
		ImPlot::EndPlot();
	}
	(void)share;
}

// ---------------------------------------------------------------- Latency
void draw_latency(MetricStore &st, UiState &ui) {
	begin_window(st, ui);
	const ProcessData *p = sel(st, ui);
	if (!p) { ImGui::TextDisabled("No data yet."); return; }
	static const uint64_t bits[OBS_H_KINDS] = {OBS_V_SYSCALL, OBS_V_RUNNABLE, OBS_V_OFFCPU,
						    OBS_V_IO, OBS_V_PAGEFAULT, OBS_V_BLOCKIO};
	ImGui::SetNextItemWidth(320);
	if (ImGui::BeginCombo("Distribution", hist_kind_name(ui.hist_kind))) {
		for (int k = 0; k < OBS_H_KINDS; k++) {
			bool ok = p->mask & bits[k];
			if (!ok) ImGui::BeginDisabled();
			if (ImGui::Selectable(hist_kind_name(k), k == ui.hist_kind)) ui.hist_kind = k;
			if (!ok) ImGui::EndDisabled();
		}
		ImGui::EndCombo();
	}
	int k = ui.hist_kind;
	if (!need(p, bits[k], hist_kind_name(k))) return;
	Win w = make_win(p, st.tnow, ui.window_s);
	if (!w.n) return;

	ImGui::TextWrapped("Heatmap: time on X, latency bucket on Y, colour = how many events landed in that bucket "
			   "(log scale). A bright band that lifts off the floor is a latency regime change; isolated "
			   "dots high up are tail events.");
	heatmap("##lat_heat", ui, w, k, 280);

	if (time_plot("Percentiles over time##lat", ui, "us (log)", 200, true)) {
		auto a = qseries(w, k, 0.5), b = qseries(w, k, 0.99), c = qseries(w, k, 0.999);
		for (auto *v : {&a, &b, &c}) for (double &x : *v) x = std::max(x, 0.5);
		ImPlot::PlotLine("p50", w.t.data(), a.data(), (int)w.n);
		ImPlot::PlotLine("p99", w.t.data(), b.data(), (int)w.n);
		ImPlot::PlotLine("p99.9", w.t.data(), c.data(), (int)w.n);
		event_markers(st, ui, p->pid);
		ImPlot::EndPlot();
	}

	uint64_t h[OBS_HIST_BUCKETS];
	agg_hist(w, k, h);
	uint64_t total = hist_total(h);
	ImGui::Text("Window total: %s events | p50 %s | p99 %s | p99.9 %s | max bucket < %s", fmt_count((double)total).c_str(),
		    fmt_ns(hist_quantile_ns(h, obs_hist_upper_ns, .5)).c_str(),
		    fmt_ns(hist_quantile_ns(h, obs_hist_upper_ns, .99)).c_str(),
		    fmt_ns(hist_quantile_ns(h, obs_hist_upper_ns, .999)).c_str(), [&] {
			    for (int i = OBS_HIST_BUCKETS - 1; i >= 0; i--)
				    if (h[i]) return fmt_ns(i == (int)OBS_HIST_BUCKETS - 1 ? 1e10 : (double)obs_hist_upper_ns[i]);
			    return std::string("-");
		    }().c_str());

	// Bar chart of the aggregated distribution (log counts) + CDF.
	if (ImPlot::BeginPlot("Distribution (window)##lat", ImVec2(ImGui::GetContentRegionAvail().x * 0.5f - 4, 220))) {
		ImPlot::SetupAxes("bucket upper bound", "events (log)", 0, ImPlotAxisFlags_AutoFit);
		ImPlot::SetupAxisScale(ImAxis_Y1, ImPlotScale_Log10);
		static const char *lab[] = {"<1us", "<10us", "<100us", "<1ms", "<10ms", "<100ms", "<1s", "<10s"};
		double ticks[8];
		for (int i = 0; i < 8; i++) ticks[i] = (double)(3 * i);
		ImPlot::SetupAxisTicks(ImAxis_X1, ticks, 8, lab);
		double xs[OBS_HIST_BUCKETS], ys[OBS_HIST_BUCKETS];
		for (unsigned i = 0; i < OBS_HIST_BUCKETS; i++) { xs[i] = i; ys[i] = std::max(0.5, (double)h[i]); }
		ImPlot::PlotBars("count", xs, ys, OBS_HIST_BUCKETS, 0.8);
		ImPlot::EndPlot();
	}
	ImGui::SameLine();
	if (ImPlot::BeginPlot("Cumulative distribution (CDF)##lat", ImVec2(-1, 220))) {
		ImPlot::SetupAxes("latency (us, log)", "fraction <= x", 0, ImPlotAxisFlags_AutoFit);
		ImPlot::SetupAxisScale(ImAxis_X1, ImPlotScale_Log10);
		ImPlot::SetupAxisLimits(ImAxis_Y1, 0, 1.0, ImPlotCond_Always);
		double xs[OBS_HIST_BUCKETS], ys[OBS_HIST_BUCKETS], cum = 0;
		for (unsigned i = 0; i < OBS_HIST_BUCKETS; i++) {
			cum += (double)h[i];
			xs[i] = (i == OBS_HIST_BUCKETS - 1 ? 2.0 * (double)obs_hist_upper_ns[i - 1] : (double)obs_hist_upper_ns[i]) / 1e3;
			ys[i] = total ? cum / (double)total : 0;
		}
		ImPlot::PlotLine("CDF", xs, ys, OBS_HIST_BUCKETS);
		double q99 = 0.99, q999 = 0.999;
		ImPlot::SetNextLineStyle(ImVec4(1, 0.75f, 0.2f, 0.5f));
		ImPlot::PlotInfLines("0.99", &q99, 1, ImPlotInfLinesFlags_Horizontal);
		ImPlot::SetNextLineStyle(ImVec4(1, 0.3f, 0.3f, 0.5f));
		ImPlot::PlotInfLines("0.999", &q999, 1, ImPlotInfLinesFlags_Horizontal);
		ImPlot::EndPlot();
	}
}

// ---------------------------------------------------------------- Syscalls
void draw_syscalls(MetricStore &st, UiState &ui) {
	begin_window(st, ui);
	const ProcessData *p = sel(st, ui);
	if (!p || !need(p, OBS_V_SYSCALL_TOP, "Per-syscall breakdown")) return;
	Win w = make_win(p, st.tnow, ui.window_s);
	struct Agg { uint32_t nr; uint64_t count = 0, total = 0, max = 0, err = 0; };
	std::map<uint32_t, Agg> m;
	for (size_t k = 0; k < w.n; k++) {
		const obs_interval &r = p->s[w.i0 + k].r;
		for (uint32_t i = 0; i < r.top_n && i < OBS_TOPN; i++) {
			const obs_syscall_entry &e = r.top[i];
			Agg &a = m[e.nr];
			a.nr = e.nr; a.count += e.count; a.total += e.total_ns; a.err += e.errors;
			a.max = std::max(a.max, e.max_ns);
		}
	}
	std::vector<Agg> v;
	double tot_count = 0, tot_time = 0;
	for (auto &kv : m) { v.push_back(kv.second); tot_count += (double)kv.second.count; tot_time += (double)kv.second.total; }
	std::sort(v.begin(), v.end(), [](const Agg &a, const Agg &b) { return a.total > b.total; });

	ImGui::TextWrapped("Count share and TIME share often tell different stories: a rare syscall that blocks can "
			   "dominate wall time while a frequent cheap one barely matters. Aggregated over the window.");
	if (ImGui::BeginTable("sc", 7, ImGuiTableFlags_Sortable | ImGuiTableFlags_RowBg | ImGuiTableFlags_Borders |
					  ImGuiTableFlags_SizingStretchProp | ImGuiTableFlags_ScrollY, ImVec2(0, 220))) {
		ImGui::TableSetupColumn("syscall");
		ImGui::TableSetupColumn("calls", ImGuiTableColumnFlags_PreferSortDescending);
		ImGui::TableSetupColumn("count %");
		ImGui::TableSetupColumn("total time", ImGuiTableColumnFlags_PreferSortDescending | ImGuiTableColumnFlags_DefaultSort);
		ImGui::TableSetupColumn("time %");
		ImGui::TableSetupColumn("avg");
		ImGui::TableSetupColumn("max");
		ImGui::TableSetupScrollFreeze(0, 1);
		ImGui::TableHeadersRow();
		if (ImGuiTableSortSpecs *sp = ImGui::TableGetSortSpecs()) {
			if (sp->SpecsCount > 0) {
				int c = sp->Specs[0].ColumnIndex; bool asc = sp->Specs[0].SortDirection == ImGuiSortDirection_Ascending;
				std::sort(v.begin(), v.end(), [&](const Agg &a, const Agg &b) {
					double x, y;
					switch (c) {
					case 0: x = a.nr; y = b.nr; break;
					case 1: case 2: x = (double)a.count; y = (double)b.count; break;
					case 5: x = a.count ? (double)a.total / (double)a.count : 0; y = b.count ? (double)b.total / (double)b.count : 0; break;
					case 6: x = (double)a.max; y = (double)b.max; break;
					default: x = (double)a.total; y = (double)b.total; break;
					}
					return asc ? x < y : x > y;
				});
			}
		}
		for (const Agg &a : v) {
			ImGui::TableNextRow();
			ImGui::TableNextColumn(); ImGui::Text("%s (%u)", syscall_name(a.nr), a.nr);
			ImGui::TableNextColumn(); ImGui::Text("%s", fmt_count((double)a.count).c_str());
			ImGui::TableNextColumn(); ImGui::Text("%.1f", tot_count ? 100.0 * (double)a.count / tot_count : 0.0);
			ImGui::TableNextColumn(); ImGui::Text("%s", fmt_ns((double)a.total).c_str());
			ImGui::TableNextColumn(); ImGui::Text("%.1f", tot_time ? 100.0 * (double)a.total / tot_time : 0.0);
			ImGui::TableNextColumn(); ImGui::Text("%s", a.count ? fmt_ns((double)a.total / (double)a.count).c_str() : "-");
			ImGui::TableNextColumn(); ImGui::Text("%s", fmt_ns((double)a.max).c_str());
		}
		ImGui::EndTable();
	}
	size_t n = std::min<size_t>(v.size(), 8);
	if (n && ImPlot::BeginPlot("Count share vs time share (top syscalls)##sc", ImVec2(-1, 260))) {
		ImPlot::SetupAxes("%", nullptr, 0, ImPlotAxisFlags_Invert);
		std::vector<const char *> names;
		std::vector<double> pos(n), cs(n), ts(n);
		for (size_t i = 0; i < n; i++) {
			names.push_back(syscall_name(v[i].nr));
			pos[i] = (double)i;
			cs[i] = tot_count ? 100.0 * (double)v[i].count / tot_count : 0;
			ts[i] = tot_time ? 100.0 * (double)v[i].total / tot_time : 0;
		}
		ImPlot::SetupAxisTicks(ImAxis_Y1, pos.data(), (int)n, names.data());
		std::vector<double> p1(n), p2(n);
		for (size_t i = 0; i < n; i++) { p1[i] = pos[i] - 0.18; p2[i] = pos[i] + 0.18; }
		ImPlot::PlotBars("% of calls", cs.data(), p1.data(), (int)n, 0.34, ImPlotBarsFlags_Horizontal);
		ImPlot::PlotBars("% of time", ts.data(), p2.data(), (int)n, 0.34, ImPlotBarsFlags_Horizontal);
		ImPlot::EndPlot();
	}
}

// ---------------------------------------------------------------- Scheduler / memory
void draw_sched(MetricStore &st, UiState &ui) {
	begin_window(st, ui);
	const ProcessData *p = sel(st, ui);
	if (!p) return;
	Win w = make_win(p, st.tnow, ui.window_s);
	if (!w.n) return;
	if (need(p, OBS_V_CPU, "CPU") && time_plot("CPU utilisation (% of one core)##s", ui, "%", 150)) {
		auto cpu = col(w, [](const Sample &s) { return s.r.cpu_percent_x100 / 100.0; });
		ImPlot::PlotShaded("cpu %", w.t.data(), cpu.data(), (int)w.n, 0);
		ImPlot::PlotLine("cpu %", w.t.data(), cpu.data(), (int)w.n);
		ImPlot::EndPlot();
	}
	if (need(p, OBS_V_CTXSW, "Context switches") && time_plot("Context switches and migrations per second##s", ui, "/s", 150)) {
		auto cs = col(w, [](const Sample &s) { return rate(s, s.r.ctx_switches); });
		ImPlot::PlotLine("context switches/s", w.t.data(), cs.data(), (int)w.n);
		if (p->mask & OBS_V_MIGRATION) {
			auto mg = col(w, [](const Sample &s) { return rate(s, s.r.cpu_migrations); });
			ImPlot::PlotLine("cpu migrations/s", w.t.data(), mg.data(), (int)w.n);
		}
		event_markers(st, ui, p->pid);
		ImPlot::EndPlot();
	}
	if (need(p, OBS_V_OFFCPU, "Off-CPU time") &&
	    time_plot("Off-CPU time: why was I not running? (ms per second, summed over threads)##s", ui, "ms/s", 170)) {
		auto blk = col(w, [](const Sample &s) { return (double)s.r.off_cpu_blocked_ns / 1e6 / s.duration_s; });
		auto run = col(w, [](const Sample &s) { return (double)s.r.off_cpu_runnable_ns / 1e6 / s.duration_s; });
		auto top = col(w, [&](const Sample &s) { return ((double)s.r.off_cpu_blocked_ns + (double)s.r.off_cpu_runnable_ns) / 1e6 / s.duration_s; });
		ImPlot::PlotShaded("blocked (waiting for data / lock / I/O)", w.t.data(), blk.data(), (int)w.n, 0);
		ImPlot::PlotShaded("runnable (waiting for a CPU)", w.t.data(), blk.data(), top.data(), (int)w.n);
		(void)run;
		ImPlot::EndPlot();
	}
	if (need(p, OBS_V_RUNNABLE, "Runnable delay") && time_plot("Runnable delay (ms per second)##s", ui, "ms/s", 130)) {
		auto rq = col(w, [](const Sample &s) { return (double)s.r.runnable_delay_ns / 1e6 / s.duration_s; });
		ImPlot::PlotLine("runnable delay", w.t.data(), rq.data(), (int)w.n);
		ImPlot::EndPlot();
	}
	if (need(p, OBS_V_PAGEFAULT, "Page faults") && time_plot("Page faults per second##s", ui, "faults/s", 140, false)) {
		auto mn = col(w, [](const Sample &s) { return rate(s, s.r.page_faults_minor); });
		auto mj = col(w, [](const Sample &s) { return rate(s, s.r.page_faults_major); });
		ImPlot::PlotLine("minor", w.t.data(), mn.data(), (int)w.n);
		ImPlot::PlotLine("major (disk I/O)", w.t.data(), mj.data(), (int)w.n);
		ImPlot::EndPlot();
	}
	if (need(p, OBS_V_RSS, "RSS") && time_plot("Resident memory (RSS)##s", ui, "MB", 120)) {
		auto rss = col(w, [](const Sample &s) { return (double)s.r.rss_bytes / 1048576.0; });
		ImPlot::PlotLine("RSS MB", w.t.data(), rss.data(), (int)w.n);
		ImPlot::EndPlot();
	}
}

// ---------------------------------------------------------------- I/O
void draw_io(MetricStore &st, UiState &ui) {
	begin_window(st, ui);
	const ProcessData *p = sel(st, ui);
	if (!p) return;
	Win w = make_win(p, st.tnow, ui.window_s);
	if (!w.n) return;
	if (need(p, OBS_V_IO, "I/O activity")) {
		if (time_plot("Throughput (KB/s)##io", ui, "KB/s", 160)) {
			auto rd = col(w, [](const Sample &s) { return rate(s, s.r.read_bytes) / 1024.0; });
			auto wr = col(w, [](const Sample &s) { return rate(s, s.r.write_bytes) / 1024.0; });
			ImPlot::PlotLine("read", w.t.data(), rd.data(), (int)w.n);
			ImPlot::PlotLine("write", w.t.data(), wr.data(), (int)w.n);
			ImPlot::EndPlot();
		}
		if (time_plot("Operations per second##io", ui, "ops/s", 150)) {
			auto rd = col(w, [](const Sample &s) { return rate(s, s.r.read_ops); });
			auto wr = col(w, [](const Sample &s) { return rate(s, s.r.write_ops); });
			auto er = col(w, [](const Sample &s) { return rate(s, s.r.io_errors); });
			ImPlot::PlotLine("read ops", w.t.data(), rd.data(), (int)w.n);
			ImPlot::PlotLine("write ops", w.t.data(), wr.data(), (int)w.n);
			ImPlot::PlotLine("errors", w.t.data(), er.data(), (int)w.n);
			ImPlot::EndPlot();
		}
		if (time_plot("Average bytes per I/O operation (syscall efficiency)##io", ui, "B/op", 130)) {
			auto bpo = col(w, [](const Sample &s) {
				double ops = (double)(s.r.read_ops + s.r.write_ops);
				return ops ? (double)(s.r.read_bytes + s.r.write_bytes) / ops : 0.0;
			});
			ImPlot::PlotLine("bytes/op", w.t.data(), bpo.data(), (int)w.n);
			ImPlot::EndPlot();
		}
	}
	if (need(p, OBS_V_BLOCKIO, "Block I/O") && time_plot("Block-device requests per second##io", ui, "req/s", 120)) {
		auto b = col(w, [](const Sample &s) { return rate(s, s.r.block_io_requests); });
		ImPlot::PlotLine("block requests", w.t.data(), b.data(), (int)w.n);
		ImPlot::EndPlot();
	}
}

// ---------------------------------------------------------------- Events
void draw_events(MetricStore &st, UiState &ui) {
	g_tnow = st.tnow;
	static bool only_sel = true;
	ImGui::Checkbox("Only selected target", &only_sel);
	ImGui::SameLine();
	if (ImGui::SmallButton("Clear highlight")) ui.sel_event_t = -1;
	ImGui::TextDisabled("Click a row to highlight it as a yellow line on all time plots (Overview / Scheduler).");
	if (ImGui::BeginTable("ev", 5, ImGuiTableFlags_RowBg | ImGuiTableFlags_Borders | ImGuiTableFlags_ScrollY |
					   ImGuiTableFlags_SizingStretchProp)) {
		ImGui::TableSetupColumn("when"); ImGui::TableSetupColumn("pid"); ImGui::TableSetupColumn("type");
		ImGui::TableSetupColumn("tid"); ImGui::TableSetupColumn("detail");
		ImGui::TableSetupScrollFreeze(0, 1);
		ImGui::TableHeadersRow();
		for (size_t i = st.events.size(); i-- > 0;) {
			const EventRec &e = st.events[i];
			if (only_sel && e.e.pid != ui.sel_pid) continue;
			ImGui::TableNextRow();
			ImGui::TableNextColumn();
			char lbl[48];
			snprintf(lbl, sizeof lbl, "-%.1fs##%zu", st.tnow - e.t, i);
			if (ImGui::Selectable(lbl, ui.sel_event_t == e.t, ImGuiSelectableFlags_SpanAllColumns)) ui.sel_event_t = e.t;
			ImGui::TableNextColumn(); ImGui::Text("%d", e.e.pid);
			ImGui::TableNextColumn();
			const char *tn = "unknown";
			char detail[96] = "";
			switch (e.e.type) {
			case OBS_EV_THREAD_START: tn = "thread_start"; break;
			case OBS_EV_THREAD_EXIT: tn = "thread_exit"; break;
			case OBS_EV_SLOW_SYSCALL:
				tn = "slow_syscall";
				snprintf(detail, sizeof detail, "%s took %s%s", syscall_name(e.e.syscall_nr),
					 fmt_ns((double)e.e.duration_ns).c_str(), (e.e.flags & OBS_EVF_FAILED) ? " (failed)" : "");
				break;
			case OBS_EV_PAGE_FAULT:
				tn = (e.e.flags & OBS_EVF_MAJOR) ? "major_fault" : "page_fault";
				snprintf(detail, sizeof detail, "handled in %s", fmt_ns((double)e.e.duration_ns).c_str());
				break;
			}
			ImGui::Text("%s", tn);
			ImGui::TableNextColumn(); ImGui::Text("%d", e.e.tid);
			ImGui::TableNextColumn(); ImGui::TextUnformatted(detail);
		}
		ImGui::EndTable();
	}
}

// ---------------------------------------------------------------- Compare
void draw_compare(MetricStore &st, UiState &ui) {
	begin_window(st, ui);
	ImGui::TextWrapped("Tick the targets to overlay (e.g. the consumer of shm vs unix vs net). Everything below "
			   "uses the same time window.");
	for (auto &kv : st.pids) {
		bool on = ui.compare.count(kv.first);
		if (ImGui::Checkbox((kv.second.legend() + "##cmp").c_str(), &on)) {
			if (on) ui.compare.insert(kv.first); else ui.compare.erase(kv.first);
		}
	}
	if (ui.compare.empty()) { ImGui::TextDisabled("Select at least one target."); return; }
	std::vector<Win> ws;
	std::vector<const ProcessData *> ps;
	for (int pid : ui.compare) {
		auto it = st.pids.find(pid);
		if (it == st.pids.end()) continue;
		ps.push_back(&it->second);
		ws.push_back(make_win(&it->second, st.tnow, ui.window_s));
	}
	auto lines = [&](const char *id, const char *yl, bool ylog, std::function<double(const Sample &)> f, uint64_t bit) {
		if (!time_plot(id, ui, yl, 190, ylog)) return;
		for (size_t i = 0; i < ws.size(); i++) {
			if (!(ps[i]->mask & bit) || !ws[i].n) continue;
			auto v = col(ws[i], f);
			if (ylog) for (double &x : v) x = std::max(x, 0.5);
			ImPlot::PlotLine(ps[i]->legend().c_str(), ws[i].t.data(), v.data(), (int)ws[i].n);
		}
		ImPlot::EndPlot();
	};
	lines("Syscalls per second##cmp", "calls/s", true, [](const Sample &s) { return rate(s, s.r.syscall_count); }, OBS_V_SYSCALL);
	lines("Syscall p99 latency (us)##cmp", "us (log)", true,
	      [](const Sample &s) { return hist_quantile_ns(s.r.hist[OBS_H_SYSCALL], obs_hist_upper_ns, 0.99) / 1e3; }, OBS_V_SYSCALL);
	lines("CPU %##cmp", "%", false, [](const Sample &s) { return s.r.cpu_percent_x100 / 100.0; }, OBS_V_CPU);
	lines("Context switches per second##cmp", "/s", true, [](const Sample &s) { return rate(s, s.r.ctx_switches); }, OBS_V_CTXSW);
	lines("Runnable wait (% of time)##cmp", "%", false,
	      [](const Sample &s) { return 100.0 * (double)s.r.runnable_delay_ns / (s.duration_s * 1e9); }, OBS_V_RUNNABLE);

	if (ImPlot::BeginPlot("Syscall latency CDF (window)##cmp", ImVec2(-kPlotRightPad, 240))) {
		ImPlot::SetupAxes("latency (us, log)", "fraction <= x", 0, 0);
		ImPlot::SetupAxisScale(ImAxis_X1, ImPlotScale_Log10);
		ImPlot::SetupAxisLimits(ImAxis_Y1, 0, 1.0, ImPlotCond_Always);
		ImPlot::SetupLegend(ImPlotLocation_SouthEast);
		for (size_t i = 0; i < ws.size(); i++) {
			if (!(ps[i]->mask & OBS_V_SYSCALL) || !ws[i].n) continue;
			uint64_t h[OBS_HIST_BUCKETS];
			agg_hist(ws[i], OBS_H_SYSCALL, h);
			uint64_t tot = hist_total(h);
			double xs[OBS_HIST_BUCKETS], ys[OBS_HIST_BUCKETS], cum = 0;
			for (unsigned b = 0; b < OBS_HIST_BUCKETS; b++) {
				cum += (double)h[b];
				xs[b] = (b == OBS_HIST_BUCKETS - 1 ? 2.0 * (double)obs_hist_upper_ns[b - 1] : (double)obs_hist_upper_ns[b]) / 1e3;
				ys[b] = tot ? cum / (double)tot : 0;
			}
			ImPlot::PlotLine(ps[i]->legend().c_str(), xs, ys, OBS_HIST_BUCKETS);
		}
		ImPlot::EndPlot();
	}

	ImGui::Text("Window summary");
	if (ImGui::BeginTable("cmpt", 9, ImGuiTableFlags_RowBg | ImGuiTableFlags_Borders | ImGuiTableFlags_SizingStretchProp)) {
		const char *h[] = {"target", "syscalls/s", "errors %", "p50", "p99", "p99.9", "CPU %", "ctx sw/s", "syscall time % of wall"};
		for (const char *c : h) ImGui::TableSetupColumn(c);
		ImGui::TableHeadersRow();
		for (size_t i = 0; i < ws.size(); i++) {
			const Win &w = ws[i];
			if (!w.n) continue;
			double secs = 0, calls = 0, errs = 0, cpu = 0, ctx = 0, sysns = 0;
			for (size_t k = 0; k < w.n; k++) {
				const Sample &s = w.p->s[w.i0 + k];
				secs += s.duration_s; calls += (double)s.r.syscall_count; errs += (double)s.r.syscall_errors;
				cpu += s.r.cpu_percent_x100 / 100.0; ctx += (double)s.r.ctx_switches; sysns += (double)s.r.syscall_total_ns;
			}
			uint64_t hh[OBS_HIST_BUCKETS];
			agg_hist(w, OBS_H_SYSCALL, hh);
			ImGui::TableNextRow();
			ImGui::TableNextColumn(); ImGui::Text("%s", ps[i]->legend().c_str());
			ImGui::TableNextColumn(); ImGui::Text("%s", fmt_count(calls / secs).c_str());
			ImGui::TableNextColumn(); ImGui::Text("%.2f", calls ? 100.0 * errs / calls : 0.0);
			ImGui::TableNextColumn(); ImGui::Text("%s", fmt_ns(hist_quantile_ns(hh, obs_hist_upper_ns, .5)).c_str());
			ImGui::TableNextColumn(); ImGui::Text("%s", fmt_ns(hist_quantile_ns(hh, obs_hist_upper_ns, .99)).c_str());
			ImGui::TableNextColumn(); ImGui::Text("%s", fmt_ns(hist_quantile_ns(hh, obs_hist_upper_ns, .999)).c_str());
			ImGui::TableNextColumn(); ImGui::Text("%.1f", cpu / (double)w.n);
			ImGui::TableNextColumn(); ImGui::Text("%s", fmt_count(ctx / secs).c_str());
			ImGui::TableNextColumn(); ImGui::Text("%.2f", 100.0 * sysns / (secs * 1e9));
		}
		ImGui::EndTable();
	}
	draw_report_section(st, ui);
}

// ---------------------------------------------------------------- Export
void export_csv(const MetricStore &st, UiState &ui) {
	auto it = st.pids.find(ui.sel_pid);
	if (it == st.pids.end()) { snprintf(ui.export_msg, sizeof ui.export_msg, "nothing to export"); return; }
	char path[96];
	snprintf(path, sizeof path, "obs_export_%d.csv", ui.sel_pid);
	FILE *f = fopen(path, "w");
	if (!f) { snprintf(ui.export_msg, sizeof ui.export_msg, "cannot write %s", path); return; }
	fprintf(f, "wall_ts_s,pid,syscalls,errors,p50_ns,p99_ns,p999_ns,cpu_percent,ctx_switches,runnable_delay_ns,"
		   "rss_bytes,page_faults_minor,page_faults_major,read_bytes,write_bytes\n");
	size_t n = 0;
	for (const Sample &s : it->second.s) {
		if (s.end_s < st.tnow - ui.window_s) continue;
		const obs_interval &r = s.r;
		fprintf(f, "%llu,%d,%llu,%llu,%.0f,%.0f,%.0f,%.2f,%llu,%llu,%llu,%llu,%llu,%llu,%llu\n",
			(unsigned long long)r.wall_ts_s, r.pid, (unsigned long long)r.syscall_count,
			(unsigned long long)r.syscall_errors, hist_quantile_ns(r.hist[0], obs_hist_upper_ns, .5),
			hist_quantile_ns(r.hist[0], obs_hist_upper_ns, .99), hist_quantile_ns(r.hist[0], obs_hist_upper_ns, .999),
			r.cpu_percent_x100 / 100.0, (unsigned long long)r.ctx_switches, (unsigned long long)r.runnable_delay_ns,
			(unsigned long long)r.rss_bytes, (unsigned long long)r.page_faults_minor,
			(unsigned long long)r.page_faults_major, (unsigned long long)r.read_bytes, (unsigned long long)r.write_bytes);
		n++;
	}
	fclose(f);
	snprintf(ui.export_msg, sizeof ui.export_msg, "wrote %zu rows to %s", n, path);
}
