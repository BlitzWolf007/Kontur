#include "analysis/incidents.h"

#include <algorithm>
#include <cmath>
#include <cstdarg>
#include <cstdio>
#include <ctime>
#include <map>

namespace {

std::string sfmt(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
std::string sfmt(const char *fmt, ...) {
	char b[400];
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(b, sizeof b, fmt, ap);
	va_end(ap);
	return b;
}

std::string fmt_dur(double s) {
	if (s < 0) s = 0;
	if (s < 90) return sfmt("%.0f s", s);
	if (s < 5400) return sfmt("%.0f min %.0f s", std::floor(s / 60), std::fmod(s, 60));
	return sfmt("%.1f h", s / 3600);
}

const Hypothesis *top_hypothesis(const Incident &inc) {
	for (const Hypothesis &h : inc.diag.hypotheses)
		if (h.measured && h.score >= 0.25) return &h;
	return nullptr;
}

// Short label for status lines: the likely cause if known, else the main rule.
std::string short_cause(const Incident &inc) {
	if (const Hypothesis *h = top_hypothesis(inc)) return h->name;
	if (const IncidentAlert *a = inc.primary()) return a->rule_name;
	return "unusual behaviour";
}

}  // namespace

std::string fmt_clock(uint64_t wall_s) {
	time_t t = (time_t)wall_s;
	struct tm tmv;
	localtime_r(&t, &tmv);
	char b[16];
	strftime(b, sizeof b, "%H:%M:%S", &tmv);
	return b;
}

const char *sev_word(RSev s) { return s == RSev::Crit ? "CRITICAL" : "warning"; }

// ------------------------------------------------------------- Incident

bool Incident::has_active_alerts() const {
	for (const IncidentAlert &a : alerts) if (a.cleared_t < 0) return true;
	return false;
}

const IncidentAlert *Incident::primary() const {
	const IncidentAlert *best = nullptr;
	for (const IncidentAlert &a : alerts) {
		if (!best || (a.sev == RSev::Crit && best->sev != RSev::Crit) ||
		    (a.sev == best->sev && a.fired_t < best->fired_t))
			best = &a;
	}
	return best;
}

// ---------------------------------------------------------- IncidentBook

const Incident *IncidentBook::best_open_for(int pid) const {
	const Incident *best = nullptr;
	bool best_crit = false;
	for (size_t i = list.size(); i-- > 0;) {
		const Incident &inc = list[i];
		if (inc.pid != pid || !inc.open || !inc.has_active_alerts()) continue;
		bool crit = false;
		for (const IncidentAlert &a : inc.alerts) if (a.cleared_t < 0 && a.sev == RSev::Crit) crit = true;
		if (!best || (crit && !best_crit)) { best = &inc; best_crit = crit; }
	}
	return best;
}

int IncidentBook::n_open() const {
	int n = 0;
	for (const Incident &i : list) if (i.open) n++;
	return n;
}

// The open incident of `pid` that currently holds an active alert of this rule.
Incident *IncidentBook::holder_of(int pid, int rule_id) {
	for (Incident &inc : list) {
		if (inc.pid != pid || !inc.open) continue;
		for (const IncidentAlert &ia : inc.alerts) if (ia.rule_id == rule_id && ia.cleared_t < 0) return &inc;
	}
	return nullptr;
}

// Newest open incident of `pid` whose latest alert fired within kJoinWindowS of `t`.
Incident *IncidentBook::joinable_for(int pid, double t) {
	for (size_t i = list.size(); i-- > 0;) {
		Incident &inc = list[i];
		if (inc.pid == pid && inc.open && t - inc.last_fire_t <= kJoinWindowS) return &inc;
	}
	return nullptr;
}

Incident *IncidentBook::recent_closed_for(int pid, double now) {
	for (size_t i = list.size(); i-- > 0;) {
		if (list[i].pid != pid) continue;
		return (!list[i].open && now - list[i].closed_mono < kMergeGapS) ? &list[i] : nullptr;
	}
	return nullptr;
}

void IncidentBook::refresh(Incident &inc, const MetricStore &st, double now) {
	inc.last_diag_mono = now;
	if (inc.pid == 0) return;  // observer-link incidents have no per-target data
	auto it = st.pids.find(inc.pid);
	const IncidentAlert *pa = inc.primary();
	if (it == st.pids.end() || it->second.s.empty() || !pa) return;
	DiagnosisInput in;
	in.onset_t = inc.onset_t;
	in.end_t = inc.open ? -1 : inc.end_t;
	in.primary = pa->metric;
	in.primary_greater = pa->greater;
	for (const IncidentAlert &a : inc.alerts)
		if (a.metric == RMetric::TARGET_SILENT_S) in.target_silent = true;
	inc.diag = diagnose(it->second, in);
}

void IncidentBook::update(const MetricStore &st, const RuleEngine &re) {
	const double now = (double)obs_now_ns() * 1e-9;
	std::vector<ActiveAlert> act = re.active();
	std::sort(act.begin(), act.end(), [](const ActiveAlert &a, const ActiveAlert &b) { return a.since_t < b.since_t; });
	auto pid_time = [&](int pid) {
		auto it = st.pids.find(pid);
		return (it != st.pids.end() && !it->second.s.empty()) ? it->second.s.back().end_s : now;
	};

	// 1. every active alert belongs to exactly one open incident of its target
	for (const ActiveAlert &a : act) {
		if (Incident *holder = holder_of(a.pid, a.rule_id)) {  // already tracked: just update numbers
			for (IncidentAlert &ia : holder->alerts) {
				if (ia.rule_id != a.rule_id || ia.cleared_t >= 0) continue;
				ia.peak = a.peak; ia.last = a.value; ia.sev = a.sev;
			}
			if (a.sev == RSev::Crit) holder->peak_sev = RSev::Crit;
			continue;
		}
		// a new episode of this rule: join the incident that started just before, else open a new one
		Incident *inc = joinable_for(a.pid, a.since_t);
		if (!inc) inc = recent_closed_for(a.pid, now);
		if (inc && !inc->open) { inc->open = true; inc->end_t = -1; inc->end_wall = 0; }  // flapped back
		if (!inc) {
			if (list.size() >= kMaxIncidents) {
				auto old = std::find_if(list.begin(), list.end(), [](const Incident &i) { return !i.open; });
				if (old != list.end()) list.erase(old);
			}
			list.emplace_back();
			inc = &list.back();
			inc->id = next_id_++;
			inc->pid = a.pid;
			inc->target = a.target;
			inc->onset_t = a.since_t;
			inc->onset_wall = a.since_wall;
		}
		IncidentAlert ia;
		ia.rule_id = a.rule_id;
		ia.rule_name = a.rule_name;
		ia.sev = a.sev;
		ia.metric = a.metric;
		ia.greater = a.greater;
		ia.threshold = a.threshold;
		ia.fired_t = a.since_t;
		ia.peak = a.peak;
		ia.last = a.value;
		ia.text = a.text;
		inc->alerts.push_back(ia);
		inc->last_fire_t = std::max(inc->last_fire_t, a.since_t);
		if (a.since_t < inc->onset_t) { inc->onset_t = a.since_t; inc->onset_wall = a.since_wall; }
		if (a.sev == RSev::Crit) inc->peak_sev = RSev::Crit;
	}

	// 2. mark cleared alerts, close finished incidents, refresh diagnoses
	for (Incident &inc : list) {
		if (!inc.open) continue;
		for (IncidentAlert &ia : inc.alerts) {
			if (ia.cleared_t >= 0) continue;
			bool active = false;
			for (const ActiveAlert &a : act) if (a.pid == inc.pid && a.rule_id == ia.rule_id) active = true;
			if (!active) ia.cleared_t = pid_time(inc.pid);
		}
		if (!inc.has_active_alerts()) {
			inc.open = false;
			inc.end_t = inc.onset_t;
			for (const IncidentAlert &ia : inc.alerts) inc.end_t = std::max(inc.end_t, ia.cleared_t);
			inc.end_wall = obs_wall_ns() / 1000000000ULL;
			inc.closed_mono = now;
			refresh(inc, st, now);  // final diagnosis, then it stays frozen
		} else if (now - inc.last_diag_mono >= kDiagEveryS) {
			refresh(inc, st, now);
		}
	}
}

// ----------------------------------------------------------------- status

std::vector<TargetStatus> build_status(const MetricStore &st, const IncidentBook &book) {
	const double now = (double)obs_now_ns() * 1e-9;
	std::vector<TargetStatus> out;
	for (const auto &kv : st.pids) {
		const ProcessData &p = kv.second;
		if (p.s.empty()) continue;
		TargetStatus t;
		t.pid = p.pid;
		t.name = p.legend();
		const size_t last = p.s.size() - 1;
		t.age_s = now - p.s[last].end_s;
		double v = RuleEngine::metric_value(p, last, RMetric::P99_US);
		t.have_p99 = !std::isnan(v); t.p99_us = t.have_p99 ? v : 0;
		t.calls_s = RuleEngine::metric_value(p, last, RMetric::SYSCALLS_PER_S);
		v = RuleEngine::metric_value(p, last, RMetric::CPU_PCT);
		t.have_cpu = !std::isnan(v); t.cpu = t.have_cpu ? v : 0;
		v = RuleEngine::metric_value(p, last, RMetric::RUNNABLE_PCT);
		t.have_runnable = !std::isnan(v); t.runnable_pct = t.have_runnable ? v : 0;

		// the incident to talk about: the worst open one, else the newest resolved one
		const Incident *inc = book.best_open_for(p.pid);
		int idx = inc ? (int)(inc - book.list.data()) : -1;
		if (!inc)
			for (size_t i = book.list.size(); i-- > 0;)
				if (book.list[i].pid == p.pid) { idx = (int)i; inc = &book.list[i]; break; }
		const bool active = inc && inc->open && inc->has_active_alerts();

		if (active) {
			t.incident = idx;
			// only the alerts still active decide the colour
			bool crit_now = false;
			for (const IncidentAlert &a : inc->alerts) if (a.cleared_t < 0 && a.sev == RSev::Crit) crit_now = true;
			t.health = crit_now ? Health::Crit : Health::Warn;
			t.headline = !inc->diag.headline.empty() ? inc->diag.headline : (inc->primary() ? inc->primary()->text : "");
			if (const Hypothesis *h = top_hypothesis(*inc)) t.short_why = h->name + " (" + h->verdict + ")";
			else t.short_why = short_cause(*inc);
		}
		if (t.age_s > 5.0) {
			t.health = Health::Silent;
			t.headline = sfmt("No new data for %.0f s: the process may have exited or hung, or the observer lost it.", t.age_s);
		} else if (!active) {
			t.headline = sfmt("Healthy");
			if (t.have_p99) t.headline += sfmt(": syscall p99 %s", fmt_ns(t.p99_us * 1e3).c_str());
			t.headline += sfmt(", %s calls/s", fmt_count(t.calls_s).c_str());
			if (t.have_cpu) t.headline += sfmt(", CPU %.0f%%", t.cpu);
			t.headline += ".";
			if (inc) {
				t.incident = idx;
				t.headline += sfmt(" Last incident %s ago: %s (resolved).",
						   fmt_dur(now - inc->closed_mono).c_str(), short_cause(*inc).c_str());
			}
		}
		out.push_back(t);
	}
	return out;
}

Health worst_health(const std::vector<TargetStatus> &v) {
	Health w = Health::Ok;
	for (const TargetStatus &t : v) {
		if (t.health == Health::Crit) return Health::Crit;
		if (t.health == Health::Silent) w = Health::Silent;
		else if (t.health == Health::Warn && w == Health::Ok) w = Health::Warn;
	}
	return w;
}

std::string status_sentence(const std::vector<TargetStatus> &v, const LinkStatus &rs) {
	if (!rs.connected) return "Waiting for the eBPF collector to produce data (see the Targets tab).";
	if (rs.heartbeat_age_s > 3.0)
		return sfmt("The collector has been silent for %.0f s: everything shown may be out of date.", rs.heartbeat_age_s);
	if (v.empty()) return "Connected, but no process has reported yet.";
	size_t bad = 0;
	for (const TargetStatus &t : v) if (t.health != Health::Ok) bad++;
	if (!bad) return sfmt("Everything looks healthy: %zu target%s reporting, no active alerts.", v.size(), v.size() == 1 ? "" : "s");
	std::string s = sfmt("%zu of %zu target%s need attention: ", bad, v.size(), v.size() == 1 ? "" : "s");
	size_t shown = 0;
	for (const TargetStatus &t : v) {
		if (t.health == Health::Ok) continue;
		if (shown) s += "; ";
		if (shown >= 3) { s += sfmt("and %zu more", bad - shown); break; }
		const std::string why = t.health == Health::Silent ? "no data" : t.short_why;
		const std::string who = t.name.substr(t.name.find(' ') == std::string::npos ? 0 : t.name.find(' ') + 1);  // drop the label
		s += who.substr(0, who.rfind(" [")) + ": " + (t.health == Health::Crit ? "critical" : t.health == Health::Silent ? "silent" : "warning") + ", " + why;
		shown++;
	}
	return s;
}

// ------------------------------------------------------------ text export

std::string incident_to_text(const Incident &inc, double now_t) {
	std::string s;
	const IncidentAlert *pa = inc.primary();
	s += sfmt("### Incident #%d on %s - %s\n\n", inc.id, inc.target.c_str(), sev_word(inc.peak_sev));
	s += sfmt("- **When:** %s", fmt_clock(inc.onset_wall).c_str());
	if (inc.open) s += sfmt(", still active (%s so far)\n", fmt_dur(inc.duration_s(now_t)).c_str());
	else s += sfmt(" to %s (%s, resolved)\n", fmt_clock(inc.end_wall).c_str(), fmt_dur(inc.duration_s(now_t)).c_str());
	if (!inc.diag.headline.empty()) s += "- **What happened:** " + inc.diag.headline + "\n";
	else if (pa) s += "- **What happened:** " + pa->text + "\n";
	s += "- **Rules that fired:**\n";
	for (const IncidentAlert &a : inc.alerts)
		s += sfmt("  - %s (%s) at +%.0f s, peak %.4g%s\n", a.rule_name.c_str(), a.sev == RSev::Crit ? "crit" : "warn",
			  a.fired_t - inc.onset_t, a.peak, a.cleared_t < 0 ? ", still active" : "");
	const Diagnosis &d = inc.diag;
	if (!d.valid) return s + "\n";
	s += "- **What moved first:** " + d.mover_sentence + "\n";
	s += "- **Ranked causes:**\n";
	int rank = 1;
	for (const Hypothesis &h : d.hypotheses) {
		if (!h.measured) continue;
		s += sfmt("  %d. %s - %s (score %.2f)\n", rank++, h.name.c_str(), h.verdict.c_str(), h.score);
		for (const std::string &f : h.for_) s += "     - for: " + f + "\n";
		for (const std::string &f : h.against) s += "     - against: " + f + "\n";
	}
	if (d.blame_worst.valid && d.blame_worst.budget_s > 0) {
		const Blame &w = d.blame_worst;
		auto pct = [&](double x) { return 100.0 * x / w.budget_s; };
		s += sfmt("- **Where the time went (worst second):** running %.0f%%, waiting for CPU %.1f%%, blocked %.1f%%, other %.0f%%\n",
			  pct(w.on_cpu_s), pct(w.runnable_s), pct(w.blocked_s), pct(w.other_s));
	}
	s += sfmt("- **Latency shape:** normal = %s, worst second = %s. %s\n", d.shape_normal.label.c_str(),
		  d.shape_worst.label.c_str(), d.shift_text.c_str());
	return s + "\n";
}
