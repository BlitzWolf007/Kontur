#include "collector/proc_info.h"

#include <dirent.h>
#include <pwd.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <sstream>

namespace {

bool slurp(const std::string &path, std::string &out, size_t max = 8192) {
	FILE *f = fopen(path.c_str(), "re");
	if (!f) return false;
	char buf[4096];
	out.clear();
	size_t n;
	while (out.size() < max && (n = fread(buf, 1, sizeof buf, f)) > 0) out.append(buf, n);
	fclose(f);
	return true;
}

}  // namespace

long clock_ticks_per_second() {
	static const long hz = sysconf(_SC_CLK_TCK) > 0 ? sysconf(_SC_CLK_TCK) : 100;
	return hz;
}

ProcStat read_proc_stat(int pid) {
	ProcStat ps;
	std::string s;
	if (!slurp("/proc/" + std::to_string(pid) + "/stat", s)) return ps;

	// "pid (comm) S ppid ...": comm may contain spaces and parentheses, so cut at the LAST ')'.
	size_t lp = s.find('('), rp = s.rfind(')');
	if (lp == std::string::npos || rp == std::string::npos || rp < lp) return ps;
	ps.comm = s.substr(lp + 1, rp - lp - 1);

	std::istringstream in(s.substr(rp + 1));
	std::vector<std::string> f;  // f[0] is field 3 (state)
	for (std::string t; in >> t;) f.push_back(t);
	if (f.size() < 22) return ps;
	ps.state = f[0][0];
	ps.utime_ticks = strtoull(f[11].c_str(), nullptr, 10);   // field 14
	ps.stime_ticks = strtoull(f[12].c_str(), nullptr, 10);   // field 15
	ps.threads = atoi(f[17].c_str());                        // field 20
	ps.rss_bytes = strtoull(f[21].c_str(), nullptr, 10) * (uint64_t)sysconf(_SC_PAGESIZE);  // field 24
	ps.ok = ps.state != 'Z' && ps.state != 'X';
	return ps;
}

std::vector<ProcEntry> list_processes() {
	std::vector<ProcEntry> out;
	DIR *d = opendir("/proc");
	if (!d) return out;
	while (dirent *e = readdir(d)) {
		char *end;
		long pid = strtol(e->d_name, &end, 10);
		if (*end || pid <= 0) continue;

		std::string cmd;
		slurp("/proc/" + std::to_string(pid) + "/cmdline", cmd, 512);
		if (cmd.empty()) continue;  // kernel thread or already gone
		for (char &c : cmd) if (c == '\0') c = ' ';
		while (!cmd.empty() && cmd.back() == ' ') cmd.pop_back();

		ProcStat ps = read_proc_stat((int)pid);
		if (!ps.ok) continue;

		ProcEntry pe;
		pe.pid = (int)pid;
		pe.comm = ps.comm;
		pe.cmdline = cmd.substr(0, 100);
		pe.rss_bytes = ps.rss_bytes;
		pe.threads = ps.threads;
		struct stat st;
		if (stat(("/proc/" + std::to_string(pid)).c_str(), &st) == 0) {
			if (const passwd *pw = getpwuid(st.st_uid)) pe.user = pw->pw_name;
			else pe.user = std::to_string(st.st_uid);
		}
		out.push_back(std::move(pe));
	}
	closedir(d);
	std::sort(out.begin(), out.end(), [](const ProcEntry &a, const ProcEntry &b) { return a.pid < b.pid; });
	return out;
}
