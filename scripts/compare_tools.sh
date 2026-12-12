#!/bin/bash
# Compare the observer with strace -c and perf trace on the same process.
#   ./scripts/compare_tools.sh PID [seconds]
# Output goes to run_output/compare-<pid>-*.txt. Needs sudo, strace and (optionally) perf.
set -uo pipefail
pid=${1:?usage: $0 PID [seconds]}; secs=${2:-5}
root=$(cd "$(dirname "$0")/.." && pwd)
mkdir -p "$root/run_output"; out="$root/run_output/compare-$pid"
sudo=sudo; [ "$(id -u)" -eq 0 ] && sudo=

echo "observer ($secs s)..."
$sudo timeout "$secs" "$root/observer/builddir/user/observer" -q "$pid" >"$out-observer.txt" 2>&1
echo "strace -c ($secs s)..."
$sudo timeout -s INT "$secs" strace -c -f -p "$pid" >/dev/null 2>"$out-strace.txt"
if command -v perf >/dev/null; then
	echo "perf trace -s ($secs s)..."
	$sudo timeout -s INT "$secs" perf trace -s -p "$pid" >/dev/null 2>"$out-perf.txt"
else
	echo "perf not installed: skipped"
fi
echo "Written: $out-*.txt (strace slows the target down a lot: note the throughput difference)"
