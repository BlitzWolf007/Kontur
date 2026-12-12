#!/bin/bash
# Usage: ./run.sh <workload> <ipc> [role]
#   workload: market-data | cpu-intensive | io-intensive
#   ipc:      shm | unix | net
#   role:     consumer (default) | producer
# Output:     run_output/<workload>-<ipc>-<role>.json (one JSON object per line)
#             results/ is the committed snapshot and is never written here.
#
# Environment:
#   UPDATES_REPEAT  how many times updates__10k.txt is repeated to build the input
#                   (default 2000 = 20M updates). The shipped inputs finish in a few
#                   milliseconds, far below one sampling interval, so a bigger input
#                   is generated in a scratch directory; the workloads are untouched.
#   MAX_SECONDS     stop the run after this many seconds even if the workload is
#                   still going (default 30; cpu-intensive runs for minutes)
#   OBSERVER_ARGS   extra options for the observer, e.g. "-i 500 -a 5000"

set -euo pipefail

usage() {
	echo "Usage: $0 <market-data|cpu-intensive|io-intensive> <shm|unix|net> [consumer|producer]" >&2
	exit 1
}

[ $# -ge 2 ] || usage
workload=$1
ipc=$2
role=${3:-consumer}

case $workload in
market-data) prefix=md ;;
cpu-intensive) prefix=cpuint ;;
io-intensive) prefix=io ;;
*) usage ;;
esac

case $ipc in
shm) dir=shm ;;
unix) dir=unix-sock ;;
net) dir=net-sock ;;
*) usage ;;
esac

case $role in
consumer | producer) ;;
*) usage ;;
esac

sudo=sudo
[ "$(id -u)" -eq 0 ] && sudo=

repeat=${UPDATES_REPEAT:-2000}
max_seconds=${MAX_SECONDS:-30}

root=$(cd "$(dirname "$0")" && pwd)
cd "$root"
bazel build //... >/dev/null
[ -d "$root/observer/builddir" ] || meson setup "$root/observer/builddir" "$root/observer" >/dev/null
meson compile -C "$root/observer/builddir" >/dev/null

bin=$root/bazel-bin
# Fresh runs go to run_output/. results/ is the snapshot submitted with the
# report, so a re-run cannot overwrite it.
out_dir=${OUT_DIR:-$root/run_output}
out=$out_dir/$workload-$ipc-$role.json
mkdir -p "$out_dir"

# Scratch copy of the input files (the workloads open ../updates*.txt relative to
# their working directory, and the io-intensive consumer writes updates.log there).
scratch=$(mktemp -d)
mkdir -p "$scratch/$dir"
src="$root/$workload/updates__10k.txt"
[ -f "$src" ] || src="$root/market-data/updates__10k.txt"
for _ in $(seq "$repeat"); do cat "$src"; done >"$scratch/updates.txt"
ln -s updates.txt "$scratch/updates__10k.txt"

pids=()
cleanup() {
	kill "${pids[@]}" 2>/dev/null || true
	wait 2>/dev/null || true
	rm -rf "$scratch"
}
trap cleanup EXIT

cd "$scratch/$dir"

"$bin/$workload/$prefix-$ipc-producer" >/dev/null &
producer=$!
pids+=("$producer")
sleep 0.5

"$bin/$workload/$prefix-$ipc-consumer" >/dev/null &
consumer=$!
pids+=("$consumer")

target=$producer
[ "$role" = consumer ] && target=$consumer

# shellcheck disable=SC2086
$sudo "$root/observer/builddir/user/observer" -q ${OBSERVER_ARGS:-} "$target" >"$out" &
observer=$!
pids+=("$observer")

# Watchdog: do not wait forever for workloads that run for minutes.
(
	sleep "$max_seconds"
	kill "$producer" "$consumer" 2>/dev/null || true
) &
pids+=("$!")

wait "$consumer" "$producer" 2>/dev/null || true
# Let the observer emit the last interval, then it exits on its own (target gone).
sleep 1.5

echo "Observer output: $out ($(grep -c '"event":"sample"' "$out" || true) samples)"
