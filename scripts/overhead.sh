#!/bin/bash
# Measure the observer's overhead: wall time of a workload with and without it.
#   ./scripts/overhead.sh [market-data|io-intensive] [shm|unix|net] [runs]
# Prints one line per run and the mean for each case. Needs sudo.
set -euo pipefail
workload=${1:-market-data}; ipc=${2:-shm}; runs=${3:-3}
repeat=${UPDATES_REPEAT:-1000}
case $workload in market-data) p=md ;; io-intensive) p=io ;; *) echo "workload?" >&2; exit 1 ;; esac
case $ipc in shm) d=shm ;; unix) d=unix-sock ;; net) d=net-sock ;; *) echo "ipc?" >&2; exit 1 ;; esac
root=$(cd "$(dirname "$0")/.." && pwd)
bin=$root/bazel-bin/$workload
obs=$root/observer/builddir/user/observer
[ -x "$obs" ] || { echo "build the observer first (./run.sh does it)" >&2; exit 1; }
sudo=sudo; [ "$(id -u)" -eq 0 ] && sudo=
scratch=$(mktemp -d); trap 'rm -rf "$scratch"' EXIT
mkdir -p "$scratch/$d"
for _ in $(seq "$repeat"); do cat "$root/market-data/updates__10k.txt"; done >"$scratch/updates.txt"
ln -s updates.txt "$scratch/updates__10k.txt"
cd "$scratch/$d"

one() { # $1 = observe (0/1) -> prints seconds
	"$bin/$p-$ipc-producer" >/dev/null & prod=$!
	sleep 0.3
	local t0=$(date +%s.%N)
	"$bin/$p-$ipc-consumer" >/dev/null & cons=$!
	if [ "$1" = 1 ]; then $sudo "$obs" -q -a 0 "$cons" >/dev/null & ob=$!; fi
	wait "$cons" "$prod" 2>/dev/null || true
	local t1=$(date +%s.%N)
	[ "${ob:-}" ] && { wait "$ob" 2>/dev/null || true; ob=; }
	echo "$t1 - $t0" | bc
}

for mode in 0 1; do
	label=$([ $mode = 1 ] && echo "with observer" || echo "baseline")
	sum=0
	for i in $(seq "$runs"); do t=$(one $mode); echo "$label run $i: ${t}s"; sum=$(echo "$sum + $t" | bc -l); done
	echo "$label mean: $(echo "$sum / $runs" | bc -l | cut -c1-6)s"
done
