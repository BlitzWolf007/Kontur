#!/bin/bash
# Start a long-running producer/consumer pair to observe live (GUI or observer).
#   ./scripts/start_workload.sh [market-data|io-intensive|cpu-intensive] [shm|unix|net]
# The shipped inputs finish in milliseconds, so a big input is generated in a
# scratch directory and the pair is restarted in a loop. Ctrl-C stops it.
# Process names start with "md-" / "io-" / "cpuint-".
set -euo pipefail
workload=${1:-market-data}; ipc=${2:-shm}
repeat=${UPDATES_REPEAT:-5000}
case $workload in market-data) p=md ;; io-intensive) p=io ;; cpu-intensive) p=cpuint ;; *) echo "workload?" >&2; exit 1 ;; esac
case $ipc in shm) d=shm ;; unix) d=unix-sock ;; net) d=net-sock ;; *) echo "ipc?" >&2; exit 1 ;; esac
root=$(cd "$(dirname "$0")/.." && pwd)
(cd "$root" && bazel build //$workload/... >/dev/null)
scratch=$(mktemp -d); mkdir -p "$scratch/$d"
trap 'kill $(jobs -p) 2>/dev/null; rm -rf "$scratch"' EXIT
for _ in $(seq "$repeat"); do cat "$root/market-data/updates__10k.txt"; done >"$scratch/updates.txt"
ln -s updates.txt "$scratch/updates__10k.txt"
cd "$scratch/$d"
# Restart the pair whenever it finishes, so there is always something to observe.
# Attach with a name watch (the pids change every round):
#   sudo -E gui/bazel-bin/obs_gui --comm $p-
echo "running $workload/$ipc in a loop; attach with:  sudo -E gui/bazel-bin/obs_gui --comm $p-   (Ctrl-C here to stop)"
round=0
while true; do
	round=$((round + 1))
	"$root/bazel-bin/$workload/$p-$ipc-producer" >/dev/null & prod=$!
	sleep 0.5
	"$root/bazel-bin/$workload/$p-$ipc-consumer" >/dev/null & cons=$!
	echo "round $round: producer pid $prod, consumer pid $cons"
	wait "$cons" "$prod" 2>/dev/null || true
done
