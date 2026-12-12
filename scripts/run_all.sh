#!/bin/bash
# Run every workload x IPC x role (18 runs) and then summarise the results.
#
#   ./scripts/run_all.sh                 # needs sudo (loads eBPF)
#   UPDATES_REPEAT=500 MAX_SECONDS=15 ./scripts/run_all.sh    # quicker
#
# Output: run_output/<workload>-<ipc>-<role>.json and run_output/SUMMARY.md.
# The committed snapshot in results/ is left untouched.
set -uo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"

[ "$(id -u)" -eq 0 ] || sudo -v || exit 1   # ask for the password once up front

for workload in market-data cpu-intensive io-intensive; do
	for ipc in shm unix net; do
		for role in consumer producer; do
			echo "=== $workload $ipc $role"
			./run.sh "$workload" "$ipc" "$role" || echo "FAILED: $workload $ipc $role" >&2
		done
	done
done

python3 scripts/analyze.py run_output
echo "Done. New captures are in run_output/. The submitted snapshot stays in results/."
