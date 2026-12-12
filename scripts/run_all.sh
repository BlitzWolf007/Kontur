#!/bin/bash
# Run every workload x IPC x role (18 runs) and then summarise the results.
#
#   ./scripts/run_all.sh                 # needs sudo (loads eBPF)
#   UPDATES_REPEAT=500 MAX_SECONDS=15 ./scripts/run_all.sh    # quicker
#
# Output: results/<workload>-<ipc>-<role>.json, results/SUMMARY.md, results/plots/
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

python3 scripts/analyze.py results
echo "Done. Commit results/*.json and paste results/SUMMARY.md into REPORT.md."
