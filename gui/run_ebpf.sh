#!/bin/bash
# Build the dashboard and run it with the privileges eBPF needs.
#
#   ./run_ebpf.sh [obs_gui args]        e.g.  ./run_ebpf.sh --comm md-
#   ./run_ebpf.sh --demo                synthetic data, no privileges needed
#
# Loading BPF programs needs CAP_BPF + CAP_PERFMON (+ CAP_SYS_RESOURCE for the
# memlock limit on older kernels). Instead of running the whole GUI as root we
# give exactly those capabilities to a COPY of the binary (needs sudo once per
# build). If setcap is not possible, the script falls back to `sudo -E`.
set -euo pipefail
export PATH="$HOME/.local/bin:$PATH"
cd "$(dirname "$0")"

bazel build //:obs_gui 2>&1 | grep -vE "^(Analyzing|Loading|\[|Computing|$)" || true

for a in "$@"; do
	if [ "$a" = "--demo" ] || [ "$a" = "--help" ] || [ "$a" = "-h" ]; then
		exec ./bazel-bin/obs_gui "$@"
	fi
done

mkdir -p .run
cp -f bazel-bin/obs_gui .run/obs_gui
if sudo setcap cap_bpf,cap_perfmon,cap_sys_resource+ep .run/obs_gui; then
	exec ./.run/obs_gui "$@"
fi
echo "setcap failed; running the dashboard as root instead (sudo -E)" >&2
exec sudo -E ./bazel-bin/obs_gui "$@"
