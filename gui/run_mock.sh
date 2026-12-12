#!/bin/bash
# Build the dashboard and the mock observer, run both, clean up on exit.
# Usage: ./run_mock.sh [mock_observer args, e.g. --required-only]
set -euo pipefail
export PATH="$HOME/.local/bin:$PATH"
cd "$(dirname "$0")"
bazel build //... 2>&1 | grep -vE "^(Analyzing|Loading|\[|Computing|$)" || true
./bazel-bin/mock_observer "$@" &
mock=$!
trap 'kill $mock 2>/dev/null || true; wait $mock 2>/dev/null || true' EXIT
sleep 1
./bazel-bin/obs_gui
