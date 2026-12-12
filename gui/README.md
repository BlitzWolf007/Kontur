# obs_gui - ImGui dashboard for the eBPF observer

C++ Dear ImGui + ImPlot dashboard. It reads the observer's metrics from POSIX
shared memory (`/obs_metrics`, layout in `include/obs_shm.h`). Own Bazel
workspace, so it builds independently of `observer/`.

## Run with mock data (no root, no eBPF)

    cd gui
    ./run_mock.sh                  # builds, starts mock_observer + GUI
    ./run_mock.sh --required-only  # mock reports only the required syscall metrics

Manually, in two terminals:

    export PATH=$HOME/.local/bin:$PATH      # bazel (bazelisk) lives here
    bazel build //...
    ./bazel-bin/mock_observer               # terminal 1 (Ctrl-C removes the shm)
    ./bazel-bin/obs_gui                     # terminal 2 (start order does not matter)

Options: `mock_observer --interval-ms N --prefill SECONDS --phase SECONDS --required-only`
(`--phase 60` starts the scripted 90 s timeline near the CPU-starvation window, so alert rules fire quickly).
Crash test: `OBS_GUI_SMOKE=1 ./bazel-bin/obs_gui` visits every tab and exits.

## Debug aids

- `OBS_GUI_SMOKE=1` visits every tab, then prints all incidents and the report draft to stdout and exits (crash test).
- `OBS_GUI_TAB=7` opens tab number 7 first (0 Overview ... 7 Incidents, 8 Diff, 9 Rules).
- `OBS_GUI_SHOT=/path/out.ppm [OBS_GUI_SHOT_FRAME=60]` writes one frame as a PPM image.

## Layout

    include/obs_shm.h          shared-memory contract with the observer (draft v1)
    mock/                      fake observer writing the same shm
    third_party/               Bazel BUILD files for imgui 1.91.9 and implot 0.16

    src/data/                  read shared memory, keep history
        metric_store.*         per-pid history, percentile estimation, number formatting
        shm_reader.*           read-only mapping, lock-free seqlock reads, restart detection

    src/analysis/              rules, diagnosis, incidents, report (no ImGui except Rules tab UI)
        rules.*                ALL alerting: ~40 metrics, ~30 default rules, hysteresis, evidence, log
                               (draw_rules still lives here; next cleanup move is into src/ui/)
        diagnosis.*            baseline, histogram shape, time-blame, first movers, ranked causes, moment diff
        incidents.*            groups alerts into incidents, runs diagnosis, plain-language status
        report.*               markdown report draft

    src/ui/                    Dear ImGui / ImPlot screens and main loop
        main.cpp               window, top bar, tab bar, main loop
        panels.*               Overview, Latency, Syscalls, Scheduler, I/O, Events, Compare, CSV export
        panel_incidents.cpp    Incidents tab
        panel_diff.cpp         Diff tab
        panel_report.cpp       report section at the bottom of Compare
        ui_common.h            colours and value formatting shared by the panels

Includes are rooted at `src/` (`#include "data/metric_store.h"`, `"analysis/rules.h"`, `"ui/panels.h"`).

Known candidates for cleanup: `ui/panels.cpp` (about 680 lines), Rules tab UI still inside
`analysis/rules.cpp`, and the top bar in `ui/main.cpp`.
