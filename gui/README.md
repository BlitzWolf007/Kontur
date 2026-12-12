# obs_gui - eBPF observer + ImGui dashboard (one process)

One C++ program. It loads the eBPF programs from `../observer/bpf/` into the
kernel, samples their maps / ring buffers once per interval and shows the result
in a Dear ImGui + ImPlot dashboard. No shared memory or other IPC: the old
`/obs_metrics` segment is gone.

    kernel tracepoints -> eBPF programs -> BPF maps / ring buffers -> Collector (thread) -> MetricStore -> ImGui

Own Bazel workspace (it pulls `../observer` in as the `observer_src` repository).

## Requirements

    sudo apt install clang llvm libbpf-dev libelf-dev zlib1g-dev linux-tools-common linux-tools-generic
    export PATH=$HOME/.local/bin:$PATH      # bazel (bazelisk) lives here

`tools/build_bpf.sh` compiles the BPF C code with clang and generates the libbpf
skeleton with bpftool (it finds the real binary even if Ubuntu's `bpftool` wrapper
does not work, as on WSL). The kernel needs BTF (`/sys/kernel/btf/vmlinux`).

## Run

    cd gui
    ./run_ebpf.sh --comm md-               # observe every process whose name starts with md-  (live eBPF)
    ./run_ebpf.sh --pid 1234:db:consumer   # observe one pid with a label and a role
    ./run_ebpf.sh                          # pick processes in the Targets tab
    ./run_ebpf.sh --demo                   # synthetic data, no privileges

Loading BPF programs needs `CAP_BPF`, `CAP_PERFMON` and `CAP_SYS_RESOURCE`.
`run_ebpf.sh` builds, copies the binary to `.run/obs_gui`, grants exactly those
capabilities with `sudo setcap` and runs it (fallback: `sudo -E`). Without them the
dashboard still starts and the Targets tab says what is missing.

Options (`obs_gui --help`): `--pid N[:label[:role]]`, `--comm NAME`, `--interval-ms N`
(sampling interval, default 1000), `--slow-us N` (also emit an event for syscalls /
page faults slower than N us, default 1000), `--demo` with `--prefill S`, `--phase S`,
`--required-only`.

Build only: `bazel build //...`. Crash test: `OBS_GUI_SMOKE=1 ./bazel-bin/obs_gui --demo`.

## What the kernel side measures (per observed process)

| group | probes | gives |
|---|---|---|
| syscalls | `raw_syscalls` enter/exit | counts, errors, 23-bucket latency histogram, per-syscall table, slow-call events |
| scheduler | `sched_switch`, `sched_wakeup*`, `sched_process_exit` | CPU time, context switches, runnable delay, off-CPU time (blocked vs preempted) |
| migrations | `sched_migrate_task` | CPU migrations |
| threads | `sched_process_fork`, `sched_process_exit` | thread start / exit events |
| io | `sys_enter/exit` read, write, ... | bytes, operations, latency |
| pagefaults | user page fault + `handle_mm_fault` | minor / major faults, handling time |
| blockio | `block_rq_insert/issue/complete` | block requests, bytes, latency |

Resident memory and thread count come from `/proc`. If one group is rejected by the
kernel (verifier, missing tracepoint) the others keep running and only its panels
grey out; the Targets tab shows the reason.

## Debug aids

- `OBS_GUI_SMOKE=1` visits every tab, then prints all incidents and the report draft to stdout and exits.
- `OBS_GUI_TAB=10` opens tab number 10 first (0 Overview ... 7 Incidents, 8 Diff, 9 Rules, 10 Targets).
- `OBS_GUI_SHOT=/path/out.ppm [OBS_GUI_SHOT_FRAME=60]` writes one frame as a PPM image.

## Layout

    include/obs_record.h       the measurement records (obs_interval, obs_event) used everywhere
    tools/build_bpf.sh         BPF C -> object -> skeleton header (run by Bazel)
    third_party/               Bazel BUILD files: imgui, implot, and the ../observer sources

    src/collector/             the eBPF side of the app
        bpf_session.*          loads/attaches the skeleton per probe group, reads maps and ring buffers
        collector.*            sampler + poller threads, deltas -> obs_interval, targets, watches
        proc_info.*            /proc readers (RSS, threads) and the process list for the picker
        demo_source.*          synthetic data for --demo

    src/data/                  keep history
        metric_store.*         per-pid history, percentile estimation, number formatting
        link_status.h          collector health (mode, probes, drops) shown in the top bar

    src/analysis/              rules, diagnosis, incidents, report (no ImGui except Rules tab UI)
    src/ui/                    Dear ImGui / ImPlot screens and main loop
        main.cpp               CLI, window, top bar, tab bar, main loop
        panels.*               Overview, Latency, Syscalls, Scheduler, I/O, Events, Compare, CSV export
        panel_targets.cpp      Targets tab: probe health, process picker, name watches
        panel_incidents.cpp / panel_diff.cpp / panel_report.cpp

Includes are rooted at `src/` (`#include "data/metric_store.h"`, `"collector/collector.h"`, ...).
