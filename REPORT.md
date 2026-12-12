# eBPF Market Data Observer

The observer attaches to a running producer or consumer and, once a second, prints what the kernel saw: system calls, CPU time, waiting, and disk I/O. `observer/` is the graded C program (one JSON line per second). `gui/` is the same data in a window. The workloads are unchanged. The numbers below are the committed snapshot in `results/`. The full table is `results/SUMMARY.md`.

## How to run

One workload. A fresh capture goes to `run_output/`, so it does not overwrite `results/`.

```console
./run.sh market-data shm consumer
./scripts/run_all.sh
```

The window, against a live process. Start the workload in another terminal first.

```console
./scripts/start_workload.sh market-data shm
cd gui && ./run_ebpf.sh --comm md-
```

The window alone, with scripted data and no root, just to check the UI:

```console
cd gui && ./run_ebpf.sh --demo
```

**Side note.** On some machines this does not attach every probe. `/sys/kernel/tracing` is often root-only, so the dashboard (started with `setcap`, not as root) cannot open the `sched_process_exit` tracepoint and then drops the syscall and I/O groups. `fix.txt` makes that directory traversable and keeps the change across reboot. Page faults can still fail the verifier; the other groups keep running. The numbers in this report are from the OS course VM.

## What one second contains

On `sys_enter` we store a timestamp keyed by thread. On `sys_exit` we subtract, put the duration in a histogram, and count a negative return as an error. User space sums the per-CPU copies and subtracts the previous second. The five buckets in `syscall_duration_histogram` are `<10µs`, `<100µs`, `<1ms`, `<10ms`, `>=10ms`. The heatmap in the window is a finer 23-bucket scale; those rows are added back up into these five before the JSON is printed. A long call is often a sleep: `futex` and `fsync` look slow because the thread was blocked.

```json
{"event":"sample","pid":9369,"syscall_count":97086,"syscall_errors":354,"unmatched_exits":0,"start_failures":0,"syscall_duration_histogram":[75172,19991,1918,5,0]}
```

## The window

`cd gui && ./run_ebpf.sh --comm md-` watches a live process. `./run_ebpf.sh --demo` is the same window with made-up data, so you can click around without root.

- Pick a pid, or a name prefix (`md-`, `io-`). Targets lists them and which probe groups attached. If the kernel rejects one group, only that group's panels go grey.
- Overview is the syscall rate, the CPU, and the latency heatmap. The heatmap uses the fine buckets. The JSON line still has the five from the assignment.
- Syscalls lists each call by name: how many, and what fraction of the time.
- Scheduler & memory splits the second into time on a core, time blocked, and time waiting for a core.
- A rule fires when a number stays past its threshold for a few samples in a row, and clears after two samples that are fine.

The first three are `--demo` (the corner says DEMO). The last three are the course VM, on the `io-unix` pair.

Demo overview. The shared-memory consumer sits around 2.4k calls/s and about 55% CPU. The bright band in the heatmap is the fast calls.

![Demo overview](results/screenshots/overview.png)

Same process, syscall tab. Most calls are `futex`. `nanosleep` is only 5% of the count and about half the time.

![Demo syscall mix](results/screenshots/syscalls.png)

Scheduler tab. The blue area is time blocked, which for this process is the lock. Waiting for a core stays near the bottom.

![Demo scheduler](results/screenshots/scheduler.png)

Live overview, `io-unix` producer, near the end of the run. About 212 calls/s and almost no CPU. p99.9 is 894 ms because of the slow calls. The plots only fill the right side: the process was not alive for the whole two-minute window.

![Live overview](results/screenshots/overview-live.png)

Targets on the same run. Seven groups attached. Page faults failed in the verifier, so that row is red. Both processes have exited; the 20 samples stay in the table.

![Live targets](results/screenshots/targets-live.png)

Rules for those two processes. The critical rows are the slow-call latency and the "starved of CPU" rule. A lot of the detail text says the thread was blocked in `sendto`, which fits a producer waiting on the socket.

![Live rules](results/screenshots/rules-live.png)

## Which IPC makes the most system calls

Sockets. Shared memory barely enters the kernel.

Market-data consumer, calls per second:

| IPC | syscalls/s | what they are |
| --- | ---: | --- |
| shm | 42,514 | `futex` 85%, `write` 15% |
| unix | 827,347 | `recvfrom` 99% |
| net | 780,977 | `recvfrom` 99% |

A socket copies the packet into the kernel and back out, so every update is a system call on each side. Shared memory writes into a ring both processes already see. The kernel is only involved for the lock, and that wait is a `futex`. The UNIX producer is the same story with `sendto` (796,129/s against 44,066/s on shm).

![Shared-memory consumer, about 40% CPU](results/plots/market-data-shm-consumer.png)

![UNIX-socket consumer, around 800,000 calls per second](results/plots/market-data-unix-consumer.png)

## cpu-intensive against io-intensive

The cpu-intensive shared-memory consumer does a Collatz loop in user space: 0 system calls per second, CPU near 100%.

![cpu-intensive shared memory: no system calls, the core stays busy](results/plots/cpu-intensive-shm-consumer.png)

The io-intensive consumer writes a log line and calls `fsync` on every update: about 1,200 calls/s, CPU under 15%, and 98% of the time inside system calls is `fsync`. That run also saw 11,404 block requests.

![io-intensive shared memory: about 1,200 calls/s, little CPU](results/plots/io-intensive-shm-consumer.png)

Market-data and the cpu-intensive socket runs sit almost entirely in `<10µs`. The io-intensive consumers are the ones with about a third of their calls in `<10ms`. That pile is `fsync`. The cpu-intensive shared-memory run is missing from this chart because a histogram of zero calls is all zeros.

![Duration buckets. The `<10ms` bars are the io-intensive runs.](results/plots/histograms.png)

The same JSON line also carries CPU, context switches, runnable delay, off-CPU time split into blocked versus waiting for a core, RSS, read/write bytes, block I/O, and the top syscalls. One shared-memory consumer sample: `futex` 82443 of 97086 calls, CPU 45%, 58195 context switches, 260 ms blocked, `dropped_events` 0.

## How we used an LLM

We used Cursor as a pair programmer as for the frontend and ChatGPT & Gemini in the browser for the eBPF part. The demo fake data was needed to test the GUI before the actual syscall reporting was ready and we used AI to generate it.

## Limits

- CPU time is updated at `sched_switch`. A thread that never leaves the core reports that stretch on the next switch.
- A system-call duration includes time spent asleep. Read it next to the off-CPU split.
- One sample per second cannot place a 50 µs spike. Calls over 10 ms are also printed on their own as `"event":"slow_syscall"`.
