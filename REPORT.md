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

**Side note.** On some machines this does not attach every probe. `/sys/kernel/tracing` is often root-only, so the dashboard (started with `setcap`, not as root) cannot open the `sched_process_exit` tracepoint and then drops the syscall and I/O groups. `fix.txt` makes that directory traversable and keeps the change across reboot. Page faults can still fail the verifier; the other groups keep running. On WSL2 the syscall counters stay at 0 because that kernel reports the wrong pid. The numbers in this report are from the course VM.

## What one second contains

On `sys_enter` we store a timestamp keyed by thread. On `sys_exit` we subtract, put the duration in a histogram, and count a negative return as an error. User space sums the per-CPU copies and subtracts the previous second. The five buckets in `syscall_duration_histogram` are `<10µs`, `<100µs`, `<1ms`, `<10ms`, `>=10ms`. The heatmap in the window is a finer 23-bucket scale; those rows are added back up into these five before the JSON is printed. A long call is often a sleep: `futex` and `fsync` look slow because the thread was blocked.

```json
{"event":"sample","pid":9369,"syscall_count":97086,"syscall_errors":354,"unmatched_exits":0,"start_failures":0,"syscall_duration_histogram":[75172,19991,1918,5,0]}
```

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

## The window

`cd gui && ./run_ebpf.sh --comm md-` is the live view. These frames were taken with `--demo` (the screenshot machine could not load eBPF), so the corner says `DEMO`. The layout is the same one you get against a live process.

![Overview](results/screenshots/overview.png)

![Syscall mix: futex is most of the calls](results/screenshots/syscalls.png)

![Scheduler: on-CPU against time blocked in the lock](results/screenshots/scheduler.png)

## How we used an LLM

We used Cursor as a pair programmer. The order was: one JSON line with the five required fields, then one probe group at a time, then all 18 processes on the course VM, and only then this report. The model helped with libbpf, the `sched_switch` arguments, the CO-RE read of `mm->rss_stat`, and a first draft of the dashboard. We dropped the idea of treating every off-CPU gap as "waiting for a CPU": a thread in `futex` or `fsync` is blocked. RSS in the graded observer comes from those kernel counters, not from `/proc`.

## Limits

- CPU time is updated at `sched_switch`. A thread that never leaves the core reports that stretch on the next switch.
- A system-call duration includes time spent asleep. Read it next to the off-CPU split.
- One sample per second cannot place a 50 µs spike. Calls over 10 ms are also printed on their own as `"event":"slow_syscall"`.
