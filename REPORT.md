# eBPF Market Data Observer

We attached a small eBPF program to the course workloads and, once a second, printed what the kernel saw: system calls, CPU time, waiting, and disk I/O. The graded tool is `observer/` (C and libbpf). It prints one JSON line per second. `gui/` is the same data in a window.

The workloads are unchanged. `./run.sh` builds them, runs a producer and a consumer, and writes a fresh capture to `run_output/`. The numbers below are the committed snapshot in `results/`. Full tables are in `results/SUMMARY.md`.

```console
./run.sh market-data shm consumer
./scripts/run_all.sh
```

## What the required observer does

On `sys_enter` we store a timestamp keyed by thread (`pid_tgid`). On `sys_exit` we subtract, drop the duration into a histogram, and count a negative return as an error. When the thread exits we delete the timestamp so the map does not leak. User space reads every CPU's copy of the counters, adds them, and subtracts the previous second. That is the six assignment steps. The bucket function is `duration_bucket()` in `observer/bpf/common.h`. The enter/exit programs are `observer/bpf/syscalls.c`. The sum and the delta are `read_percpu()` and `sub_words()` in `observer/user/main.c`.

A JSON line looks like this (fields trimmed):

```json
{"event":"sample","pid":9369,"syscall_count":97086,"syscall_errors":354,"unmatched_exits":0,"start_failures":0,"syscall_duration_histogram":[75172,19991,1918,5,0]}
```

The five buckets are `<10µs`, `<100µs`, `<1ms`, `<10ms`, `>=10ms`. A long call is often a sleep. `futex` and `fsync` look slow because the thread was blocked, not because the kernel was busy computing.

## Which IPC makes the most system calls

Sockets. Shared memory barely enters the kernel.

Market-data consumer, averaged over the run:

| IPC | syscalls/s | what they are |
| --- | ---: | --- |
| shm | 42,514 | `futex` 85%, `write` 15% |
| unix | 827,347 | `recvfrom` 99% |
| net | 780,977 | `recvfrom` 99% |

UNIX and TCP are the same kind of number. Both are about twenty times the shared-memory consumer. The producer side matches: sockets are `sendto`, shared memory is `futex` again (44,066/s against 796,129/s on the UNIX producer).

The reason is the path. A socket copies the packet into the kernel and back out, so every update is at least one system call on each side. Shared memory writes the packet into a ring both processes already see. The kernel is only involved when the lock has to wait or wake someone, and that wait is a `futex`.

![Shared-memory consumer: tens of thousands of calls per second, about 40% CPU](results/plots/market-data-shm-consumer.png)

![UNIX-socket consumer: the same workload, around 800,000 calls per second](results/plots/market-data-unix-consumer.png)

The two plots are the same market-data consumer. The vertical scale is not. Shared memory sits between roughly 10,000 and 90,000 calls/s and about 40% CPU. The UNIX socket sits around 800,000 calls/s and 80–90% CPU, almost all of it inside `recvfrom`.

## How the histogram moves

`cpu-intensive` does a Collatz loop in user space after each update. On shared memory that loop never calls the kernel: 0 system calls per second, and the CPU line sits on 100% until the process ends.

![cpu-intensive shared-memory consumer: no system calls, the core stays busy](results/plots/cpu-intensive-shm-consumer.png)

`io-intensive` writes a log line and calls `fsync` on every update. The shared-memory consumer does about 1,200 calls/s, CPU stays under 15%, and 98% of the time inside system calls is `fsync`. That run also saw 11,404 block requests and about 876 ms per second off the CPU. The UNIX and TCP io-intensive consumers look the same: `fsync` is 99% of syscall time.

![io-intensive shared-memory consumer: about 1,200 calls/s, little CPU](results/plots/io-intensive-shm-consumer.png)

The duration histogram is the same fact in one picture. Market-data and the cpu-intensive socket runs are almost entirely in `<10µs`. The io-intensive consumers are the only ones with a real pile in `<10ms` (about a third of their calls). That pile is `fsync` waiting for the disk.

![Share of system calls in each duration bucket. The `<10ms` group is the io-intensive runs.](results/plots/histograms.png)

`cpu-intensive` on shared memory does not appear in that chart, because a histogram of zero calls is all zeros. The time series above is the right picture for it.

Page faults were 0 in every sampled window. The first touch of a mapping happens before the first one-second sample, so this run does not show them. `io-intensive` net producer is also empty (29 samples, no CPU, no calls). The consumer of that pair is the process doing the `fsync`.

## What else we record

The required fields are the five above. The same JSON line also has, per second: CPU time and percent, context switches, migrations, runnable delay and off-CPU time split into blocked versus waiting for a core, RSS, read/write bytes, block I/O, and the top syscalls by count and by time. A call slower than 10 ms is also printed on its own as `"event":"slow_syscall"`, with the duration and the return value. Several PIDs can be passed at once.

`gui/` loads the same programs and draws them live (`cd gui && ./run_ebpf.sh --comm md-`). The JSON files are the graded output. The three frames below are that window. They were taken with `--demo`, because loading eBPF on the screenshot machine needs a sudo password, so the corner says `DEMO` and the counts are the scripted feed, not the VM run above. The layout is the one you get against a live process: a shared-memory consumer selected, the syscall mix, and the scheduler split.

![Overview: syscall rate, CPU, and a latency heatmap for the selected process](results/screenshots/overview.png)

![Syscalls: futex is most of the calls; a rarer call can still take half the time](results/screenshots/syscalls.png)

![Scheduler: time on-CPU against time blocked, which is the futex wait rather than a missing core](results/screenshots/scheduler.png)

One sample of the market-data shared-memory consumer, so the extra fields are visible:

`syscall_count` 97086, `futex` 82443 of them, `cpu_percent` 45, `context_switches` 58195, `runnable_delay_ms` 290, `off_cpu_blocked_ms` 260, `write_bytes` about 60 MB, `dropped_events` 0.

## How we used an LLM

We used Cursor as a pair programmer, not as a source of numbers. The order we actually worked in was:

1. Get one JSON line with the five required fields, and nothing else.
2. Add one probe group at a time (scheduler, migrations, threads, I/O, page faults, block I/O, RSS). A group the kernel rejects is skipped. The others stay attached.
3. Run all 18 processes on the course VM. Write this report from `results/`, not from what we expected.

The model was useful for the awkward parts: libbpf load and attach, what `sched_switch` passes, how to read `mm->rss_stat` with CO-RE, and a first draft of the dashboard. We deleted suggestions that counted the wrong thing. The one that mattered was treating every off-CPU gap as "waiting for a CPU". A thread in `futex` or `fsync` is blocked, and the scheduler code keeps those apart.

We also did not take the easy RSS path. `/proc/<pid>/stat` is one read. The assignment says not to use `/proc` for a metric eBPF can collect, so the observer reads the kernel's own page counters. The dashboard may fall back to `/proc` only when that probe did not load. That fallback is not in the graded JSON.

On WSL the syscall counters stayed at 0. A small test showed that kernel reports `bpf_get_current_pid_tgid()` as a pid that is not the process that made the call, so the filter matched nothing. The same binary on the course VM produced the tables above. That is why the report quotes the VM run.

## Limits

- CPU time is updated at `sched_switch`. A thread that never leaves the core reports that stretch on the next switch.
- A system-call duration includes time spent asleep. Read it next to the off-CPU split.
- One sample per second cannot place a 50 µs spike inside the second. The slow-call line is there for the calls that cross 10 ms. The histogram is there for the shape of the rest.
