# eBPF Market Data Observer

## Objectives

* Learn how a process interacts with the kernel: system calls, scheduling, memory.
* Write and load your first eBPF programs (kernel side + user side).
* Use kernel-level metrics to explain why an application becomes slow.

## Statement

In trading systems, a market data feed is a stream of price updates (`SYMBOL PRICE`) that must reach the consumers as fast as possible.
Even small delays matter, and their cause is often hidden in the interaction between the application and the operating system: too many system calls, waiting for the CPU, context switches, page faults.

You are given a set of **producer / consumer** applications that exchange data using the IPC mechanisms studied in the course:

* POSIX shared memory (`shm`)
* UNIX sockets (`unix-sock`)
* TCP sockets (`net-sock`)

Your task is to build an **observer**: a tool that attaches to a running process (by PID) and reports, every second, what that process is doing from the **kernel's point of view**.
The observer is built with [eBPF](https://ebpf.io/what-is-ebpf/), which allows small, verified programs to run inside the kernel when certain events happen (e.g. a system call starts or ends).

Then use the observer to compare the workloads and IPC mechanisms and explain the differences.

## Support Code

```text
├── MODULE.bazel .bazelversion # Bazel workspace, pinned Bazel version
├── market-data/               # market data feed (producer -> consumer)
├── cpu-intensive/             # consumer does heavy computation (Collatz)
├── io-intensive/              # many small I/O operations
├── observer/                  # eBPF programs (bpf/) and the C observer (user/)
├── gui/                       # live dashboard, its own Bazel workspace
├── results/                   # measured JSON, SUMMARY.md, plots (not overwritten by run.sh)
├── run.sh                     # build and run one workload; writes run_output/
└── REPORT.md                  # analysis
```

Each workload has three variants (`shm`, `unix-sock`, `net-sock`), each with a `producer` and a `consumer`.
In `market-data/`, the producer reads `updates.txt`, sends each update to the consumer, and the consumer stores the latest price per symbol in a hashmap.
See [market-data/README.md](market-data/README.md) for details.

### How the observer works

```text
 user space                          kernel space
 ┌──────────────┐   load/attach     ┌─────────────────────────────┐
 │   observer   │ ────────────────► │ sys_enter / sys_exit        │
 │   (main.c)   │                   │ tracepoints (observer.bpf.c)│
 │              │ ◄──────────────── │   updates BPF maps          │
 └──────────────┘   read maps / 1s  └─────────────────────────────┘
```

* `observer.bpf.c` runs in the kernel on every system call of the target process and updates **BPF maps** (key-value stores shared with user space).
* `main.c` reads the maps once per second and prints a JSON line.

## Tasks

### 0. Getting started

The observer lives in `observer/`. `REPORT.md` maps the six required steps onto the code that is there now (`observer/bpf/syscalls.c` and `observer/user/main.c`) and answers the analysis questions from `results/`.

### 1. Syscall observer (required)

Complete the `TODO`s in `observer/`:

| TODO | File | What to do |
| ---- | ---- | ---------- |
| 1 | `observer.bpf.c` | map a duration to a histogram bucket |
| 2 | `observer.bpf.c` | on syscall entry, save the timestamp per thread |
| 3 | `observer.bpf.c` | on syscall exit, compute duration, update histogram and error counter |
| 4 | `observer.bpf.c` | clean up when a thread exits |
| 5 | `main.c` | compute the difference between two samples |
| 6 | `main.c` | read the per-CPU map and sum the values |

In this tree, steps 1–4 are `observer/bpf/syscalls.c` (the bucket function is `observer/bpf/common.h`) and steps 5–6 are `observer/user/main.c`. `REPORT.md` section 4 is the mapping.

Expected output (one line per second):

```json
{"timestamp":1765300000,"pid":1234,"syscall_count":5021,"syscall_errors":0,"unmatched_exits":0,"start_failures":0,"syscall_duration_histogram":[4980,35,6,0,0]}
```

Histogram buckets: `<10us`, `<100us`, `<1ms`, `<10ms`, `>=10ms`.

### 2. Analysis

Run the observer on the consumer (and producer) of each workload and each IPC variant.
Generate the data with `run.sh` (see [Building and Running](#building-and-running)) and write a short `REPORT.md` that answers:

* Which IPC mechanism makes the most system calls? Why?
* Why does the `shm` variant behave differently from the socket ones?
* How does the histogram change between `cpu-intensive` and `io-intensive`?

### 3. Additional tasks / tie-breakers (bonus)

The required observer only reports aggregate syscall statistics for one process.
Everything below is **not implemented** and can be used to differentiate your solution.
Pick what you find interesting; each feature must be documented in `REPORT.md` (what it does, how it was measured, an example of output and what it shows).

**More kernel metrics** (see [observer/README.md](observer/README.md) for definitions and suggested tracepoints):

* CPU time and CPU utilization (`sched_switch`)
* context switches and CPU migrations (`sched_switch`, `sched_migrate_task`)
* runnable delay: time spent waiting for a CPU (`sched_wakeup`, `sched_switch`)
* off-CPU time, split into runnable vs. blocked
* page faults (minor / major)
* RSS memory
* I/O activity: bytes and operations per file, socket or pipe
* block I/O latency
* thread lifecycle events (`thread_start`, `thread_exit`)

**Better syscall statistics:**

* per-syscall breakdown (`read`, `write`, `futex`, ...) instead of a single total
* top N slowest syscalls in each interval
* user-space stack traces for slow syscalls (`bpf_get_stack()`)

**Observer features:**

* observe several processes at once (e.g. producer and consumer) or a whole process tree
* logging with levels (`-v`, `-q`) and a separate log file for observer diagnostics
* command line options: sampling interval, output file, duration
* send individual events to user space with a ring buffer (`BPF_MAP_TYPE_RINGBUF`) instead of only reading counters
* latency alerts: define a threshold and, when it is exceeded, log the evidence (which syscall, how long, was the thread waiting for a CPU)
* measure the overhead of the observer itself on the workload

**Analysis and tooling:**

* a script that plots the `results/*.json` files (histograms, metrics over time)
* new scenarios: bursts of updates, a slow consumer, extra CPU load (`stress-ng`), several consumers
* application-level metrics (message latency, queue depth) correlated with kernel metrics
* a comparison with existing tools (`strace -c`, `perf trace`, `bpftrace`)

## Building and Running

Everything runs inside the course [virtual machine](../../info/resources/README.md#virtual-machine) (Ubuntu 26.04).

### Setup

The VM does not come with the eBPF toolchain or with Bazel, so install them once:

1. Install the compiler, `libbpf` and `bpftool`:

   ```console
   sudo apt update
   sudo apt install -y build-essential clang llvm libbpf-dev bpftool
   ```

   `clang` compiles the kernel side to BPF bytecode, `bpftool` generates `vmlinux.h` and the skeleton headers, and `libbpf-dev` provides the library the user side links against.

1. Install Bazel through [Bazelisk](https://github.com/bazelbuild/bazelisk), which downloads the Bazel version pinned in `.bazelversion` on first use:

   ```console
   ARCH=$(dpkg --print-architecture)    # amd64, or arm64 on Apple Silicon
   sudo curl -fL -o /usr/local/bin/bazel \
       "https://github.com/bazelbuild/bazelisk/releases/latest/download/bazelisk-linux-$ARCH"
   sudo chmod +x /usr/local/bin/bazel
   ```

1. Check that everything is in place:

   ```console
   bazel version
   clang --version
   sudo bpftool version
   ls /sys/kernel/btf/vmlinux    # the kernel must expose BTF type information
   ```

### Build and run

Build everything from the assignment directory, the one holding `MODULE.bazel`:

```console
bazel build //...
```

Run a workload together with the observer:

```console
./run.sh <market-data|cpu-intensive|io-intensive> <shm|unix|net> [consumer|producer]
```

The script builds the workloads and the observer, starts the producer and the consumer, and attaches the observer to the chosen process (`consumer` by default). A fresh capture is written to `run_output/<workload>-<ipc>-<role>.json`. The files already in `results/` are the run used by `REPORT.md`; `run.sh` does not overwrite them.

All 18 combinations, then a summary of whatever `run.sh` just wrote:

```console
./scripts/run_all.sh
```

You can also run the binaries by hand (the producer must start first, and input files are opened relative to the variant directory):

```console
cd market-data/shm/
../../bazel-bin/market-data/md-shm-producer &
../../bazel-bin/market-data/md-shm-consumer &
sudo ../../observer/builddir/user/observer $(pgrep -n md-shm-consumer)
```

Useful targets:

| Workload | Targets |
| -------- | ------- |
| market-data | `md-{shm,unix,net}-{producer,consumer}` |
| cpu-intensive | `cpuint-{shm,unix,net}-{producer,consumer}` |
| io-intensive | `io-{shm,unix,net}-{producer,consumer}` |

## Grading

| Part | Points |
| ---- | ------ |
| Syscall observer (TODO 1-6) | 50 |
| Analysis (`REPORT.md`) | 30 |
| Code quality | 10 |
| Additional tasks (bonus) | up to 30 |

## Evaluation

There is no automatic checker: the captured events depend on the kernel, the VM and the load of the system.
Your solution is evaluated based on:

* the `results/*.json` files committed with the solution (a fresh `./run.sh` writes `run_output/` and leaves these in place)
* the explanations in `REPORT.md`
* a short presentation of your observer

## Restrictions

* The observer must be written in C, using eBPF and `libbpf`.
* Do not read `/proc` for metrics that can be collected with eBPF.
* Do not modify the workloads (you may add new ones for testing).

## Resources

* [What is eBPF?](https://ebpf.io/what-is-ebpf/)
* [libbpf-bootstrap](https://github.com/libbpf/libbpf-bootstrap) - minimal eBPF examples
* [BPF map types](https://docs.kernel.org/bpf/maps.html)
* [Tracepoints list](https://docs.kernel.org/trace/events.html): `sudo cat /sys/kernel/tracing/available_events`
