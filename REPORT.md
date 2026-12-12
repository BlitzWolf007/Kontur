# eBPF Market Data Observer

Kontur is an observer for the market-data, cpu-intensive, and io-intensive workloads from the Operating Systems assignment. It attaches to a running process and, once a second, reports what that process did from the kernel's point of view: system calls, time spent on a CPU, time spent waiting, memory faults, and disk I/O.

The same measurements feed two programs:

- `observer/`, a C program that prints one JSON line per second (this is the graded observer).
- `gui/`, a dashboard that draws those numbers live and tries to say, in plain language, why a process got slow.

The workloads themselves are unchanged. We only watch them.

---

## 1. The problem, in one picture

A producer reads price updates (`SYMBOL PRICE`) and hands each one to a consumer. The consumer keeps the latest price of each symbol. The hand-off uses one of three mechanisms:

```mermaid
flowchart LR
  file["updates.txt"] --> producer
  producer --> ipc{"how is the packet sent?"}
  ipc --> shm["shared memory<br/>copy in RAM + futex"]
  ipc --> unix["UNIX socket<br/>send / recv"]
  ipc --> net["TCP socket<br/>send / recv"]
  shm --> consumer
  unix --> consumer
  net --> consumer
  consumer --> book["hash map of latest prices"]
```

The packet is small. The interesting part is not the price. It is everything the operating system does around that packet: a system call, a sleep, a wake-up, a page fault, a disk flush. Those are invisible if you only look at the application's own timers. eBPF lets a small program run inside the kernel at the moment the event happens, and count it, without stopping the process the way `strace` does.

Three workloads change *what the consumer does after it receives a packet*:

| Workload | After each update the consumer... | What should dominate the profile |
| --- | --- | --- |
| market-data | stores the price in a hash map | the cost of the IPC itself |
| cpu-intensive | runs a batch of Collatz steps | user-space CPU time, few system calls |
| io-intensive | writes a log line and calls `fsync` on every update (`SYNC_INTERVAL` is 1) | `write` + `fsync`, and the disk behind them |

Each workload ships as `shm`, `unix-sock`, and `net-sock`, and each of those has a producer and a consumer. That is 18 processes worth comparing.

---

## 2. How the pieces connect

```mermaid
flowchart TB
  subgraph workloads [Workloads, unchanged]
    md["market-data"]
    cpu["cpu-intensive"]
    io["io-intensive"]
  end

  subgraph kernel [Kernel]
    tp["tracepoints and raw syscalls"]
    bpf["eBPF programs<br/>observer/bpf/*.c"]
    maps["BPF maps<br/>counters, histograms"]
    rings["ring buffers<br/>slow calls, thread start/exit, slow faults"]
    tp --> bpf --> maps
    bpf --> rings
  end

  subgraph user [User space]
    cli["observer<br/>JSON once per second"]
    dash["obs_gui<br/>live dashboard"]
    results["results/*.json"]
    summary["scripts/analyze.py<br/>SUMMARY.md and plots"]
  end

  md --> tp
  cpu --> tp
  io --> tp
  maps --> cli --> results --> summary
  maps --> dash
  rings --> cli
  rings --> dash
```

There are two ways to look at the same kernel programs.

| | Command-line observer | Dashboard |
| --- | --- | --- |
| Where | `observer/` | `gui/` |
| Output | one JSON object per line | ImGui + ImPlot window |
| Who it watches | PIDs passed on the command line | PIDs, or every process whose name starts with a prefix (`--comm md-`) |
| Sampling | `-i` milliseconds, default 1000 | `--interval-ms`, default 1000 |
| Needs | root, or `CAP_BPF` + `CAP_PERFMON` + `CAP_SYS_RESOURCE` | the same, via `gui/run_ebpf.sh` |

`./run.sh` builds both the workloads (Bazel) and the observer (Meson), starts producer and consumer on a large copy of the input, attaches the observer, and writes `run_output/<workload>-<ipc>-<role>.json`. The files in `results/` are the measured run quoted below. A later `./run.sh` does not overwrite them. The shipped `updates*.txt` files finish in a few milliseconds, which is shorter than one sample, so `run.sh` repeats `updates__10k.txt` (`UPDATES_REPEAT`, default 2000, about 20 million lines) in a scratch directory. The workload sources are not modified.

```console
./run.sh market-data shm consumer
./scripts/run_all.sh                  # all 18 runs, then scripts/analyze.py
./scripts/overhead.sh market-data shm 3
./scripts/compare_tools.sh <pid> 5    # observer vs strace -c vs perf trace
cd gui && ./run_ebpf.sh --comm md-
```

---

## 3. What one second of observation is

The kernel programs do not print. They only add to counters. Those counters are cumulative: they grow for the whole life of the process. Once a second the user-space program reads them, subtracts the previous snapshot, and prints the difference. That difference is "what happened during this second."

```mermaid
sequenceDiagram
  participant App
  participant Kernel
  participant Maps
  participant User as observer / dashboard

  App->>Kernel: system call, schedule, fault, disk request
  Kernel->>Maps: add 1 to a counter or a histogram bucket
  Note over User: every interval
  User->>Maps: read per-CPU values and sum them
  User->>User: this sample minus previous sample
  User->>User: one JSON line, or one point on a graph
```

Two details matter for reading every number below.

**A long system call is often waiting, not working.** The duration is the time from entry to return. A `futex` wait and an `fsync` look long because the thread went to sleep, not because the kernel was busy computing.

**Counters are per CPU, then summed.** A process can run on several cores in the same second. Each core has its own copy of the counters (`BPF_MAP_TYPE_PERCPU_HASH`). User space adds those copies (`read_percpu` in `observer/user/main.c`, the same idea in `gui/src/collector/bpf_session.cpp`). Per-CPU maps also avoid the cores fighting over one cache line.

RSS is the exception: it is a snapshot of resident pages, not a counter you subtract. CPU time is stored as a cumulative total; `cpu_percent` is the increase divided by the wall-clock length of the interval.

### The five required fields

The assignment asks for this line, once a second:

```json
{"timestamp":1765300000,"pid":1234,"syscall_count":5021,"syscall_errors":0,"unmatched_exits":0,"start_failures":0,"syscall_duration_histogram":[4980,35,6,0,0]}
```

| Field | Meaning |
| --- | --- |
| `syscall_count` | system calls that both started and finished in this interval (the histogram total) |
| `syscall_errors` | of those, how many returned a negative value |
| `unmatched_exits` | an exit with no saved start time (the thread was already inside a call when we attached, or the start was lost) |
| `start_failures` | we saw the entry but could not store the start time |
| `syscall_duration_histogram` | five buckets: `<10us`, `<100us`, `<1ms`, `<10ms`, `>=10ms` |

Our line has `"event":"sample"` and many more fields. The five required ones are first and mean the same thing. A `start` line at the beginning lists which probe groups actually loaded.

### How a duration becomes a bucket

The kernel stores a finer histogram of 23 buckets, in steps of 1, 2, 5 (under 1 us, under 2 us, under 5 us, ... up to under 10 s, then one overflow bucket). The five assignment buckets are exact sums of those, so nothing is rounded twice:

```text
fine index:  0  1  2  3 | 4  5  6 | 7  8  9 | 10 11 12 | 13 ................ 22
assignment:  <10 us     | <100 us | <1 ms   | <10 ms   | >= 10 ms
```

`duration_bucket()` is the five-bucket version. `hist_bucket()` is the 23-bucket version. Both live in `observer/bpf/common.h`. The bounds are also printed in the `start` line (`histogram_us_bounds`).

---

## 4. Following one system call

This is the required observer (the 50-point part). The code is split by topic, but the syscall path is `observer/bpf/syscalls.c` plus the read-and-subtract loop in `observer/user/main.c`.

```mermaid
sequenceDiagram
  participant T as Thread
  participant E as raw_tp/sys_enter
  participant M as inflight map
  participant X as raw_tp/sys_exit
  participant S as per-CPU stats

  T->>E: enters a system call
  E->>E: ignore the thread if its process is not in filtered_pids
  E->>M: key = pid_tgid, value = start time + syscall number + arguments
  Note over E,M: if the map update fails, start_failures++
  T->>X: system call returns
  X->>M: look up the same pid_tgid
  alt no start time stored
    X->>S: unmatched_exits++
  else found
    X->>S: histogram bucket++, errors++ if return value < 0
    X->>S: also add to the per-syscall table
    X->>M: delete the inflight entry
  end
```

The six TODOs, in the words of the assignment:

| TODO | Where | What it does |
| --- | --- | --- |
| 1 | `hist_bucket()` / `duration_bucket()` in `observer/bpf/common.h` | turn a duration in nanoseconds into a bucket index |
| 2 | `handle_sys_enter` | save the start timestamp, keyed by thread (`pid_tgid`, so two threads of the same process do not overwrite each other) |
| 3 | `handle_sys_exit` | duration = now − start; update the histogram; count a negative return as an error |
| 4 | `handle_thread_exit` on `sched_process_exit` | delete that thread's inflight entry so a dead thread does not leak a map slot |
| 5 | `sub_words()` in `observer/user/main.c` | this second's counts = current totals − previous totals |
| 6 | `read_percpu()` | read every CPU's copy of a map value and add them |

Only processes listed in the `filtered_pids` map are tracked (unless `track_all_pids` is set). The command line passes the PIDs. Several PIDs can be passed at once, so producer and consumer can be watched together.

If a call lasts at least `-a` microseconds (default 10000), a copy of it is also pushed to a ring buffer: syscall number, duration, return value, arguments, and the thread id. That is an individual event, not a counter. The user-space program prints it as `"event":"slow_syscall"` when it arrives, instead of waiting for the next one-second line.

---

## 5. The other probes

Each family of metrics is its own set of eBPF programs. If the kernel rejects one family (missing tracepoint, verifier), the others stay attached. The `start` line lists the families that loaded. The dashboard greys out only the panels of a family that failed.

```mermaid
flowchart LR
  subgraph probes [Probe groups]
    sys["syscalls<br/>raw_tp sys_enter / sys_exit"]
    sch["scheduler<br/>sched_switch, sched_wakeup"]
    mig["migrations<br/>sched_migrate_task"]
    thr["threads<br/>sched_process_fork / exit"]
    io["I/O bytes<br/>read, write, send, recv, ..."]
    pf["page faults<br/>page_fault_user + handle_mm_fault"]
    blk["block I/O<br/>insert / issue / complete"]
    rss["RSS<br/>mm rss_stat on sched_switch"]
  end
  probes --> out["one sample per process per interval"]
```

### 5.1 Scheduler: where the thread's time went

`sched_switch` is the moment the kernel takes a thread off a CPU and puts another one on. From that one event, plus wakeups, we split the second into three kinds of time.

```mermaid
stateDiagram-v2
  [*] --> OnCPU: sched_switch in
  OnCPU --> Blocked: switched out, task state is sleeping
  OnCPU --> Runnable: switched out, still ready to run
  Blocked --> Runnable: sched_wakeup
  Runnable --> OnCPU: sched_switch in
  OnCPU --> [*]: thread exits
```

| What we report | How it is measured |
| --- | --- |
| `cpu_time_ms`, `cpu_percent` | time between switch-in and switch-out. Percent = that time, this interval, divided by wall time. A process with several threads can go above 100%. |
| `context_switches`, `preemptions` | one switch-out of a tracked thread. A preemption is a switch where the kernel says the thread was preempted. |
| `cpu_migrations` | `sched_migrate_task`: the thread moved to another CPU. |
| `runnable_delay_ms` and its histogram | from "ready to run" until "actually running". That includes a wakeup, and also a preemption (the thread never went to sleep, it just lost the CPU). |
| `off_cpu_time_ms`, `off_cpu_blocked_ms`, `off_cpu_runnable_ms` | the whole gap between switch-out and switch-in. Blocked means it was waiting for something (a lock, a socket, the disk). Runnable means it only needed a CPU. |

Sleeping on an empty shared-memory queue is blocked time inside `futex`. Waiting because the machine is busy is runnable delay. Those are different problems, and the split is what tells them apart.

A thread that runs for the whole interval and is never switched out reports its CPU time late, on the next switch. That is a known limit of accounting at `sched_switch`.

### 5.2 I/O, faults, disk, memory, threads

```mermaid
flowchart TB
  subgraph bytes [Bytes through files, sockets, pipes]
    enter["sys_enter of read/write/send/recv/..."] --> note["remember fd, direction, start time"]
    note --> exit["sys_exit"]
    exit --> count["bytes = the return value, only if it succeeded"]
  end

  subgraph fault [Page faults]
    ufault["page_fault_user"] --> pending["remember start time per thread"]
    pending --> mm["fexit of handle_mm_fault"]
    mm --> kind["VM_FAULT_MAJOR = major, otherwise minor"]
  end

  subgraph disk [Block I/O]
    ins["block_rq_insert<br/>in the process that submitted it"] --> issue["block_rq_issue<br/>timer starts for real"]
    issue --> done["block_rq_complete<br/>may run in an interrupt, on any CPU"]
    ins -.-> key["correlated by the request pointer, not by the PID at completion"]
  end
```

| Metric | Probe | What the number means |
| --- | --- | --- |
| `read_bytes`, `write_bytes`, `read_operations`, `write_operations`, `io_errors`, `io_duration_histogram_us` | the read/write family of system calls, including `recvfrom`, `sendto`, `readv`, `writev` | bytes moved through a file descriptor. Shared memory does not show up here, because it is not a read or a write. |
| `page_faults`, `minor_page_faults`, `major_page_faults`, duration histogram | user page-fault tracepoint, closed by `handle_mm_fault` | minor faults are fixed from memory. Major faults wait for storage. Startup faults are normal. |
| `block_io_requests`, `block_io_bytes`, latency histogram | `block_rq_insert`, `block_rq_issue`, `block_rq_complete` | device latency. Completion is not filtered by "current PID", because the interrupt is not running as the process that asked for the I/O. The request pointer ties the three events together. Requests we never saw inserted (for example kernel writeback) are not blamed on the process. |
| `rss_bytes` | `mm->rss_stat` (file + anonymous + shmem pages) read on `sched_switch` | a snapshot, in bytes after user space multiplies by the page size. The kernel's per-CPU counters are batched, so the value can be off by a few hundred kilobytes. The command-line observer does not read `/proc` for this. |
| `thread_start`, `thread_exit` | `sched_process_fork`, `sched_process_exit` | one ring-buffer event per thread, not a once-per-second counter. The sample also carries `threads_started` and `threads_exited` for the interval. |

Per-syscall tables (`top_syscalls` by total time, `slowest_syscalls` by the longest single call in the interval) are updated on the same enter/exit path, keyed by `(pid, syscall number)`. User space resets the "slowest" values after each sample so the next second starts clean.

---

## 6. The dashboard

The dashboard is one process. It loads the same eBPF programs, samples the same maps, and draws them. There is no shared-memory queue between a collector and a GUI: the collector threads live inside `obs_gui`.

```mermaid
flowchart LR
  kernel["kernel tracepoints"] --> bpf["BpfSession<br/>load, attach, read maps"]
  bpf --> sampler["sampler thread<br/>once per interval: delta + one obs_interval"]
  bpf --> poller["poller thread<br/>ring buffers to obs_event"]
  sampler --> q["two queues, one mutex"]
  poller --> q
  q --> gui["GUI thread<br/>poll once per frame"]
  gui --> store["MetricStore<br/>up to 1 hour per process"]
  store --> panels["tabs"]
  store --> rules["rules"]
  rules --> incidents["incidents and a written diagnosis"]
```

`/proc` is used for three things the probes do not replace well in a UI: the list of processes you can click, the thread count, and RSS if the memory probe did not attach. When the memory probe is up, RSS comes from the eBPF snapshot.

```mermaid
flowchart TB
  store["MetricStore"]
  store --> overview["Overview<br/>is this second healthy?"]
  store --> latency["Latency<br/>histogram, CDF, percentiles"]
  store --> syscalls["Syscalls<br/>which calls, how long"]
  store --> sched["Scheduler and memory<br/>on-CPU, blocked, runnable, RSS, faults"]
  store --> iod["I/O<br/>bytes, operations, block latency"]
  store --> events["Events<br/>slow calls, thread start and exit"]
  store --> compare["Compare<br/>several processes, report draft"]
  rules["Rules"] --> incidents["Incidents<br/>what changed, and a ranked guess why"]
  incidents --> diff["Diff<br/>any two moments, side by side"]
  store --> targets["Targets<br/>which PIDs, which probes loaded"]
```

A few ideas the screen depends on:

- **Percentiles are estimates.** The kernel only stored bucket counts. p99 is interpolated inside the bucket it falls in. The precision is the width of that bucket.
- **The window is not the sample.** The collector still samples at `--interval-ms`. The "Window" control (30 s, 1 min, 2 min, ...) only decides how much history the graphs and the tables summarise.
- **Rules live entirely in user space.** A rule is "this metric, compared with a threshold, for N samples in a row." It fires after N bad samples and clears after two good ones, so a value wobbling around the line does not flap. Nothing in the kernel raises an alert.
- **A diagnosis is a ranked guess, and it says so.** For an incident it builds a baseline from the quiet samples before the spike, describes the histogram (tight, heavy tail, or two clusters), splits the second into on-CPU / runnable / blocked, lists which metric moved first, and scores hypotheses (CPU starvation, blocked in a syscall, a slower IPC path, faults, disk). Each hypothesis lists the numbers for it and the numbers against it. One-hertz aggregates can rank causes. They cannot prove one.

`gui/GUIDE.md` walks every tile and plot. `./run_ebpf.sh --demo` feeds the same screens with synthetic data when you cannot load eBPF.

---

## 7. Analysis

The questions below are answered from how the three IPC paths and the three workloads are written, and then checked against the measured run in `results/`. The bar charts are the shape the code leads you to expect. The numbers are in `results/SUMMARY.md` and `results/plots/`, and the three comparisons a presentation needs are quoted in section 7.4. `scripts/analyze.py` builds that summary from the JSON lines (syscalls per second, the five-bucket histogram, CPU, context switches, the syscall mix).

### 7.1 Which IPC mechanism makes the most system calls?

**The socket variants. Shared memory makes fewer, and the ones it does make are mostly `futex`.**

```text
System calls per update, consumer side. Bar length is the shape, not a count.

shm     ██
unix    ██████████
net     ███████████
```

Why, from the code:

- **UNIX and TCP sockets.** Every update crosses the kernel. The producer ends in a send (`sendto` / `write`), the consumer ends in a receive (`recvfrom` / `read`). That is at least one system call per message per side, no matter how fast the machine is. TCP does extra protocol work inside that call (checksums, the socket buffers, sometimes a wakeup of the peer), so the *duration* of each call is typically longer than the UNIX-socket call even when the *count* is similar. The count can also creep up if the consumer blocks in `poll` / `epoll_wait`, or if a large burst splits one logical update across more than one read.
- **Shared memory.** The packet is written into a mapped ring (`packets[BUFFER_LIMIT]`, 100 slots) that both processes already see. The kernel is not asked to copy the bytes. It is asked to synchronise: `pthread_mutex` and `pthread_cond` in `market-data/shm`. Those become `futex` only when the userspace lock actually has to wait or wake someone. When the buffer is flowing and the lock is free, many updates never enter the kernel at all.

So the ranking of *counts* should be net ≈ unix, both well above shm. The ranking of *time inside system calls* should put net first, because each TCP call does more, then unix, then shm. The `top_syscalls` field is the check: sockets are dominated by the send/recv family (and by `read` of the input file on the producer, which is buffered by `fgets`, so it is not one `read` per line). Shared memory is dominated by `futex`.

The producer of every variant also reads `updates.txt`. That file read is common to all three, so it does not explain the gap. The gap is the per-message hand-off.

### 7.2 Why shared memory does not look like the sockets

Same messages, different path through the kernel:

```mermaid
flowchart TB
  subgraph shm_path [shm]
    p1["producer writes the packet into the mapped ring"] --> f1["futex only if the consumer is not keeping up, or the lock is held"]
    f1 --> c1["consumer reads the packet from the same pages"]
  end
  subgraph sock_path [unix or TCP]
    p2["producer: send"] --> k["kernel copies into a socket buffer and wakes the peer"]
    k --> c2["consumer: recv copies it back out"]
  end
```

What the observer should show, side by side, for the same workload:

| Signal | shm | unix / net |
| --- | --- | --- |
| `read_operations` + `write_operations` on the consumer | about zero for the payload. The bytes never pass through a file descriptor. | about one operation per update |
| `read_bytes` / `write_bytes` | near zero, same reason | about `sizeof(packet)` per update |
| syscall mix | `futex` | `recvfrom` / `read` / `sendto` / `write` |
| long calls | a `futex` wait while the ring is empty or full. The off-CPU split for that time is **blocked**, not runnable. | a `recv` that waits for the next packet, also blocked; plus, on TCP, a bit more time on-CPU inside the call |
| context switches | one sleep/wake pair when the sides fall out of step, not one per byte | typically one wake-up per message, because the send is what makes the receiver runnable |

A long `futex` is not a slow kernel. It is the consumer (or the producer) parked until the other side signals the condition variable. Pair `syscall_duration_histogram` with `off_cpu_blocked_ms` versus `off_cpu_runnable_ms` before calling a long call "latency."

```text
Where a slow shm call spends its time. Shape only.

on CPU, inside the call     █
blocked, waiting for peer   ████████████████
runnable, waiting for a CPU ▏
```

If the runnable bar grows, the machine is short of CPUs (or the observer host is busy). If the blocked bar grows, the peer is late. Those are different bugs.

### 7.3 How the histogram changes from cpu-intensive to io-intensive

The histogram counts system calls, not user-space work. A process can be very busy and still have an empty histogram.

```text
cpu-intensive consumer. Few calls. The mass sits in the fast buckets.
The Collatz loop never enters the kernel.

<10us    ████████
<100us   ███
<1ms     █
<10ms    ▏
>=10ms   ▏

CPU utilisation   ████████████████████   close to one core
syscalls / s      ██                     only the IPC, between batches of math
```

```text
io-intensive consumer. A write and an fsync on every update.
fsync waits for the device, so the slow buckets fill in.

<10us    ██
<100us   ███
<1ms     ████
<10ms    ████████
>=10ms   ██████

CPU utilisation   ████                   much of the second is spent asleep in fsync
syscalls / s      ████████████           write + fsync + the IPC, per update
block I/O         ████████               requests show up in block_io_*
```

Why, from the code:

- **cpu-intensive.** `collatz_cpu_work()` runs a tight loop in user space (`COLLATZ_BATCH` seeds per message) on both sides. No file, no `fsync`. The kernel sees the process mostly when it does the IPC, and when the scheduler preempts it. `cpu_percent` is high. `syscall_count` is low. The histogram describes those few communication calls. Page faults appear at startup (the first touch of the hash map and the shared mapping) and then go quiet. Block I/O stays near zero.
- **io-intensive.** After the same IPC, the consumer formats a log line, `write`s it, and `fsync`s (`SYNC_INTERVAL` is 1, so every update). `fsync` does not return until the data is on stable storage, or at least until the kernel has finished the flush it asked for. That duration includes sleep, so it lands in the slow buckets (`<10ms` and `>=10ms`), and `block_io_requests` / `block_io_latency_histogram_us` become non-zero. `read_operations` on the producer and `write_operations` on the consumer jump. Major faults can appear if the log's pages are not cached; minor faults are still just the page cache doing its job.

market-data sits between them: no Collatz, no per-message `fsync`, so its histogram is the IPC itself. Use it as the baseline when comparing the other two.

```mermaid
flowchart LR
  msg["one update"] --> ipc["IPC cost<br/>all three workloads"]
  ipc --> cpuw["cpu-intensive adds<br/>user-space Collatz<br/>histogram barely moves"]
  ipc --> iow["io-intensive adds<br/>write + fsync<br/>histogram shifts right"]
  ipc --> mdw["market-data adds<br/>a hash-map update<br/>still the IPC histogram"]
```

A practical way to read a shift: if the *whole* histogram moves right, every call got slower (the machine, or the call itself, got heavier). If the fast buckets stay put and a few counts appear in `>=10ms`, those are tail events, not a new steady state. The dashboard's Latency tab says which of the two it is; the JSON histogram is enough to see it by eye.

### 7.4 The measured run

`results/SUMMARY.md` is every one of the 18 JSON files added up. These are the rows the three questions turn on. Rates are per second, averaged over the samples in that file.

**Which IPC makes the most system calls.** On market-data, the consumer:

| IPC | syscalls/s | what they are |
| --- | ---: | --- |
| shm | 42514 | `futex` 85%, `write` 15% |
| unix | 827347 | `recvfrom` 99% |
| net | 780977 | `recvfrom` 99% |

UNIX and TCP are the same order of magnitude, and both are about twenty times the shared-memory consumer. The producer side is the same story with `sendto` in place of `recvfrom` (unix 796129/s, net 418927/s, shm 44066/s, and shm is again mostly `futex`). Time inside those calls follows the count: on the socket consumers, `recvfrom` is about 99% of syscall time; on shm, `futex` is about 99%.

**Why shared memory looks different.** The shm consumer still does work (CPU about 40%, 23627 context switches per second, 205 ms per second waiting for a CPU). It just does not enter the kernel to copy the packet. The calls it does make are the lock. The socket consumers sit near 100% CPU and spend the second inside `recvfrom`.

**How the histogram moves from cpu-intensive to io-intensive.** The cpu-intensive shared-memory pair records 0 system calls per second and about 95–97% CPU: the Collatz loop stays in user space, and the lock is not waited on. Where the cpu-intensive consumer does call the kernel (TCP, 1071 calls/s), 90% of those calls are under 10 µs. The io-intensive consumers are a different shape. The shared-memory one does 1192 calls/s, split about a third under 10 µs, a third under 100 µs, and a third in the 1–10 ms bucket, and 98% of the time inside system calls is `fsync`. That run also records 11404 block requests and 876 ms per second off-CPU. The UNIX and TCP io-intensive consumers land in the same place: about a third of calls in the 1–10 ms bucket, and 99% of syscall time in `fsync`.

Two runs are empty and should be read as empty. `cpu-intensive` shared memory, both sides, really does not call the kernel. `io-intensive` net producer is 29 samples of zeros (no CPU, no calls, no RSS); the consumer of that pair is the one doing the `fsync`. Page faults are 0 in every sampled window. The first touch of a mapping happens before the first one-second sample, so this run does not show them.

`scripts/overhead.sh` adds the cost of watching (wall time with the observer attached and without it). `scripts/compare_tools.sh` puts the same PID under `strace -c` and `perf trace -s` and writes that to `run_output/`, not into `results/`. `strace` stops the process on every call, so its throughput is not comparable; that gap is the reason to use eBPF.

---

## 8. Extra features, as the assignment asks for them

Each line is something the required observer does not have to do. The "example" column is the field or event name to look up in a JSON line.

| Feature | Measured by | Example in the output | What it shows |
| --- | --- | --- | --- |
| CPU time and utilisation | `sched_switch` | `cpu_time_ms`, `cpu_percent` | how much of the second was real execution |
| Context switches and preemptions | `sched_switch` | `context_switches`, `preemptions` | how often the thread left the CPU |
| CPU migrations | `sched_migrate_task` | `cpu_migrations` | the thread changed core |
| Runnable delay | wakeup or preemption, until the next switch-in | `runnable_delay_ms`, `runnable_delay_histogram_us` | time spent ready, with no CPU |
| Off-CPU, split | state at switch-out | `off_cpu_blocked_ms`, `off_cpu_runnable_ms` | waiting for a resource versus waiting for a core |
| Page faults | user fault + `handle_mm_fault` | `minor_page_faults`, `major_page_faults` | cheap faults versus faults that touch storage |
| RSS | `rss_stat` on switch-out | `rss_bytes` | resident memory, a snapshot |
| I/O bytes and operations | read/write family, return value | `read_bytes`, `write_bytes`, `io_duration_histogram_us` | data that actually crossed a file descriptor |
| Block I/O latency | request pointer across insert, issue, complete | `block_io_requests`, `block_io_latency_histogram_us` | how long the device held the I/O |
| Thread lifecycle | fork and exit tracepoints, ring buffer | `"event":"thread_start"`, `"event":"thread_exit"` | threads coming and going, not just a count |
| Per-syscall breakdown | per `(pid, nr)` counters | `top_syscalls` | `futex` versus `recvfrom` versus `fsync` |
| Slowest call in the interval | per-nr maximum, reset every sample | `slowest_syscalls` | the one call that dominated that second |
| Latency alerts | ring buffer when duration ≥ `-a` us | `"event":"slow_syscall"` plus `runnable_delay_ms` on the surrounding sample | which call, how long, and whether the thread had been starved of CPU |
| Several processes | `filtered_pids` | `observer PID1 PID2` | producer and consumer in one file |
| Logging and options | user space | `-v`, `-vv`, `-q`, `-l`, `-i`, `-d`, `-o`, `-a` | interval, duration, output file, alert threshold, a separate diagnostic log |
| Ring buffers | `BPF_MAP_TYPE_RINGBUF` | `syscall_events`, `thread_events`, `page_fault_events` | individual events, not only counters |
| Overhead | `scripts/overhead.sh` | wall time, with and without the observer | what watching costs |
| Plots | `scripts/analyze.py` | `results/plots/*.png` | the histograms and the rates over time |
| Other tools | `scripts/compare_tools.sh` | `run_output/compare-<pid>-*.txt` | same PID under strace and perf |
| Dashboard | `gui/` | the tabs in section 6 | the same records, live, with rules and a written diagnosis |

Not built, on purpose:

- user-space stack traces on slow calls (`bpf_get_stack`)
- automatically following a whole process tree
- USDT / application-level metrics (message latency inside the workload, queue depth). The workloads are not modified, and those numbers cannot be reconstructed reliably from kernel events alone: shared memory never enters the kernel for the copy.

---

## 9. How the code is organised

```text
observer/
  bpf/            kernel programs, one file per probe group
    common.h      PID filter, histogram buckets, per-CPU map helper
    syscalls.c    the required observer, plus per-syscall tables and the slow-call ring
    sched.c       CPU, switches, runnable delay, off-CPU, migrations, threads
    io.c          bytes and operations
    page_faults.c minor / major
    blk.c         block I/O
    rss.c         resident pages
    observer.c    license and the knobs user space sets before load
  shared/         structs included by both sides, so the map layout cannot drift
  user/main.c     load, attach, sample, print JSON
gui/
  src/collector/  load the same programs, sample, watch processes by name
  src/data/       history, percentile estimates
  src/analysis/   rules, incidents, diagnosis, the report draft
  src/ui/         the window
scripts/          run_all, summarize, overhead, compare with strace and perf
```

Shared structs are plain arrays of 64-bit counters. Summing across CPUs and subtracting two snapshots are the same loop for every family (`read_percpu`, `sub_words`). Probe groups attach independently so one rejected program does not take the syscall histogram with it.

The command-line observer is C, libbpf, and eBPF, as the assignment requires. It does not read `/proc` for a metric the probes already collect.

---

## 10. How we used an LLM

We used a coding assistant (Cursor, with a large language model) as a pair programmer. It did not replace reading the kernel tracepoints or the assignment. The split below is accurate: the capture path was written by hand, with the model used in small, checked steps; the dashboard was drafted by the model and then read and corrected.

### The capture path: written by hand, with help on the hard steps

The kernel side has to be correct in a way a model cannot check for us. The verifier rejects programs for reasons that depend on this kernel, map sizes are real limits, and a wrong key (thread id versus process id, current PID versus the request pointer) silently counts the wrong thing.

The train of thought was:

1. Start from the six TODOs and nothing else. Enter saves a timestamp keyed by `pid_tgid`. Exit subtracts. The histogram bucket is a chain of comparisons. User space sums per-CPU values and subtracts the previous snapshot. Get one JSON line with the five required fields before adding any bonus metric.
2. Only then add one probe group at a time: scheduler, migrations, threads, I/O bytes, page faults, block I/O, RSS. Each group can fail to load on its own. That is also why a rejected group must not kill the others.
3. Use the model where the kernel API is awkward, not where the design is undecided. Typical questions: what `sched_switch` actually passes, why `block_rq_complete` does not run as the process that submitted the I/O, how `VM_FAULT_MAJOR` is reported from `handle_mm_fault`, why a per-CPU map value has to be read once per CPU. The answer was checked against the tracepoint and against a real attach, then rewritten so it matched this tree.
4. Refuse shortcuts the assignment forbids. RSS was the tempting one: `/proc/<pid>/stat` is a single read. The probe reads `mm->rss_stat` on the way out of `sched_switch` instead. The model was useful for the CO-RE read of that field. The decision not to use `/proc` in the observer was ours.
5. When a generated snippet counted the wrong thing (for example treating every off-CPU gap as runnable delay, or attributing a disk completion to whoever happened to be current), we deleted it. The scheduler state machine in section 5.1 is the corrected version: blocked and runnable are different, and a preempted thread has no wakeup.

So the model was a reference and a reviewer for the capture path. The enter/exit pairing, the bucket math, the per-CPU delta, and the decision of which tracepoint owns which metric were written and checked by hand.

### The dashboard: drafted by the model, then corrected

The dashboard consumes a record the observer already defined (`obs_interval`, `obs_event`). That made it a good fit for generation: the data shape was fixed, and the job was to present it.

The train of thought was:

1. Describe the record in writing first: which fields are per interval, which are snapshots, which events arrive on the ring buffer, which fields are missing when a probe group fails to load. Ask for a window a person can read if they know what a system call is and have never used a tracing tool.
2. Let the model draft the layout: one process, collector threads inside the GUI, a store of history, tabs for overview, latency, syscalls, scheduler, I/O, events, compare. Dear ImGui and ImPlot were chosen because they keep this a desktop C++ program next to the C observer, with no browser and no extra service.
3. Read the draft against the real fields and fix it. The corrections that mattered:
   - The model blurred "how often we sample" and "how much history the graph shows." Sampling stays `--interval-ms`. The window control only changes the display. A faster refresh that the collector is not producing is not more data.
   - Percentiles were presented as exact. They are interpolations inside a histogram bucket, and the UI now says so.
   - Panels claimed a metric whenever the field existed in the struct, even if that probe group had not loaded. A validity mask greys the panel out instead of drawing zeros that look like a quiet process.
   - The incident text was too confident. With one sample per second the code can rank "CPU starvation" against "blocked in a syscall." It cannot prove either. The diagnosis lists evidence for and against, and the headline is a guess.
   - RSS in the GUI falls back to `/proc` only when the memory probe is absent. The process picker and the thread count still use `/proc`, because those are UI concerns, not the graded metrics.
   - Alert rules were pulled back out of the kernel. The observer records what happened. The dashboard decides what is "too slow," so a threshold change does not require reloading a program.

4. Re-check the screens that share state: picking a target, freezing the plots, exporting the same window to CSV, jumping from an incident to the diff tab. A generated panel that looked right on its own was wrong when it disagreed with another tab about the same second.

The guide in `gui/GUIDE.md` was written so a reader can check the window without reading the C++. Where the guide and the code disagreed, the code won and the guide was updated.

---

## 11. Limits, said plainly

- CPU time is accounted at `sched_switch`. A thread that is never switched out reports that stretch on the next switch, not during it.
- RSS is approximate: the kernel batches those page counters per CPU, and we only refresh them when the thread is switched out.
- A system-call duration includes time the thread spent asleep. Read it next to the off-CPU split.
- Block completions that we cannot tie to an insert are dropped, not guessed.
- The programs were brought up on kernel 6.6. A probe this kernel does not have is skipped and named in the `start` line. The rest keep running.
- One sample per second cannot place a 50-microsecond spike inside the second. The ring buffer is there for the calls that cross the alert threshold; the histogram is there for the shape of the rest.
- The schematic charts in section 7 are the mechanism. The measured charts for the submitted run are `results/plots/`.

---

## 12. What to show in the short presentation

1. The picture in section 1: three ways to move one price update, and three things the consumer can do afterwards.
2. One JSON line, and the sentence "this is the last second, not the lifetime of the process."
3. Shared memory versus a socket on the syscall mix: `futex` against `recvfrom`, and almost no read/write bytes on the shm consumer.
4. The cpu-intensive histogram (sparse, fast, high CPU) next to the io-intensive histogram (mass moved into the slow buckets by `fsync`).
5. One slow-call event, and the off-CPU split that says whether that call was waiting for a peer or waiting for a CPU.
6. The dashboard only if there is time: the same records, plus a rule firing and the diagnosis refusing to be more sure than the data.
