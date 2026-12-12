# Dashboard guide: what every part of the GUI shows

This explains the window top to bottom, assuming you know basic OS ideas (processes, threads, system calls) but have never used eBPF tools or latency dashboards. Everything here matches the code in `src/ui/panels.cpp` and `src/ui/main.cpp`.

---

## 0. The big picture

A producer sends market updates (`SYMBOL PRICE`) to a consumer. The **observer** (your friend's eBPF program) watches one process **from the kernel's point of view**, once per second, and answers: "what did this process do and wait for in the last second?"

The dashboard shows those once-per-second answers as graphs. It does **not** show prices. It shows *why a program is fast or slow*.

Data path:

```
kernel events -> eBPF programs -> BPF maps / ring buffers -> collector thread (inside this app) -> this GUI
```

Each second the collector reads the kernel counters and builds one **record** per watched process. A record holds counters, such as "12,000 syscalls this second", and **histograms**, which are explained next. The GUI keeps up to 1 hour of records per process.

### Words you need

| Term | Meaning |
|---|---|
| **Interval** | One sampling period (1 second). Almost every number is "what happened during this interval". |
| **System call (syscall)** | A request from the program to the kernel, such as `read`, `write`, `recvfrom`, `futex`. Each one costs time. |
| **Syscall duration** | Time from entering the syscall to returning. It **includes time spent blocked** (for example waiting for data to arrive), not just CPU work. |
| **Histogram bucket** | Instead of storing every duration, the kernel counts how many fell into ranges: <1us, <2us, <5us, <10us, <20us, <50us, <100us ... up to <10s, plus an overflow bucket. Steps are 1-2-5 per decade. |
| **Percentile (p50, p99, p99.9)** | p99 = "99% of events were faster than this". p50 is the typical case. p99 and p99.9 are the **tail**, which matters most in trading. |
| **Runnable** | A thread that is ready to run but has no CPU yet (the scheduler has not picked it). Time here is "waiting for a CPU". |
| **Blocked** | A thread that cannot run because it waits for something (data, a lock, disk). Normal for a consumer waiting for the next update. |
| **Off-CPU** | Any time a thread is switched out. It is the sum of runnable time and blocked time. |
| **Context switch** | The CPU stops running one thread and runs another. Many of them mean the program is constantly sleeping and waking up. |
| **CPU migration** | A thread moved to a different CPU core. This loses warm caches and adds a little latency. |
| **Page fault** | The program touched memory the kernel had not mapped yet. *Minor* = fixed quickly in memory. *Major* = needed disk I/O (slow). |
| **RSS** | Resident set size: how much real RAM the process currently uses. |
| **Valid mask** | The observer announces which metrics it really collects. If it doesn't report one, the matching panel shows "not reported by the observer yet" and the KPI tile shows `n/a` in grey. |

### The percentile caveat

Percentiles here are **estimates**. The observer only gives bucket counts, so the GUI interpolates inside the bucket where the percentile falls. Precision is limited to the bucket width. If the answer falls in the overflow bucket (>10s), the GUI shows the bucket's lower bound.

---

## 1. Top bar (always visible)

### Status line (first line)

| Text | Meaning |
|---|---|
| **LIVE eBPF - U/N probe groups, T targets** (green / yellow) | The eBPF programs are attached and measuring. Yellow means some probe group was rejected by the kernel: its panels are greyed out (reason in the Targets tab). |
| **DEMO - synthetic data** (yellow) | Started with `--demo`: fake processes, nothing real is measured. |
| **LOADING eBPF programs...** (orange) | The collector is loading the programs into the kernel (takes a moment). |
| **NO PERMISSION - eBPF could not be loaded** (red) | Missing `CAP_BPF` / `CAP_PERFMON`. Start via `./run_ebpf.sh` or use `--demo`. |
| **STALE - collector silent for X s** (red) | Nothing was sampled for more than 3 s: the collector hung. |

Next to it, in grey:

- **records**: interval records read since start (one per process per second).
- **events**: thread start/exit events read.
- **lost**: records that got overwritten or torn before the GUI read them. It should stay 0. It can rise if the GUI is paused for too long or the machine is overloaded.
- **restarts**: how many times the observer was restarted. When it happens, the GUI clears its history and starts fresh.

### Plain-language status (below the status line)

One sentence, coloured by the worst state, built from the Incidents machinery:

- green: "Everything looks healthy: 4 targets reporting, no active alerts."
- amber / red: "2 of 4 targets need attention: md-net-consumer: critical, CPU starvation (likely); ..."
- grey: the observer is silent or not started.

Details per target are in the **Incidents** tab. The rules badge next to the status line opens that tab.

### Controls (second line)

- **Target**: which process the single-process tabs (Overview, Latency, Syscalls, Scheduler & memory, I/O, Events) show. The entry reads `label comm [pid]`, for example `market-data/net md-net-consumer [41003]`. The **Compare** tab has its own checkboxes and ignores this.
- **Window**: how much history is displayed and aggregated: 30 s, 1 min, 2 min (default), 5 min, 10 min, 30 min. It affects plots **and** every summary computed "over the window" (the Latency tab's histogram and CDF, the Syscalls table, the Compare table, CSV export).
- **Update** (slider + `-` / `+` buttons, like btop): how often the GUI **collects** new records and refreshes the plots. Default **1000 ms**. Range 50–5000 ms (log scale). `-` makes it faster, `+` makes it slower.
  - This only changes the **GUI**. It does **not** change how often the kernel counters are sampled (that is `--interval-ms`).
  - If the collector still samples once a second, setting Update to 100 ms just means you check ten times and only get new data once.
  - To actually get denser samples, start with e.g. `./run_ebpf.sh --interval-ms 100`.
- **Freeze**: stops reading new data so you can study the screen.
  - The plots stop following "now", so you can pan and zoom them freely.
  - The collector keeps sampling; new records queue up (up to 20,000) and appear when you unfreeze.
- **Export CSV**: writes `obs_export_<pid>.csv` in the folder you launched the GUI from, for the selected target and current window. A message next to the button shows the row count. Columns: `wall_ts_s, pid, syscalls, errors, p50_ns, p99_ns, p999_ns, cpu_percent, ctx_switches, runnable_delay_ns, rss_bytes, page_faults_minor, page_faults_major, read_bytes, write_bytes`.
- **ImPlot demo**: opens the plotting library's own demo window. It is only useful for developers, so ignore it.
- **Rules badge** (next to the status line): green "rules OK", amber "N warnings" or red "N CRITICAL". Click it to open the Rules tab (section 9).
- **Thresholds (collapsible)**: two sliders, both in microseconds, log scale.
  - **warn**: syscall p99 at or above this turns the p99 tile **amber**.
  - **crit**: at or above this turns it **red**.
  - The p99.9 tile uses **2x** these values, because the tail is naturally larger.
  - They are also drawn as horizontal amber and red lines on the "Syscall latency percentiles" plot.
  - Defaults: 1000 us (1 ms) and 10000 us (10 ms). Tune them to what "too slow" means for your demo.
- When frozen, a yellow banner reminds you.

### How to use any plot

- **Mouse wheel**: zoom. **Left-drag**: pan. **Double-click**: reset the view.
- **Right-drag**: draw a box to zoom into.
- **Right-click**: ImPlot's menu (axis options, legend placement, and so on).
- **Click a legend entry**: hide or show that line.
- All **time plots share one X axis** (zoom one and the others follow). The axis shows **seconds ago** (`now`, `-30s`, `-1.5m`).
- When **not frozen** the X axis snaps back to "last N seconds" every frame, so manual zoom only sticks while frozen. Y axes auto-fit.
- Hover to see exact values.

---

## 2. Tab: Overview

The "is everything OK?" screen. It always shows the **selected target**.

### KPI tiles (8 tiles, 2 rows of 4)

Each tile shows the **latest interval** (the last second) as a big number. Most also show a **sparkline**, a tiny trend over the chosen window. Colours: green = fine, amber = watch it, red = problem, blue = neutral info, grey `n/a` = not reported.

| Tile | What it is | Colour rule |
|---|---|---|
| **Syscalls / s** | Completed syscalls in the last second divided by the interval length. | Blue. |
| **Syscall latency p50** | The median syscall duration this second (bucket estimate). | Blue. No sparkline. |
| **Syscall latency p99** | 99% of syscalls were faster than this. | Green below `warn`, amber from `warn`, red from `crit`. |
| **Syscall latency p99.9** | The extreme tail. | Same, with thresholds doubled. No sparkline. |
| **Syscall error rate** | `errors / syscalls` as a percentage. An error is a syscall that returned a negative value. | Amber from 1%, red from 5%. |
| **CPU utilisation** | CPU time used divided by wall time. 100% = one full core. It can exceed 100% for multi-threaded processes. | Amber from 70%, red from 95%. |
| **Time waiting for a CPU (runnable)** | Percent of the second that threads spent ready but not running. Summed over threads. | Amber from 1%, red from 5%. |
| **Context switches / s** | How often threads were switched out. | Blue. |

The line under the tiles repeats the percentile caveat.

### Syscall latency heatmap

- **X axis**: time, one column per second.
- **Y axis**: latency buckets, **fast at the bottom, slow at the top**. Labels mark each decade: `<1us`, `<10us`, `<100us`, `<1ms`, `<10ms`, `<100ms`, `<1s`, `<10s`. Between two labels are 3 rows (the 1, 2, 5 steps).
- **Colour**: how many syscalls fell in that bucket that second, on a log scale (`log10(1 + count)`). The scale on the right goes from dark purple (zero) to yellow (the most).

How to read it:

- A solid horizontal band is your "normal" latency.
- **The band moving up** means the typical latency got worse (a regime change).
- **Lone bright dots high above the band** are tail events: a few slow syscalls.
- Because colour is a count, a burst of traffic also makes colours brighter even if latency didn't change. Compare with the "Syscalls per second" plot to tell the two apart.

### Syscalls per second

- Filled blue area plus line: syscalls completed per second.
- Orange line `errors/s`: failing syscalls per second.
- Vertical markers (appear only if there are events):
  - **grey lines** = thread start or exit;
  - **amber / magenta lines** = a rule fired (warn / crit), see the Rules tab;
  - **yellow line** = the event or rule-log row you selected.

### Syscall latency percentiles

Three lines on a **log Y axis** (microseconds): **p50**, **p99**, **p99.9** per second. The horizontal amber and red lines are your `warn` and `crit` thresholds. If the p99 line crosses red, the tile turns red. The gap between p50 and p99.9 is your **jitter**: a narrow gap means predictable, a wide one means erratic.

### CPU % and runnable wait %

Only shown if CPU is reported.

- `cpu %`: utilisation.
- `waiting for CPU %`: share of time ready-but-not-running. If CPU is high **and** this rises, the process is starved by other work on the machine.

---

## 3. Tab: Latency

A deeper look at **one kind of duration**. Pick it with the **Distribution** dropdown:

1. **Syscall duration**: entry to exit of a syscall.
2. **Runnable delay (waiting for CPU)**: how long a ready thread waited for a core.
3. **Off-CPU duration**: how long a thread was switched out each time.
4. **I/O operation duration**: read/write operations.
5. **Page-fault duration**: how long fault handling took.
6. **Block I/O latency**: disk request issue to completion.

Entries the observer doesn't report are greyed out.

Panels, in order:

1. **Heatmap**: same as on the Overview, but for the chosen kind.
2. **Percentiles over time**: p50, p99, p99.9 per second, in microseconds, log scale. Event markers are drawn as well.
3. **Summary line**:
   - the total number of events in the window;
   - the window's p50, p99, p99.9;
   - "max bucket < X": the upper edge of the slowest non-empty bucket, which is a ceiling on the worst event seen.
4. **Distribution (window)**: a bar chart of counts per bucket summed over the whole window (log count axis). Each bar is one bucket and the labels mark decades. A tall block on the left with a thin trail on the right is the usual shape: most events fast, a few slow.
5. **Cumulative distribution (CDF)**: X is latency in microseconds (log), Y is "fraction of events at or below this latency".
   - A curve that rises **early and steeply** means fast and consistent.
   - A long **tail creeping to the right** means outliers.
   - The amber and red horizontal lines mark 0.99 and 0.999. Where the curve crosses them on the X axis is the p99 and p99.9.

---

## 4. Tab: Syscalls

Which syscalls the process makes and what they cost, **summed over the window**. The data comes from the per-syscall "top rows" that the observer reports each interval. The percentages are therefore shares of the rows reported, not necessarily of every syscall that ever happened.

### Table

Click a header to sort (default: total time, descending).

| Column | Meaning |
|---|---|
| **syscall** | Name and number (x86_64), for example `futex (202)`. |
| **calls** | How many calls. |
| **count %** | Share of all calls in the table. |
| **total time** | Sum of the durations of all those calls. |
| **time %** | Share of total time. |
| **avg** | `total time / calls`. |
| **max** | The slowest single call seen in the window. |

### Bar chart: "Count share vs time share"

For the top 8 syscalls (by total time): one bar for **% of calls**, one for **% of time**.

- Very frequent but cheap calls show a long **calls** bar and short **time** bar.
- Rare but blocking calls show the opposite. The classic case is `futex` or `epoll_wait`: the thread is waiting, so duration is large even though little CPU work happens.
- That is why the two shares are shown side by side: **call count alone is a misleading way to judge cost**.

---

## 5. Tab: Scheduler & memory

All about CPU and memory behaviour of the selected target. Each plot appears only if the observer reports that metric.

1. **CPU utilisation (% of one core)**: filled area plus line.
2. **Context switches and migrations per second**: two lines. A rise in both often accompanies CPU contention. Event markers are drawn as well.
3. **Off-CPU time (ms per second, summed over threads)**: a stacked chart answering "why was I not running?"
   - **Bottom area, blocked**: waiting for data, a lock, or I/O. For a consumer this is often normal (nothing to process yet).
   - **Top area, runnable**: ready to run but waiting for a CPU. This is the one that signals scheduling or contention trouble.
   - Because it sums over threads, the total can exceed 1000 ms/s.
4. **Runnable delay (ms per second)**: the same runnable component on its own, as a line.
5. **Page faults per second**: **minor** (cheap, memory-only) and **major** (disk I/O) lines. A spike right after a program starts is normal, because memory is being touched for the first time. Faults later in steady state are a warning.
6. **Resident memory (RSS)** in MB: real RAM in use. A steady climb suggests a leak or growing buffers.

---

## 6. Tab: I/O

Data moved through read/write-style operations and block devices.

1. **Throughput (KB/s)**: `read` and `write` lines (bytes per second).
2. **Operations per second**: read ops, write ops, and `errors` (failed operations).
3. **Average bytes per I/O operation**: `bytes / operations`. Low values (tens of bytes per call) mean lots of system-call overhead for little data, which is typical of per-message sockets. Larger values mean batching.
4. **Block-device requests per second**: requests to the disk. In this workload they appear mainly when the producer reads `updates.txt` at start-up.

The **shm** variant shows almost no read/write operations: data moves through shared memory, not through syscalls. That is expected.

---

## 7. Tab: Events

A log of discrete events from the kernel ring buffers: `thread_start` / `thread_exit`, `slow_syscall` (which syscall, how long; threshold `--slow-us`, default 1000 us) and `page_fault` / `major_fault` (handling time). At most 200 slow-call/fault events per second are kept. Newest first. Alerts are **not** here: all alerts are built in the GUI by the Rules engine (tab 11).

- **Only selected target** (checkbox): filter by the Target dropdown, or show everything.
- **Clear highlight**: removes the yellow marker.
- **Click a row**: highlights that moment as a **yellow vertical line** on the time plots.

| Column | Meaning |
|---|---|
| **when** | How many seconds ago (clickable). |
| **pid** | Process id. |
| **type** | `thread_start` or `thread_exit`. |
| **tid** | Thread id. |

---

## 8. Tab: Compare (and the report draft)

Overlay several processes to answer questions like "shm vs unix vs net consumer". It uses its own selection and ignores the Target dropdown.

- **Checkboxes**, one per process seen so far. Tick at least one.
- **Plots** (each line is one selected process; all use the same window and linked time axis):
  1. **Syscalls per second** (log Y).
  2. **Syscall p99 latency (us)** (log Y).
  3. **CPU %**.
  4. **Context switches per second** (log Y).
  5. **Runnable wait (% of time)**.
- **Syscall latency CDF (window)**: one curve per process. The curve that is further **left and steeper** has lower and more consistent latency.
- **Window summary table**:

| Column | Meaning |
|---|---|
| **target** | Process label. |
| **syscalls/s** | Average over the window. |
| **errors %** | Failed syscalls as a share of all. |
| **p50 / p99 / p99.9** | Estimated from the window's combined histogram. |
| **CPU %** | Average utilisation. |
| **ctx sw/s** | Average context switches per second. |
| **syscall time % of wall** | Total syscall duration divided by wall time. It includes time spent **blocked inside** syscalls, so it is **not** CPU cost. A process blocked in `futex` waiting for data can show a high value while doing nothing. |

If a metric isn't reported for a process, that process is skipped in that plot.

### Report draft (bottom of the tab)

Open **Report draft (markdown for REPORT.md)**, tick the targets you want, press **Generate**. You get a markdown draft with: a per-target table; which IPC makes the most syscalls and why (from the measured syscall mix); why shm differs; the cpu-intensive vs io-intensive histogram comparison (needs both selected, otherwise it shows the shape per target); the five assignment buckets per target; and every incident of the session. **Copy to clipboard** or **Save as report_draft.md**. Every claim is printed next to its numbers; check it before pasting. Statements that need data you did not select (for example no shm target) say so instead of guessing.

---

## 9. Tab: Incidents (what happened and why)

Rules (tab 11) decide **when** something is wrong. Incidents explain **what happened**.

### Status now

One row per target: state (OK / WARN / CRIT / SILENT), a plain sentence about what is going on, and the current p99, calls/s, CPU % and "waiting for CPU" %. Click a row to select that target and open its latest incident card.

### What is an incident?

All alerts of one target that belong together. It starts when the first rule fires. Rules that fire within 30 s of the previous one join the same incident; it ends when every rule has cleared. A rule that was already active for a long time (for example a chronic "I/O errors" warning) does not swallow a new, unrelated problem: that starts a new incident. If the same target flaps back within 10 s, the old incident continues.

### The incident card

| Section | What it tells you |
|---|---|
| **What happened** | One sentence with the most likely cause and the key numbers, then a few bullets (what moved first, how the latency distribution changed, where the thread time went). |
| **Rules that fired** | Every rule that was part of it: level, how many seconds after the start it fired, its peak value, whether it is still active. |
| **Most likely causes** | A ranked board of causes. Each has a bar (0 to 1), a verdict (**likely** from 0.55, **possible** from 0.25, **unlikely**, **ruled out**) and evidence in two colours: green "+ for" and red "- against". Causes the observer cannot measure are listed as "cannot judge". |
| **Where did the time go?** | Two stacked bars, **normal** versus **worst second**. Each thread has 1 s per second; the bar splits it into running (green), waiting for a CPU (red), blocked (blue) and sleeping/other (grey). Hover for exact numbers and the time inside syscalls (which overlaps the groups). |
| **Shape of the latency distribution** | **Tight** (all calls alike), **Heavy tail** (rare slow calls) or **Two clusters** (a fast path and a slow path), for normal and for the worst second, plus whether it was a *tail event* (typical call unchanged) or the *whole distribution shifted* (everything slower). |
| **What changed** | The metrics that changed most between normal and the worst second. |

Buttons: **Mark on plots** (yellow line at the incident start), **Copy as text** (markdown for your report), **Open normal-vs-worst in Diff tab**.

### How the diagnosis works (and its limits)

- **Normal** = the median of each metric over up to 60 s that ended 12 s before the incident started (median, not mean, so an earlier incident does not drag "normal" up). It needs about 20 s of history; before that the card says so.
- **Worst second** = the second where the main alert's metric was most extreme.
- **What moved first** = for 14 key metrics, the first second where the value left its normal range for two seconds in a row (far outside normal in absolute terms and at least 50% different). Metrics that changed in the same second are grouped, because 1 s sampling cannot tell their order.
- **Causes** are plain rules over kernel metrics: CPU starvation (runnable wait, context switches, migrations), blocked on an external wait (slow call is futex/epoll/recv, CPU wait low), failing syscalls, memory pressure, slow disk, CPU-bound work, traffic surge, stall or hang. They show the numbers they used. They are evidence-based guesses, not proof, and cannot name a thread, lock owner or remote peer.

---

## 10. Tab: Diff (any two moments side by side)

Pick a target and two moments: **A** (reference) and **B** (the moment you care about). Each moment is a centre ("N s ago") and a width; metrics are averaged over it. The table shows every comparable metric for A and B and the change in %. Colours: grey < 50%, amber from 50%, red from 200% or "new" (it was 0 before).

- **A = 1 min ago, B = now**: the default.
- **B = selected event**: use the yellow line chosen in Events / Rules / Incidents.
- **Use the newest incident**: A = the normal period, B = the worst second.
- **always the newest data**: B follows the newest samples.
- **hide metrics that changed less than 10%** and **sort by size of change** keep the table short.

---

## 11. Tab: Rules (all alerting happens here)

The observer never raises alerts. It only publishes measurements; every alert is built and checked in the GUI from those records. An alert that fires carries an **evidence snapshot** (p99, calls over 10 ms, slowest syscall of the second, CPU, runnable wait, context switches, errors, RSS) and a heuristic **likely cause**, so the log explains itself.

Rules turn "I should keep staring at the graphs" into "tell me when something goes wrong". They are separate from the `warn` / `crit` colour sliders in the top bar (those only colour the p99 tiles).

### The idea in one sentence

> If **metric** is **above/below** **threshold** for **N samples in a row**, raise a **warn** or **crit** alert for **this target** (or all targets).

### The badge in the top bar

A small button next to the status line: green **rules OK**, amber **N warnings**, or red **N CRITICAL, M warn**. Click it to jump to the Rules tab.

### Life of an alert

1. Every new sample is checked against every enabled rule.
2. If the condition holds for **N consecutive samples** ("for N samples"), the rule **FIRES**. One log line is written, the alert appears under "Active alerts", and a vertical marker is drawn on the time plots (amber = warn, magenta = crit).
3. When the condition is false for **2 consecutive samples**, the rule **CLEARS** and a second log line is written. Waiting for 2 good samples (hysteresis) stops a value that hovers at the threshold from flapping on and off.
4. Rules never repeat: a rule that is already active does not fire again until it clears.

### Buttons

- **Add rule**: creates a new rule (p99 > 1000 us, warn) for you to edit.
- **Restore defaults**: replaces all rules with the built-in set (see below).
- **Save now**: writes `obs_rules.cfg`. Rules are also **saved automatically** when you stop editing, and **loaded automatically** at start.
- **Reload from file**: re-reads `obs_rules.cfg` (you can hand-edit it; one rule per line).
- **Write log file** (checkbox): also append every fire/clear to `obs_rules.log` (for live data only, so replayed history is not logged twice).

### Active alerts table

Level, rule, target, when it started, current value and peak value, plus the sentence the log wrote.

### Rules table (editable)

| Column | Meaning |
|---|---|
| **on** | Disable a rule without deleting it. |
| **name** | Free text shown in the log. |
| **metric** | What to measure (list below). Hover for an explanation. |
| **if** | `>` fires when the value is above the threshold, `<` when below. |
| **threshold** | In the metric's unit (hover to see it). |
| **level** | `warn` (amber) or `crit` (red). Use two rules for two levels. |
| **for N samples** | How many samples in a row the condition must hold. With a 1 s observer, N = 3 means "for 3 seconds". |
| **applies to** | All targets, or one specific process. |
| **x** | Delete the rule. |

### Metrics you can use

Per-process (checked on each new record):

- **Latency**: p50 / p99 / p99.9 (us), jitter ratio (p99.9 / p50), **share of calls >= 1 ms**, **share of calls >= 10 ms**, **calls >= 10 ms per second**, **slowest single syscall** (us, from the per-syscall table).
- **Throughput and errors**: syscalls/s, error rate (%), errors/s, time spent inside syscalls (%), **observer data loss per second** (unmatched exits + failed starts: the observer missed events).
- **CPU and scheduler**: CPU utilisation (%), **CPU per thread** (100 = every thread pinned busy), time waiting for a CPU (%), runnable delay p99, **blocked off-CPU time** (%), context switches/s, CPU migrations/s.
- **Memory**: RSS (MB), **RSS growth in MB/min** (slope over the last 30-60 samples, catches leaks), major / minor page faults per second.
- **I/O**: throughput (MB/s), I/O errors/s, I/O operation latency p99, block I/O latency p99.
- **Threads**: threads alive (use `<` to catch a thread dying), thread churn per second.
- **vs trailing average** (syscalls/s, p99, context switches, CPU): current value divided by the mean of the previous 60 samples (needs 10+). `3` means "three times the usual" and `0.3` with `<` means "collapsed to 30%". These adapt to each process's normal level, so you do not have to guess an absolute number.

Per-target, time driven (checked twice per second):

- **Target silent**: seconds since that target's last record. Catches a hung or dead process.

Observer link (global, checked twice per second):

- **Observer silence** (heartbeat age, seconds): the observer stopped publishing.
- **Records lost**: the GUI failed to read records in time.

If the observer doesn't report a metric (its `valid_mask` bit is clear), rules on it are silently skipped.

### Default rules

About 30 rules ship by default, one or more per scenario:

| Scenario | Rules (level) |
|---|---|
| Latency | p99 > 1 ms (warn) and > 10 ms (crit); p99.9 > 10 ms (crit); jitter > 150x (warn); calls >= 1 ms > 1% (warn); calls >= 10 ms > 0.1% (warn) and > 1% (crit); any single call > 50 ms (warn); p99 > 3x own baseline (warn) |
| Throughput and errors | error rate > 1% (warn) / > 5% (crit); syscall rate > 2.5x baseline (warn); throughput collapse, rate < 0.3x baseline for 3 samples (crit); observer missing events (warn) |
| CPU and scheduler | waiting for CPU > 1% (warn) / > 5% (crit); runnable p99 > 2 ms (warn); threads pinned > 95% CPU for 10 samples (warn); context-switch storm > 2.5x baseline (warn); migrations > 500/s (warn) |
| Memory | major page faults in steady state (warn); RSS growth > 50 MB/min (warn); RSS > 4 GB (crit) |
| I/O | I/O errors > 5/s (warn); block I/O p99 > 50 ms (warn) |
| Threads | thread churn > 5/s (warn) |
| Health | target silent > 5 s (crit); observer silent > 3 s (crit); records lost (warn) |

Rules that need a metric the observer doesn't report are skipped. Everything is editable in the table above; `Restore defaults` brings this set back. If you have an older `obs_rules.cfg`, it is renamed to `obs_rules.cfg.old` and the new defaults are written.

### Rule log

Newest first, with filters (fired, cleared, warn, crit, only the selected target). Click a row to draw a **yellow line** at that moment on the time plots. The same text goes to `obs_rules.log`, e.g.:

    2026-12-12 13:18:46 FIRED   WARN [p99 syscall latency high] md-shm-consumer (41001): Syscall latency p99 = 2017 us > 1000 us (held 2 samples) | p99 2.02ms, 5 calls/s >=10ms, slowest futex 18.8ms, CPU 33%, runnable 1.5%, ctx 1011/s, RSS 10 MB; likely cause: CPU starvation (threads ready but no core)
    2026-12-12 13:18:54 CLEARED WARN [p99 syscall latency high] md-shm-consumer (41001): Syscall latency p99 back to 85.31 us (threshold > 1000); peak was 3818, lasted 8s

Tip: with `--demo`, watch the rules fire during the burst and CPU-starvation windows. To reach them quickly add `--phase 60` (it jumps into the 90 s script at second 60).

---

## 11b. Tab: Targets (what is being observed)

- **Data source**: live eBPF or demo, and why it is not running if it is not (for example missing privileges, with the fix).
- **Probe table**: each probe group (syscalls, scheduler, migrations, threads, io, pagefaults, blockio) shows *attached* or *unavailable*; hover or read below for the kernel's message. One failed group only greys out its own panels.
- **Observed processes**: pid, name, label, role, state (*arming*, *measuring*, *exited*), samples. `remove` stops observing it.
- **Watch by process name**: every process whose name starts with the text is added automatically (rescanned every 2 s). Same as `--comm`.
- **Add a process**: pick from the live process list, optionally give a label and a role (producer / consumer; `auto` guesses from names containing "producer"/"consumer"), press *Add selected*.
- **Restart collector** reloads the probes and clears the history.

---

## 12. What the demo data is simulating

When you run `./run_ebpf.sh --demo` you see four fake processes, so you can learn the screens before real data exists:

| Process | Behaviour |
|---|---|
| `md-shm-consumer` | Few syscalls (about 2.5K/s), almost all `futex`. Very low latency. |
| `md-unix-consumer` | About 42K syscalls/s (`recvfrom`, `epoll_wait`, `futex`, `read`). |
| `md-net-consumer` | About 31K/s, with slower syscalls (TCP). |
| `md-net-producer` | About 29K/s, mostly `sendto`. |

A **90-second script** repeats:

- **seconds 40 to 52**: a burst, with 3x syscalls and a longer tail.
- **seconds 65 to 73**: CPU starvation. Runnable delay jumps, context switches multiply, slow-call and CPU-wait rules fire, and p99 climbs into the milliseconds.
- **first 4 live seconds**: start-up page faults, extra block I/O on the producer, thread start events.

Try these: watch the heatmap during the starvation window and see the band lift; click a row in the **Rules** log or open the card in **Incidents** to find that same moment on the plots; go to **Compare**, tick all consumers, and read the CDF to see why shm is fastest. `./run_ebpf.sh --demo --required-only` mimics an observer that only has the required syscall metrics, so you can see which panels grey out.

The numbers are invented to look plausible. They only show how the screens behave, not real measurements.

---

## 13. Quick reading cheat-sheet

| You see... | It probably means... |
|---|---|
| p99 tile red, CPU % high, runnable % high | The process is starved of CPU by other work. |
| p99 red, runnable % near 0, one syscall dominates "time %" | The process is waiting on something external (a socket, a lock). |
| Many syscalls/s, tiny bytes per op | Per-message syscalls. Batching or shared memory would help. |
| Context switches and migrations spike together | Threads are being shuffled between cores. Look at pinning and priorities. |
| Page-fault spike at start, then flat | Normal warm-up. |
| Page-fault major line nonzero in steady state | Memory is being pushed to disk. |
| Heatmap band lifts for several seconds | Genuine latency regime change. Check the Events tab and the Scheduler tab. |
| Lone bright dots high above the band | Rare outliers (the tail). Check the Rules log (the alert text names the slowest syscall). |
| Whole GUI shows `n/a` or grey text | The observer doesn't report those metrics yet. Check the valid mask. |
