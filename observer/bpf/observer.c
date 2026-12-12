#include "common.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

const volatile bool track_all_pids = true;
const volatile __u64 event_min_ns = 1000000; /* 1 ms */
const volatile bool emit_sched_events = false;
const volatile bool emit_io_events = false;
kontur_filtered_pids_map_t filtered_pids SEC(".maps");
