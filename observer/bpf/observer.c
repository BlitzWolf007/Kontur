#include "common.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

const volatile bool track_all_pids = true;
kontur_filtered_pids_map_t filtered_pids SEC(".maps");
