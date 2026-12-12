load("@rules_cc//cc:defs.bzl", "cc_library")

# The eBPF programs live in ../observer (shared with the C observer and its
# meson build). This exposes them to the GUI's Bazel workspace.
filegroup(
    name = "bpf_srcs",
    srcs = glob([
        "bpf/*.c",
        "bpf/*.h",
        "shared/*.h",
    ]),
    visibility = ["//visibility:public"],
)

# Headers shared between the BPF programs and userspace (stats structs).
filegroup(
    name = "shared_hdrs",
    srcs = glob(["shared/*.h"]),
    visibility = ["//visibility:public"],
)

cc_library(
    name = "shared",
    hdrs = glob(["shared/*.h"]),
    includes = ["shared"],
    visibility = ["//visibility:public"],
)
