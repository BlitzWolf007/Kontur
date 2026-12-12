load("@rules_cc//cc:defs.bzl", "cc_library")

# Dear ImGui core + GLFW/OpenGL3 backends. GLFW and GL come from the system.
cc_library(
    name = "imgui",
    srcs = [
        "imgui.cpp",
        "imgui_demo.cpp",
        "imgui_draw.cpp",
        "imgui_tables.cpp",
        "imgui_widgets.cpp",
        "backends/imgui_impl_glfw.cpp",
        "backends/imgui_impl_opengl3.cpp",
    ],
    hdrs = glob([
        "*.h",
        "backends/*.h",
    ]),
    copts = ["-w"],
    includes = [
        ".",
        "backends",
    ],
    linkopts = [
        "-lglfw",
        "-lGL",
    ],
    visibility = ["//visibility:public"],
)
