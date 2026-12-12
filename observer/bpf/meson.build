# 1. Generate vmlinux.h
vmlinux_h = custom_target(
  'vmlinux.h',
  output: 'vmlinux.h',
  command: [
    bpftool,
    'btf',
    'dump',
    'file',
    '/sys/kernel/btf/vmlinux',
    'format',
    'c',
  ],
  capture: true,
)

# 2. Compile BPF object
bpf_sources = [
  'observer.c',
  'syscalls.c',
  'sched.c',
  'io.c',
  'page_faults.c',
  'blk.c',
  'rss.c',
]

bpf_objs = []
foreach src : bpf_sources
  obj_name = src.replace('.c', '.part.o')
  bpf_objs += custom_target(
    obj_name,
    input: src,
    output: obj_name,
    depends: vmlinux_h,
    command: [
      clang,
      '-g',
      '-O2',
      '-target', 'bpf',
      '-D__TARGET_ARCH_x86',
      '-I', meson.current_build_dir(),
      '-I', meson.current_source_dir() / 'inc',
      '-I', shared_dir,
      '-c', '@INPUT@',
      '-o', '@OUTPUT@',
    ],
  )
endforeach

observer_bpf_o = custom_target(
  'observer_bpf_o',
  input: bpf_objs,
  output: 'observer.bpf.o',
  command: [bpftool, 'gen', 'object', '@OUTPUT@', '@INPUT@'],
)

# 3. Generate skeleton
observer_skel_h = custom_target(
  'observer_skel_h',
  input: observer_bpf_o,
  output: 'observer.skel.h',
  command: [bpftool, 'gen', 'skeleton', '@INPUT@'],
  capture: true,
)
