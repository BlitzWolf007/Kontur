project('kontur', 'c',
  version: '0.1',
  default_options: ['warning_level=2', 'c_std=gnu11'],
)

# Deps & tools
libbpf = dependency('libbpf')
libelf = dependency('libelf')
zlib = dependency('zlib')

# Ubuntu's /usr/sbin/bpftool is a wrapper that fails on kernels without a matching
# linux-tools package (WSL); prefer the real binary when it is installed.
real_bpftool = run_command('sh', '-c', 'ls /usr/lib/linux-tools/*/bpftool 2>/dev/null | tail -n1', check: false).stdout().strip()
if real_bpftool != ''
  bpftool = find_program(real_bpftool)
else
  bpftool = find_program('bpftool', '/usr/sbin/bpftool', '/usr/local/sbin/bpftool')
endif
clang = find_program('clang')

# Shared headers
inc_shared = include_directories('shared')
shared_dir = meson.current_source_dir() / 'shared'

subdir('bpf')
subdir('user')
