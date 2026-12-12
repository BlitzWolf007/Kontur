project('kontur', 'c',
  version: '0.1',
  default_options: ['warning_level=2', 'c_std=gnu23'],
)

# Deps & tools
libbpf = dependency('libbpf')
libelf = dependency('libelf')
zlib = dependency('zlib')

bpftool = find_program('bpftool', '/usr/sbin/bpftool', '/usr/local/sbin/bpftool')
clang = find_program('clang')

# Shared headers
inc_shared = include_directories('shared')
shared_dir = meson.current_source_dir() / 'shared'

subdir('bpf')
subdir('user')
