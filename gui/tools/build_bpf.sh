#!/bin/bash
# Build the observer's BPF programs and generate a libbpf skeleton header.
#
#   build_bpf.sh OUT_SKELETON_H SOURCE...
#
# SOURCE are the observer/bpf/*.c files (plus the headers they include, which
# are only used to locate the include directories). Needs: clang (with the BPF
# target), the real bpftool (not Ubuntu's linux-tools wrapper), BTF in
# /sys/kernel/btf/vmlinux, and libbpf-dev headers.
set -euo pipefail

out=$1
shift

# ---- find tools -----------------------------------------------------------
find_bpftool() {
	local c
	for c in "${BPFTOOL:-}" /usr/lib/linux-tools/*/bpftool /usr/local/sbin/bpftool \
		/usr/local/bin/bpftool /usr/sbin/bpftool "$(command -v bpftool || true)"; do
		[ -n "$c" ] && [ -x "$c" ] || continue
		# Ubuntu's /usr/sbin/bpftool is a wrapper that fails on the WSL kernel.
		if "$c" version 2>/dev/null | grep -q '^\(\*\*\*\)\?bpftool v'; then
			echo "$c"
			return 0
		fi
	done
	return 1
}

bpftool=$(find_bpftool) || {
	echo "build_bpf.sh: no working bpftool found." >&2
	echo "  Install: sudo apt install linux-tools-common linux-tools-generic bpftool" >&2
	echo "  (on WSL the real binary is /usr/lib/linux-tools/*/bpftool) or set BPFTOOL=/path." >&2
	exit 1
}
command -v clang >/dev/null || { echo "build_bpf.sh: clang not found (apt install clang llvm)" >&2; exit 1; }
[ -r /sys/kernel/btf/vmlinux ] || { echo "build_bpf.sh: /sys/kernel/btf/vmlinux missing (kernel without BTF)" >&2; exit 1; }

# ---- locate sources and include dirs ---------------------------------------
bpf_dir=""
shared_dir=""
srcs=()
for f in "$@"; do
	case "$f" in
	*/bpf/common.h) bpf_dir=$(dirname "$f") ;;
	*/shared/hist.h) shared_dir=$(dirname "$f") ;;
	*/bpf/observer.c) srcs=("$f" "${srcs[@]}") ;;  # defines the shared map/rodata: must be linked first
	*/bpf/*.c) srcs+=("$f") ;;
	esac
done
[ -n "$bpf_dir" ] && [ -n "$shared_dir" ] && [ ${#srcs[@]} -gt 0 ] || {
	echo "build_bpf.sh: sources not found in arguments" >&2
	exit 1
}

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# ---- vmlinux.h (kernel types; CO-RE makes the result portable) --------------
"$bpftool" btf dump file /sys/kernel/btf/vmlinux format c >"$work/vmlinux.h"

# ---- compile each part, link, generate skeleton ------------------------------
arch=$(uname -m)
case "$arch" in
x86_64) target_arch=x86 ;;
aarch64) target_arch=arm64 ;;
*) echo "build_bpf.sh: unsupported arch $arch" >&2; exit 1 ;;
esac

parts=()
for src in "${srcs[@]}"; do
	obj="$work/$(basename "${src%.c}").part.o"
	clang -g -O2 -Wall -target bpf "-D__TARGET_ARCH_$target_arch" \
		-I "$work" -I "$bpf_dir" -I "$shared_dir" -c "$src" -o "$obj"
	parts+=("$obj")
done

"$bpftool" gen object "$work/observer.bpf.o" "${parts[@]}"
mkdir -p "$(dirname "$out")"
"$bpftool" gen skeleton "$work/observer.bpf.o" name observer_bpf >"$out"
