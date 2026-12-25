#!/usr/bin/env bash
# Build the eBPF programs and the libbpf loader.
#
# Requires: clang (with bpf target), libbpf headers, libbpf/elf/zlib, gcc.
#   Debian/Ubuntu: sudo apt-get install -y clang libbpf-dev gcc
set -euo pipefail

DIR="$(cd "$(dirname "$0")" && pwd)"
ARCH="$(uname -m)"
case "$ARCH" in
  x86_64) TARGET_ARCH=x86 ;;
  aarch64|arm64) TARGET_ARCH=arm64 ;;
  *) echo "unsupported arch: $ARCH" >&2; exit 1 ;;
esac

clang -O2 -g -target bpf -D__TARGET_ARCH_"${TARGET_ARCH}" \
  -c "${DIR}/getdents64.bpf.c" -o "${DIR}/getdents64.bpf.o"
clang -O2 -g -target bpf -D__TARGET_ARCH_"${TARGET_ARCH}" \
  -c "${DIR}/sock_diag.bpf.c" -o "${DIR}/sock_diag.bpf.o"
gcc -O2 -Wall "${DIR}/loader.c" -lbpf -lelf -lz -o "${DIR}/loader"

echo "built: ${DIR}/getdents64.bpf.o ${DIR}/sock_diag.bpf.o ${DIR}/loader"
echo "run:   sudo ${DIR}/loader ${DIR} <pid> [inode] [dport]"
