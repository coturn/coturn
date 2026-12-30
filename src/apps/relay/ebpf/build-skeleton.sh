#!/bin/sh
# SPDX-License-Identifier: BSD-3-Clause
set -eu

clang=$1
bpftool=$2
output=$3
shift 3
source_dir=$(dirname "$0")
object=$(dirname "$output")/turn_filter.bpf.o

"$clang" -target bpf -O2 -g "$@" -c "$source_dir/turn_filter.bpf.c" -o "$object"
"$bpftool" gen skeleton "$object" > "$output.tmp"
mv "$output.tmp" "$output"
