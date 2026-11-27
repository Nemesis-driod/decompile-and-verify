#!/usr/bin/env bash
# Builds the two sample binaries used by the walkthrough: with and without symbols.
set -eu
# -march=x86-64 pins the baseline instruction set: a compiler that defaults to x86-64-v3 would emit FMA/AVX2 code that the
# emulated oracle (Unicorn) cannot execute, and the walkthrough's function-level check would fail for a reason unrelated to the tool.
cd "$(dirname "$0")"
gcc -O2 -march=x86-64 -o sample_unstripped sample.c
cp sample_unstripped sample_stripped && strip sample_stripped
echo "built sample_unstripped and sample_stripped"
