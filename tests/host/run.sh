#!/bin/sh
# Runs the host tests on an ARM64 machine with Clang.
set -eu
cd "$(dirname "$0")/../.."
out="${TMPDIR:-/tmp}/wg-unanswered-test"
clang -O1 -g -fsanitize=address,undefined -std=gnu11 -I tests/host -I include -I src -I library/crypto \
  tests/unanswered_test.c src/wg_counter.c src/wg_crypto.c src/wg_thread.c src/blake2s_neon.c \
  src/wg_chacha20_neon.c src/wg_poly1305_neon.c library/crypto/*.c -o "$out"
"$out"
