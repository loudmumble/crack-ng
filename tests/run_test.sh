#!/usr/bin/env bash
set -euo pipefail
TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TMPDIR"' EXIT

printf '%s\n' \
  '5d41402abc4b2a76b9719d911017c592' \
  '$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy' \
  > "$TMPDIR/test_mixed.txt"

./target/release/crack-ng --identify "$TMPDIR/test_mixed.txt"
