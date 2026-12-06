#!/usr/bin/env bash
set -euo pipefail
TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TMPDIR"' EXIT

printf '%s\n' \
  '5d41402abc4b2a76b9719d911017c592' \
  '$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy' \
  '8b1a9953c4611296a827abf8c47804d7' \
  > "$TMPDIR/test_mixed.txt"

./target/release/crack-ng --identify "$TMPDIR/test_mixed.txt"
