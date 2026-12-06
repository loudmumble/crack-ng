#!/usr/bin/env bash
set -euo pipefail
TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TMPDIR"' EXIT

echo '5d41402abc4b2a76b9719d911017c592' > "$TMPDIR/test_md5.txt"
echo '$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy' > "$TMPDIR/test_bcrypt.txt"
echo '$pbkdf2-sha256$1000$lZ02zP/1Xl0$P6H/fC' > "$TMPDIR/test_pbkdf2.txt"

./target/release/crack-ng --identify "$TMPDIR/test_md5.txt"
echo "---"
./target/release/crack-ng --identify "$TMPDIR/test_bcrypt.txt"
echo "---"
./target/release/crack-ng --identify "$TMPDIR/test_pbkdf2.txt"
