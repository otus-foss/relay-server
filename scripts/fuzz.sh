#!/bin/sh
# Runs every Go fuzz target in the module for FUZZTIME (default 10s) each.
set -eu
GO="${GO:-go}"
FUZZTIME="${FUZZTIME:-10s}"
found=0
for file in $(grep -rl --include='*_test.go' '^func Fuzz' . || true); do
	dir=$(dirname "$file")
	for target in $(sed -n 's/^func \(Fuzz[A-Za-z0-9_]*\)(.*/\1/p' "$file"); do
		found=1
		echo "fuzz $dir $target"
		"$GO" test -run='^$' -fuzz="^${target}\$" -fuzztime="$FUZZTIME" "$dir"
	done
done
[ "$found" = 1 ] || echo "no fuzz targets yet"
