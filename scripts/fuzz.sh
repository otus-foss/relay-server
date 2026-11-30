#!/bin/sh
# Runs every Go fuzz target in the module for FUZZTIME (default 10s) each. Targets come from
# `go test -list`, so build tags and package boundaries are respected.
set -eu
GO="${GO:-go}"
FUZZTIME="${FUZZTIME:-10s}"
found=0
for pkg in $("$GO" list ./...); do
	list=$("$GO" test -list='^Fuzz' "$pkg")
	for target in $(printf '%s\n' "$list" | sed -n '/^Fuzz[A-Z0-9_]/p'); do
		found=1
		echo "fuzz $pkg $target"
		"$GO" test -run='^$' -fuzz="^${target}\$" -fuzztime="$FUZZTIME" "$pkg"
	done
done
[ "$found" = 1 ] || echo "no fuzz targets yet"
