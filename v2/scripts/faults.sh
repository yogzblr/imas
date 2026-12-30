#!/usr/bin/env bash
# Runs every test under strace and fails if any process takes a hardware fault,
# such as a nil pointer dereference that fmt or a recover() swallowed. Such a
# fault is harmless on Linux. On Windows it is handled on the goroutine's own
# stack, which can overflow and corrupt memory (golang/go#81238). Linux only.
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
CGO_ENABLED=0 strace -f -e trace=none -e signal=SIGSEGV,SIGBUS,SIGFPE -o "$tmp/trace" \
	go test -count=1 ./...
if grep -E -- '--- SIG(SEGV|BUS|FPE)' "$tmp/trace"; then
	echo "hardware faults taken during the tests; find one with: dlv test <package>" >&2
	exit 1
fi
