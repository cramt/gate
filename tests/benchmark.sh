#!/usr/bin/env bash
# Cache the driver and guest image, never the measurements.
set -euo pipefail
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
nix --extra-experimental-features 'nix-command flakes' build .#benchmark-driver \
  --no-update-lock-file --no-write-lock-file --cores 8 --out-link "$work/driver"
export XDG_RUNTIME_DIR="$work/runtime" out="$work/output"
mkdir -m 700 "$XDG_RUNTIME_DIR" "$out"
cd "$work"
if ! timeout 300 driver/bin/nixos-test-driver >driver.log 2>&1; then
  tail -100 driver.log >&2
  exit 1
fi
cat "$out/benchmark.json"
