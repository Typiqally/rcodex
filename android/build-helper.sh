#!/bin/sh
set -eu
# Run with a JDK and Android SDK build-tools (d8) on PATH.
source_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
work_dir=$(mktemp -d)
trap 'rm -rf "$work_dir"' EXIT HUP INT TERM
mkdir -p "$work_dir/classes" "$work_dir/dex"
javac --release 8 -d "$work_dir/classes" "$source_dir/DeviceKey.java"
d8 --min-api 26 --output "$work_dir/dex" "$work_dir/classes/org/rcodex/DeviceKey.class"
cp "$work_dir/dex/classes.dex" "$source_dir/device-key.dex"
