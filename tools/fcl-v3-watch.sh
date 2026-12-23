#!/usr/bin/env bash
# Usage: sudo bash fcl-v3-watch.sh /absolute/path/v3-watch-manifest.json [PID]
set -euo pipefail
umask 077
[[ $# -ge 1 && $# -le 2 ]] || { echo "usage: $0 MANIFEST [PID]" >&2; exit 2; }
manifest=$(realpath "$1")
here=$(cd -- "$(dirname -- "$0")" && pwd)
[[ -f "$manifest" && -f "$here/fcl-v3-watch.py" ]] || { echo "Missing manifest or Python script" >&2; exit 2; }
if [[ $# == 2 ]]; then
  pid=$2
else
  pids=()
  for d in /proc/[0-9]*; do
    [[ -r "$d/maps" ]] || continue
    if grep -qE '/com\.tungsten\.fcl/.*libjvm\.so$' "$d/maps" 2>/dev/null; then pids+=("${d##*/}"); fi
  done
  [[ ${#pids[@]} == 1 ]] || { printf 'Matching PIDs: %s\n' "${pids[*]:-none}"; echo 'Pass PID explicitly'; exit 2; }
  pid=${pids[0]}
fi
[[ "$pid" =~ ^[0-9]+$ ]] || exit 2
[[ -r "/proc/$pid/maps" ]] || { echo "Cannot read PID $pid; use sudo" >&2; exit 2; }
gdb_bin=${FCL_GDB:-/data/data/com.termux/files/usr/bin/gdb}
[[ -x "$gdb_bin" ]] || { echo "Install Termux gdb or set FCL_GDB" >&2; exit 2; }
root=${FCL_V3_LOGROOT:-/data/data/com.termux/files/home/fcl-gdb-logs}
mkdir -p "$root"
export FCL_V3_OUT=$(mktemp -d "$root/v3-watch-$(date +%Y%m%d-%H%M%S)-XXXXXX")
export FCL_V3_MANIFEST="$manifest"
export FCL_V3_WATCHES=${FCL_V3_WATCHES:-2}
export FCL_V3_STRIDE=${FCL_V3_STRIDE:-2048}
export FCL_V3_FILTER=${FCL_V3_FILTER:-}
printf 'PID=%s\nOutput=%s\n' "$pid" "$FCL_V3_OUT"
# Avoid loading 215 MiB DWARF on device. Offline symbols are still available.
"$gdb_bin" -nx -q -batch -ex 'set auto-solib-add off' \
  -ex 'set auto-load off' -ex 'set pagination off' \
  -ex "attach $pid" -x "$here/fcl-v3-watch.py" \
  2>&1 | tee "$FCL_V3_OUT/gdb.log"
