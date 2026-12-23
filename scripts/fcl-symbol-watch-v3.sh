#!/data/data/com.termux/files/usr/bin/bash
# Usage: sudo bash fcl-symbol-watch-v3.sh /path/to/fcl-v3-manifest.json [PID|auto] [stride] [count] [filter]
set -euo pipefail
umask 077
if [[ $(id -u) != 0 ]]; then
  echo "Use sudo bash $0 MANIFEST [PID|auto] [stride] [count] [filter]" >&2
  exit 1
fi
manifest=$(realpath "$1")
script=$(realpath "$(dirname "$0")/fcl-symbol-watch-v3.py")
pid="${2:-auto}"
export FCL_V3_MANIFEST="$manifest" FCL_V3_SCRIPT="$script"
export FCL_V3_STRIDE="${3:-2048}" FCL_V3_COUNT="${4:-2}" FCL_V3_FILTER="${5:-}"
gdb_bin=$(command -v gdb || true)
[[ -n "$gdb_bin" ]] || gdb_bin=/data/data/com.termux/files/usr/bin/gdb
[[ -x "$gdb_bin" && -f "$script" && -f "$manifest" ]]
if [[ "$pid" == auto ]]; then
  echo "Waiting for FCL JVM mapping; launch game now."
  while :; do
    for p in $(pidof com.tungsten.fcl 2>/dev/null || true); do
      if grep -q '/lib/server/libjvm.so$' "/proc/$p/maps" 2>/dev/null; then
        pid=$p
        break 2
      fi
    done
    sleep 0.3
  done
fi
[[ "$pid" =~ ^[0-9]+$ ]]
grep -q '/lib/server/libjvm.so$' "/proc/$pid/maps"
out=$(mktemp -d "${FCL_V3_OUT:-$HOME}/fcl-v3-$(date +%Y%m%d-%H%M%S)-XXXXXX")
echo "PID=$pid output=$out"
cd "$out"
"$gdb_bin" -nx -q -batch \
  -iex 'set auto-load off' -iex 'set auto-solib-add off' \
  -iex 'set non-stop off' -iex 'set print thread-events off' \
  -p "$pid" \
  -ex 'python import os; p=os.environ["FCL_V3_SCRIPT"]; exec(compile(open(p).read(),p,"exec"))' \
  2>&1 | tee gdb.log
