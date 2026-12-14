#!/bin/sh
# One-time CDT set-up cost per configuration: wall-clock set-up time and peak resident set size of each
# table, measured with /usr/bin/time -v (GNU time, Linux) on build/cdt_setup (one process per table). The sigmas are
# those of the memory model params/cdt_memory.py (taken from impl/Makefile). Run on a quiet machine:
#
#   make build/cdt_setup && sh measure_cdt_setup.sh            > logs/cdt_setup_measured.txt   # every table
#   MAX_ENTRIES=50000000 sh measure_cdt_setup.sh               > cdt_setup_small.txt           # skip tables above 1.2 GB
#
# The largest table (pathwe_wq20a, sigma* = 2^22.34, 8.5e7 entries) needs about 5.1 GB of memory.
set -e
cd "$(dirname "$0")"
BIN=${BIN:-build/cdt_setup}
MAX_ENTRIES=${MAX_ENTRIES:-0}
echo "# $(date -u +%Y-%m-%dT%H:%M:%SZ) host <vm> git $(git rev-parse --short HEAD 2>/dev/null) load $(cut -d' ' -f1-3 /proc/loadavg 2>/dev/null)"
python3 ../params/cdt_memory.py --list | while read -r cfg kind sigma n; do
  if [ "$MAX_ENTRIES" -gt 0 ] && [ "$n" -gt "$MAX_ENTRIES" ]; then echo "SKIP $cfg $kind sigma $sigma n $n"; continue; fi
  if [ "$kind" = 255 ]; then flag=--wide; else flag=; fi
  out=$( { /usr/bin/time -v "$BIN" $flag "$sigma" ; } 2>&1 )
  line=$(echo "$out" | grep -E '^(cdt191|wide255) ')
  rss=$(echo "$out" | sed -n 's/.*Maximum resident set size (kbytes): //p')
  wall=$(echo "$out" | sed -n 's/.*Elapsed (wall clock) time (h:mm:ss or m:ss): //p')
  echo "MEAS $cfg $line peak_rss_kB $rss process_wall $wall"
done
echo ALL_DONE
