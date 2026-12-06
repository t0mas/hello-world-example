#!/bin/sh
# Memory probe: writes the VM's /proc/meminfo and this container's cgroup files to a page every 10 s.
mkdir -p /www
snap() {
  echo "time $(date -u +%FT%TZ)"
  echo "== meminfo"; cat /proc/meminfo
  for f in memory.current memory.max memory.peak memory.swap.current memory.swap.max memory.swap.peak memory.events memory.stat; do
    echo "== $f"; cat /sys/fs/cgroup/$f 2>&1
  done
  echo "== pressure"; cat /proc/pressure/memory 2>&1
  echo "== arcstats"; grep -E '^(size|c|c_min|c_max|arc_meta_used|data_size|metadata_size) ' /proc/spl/kstat/zfs/arcstats 2>&1
  echo "== vm"; for k in min_free_kbytes watermark_scale_factor overcommit_memory; do echo "$k $(cat /proc/sys/vm/$k 2>&1)"; done
  echo "== zoneinfo"; grep -E '^Node|^ +(min|low|high|managed|present) ' /proc/zoneinfo 2>&1
  echo "== cgroup"; cat /proc/self/cgroup
  echo "== swaps"; cat /proc/swaps 2>&1
  echo "== oom_score_adj self $(cat /proc/self/oom_score_adj)"
  echo "== cpus $(nproc)"
}
( while true; do snap > /www/index.tmp 2>&1; mv /www/index.tmp /www/index.html; sleep 10; done ) &
# Allocation test (1 GB order: the slice caps memory at 1024 MiB, swap 1024 MiB): after 2 min hold
# ~1400 MiB of anonymous memory for 20 min (awk keeps 1400 strings of 1 MiB).
( sleep 120; awk 'BEGIN { s = sprintf("%1048576s", ""); for (i = 1; i <= 1400; i++) a[i] = s "" i; system("sleep 1200") }' ) &
sleep 1
exec httpd -f -p 8080 -h /www
