# Benchmarks

Measured with `make bench` (`scripts/bench.sh`), which runs `ciphersight scan --stats` and prints only measured
values. Inputs are synthetic. Numbers below are from one run on the development container on 2026-12-06:
Linux x86_64, 2 vCPU, Go 1.24.7, `ciphersight 0.1.0-dev`. They are indicative, not a performance guarantee;
re-run on your hardware.

| Input | Mode | Files analysed | Bytes | Commits | Findings | Duration | Peak RSS |
|---|---|---:|---:|---:|---:|---:|---:|
| Demo repository | current snapshot | 16 | 6.4 KB | – | 27 | 18 ms | 19.6 MB |
| Demo repository | history (first-parent) | 19 blobs | 7.4 KB | 6 | 30 | 29 ms | 20.0 MB |
| Generated tree (200 × fixtures) | current snapshot (directory) | 3,600 | 1.2 MB | – | 14,800 | 1.83 s | 330 MB |
| Same tree as a git repo | history | 3,600 blobs | 1.2 MB | 11 | 14,800 | 9.59 s | 354 MB |

Observations:

* The generated tree is deliberately finding-dense (≈4 findings per file, every file contains crypto). Real
  repositories typically have far fewer findings per file, and memory scales mainly with the number of findings
  kept in memory for lifecycle tracking.
* History mode analyses each distinct blob once (blob cache), but lifecycle bookkeeping runs for every commit;
  with 14,800 live findings that bookkeeping dominates the 9.6 s.
* Known optimisation opportunities (not done): streaming findings to the store during history walks instead of
  holding them in memory, and incremental identity maps per commit.

Raw output of the run:

```
# CipherSight benchmark (2026-12-06T09:51Z, Linux x86_64, 2 CPU, ciphersight 0.1.0-dev (linux/amd64))
## demo repository — current snapshot
stats: files_scanned=16 files_seen=16 bytes=6432 commits=0 duration_ms=18 peak_rss_kb=19588 heap_sys_kb=7808 findings=27 unsupported=0 blob_cache_hits=0
## demo repository — history (all commits)
stats: files_scanned=19 files_seen=8 bytes=7403 commits=6 duration_ms=29 peak_rss_kb=19972 heap_sys_kb=7712 findings=30 unsupported=0 blob_cache_hits=1
## generated tree: 200 copies of the multi-language fixtures
stats: files_scanned=3600 files_seen=3600 bytes=1213200 commits=0 duration_ms=1834 peak_rss_kb=330180 heap_sys_kb=323232 findings=14800 unsupported=0 blob_cache_hits=0
## generated tree as a git repository with 11 commits — history
stats: files_scanned=3600 files_seen=0 bytes=1213200 commits=11 duration_ms=9585 peak_rss_kb=353620 heap_sys_kb=409120 findings=14800 unsupported=0 blob_cache_hits=0
```
