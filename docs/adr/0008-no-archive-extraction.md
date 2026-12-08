# ADR-0008: No archive extraction in the MVP

Status: accepted (2026-12)

## Context
JARs, ZIPs and tarballs may contain crypto configuration, but extraction brings decompression bombs, path
traversal ("zip slip") and large resource usage.

## Decision
Archives are detected by extension and magic bytes and reported in coverage as `unsupported: archive not
extracted`. Binary files, LFS pointers, submodules, symlinks and files above the size limit are likewise
reported, never silently skipped. Limits: per-file bytes, total bytes and file count (configurable).

## Consequences
+ The decompression-bomb class does not exist; coverage tells users exactly what was not analysed.
− Crypto inside dependency archives is not inventoried (use an SBOM/SCA tool alongside CipherSight).
