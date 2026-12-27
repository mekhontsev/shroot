# Comparing Shroot Performance

Compare the same workload on the same host, filesystem and guest userspace.
Check that both builds produce the expected result before comparing their
times. A filesystem loop, process startup and a parallel build measure
different costs. Do not combine them into a single score.

## Compare Two Builds

Use two [test builds](README.md#standalone-native-checks) and a disposable
Alpine store readable by both. Run as the same host identity each time.
The runner uses one guest binary for both runtimes and interleaves Base and
Lazy launches. The guest needs `/bin/sh`, `mkdir`, `rmdir`, an existing
`/opt` and either `/usr/bin/cc` or a matching prebuilt
[fixture](fixtures/readiness-benchmark.c) supplied with `--fixture PATH`.

```sh
python3 tests/benchmark_readiness.py --build BUILD --reference REFERENCE_BUILD \
  --store STORE --rounds 6 --file-blocks 16 \
  --workload file-stat --workload file-open --workload file-cycle
```

Replace `BUILD`, `REFERENCE_BUILD` and `STORE` with paths. If opening the store
can [upgrade its metadata](../inode-store.md#storage-compatibility), do not
use the only copy of an installed environment. For an incompatible reference,
prepare equivalent stores independently and report that difference.

Each file workload runs 16 consecutive blocks of 1,024 operations per launch.
Compare the entire series, not just the fastest block. In the report:

| Field | Meaning |
| --- | --- |
| `seconds` | Elapsed time in the fixture loop, excluding process startup |
| `firstBlockSeconds`, `tailBlockSeconds` | First block after setup and median of the last half; neither implies cold filesystem caches |
| `launchSeconds` | End-to-end elapsed time including startup and teardown |
| `callerCpuSeconds`, `totalCpuSeconds` | CPU consumed by the caller in the loop versus the whole timed command including reaped children |
| `voluntarySwitches`, `involuntarySwitches` | Caller context switches, not worker CPU placement |

Run `--statistics` separately to check which paths actually handled the
workload. Do not mix those samples with ordinary timings. See
[measurement discipline](cooperative-entry.md#measurement-discipline) for
affinity, filter and frequency controls. Retain failures and outliers.
A reduction in traced stops is not by itself a speedup.

## Alpine On Android

For a same-UID PRoot control, use the [stock libc workload](cooperative-entry.md#stock-libc-workloads)
with `--proot-prefix PREFIX`. A native process running the probe directly is
not a native chroot. A chroot control requires separate host authority. Record
the UID, SELinux domain, scheduling group, CPU mask, power and thermal state
for each mode. Different execution environments do not imply equivalent
isolation.

For comparisons with native chroot and PRoot, use the recorded workload
definitions and samples:

- [File operations, readiness and memory](benchmarks/alpine-compact-alias-2026-10-26.json)
- [Fork/exec/wait and SQLite compilation](benchmarks/alpine-unrestricted-exec-sqlite-2026-10-26.json)

The samples describe the binaries and device in each report, not the current
checkout. Do not compare absolute times across the two series. Use chroot
as the denominator within each workload. The optimization target is
`T_shroot <= sqrt(T_chroot * T_proot)` per workload. Meeting it does not
excuse a regression in another workload, application correctness or desktop
responsiveness. File loops without payload writes or `fsync` do not measure
durability, and none of these workloads measure input-to-display latency.
