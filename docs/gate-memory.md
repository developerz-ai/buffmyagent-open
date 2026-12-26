# Gate memory

`bin/check` is the gate that CI runs on every system. Binaries and test executables are built and
linked by cargo, tests are run by cargo-nextest, and each worker holds its own. CPU count alone
can start more workers than a small cgroup can hold: the gate died with out-of-memory or ENOSPC
errors. It now sizes the workers from the effective memory cap and prints that plan before the
first stage.

## Sizing

`bin/lib.sh` owns the plan (`gate_plan` and `gate_plan_report`); `bin/check` calls the printer
before its first `→ format` line, and `bin/test` calls `gate_plan` when run on its own.

The cap is read in this order:

1. `BMA_GATE_MEMORY_MIB`, when set to a positive integer, wins. It is the override to use for a
   reproducible plan.
2. Linux cgroup v2, at `/sys/fs/cgroup/memory.max` (`max` means no finite cap).
3. Linux cgroup v1, at the `memory.limit_in_bytes` file of the memory controller named in
   `/proc/self/cgroup`. The sentinel values for an unlimited cap are treated as no cap.
4. Every other system uses the documented finite fallback of `GATE_MEMORY_FALLBACK_MIB=10240`
   (10 GiB). It is finite on purpose: an unbounded plan is what exhausted the box.

A non-numeric or zero cap also falls back to 10240 MiB. The cap minus a 1536 MiB reserve for the
compiler and the programs the tests start is divided by 512 MiB per worker. That many workers is
capped again by the CPU count (`BMA_GATE_CPUS` overrides `nproc` and `sysctl`, so the plan can be
compared with CPUs held fixed), with at least one worker. The counts go to `CARGO_BUILD_JOBS` and
`NEXTEST_TEST_THREADS`. Nextest's `--build-jobs` has no environment variable, so cargo's
`CARGO_BUILD_JOBS` is the knob that sizes the build.

The printer writes three lines before any stage:

```
gate memory budget: <MiB>
gate build jobs: <N>
gate test threads: <N>
```

With `BMA_GATE_CPUS=16`, a budget of 2560 MiB plans 2 jobs and 2 threads, while 32768 MiB plans
16 of each (512 MiB per worker, capped by the CPU count). `tests/gate_workers.rs` holds these
cases with bash sourcing the real library.

## Before and after

Measure the whole gate, not a single crate: `bin/check` includes format, clippy,
`cargo deny --workspace check`, `bun install`, `bin/test` and `bin/vectors --check`. The plan is
printed first, so the log says which budget and worker counts the run chose.

A run-tree total alone does not say which processes overlapped at the peak. Capture the peak, the
elapsed time and a one-second process sample in the same run. On Linux the peak is cgroup v2
`memory.peak` at `/sys/fs/cgroup/memory.peak`, or cgroup v1 `memory.max_usage_in_bytes` at the
controller path from `/proc/self/cgroup`. The sample with the largest sum of resident bytes names
the processes at the peak; the last `→ stage` line in the log before its timestamp names the stage.

```sh
run_gate() {
  name=$1
  log="$name.log"
  samples="$name.ps"
  peak=/sys/fs/cgroup/memory.peak
  [ -r "$peak" ] && printf '0\n' > "$peak"   # cgroup v2 reset; absent elsewhere
  ( while :; do
      printf '%s ' "$(date +%s)"
      # Read the whole listing before taking a prefix: a reader that exits early kills ps.
      listing="$(ps -eo rss=,comm=,args= --sort=-rss)"
      printf '%s\n' "$listing" | sed -n '1,12p' | tr '\n' ';'
      printf '\n'
      sleep 1
    done > "$samples" ) &
  sampler=$!
  start=$(date +%s)
  /usr/bin/time -v bin/check > "$log" 2>&1
  status=$?
  elapsed=$(( $(date +%s) - start ))
  kill "$sampler" 2>/dev/null || true
  wait "$sampler" 2>/dev/null || true
  peak_mib=unrecorded
  if [ -r "$peak" ]; then
    peak_mib=$(( $(tr -d '\n' < "$peak") / 1048576 ))
  fi
  printf '%s: peak %s MiB, elapsed %s s, exit %s\n' "$name" "$peak_mib" "$elapsed" "$status"
}
run_gate gate-before
# apply the worker plan, then:
run_gate gate-after
```

Read `Maximum resident set size (KiB)` and `Elapsed (wall clock) time` in each log as well: those
describe `bin/check` itself, while the cgroup peak includes its children. Repeat each side three
times on a warm target directory and compare the medians, since a cold compile dominates the
numbers.

## Record

| Run | Peak (MiB) | Elapsed (s) | Stage and processes at the peak |
|---|---|---|---|
| Historical, 31 runs before PR #120 | 12696 | not recorded | not recorded: only the run-tree total was captured |
| gate-before, current main, local | from `run_gate gate-before` | from its log | from its `.ps` sample |
| gate-after, with the plan, local | from `run_gate gate-after` | from its log | from its `.ps` sample |

The historical 12696 MiB figure predates PR #120, which removed debug info from the Windows test
builds, so it is a caveat and not a comparable baseline: the earlier attempt's gate run died of
ENOSPC, a disk failure, not a memory measurement. The ceiling is 16384 MiB and the target is
10240 MiB; the historical figure is 4688 MiB below the ceiling and 2456 MiB above the target.
Fill both local rows from the corresponding `run_gate` output and from the largest-RSS sample in
its `.ps` file. The after peak must be below 16384 MiB; the remaining gap to the target is
`peak_mib - 10240` MiB. A green gate with an empty row is not evidence that the cap holds.
