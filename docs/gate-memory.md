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
   reproducible plan. An unset, invalid or zero override continues to detection. Numeric inputs
   use decimal, including values with leading zeros.
2. Linux resolves the process's group from `/proc/self/cgroup` against `/proc/self/mountinfo`,
   including the mount's root and mount point. It reads cgroup v2 `memory.max`, or cgroup v1
   `memory.limit_in_bytes` on the memory controller, at that group and each visible ancestor
   through the mount root. The smallest finite limit wins; v2 `max` and v1 unlimited sentinels
   contribute no finite limit. A literal zero is a finite cap, reports 0 MiB and selects the
   minimum of one worker, never the fallback. Limits above a cgroup namespace's visible mount root
   cannot be observed from inside it.
3. Without a usable finite cap, every system uses `GATE_MEMORY_FALLBACK_MIB=10240`
   (10 GiB). It is finite on purpose: an unbounded plan is what exhausted the box.

The cap minus a 1536 MiB reserve for the compiler and the programs the tests start is divided by
512 MiB per worker. That many workers is
capped again by the CPU count (`BMA_GATE_CPUS` overrides `nproc` and `sysctl`, so the plan can be
compared with CPUs held fixed), with at least one worker. The counts go to `CARGO_BUILD_JOBS`,
`NEXTEST_TEST_THREADS` and `RUST_TEST_THREADS`. Both `bin/check` and `bin/test` preserve each
caller-supplied build or nextest count, planning only missing counts. `RUST_TEST_THREADS` is set
to the resulting nextest count, so nextest and libtest doctests obey the same test limit.
Nextest's `--build-jobs` has no environment variable, so cargo's `CARGO_BUILD_JOBS` sizes the build.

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

A run-tree total alone does not say which processes overlapped at the peak. On Linux cgroup v2,
create a fresh group for each run and read that exact group's `memory.peak`. The group must contain
only the gate runner and its descendants. A shared mount-root peak is not a per-run measurement.

Prerequisites: bash, GNU `ps`, `/usr/bin/time`, and a writable cgroup v2 delegation with the memory
controller enabled in the parent's `cgroup.subtree_control`. Set `BMA_GATE_CGROUP_PARENT` to that
delegated parent. Have the service manager or administrator provision it, with no processes in
the parent itself (the cgroup v2 no-internal-process rule). The calling shell stays in an existing
sibling group within that delegation. The user needs permission to create and remove child groups,
write their `cgroup.procs` and `cgroup.kill`, and migrate the runner across the common ancestor.
The kernel must expose `memory.peak` and `cgroup.kill` in new groups. Do not use an unrelated
system group or modify its controller settings to make this recipe work.

Run from the repository root. The subshell wrapper keeps traps and exits local to each run; only
the child bash moves itself before starting the gate. Descendants inherit its group. Cleanup kills
only remaining processes in this fresh group, never moves the calling shell, and preserves the
gate exit status. A group that cannot yet be removed is left in place with a warning.

```bash
run_gate() (
  set -euo pipefail
  : "${BMA_GATE_CGROUP_PARENT:?set a delegated cgroup v2 parent}"
  name=$1
  log="$name.log"
  samples="$name.ps"
  group="$BMA_GATE_CGROUP_PARENT/bma-gate-$BASHPID-$RANDOM"
  mkdir -- "$group" || exit 125
  sampler=
  cleanup() {
    saved=$?
    trap - EXIT
    if [ -n "$sampler" ]; then
      kill "$sampler" 2>/dev/null || true
      wait "$sampler" 2>/dev/null || true
    fi
    # Never remove files recursively on cgroupfs or migrate survivors elsewhere.
    if ! printf '1\n' > "$group/cgroup.kill"; then
      printf 'warning: could not stop remaining processes in %s\n' "$group" >&2
    fi
    rmdir -- "$group" || printf 'warning: retained cgroup %s\n' "$group" >&2
    exit "$saved"
  }
  trap cleanup EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  [ -r "$group/memory.peak" ] && [ -w "$group/cgroup.procs" ] &&
    [ -w "$group/cgroup.kill" ] || exit 125
  ( while :; do
      printf '%s ' "$(date +%s)"
      # Read the whole listing before taking a prefix: a reader that exits early kills ps.
      listing="$(ps -eo rss=,comm= --sort=-rss)"
      printf '%s\n' "$listing" | sed -n '1,12p' | tr '\n' ';'
      printf '\n'
      sleep 1
    done > "$samples" ) &
  sampler=$!
  start=$(date +%s)
  status=0
  bash -c '
    printf "%s\n" "$$" > "$1/cgroup.procs" || exit 125
    exec /usr/bin/time -v bin/check
  ' gate-runner "$group" > "$log" 2>&1 || status=$?
  elapsed=$(( $(date +%s) - start ))
  kill "$sampler" 2>/dev/null || true
  wait "$sampler" 2>/dev/null || true
  sampler=
  peak_mib=unrecorded
  if IFS= read -r peak_bytes < "$group/memory.peak"; then
    peak_mib=$(( peak_bytes / 1048576 ))
  fi
  printf '%s: peak %s MiB, elapsed %s s, exit %s\n' "$name" "$peak_mib" "$elapsed" "$status"
  exit "$status"
)
run_gate gate-before || printf 'gate-before failed: %s\n' "$?" >&2
```

Before the first invocation, select the baseline revision. After it finishes, explicitly switch
the checkout to the candidate revision containing the worker plan, preserving the measurement
logs and the same build-cache settings. Record both revision IDs with the results. Only then run
the second invocation, using the same shell function and delegated parent:

```bash
run_gate gate-after || printf 'gate-after failed: %s\n' "$?" >&2
```

The one-second `.ps` samples are host-wide diagnostic snapshots, not the processes at the exact
cgroup peak. They can miss short-lived workers and include unrelated processes. Use them with
the gate log to investigate likely overlap, not to equate summed RSS with cgroup memory (which
also accounts for memory such as page cache). `/usr/bin/time`'s maximum RSS is not an aggregate
concurrent tree peak; use the fresh group's peak for that comparison. Repeat each side three
times on a warm target directory and compare the medians, since a cold compile dominates the
numbers.

## Record

| Run | Peak (MiB) | Elapsed (s) | Approximate stage and process overlap |
|---|---|---|---|
| gate-before, current main, local | from `run_gate gate-before` | from its log | from its `.ps` sample |
| gate-after, with the plan, local | from `run_gate gate-after` | from its log | from its `.ps` sample |

The ceiling is 16384 MiB and the target is 10240 MiB. Fill both local rows from the corresponding
`run_gate` output. Label process and stage attribution from `.ps` snapshots as approximate, or
unrecorded when no evidence supports it. The after peak must be below 16384 MiB; the remaining
gap to the target is
`peak_mib - 10240` MiB. A green gate with an empty row is not evidence that the cap holds.
