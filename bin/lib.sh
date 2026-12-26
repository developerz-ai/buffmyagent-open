# Shared by the scripts in bin/. Sourced, never run.

# Exit 75: the environment cannot run the gate. Never a verdict on the change.
unavailable() {
  printf '%s: %s (not run; exit 75)\n' "$(basename "$0")" "$1" >&2
  exit 75
}

# The tools mise installs for this repository win over whatever else is on PATH. In CI the mise
# action has already put them there. A mise that cannot answer (config not trusted, tools not
# installed) stops the script: the gate never runs on whatever version happens to be around.
use_pinned_tools() {
  export PATH="$HOME/.cargo/bin:$PATH"
  if [ -z "${GITHUB_ACTIONS:-}" ] && command -v mise >/dev/null 2>&1; then
    local pinned
    pinned="$(mise env --shell bash 2>/dev/null)" || unavailable 'mise cannot load .mise.toml: run bin/setup'
    eval "$pinned"
  fi
}

need() {
  local tool
  for tool in "$@"; do
    command -v "$tool" >/dev/null 2>&1 || unavailable "'$tool' is missing: run bin/setup"
  done
}

# SHA-256 of a file, lowercase hex. sha256sum on Linux and Git for Windows, shasum on macOS.
sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d' ' -f1
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | cut -d' ' -f1
  else
    unavailable "neither sha256sum nor shasum is installed"
  fi
}

# The gate's worker plan. The workspace has hundreds of test binaries to build and link, and
# each cargo or nextest worker holds its own; a count from CPU alone can exhaust a small cgroup.
# Size the workers from the effective memory cap instead, leaving a reserve for the compiler and
# the programs the tests start. The fallback is a documented finite cap for systems without one.
GATE_MEMORY_FALLBACK_MIB=10240
GATE_MEMORY_RESERVE_MIB=1536
GATE_WORKER_MIB=512

# Bytes to whole MiB, rounded down. An absent or non-numeric cap is no cap.
gate_mib_of_bytes() {
  local bytes="$1"
  case "$bytes" in
    '' | *[!0-9]*) printf '%s\n' 0 ;;
    *) printf '%s\n' "$((bytes / 1048576))" ;;
  esac
}

# The effective memory cap of this Linux process. cgroup v2 names it in memory.max; cgroup v1
# keeps it in memory.limit_in_bytes at the mount named by /proc/self/cgroup. 'max', an unlimited
# v1 cap and any other system mean no finite cap here.
gate_cap_mib() {
  local limit path
  if [ -r /sys/fs/cgroup/memory.max ]; then
    limit="$(< /sys/fs/cgroup/memory.max)"
    [ "$limit" = max ] && { printf '%s\n' 0; return; }
    gate_mib_of_bytes "$limit"
    return
  fi
  if [ -r /proc/self/cgroup ]; then
    while IFS= read -r path; do
      case "$path" in
        *:memory:*) path="/sys/fs/cgroup/memory${path##*:memory:}" ;;
        *:memory) path="/sys/fs/cgroup/memory" ;;
        *) continue ;;
      esac
      if [ -r "$path/memory.limit_in_bytes" ]; then
        limit="$(< "$path/memory.limit_in_bytes")"
        case "$limit" in
          '' | *[!0-9]*) printf '%s\n' 0 ;;
          9223372036854771712 | 9223372036854775807) printf '%s\n' 0 ;;
          *) gate_mib_of_bytes "$limit" ;;
        esac
        return
      fi
    done < /proc/self/cgroup
  fi
  printf '%s\n' 0
}

# Number of usable CPUs, from the affinity the scheduler gives this process where available.
gate_cpus() {
  local cpus
  if [ -n "${BMA_GATE_CPUS:-}" ]; then
    printf '%s\n' "${BMA_GATE_CPUS}"
    return
  fi
  if command -v nproc >/dev/null 2>&1; then
    cpus="$(nproc 2>/dev/null || true)"
    case "$cpus" in '' | *[!0-9]* | 0) ;; *) printf '%s\n' "$cpus"; return ;; esac
  fi
  if command -v sysctl >/dev/null 2>&1; then
    cpus="$(sysctl -n hw.ncpu 2>/dev/null || true)"
    case "$cpus" in '' | *[!0-9]* | 0) ;; *) printf '%s\n' "$cpus"; return ;; esac
  fi
  printf '%s\n' 1
}

# Set the worker counts without printing them. A zero or non-numeric override falls back to the
# measured cap and the real CPU count; a test pins the deterministic override path.
gate_plan() {
  local budget cpus usable build_jobs test_threads
  budget="${BMA_GATE_MEMORY_MIB:-0}"
  [ "$budget" != 0 ] || budget="$(gate_cap_mib)"
  case "$budget" in '' | *[!0-9]* | 0) budget="$GATE_MEMORY_FALLBACK_MIB" ;; esac
  cpus="$(gate_cpus)"
  case "$cpus" in '' | *[!0-9]* | 0) cpus=1 ;; esac
  if [ "$budget" -le "$GATE_MEMORY_RESERVE_MIB" ]; then
    usable=0
  else
    usable=$(( (budget - GATE_MEMORY_RESERVE_MIB) / GATE_WORKER_MIB ))
  fi
  build_jobs="$usable"
  test_threads="$usable"
  [ "$build_jobs" -lt "$cpus" ] || build_jobs="$cpus"
  [ "$test_threads" -lt "$cpus" ] || test_threads="$cpus"
  [ "$build_jobs" -ge 1 ] || build_jobs=1
  [ "$test_threads" -ge 1 ] || test_threads=1
  export CARGO_BUILD_JOBS="$build_jobs"
  export NEXTEST_TEST_THREADS="$test_threads"
  # Exported so the printer names the budget that was actually chosen, including the fallback.
  export BMA_GATE_RESOLVED_MIB="$budget"
}

# The gate prints its plan before its first stage, so a memory-related failure has the numbers.
gate_plan_report() {
  gate_plan
  printf 'gate memory budget: %s MiB\n' "$BMA_GATE_RESOLVED_MIB"
  printf 'gate build jobs: %s\n' "$CARGO_BUILD_JOBS"
  printf 'gate test threads: %s\n' "$NEXTEST_TEST_THREADS"
}
