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

# Decimal input only, bounded before Bash arithmetic to avoid octal and integer overflow.
gate_decimal() {
  local value="$1"
  case "$value" in '' | *[!0-9]*) printf '%s\n' 0; return ;; esac
  while [ "${value#0}" != "$value" ]; do value="${value#0}"; done
  if [ -z "$value" ] || [ "${#value}" -gt 18 ]; then
    printf '%s\n' 0
  else
    printf '%s\n' "$value"
  fi
}

# Bytes to whole MiB. Empty means no finite cap, distinct from a literal zero-byte cap.
# A positive sub-MiB cap must not become unlimited.
gate_mib_of_bytes() {
  local bytes="$1" mib
  case "$bytes" in '' | *[!0-9]*) return ;; esac
  while [ "${bytes#0}" != "$bytes" ]; do bytes="${bytes#0}"; done
  # Includes the v1 unlimited sentinels, which exceed the arithmetic input bound.
  [ "${#bytes}" -le 18 ] || return 0
  bytes="${bytes:-0}"
  mib=$((bytes / 1048576))
  if [ "$bytes" -gt 0 ] && [ "$mib" -eq 0 ]; then mib=1; fi
  printf '%s\n' "$mib"
}

# Resolve membership against mountinfo, including bind-mounted subtree roots and escaped paths.
# Inspect every visible ancestor: an unlimited leaf or mount root does not waive a parent limit.
# The optional proc directory is a fixture seam, not an environment override of kernel detection.
gate_cap_mib() {
  local proc="${1:-/proc/self}" id controllers member line i kind mount_root mount path file cap
  local v1= v2= minimum=
  local fields=()
  if [ ! -r "$proc/cgroup" ] || [ ! -r "$proc/mountinfo" ]; then
    printf '\n'; return
  fi
  while IFS=: read -r id controllers member; do
    if [ "$id" = 0 ] && [ -z "$controllers" ]; then v2="$member"; fi
    case ",$controllers," in *,memory,*) v1="$member" ;; esac
  done < "$proc/cgroup"
  while IFS= read -r line; do
    read -r -a fields <<< "$line"
    for ((i=6; i < ${#fields[@]}; i++)); do
      [ "${fields[i]}" = - ] || continue
      kind="${fields[i+1]:-}"
      case "$kind" in
        cgroup2) member="$v2"; file=memory.max ;;
        cgroup)
          case ",${fields[i+3]:-}," in *,memory,*) ;; *) break ;; esac
          member="$v1"; file=memory.limit_in_bytes ;;
        *) break ;;
      esac
      [ -n "$member" ] || break
      mount_root="$(gate_mount_path "${fields[3]}")"
      mount="$(gate_mount_path "${fields[4]}")"
      mount="${mount%/}"
      if [ "$mount_root" = / ]; then
        path="$mount$member"
      elif [ "$member" = "$mount_root" ]; then
        path="$mount"
      elif [[ "$member" == "$mount_root/"* ]]; then
        path="$mount${member#"$mount_root"}"
      else
        break
      fi
      path="${path%/}"
      while :; do
        if [ -r "$path/$file" ]; then
          cap="$(gate_mib_of_bytes "$(< "$path/$file")")"
          if [ -n "$cap" ] && { [ -z "$minimum" ] || [ "$cap" -lt "$minimum" ]; }; then
            minimum="$cap"
          fi
        fi
        [ "$path" != "$mount" ] || break
        path="${path%/*}"
      done
      break
    done
  done < "$proc/mountinfo"
  printf '%s\n' "$minimum"
}

# mountinfo uses exactly three octal digits, while Bash printf %b can consume a fourth.
# Decode the kernel's four escapes explicitly, with backslash last to avoid double decoding.
gate_mount_path() {
  local path="$1"
  path="${path//\\040/ }"
  path="${path//\\011/$'\t'}"
  path="${path//\\012/$'\n'}"
  path="${path//\\134/\\}"
  printf '%s\n' "$path"
}

# Number of usable CPUs, from the affinity the scheduler gives this process where available.
gate_cpus() {
  local cpus
  cpus="$(gate_decimal "${BMA_GATE_CPUS:-}")"
  if [ "$cpus" -gt 0 ]; then
    printf '%s\n' "$cpus"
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

# Fill missing worker counts without printing them, preserving each caller-supplied count.
# A zero or non-numeric memory override falls back to the
# measured cap and the real CPU count; a test pins the deterministic override path.
gate_plan() {
  local budget cpus usable build_jobs test_threads
  budget="$(gate_decimal "${BMA_GATE_MEMORY_MIB:-}")"
  [ "$budget" != 0 ] || budget="$(gate_cap_mib "${1:-/proc/self}")"
  case "$budget" in '' | *[!0-9]*) budget="$GATE_MEMORY_FALLBACK_MIB" ;; esac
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
  export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-$build_jobs}"
  export NEXTEST_TEST_THREADS="${NEXTEST_TEST_THREADS:-$test_threads}"
  export RUST_TEST_THREADS="$NEXTEST_TEST_THREADS"
  # Exported so the printer names the budget that was actually chosen, including the fallback.
  export BMA_GATE_RESOLVED_MIB="$budget"
}

# The gate prints its plan before its first stage, so a memory-related failure has the numbers.
gate_plan_report() {
  gate_plan "${1:-/proc/self}"
  printf 'gate memory budget: %s MiB\n' "$BMA_GATE_RESOLVED_MIB"
  printf 'gate build jobs: %s\n' "$CARGO_BUILD_JOBS"
  printf 'gate test threads: %s\n' "$NEXTEST_TEST_THREADS"
}

# The release root key of release/keys/root.pub, `ssh-ed25519 <key>`. Fails when there is none yet.
# A test names a file of its own in BMA_ROOT_PUB.
root_key() {
  local key
  key="$(sed -n 's/^\(ssh-ed25519 [A-Za-z0-9+/=]*\).*$/\1/p' "${BMA_ROOT_PUB:-release/keys/root.pub}")"
  [ -n "$key" ] && printf '%s\n' "$key"
}
