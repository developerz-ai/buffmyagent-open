#!/usr/bin/env bash
# PostToolUse(Edit|Write): formats the one Rust file just edited, as `bin/check` asks, with the
# toolchain of the checkout the file is in (a worktree under .claude/worktrees has its own).
# Through stdin: given a path, rustfmt also rewrites every module the file declares, and another
# agent may be editing one. Exit 2 shows the agent what does not parse; the edit has landed.
set -uo pipefail
file=$(sed -nE 's/.*"file_path"[[:space:]]*:[[:space:]]*"([^"\\]+)".*/\1/p' | head -n 1)
case "$file" in *.rs) ;; *) exit 0 ;; esac
[ -f "$file" ] && cd "$(dirname "$file")" || exit 0
root=$(git rev-parse --show-toplevel 2>/dev/null) && [ -f "$root/rust-toolchain.toml" ] || exit 0
export PATH="$HOME/.cargo/bin:$PATH"
if ! command -v rustfmt >/dev/null 2>&1; then
  echo 'format-edited: rustfmt is missing, nothing formatted: run bin/setup' >&2
  exit 0
fi
edition=$(sed -nE 's/^edition = "([0-9]+)"$/\1/p' "$root/Cargo.toml" | head -n 1)
if ! formatted=$(rustfmt --edition "${edition:-2024}" --emit stdout <"$file" 2>&1 && printf x); then
  printf '%s does not parse:\n%s\n' "$file" "$(head -n 20 <<<"$formatted")" >&2
  exit 2
fi
# The `x` kept the last newline, which `$(...)` drops.
printf '%s' "${formatted%x}" | cmp -s - "$file" || printf '%s' "${formatted%x}" >"$file"
