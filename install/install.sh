#!/bin/sh
# Installs the BuffMyAgent helper on Linux and macOS, for the person who runs this. It needs no root
# and writes nothing outside the home folder. What it checks and what it cannot: docs/install.md.
#
#   sh install.sh                      install, start the service, join an org
#   sh install.sh --code-file <path>   the same on a server, with an enrolment code from a file
#
#   BMA_NO_SERVICE=1       no service: the program alone
#   BMA_ALLOW_UNSIGNED=1   take the newest build that nobody signed
#
# Nothing of a download is used before its signature was checked, and there is no way around that but
# BMA_ALLOW_UNSIGNED. A machine with no tool for it is told which one to install.

set -eu

# The release root key, an `ssh-ed25519 …` line. Empty in the repository: bin/release-installers
# writes the one of release/keys/root.pub here.
ROOT_KEY=''
RELEASES=https://github.com/developerz-ai/buffmyagent-open/releases/download

# The longest keys.json, manifest.json or signature, and the longest program, packed and unpacked.
SMALL=65536
LARGE=67108864
UNPACKED=268435456
# How many seconds ahead of this machine's clock a manifest may be signed. One from the year 2100 would
# make every later one an older one, for the helper it installs.
AHEAD=86400

say() { printf '%s\n' "$*" >&2; }
die() {
  say "install: $*"
  exit 1
}
have() { command -v "$1" >/dev/null 2>&1; }

# The name of this system in a manifest.
target() {
  case "$(uname -s) $(uname -m)" in
    'Linux x86_64' | 'Linux amd64') echo x86_64-unknown-linux-musl ;;
    'Linux aarch64' | 'Linux arm64') echo aarch64-unknown-linux-musl ;;
    'Darwin '*) echo universal-apple-darwin ;;
    *) die "there is no helper for $(uname -s) on $(uname -m)" ;;
  esac
}

# The tool that verifies an Ed25519 signature here. ssh-keygen is on macOS and on most Linux; it can
# since OpenSSH 8.1. OpenSSL can since version 3; the openssl of macOS is LibreSSL, which cannot.
verifier() {
  if have ssh-keygen; then
    # One that can verify asks for the rest of the arguments. An older one does not know the option.
    case "$(ssh-keygen -Y verify 2>&1)" in
      *'Too few arguments'*) echo ssh-keygen && return ;;
    esac
  fi
  if have openssl; then
    case "$(openssl version)" in
      'OpenSSL '[3-9]*) echo openssl && return ;;
    esac
  fi
  die "this machine has no tool that can check who made the download, so nothing was downloaded.
Install OpenSSH's ssh-keygen (Debian, Ubuntu: openssh-client; Fedora: openssh; Alpine: openssh-keygen)
or OpenSSL 3, and run this again."
}

# fetch <url> <file> <most bytes>. The limit of the shell holds for a server that sends on and on.
fetch() {
  (
    ulimit -f $(($3 / 512 + 1)) 2>/dev/null || :
    if have curl; then
      exec curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 -o "$2" "$1"
    fi
    exec wget -q -O "$2" "$1"
  ) || die "$1 could not be downloaded"
  [ "$(wc -c <"$2")" -le "$3" ] || die "$1 is larger than it may be"
}

# verify <namespace> <public key> <file>: ends the script unless <file>.sig is that key's.
verify() {
  case "$tool" in
    ssh-keygen)
      printf 'release namespaces="%s" %s\n' "$1" "$2" >"$work/signers"
      ssh-keygen -Y verify -f "$work/signers" -I release -n "$1" -s "$3.sig" <"$3" >/dev/null 2>&1
      ;;
    openssl) verify_with_openssl "$@" ;;
    *) false ;;
  esac || die "${3##*/} is not signed by the key it should be. Nothing was installed."
}

# The same signature without ssh-keygen. What is signed is the text SSHSIG, the namespace, an empty
# string, the name of the hash and the hash, each with its length before it; the signature is the
# last 64 bytes of its file; the key is the last 32 of its line. OpenSSL's verdict is the last word:
# whatever fails before it leaves it something that does not verify.
verify_with_openssl() {
  {
    printf '\060\052\060\005\006\003\053\145\160\003\041\000'
    printf '%s\n' "$2" | cut -d ' ' -f 2 | openssl base64 -d -A | tail -c 32
  } >"$work/key.der"
  sed '/^-----/d' "$3.sig" | tr -d '\n' | openssl base64 -d -A | tail -c 64 >"$work/raw.sig"
  {
    printf 'SSHSIG\000\000\000'
    # shellcheck disable=SC2059 # the length of the namespace as one byte
    printf "\\$(printf '%03o' "${#1}")"
    printf '%s\000\000\000\000\000\000\000\006sha512\000\000\000\100' "$1"
    openssl dgst -sha512 -binary "$3"
  } >"$work/signed"
  openssl pkeyutl -verify -pubin -keyform DER -inkey "$work/key.der" \
    -rawin -in "$work/signed" -sigfile "$work/raw.sig" >/dev/null 2>&1
}

# From standard input: these tools write the line of a file otherwise when its path has a backslash or
# a line break in it, and the path here is the person's home folder.
sha256() {
  if have sha256sum; then
    sha256sum <"$1" | cut -d ' ' -f 1
  elif have shasum; then
    shasum -a 256 <"$1" | cut -d ' ' -f 1
  else
    openssl dgst -sha256 -r <"$1" | cut -d ' ' -f 1
  fi
}

# field <file> <name>: one member of a signed file, which has one to a line.
field() {
  value="$(sed -n "s/^  \"$2\": \"\{0,1\}\([^\",]*\)\"\{0,1\},\{0,1\}\$/\1/p" "$1")"
  [ -n "$value" ] || die "${1##*/} has no $2"
  printf '%s\n' "$value"
}

# part <name>: url, sha256 or size of this system's program.
part() {
  value="$(sed -n "s/^    \"$system\": {.* \"$1\": \"\{0,1\}\([^\",} ]*\).*\$/\1/p" "$work/manifest.json")"
  [ -n "$value" ] || die "the release has no program for $system"
  printf '%s\n' "$value"
}

# seen <name>: serial or signed_at, as the helper of this machine saw it last. 0 where there was none.
# An installed one says itself where it keeps that; without one it is the place it would take.
seen() {
  folder=''
  [ ! -x "$program" ] || folder="$("$program" service folder 2>/dev/null || :)"
  if [ -z "$folder" ]; then
    case "$(uname -s)" in
      Darwin) folder="${BMA_STATE_DIR:-${BMA_CONFIG_DIR:-$HOME/Library/Application Support/BuffMyAgent}/state}" ;;
      *) folder="${BMA_STATE_DIR:-${XDG_STATE_HOME:-$HOME/.local/state}/buffmyagent}" ;;
    esac
  fi
  if [ ! -e "$folder/update.json" ]; then
    echo 0
    return
  fi
  value="$(tr '{,}' '[\n*]' <"$folder/update.json" | sed -n "s/^ *\"$1\" *: *\([0-9]\{1,\}\) *\$/\1/p")"
  [ -n "$value" ] || die "$folder/update.json does not read, so what this machine saw last is not known. Nothing was installed."
  printf '%s\n' "$value"
}

# The channel's files in $work, checked from the root key down to the manifest.
read_channel() {
  if [ "$channel" = unsigned ]; then
    fetch "$RELEASES/helper-unsigned/manifest.json" "$work/manifest.json" $SMALL
  else
    for name in keys.json keys.json.sig manifest.json manifest.json.sig; do
      fetch "$RELEASES/helper-$channel/$name" "$work/$name" $SMALL
    done
    verify buffmyagent-keys "$ROOT_KEY" "$work/keys.json"
    last="$(seen serial)"
    [ "$(field "$work/keys.json" serial)" -ge "$last" ] ||
      die "keys.json is older than the last one this machine saw. Nothing was installed."
    expires="$(field "$work/keys.json" expires_at)"
    [ "$(date +%s)" -lt "$expires" ] || die "the release key has expired. Nothing was installed."
    online="$(field "$work/keys.json" online_key)"
    verify buffmyagent-manifest "$online" "$work/manifest.json"
    signed="$(field "$work/manifest.json" signed_at)"
    last="$(seen signed_at)"
    [ "$signed" -ge "$last" ] || die "the manifest is older than the last one this machine saw. Nothing was installed."
    [ "$signed" -le $(($(date +%s) + AHEAD)) ] ||
      die "the manifest is signed in the future: is this machine's clock right? Nothing was installed."
  fi
  product="$(field "$work/manifest.json" product)"
  named="$(field "$work/manifest.json" channel)"
  [ "$product $named" = "helper $channel" ] ||
    die "the manifest is for $product on $named, not for the helper on $channel. Nothing was installed."
}

# The program of this system in $work/program, the one the manifest names.
read_program() {
  url="$(part url)"
  size="$(part size)"
  hash="$(part sha256)"
  case "$url" in "$RELEASES"/*) ;; *) die "the manifest names a program somewhere else: $url" ;; esac
  [ "$size" -le $LARGE ] || die "the program is larger than it may be"
  fetch "$url" "$work/program.gz" "$size"
  [ "$(wc -c <"$work/program.gz")" -eq "$size" ] || die "the program has not the size the manifest names"
  [ "$(sha256 "$work/program.gz")" = "$hash" ] || die "the program has not the hash the manifest names"
  if ! (
    ulimit -f $((UNPACKED / 512)) 2>/dev/null || :
    exec gzip -dc "$work/program.gz" >"$work/program" 2>/dev/null
  ) || [ "$(wc -c <"$work/program")" -gt $UNPACKED ]; then
    die "the program does not unpack, or is larger than it may be"
  fi
}

# older <a> <b>: version <a> is below <b>.
older() {
  printf '%s.%s\n' "$1" "$2" | awk -F. '{
    for (i = 1; i <= 3; i++) if ($i + 0 != $(i + 3) + 0) exit !($i + 0 < $(i + 3) + 0)
    exit 1
  }'
}

place() {
  (umask 022 && mkdir -p "$bin")
  if [ -x "$program" ]; then
    installed="$("$program" version 2>/dev/null | sed -n 's/^buffmyagent \([0-9.]*\)$/\1/p')"
    if [ -n "$installed" ] && older "$version" "$installed"; then
      die "version $installed is installed, and the channel names the older $version. Nothing was changed."
    fi
  fi
  chmod 755 "$work/program"
  [ "$("$work/program" version 2>/dev/null)" = "buffmyagent $version" ] ||
    die "the new version does not start on this system. Nothing was changed."
  # Brought beside its place and renamed, so that there is a whole program there at every moment.
  mv -f "$work/program" "$beside"
  mv -f "$beside" "$program"
  if [ "$(readlink "$bin/bma" 2>/dev/null)" = buffmyagent ] || [ ! -e "$bin/bma" ]; then
    ln -sf buffmyagent "$bin/bma"
  else
    say "$bin/bma is another program's: it was left alone, use buffmyagent."
  fi
  say "Installed version $version: $program"
  case ":$PATH:" in
    *":$bin:"*) ;;
    *) say "It is not on your PATH. Add this line to the file your shell reads: export PATH=\"\$HOME/.local/bin:\$PATH\"" ;;
  esac
}

enrol() {
  if [ -n "$code_file" ]; then
    "$program" enroll --code-file "$code_file"
  elif (: </dev/tty) 2>/dev/null; then
    # Standard input is this script when it was piped into the shell: the answers come from the person.
    "$program" enroll </dev/tty
  else
    say "Next, at a terminal: $program enroll"
  fi
}

main() {
  code_file=''
  while [ $# -gt 0 ]; do
    case "$1" in
      --code-file)
        [ $# -ge 2 ] || die "--code-file needs a path"
        code_file="$2"
        shift 2
        ;;
      *) die "unknown: $1. The only option is --code-file <path>." ;;
    esac
  done
  [ -d "${HOME:-}" ] || die "HOME names no folder"
  [ -z "${SUDO_USER:-}" ] || die "run this as yourself, without sudo: the helper belongs to one person"
  [ -z "$code_file" ] || [ -r "$code_file" ] || die "$code_file cannot be read"

  channel=stable tool=''
  if [ "${BMA_ALLOW_UNSIGNED:-}" = 1 ]; then
    channel=unsigned
    say "BMA_ALLOW_UNSIGNED=1: nobody signed this build. Whoever can change the download can change what runs here."
  elif [ -z "$ROOT_KEY" ]; then
    die "this copy carries no release key, because there is no signed release yet. Nothing was downloaded.
To try the newest unsigned build all the same, set BMA_ALLOW_UNSIGNED=1."
  else
    tool="$(verifier)"
  fi
  system="$(target)"
  have curl || have wget || die "curl or wget is needed"

  bin="$HOME/.local/bin"
  program="$bin/buffmyagent"
  beside="$bin/.buffmyagent.$$"
  work="$(mktemp -d "$HOME/.buffmyagent-install.XXXXXX")"
  trap 'rm -rf "$work" "$beside"' EXIT
  trap 'exit 1' HUP INT TERM

  read_channel
  version="$(field "$work/manifest.json" version)"
  read_program
  place

  if [ "${BMA_NO_SERVICE:-}" = 1 ]; then
    [ -z "$code_file" ] || enrol
    say "No service was installed. Start the helper with: $program run"
    return
  fi
  "$program" service install ||
    die "the program is installed and the service is not. Start the helper with: $program run"
  # On a machine that is enrolled this was an update: the service starts with the new program. 4 says
  # that nothing is enrolled; `enroll` starts the service itself.
  started=0
  "$program" service start || started=$?
  case $started in
    0) ;;
    4) enrol ;;
    *) die "the program is installed and the service did not start" ;;
  esac
}

# The last line, so that half a script does nothing.
main "$@"
