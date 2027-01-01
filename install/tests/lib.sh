# Shared by the tests of the install scripts. Sourced, never run. It makes a release channel with keys
# of its own, drawn for the run, serves it on this machine, and has one line for each case.
#
# The helper in it is a shell script that writes down how it was called: these tests are about what the
# install script does before the first program runs. The real program is in bins/helper/tests, and
# here when BMA_TEST_HELPER is the path of one built for this machine.
# shellcheck shell=bash

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
site="$(mktemp -d)"
server=''
cleanup() {
  if [ -n "$server" ]; then
    kill "$server" 2>/dev/null || true
    # Windows removes no folder that a program still has open.
    wait "$server" 2>/dev/null || true
  fi
  rm -rf "$site"
}
trap cleanup EXIT

failed=0
pass() { printf 'ok    %s\n' "$1"; }
fault() {
  failed=1
  printf 'FAIL  %s\n' "$1"
  [ -z "${2:-}" ] || printf '%s\n' "$2" | sed 's/^/      /'
}
verdict() {
  [ "$failed" -eq 0 ] || exit 1
  echo '✓ all as it should be'
}

# The stand-in for the helper of version $1, on standard output.
helper() {
  cat <<SH
#!/bin/sh
[ "\$1" = version ] && { echo 'buffmyagent $1'; exit 0; }
[ "\$*" != 'service folder' ] || exit 0
echo "\$*" >>"\$HOME/called"
[ "\$*" != 'service start' ] || exit 4
SH
}

# A server that answers with the files of $site, on a port it chose: $port. It stands in no folder of
# the test. `python3 -m http.server` asks for the name of its own address first, and a Mac may take half
# a minute to say that it has none.
serve() {
  local python=python3
  # Windows has it under the other name; its `python3` opens the store.
  case "$(uname -s)" in MINGW* | MSYS*) python=python ;; esac
  : >"$site/log"
  "$python" -u - "$site" >"$site/log" 2>&1 <<'PY' &
import functools, http.server, socket, sys
socket.getfqdn = lambda name="": name
handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=sys.argv[1])
server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
print("port", server.server_port, "is open")
server.serve_forever()
PY
  server=$!
  local until=$((SECONDS + 60))
  while [ "$SECONDS" -lt "$until" ]; do
    port="$(sed -n 's/^port \([0-9]*\) is open.*/\1/p' "$site/log")"
    [ -z "$port" ] || return 0
    kill -0 "$server" 2>/dev/null || break
    sleep 0.1
  done
  echo 'the test server did not start:' >&2
  cat "$site/log" >&2
  exit 1
}

# The signature of key $1 of this run on file $3, as a file of the kind $2 (manifest, keys). Whatever is
# in it: that is what bin/release-sign refuses to do.
sign() {
  rm -f "$3.sig"
  ssh-keygen -q -Y sign -f "$site/keys/$1" -n "buffmyagent-$2" "$3"
}

# offer <target>: a release in order whose program for that system is what comes in, whatever it is.
offer() {
  gzip -n >"$site/v$version/buffmyagent-$version-$1.gz"
  cp "$site/v$version"/*.gz "$site/helper-stable/"
  "$root/bin/release-manifest" "$site/helper-stable" stable >/dev/null
  rm "$site/helper-stable"/*.gz
  sign online manifest "$site/helper-stable/manifest.json"
}

# bin/release-sign, where GitHub is a stand-in: it attests the programs that are in $site/attested, for
# the workflow and the tag they have to be from.
release_sign() {
  if [ ! -d "$site/stand-ins" ]; then
    mkdir -p "$site/stand-ins" "$site/attested"
    cat >"$site/stand-ins/gh" <<SH
#!/bin/sh
echo "\$*" >>'$site/asked-gh'
case "\$*" in
  'attestation verify '*' --repo developerz-ai/buffmyagent-open --signer-workflow developerz-ai/buffmyagent-open/.github/workflows/release.yml --source-ref refs/tags/v$version --deny-self-hosted-runners') ;;
  *) exit 1 ;;
esac
for known in '$site/attested'/*; do cmp -s "\$known" "\$3" && exit 0; done
exit 1
SH
    chmod +x "$site/stand-ins/gh"
  fi
  PATH="$site/stand-ins:$PATH" "$root/bin/release-sign" "$@"
}

# A whole release in $site, made with the tools a real one is made with. `$site/keys` has the keys.
publish() {
  local target key
  version="$("$root/bin/release-version")"
  export BMA_RELEASES="http://127.0.0.1:$port" BMA_ROOT_PUB="$site/keys/root.pub"
  mkdir -p "$site/keys" "$site/helper-stable" "$site/v$version"
  for key in root online other; do
    ssh-keygen -q -t ed25519 -N '' -C "$key" -f "$site/keys/$key"
  done
  channel="$site/helper-stable"
  for target in x86_64-unknown-linux-musl aarch64-unknown-linux-musl universal-apple-darwin \
    x86_64-pc-windows-msvc aarch64-pc-windows-msvc; do
    if [ -n "${BMA_TEST_HELPER:-}" ] && [ "$target" = "$(target)" ]; then
      gzip -nc "$BMA_TEST_HELPER"
    else
      helper "$version" | gzip -n
    fi >"$channel/buffmyagent-$version-$target.gz"
  done
  {
    "$root/bin/release-manifest" "$channel" stable
    "$root/bin/release-installers" "$channel" stable
    release_sign keys --root "$site/keys/root" --online "$site/keys/online.pub" --serial 1 "$channel"
    cp "$channel"/*.gz "$site/attested/"
    release_sign manifest --online "$site/keys/online" --release "$version" --rollout 100 \
      --programs "$channel" "$channel"
  } >"$site/made" 2>&1 || {
    cat "$site/made" >&2
    exit 1
  }
  mv "$channel"/*.gz "$site/v$version/"
  local_copy "$channel/install.sh"
  local_copy "$channel/install.ps1"
  cp -r "$site/helper-stable" "$site/v$version" "$site/keys/"
}

# The same programs on the channel nobody signs, with the scripts as they are published there.
publish_unsigned() {
  local folder="$site/helper-unsigned"
  mkdir "$folder"
  cp "$site/v$version"/*.gz "$folder/"
  "$root/bin/release-manifest" "$folder" unsigned >/dev/null
  "$root/bin/release-installers" "$folder" unsigned >/dev/null
  rm "$folder"/*.gz
  local_copy "$folder/install.sh"
  local_copy "$folder/install.ps1"
}

# Has a published install script look at this machine's server, which has no TLS. Nothing else of it
# changes.
local_copy() {
  sed -e "s|^RELEASES=.*|RELEASES=$BMA_RELEASES|" -e "s|^\\\$Releases = .*|\$Releases = '$BMA_RELEASES'|" \
    -e "s|'=https'|'=http'|g" "$1" >"$1.new"
  mv "$1.new" "$1"
}

# Puts the release back as it was made.
restore() {
  rm -rf "$site/helper-stable" "$site/v$version"
  cp -r "$site/keys/helper-stable" "$site/keys/v$version" "$site/"
}

# Another byte at offset $2 of file $1, of the same length.
flip() {
  local byte
  byte="$(dd if="$1" bs=1 skip="$2" count=1 2>/dev/null | od -An -tu1 | tr -d ' ')"
  # shellcheck disable=SC2059 # the byte, as an octal escape
  printf "\\$(printf %03o $((byte ^ 1)))" | dd of="$1" bs=1 seek="$2" conv=notrunc 2>/dev/null
}

# This machine's target, as the script names it.
target() {
  case "$(uname -s) $(uname -m)" in
    Darwin*) echo universal-apple-darwin ;;
    *arm64 | *aarch64) echo aarch64-unknown-linux-musl ;;
    *) echo x86_64-unknown-linux-musl ;;
  esac
}
