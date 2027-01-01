#!/usr/bin/env bash
# install/tests/tampered.sh: a release with one thing wrong in it is not installed. After each case the
# home folder is empty: not one file, and no program was run. Before and after them, the same release
# with nothing wrong is installed, so a script that refuses everything does not pass.
#
# Every case runs once with each tool that can verify a signature here, ssh-keygen and OpenSSL 3.
# `BMA_TEST_VERIFIERS="ssh-keygen openssl"` makes a missing one a failure instead of a note.
#
# shellcheck disable=SC2016 # what is in single quotes is for another shell, or is a folder's name
set -euo pipefail
# shellcheck source=install/tests/lib.sh
. "$(dirname "$0")/lib.sh"

home="$site/home"
tools="$site/tools"

# A PATH with what the script needs and, of the tools that verify, only $1.
only() {
  local name found
  rm -rf "$tools"
  mkdir "$tools"
  for name in sh cat sed awk tr cut tail wc date uname mktemp mkdir rm cp mv ln chmod readlink gzip \
    curl sha256sum shasum "$1"; do
    found="$(command -v "$name" || true)"
    [ -z "$found" ] || ln -s "$found" "$tools/$name"
  done
}

# With the home folder as it is.
start() {
  said="$(env -i HOME="$home" PATH="$tools" ${extra[@]+"${extra[@]}"} \
    sh "$site/helper-stable/install.sh" </dev/null 2>&1)"
}

run() {
  rm -rf "$home"
  mkdir "$home"
  start
}

# A helper of version $1 is installed here, and works.
has() {
  rm -rf "$home"
  mkdir -p "$home/.local/bin"
  helper "$1" >"$home/.local/bin/buffmyagent"
  chmod +x "$home/.local/bin/buffmyagent"
}

# stays <what> <words>: refused, and that helper is there as before with nothing beside it.
stays() {
  local before
  before="$(cat "$home/.local/bin/buffmyagent")"
  if start; then
    fault "$1: it was installed" "$said"
  elif [[ "$said" != *"$2"* ]]; then
    fault "$1: refused for another reason" "$said"
  elif [ "$(cat "$home/.local/bin/buffmyagent")" != "$before" ] || [ "$(ls -A "$home/.local/bin")" != buffmyagent ]; then
    fault "$1: something changed" "$(ls -lA "$home/.local/bin")"
  else
    pass "$1"
  fi
  restore
}

# What the helper of this machine saw last, in the folder $1.
saw() {
  mkdir -p "$1"
  printf '%s\n' "$2" >"$1/update.json"
}

installs() {
  if run && [ -x "$home/.local/bin/buffmyagent" ] && [ "$(cat "$home/called")" = $'service install\nservice start' ]; then
    pass "$1"
  else
    fault "$1" "$said"
  fi
}

# refuses <what> <words the script says>
refuses() {
  if run; then
    fault "$1: it was installed" "$said"
  elif [ -n "$(ls -A "$home")" ]; then
    fault "$1: something was written" "$(find "$home")"
  elif [[ "$said" != *"$2"* ]]; then
    fault "$1: refused for another reason" "$said"
  else
    pass "$1"
  fi
  restore
}

cases() {
  local manifest="$site/helper-stable/manifest.json" keys="$site/helper-stable/keys.json"
  local packed
  packed="$site/v$version/buffmyagent-$version-$(target).gz"

  extra=()
  installs 'a release in order is installed, and its service'

  flip "$packed" 40
  refuses 'one byte changed in the program' 'has not the hash'
  printf x >>"$packed"
  refuses 'a longer program' 'is larger than it may be'
  truncate -s -1 "$packed" 2>/dev/null || dd if="$site/keys/v$version/${packed##*/}" of="$packed" bs=1 count=50 2>/dev/null
  refuses 'a shorter program' 'has not the size'

  flip "$manifest" 5
  refuses 'one byte changed in the manifest' 'manifest.json is not signed'
  flip "$manifest.sig" 200
  refuses 'one byte changed in the signature of the manifest' 'manifest.json is not signed'
  flip "$keys" 14
  refuses 'one byte changed in the keys' 'keys.json is not signed'
  flip "$keys.sig" 200
  refuses 'one byte changed in the signature of the keys' 'keys.json is not signed'

  sign other manifest "$manifest"
  refuses 'a manifest signed by another key' 'manifest.json is not signed'
  sign root manifest "$manifest"
  refuses 'a manifest signed by the root key' 'manifest.json is not signed'
  sign other keys "$keys"
  refuses 'keys signed by another root' 'keys.json is not signed'
  cp "$keys.sig" "$manifest.sig"
  refuses 'the signature of the keys on the manifest' 'manifest.json is not signed'
  rm "$manifest.sig"
  refuses 'no signature' 'could not be downloaded'

  sed "s/\"expires_at\": .*/\"expires_at\": $(($(date +%s) - 1))/" "$keys" >"$keys.new"
  mv "$keys.new" "$keys"
  sign root keys "$keys"
  refuses 'an expired release key' 'has expired'

  sed 's/"product": "helper"/"product": "companion"/' "$manifest" >"$manifest.new"
  mv "$manifest.new" "$manifest"
  sign online manifest "$manifest"
  refuses 'a manifest of another product' 'not for the helper'
  sed 's/"channel": "stable"/"channel": "beta"/' "$manifest" >"$manifest.new"
  mv "$manifest.new" "$manifest"
  sign online manifest "$manifest"
  refuses 'a manifest of another channel' 'not for the helper'
  sed "s|\"url\": \"$BMA_RELEASES|\"url\": \"http://localhost:$port|" "$manifest" >"$manifest.new"
  mv "$manifest.new" "$manifest"
  sign online manifest "$manifest"
  refuses 'a program at another place' 'somewhere else'

  sed "s/\"signed_at\": .*/\"signed_at\": $(($(date +%s) + 90000)),/" "$manifest" >"$manifest.new"
  mv "$manifest.new" "$manifest"
  sign online manifest "$manifest"
  refuses 'a manifest from the day after tomorrow' 'signed in the future'
  head -c 268435457 /dev/zero | offer "$(target)"
  refuses 'a program that unpacks to more than it may' 'larger than it may be'

  has 999.0.0
  stays 'an older version over a newer one' 'names the older'
  has 0.0.1
  echo 'this is no program' | offer "$(target)"
  stays 'a program that does not start, over one that works' 'does not start on this system'
  has 0.0.1
  # The last step fails, as on a full disk or in a folder that is locked.
  rm "$tools/mv"
  printf '#!/bin/sh\ncase "$3" in */buffmyagent) echo "mv: no" >&2; exit 1 ;; esac\nexec %s "$@"\n' "$(command -v mv)" >"$tools/mv"
  chmod +x "$tools/mv"
  stays 'a program that does not get to its place' 'mv: no'
  only "$verifier"

  # A helper was here, and saw what came after these keys and this manifest.
  local state="$home/.local/state/buffmyagent" signed
  [ "$(uname -s)" != Darwin ] || state="$home/Library/Application Support/BuffMyAgent/state"
  signed="$(sed -n 's/^  "signed_at": \([0-9]*\).*/\1/p' "$manifest")"
  has 0.0.1
  saw "$state" '{"auto":true,"serial":2,"signed_at":1}'
  stays 'keys from before the last ones this machine saw' 'keys.json is older'
  has 0.0.1
  saw "$state" "{\"auto\":true,\"serial\":1,\"signed_at\":$((signed + 1))}"
  stays 'a manifest from before the last one this machine saw' 'the manifest is older'
  has 0.0.1
  saw "$state" '{"auto":tr'
  stays 'with no telling what this machine saw' 'does not read'
  has 0.0.1
  # It keeps that somewhere else, and says where.
  saw "$home/else where" '{"serial":2,"signed_at":1}'
  printf '#!/bin/sh\ncase "$*" in version) echo "buffmyagent 0.0.1" ;; "service folder") echo "$HOME/else where" ;; esac\n' \
    >"$home/.local/bin/buffmyagent"
  stays 'the same, seen by a helper with a folder of its own' 'keys.json is older'
  # As the helper writes it.
  has 0.0.1
  saw "$state" "$(printf '{\n  "auto": true,\n  "serial": 1,\n  "signed_at": %s,\n  "newest": "0.0.1"\n}' "$signed")"
  if start; then pass 'what this machine saw last is taken again'; else fault 'what it saw last is refused' "$said"; fi

  installs 'and the release in order still is'
}

serve
publish
for verifier in ssh-keygen openssl; do
  if [ "$verifier" = openssl ]; then
    case "$(openssl version 2>/dev/null)" in
      'OpenSSL '[3-9]*) ;;
      *)
        case " ${BMA_TEST_VERIFIERS:-} " in *' openssl '*) fault 'OpenSSL 3 is not here' ;; esac
        echo 'note  no OpenSSL 3 here: its half was not run'
        continue
        ;;
    esac
  fi
  echo "→ $verifier"
  only "$verifier"
  cases
done

echo '→ home folders, and a shell that lets everybody write'
only ssh-keygen
usual="$home"
for name in 'a b' "o'brien" 'q"x' 'd$HOME' 'back\slash' '*' $'new\nline'; do
  home="$site/homes/$name"
  mkdir -p "${home%/*}"
  installs "$(printf '%q' "$name")"
done
home="$usual"
umask 000
run
umask 022
others="$(find "$home/.local" ! -type l -perm -002)"
if [ -z "$others" ]; then
  pass 'nobody else can write what was installed'
else
  fault 'others can write what was installed' "$others"
fi

echo '→ no tool that verifies'
only true
extra=()
asked="$(wc -l <"$site/log")"
refuses 'a machine without one is told' 'no tool that can check'
[ "$(wc -l <"$site/log")" -eq "$asked" ] || fault 'something was downloaded all the same'
printf '#!/bin/sh\necho "unknown option -- Y" >&2\nexit 1\n' >"$tools/ssh-keygen"
printf '#!/bin/sh\necho "LibreSSL 3.3.6"\n' >"$tools/openssl"
chmod +x "$tools/ssh-keygen" "$tools/openssl"
refuses 'and so is one whose tools are too old' 'no tool that can check'

echo '→ no release key'
only ssh-keygen
cp "$root/install/install.sh" "$site/helper-stable/install.sh"
refuses 'the script of the repository installs nothing' 'carries no release key'

echo '→ a build nobody signed'
publish_unsigned
only true
cp "$site/helper-unsigned/install.sh" "$site/helper-stable/install.sh"
refuses 'it is not installed unasked' 'carries no release key'
extra=(BMA_ALLOW_UNSIGNED=1)
cp "$site/helper-unsigned/install.sh" "$site/helper-stable/install.sh"
installs 'it is installed when it is asked for by name'
[[ "$said" == *'nobody signed this build'* ]] || fault 'and nobody was warned' "$said"
flip "$site/v$version/buffmyagent-$version-$(target).gz" 40
refuses 'one that is damaged is not' 'has not the hash'

verdict
