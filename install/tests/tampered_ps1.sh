#!/usr/bin/env bash
# install/tests/tampered_ps1.sh: the cases of tampered.sh for install.ps1. The releases are made here,
# each in a folder, and install/tests/tampered.ps1 goes through them: on Windows with `powershell.exe`,
# the 5.1 every Windows has, elsewhere with PowerShell 7 in a container.
set -euo pipefail
# shellcheck source=install/tests/lib.sh
. "$(dirname "$0")/lib.sh"

# keep <folder> <what> <words>: the release as it is now becomes a case, and is put back in order.
keep() {
  mkdir -p "$site/cases/$1"
  cp -r "$site/helper-stable" "$site/v$version" "$site/cases/$1/"
  printf '%s | %s | %s\n' "$1" "$2" "$3" >>"$site/cases.txt"
  restore
}

serve
publish
manifest="$site/helper-stable/manifest.json"
keys="$site/helper-stable/keys.json"

for packed in "$site/v$version"/*windows*.gz; do flip "$packed" 40; done
keep program 'one byte changed in the program' 'has not the hash'
for packed in "$site/v$version"/*windows*.gz; do printf x >>"$packed"; done
keep longer 'a longer program' 'larger than it may be'
flip "$manifest" 5
keep manifest 'one byte changed in the manifest' 'manifest.json is not signed'
flip "$manifest.sig" 200
keep signature 'one byte changed in the signature' 'manifest.json is not signed'
flip "$keys" 14
keep keys 'one byte changed in the keys' 'keys.json is not signed'
sign other manifest "$manifest"
keep other 'a manifest signed by another key' 'manifest.json is not signed'
sign root manifest "$manifest"
keep root 'a manifest signed by the root key' 'manifest.json is not signed'
sed "s/\"expires_at\": .*/\"expires_at\": $(($(date +%s) - 1))/" "$keys" >"$keys.new"
mv "$keys.new" "$keys"
sign root keys "$keys"
keep expired 'an expired release key' 'has expired'
sed 's/"channel": "stable"/"channel": "beta"/' "$manifest" >"$manifest.new"
mv "$manifest.new" "$manifest"
sign online manifest "$manifest"
keep channel 'a manifest of another channel' 'not for the helper'
sed "s/\"signed_at\": .*/\"signed_at\": $(($(date +%s) + 90000)),/" "$manifest" >"$manifest.new"
mv "$manifest.new" "$manifest"
sign online manifest "$manifest"
keep future 'a manifest from the day after tomorrow' 'signed in the future'
head -c 268435457 /dev/zero | offer x86_64-pc-windows-msvc
keep large 'a program that unpacks to more than it may' 'larger than it may be'
keep order 'in order again' -
publish_unsigned

export BMA_VERSION_FOLDER="v$version" BMA_SOURCE="$root"
script="$root/install/tests/tampered.ps1"
if command -v powershell.exe >/dev/null; then
  BMA_SOURCE="$(cygpath -w "$root")" powershell.exe -NoProfile -ExecutionPolicy Bypass \
    -File "$(cygpath -w "$script")" -Site "$(cygpath -w "$site")"
else
  # PowerShell gives a program on Linux its input as text, with one more line end; on Windows it gives
  # it the file. So here ssh-keygen is one that takes the last line, an empty one, off again.
  docker build -q -t bma-install-test-pwsh - >/dev/null <<DOCKER
FROM mcr.microsoft.com/powershell:7.5-debian-bookworm
RUN apt-get update -q && apt-get install -yq openssh-client && useradd -u $(id -u) person
RUN printf '#!/bin/sh\nsed "\$ d" | /usr/bin/ssh-keygen "\$@"\n' >/usr/local/bin/ssh-keygen
RUN chmod 755 /usr/local/bin/ssh-keygen
DOCKER
  docker run --rm --network host --user "$(id -u):$(id -g)" -e HOME=/tmp -e BMA_RELEASES \
    -e BMA_VERSION_FOLDER -e BMA_SOURCE -v "$root:$root:ro" -v "$site:$site" \
    bma-install-test-pwsh pwsh -NoProfile -File "$script" -Site "$site"
fi
echo '✓ all as it should be'
