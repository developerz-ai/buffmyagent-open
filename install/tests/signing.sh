#!/usr/bin/env bash
# install/tests/signing.sh: bin/release-sign signs nothing because it lies on the release page. Whoever
# has a token of the repository and no key can put any file there, and the person with the key is the
# one who fetches it. After each case there is no new signature.
set -euo pipefail
# shellcheck source=install/tests/lib.sh
. "$(dirname "$0")/lib.sh"

serve
publish
channel="$site/helper-stable"
manifest="$channel/manifest.json"
programs="$site/programs"

# Everything as it was published, and the packed programs beside it.
fresh() {
  restore
  rm -rf "$programs"
  cp -r "$site/v$version" "$programs"
}

# Signs the manifest for this release and 10 of 100 helpers.
manifest() {
  release_sign manifest --online "$site/keys/online" --release "$version" --rollout 10 "$@" "$channel" 2>&1
}

signs() {
  local said
  if said="$("${@:2}")"; then pass "$1"; else fault "$1" "$said"; fi
}

# refuses <what> <words> <command>
refuses() {
  local said before
  before="$(cat "$channel"/*.sig)"
  if said="$("${@:3}")"; then
    fault "$1: it was signed" "$said"
  elif [[ "$said" != *"$2"* ]]; then
    fault "$1: refused for another reason" "$said"
  elif [ "$(cat "$channel"/*.sig 2>/dev/null)" != "$before" ]; then
    fault "$1: there is another signature"
  else
    pass "$1"
  fi
  fresh
}

echo '→ a manifest that is signed again'
fresh
cp "$manifest" "$site/before"
signs 'the same one, with another date and rollout' manifest --min-supported 0.1.0
changed="$({ diff "$site/before" "$manifest" || true; } | sed -n 's/^> *"\([a-z_]*\)".*/\1/p' | tr '\n' ' ')"
case "$changed" in
  'min_supported rollout_percent ' | 'signed_at min_supported rollout_percent ') pass 'and nothing else in it changed' ;;
  *) fault 'more in it changed' "$changed" ;;
esac
fresh
sed 's/"sha256": "../"sha256": "00/' "$manifest" >"$manifest.new" && mv "$manifest.new" "$manifest"
refuses 'one that names other programs' 'is not signed by the key it should be' manifest
sed 's/"version": .*/"version": "9.9.9",/' "$manifest" >"$manifest.new" && mv "$manifest.new" "$manifest"
refuses 'one that names another version' 'is not signed by the key it should be' manifest
sign other manifest "$manifest"
refuses 'one that somebody else signed' 'is not signed by the key it should be' manifest
rm "$manifest.sig"
refuses 'one that nobody signed' 'was never signed' manifest
# A manifest from last month, signed by the right key.
sed 's/"version": .*/"version": "0.0.9",/' "$manifest" >"$manifest.new" && mv "$manifest.new" "$manifest"
sign online manifest "$manifest"
refuses 'one of another release, that was signed once' "is for 0.0.9 on stable, not for $version" manifest

echo '→ a manifest that is signed the first time'
rm "$manifest.sig"
: >"$site/asked-gh"
signs 'made from programs that are attested' manifest --programs "$programs"
[ "$(wc -l <"$site/asked-gh")" -eq 5 ] || fault 'not every program was asked about' "$(cat "$site/asked-gh")"
[ "$(sed 's/"rollout_percent": 10,/"rollout_percent": 100,/; /signed_at/d' "$manifest")" = "$(sed '/signed_at/d' "$site/before")" ] ||
  fault 'it names something else' "$(cat "$manifest")"
fresh
rm "$manifest" "$manifest.sig"
signs 'the same with none on the page' manifest --programs "$programs"
fresh
for packed in "$programs"/*linux*.gz; do flip "$packed" 40; done
refuses 'from a program that is not attested' 'does not attest' manifest --programs "$programs"
rm "$manifest.sig"
sed 's/"sha256": "../"sha256": "00/' "$manifest" >"$manifest.new" && mv "$manifest.new" "$manifest"
refuses 'where the page names other programs' 'does not name these programs' manifest --programs "$programs"
sed "s|\"url\": \"$BMA_RELEASES|\"url\": \"https://example.com|" "$manifest" >"$manifest.new" && mv "$manifest.new" "$manifest"
refuses 'where the page names another place' 'does not name these programs' manifest --programs "$programs"
rm "$programs"/*windows*.gz
refuses 'with a program missing' 'does not name these programs' manifest --programs "$programs"
rm "$programs"/*
refuses 'with none' 'has no buffmyagent-' manifest --programs "$programs"

echo '→ the install scripts'
installers() { release_sign installers --root "$site/keys/root" "$channel" 2>&1; }
as_published() { "$root/bin/release-installers" "$channel" stable >/dev/null; }
as_published
signs 'as this checkout makes them' installers
for file in install.sh install.ps1; do
  as_published
  rm -f "$channel"/install.*.sig
  echo '# more' >>"$channel/$file"
  refuses "$file with a line more" 'is not what this checkout makes' installers
done

echo '→ keys.json'
renew() {
  release_sign keys --root "$site/keys/root" --online "$site/keys/online.pub" --serial "$1" "$channel" 2>&1
}
refuses 'a serial that was used' 'is not above' renew 1
signs 'the next one, and the manifest signed again under the same key' renew 2
signs 'and that' manifest
verdict
