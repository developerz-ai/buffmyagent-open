# Releasing the helper

For the person who releases. How it is installed and what a machine checks: [docs/install.md](../docs/install.md).

**State: there is no root key, so nothing can be released on a signed channel.** `release/keys/root.pub` holds a comment. Until its key stands there, the release workflow publishes unsigned prereleases, a build for `stable` or `beta` does not compile, and the tools below refuse.

## The keys

| Key | Signs | Lives | Lost or leaked |
|---|---|---|---|
| Root, Ed25519 | `keys.json`, `install.sh`, `install.ps1` | Offline, with one person and a sealed copy with a second. Used at the ceremony, every 90 days, and when an install script changes | Every installed helper trusts it for good. Leaked: all of them must be installed again, from a new key |
| Online, Ed25519 | `manifest.json` | With the person who releases, on a hardware token or in a key service. Never in a repository, a workflow or a CI secret | Replaced with a new `keys.json` |

Both are OpenSSH keys, and the signatures are `ssh-keygen -Y sign`'s, each for one kind of file. `bin/release-sign` makes them and checks what it made. Where it takes a key, give it the private key's file, or the `.pub` file of a key that `ssh-agent` holds.

No workflow signs. Whoever has a token of this repository, and no key, can replace every file on the release page. A helper and a script do not take what they put there. The person with the key is the way around that, so `bin/release-sign` signs nothing because it lies on the page:

- a manifest that was signed before, when that signature holds. Only its date, its rollout and its lowest supported version change;
- a new manifest, when it is what `bin/release-manifest` makes from the programs, and GitHub attests each of them for `release.yml` and the tag of that version;
- an install script, when it is byte for byte what `bin/release-installers` makes from your checkout.

What that leaves open: an attestation says which commit a program was built from, and not that the commit is good. Somebody who can push a `v*` tag **and** gets the run approved has their program attested. That is what the two settings below are for, and why `bin/repro-check` is a step of a release. And your checkout is trusted: use a clone of your own, on the commit of the tag.

### Other identities

None exists yet. They say to the operating system who made the program, and no part of the update depends on them.

| Identity | For | Where it goes in |
|---|---|---|
| Apple Developer ID Application, and an App Store Connect API key for the notary | Gatekeeper opens a downloaded program; the keychain keeps knowing the helper after an update | the `build` job of `release.yml` for macOS, after `bin/release-build` and before anything is hashed |
| Windows code signing (Artifact Signing, or a certificate on a token) | SmartScreen, and `AllSigned` for `install.ps1` | the same place for Windows; `install.ps1` in the `package` job |
| A key for an `apt` and a `dnf` repository | `apt upgrade` | does not exist: the packages are files on the release page |

Each comes in through OIDC to the signing service where that exists, not as a file in a secret.

## The key ceremony

Once, by two people, on a machine that is never online again. Copy this repository and `ssh-keygen` to it.

1. `ssh-keygen -t ed25519 -C buffmyagent-root -f root`, with a passphrase. On a second medium, make the online key where it will live: `ssh-keygen -t ed25519 -C buffmyagent-online-1 -f online`, or on the token.
2. Write down the fingerprint: `ssh-keygen -lf root.pub`. Both people read it aloud from the paper later, in step 5.
3. Store `root` on two media in two places. Write down who has them.
4. Put the line of `root.pub` in `release/keys/root.pub`, under the comment, and change the comment and the first paragraphs of this file and of `docs/install.md`. That is a pull request of its own.
5. Both people compare the fingerprint of the file on `main` with the paper.
6. Sign the first `keys.json` (next section) with `--serial 1`.

Nothing on `main` changes the root key after that. A helper in the field knows the one it was built with.

## Before the first tag

Two settings on GitHub, made by an admin of the repository. A tag runs the workflow file of the commit it points at, so nothing in `release.yml` stops somebody who can push a tag to a commit of their own. These do.

1. **The environment `release`** (Settings, Environments): at least one required reviewer, no self-review where there is a second person, and under "Deployment branches and tags" the one tag rule `v*`. The jobs `attest` and `publish` wait in it, one after the other, so a release is approved twice. Look at the commit before the first: is it on `main`? An environment that does not exist is made by the first run, **without** any protection, so this comes before the tag.
2. **A ruleset for the tags `v*`** (Settings, Rules, Rulesets), like `sidecar release tags`: only an admin creates one, nobody moves or deletes one. Name `v*` and not every tag: the workflow makes the tag `helper-unsigned` itself, with a token that is no admin, and a rule that takes it in stops the release there. `helper-stable` is made by a person.

## Cutting a release

1. The version is `[workspace.package]` in `Cargo.toml`. A new one is a pull request of its own, with `Cargo.lock`. A version is used once: one that went out unsigned is not signed later.
2. On `main`, with `ci` green, push the tag: `git tag -a v<version> -m '<version>' <commit>`, `git push origin v<version>`. `release.yml` builds and packs; approve it, and it attests and makes a draft.
3. Check that the programs are this source: `BMA_CHANNEL=stable bin/repro-check <the unpacked Linux program>`.
4. Check out the tag. Fetch the channel's keys, the new manifest and the programs, and sign:

   ```sh
   git switch --detach v<version>
   mkdir channel programs
   gh release download helper-stable --pattern 'keys.json*' --dir channel
   gh release download v<version> --pattern manifest.json --pattern 'install.*' --dir channel
   gh release download v<version> --pattern '*.gz' --dir programs
   bin/release-sign manifest --online <key> --release <version> --rollout 10 --programs programs channel
   ```

   It is dated now. `--rollout` is how many of a hundred helpers take it. `--min-supported <version>` makes helpers below that version refuse all work until they are updated: only for a hole that is being used. A new release starts without one, so name it again when the last one had it.

   When it says that the manifest does not name these programs, or that GitHub does not attest one, somebody changed the release: do not sign, and find out who.
5. Publish the draft, so that the programs are there: `gh release edit v<version> --draft=false`. Then the channel: `gh release upload helper-stable --clobber channel/manifest.json channel/manifest.json.sig`. The first time make it: `gh release create helper-stable --latest=false --title 'The stable channel' --notes 'Read by the helper and the install scripts.'`
6. When `install/install.sh` or `install.ps1` changed: `bin/release-sign installers --root <key> channel`, and upload the two and their `.sig` files too.
7. Install it on a machine of your own with the script, which takes the release whatever the rollout is, and run the `install-matrix` workflow with `stable`.
8. Look at the fleet for a day, then sign again for 50 and for 100 of a hundred. A helper that was reached stays reached.

   ```sh
   gh release download helper-stable --pattern '*.json*' --dir channel --clobber
   bin/release-sign manifest --online <key> --release <version> --rollout 50 channel
   gh release upload helper-stable --clobber channel/manifest.json channel/manifest.json.sig
   ```

**At least every 30 days**, sign the manifest again in the same way and upload it, with or without a release: `doctor` on every machine warns about a channel that says nothing new for longer. The release and the rollout are named each time, from your own notes: an older manifest that was signed once could lie on the page.

## Taking a release back

A helper never goes to a lower version. So:

1. Stop it: sign the manifest again with `--rollout 0` and upload it. No other helper takes it by itself, not even one that has downloaded it and waits for a quiet moment. The install scripts still do: go on to the next step at once.
2. Sign the last good release's manifest: download that one's `manifest.json` and its programs, sign it as in step 4 of a release with `--rollout 100`, upload it. New machines get the good one, and helpers above it stay where they are.
3. Release the good code under a **higher** version. That is what brings back the helpers that took the bad one.

A version that does not connect needs none of this for the helpers: each keeps the old one, and tries the new one again every three days until there is another.

## A new online key

Every 90 days at the latest: after that no helper updates and no script installs. A calendar entry for day 75 is the reminder.

```sh
bin/release-sign keys --root <root key> --online <the new or the same public key> --serial <the last one + 1> channel
bin/release-sign manifest --online <that key> --release <version> --rollout <as before> channel
```

The last serial is in your own notes: the file on the page could be an older one. Under a new key the old signature is worth nothing, so the manifest is signed as a new one, with `--programs programs`.

Upload all four files together. A helper that looks in the second between two of them refuses what it sees, and looks again six hours later.

## The online key leaked

Whoever has it can sign a release that every helper takes, if they can also put it where the helpers look.

1. Make a new online key. Sign a `keys.json` with the next serial, and a manifest from the programs, and upload them **now**. A helper that saw the new `keys.json` never takes the old key again, nor does the install script on its machine.
2. Look at the files of `helper-stable` and of the last release: are they yours? `bin/release-sign check channel`, and the hashes in the run of `release.yml`.
3. What is left open: a machine that has not looked since, and new machines, take the old key until its `expires_at`, if somebody stands between them and GitHub. That is why it is 90 days and not a year. Say so publicly, with the date.
4. If a release by the thief went out: release a higher version at `--rollout 100` with `--min-supported` at that version.

**The root key leaked**: there is no way to tell the helpers in the field. Make a new root in a new ceremony, release with it, tell everybody to install again, and say why.

## Reproducing

`bin/repro-check` builds the Linux program twice from nothing, in a container pinned by digest, and compares the bytes; with a file it compares with that. The toolchain, the crates (`Cargo.lock` with checksums) and the only date in it, the commit's, are fixed. `bin/release-package` makes the same packages from the same program.

macOS and Windows are built on GitHub's runners with their own linker and SDK, which GitHub changes. Two builds there have not been compared, so what differs is not known. The attestation says which commit and which run made a file: [docs/install.md](../docs/install.md#what-is-not-checked) has the line.
