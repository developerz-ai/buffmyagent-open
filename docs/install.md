# Installing the helper

**There is no signed release yet.** The key that signs releases does not exist, so the install scripts stop and say so. Builds that nobody signed are published from the first version tag on, and a script takes one only when you ask for it by name (below). This page says what holds once there is a signed release, and what does not.

## One line

| System | Line |
|---|---|
| Linux, macOS | `curl -fsSL https://github.com/developerz-ai/buffmyagent-open/releases/download/helper-stable/install.sh \| sh` |
| Windows 10 and 11, in PowerShell | `irm https://github.com/developerz-ai/buffmyagent-open/releases/download/helper-stable/install.ps1 \| iex` |

The script

1. downloads the program for your system and checks it (next section),
2. puts it in `~/.local/bin` (Windows: `%LOCALAPPDATA%\Programs\BuffMyAgent`), as `buffmyagent` and `bma`,
3. sets up a service of yours that starts the helper when you sign in, and
4. runs `buffmyagent enroll`, which joins this machine to your org.

It needs no root and no administrator, and it refuses to run under `sudo`. It writes nothing outside your home folder and edits no file of your shell: when the folder is not on your `PATH`, it prints the line to add. Run it again at any time to get the newest version.

A server nobody sits at: put the enrolment code in a file. With `BMA_NO_SERVICE=1` there is no service, only the program, which you start with `buffmyagent run`.

```sh
curl -fsSL https://github.com/developerz-ai/buffmyagent-open/releases/download/helper-stable/install.sh | BMA_NO_SERVICE=1 sh -s -- --code-file ./code
```

## What is checked

The script carries one key, the release root key. It is the line in [`release/keys/root.pub`](../release/keys/root.pub).

| Checked | Against |
|---|---|
| `keys.json`, which names the key that signs releases | the root key |
| that key has not expired: it lives 90 days at most | your clock |
| the manifest, which names the version and each program | that key |
| the manifest is for the helper, and for the stable channel, and not from the future | the script, your clock |
| the keys and the manifest are not older than the last ones the helper of this machine saw | `update.json` in its state folder, where there is a helper |
| the program has the size and the SHA-256 the manifest names | the manifest |
| the version is not below the one you have | `buffmyagent version` |
| the program starts here and says that version | itself |

Only then is anything put in its place. One wrong byte in any of these files, or a signature by another key, and nothing is installed. There is no second way that checks less: a machine with no tool that can verify a signature is told which one to install.

| System | Verifies with |
|---|---|
| macOS 11 and later | `ssh-keygen`, which is there |
| Linux | `ssh-keygen` of OpenSSH 8.1 or later, else OpenSSL 3. Most desktops and servers have one. A bare Fedora or Alpine container has neither |
| Windows | `ssh-keygen` of OpenSSH 8.1 or later. Windows 11 has it. On a Windows 10 where it is missing or older: Settings, Optional features, OpenSSH Client |

## What is not checked

- **The script itself.** A line that pipes a script into a shell trusts GitHub and your connection to it to hand you the right script. A script somebody changed checks nothing. To check it first, take the root key from a place you trust more than the download, a clone of this repository for one:

  ```sh
  base=https://github.com/developerz-ai/buffmyagent-open/releases/download/helper-stable
  curl -fsSLO "$base/install.sh" -O "$base/install.sh.sig"
  sed -n 's/^ssh-ed25519/buffmyagent ssh-ed25519/p' release/keys/root.pub > signer
  ssh-keygen -Y verify -f signer -I buffmyagent -n buffmyagent-installer -s install.sh.sig < install.sh && sh install.sh
  ```

- **An old release given to a new machine.** A machine without a helper, new or after `uninstall`, cannot know that a newer release exists, nor that a key was replaced because it leaked. Somebody who controls the download can give it a release up to 90 days old, or one signed with such a key, until that key's date. An installed helper remembers the newest key and manifest it saw, and refuses anything older; the script asks it and does the same.
- **macOS and Windows do not know the program.** It has no Developer ID and no Authenticode signature yet. The scripts do not need them; a program downloaded with a browser is stopped by Gatekeeper or SmartScreen.
- **The `.deb` and `.rpm` files** have no signature of their own. What there is says that the release workflow of this repository built the file from the tag you name:

  ```sh
  gh attestation verify <file> --repo developerz-ai/buffmyagent-open \
    --signer-workflow developerz-ai/buffmyagent-open/.github/workflows/release.yml --source-ref refs/tags/v<version>
  ```

  Leave neither of the last two out: without them a file that any workflow of any branch built passes too.

## A build nobody signed

```sh
curl -fsSL https://github.com/developerz-ai/buffmyagent-open/releases/download/helper-unsigned/install.sh | BMA_ALLOW_UNSIGNED=1 sh
```

In PowerShell set `$env:BMA_ALLOW_UNSIGNED = 1` first. The size and the hash are compared with a manifest that nobody signed, which finds a broken download and no attacker. Such a build never updates itself.

## The service

It is yours alone, and runs with your rights: a systemd user unit on Linux, a LaunchAgent on macOS, a scheduled task on Windows.

| Command | Does |
|---|---|
| `buffmyagent service status` | says whether it is installed, and whether the helper runs |
| `buffmyagent service start`, `stop` | now, until the next sign-in |
| `buffmyagent service install` | sets it up, or sets it up again: with the `PATH` and the `BMA_*` variables of this moment. Run it again after you installed `node` or `uv` somewhere new. When it fails, the one that was there stays |
| `buffmyagent service uninstall` | stops it and removes it |

On Linux the helper stops when you sign out. For a machine nobody signs in to: `loginctl enable-linger`. A system without systemd has no service: start `buffmyagent run` in the way that system has.

The folders in `BMA_CONFIG_DIR` and `BMA_STATE_DIR` are written into the service. `update`, `uninstall` and the `service` commands look there and nowhere else, and every other command does when your shell does not say otherwise. Setting the service up again keeps them, unless you name others; to go back to the usual ones, `service uninstall` first. A service on Windows has the usual folders only.

It starts again after a failure, five times in ten minutes at most on Linux and Windows. It does not start again when you told it to stop, or when nothing is enrolled.

## Updates

The helper looks for a release soon after it starts and every six hours, and checks it as above. It then waits until no run and no request is active, looks once more whether the release still stands, and tries the new version: that one is installed only if it connects. Otherwise the old one goes on, `buffmyagent doctor` says so, and the same version is tried again three days later.

**BuffMyAgent's servers can delay an update, and cannot cause one.** They can say "look now", and they can turn the new version away when it connects, which puts it off each time. They cannot say what to install, or from where. `buffmyagent doctor` shows a version that does not get in.

| Command | Does |
|---|---|
| `buffmyagent update` | updates now |
| `buffmyagent update --check` | says whether there is a newer release |
| `buffmyagent update auto off`, `on` | turns updates without asking off, or on again |

A release goes to a part of all helpers first, so yours may see it days later. `doctor` warns when the channel has shown nothing new for 30 days: somebody may be holding releases back from your machine.

A helper from a `.deb` or `.rpm` never replaces itself: `buffmyagent update` prints the command of the package manager.

## Removing it

```sh
buffmyagent uninstall
```

It asks once, then stops the service and removes it, removes each enrolment with its keys, the sign-in of `buffmyagent mcp`, every file it made, and the program. A folder goes only when nothing of yours is in it. At the end it names what is left, also when your keystore did not answer.

**The app is not told.** Revoke the helper in the web app too: until then it is listed there, offline. On Windows a program cannot remove itself while it runs, so the command names one file for you to delete. A package is removed with `sudo apt remove buffmyagent` or `sudo dnf remove buffmyagent`, after `buffmyagent uninstall`.
