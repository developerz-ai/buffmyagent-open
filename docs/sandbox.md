# What a local MCP server can reach

A stdio MCP server is a program somebody else wrote, and the helper starts it on your computer with your rights. This page is for you who installed the helper: what is closed to such a server, how to keep one closer, and what none of it covers. The code is `crates/bma-sandbox`. How it treats links, tokens beside programs, install scripts and browsers is in [trust.md](trust.md#a-local-mcp-server-and-the-persons-keys).

| | Linux | macOS | Windows |
|---|---|---|---|
| Your keys and sign-ins are closed to every server | yes, from Linux 5.13 on | not yet: a server starts only after you said that servers may run unprotected | no server starts yet |
| A server can be kept to a mode | `fs`, `fs_nonet` | none: one that is to be kept to a mode does not start | none |

`buffmyagent doctor` lists the modes your computer has, and `buffmyagent stdio reach` says how it stands. The helper tries the protection each time before it relies on it.

## Closed to every server

You do nothing for this, and no server is asked.

- the helper's own settings, keys and socket, and the folders of its other jobs;
- every hidden place of your home, `~/.ssh`, `~/.aws` and `~/.config` among them, but for the folders with programs in them, which it reads;
- your browsers' profiles, your terminals, your local mail, and the temporary files of your other programs;
- every Unix socket. Behind one sits a program that would read a key for whoever asks: your session, Docker, the agent that holds your SSH keys.

What your session starts by itself, a shell profile or a program on your `PATH`, no server writes. Visible folders of your home and the network are open to a server as they are to you. That is what a mode is for.

## Modes

Off unless you or the server's definition asks for one.

| Mode | It reads | It writes | Network |
|---|---|---|---|
| `none` | all but what is closed to every server | visible folders of your home, `/mnt`, `/media`, `/srv` | yes |
| `fs` | the system (`/usr`, `/etc`, `/opt` and the like), the folders with programs, its own folders | its own folders | yes |
| `fs_nonet` | the same | the same | none |

Its own folders are a working directory, a home and a place for temporary files. The helper makes them for the server and removes them when it stops.

```
buffmyagent stdio reach mode <connection> fs          keep one server to it, from its next call on
buffmyagent stdio reach allow <connection> <path>     let it read a place all the same; --write to write there too
buffmyagent stdio reach                               the modes you chose and your exceptions, and what they mean here
```

- **The closer one counts.** A definition can ask for a mode and you can choose one here. A definition that is changed later never loosens yours.
- **A mode you asked for is given, or the server does not start.** Never with less, also where you agreed that servers may run unprotected.
- To keep a server closer you are not asked. To loosen it again you are, on the terminal.
- `fs_nonet` closes every kind of socket but the ones between a program and what it starts itself: no connection, no name looked up, nothing on this computer's own network either.
- There is no list of allowed hosts. No system has one for a single program without a proxy in between, and the helper opens no port.
- A program that lies in a visible folder of your home is read, and what lies beside it is not. If it loads files from there, open that folder to it.
- Python's `multiprocessing` needs `/dev/shm`, which a mode closes: `stdio reach allow <connection> /dev/shm --write`.

## When a server does not start

The answer is `X_HELPER_SANDBOX_UNAVAILABLE`, nothing was started, and the cause says why. `buffmyagent stdio reach` says more, with the paths, which never leave your computer.

| Cause | Means | What to do |
|---|---|---|
| `kernel` | this Linux has no Landlock, or it is switched off, or a container hides it | Linux 5.13 or newer. Where `/sys/kernel/security/lsm` does not name `landlock`, add it to `lsm=` on the kernel's command line |
| `filter` | the kernel takes no filter for system calls | some containers forbid it: run the helper outside |
| `system` | macOS or Windows | no mode there yet |
| `not_agreed` | your kernel leaves something open, and you have not said that it may | `buffmyagent stdio reach agree` says what |
| `second_name`, `unread`, `place` | something in your own folders stands in the way | `stdio reach` names it |
| `every_socket` | a mode, and an exception for a socket. Before Linux 7.1 one socket is every socket | take one of the two back |
| `mode_container` | a mode for a `docker` server | none: Docker holds its container, which gets no folder of yours and has a network |
| `mode_install_scripts` | `fs_nonet`, and a package that runs scripts while it is installed. They need the network it is fetched with | approve the pin without `--install-scripts`, or choose `fs` |
| `mode` | a mode this helper does not know | update the helper |

A server that starts and ends at once may miss a file that is closed to it. The helper's log then says what is closed, not which file it was: what a server prints is no proof.

## Not covered

Without a mode:

- a copy of a key in a visible folder;
- memory another program shares under a name in `/dev/shm`;
- what you run later from a folder the server may write, a project for one.

In every mode, `fs` and `fs_nonet` too:

- that a server learns that a file exists, or changes the rights or dates of one it cannot read. No kernel keeps it from that;
- before Linux 6.12, that it ends another program of yours. You are asked once, and `status` says it each time;
- what you opened to it yourself.

In `none` and `fs`:

- a program that listens on this computer's network and hands out what it knows to whoever asks;
- where a server sends what it was allowed to read. Only `fs_nonet` keeps it here.

Agents the helper will run for you have no mode yet: there are no such runs yet.
