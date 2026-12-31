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
buffmyagent stdio reach mode <connection> fs          keep one server to it
buffmyagent stdio reach allow <connection> <path>     let it read a place all the same; --write to write there too
buffmyagent stdio reach                               the modes, who asked for each, your exceptions, and what they mean here
```

- **The closer one counts.** A definition can ask for a mode and you can choose one here. A definition that is changed later never loosens yours. `stdio reach` and `status` name both sides; what a definition asks for is what its last call said.
- **Less reaches a server that runs.** Choose a closer mode or take an exception back, and the server is stopped within a few seconds; its next call starts it the new way. If something of it survives, it is stopped again every half minute until it is gone. While a package is installed, what you allow is read again before each step that runs its code and before its server starts, so a pin you took back or a runner you turned off counts there too; a step that runs already runs to its end. A mode less close, and a new exception, count from the next call on.
- **A mode you asked for is given, or the server does not start.** Never with less, also where you agreed that servers may run unprotected.
- To keep a server closer you are not asked. To loosen it again you are, on the terminal. If somebody kept it closer while the question waited, nothing is written.
- **A mode only takes away.** What no server may read or write stays so in a mode, also inside a folder you opened with `--write`: the programs you start by name, the folders on your `PATH` and the links on the way to your shell profiles are read there and not written. Name such a place itself, and it is opened.
- What a package runs while it is installed runs in the mode of its server.
- `fs_nonet` closes every kind of socket but the ones between a program and what it starts itself: no connection, no name looked up, nothing on this computer's own network either.
- There is no list of allowed hosts. No system has one for a single program without a proxy in between, and the helper opens no port.
- A program that lies in a visible folder of your home is read, and what lies beside it is not. Of a folder on your `PATH` that is the files directly in it, and no folder in it that was there when the server started; one that lies directly in your home, `~/bin` for one, stays closed. Of a program that a link in a folder on your `PATH` leads to, it is that one file. A program that needs more than itself, files beside it for one, needs an exception for their folder.
- Of Homebrew on Linux the programs, their libraries and the certificates are read, and not its `var` or the rest of its `etc`: services keep data and passwords there.
- Python's `multiprocessing` needs `/dev/shm`, which a mode closes: `stdio reach allow <connection> /dev/shm --write`.

## When a server does not start

The answer is `X_HELPER_SANDBOX_UNAVAILABLE`, nothing was started, and the cause says why. `buffmyagent stdio reach` says more, with the paths, which never leave your computer.

| Cause | Means | What to do |
|---|---|---|
| `kernel` | this Linux has no Landlock, or it is switched off, or a container hides it | Linux 5.13 or newer. Where `/sys/kernel/security/lsm` does not name `landlock`, add it to `lsm=` on the kernel's command line |
| `filter` | the kernel takes no filter for system calls | some containers forbid it: run the helper outside |
| `failed` | this Linux has the protection, and it could not be set up this time: too many programs or open files, or no memory left | try again once there is room. That you agreed to servers without protection does not count for this |
| `system` | macOS or Windows | no mode there yet |
| `not_agreed` | your kernel leaves something open, and you have not said that it may | `buffmyagent stdio reach agree` says what |
| `second_name`, `unread`, `place` | something in your own folders stands in the way | `stdio reach` names it |
| `every_socket` | a mode, and an exception for a socket. Before Linux 7.1 one socket is every socket | take one of the two back |
| `mode_container` | a mode for a `docker` server | none: Docker holds its container, which gets no folder of yours and has a network |
| `mode_install_scripts` | `fs_nonet`, and a package that runs scripts while it is installed. They need the network it is fetched with | approve the pin without `--install-scripts`, or choose `fs` |
| `mode` | a mode this helper does not know | update the helper |

When a server is stopped while it starts, because you allowed it less in that moment, the cause is `settings_changed`. Its next call starts it that way.

A server that starts and ends at once may miss a file that is closed to it. The helper's log then says what is closed, not which file it was: what a server prints is no proof.

## Not covered

Without a mode:

- a copy of a key in a visible folder;
- memory another program shares under a name in `/dev/shm`;
- what you run later from a folder the server may write, a project for one.

In every mode, `fs` and `fs_nonet` too:

- what a server learns about files it cannot read: that one exists, its size and dates, and, while the server runs, the names of files as they are used, in `~/.ssh` too. It can also change their rights and dates, and read and set their extended attributes. What is in them it does not read;
- which programs of yours run, and with what command line. So a password does not belong on a command line, with a server or without;
- before Linux 6.12, that it ends another program of yours, the one that watches over it among them: such a server can go on when the helper was killed. You are asked once, and `status` says it each time;
- what a server answers. What it may read it can put in an answer, and the agent that asked gets it, also from a server without a network;
- a container that ignores the end of its input: it goes on when the helper was killed;
- what you opened to it yourself.

In `none` and `fs`:

- a program that listens on this computer's network and hands out what it knows to whoever asks;
- where a server sends what it was allowed to read. In `fs_nonet` it has no connection to send it over.

Agents the helper will run for you have no mode yet: there are no such runs yet.
