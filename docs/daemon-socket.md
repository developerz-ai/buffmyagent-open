# Where the helper's daemon listens

`buffmyagent run`, by hand or as your service ([install.md](install.md)), listens on one local Unix socket, and every other command (`status`, `stop-all`, `resume`, `doctor`, a client inside a run) asks there. Nobody has to set anything for it. The code is `crates/bma-daemon/src/ipc_place.rs`.

| | The socket |
|---|---|
| `BMA_DAEMON_SOCKET` is set | there |
| Linux with `XDG_RUNTIME_DIR` | `$XDG_RUNTIME_DIR/buffmyagent/daemon.sock` |
| Linux without it (a container, cron, some remote sessions) | `~/.local/state/buffmyagent/daemon.sock` |
| macOS | `~/Library/Application Support/BuffMyAgent/state/daemon.sock` |
| The path by one of the last three rows is too long for a socket | `/tmp/buffmyagent-<uid>/<name>.sock` |

A system allows a socket's path 107 bytes on Linux and 103 on macOS. A long home folder goes over that, and then the last row holds. A `BMA_DAEMON_SOCKET` that is too long is refused, by the daemon and by every command: give a shorter one. `<uid>` is the number of your user (`id -u`), and `<name>` comes from where the path of the state directory leads, so it is the same through a link. Only the socket is there: settings, state and keys stay where they are, and nobody enrols again. On Windows there is no socket yet.

## Who may be there

The socket's folder is made for your user alone (mode 0700). The daemon does not listen, and no command asks, in a folder that is a link, that belongs to another user, or that others can change. In `/tmp`, where anybody may make a folder first, that is said and nothing is sent: set `BMA_DAEMON_SOCKET` to a path in a folder of your own. A command also asks the system which user listens, and sends nothing to another one.

`$XDG_RUNTIME_DIR` is one for each user, so two helpers with two state directories share that socket: the second one started does not run until it gets a `BMA_DAEMON_SOCKET` of its own. A command asks who it speaks to first (`status` names the state directory by `<name>`), and says for which one it is, so it never stops or resumes the runs of another state directory. A daemon of an older version does not say. It is told to stop or resume only when it is known to be the right one: on Linux, when the system says that it holds `daemon.lock` in the state directory; on macOS, which does not say, when its socket lies there.

## When a command does not find the daemon

A daemon holds the lock `daemon.lock` in its state directory for as long as it runs, in every version of the helper. So a command that finds nobody at its socket can still tell. When it is held, the command also looks for `daemon.sock` in the state directory, where a daemon listens that was started without `XDG_RUNTIME_DIR`. After that:

| The lock | What the command says |
|---|---|
| free | the daemon is not running |
| held | a daemon runs and does not listen at this socket: it is starting or stopping, it was started with another `BMA_DAEMON_SOCKET` or `XDG_RUNTIME_DIR`, or it is too old to say what it serves |

`run` never starts a second daemon on one state directory, wherever the first one listens.

Older versions of the helper do not know the place in `/tmp`. In a home folder that long they can only run with `BMA_DAEMON_SOCKET` set. Keep it set for as long as you use both versions: it goes before every default, for the daemon and for every command.
