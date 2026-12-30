# Where the helper's daemon listens

`buffmyagent run` listens on one local Unix socket, and every other command (`status`, `stop-all`, `resume`, `doctor`, a client inside a run) asks there. Nobody has to set anything for it. The code is `crates/bma-daemon/src/ipc_place.rs`.

| | The socket |
|---|---|
| `BMA_DAEMON_SOCKET` is set | there |
| Linux with `XDG_RUNTIME_DIR` | `$XDG_RUNTIME_DIR/buffmyagent/daemon.sock` |
| Linux without it (a container, cron, some remote sessions) | `~/.local/state/buffmyagent/daemon.sock` |
| macOS | `~/Library/Application Support/BuffMyAgent/state/daemon.sock` |
| The path by the rows above is too long for a socket | `/tmp/buffmyagent-<uid>/<name>.sock` |

A system allows a socket's path 107 bytes on Linux and 103 on macOS. A long home folder goes over that, and then the last row holds. `<uid>` is the number of your user (`id -u`), and `<name>` comes from the path of the state directory, so two helpers with two state directories never ask each other's daemon. Only the socket is there: settings, state and keys stay where they are, and nobody enrols again. On Windows there is no socket yet.

## Who may be there

The socket's folder is made for your user alone (mode 0700). The daemon does not listen, and no command asks, in a folder that is a link, that belongs to another user, or that others can change. In `/tmp`, where anybody may make a folder first, that is said and nothing is sent: set `BMA_DAEMON_SOCKET` to a path in a folder of your own. A command also asks the system which user listens, and sends nothing to another one.

## When a command does not find the daemon

A daemon holds the lock `daemon.lock` in its state directory for as long as it runs, in every version of the helper. So a command that finds nobody at its socket can still tell:

| The lock | What the command says |
|---|---|
| free | the daemon is not running |
| held | a daemon runs and does not listen at this socket: it is starting or stopping, or it was started with another `BMA_DAEMON_SOCKET` or `XDG_RUNTIME_DIR` |

`run` never starts a second daemon on one state directory, wherever the first one listens.

Older versions of the helper do not know the place in `/tmp`. In a home folder that long they can only run with `BMA_DAEMON_SOCKET` set. Keep it set for as long as you use both versions: it goes before every default, for the daemon and for every command.
