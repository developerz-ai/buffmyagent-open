# bma-daemon

The helper daemon: enrolments, dispatch, the local gate, the Unix socket, shutdown. The rules are in the root [CLAUDE.md](../../CLAUDE.md).

- The helper daemon (105/06): one `EnrolmentCtx` per org (keys in the OS keystore or `keys.bin`, trust files, two executors sharing one replay record and value cache, capabilities, transfers, pause, 64 in flight, tunnel, `bmh_` token), dispatch of node requests, the local gate over `bma-approval`, messages sealed to the helper, the Unix socket (no TCP or UDP listener), hardening and shutdown.
- The socket's place is one function, `ipc::default_socket`: the place that was always the default while it fits, a short one in `/tmp/buffmyagent-<uid>` where the path would be too long. [docs/daemon-socket.md](../../docs/daemon-socket.md) says it to the person: a change here changes it there.
- "Not running" is what the lock of the state directory says (`Layout::daemon_holds`), not a socket nobody answers at: a daemon with other variables, or of another version, listens elsewhere. A command asks through `bma-cli`'s `common::ask_daemon`.
- Nobody is asked, and nothing is bound, in a folder that is not this user's alone (`ipc::check_place`), and nothing is sent to a listener of another user (`bma_shim::run_mode::dial`).
- `Host::stop` on `Exit` or a full kill cancels in-flight work, waits for each dropped SQL statement's cancel to be confirmed (else it is a survivor) and empties the executors' value cache.
