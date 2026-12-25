# bma-daemon

The helper daemon: enrolments, dispatch, the local gate, the Unix socket, shutdown. The rules are in the root [CLAUDE.md](../../CLAUDE.md).

- The helper daemon (105/06): one `EnrolmentCtx` per org (keys in the OS keystore or `keys.bin`, trust files, two executors sharing one replay record and value cache, capabilities, transfers, pause, 64 in flight, tunnel, `bmh_` token), dispatch of node requests, the local gate over `bma-approval`, messages sealed to the helper, the Unix socket (no TCP or UDP listener), hardening and shutdown.
- `Host::stop` on `Exit` or a full kill cancels in-flight work, waits for each dropped SQL statement's cancel to be confirmed (else it is a survivor) and empties the executors' value cache.
