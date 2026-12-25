# bma-egress

Helper egress mode: which local hosts a connection may reach, and for whom. The rules are in the root [CLAUDE.md](../../CLAUDE.md).

- Helper egress mode (105/18): `local.json` (`LocalMarks`, each connection on the person's own network with the exact hosts it may reach), `grants.json` (the team switch per connection, off by default; a teammate's call is refused `X_SECRET_NOT_GRANTED` with `meta.reason`), `activity.json`, the owner recorded in `enrolment.json` (else the first active pairing pin).
- `hook::admit_request` before the executor, `hook::local_dial` to pick it, `activity::record` after.
- Registers no message type.
