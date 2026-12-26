# bma-sandbox

What a local server may reach; Linux only so far. The rules are in the root [CLAUDE.md](../../CLAUDE.md).

- Every stdio server that runs as a program of this machine starts under it (105/12): `bma-mcphost`'s `reach.rs` gathers the facts and refuses a start nobody agreed to, the trampoline of `bma-proc` enters the rules (`Sandbox::Keys`). A docker server is held by its container. Agent runs have no sandbox yet.
- `Reach` (the facts of one start and the person's exceptions, one argument of the trampoline), `places.rs` (the names: every hidden place of a home is closed, named or not), `opened.rs` (the folders with programs, the only hidden ones opened), `rules.rs` (by path, second mounts and Windows' drives), `home.rs` (the person's home in the rules), `links.rs` (every link on a way, held; its end, closed), `walk.rs` (from rules to grants, opened from descriptors, never through a link), `enter` (Landlock with every right the running kernel has, a system call filter for what it lacks), `version.rs` (what each version leaves open, in the sentence the person agrees to).
- An exception names the place where it lies. One with a link in its way opens nothing: `bma-mcphost`'s `allowed.rs` keeps where the typed path led when the person was asked.
- What it closes and what stays open is written for the person in [docs/trust.md](../../docs/trust.md). A place, an exception or a sentence that changes here changes there too.
- `tests/escape_*.rs` run every attack without the rules, where it must work, and under them as every version of Landlock has them.
