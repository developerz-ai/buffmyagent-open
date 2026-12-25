# bma-sandbox

What a local server may reach; Linux only so far, and **not switched on yet**. The rules are in the root [CLAUDE.md](../../CLAUDE.md).

- What a local server may reach (105/12), Linux only so far, and **not switched on yet**: the trampoline of `bma-proc` can enter the rules (`Sandbox::Keys`), and no caller asks for it.
- `Reach` (the facts of one start and the person's exceptions, one argument of the trampoline), `places.rs` (the one list of what is closed under a home), `rules.rs` (by path, links and second mounts followed), `walk.rs` (from rules to grants, opened from descriptors, never through a link), `enter` (Landlock with every right the running kernel has, a system call filter for what it lacks), `version.rs` (what each version leaves open, in the sentence the person agrees to).
- `tests/escape_fs.rs` runs every attack without the rules, where it must work, and under them as every version of Landlock has them.
