# bma-approval

Trust roots on the executor: pins, gates, proofs, the single-use ledger. The rules are in the root [CLAUDE.md](../../CLAUDE.md).

- Trust roots on the executor (105/05): the sealed pin store and gate set (`pins.json`, `gates.json`), match language v1, `ApprovalProof` verification (p256 and passkey evidence), `Gate::check`, the ledger `consumed.redb` (single use, the anchors of the sealed files, the highest version opened of each private item), gate and approver changes from the tunnel, the local commands.
- On Unix a trust file is on the disk, its folder too (`sealed::Folder`, opened before the rename), before its anchor in the ledger moves: the other order leaves an anchor no file has after a power loss. On Windows, and on a file system that cannot sync a folder, the rename is all there is.
- `docs/trust.md` says what it trusts.
- 108/08 adds device statements here.
