# S3 compatible providers and presigned uploads

Checked on 2026-12-03 for plan 104 slice 28. Presigned URLs are signed by `bma_broker::sigv4_presign`.

Two properties decide what a presigned `PUT` may promise:

- `size_enforced`: the store honours the signed `content-length` of a presigned `PUT`, so an upload of another size is refused.
- `create_only_enforced`: the store honours a signed `if-none-match: *` on a presigned `PUT`, so it refuses to replace an existing object, including one created after the link was signed.

| Provider | `size_enforced` | `create_only_enforced` | Source |
|---|---|---|---|
| Amazon S3 | not verified | not verified | No account was available. Conditional writes on `PutObject` are documented by AWS; that a presigned `PUT` enforces a signed `if-none-match` is not confirmed |
| Cloudflare R2 | not verified | not verified | No account was available |
| Backblaze B2 (S3 API) | not verified | not verified | No account was available |
| MinIO | not verified | not verified | Not run: no MinIO image or binary was on this machine. The test that fills this row is the MinIO test of the `s3_presign` exec kind (`crates/bma-exec/tests/presign.rs`) |

`not verified` means no one ran it. It is never read as yes.

## Rules that follow

- A provider without `create_only_enforced: true` gets no presigned `PUT`. Its uploads are brokered: the bytes go through the executor as a normal `exec` `PUT`, with the usual gates.
- A provider with `size_enforced: false` is marked so in 103's preset, and the files resource checks the size after the upload.
- Until a row is verified, the presets treat the provider as `false` for both columns.
- Live verification against real S3, R2 and B2 accounts is owner-blocked: it needs an account for each. MinIO can be verified in CI.

## How a cell is verified

Sign a `PUT` with a body of another size, and a `PUT` for an object that exists, with the signed headers sent as `headers_to_send` says. A cell is `true` only when the store refuses both with a 4xx and leaves the object unchanged. Record the date, the image and tag or the account type, and the status codes in the Source column.
