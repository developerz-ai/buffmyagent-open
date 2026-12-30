# S3 compatible providers and presigned uploads

Checked on 2026-12-03 and 2026-12-04 for plan 104 slice 28. Presigned URLs are signed by `bma_broker::sigv4_presign`, through the `s3_presign` exec kind (`crates/bma-exec/src/presign.rs`).

Two properties decide what a presigned `PUT` may promise:

- `size_enforced`: the store honours the signed `content-length` of a presigned `PUT`, so an upload of another size is refused.
- `create_only_enforced`: the store honours a signed `if-none-match: *` on a presigned `PUT`, so it refuses to replace an existing object, including one created after the link was signed.

| Provider | `size_enforced` | `create_only_enforced` | Source |
|---|---|---|---|
| Amazon S3 | not verified | not verified | No account was available. Conditional writes on `PutObject` are documented by AWS; that a presigned `PUT` enforces a signed `if-none-match` is not confirmed |
| Cloudflare R2 | not verified | not verified | No account was available |
| Backblaze B2 (S3 API) | not verified | not verified | No account was available |
| RustFS 1.0.0 (`rustfs/rustfs@sha256:8cc9801755448b71a786705ce76692c77e14936cccd87cf2fc31842e58f4d1ff`, Apache-2.0) | `true` | `true` | Run 2026-12-04, path style, region `us-east-1`, the CI `s3` job's server. A body one byte larger or smaller than the signed length: 403. Another content type: 403. A create-only link over an object that exists, and over one created after signing: 412, object unchanged. The condition header left out: 403. An `x-amz-copy-source` header the link does not sign, on a key that may copy: 403, no object. `crates/bma-exec/tests/presign.rs`, `crates/bma-redteam/tests/presign_scope.rs` |
| MinIO | not verified | not verified | Not run: on 2026-12-04 neither `minio/minio` on Docker Hub nor `quay.io/minio/minio` could be pulled anonymously from this machine. CI runs RustFS instead (above) |

`not verified` means no one ran it. It is never read as yes.

## Rules that follow

- A provider without `create_only_enforced: true` gets no presigned `PUT`. Its uploads are brokered: the bytes go through the executor as a normal `exec` `PUT`, with the usual gates.
- A provider with `size_enforced: false` is marked so in 103's preset, and the files resource checks the size after the upload.
- A store must refuse an `x-amz-` header the link does not sign, as Signature Version 4 says: whoever holds an upload link sends its headers, and `x-amz-copy-source` would turn the upload into a copy of another object the key can read. A store that takes one gets no presigned `PUT`. RustFS refuses it (`crates/bma-exec/tests/presign.rs`).
- Until a row is verified, the presets treat the provider as `false` for both columns.
- Live verification against real S3, R2 and B2 accounts is owner-blocked: it needs an account for each. A self-hosted server is verified in CI: RustFS, by the job `s3` (`.github/workflows/ci.yml`), with `BMA_TEST_S3_URL`, `BMA_TEST_S3_ACCESS_KEY` and `BMA_TEST_S3_SECRET_KEY` (`crates/bma-exec/tests/presign_support/`). Run it locally the same way: any server, throwaway keys, `BMA_TEST_S3_REQUIRED=1`.

## How a cell is verified

Sign a `PUT` with a body of another size, and a `PUT` for an object that exists, with the signed headers sent as `headers_to_send` says. A cell is `true` only when the store refuses both with a 4xx and leaves the object unchanged, and refuses an upload with an unsigned `x-amz-copy-source`. Record the date, the image and tag or the account type, and the status codes in the Source column.

## The `s3_presign` kind

`request`: `{ method: "GET" | "PUT" | "HEAD", bucket, key, minutes, content_type, content_length, content_sha256, download_name, overwrite, share }`, strict. `connection.s3`: `{ endpoint, bucket, prefix, path_style, create_only_enforced, size_enforced, share_links }`, required for this kind and refused on any other. The sealed item is an `aws_sigv4` value (`{access_key_id, secret_access_key}`) with service `s3`: the region and the key id are sealed, not connector fields, so the cloud cannot point a key at another region or account, and the same item serves a brokered `exec` to the store.

Keys a person entered through a setup form are such an item too: the form's one rule is `sigv4` with service `s3`, and its region and the signing key are sealed with it. The key id may be a plain field of the form instead: then it comes with the connection, and a wrong one signs a link the store refuses. Every row of the tables here holds for its links. Which field a link may show as the key id: [trust.md](trust.md#sealed-credential-forms).

The result's `presign` is `{ url, sensitive_url: true, expires_at, headers_to_send, audit: { bucket, key_sha256, method, minutes, overwrite } }`. The URL is answered once and written to no log, metric or audit row; `audit` is what those record.

| Decision | Why |
|---|---|
| The sealed binding must name the object's host exactly: the endpoint (path style) or `<bucket>.<endpoint>` (virtual host), never through a `*.` entry | A link grants what its host serves; a wildcard binding would let one sealed key sign for every bucket under the endpoint |
| A `PUT` with `overwrite: true` reads as effect `delete` to a gate (`bma_exec::presign_message::gate_effect`), on the sidecar's signed gates and the helper's | Replacing an object destroys the old one. On the sidecar a sealed gate class asks a proof for every link, one that reads included: a link is a grant to whoever holds it and works until it expires, also after the secret is revoked (`bins/bma-sidecar/src/gate.rs`). With the default `AllowAll` the app's policy decides, as for every call |
| A create-only `PUT` signs `if-none-match: *`; an overwrite is signed without it only after the gate passed | Step 5 |
| The canonical request's URL is the object URL with `?X-Amz-Expires=<seconds>`, the lifetime the link is signed with, then for a `PUT` `&content-length=<bytes>`, the size it is signed for, and with `download_name` `&response-content-disposition=<value>`, percent-encoded as the link carries it. The other signed headers are in the header digest, and the S3 key is in `secrets` by item and version, with the plain key id of a form in `fields` | An approval binds the request hash, so it holds for one lifetime, one size, one name and one key |
| With path style the sealed binding names the endpoint only | The bucket is in the path, and a binding has hosts. The connection's bucket and prefix, which are the app's, narrow it; the key's own policy at the provider is the limit that holds without the app |
| The endpoint must be written as its parsed URL writes it: no `:443`, no trailing dot, no other spelling of an address (`X_BROKER_REQUEST_INVALID`) | The binding is checked on the parsed URL and the link is signed from the text, so the two must be one. A link signed for `host:443` would not verify either: clients leave the default port out of `host` |
| `create_only_enforced` defaults to `false`: no presigned `PUT` (`X_HOST_METHOD_NOT_ALLOWED`); upload through `exec` | `109/14` |
| A connection proxy is accepted and unused | Nothing is dialled: whoever holds the link moves the bytes from their own address (step 7) |
| Kinds: the sidecar and the helper list `s3_presign`, the extension does not | Signing dials nothing, so no other capability row applies. The extension's core runs `http` only |
| Inside an `exec.batch` resolved-policy step the kind is refused (`X_HELPER_UNSUPPORTED`); as an ordinary step it runs | A resolved step reports facts to decide on later; a link has nothing to report |
