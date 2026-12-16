# libelsewire

The Elsewire 0.4.0 Rust client handles authentication, account recovery, profiles, direct messages, groups, channels, file transfers and inbox synchronization. [Android](https://github.com/elsewire/android) and the standalone verification program share this client. The app polls in the foreground. The selected server operator can read messages and attachments.

## Build and check

Check out [protocol](https://github.com/elsewire/protocol) alongside this repository at the same version. Use Rust 1.100.1 with rustfmt and Clippy, a C compiler and `protoc` 3.21.12.

```sh
cargo build --locked
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
```

The host build produces the `elsewire_client` Rust library, a native shared library and the `exchange` and `auth` test programs. [Client tests](tests/client.rs) cover replay after restart, session isolation, malformed batches, receipt ordering, snapshot migration, changed upload sources and corrupt downloads. Transport tests cover redirects and untrusted certificates.

## Standalone verification

Start a disposable [Standalone](https://github.com/elsewire/standalone) instance with its private loopback Mailpit inbox. The program creates three synthetic accounts and leaves their test data on that instance. The example uses the default host ports.

```sh
cargo run --locked --bin exchange -- http://127.0.0.1:18080 http://127.0.0.1:18025
```

The program requests email codes, reads them through Mailpit, edits profiles, verifies login and revocation, then discards a successful send response before the client receives it. It compares server IDs across a retry, rejects a conflicting replay, checks that a third account cannot see the conversation or acknowledge it, and verifies a reply and offline catch-up. It uploads a 262,161-byte file, loses and retries the final acknowledgement, downloads matching bytes through fresh sender and recipient sessions and checks direct access denial for the third account.

To exercise sender quotas on a disposable instance, set the server’s `EW_MEDIA_QUOTA_BYTES` to `300000` and add `--quota-bytes 300000` to the command. The first upload must fit. The second would exceed the sender quota by one byte and must return `quota_exceeded`. The supported test range is 262,161 to 524,321 bytes. Leave the per-file limit at its default. The flag never changes server configuration.

Add `--pause` to print `RESTART` after the offline send and upload. Restart the services with the same database and object store, wait until healthy, then press Enter. Add `--logs FILE` to scan a nonempty local capture of service logs and metrics at the end of the run. The scan covers exact synthetic addresses, passwords, message text, test filename and file content marker, raw session tokens and common token encodings. It cannot detect every transformation or inspect data outside the supplied capture. Keep the test mailbox out of that capture as it necessarily contains addresses and codes.

Run the [room checks](src/bin/exchange/community.rs) separately on the same disposable stack. The harness registers three accounts, tests posting and moderation in a group and a channel, checks replay after deletion and verifies that removal ends access from both sessions of one account. It also checks that room activity leaves each direct inbox empty.

```sh
cargo run --locked --bin exchange -- http://127.0.0.1:18080 http://127.0.0.1:18025 --community
```

Run `exchange` separately with `--idle-check` to compare a full sync with 60 unchanged polls on a fresh account. The byte counts measure JSON returned to the adapter, excluding network traffic.

A `network` error can mean DNS failure, TLS validation failure or an interrupted connection. Check the origin and server trust chain. A `rate_limited` result calls for a delay before trying again. Repeating the test consumes registration capacity.

## Authentication

Run the [authentication harness](src/bin/auth.rs) against a disposable loopback instance with the same public origin. It creates a synthetic key account, signs in with two independent device keys, enrolls TOTP and checks that a used code fails and a fresh one succeeds.

```sh
cargo run --locked --bin auth -- http://127.0.0.1:18080
```

The optional `--recovery` argument adds an interactive test. At `TRUST`, wait until both devices have been bound for 72 hours before pressing Enter. The test checks cancellation from the second device and rejection of an early reset. At `DELAY`, wait 24 hours before continuing, within the initiating session's lifetime and before the 48-hour request deadline. The harness verifies that both sessions expire and the key works again without TOTP.

### Integrate sign-in

1. Call `capabilities` and verify the selected origin and instance. Use `password_login`, `key_login` or `passkey_login` for a device-bound session. A nonempty `rp_id` signals server support for passkeys.
2. For a portable account, pass the passphrase and file bytes separately through `execute_key`. For signup, save the encrypted output of `key_generate` and read it back before `key_signup`. The client protects the Ed25519 seed with Argon2id and AES-256-GCM, binding the file to the instance and origin. Only the public key and signature travel to the server as account proofs.
3. On `device_proof`, sign the decoded transcript with the device's P-256 key. Submit the DER signature in base64 with `auth_continue` and the returned handle. Keep the operation on the same worker. If the next step is `totp_required`, call `verify_totp` with the new handle and a fresh code. Handles are single-use. Keep proofs, setup secrets and credentials out of logs and snapshots.
4. Use `security` to poll device trust, pending recovery and activity independently of message catch-up. See [Identity](https://github.com/elsewire/server-identity/tree/v0.4.0#device-trust-and-recovery) for timing and revocation rules.

## Client boundary

For Rust callers, construct `Http::new(server)` and pass it to `execute(&transport, state, command)`. Android loads `libelsewire_client.so` and calls `org.telegram.tgnet.elsewire.NativeBridge.call(String)` on a serial worker. Queue, retry and download calls use `NativeBridge.transfer(String, AtomicBoolean)` so logout can stop hashing and network operations between chunks. An in-flight request may still complete. The JNI input is a JSON object with the command fields plus `server` and `state`. For example, restore the initial empty view with the following call.

```json
{"server":"http://127.0.0.1:18080","state":"","op":"view"}
```

The output is a JSON object serialized to a string. Only the local adapter uses JSON. The HTTP transport sends the versioned Protobuf envelope to `POST /v1`.

Use an HTTPS origin without a path. TLS uses rustls, ring and bundled public roots. Redirects and environment proxies are disabled. The development HTTP exemption covers loopback addresses and maps `localhost` to IPv4 loopback. On Android use `adb reverse` for local tests. A private CA is unsupported in this build.

| Operation | Additional fields | Effect |
| --- | --- | --- |
| `view` | None | Restore the saved local view |
| `code` | `email` | Request a verification code |
| `signup` | `email`, `password`, `code`, `username`, `display_name` | Create an account and session |
| `login` | `email`, `password` | Legacy email sign-in without device binding |
| `me` | None | Refresh the current profile |
| `update` | `username`, `display_name`, `bio` | Edit the current profile |
| `lookup` | `username` | Return `found` and cache a numeric peer ID |
| `queue` | `peer` (numeric ID), `text` or `attachment` or both, optional `client_tag` | Return a pending message with a random `request_id` |
| `retry` | `request_id` | Send a saved outbox entry |
| `download` | `message_id`, `path` | Save an attachment from the local message list to a new file |
| `sync` | None | Confirm previously saved deliveries, then fetch up to 32 events |
| `poll` | None | Like `sync`, with a compact result when nothing changes |
| `expire` | None | Remove an invalid token and retain only an unfinished outbox for reauthentication |
| `logout` | None | Attempt server revocation and clear the local session |

### Groups and channels

Use the active session for each command. Room operations return **no `state` field**, even on failure. Keep the existing snapshot and hold room data in memory for the active account. Refresh with `room_list` or `room_open` while viewing. Room activity does not advance the direct inbox cursor or generate delivery receipts.

| Operation | Additional fields | Effect |
| --- | --- | --- |
| `room_list` | None | Return `rooms` in descending ID order |
| `room_create` | `kind` (`group` or `channel`), `title`, `request_id` | Create a private room as owner |
| `room_open` | `room_id` | Read current membership and recent posts |
| `room_set_member` | `room_id`, `target`, `role` (`member`, `admin` or `removed`) | Add as a member, change a role or remove an account |
| `room_post` | `room_id`, `text`, `request_id` | Publish text |
| `room_delete_post` | `room_id`, `post_id` | Remove a post from visible history |

IDs are positive signed 64-bit numbers scoped to the current instance. For additions, use `lookup`, confirm the resolved account and pass `found.id` as `target`. Titles are trimmed and limited to 128 UTF-8 bytes. Text is preserved up to 4096 UTF-8 bytes. Neither accepts blank values or NUL. Generate one random UUID per create or post and reuse it with identical fields after an ambiguous failure. A changed replay can return `conflict`. For example, a post request looks like this.

```json
{"op":"room_post","room_id":7,"text":"Chapter one","request_id":"b821ef40-7ef7-41aa-b851-15c22b8125c6"}
```

Success sets `error` to the empty string. Admins and members can leave with `room_set_member`, their own ID as `target` and `role` set to `removed`. Owners cannot leave. Leaving returns the remaining `rooms`, in the same format as `room_list`. Each summary in `rooms` contains `id`, `kind`, `title` and the caller's `role`.

Other operations on a room return `detail` with that summary under `room`, active `members` and up to 64 visible `posts` in ascending ID order. Members carry `profile` and `role`. Posts carry `id`, `author`, `text` and `accepted_at_ms`. Both profile objects contain `id`, `instance`, `username`, `display_name` and `bio`. Display name and bio may be empty. A room admits up to 64 accounts and an account can belong to 64 rooms.

All members can post in groups. Only the owner and admins can post in channels. Authors can delete their own posts. Admins can also remove ordinary members and delete their posts while they remain members. The owner can manage all other roles and delete any post. Owners can add accounts directly, including former members, without invitation approval. New members can read recent history. Removal blocks future server access and leaves earlier posts and downloaded copies intact.

On `forbidden`, refresh the role before offering another action. A `not_found` error can mean a missing target, a missing post or lost room access. Discard stale detail and check access with `room_open`. Clear all room views when the session changes.

### File and media transfers

Stage an immutable regular file in private application storage. Pass a trusted local path and a display name separately. For example, queue an image with an optional caption.

```json
{"op":"queue","peer":42,"text":"Morning","attachment":{"filename":"dawn.jpg","mime":"image/jpeg","path":"/private/outbox/42af"}}
```

Files must contain 1 to 2,000,000,000 bytes. The server may apply a smaller per-file limit or sender quota. Use a single filename of up to 255 UTF-8 bytes without path separators or control characters. Use a MIME type without parameters, up to 127 bytes. Use `application/octet-stream` for unknown data.

Queueing computes SHA-256. Save the snapshot before `retry`. Each upload uses 256 KiB chunks and a final remainder. A network failure retries the same chunk once. A later `retry` starts at offset zero with the original request ID. Keep the staged file while any pending message references it through `attachment_path`. After committing a snapshot that removes the reference, the caller can delete the staged file. The library never deletes source files. A permanent failure such as `quota_exceeded` or `file_too_large` clears the reference and marks the message failed. Queue a new send after resolving the issue.

Each attachment message includes `attachment` with `filename`, `mime`, `size` and `sha256` (an array of 32 bytes). Treat filenames and MIME types as untrusted display metadata. To download, pass a fresh destination in an application-controlled directory.

```json
{"op":"download","message_id":91,"path":"/private/inbox/12bc"}
```

The client verifies chunk lengths and the complete digest before publishing the local file. On `invalid_response`, `network` or `file_error`, check the connection and local storage before starting the download again. An existing destination is preserved. The digest detects corruption relative to server-provided metadata. Cloud messages provide no end-to-end authentication.

### Durable state

Version 1 snapshots from 0.1.0 upgrade to version 2 on the next full snapshot. This preserves existing text history, the outbox and the inbox cursor. Older clients cannot open upgraded snapshots. Upgrade every session before sending files because a 0.1.0 client rejects empty captions during catch-up.

Start additional sessions with an empty state and `login`. Each session has a separate cursor covering both sent and received messages. Synchronization fetches attachment metadata. Download the file separately when the user requests it.

1. Start with `state` set to the empty string. Serialize calls per session. The response includes `error` (empty on success), `me`, `peers`, `messages`, `expires_at_ms`, `more` and `retry_after_seconds`.
2. Encrypt and atomically replace the last committed snapshot with each returned `state`, even on error. Keep the previous snapshot when the field is absent. If the write fails, stop and restore from durable storage. The snapshot contains the bearer token and message history. Never log inputs, outputs or snapshots.
3. Save the result of `queue` **before** calling `retry`. The optional client tag is a nonzero signed 64-bit local random ID encoded as a decimal string. Replaying a tag with identical text, recipient and attachment metadata returns the existing key even after acknowledgement. A conflicting reuse fails. The local tag stays on device. A network failure triggers one automatic retry with jitter. Ambiguous outcomes stay pending. After restart use the original request ID, recipient and body. Catch-up can resolve a pending entry without another send. A definitive rejection marks the entry failed.
4. Save the result of `sync` before calling it again. A new receipt is sent only on a subsequent call with the committed snapshot. Continue while `more` is true. Message status distinguishes server acceptance from recipient delivery. No read marker is inferred.
5. On session expiry, sign in again on the same origin. A matching instance and account retain the outbox. Switching accounts replaces the snapshot. Logout clears local data even if the server is unreachable, so a failed revocation can leave a session valid until expiry.

Use `poll` in place of `sync` when the caller can keep the last committed snapshot. An empty successful poll with no receipt changes returns only `{"error":"","unchanged":true}`. Keep the old snapshot. A consumed receipt always returns updated state, even when the subsequent inbox is empty. Android reuses a single HTTP pool per serial worker and replaces it on an origin change.

The client uses one full snapshot per active account and foreground polling. Memory and local write costs grow with history. Embedders should allow for blocking network calls and discard stale results after switching sessions.

## Contributing

Open a focused pull request with the checks you ran. For changes to retries or storage, include a test that resumes from a saved snapshot.

For vulnerabilities, use **Security → Report a vulnerability** on GitHub if available. Otherwise, request a private contact from the maintainers without disclosing details publicly.

## License

Code uses [Apache-2.0](LICENSE). Documentation uses [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Elsewire branding is reserved.
