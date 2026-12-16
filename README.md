# libelsewire

The Rust client for Awakening 0.1.0 handles email sessions, profiles, direct cloud messages, retries and inbox synchronization. [Android](https://github.com/elsewire/android) and the standalone verification program share this client. This early release uses foreground polling. Cloud messages are readable by the selected server operator.

## Build and check

Check out [protocol](https://github.com/elsewire/protocol) alongside this repository at the same version. Use Rust 1.100.1 with rustfmt and Clippy, a C compiler and `protoc` 3.21.12.

```sh
cargo build --locked
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
```

The host build produces the `elsewire_client` Rust library, a native shared library and the `exchange` test program. Tests cover ambiguous sends, replay after restart, session isolation, rollback of malformed batches, receipt ordering, message size limits, redirect rejection and failure to establish TLS with an untrusted certificate.

## Standalone verification

Start a disposable [Standalone](https://github.com/elsewire/standalone) instance with its private loopback Mailpit inbox. The program creates three synthetic accounts and leaves their test data on that instance. The example uses the default host ports.

```sh
cargo run --locked --bin exchange -- http://127.0.0.1:18080 http://127.0.0.1:18025
```

The program requests email codes, reads them through Mailpit, edits profiles, verifies login and revocation, then discards a successful send response before the client receives it. It compares server IDs across a retry, rejects a conflicting replay, checks that a third account cannot see the conversation or acknowledge it, and verifies a reply and offline catch-up.

Add `--pause` to print `RESTART` after the offline send. Restart the services with the same database, wait until healthy, then press Enter. Add `--logs FILE` to scan a nonempty local capture of service logs and metrics at the end of the run. The scan covers exact synthetic addresses, passwords, message text, raw session tokens and common token encodings. It cannot detect every transformation or inspect data outside the supplied capture. Keep the test mailbox out of that capture as it necessarily contains addresses and codes.

A `network` error can mean DNS failure, TLS validation failure or an interrupted connection. Check the origin and server trust chain. A `rate_limited` result calls for a delay before trying again. Repeating the test consumes registration capacity.

## Client boundary

For Rust callers, construct `Http::new(server)` and pass it to `execute(&transport, state, command)`. Android loads `libelsewire_client.so` and calls `org.telegram.tgnet.elsewire.NativeBridge.call(String)` on a serial worker. The JNI input is a JSON object with the command fields plus `server` and `state`. For example, restore the initial empty view with the following call.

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
| `login` | `email`, `password` | Start a session |
| `me` | None | Refresh the current profile |
| `update` | `username`, `display_name`, `bio` | Edit the current profile |
| `lookup` | `username` | Return `found` and cache a numeric peer ID |
| `queue` | `peer` (numeric ID), `text`, optional `client_tag` | Return a pending message with a random `request_id` |
| `retry` | `request_id` | Send a saved outbox entry |
| `sync` | None | Confirm previously saved deliveries, then fetch up to 32 events |
| `poll` | None | Like `sync`, with a compact result when nothing changes |
| `expire` | None | Remove an invalid token and retain only an unfinished outbox for reauthentication |
| `logout` | None | Attempt server revocation and clear the local session |

### Durable state

1. Start with `state` set to the empty string. Serialize calls per session. The response includes `error` (empty on success), `me`, `peers`, `messages`, `expires_at_ms`, `more` and `retry_after_seconds`.
2. Encrypt and atomically replace the last committed snapshot with each returned `state`, even on error. Keep the previous snapshot when the field is absent. If the write fails, stop and restore from durable storage. The snapshot contains the bearer token and message history. Never log inputs, outputs or snapshots.
3. Save the result of `queue` **before** calling `retry`. The optional client tag is a nonzero signed 64-bit local random ID encoded as a decimal string. Replaying a tag with identical text and recipient returns the existing key even after acknowledgement. A conflicting reuse fails. The local tag stays on device. A network failure triggers one automatic retry with jitter. Ambiguous outcomes stay pending. After restart use the original request ID, recipient and body. Catch-up can resolve a pending entry without another send. A definitive rejection marks the entry failed.
4. Save the result of `sync` before calling it again. A new receipt is sent only on a subsequent call with the committed snapshot. Continue while `more` is true. Message status distinguishes server acceptance from recipient delivery. No read marker is inferred.
5. On session expiry, sign in again on the same origin. A matching instance and account retain the outbox. Switching accounts replaces the snapshot. Logout clears local data even if the server is unreachable, so a failed revocation can leave a session valid until expiry.

Use `poll` in place of `sync` when the caller can keep the last committed snapshot. An empty successful poll with no receipt changes returns only `{"error":"","unchanged":true}`. Keep the old snapshot. A consumed receipt always returns updated state, even when the subsequent inbox is empty. Android reuses a single HTTP pool per serial worker and replaces it on an origin change.

The first version uses one full snapshot per active account and foreground polling. Memory and local write costs grow with history. Embedders should allow for blocking network calls and discard stale results after switching sessions.

## Contributing

Open a focused pull request with the checks you ran. For changes to retries or storage, include a test that resumes from a saved snapshot.

For vulnerabilities, use **Security → Report a vulnerability** on GitHub if available. Otherwise, request a private contact from the maintainers without disclosing details publicly.

## License

Code uses [Apache-2.0](LICENSE). Documentation uses [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Elsewire branding is reserved.
