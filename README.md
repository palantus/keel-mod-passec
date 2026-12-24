# PassSec module

PassSec provides password buckets and an append-only event ledger for password entries. Browser code is in `www/`; the Rust API, key-verifier validation, schema, and migrations are in `src/` and `migrations/`.

## Security boundary

Password-entry events are encrypted in the browser before they are sent to the server. The bucket decryption password itself is never sent to or stored by the server. The server stores encrypted event content and may store a salted, versioned key verifier so the browser can detect an incorrect unlock password. Keep encryption and decryption in the client; do not add server-side handling of plaintext bucket passwords or password entries.

`POST /passec/buckets/import` accepts only `{ "type": "json", "json": "..." }` containing encrypted bucket events. Imports create new owned buckets and insert their events in one transaction. Source event IDs determine replay order; Keel assigns fresh globally increasing event IDs and new timestamps. The browser accepts encrypted JSON backups only, requires each event to use the existing CryptoJS/OpenSSL `Salted__` ciphertext envelope, removes unrecognized fields before upload, and rejects decrypted `passwords.json` exports. That envelope check rejects ordinary plaintext but does not authenticate arbitrary ciphertext; the server treats event content as opaque and cannot prove external callers encrypted it. The legacy remote-service import, which sent a clear bucket key for server-side decryption, is intentionally unsupported. Limits are 32 MiB per HTTP body, 16 MiB for the nested JSON document, 100 buckets, 10,000 events, and 1,000,000 bytes per event.

`module_definition()` registers the module with a site composition. Reads require `passec.read`; writes require `passec.edit`. The UI menu and page routes are declared in `keel.mod.yaml`, while backend API routes are in `src/api.rs`. This is a separate Cargo package with a local path dependency on `../../core`.

## Development and tests

Run from this package directory:

```sh
cargo fmt -- --check
cargo test --offline --locked
cargo clippy --offline --locked --all-targets -- -D warnings
node --test tests/*.test.mjs
```

## Legacy EntityStorage import

Run `cargo run --offline --locked --bin import-legacy-passec -- <storage-directory> --confirm-partial` after Core users have been imported. The importer preserves source bucket and event IDs, owner IDs, titles, opaque encrypted event content, and legacy timestamps (interpreted as UTC because the source timestamp has no timezone). It is transactional and accepts exact reruns while rejecting changed destination rows. Both PassSec identity sequences are advanced without lowering an existing target sequence; the `passec` source number-sequence high-water is applied to event IDs. Unsupported PassSec properties, relationships, tags, history entries, and blob links fail closed rather than being silently omitted. A no-database source audit found two buckets, two events, and four owner/entry relations in each approved AHK copy, with no extra tags, history entries, or blob links; the existing extractor validates bucket/event properties and relations. This is a partial import and does not migrate unrelated EntityStorage records.
