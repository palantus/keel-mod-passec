# PassSec module

PassSec provides password buckets and an append-only event ledger for password entries. Browser code is in `www/`; the Rust API, key-verifier validation, schema, and migrations are in `src/` and `migrations/`.

## Security boundary

Password-entry events are encrypted in the browser before they are sent to the server. The bucket decryption password itself is never sent to or stored by the server. The server stores encrypted event content and may store a salted, versioned key verifier so the browser can detect an incorrect unlock password. Keep encryption and decryption in the client; do not add server-side handling of plaintext bucket passwords or password entries.

`module_definition()` registers the module with a site composition. Reads require `passec.read`; writes require `passec.edit`. The UI menu and page routes are declared in `keel.mod.yaml`, while backend API routes are in `src/api.rs`. This is a separate Cargo package with a local path dependency on `../../core`.

## Development and tests

Run from this package directory:

```sh
cargo fmt -- --check
cargo test --offline --locked
cargo clippy --offline --locked --all-targets -- -D warnings
node --test tests/*.test.mjs
```
