# PassSec module

PassSec provides password buckets and an append-only event ledger for password entries. Browser code is in `www/`; the Rust API, key-verifier validation, schema, and migrations are in `src/` and `migrations/`.

## Security boundary

Password-entry events are encrypted in the browser before they are sent to the server. The bucket decryption password itself is never sent to or stored by the server. The server stores encrypted event content and may store a salted, versioned key verifier so the browser can detect an incorrect unlock password. Keep encryption and decryption in the client; do not add server-side handling of plaintext bucket passwords or password entries.

`POST /passec/buckets/import` accepts only `{ "type": "json", "json": "..." }` containing encrypted bucket events. Imports create new owned buckets and insert their events in one transaction. Source event IDs determine replay order; Keel assigns fresh globally increasing event IDs and new timestamps. The browser accepts encrypted JSON backups only, requires each event to use the existing CryptoJS/OpenSSL `Salted__` ciphertext envelope, removes unrecognized fields before upload, and rejects decrypted `passwords.json` exports. That envelope check rejects ordinary plaintext but does not authenticate arbitrary ciphertext; the server treats event content as opaque and cannot prove external callers encrypted it. The legacy remote-service import, which sent a clear bucket key for server-side decryption, is intentionally unsupported. Limits are 32 MiB per HTTP body, 16 MiB for the nested JSON document, 100 buckets, 10,000 events, and 1,000,000 bytes per event.

`module_definition()` registers the module with a site composition. Reads require `passec.read`; writes require `passec.edit`. The UI menu and page routes are declared in `keel.mod.yaml`, while backend API routes are in `src/api.rs`. This is a separate Cargo package with a local path dependency on `../../core`.

## Configuration variables

PassSec has no module-specific resource-budget environment variable yet. The shared planned limits include `KEEL_HTTP_MAX_IN_FLIGHT=256`, `KEEL_HTTP_BODY_LIMIT_BYTES=2097152`, and `KEEL_DB_MAX_CONNECTIONS=8`, but they are not currently read or enforced. Preserve the existing PassSec import transport allowance of 32 MiB; the shared 16 MiB large-body tier must not silently lower it. Existing nested-JSON, event-count, and per-event validations remain distinct. See the co-located Keel checkout's `docs/RESOURCE-BUDGETS.md` for the shared proposal.

## Development and tests

Run from this package directory:

```sh
cargo fmt -- --check
cargo test --offline --locked
cargo clippy --offline --locked --all-targets -- -D warnings
node --test tests/*.test.mjs
```

## Legacy bucket unlock

Buckets without a saved key verifier may contain events encrypted under more than one historical key. The browser now opens such a bucket when at least one event decrypts and validates with the entered key, retains the complete encrypted ledger and event IDs, and reports how many events were skipped. If no event decrypts, unlock still fails. Because the legacy ciphertext format is unauthenticated, this is a shape check rather than cryptographic proof that every readable event used the intended key; damaged events are also counted as skipped. A bucket with a verifier remains strict: every event must decrypt after the verifier passes. Partial unlock remains fully usable: you can add, edit, delete, and export the records that decrypted with this key. Those changes append new encrypted events; the skipped ciphertext is left untouched, and the complete event list continues to supply the sync cursor. A plaintext export warns that it contains only the readable subset. Key-verifier enrollment stays unavailable for a partially decrypted bucket because enabling strict verification would make the remaining history inaccessible on the next unlock. This is a recovery path for legacy data, not support for multi-key buckets going forward.

## Legacy EntityStorage import

Run `cargo run --offline --locked --bin import-legacy-passec -- <storage-directory> --confirm-partial` after Core users have been imported. The importer preserves source bucket IDs, owner IDs, titles, opaque encrypted event content, and valid legacy timestamps (interpreted as UTC because the source timestamp has no timezone). If source event IDs collide, it preserves every event: the first event at an ID retains that position, additional events get unique ordered IDs, and all later IDs are shifted by the number of inserted IDs. The tie-break is source EntityStorage ID, making the mapping deterministic and preserving event order within each bucket. This intentionally changes event IDs and API cursor/order semantics from the first collision onward; the import summary reports duplicate ID groups and remapped records. A missing timestamp is synthesized in bucket event order only when a valid timestamp anchor exists; gaps between two anchors are interpolated strictly between those anchors, while an edge gap is filled at one-millisecond intervals. Entries in a bucket with no valid timestamp anchor are skipped and counted rather than assigned an arbitrary date. The import summary reports synthesized and skipped timestamp counts. Entities tagged for Lists or Files are projected independently when PassSec's required ID/content fields validate; their exact foreign properties, relationships, and File blob metadata do not block the encrypted event import. Remote-service metadata is ignored only for entries with the matching remote relation. Valid Wiki revision overlaps tagged as both Wiki revisions and PassSec entries are projected by both modules when the Wiki revision otherwise validates. The PassSec projection additionally requires a nonempty string Wiki ID and string content, exactly one matching Wiki page parent, and exactly one PassSec bucket parent. Their string PassSec IDs are deterministically remapped to numeric event IDs after the maximum of the source PassSec sequence and imported numeric event IDs, in bucket relation replay order. Other invalid Wiki revision overlaps without numeric PassSec IDs are counted and skipped. Other unknown PassSec properties, relationships, tags, history entries, and non-File blob links fail closed. The importer is transactional and accepts exact reruns while rejecting changed destination rows. Both PassSec identity sequences are advanced without lowering an existing target sequence; the `passec` source number-sequence high-water is applied to event IDs. This is a partial import and does not migrate unrelated EntityStorage records.
