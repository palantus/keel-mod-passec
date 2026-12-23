use bson::Bson;
use keel_core::{LegacyEntityStorageOperation as Operation, LegacyEntityStorageSnapshot};
use keel_mod_passec::{LegacyPassSecConversionError, extract_legacy_passec_buckets};

fn synthetic_snapshot() -> LegacyEntityStorageSnapshot {
    let mut snapshot = LegacyEntityStorageSnapshot::default();
    for (id, tag) in [(10, "passec-bucket"), (20, "user"), (30, "passec-entry")] {
        snapshot.apply(Operation::TagAdded {
            id,
            tag: tag.to_owned(),
        });
    }
    for (id, prop, value) in [
        (10, "title", Bson::String("Vault".to_owned())),
        (20, "id", Bson::String("user-20".to_owned())),
        (30, "id", Bson::Double(8.0)),
        (30, "content", Bson::String("opaque-ciphertext".to_owned())),
        (
            30,
            "timestamp",
            Bson::String("2026-12-23T12:34:56.789".to_owned()),
        ),
    ] {
        snapshot.apply(Operation::PropertySet {
            id,
            name: prop.to_owned(),
            value,
        });
    }
    snapshot.apply(Operation::RelationAdded {
        source_id: 10,
        target_id: 20,
        relation: "owner".to_owned(),
    });
    snapshot.apply(Operation::RelationAdded {
        source_id: 10,
        target_id: 30,
        relation: "entry".to_owned(),
    });
    snapshot.apply(Operation::NumberSequenceSet {
        context: "passec".to_owned(),
        value: 12,
    });
    snapshot
}

#[test]
fn extracts_owned_buckets_and_preserves_opaque_event_ids_and_timestamps() {
    let snapshot = synthetic_snapshot();

    let extracted = extract_legacy_passec_buckets(&snapshot).expect("valid PassSec snapshot");

    assert_eq!(extracted.sequence_high_water, Some(12));
    assert_eq!(extracted.buckets.len(), 1);
    let bucket = &extracted.buckets[0];
    assert_eq!(bucket.id, 10);
    assert_eq!(bucket.owner_id, "user-20");
    assert_eq!(bucket.title, "Vault");
    assert_eq!(bucket.entries.len(), 1);
    assert_eq!(bucket.entries[0].id, 8);
    assert_eq!(bucket.entries[0].content, "opaque-ciphertext");
    assert_eq!(bucket.entries[0].timestamp, "2026-12-23T12:34:56.789");
}

#[test]
fn rejects_fractional_event_ids_before_any_database_import() {
    let mut snapshot = synthetic_snapshot();
    snapshot.apply(Operation::PropertySet {
        id: 30,
        name: "id".to_owned(),
        value: Bson::Double(8.5),
    });

    let error = extract_legacy_passec_buckets(&snapshot).expect_err("fractional ID must fail");

    assert_eq!(
        error,
        LegacyPassSecConversionError::InvalidEntry {
            id: 30,
            field: "id"
        }
    );
}

#[test]
fn rejects_impossible_timestamps_before_any_database_import() {
    let mut snapshot = synthetic_snapshot();
    snapshot.apply(Operation::PropertySet {
        id: 30,
        name: "timestamp".to_owned(),
        value: Bson::String("2026-02-29T12:34:56.789".to_owned()),
    });

    let error = extract_legacy_passec_buckets(&snapshot).expect_err("invalid date must fail");

    assert_eq!(
        error,
        LegacyPassSecConversionError::InvalidEntry {
            id: 30,
            field: "timestamp"
        }
    );
}
