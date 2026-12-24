use std::collections::BTreeSet;

use bson::Bson;
use keel_core::{
    LegacyEntityStorageOperation as Operation, LegacyEntityStorageSnapshot,
    read_legacy_entity_storage_directory,
};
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

#[test]
fn rejects_unmapped_tags_on_passec_records_before_database_import() {
    let mut snapshot = synthetic_snapshot();
    snapshot.apply(Operation::TagAdded {
        id: 10,
        tag: "unmapped-feature".to_owned(),
    });

    let error = extract_legacy_passec_buckets(&snapshot)
        .expect_err("unmapped PassSec tags must not be silently omitted");

    assert_eq!(
        error,
        LegacyPassSecConversionError::UnsupportedTag { id: 10 }
    );
}

#[test]
fn rejects_passsec_history_before_database_import() {
    let mut snapshot = synthetic_snapshot();
    snapshot.apply(Operation::HistoryEntryAdded {
        id: 30,
        entry_type: "property".to_owned(),
        data: Bson::String("opaque history".to_owned()),
        timestamp: "2026-12-23T12:34:56.789".to_owned(),
    });

    let error = extract_legacy_passec_buckets(&snapshot)
        .expect_err("PassSec history must not be silently omitted");

    assert_eq!(
        error,
        LegacyPassSecConversionError::UnsupportedHistory { id: 30 }
    );
}

#[test]
fn rejects_passsec_blob_links_before_database_import() {
    let mut snapshot = synthetic_snapshot();
    snapshot.apply(Operation::BlobAdded { id: 30 });

    let error = extract_legacy_passec_buckets(&snapshot)
        .expect_err("PassSec blob links must not be silently omitted");

    assert_eq!(
        error,
        LegacyPassSecConversionError::UnsupportedBlob { id: 30 }
    );
}

#[test]
#[ignore = "requires the approved sanitized EntityStorage copies; does not use a database"]
fn approved_source_copies_have_no_unmapped_passec_shapes() {
    for (label, variable) in [
        ("s1", "KEEL_TEST_ENTITY_STORAGE_S1"),
        ("s2", "KEEL_TEST_ENTITY_STORAGE_S2"),
    ] {
        let directory =
            std::env::var(variable).unwrap_or_else(|_| panic!("{variable} must be set"));
        let (source, _) = read_legacy_entity_storage_directory(&directory, 8 * 1024 * 1024)
            .unwrap_or_else(|_| panic!("{label} EntityStorage read failed"));
        let extracted = extract_legacy_passec_buckets(&source)
            .unwrap_or_else(|_| panic!("{label} PassSec extraction failed"));
        let bucket_ids = source
            .tags
            .iter()
            .filter_map(|(id, tags)| tags.contains("passec-bucket").then_some(*id))
            .collect::<BTreeSet<_>>();
        let entry_ids = source
            .tags
            .iter()
            .filter_map(|(id, tags)| tags.contains("passec-entry").then_some(*id))
            .collect::<BTreeSet<_>>();
        let passsec_ids = bucket_ids
            .union(&entry_ids)
            .copied()
            .collect::<BTreeSet<_>>();
        let bucket_count = extracted.buckets.len();
        let entry_count = extracted
            .buckets
            .iter()
            .map(|bucket| bucket.entries.len())
            .sum::<usize>();
        let source_relation_count = source
            .relations
            .iter()
            .filter(|relation| {
                passsec_ids.contains(&relation.source_id)
                    || passsec_ids.contains(&relation.target_id)
            })
            .count();
        let expected_relation_count = bucket_count + entry_count;
        let extra_tag_assignments = passsec_ids
            .iter()
            .map(|id| {
                source
                    .tags
                    .get(id)
                    .map_or(0, |tags| tags.len().saturating_sub(1))
            })
            .sum::<usize>();
        let history_entries = source
            .history
            .iter()
            .filter(|(id, _)| passsec_ids.contains(id))
            .map(|(_, entries)| entries.len())
            .sum::<usize>();
        let blob_links = source.blobs.intersection(&passsec_ids).count();

        assert_eq!(bucket_ids.len(), bucket_count, "{label} bucket coverage");
        assert_eq!(entry_ids.len(), entry_count, "{label} entry coverage");
        assert_eq!(
            source_relation_count, expected_relation_count,
            "{label} PassSec owner/entry relationship coverage"
        );
        assert_eq!(extra_tag_assignments, 0, "{label} extra PassSec tags");
        assert_eq!(history_entries, 0, "{label} PassSec history entries");
        assert_eq!(blob_links, 0, "{label} PassSec blob links");

        println!(
            "source={label} buckets={bucket_count} entries={entry_count} relations={source_relation_count} extra_tags={extra_tag_assignments} history={history_entries} blobs={blob_links}"
        );
    }
}
