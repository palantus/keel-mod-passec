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

fn mixed_passec_wiki_revision_snapshot() -> LegacyEntityStorageSnapshot {
    let mut snapshot = synthetic_snapshot();
    snapshot.apply(Operation::TagAdded {
        id: 42,
        tag: "wiki".to_owned(),
    });
    snapshot.apply(Operation::PropertySet {
        id: 42,
        name: "id".to_owned(),
        value: Bson::String("shared-doc".to_owned()),
    });

    for (storage_id, extra_tags, content) in [
        (
            41,
            ["legacy", "user-revision"].as_slice(),
            "opaque candidate first",
        ),
        (40, ["user-"].as_slice(), "opaque candidate second"),
    ] {
        for tag in ["passec-entry", "wiki", "revision"]
            .into_iter()
            .chain(extra_tags.iter().copied())
        {
            snapshot.apply(Operation::TagAdded {
                id: storage_id,
                tag: tag.to_owned(),
            });
        }
        for (name, value) in [
            ("acl", Bson::String("r:private;w:private".to_owned())),
            ("body", Bson::String("wiki revision body".to_owned())),
            ("content", Bson::String(content.to_owned())),
            (
                "created",
                Bson::String("2024-01-03T00:00:00.000".to_owned()),
            ),
            ("id", Bson::String("shared-doc".to_owned())),
            (
                "modified",
                Bson::String("2024-01-04T00:00:00.000".to_owned()),
            ),
            ("title", Bson::String("Revision title".to_owned())),
        ] {
            snapshot.apply(Operation::PropertySet {
                id: storage_id,
                name: name.to_owned(),
                value,
            });
        }
    }

    for revision_id in [41, 40] {
        snapshot.apply(Operation::RelationAdded {
            source_id: 10,
            target_id: revision_id,
            relation: "entry".to_owned(),
        });
        snapshot.apply(Operation::RelationAdded {
            source_id: 42,
            target_id: revision_id,
            relation: "revision".to_owned(),
        });
        snapshot.apply(Operation::RelationAdded {
            source_id: revision_id,
            target_id: 20,
            relation: "owner".to_owned(),
        });
    }
    snapshot.apply(Operation::RelationAdded {
        source_id: 41,
        target_id: 40,
        relation: "revision".to_owned(),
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
fn imports_listitem_passec_entries_and_interpolates_a_missing_timestamp() {
    let mut snapshot = synthetic_snapshot();
    snapshot
        .properties
        .get_mut(&30)
        .unwrap()
        .remove("timestamp");
    for tag in ["listitem", "checked"] {
        snapshot.apply(Operation::TagAdded {
            id: 30,
            tag: tag.to_owned(),
        });
    }
    for (name, value) in [
        ("orderIdx", Bson::Double(100.0)),
        ("text", Bson::String("list display text".to_owned())),
        (
            "textHTML",
            Bson::String("<span>list display</span>".to_owned()),
        ),
        ("type", Bson::String("item".to_owned())),
    ] {
        snapshot.apply(Operation::PropertySet {
            id: 30,
            name: name.to_owned(),
            value,
        });
    }
    for (entity_id, event_id, timestamp) in [
        (31, 7, "2026-12-23T12:34:57.000"),
        (32, 9, "2026-12-23T12:34:55.000"),
    ] {
        snapshot.apply(Operation::TagAdded {
            id: entity_id,
            tag: "passec-entry".to_owned(),
        });
        for (name, value) in [
            ("id", Bson::Int32(event_id)),
            ("content", Bson::String("opaque event".to_owned())),
            ("timestamp", Bson::String(timestamp.to_owned())),
        ] {
            snapshot.apply(Operation::PropertySet {
                id: entity_id,
                name: name.to_owned(),
                value,
            });
        }
        snapshot.apply(Operation::RelationAdded {
            source_id: 10,
            target_id: entity_id,
            relation: "entry".to_owned(),
        });
    }
    snapshot.apply(Operation::TagAdded {
        id: 40,
        tag: "list".to_owned(),
    });
    snapshot.apply(Operation::TagAdded {
        id: 50,
        tag: "backupjob".to_owned(),
    });
    for (source_id, target_id, relation) in [(40, 30, "item"), (50, 30, "log"), (30, 50, "job")] {
        snapshot.apply(Operation::RelationAdded {
            source_id,
            target_id,
            relation: relation.to_owned(),
        });
    }

    let extracted = extract_legacy_passec_buckets(&snapshot)
        .expect("overlapping item should retain its PassSec event");
    let entry = extracted.buckets[0]
        .entries
        .iter()
        .find(|entry| entry.id == 8)
        .expect("overlapping PassSec entry should be imported");

    assert_eq!(entry.timestamp, "2026-12-23T12:34:56.000");
    assert_eq!(extracted.synthesized_timestamps, 1);
    assert_eq!(extracted.ignored_cross_module_relations, 3);
}

#[test]
fn synthesizes_duplicate_event_timestamp_between_final_order_neighbors() {
    let mut snapshot = synthetic_snapshot();
    for (storage_id, event_id, timestamp) in
        [(31, 8, None), (32, 9, Some("2026-12-23T12:34:57.789"))]
    {
        snapshot.apply(Operation::TagAdded {
            id: storage_id,
            tag: "passec-entry".to_owned(),
        });
        snapshot.apply(Operation::PropertySet {
            id: storage_id,
            name: "id".to_owned(),
            value: Bson::Int32(event_id),
        });
        snapshot.apply(Operation::PropertySet {
            id: storage_id,
            name: "content".to_owned(),
            value: Bson::String(format!("opaque event {storage_id}")),
        });
        if let Some(timestamp) = timestamp {
            snapshot.apply(Operation::PropertySet {
                id: storage_id,
                name: "timestamp".to_owned(),
                value: Bson::String(timestamp.to_owned()),
            });
        }
        snapshot.apply(Operation::RelationAdded {
            source_id: 10,
            target_id: storage_id,
            relation: "entry".to_owned(),
        });
    }

    let extracted = extract_legacy_passec_buckets(&snapshot)
        .expect("a missing timestamp inside a duplicate-ID run should be synthesized");
    let entries = &extracted.buckets[0].entries;
    assert_eq!(
        entries.iter().map(|entry| entry.id).collect::<Vec<_>>(),
        [8, 9, 10]
    );
    let synthesized = entries
        .iter()
        .find(|entry| entry.source_storage_id == 31)
        .expect("the missing-timestamp event should be retained");
    assert!(entries[0].timestamp < synthesized.timestamp);
    assert!(synthesized.timestamp < entries[2].timestamp);
    assert_eq!(extracted.synthesized_timestamps, 1);
    assert_eq!(extracted.remapped_event_ids, 2);
}

#[test]
fn remaps_duplicate_event_ids_in_stable_source_order() {
    let mut snapshot = synthetic_snapshot();
    snapshot.apply(Operation::TagAdded {
        id: 31,
        tag: "passec-entry".to_owned(),
    });
    for (name, value) in [
        ("id", Bson::Double(8.0)),
        ("content", Bson::String("second opaque event".to_owned())),
        (
            "timestamp",
            Bson::String("2026-12-23T12:34:57.000".to_owned()),
        ),
    ] {
        snapshot.apply(Operation::PropertySet {
            id: 31,
            name: name.to_owned(),
            value,
        });
    }
    snapshot.apply(Operation::RelationAdded {
        source_id: 10,
        target_id: 31,
        relation: "entry".to_owned(),
    });
    for (storage_id, event_id) in [(32, 4), (33, 20)] {
        snapshot.apply(Operation::TagAdded {
            id: storage_id,
            tag: "passec-entry".to_owned(),
        });
        for (name, value) in [
            ("id", Bson::Double(event_id as f64)),
            ("content", Bson::String(format!("opaque event {event_id}"))),
            (
                "timestamp",
                Bson::String("2026-12-23T12:34:58.000".to_owned()),
            ),
        ] {
            snapshot.apply(Operation::PropertySet {
                id: storage_id,
                name: name.to_owned(),
                value,
            });
        }
        snapshot.apply(Operation::RelationAdded {
            source_id: 10,
            target_id: storage_id,
            relation: "entry".to_owned(),
        });
    }

    let extracted = extract_legacy_passec_buckets(&snapshot)
        .expect("colliding source events should each retain their opaque content");

    let entries = &extracted.buckets[0].entries;
    assert_eq!(
        entries.iter().map(|entry| entry.id).collect::<Vec<_>>(),
        [4, 8, 9, 21]
    );
    assert_eq!(
        entries
            .iter()
            .map(|entry| entry.content.as_str())
            .collect::<Vec<_>>(),
        [
            "opaque event 4",
            "opaque-ciphertext",
            "second opaque event",
            "opaque event 20"
        ]
    );
    assert_eq!(extracted.remapped_event_ids, 2);
    assert_eq!(extracted.duplicate_event_id_groups, 1);
    assert_eq!(extracted.sequence_high_water, Some(21));
}

#[test]
fn imports_passec_entries_with_file_properties_and_relations() {
    let mut snapshot = synthetic_snapshot();
    snapshot.apply(Operation::TagAdded {
        id: 30,
        tag: "file".to_owned(),
    });
    snapshot.apply(Operation::TagAdded {
        id: 40,
        tag: "folder".to_owned(),
    });
    for (name, value) in [
        ("name", Bson::String("attachment.bin".to_owned())),
        ("mime", Bson::String("application".to_owned())),
        (
            "mimeType",
            Bson::String("application/octet-stream".to_owned()),
        ),
        ("size", Bson::Int32(12)),
    ] {
        snapshot.apply(Operation::PropertySet {
            id: 30,
            name: name.to_owned(),
            value,
        });
    }
    for (target_id, relation) in [(20, "owner"), (40, "parent")] {
        snapshot.apply(Operation::RelationAdded {
            source_id: 30,
            target_id,
            relation: relation.to_owned(),
        });
    }
    snapshot.apply(Operation::TagAdded {
        id: 31,
        tag: "passec-entry".to_owned(),
    });
    for (name, value) in [
        ("id", Bson::Int32(9)),
        ("content", Bson::String("opaque event".to_owned())),
        (
            "timestamp",
            Bson::String("2026-12-23T12:34:57.000".to_owned()),
        ),
    ] {
        snapshot.apply(Operation::PropertySet {
            id: 31,
            name: name.to_owned(),
            value,
        });
    }
    snapshot.apply(Operation::RelationAdded {
        source_id: 10,
        target_id: 31,
        relation: "entry".to_owned(),
    });
    snapshot.apply(Operation::RelationAdded {
        source_id: 30,
        target_id: 31,
        relation: "log".to_owned(),
    });

    let extracted = extract_legacy_passec_buckets(&snapshot)
        .expect("file metadata should not block an independent PassSec entry");

    assert_eq!(extracted.buckets[0].entries.len(), 2);
    assert_eq!(extracted.buckets[0].entries[0].id, 8);
    assert_eq!(extracted.ignored_cross_module_relations, 3);
}

#[test]
fn ignores_remote_metadata_only_when_the_entry_has_a_remote_link() {
    let mut snapshot = synthetic_snapshot();
    for (name, value) in [
        ("filePath", Bson::String("/legacy/path".to_owned())),
        ("filename", Bson::String("legacy.bin".to_owned())),
        ("remoteId", Bson::Int64(91)),
        (
            "url",
            Bson::String("https://remote.invalid/resource".to_owned()),
        ),
    ] {
        snapshot.apply(Operation::PropertySet {
            id: 30,
            name: name.to_owned(),
            value,
        });
    }
    snapshot.apply(Operation::TagAdded {
        id: 40,
        tag: "remote".to_owned(),
    });

    assert!(matches!(
        extract_legacy_passec_buckets(&snapshot),
        Err(LegacyPassSecConversionError::InvalidEntry {
            field: "unsupported property",
            ..
        })
    ));

    snapshot.apply(Operation::RelationAdded {
        source_id: 30,
        target_id: 40,
        relation: "remote".to_owned(),
    });
    let extracted = extract_legacy_passec_buckets(&snapshot)
        .expect("linked remote-service metadata should not block the encrypted entry");
    assert_eq!(extracted.buckets[0].entries.len(), 1);
    assert_eq!(extracted.ignored_cross_module_relations, 1);
}

#[test]
fn ignores_wiki_revision_overlaps_without_passsec_identifiers() {
    let mut snapshot = synthetic_snapshot();
    for tag in ["wiki", "revision"] {
        snapshot.apply(Operation::TagAdded {
            id: 40,
            tag: tag.to_owned(),
        });
    }
    snapshot.apply(Operation::TagAdded {
        id: 40,
        tag: "passec-entry".to_owned(),
    });
    for (name, value) in [
        ("id", Bson::String("wiki-revision-id".to_owned())),
        ("content", Bson::String("wiki revision body".to_owned())),
        ("title", Bson::String("Revision title".to_owned())),
    ] {
        snapshot.apply(Operation::PropertySet {
            id: 40,
            name: name.to_owned(),
            value,
        });
    }
    snapshot.apply(Operation::RelationAdded {
        source_id: 10,
        target_id: 40,
        relation: "entry".to_owned(),
    });

    let extracted = extract_legacy_passec_buckets(&snapshot)
        .expect("a Wiki revision without PassSec fields is not a PassSec event");

    assert_eq!(extracted.buckets[0].entries.len(), 1);
    assert_eq!(extracted.buckets[0].entries[0].id, 8);
    assert_eq!(extracted.skipped_non_passsec_entries, 1);
    assert_eq!(extracted.ignored_cross_module_relations, 1);
}

#[test]
fn remaps_two_mixed_wiki_revisions_after_the_source_high_water_in_relation_order() {
    let snapshot = mixed_passec_wiki_revision_snapshot();

    let extracted = extract_legacy_passec_buckets(&snapshot)
        .expect("valid mixed Wiki revisions should also be imported as PassSec entries");

    let bucket = &extracted.buckets[0];
    assert_eq!(bucket.entries.len(), 3);
    let first = bucket
        .entries
        .iter()
        .find(|entry| entry.source_storage_id == 41)
        .expect("the first mixed entry should be retained");
    let second = bucket
        .entries
        .iter()
        .find(|entry| entry.source_storage_id == 40)
        .expect("the second mixed entry should be retained");
    assert_eq!(first.id, 13);
    assert_eq!(first.content, "opaque candidate first");
    assert_eq!(first.timestamp, "2026-12-23T12:34:56.790");
    assert_eq!(second.id, 14);
    assert_eq!(second.content, "opaque candidate second");
    assert_eq!(second.timestamp, "2026-12-23T12:34:56.791");
    assert_eq!(extracted.sequence_high_water, Some(14));
    assert_eq!(extracted.synthesized_timestamps, 2);
    assert_eq!(extracted.remapped_event_ids, 2);
    assert_eq!(extracted.skipped_non_passsec_entries, 0);
    assert_eq!(extracted.ignored_cross_module_relations, 5);
}

#[test]
fn rejects_unknown_property_on_a_mixed_wiki_revision() {
    let mut snapshot = mixed_passec_wiki_revision_snapshot();
    snapshot.apply(Operation::PropertySet {
        id: 41,
        name: "unrelated".to_owned(),
        value: Bson::String("unsupported".to_owned()),
    });

    let error = extract_legacy_passec_buckets(&snapshot)
        .expect_err("only the known Wiki properties may be ignored in the PassSec projection");

    assert_eq!(
        error,
        LegacyPassSecConversionError::InvalidEntry {
            id: 41,
            field: "unsupported property",
        }
    );
}

#[test]
fn rejects_unmatched_wiki_revision_edge_on_a_mixed_passec_entry() {
    let mut snapshot = mixed_passec_wiki_revision_snapshot();
    snapshot.apply(Operation::TagAdded {
        id: 43,
        tag: "wiki".to_owned(),
    });
    snapshot.apply(Operation::TagAdded {
        id: 43,
        tag: "revision".to_owned(),
    });
    snapshot.apply(Operation::PropertySet {
        id: 43,
        name: "id".to_owned(),
        value: Bson::String("different-doc".to_owned()),
    });
    snapshot.apply(Operation::RelationAdded {
        source_id: 41,
        target_id: 43,
        relation: "revision".to_owned(),
    });

    let error = extract_legacy_passec_buckets(&snapshot)
        .expect_err("unmatched revision relationships must remain unsupported");

    assert_eq!(
        error,
        LegacyPassSecConversionError::UnsupportedRelation { id: 41 }
    );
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
fn skips_missing_timestamp_without_a_bucket_neighbor_anchor() {
    let mut snapshot = synthetic_snapshot();
    snapshot
        .properties
        .get_mut(&30)
        .unwrap()
        .remove("timestamp");

    let extracted = extract_legacy_passec_buckets(&snapshot)
        .expect("a bucket with no timestamp anchor is accounted for without losing other buckets");

    assert!(extracted.buckets[0].entries.is_empty());
    assert_eq!(extracted.skipped_missing_timestamp_entries, 1);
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
