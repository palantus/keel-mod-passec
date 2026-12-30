use std::{
    collections::{BTreeMap, BTreeSet},
    error::Error,
    fmt,
};

use keel_core::LegacyEntityStorageSnapshot;
use sqlx::{PgPool, Row};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyPassSecImportSnapshot {
    pub buckets: Vec<LegacyPassSecBucketSnapshot>,
    pub sequence_high_water: Option<u64>,
    pub synthesized_timestamps: usize,
    pub ignored_cross_module_relations: usize,
    pub skipped_non_passsec_entries: usize,
    pub skipped_missing_timestamp_entries: usize,
    pub duplicate_event_id_groups: usize,
    pub remapped_event_ids: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyPassSecBucketSnapshot {
    pub id: u64,
    pub owner_id: String,
    pub title: String,
    pub entries: Vec<LegacyPassSecEntrySnapshot>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyPassSecEntrySnapshot {
    pub source_storage_id: u64,
    pub id: u64,
    pub content: String,
    pub timestamp: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LegacyPassSecConversionError {
    InvalidBucket { id: u64, field: &'static str },
    InvalidEntry { id: u64, field: &'static str },
    UnsupportedRelation { id: u64 },
    UnsupportedTag { id: u64 },
    UnsupportedHistory { id: u64 },
    UnsupportedBlob { id: u64 },
    DuplicateIdentifier { entity: &'static str },
}

impl fmt::Display for LegacyPassSecConversionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidBucket { id, field } => {
                write!(formatter, "PassSec bucket {id} has invalid {field}")
            }
            Self::InvalidEntry { id, field } => {
                write!(formatter, "PassSec entry {id} has invalid {field}")
            }
            Self::UnsupportedRelation { id } => {
                write!(formatter, "PassSec entity {id} has an unsupported relation")
            }
            Self::UnsupportedTag { id } => {
                write!(formatter, "PassSec entity {id} has an unsupported tag")
            }
            Self::UnsupportedHistory { id } => {
                write!(formatter, "PassSec entity {id} has unsupported history")
            }
            Self::UnsupportedBlob { id } => {
                write!(formatter, "PassSec entity {id} has an unsupported blob")
            }
            Self::DuplicateIdentifier { entity } => {
                write!(
                    formatter,
                    "legacy PassSec records contain duplicate {entity} IDs"
                )
            }
        }
    }
}

impl Error for LegacyPassSecConversionError {}

pub fn extract_legacy_passec_buckets(
    source: &LegacyEntityStorageSnapshot,
) -> Result<LegacyPassSecImportSnapshot, LegacyPassSecConversionError> {
    let bucket_ids = ids_with_tag(source, "passec-bucket");
    let mut entry_ids = ids_with_tag(source, "passec-entry");
    let mut mixed_entry_ids = BTreeSet::new();
    let mut skipped_non_passsec_entries = 0;
    for id in entry_ids.clone() {
        let tags = &source.tags[&id];
        if tags.contains("wiki") && tags.contains("revision") {
            let valid_id = source
                .properties
                .get(&id)
                .and_then(|properties| properties.get("id"))
                .and_then(nonzero_integer)
                .is_some();
            if !valid_id {
                if is_valid_mixed_wiki_revision_entry(source, id) {
                    mixed_entry_ids.insert(id);
                } else {
                    entry_ids.remove(&id);
                    skipped_non_passsec_entries += 1;
                    continue;
                }
            }
        }
    }
    let remote_link_entry_ids = source
        .relations
        .iter()
        .filter(|relation| relation.relation == "remote" && entry_ids.contains(&relation.source_id))
        .map(|relation| relation.source_id)
        .collect::<BTreeSet<_>>();
    for id in bucket_ids.union(&entry_ids) {
        let expected_tag = if bucket_ids.contains(id) && !entry_ids.contains(id) {
            "passec-bucket"
        } else if entry_ids.contains(id) && !bucket_ids.contains(id) {
            "passec-entry"
        } else {
            return Err(LegacyPassSecConversionError::UnsupportedTag { id: *id });
        };
        let tags = &source.tags[id];
        let valid_tags = if expected_tag == "passec-bucket" {
            tags.len() == 1
        } else if mixed_entry_ids.contains(id) {
            tags.iter().all(|tag| {
                matches!(
                    tag.as_str(),
                    "passec-entry" | "wiki" | "revision" | "legacy" | "user-"
                ) || tag
                    .strip_prefix("user-")
                    .is_some_and(|suffix| !suffix.is_empty())
            })
        } else {
            tags.iter().all(|tag| {
                matches!(
                    tag.as_str(),
                    "passec-entry" | "listitem" | "checked" | "file"
                ) || (tags.contains("wiki")
                    && tags.contains("revision")
                    && matches!(tag.as_str(), "wiki" | "revision"))
            }) && (!tags.contains("checked") || tags.contains("listitem"))
        };
        if !tags.contains(expected_tag) || !valid_tags {
            return Err(LegacyPassSecConversionError::UnsupportedTag { id: *id });
        }
        if source
            .history
            .get(id)
            .is_some_and(|history| !history.is_empty())
        {
            return Err(LegacyPassSecConversionError::UnsupportedHistory { id: *id });
        }
        if source.blobs.contains(id) && !tags.contains("file") {
            return Err(LegacyPassSecConversionError::UnsupportedBlob { id: *id });
        }
    }
    let mut owners = BTreeMap::new();
    let mut parents = BTreeMap::new();
    let mut ignored_cross_module_relations = 0;
    for relation in &source.relations {
        if bucket_ids.contains(&relation.source_id) {
            match relation.relation.as_str() {
                "owner" if has_tag(source, relation.target_id, "user") => {
                    if owners
                        .insert(relation.source_id, relation.target_id)
                        .is_some()
                    {
                        return Err(LegacyPassSecConversionError::InvalidBucket {
                            id: relation.source_id,
                            field: "owner relation",
                        });
                    }
                }
                "entry" if entry_ids.contains(&relation.target_id) => {
                    if parents
                        .insert(relation.target_id, relation.source_id)
                        .is_some()
                    {
                        return Err(LegacyPassSecConversionError::InvalidEntry {
                            id: relation.target_id,
                            field: "bucket relation",
                        });
                    }
                }
                "entry"
                    if source.tags.get(&relation.target_id).is_some_and(|tags| {
                        tags.contains("passec-entry")
                            && tags.contains("wiki")
                            && tags.contains("revision")
                    }) =>
                {
                    ignored_cross_module_relations += 1;
                }
                _ => {
                    return Err(LegacyPassSecConversionError::UnsupportedRelation {
                        id: relation.source_id,
                    });
                }
            }
        } else if entry_ids.contains(&relation.source_id)
            || entry_ids.contains(&relation.target_id)
            || bucket_ids.contains(&relation.target_id)
        {
            let source_tags = source.tags.get(&relation.source_id);
            let target_tags = source.tags.get(&relation.target_id);
            let foreign = (relation.relation == "item"
                && source_tags.is_some_and(|tags| tags.contains("list"))
                && target_tags.is_some_and(|tags| tags.contains("listitem")))
                || (relation.relation == "log"
                    && source_tags.is_some_and(|tags| tags.contains("backupjob"))
                    && entry_ids.contains(&relation.target_id))
                || (relation.relation == "log"
                    && source_tags.is_some_and(|tags| tags.contains("listitem"))
                    && entry_ids.contains(&relation.target_id))
                || (relation.relation == "log"
                    && source_tags.is_none_or(BTreeSet::is_empty)
                    && entry_ids.contains(&relation.target_id))
                || (relation.relation == "log"
                    && entry_ids.contains(&relation.source_id)
                    && target_tags.is_none_or(BTreeSet::is_empty))
                || (relation.relation == "job"
                    && entry_ids.contains(&relation.source_id)
                    && target_tags.is_some_and(|tags| tags.contains("backupjob")))
                || (relation.relation == "log"
                    && entry_ids.contains(&relation.source_id)
                    && (entry_ids.contains(&relation.target_id)
                        || source
                            .tags
                            .get(&relation.target_id)
                            .is_some_and(|tags| tags.contains("listitem"))
                        || source.tags.get(&relation.target_id).is_some_and(|tags| {
                            tags.contains("passec-entry")
                                && tags.contains("wiki")
                                && tags.contains("revision")
                        })))
                || (entry_ids.contains(&relation.source_id)
                    && mixed_entry_ids.contains(&relation.source_id)
                    && matches!(relation.relation.as_str(), "owner" | "author")
                    && target_tags.is_some_and(|tags| tags.contains("user")))
                || (relation.relation == "revision"
                    && valid_wiki_revision_relation(source, relation))
                || (relation.relation == "remote"
                    && entry_ids.contains(&relation.source_id)
                    && target_tags.is_some_and(|tags| tags.contains("remote")))
                || (source
                    .tags
                    .get(&relation.source_id)
                    .is_some_and(|tags| tags.contains("file"))
                    && ((relation.relation == "owner"
                        && target_tags.is_some_and(|tags| tags.contains("user")))
                        || (relation.relation == "parent"
                            && target_tags.is_some_and(|tags| tags.contains("folder")))));
            if foreign {
                ignored_cross_module_relations += 1;
                continue;
            }
            return Err(LegacyPassSecConversionError::UnsupportedRelation {
                id: if entry_ids.contains(&relation.source_id) {
                    relation.source_id
                } else {
                    relation.target_id
                },
            });
        }
    }

    let mut no_timestamp_anchor_entry_ids = BTreeSet::new();
    for bucket_id in &bucket_ids {
        let bucket_entry_ids = entry_ids
            .iter()
            .filter(|entry_id| {
                parents
                    .get(*entry_id)
                    .is_some_and(|parent| parent == bucket_id)
            })
            .copied()
            .collect::<Vec<_>>();
        if !bucket_entry_ids.is_empty()
            && bucket_entry_ids.iter().all(|entry_id| {
                source
                    .properties
                    .get(entry_id)
                    .and_then(|properties| properties.get("timestamp"))
                    .is_none_or(|value| matches!(value, bson::Bson::Null))
            })
        {
            no_timestamp_anchor_entry_ids.extend(bucket_entry_ids);
        }
    }
    let eligible_entry_ids = entry_ids
        .difference(&no_timestamp_anchor_entry_ids)
        .copied()
        .collect::<BTreeSet<_>>();
    let mut ordering = Vec::with_capacity(eligible_entry_ids.len());
    for storage_id in eligible_entry_ids
        .iter()
        .filter(|storage_id| !mixed_entry_ids.contains(storage_id))
    {
        let event_id = source
            .properties
            .get(storage_id)
            .and_then(|properties| properties.get("id"))
            .and_then(nonzero_integer)
            .ok_or(LegacyPassSecConversionError::InvalidEntry {
                id: *storage_id,
                field: "id",
            })?;
        ordering.push((event_id, *storage_id));
    }
    ordering.sort();
    let mut counts = BTreeMap::<u64, usize>::new();
    for (event_id, _) in &ordering {
        *counts.entry(*event_id).or_default() += 1;
    }
    let duplicate_event_id_groups = counts.values().filter(|count| **count > 1).count();
    let mut assigned_ids = BTreeMap::new();
    let mut remapped_event_ids = 0;
    let mut additional_ids = 0_u64;
    let mut start = 0;
    while start < ordering.len() {
        let source_id = ordering[start].0;
        let end = ordering[start..]
            .iter()
            .position(|(id, _)| *id != source_id)
            .map_or(ordering.len(), |offset| start + offset);
        for (offset, (_, storage_id)) in ordering[start..end].iter().enumerate() {
            let id = source_id
                .checked_add(additional_ids)
                .and_then(|id| id.checked_add(offset as u64))
                .ok_or(LegacyPassSecConversionError::InvalidEntry {
                    id: *storage_id,
                    field: "ID range",
                })?;
            i64::try_from(id).map_err(|_| LegacyPassSecConversionError::InvalidEntry {
                id: *storage_id,
                field: "ID range",
            })?;
            if id != source_id {
                remapped_event_ids += 1;
            }
            assigned_ids.insert(*storage_id, id);
        }
        additional_ids = additional_ids.checked_add((end - start - 1) as u64).ok_or(
            LegacyPassSecConversionError::InvalidEntry {
                id: ordering[start].1,
                field: "ID range",
            },
        )?;
        start = end;
    }
    let mut next_id = source
        .number_sequences
        .get("passec")
        .copied()
        .unwrap_or_default()
        .max(assigned_ids.values().copied().max().unwrap_or_default());
    let mut ordered_mixed_entry_ids = Vec::new();
    for relation in &source.relation_order {
        if relation.relation == "entry"
            && bucket_ids.contains(&relation.source_id)
            && eligible_entry_ids.contains(&relation.target_id)
            && mixed_entry_ids.contains(&relation.target_id)
        {
            ordered_mixed_entry_ids.push(relation.target_id);
        }
    }
    let ordered_mixed_entry_set = ordered_mixed_entry_ids
        .iter()
        .copied()
        .collect::<BTreeSet<_>>();
    let expected_mixed_entry_ids = eligible_entry_ids
        .intersection(&mixed_entry_ids)
        .copied()
        .collect::<BTreeSet<_>>();
    if ordered_mixed_entry_ids.len() != ordered_mixed_entry_set.len()
        || ordered_mixed_entry_set != expected_mixed_entry_ids
    {
        let id = expected_mixed_entry_ids
            .difference(&ordered_mixed_entry_set)
            .next()
            .copied()
            .or_else(|| ordered_mixed_entry_ids.first().copied())
            .unwrap_or_default();
        return Err(LegacyPassSecConversionError::InvalidEntry {
            id,
            field: "bucket relation order",
        });
    }
    for storage_id in ordered_mixed_entry_ids {
        next_id = next_id
            .checked_add(1)
            .ok_or(LegacyPassSecConversionError::InvalidEntry {
                id: storage_id,
                field: "ID range",
            })?;
        i64::try_from(next_id).map_err(|_| LegacyPassSecConversionError::InvalidEntry {
            id: storage_id,
            field: "ID range",
        })?;
        assigned_ids.insert(storage_id, next_id);
        remapped_event_ids += 1;
    }
    let assigned_high_water = assigned_ids.values().copied().max();
    let sequence_high_water = source
        .number_sequences
        .get("passec")
        .copied()
        .into_iter()
        .chain(assigned_high_water)
        .max();

    let mut buckets = Vec::with_capacity(bucket_ids.len());
    let mut synthesized_timestamps = 0;
    let mut skipped_missing_timestamp_entries = 0;
    for bucket_id in bucket_ids {
        let properties = source.properties.get(&bucket_id);
        if properties.is_some_and(|properties| properties.keys().any(|field| field != "title")) {
            return Err(LegacyPassSecConversionError::InvalidBucket {
                id: bucket_id,
                field: "unsupported property",
            });
        }
        let title = match properties.and_then(|properties| properties.get("title")) {
            None => "New bucket".to_owned(),
            Some(bson::Bson::String(title)) if title.chars().count() <= 9999 => title.clone(),
            _ => {
                return Err(LegacyPassSecConversionError::InvalidBucket {
                    id: bucket_id,
                    field: "title",
                });
            }
        };
        let owner_storage_id =
            owners
                .get(&bucket_id)
                .ok_or(LegacyPassSecConversionError::InvalidBucket {
                    id: bucket_id,
                    field: "owner relation",
                })?;
        let owner_id = source
            .properties
            .get(owner_storage_id)
            .and_then(|properties| properties.get("id"))
            .and_then(bson::Bson::as_str)
            .filter(|id| !id.is_empty())
            .ok_or(LegacyPassSecConversionError::InvalidBucket {
                id: bucket_id,
                field: "owner identifier",
            })?;
        let mut entries = Vec::new();
        for entry_id in entry_ids.iter().filter(|entry_id| {
            parents
                .get(entry_id)
                .is_some_and(|parent| *parent == bucket_id)
        }) {
            let properties = source.properties.get(entry_id).ok_or(
                LegacyPassSecConversionError::InvalidEntry {
                    id: *entry_id,
                    field: "properties",
                },
            )?;
            let tags = &source.tags[entry_id];
            let has_remote_link = remote_link_entry_ids.contains(entry_id);
            let allowed_foreign = if mixed_entry_ids.contains(entry_id) {
                [
                    "access", "acl", "body", "created", "html", "modified", "title",
                ]
                .as_slice()
            } else if tags.contains("listitem") {
                ["text", "orderIdx", "textHTML", "type"].as_slice()
            } else if tags.contains("file") {
                [
                    "text",
                    "name",
                    "acl",
                    "hash",
                    "mime",
                    "mimeSubType",
                    "mimeType",
                    "modified",
                    "size",
                ]
                .as_slice()
            } else {
                [].as_slice()
            };
            if properties.keys().any(|field| {
                !matches!(field.as_str(), "id" | "content" | "timestamp")
                    && field != "text"
                    && field != "filePath"
                    && field != "filename"
                    && !(has_remote_link && matches!(field.as_str(), "remoteId" | "url"))
                    && !allowed_foreign.contains(&field.as_str())
            }) {
                return Err(LegacyPassSecConversionError::InvalidEntry {
                    id: *entry_id,
                    field: "unsupported property",
                });
            }
            let id = if no_timestamp_anchor_entry_ids.contains(entry_id)
                && mixed_entry_ids.contains(entry_id)
            {
                0
            } else if no_timestamp_anchor_entry_ids.contains(entry_id) {
                properties.get("id").and_then(nonzero_integer).ok_or(
                    LegacyPassSecConversionError::InvalidEntry {
                        id: *entry_id,
                        field: "id",
                    },
                )?
            } else {
                assigned_ids.get(entry_id).copied().ok_or(
                    LegacyPassSecConversionError::InvalidEntry {
                        id: *entry_id,
                        field: "id",
                    },
                )?
            };
            let content = properties
                .get("content")
                .and_then(bson::Bson::as_str)
                .filter(|content| content.len() <= 1_000_000)
                .ok_or(LegacyPassSecConversionError::InvalidEntry {
                    id: *entry_id,
                    field: "content",
                })?;
            let timestamp = match properties.get("timestamp") {
                Some(bson::Bson::String(timestamp)) if valid_legacy_timestamp(timestamp) => {
                    Some(timestamp.to_owned())
                }
                None | Some(bson::Bson::Null) => None,
                _ => {
                    return Err(LegacyPassSecConversionError::InvalidEntry {
                        id: *entry_id,
                        field: "timestamp",
                    });
                }
            };
            entries.push(LegacyPassSecEntrySnapshot {
                source_storage_id: *entry_id,
                id,
                content: content.to_owned(),
                timestamp: timestamp.unwrap_or_default(),
            });
        }
        entries.sort_by_key(|entry| entry.id);
        if !entries.is_empty() && entries.iter().all(|entry| entry.timestamp.is_empty()) {
            skipped_missing_timestamp_entries += entries.len();
            entries.clear();
        }
        synthesized_timestamps += interpolate_missing_timestamps(&mut entries)?;
        let target_id =
            i64::try_from(bucket_id).map_err(|_| LegacyPassSecConversionError::InvalidBucket {
                id: bucket_id,
                field: "ID range",
            })?;
        if target_id <= 0 {
            return Err(LegacyPassSecConversionError::InvalidBucket {
                id: bucket_id,
                field: "ID",
            });
        }
        buckets.push(LegacyPassSecBucketSnapshot {
            id: bucket_id,
            owner_id: owner_id.to_string(),
            title,
            entries,
        });
    }
    if entry_ids
        .iter()
        .any(|entry_id| !parents.contains_key(entry_id))
    {
        let id = *entry_ids
            .iter()
            .find(|entry_id| !parents.contains_key(entry_id))
            .expect("an unparented entry exists");
        return Err(LegacyPassSecConversionError::InvalidEntry {
            id,
            field: "bucket relation",
        });
    }
    buckets.sort_by_key(|bucket| bucket.id);
    Ok(LegacyPassSecImportSnapshot {
        buckets,
        sequence_high_water,
        synthesized_timestamps,
        ignored_cross_module_relations,
        skipped_non_passsec_entries,
        skipped_missing_timestamp_entries,
        duplicate_event_id_groups,
        remapped_event_ids,
    })
}

fn interpolate_missing_timestamps(
    entries: &mut [LegacyPassSecEntrySnapshot],
) -> Result<usize, LegacyPassSecConversionError> {
    let mut index = 0;
    let mut synthesized = 0;
    while index < entries.len() {
        if !entries[index].timestamp.is_empty() {
            index += 1;
            continue;
        }
        let start = index;
        while index < entries.len() && entries[index].timestamp.is_empty() {
            index += 1;
        }
        let end = index;
        let left = start
            .checked_sub(1)
            .and_then(|i| parse_timestamp_ms(&entries[i].timestamp));
        let right = (end < entries.len())
            .then(|| parse_timestamp_ms(&entries[end].timestamp))
            .flatten();
        if left.is_none() && right.is_none() {
            return Err(LegacyPassSecConversionError::InvalidEntry {
                id: entries[start].id,
                field: "timestamp",
            });
        }
        let count = end - start;
        if left.is_none() || right.is_none() {
            let anchor = left.or(right).expect("one timestamp anchor exists");
            for offset in 0..count {
                let delta = if left.is_some() {
                    offset as i64 + 1
                } else {
                    offset as i64 - count as i64
                };
                entries[start + offset].timestamp = format_timestamp_ms(anchor + delta).ok_or(
                    LegacyPassSecConversionError::InvalidEntry {
                        id: entries[start + offset].id,
                        field: "timestamp",
                    },
                )?;
                synthesized += 1;
            }
            continue;
        }
        let step_start = if let Some(left) = left {
            left
        } else {
            right.expect("right timestamp exists") - count as i64
        };
        let step_end = if let Some(right) = right {
            right
        } else {
            step_start + count as i64 + 1
        };
        let span = step_end - step_start;
        if span.unsigned_abs() <= count as u64 {
            return Err(LegacyPassSecConversionError::InvalidEntry {
                id: entries[start].id,
                field: "timestamp",
            });
        }
        for offset in 0..count {
            let position = offset as i64 + 1;
            let divisor = count as i64 + 1;
            let value =
                step_start + (span / divisor) * position + (span % divisor) * position / divisor;
            entries[start + offset].timestamp =
                format_timestamp_ms(value).ok_or(LegacyPassSecConversionError::InvalidEntry {
                    id: entries[start + offset].id,
                    field: "timestamp",
                })?;
            synthesized += 1;
        }
    }
    Ok(synthesized)
}

fn parse_timestamp_ms(value: &str) -> Option<i64> {
    if !valid_legacy_timestamp(value) {
        return None;
    }
    let year = value[0..4].parse::<i64>().ok()?;
    let month = value[5..7].parse::<i64>().ok()?;
    let day = value[8..10].parse::<i64>().ok()?;
    let days = days_from_civil(year, month, day);
    Some(
        (((days * 24 + value[11..13].parse::<i64>().ok()?) * 60
            + value[14..16].parse::<i64>().ok()?)
            * 60
            + value[17..19].parse::<i64>().ok()?)
            * 1000
            + value[20..23].parse::<i64>().ok()?,
    )
}

fn format_timestamp_ms(value: i64) -> Option<String> {
    let days = value.div_euclid(86_400_000);
    let day_ms = value.rem_euclid(86_400_000);
    let (year, month, day) = civil_from_days(days);
    if !(1..=9999).contains(&year) {
        return None;
    }
    Some(format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}",
        day_ms / 3_600_000,
        day_ms / 60_000 % 60,
        day_ms / 1000 % 60,
        day_ms % 1000
    ))
}

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = year - i64::from(month <= 2);
    let era = year.div_euclid(400);
    let yoe = year - era * 400;
    let doy = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    era * 146097 + yoe * 365 + yoe / 4 - yoe / 100 + doy
}

fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let era = days.div_euclid(146097);
    let doe = days - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = mp + if mp < 10 { 3 } else { -9 };
    year += i64::from(month <= 2);
    (year, month, day)
}

fn ids_with_tag(source: &LegacyEntityStorageSnapshot, wanted: &str) -> BTreeSet<u64> {
    source
        .tags
        .iter()
        .filter_map(|(id, tags)| tags.contains(wanted).then_some(*id))
        .collect()
}

fn has_tag(source: &LegacyEntityStorageSnapshot, id: u64, wanted: &str) -> bool {
    source
        .tags
        .get(&id)
        .is_some_and(|tags| tags.contains(wanted))
}

fn is_valid_mixed_wiki_revision_entry(source: &LegacyEntityStorageSnapshot, id: u64) -> bool {
    let Some(tags) = source.tags.get(&id) else {
        return false;
    };
    if !tags.contains("passec-entry") || !tags.contains("wiki") || !tags.contains("revision") {
        return false;
    }
    let Some(properties) = source.properties.get(&id) else {
        return false;
    };
    if !matches!(properties.get("id"), Some(bson::Bson::String(value)) if !value.is_empty())
        || !properties.get("content").is_some_and(
            |value| matches!(value, bson::Bson::String(content) if content.len() <= 1_000_000),
        )
    {
        return false;
    }
    let bucket_parent_count = source
        .relations
        .iter()
        .filter(|relation| {
            relation.target_id == id
                && relation.relation == "entry"
                && has_tag(source, relation.source_id, "passec-bucket")
        })
        .count();
    bucket_parent_count == 1 && matching_page_parent_count(source, id) == 1
}

fn matching_page_parent_count(source: &LegacyEntityStorageSnapshot, revision_id: u64) -> usize {
    let page_id = source
        .properties
        .get(&revision_id)
        .and_then(|properties| properties.get("id"))
        .and_then(bson::Bson::as_str);
    let Some(page_id) = page_id.filter(|page_id| !page_id.is_empty()) else {
        return 0;
    };
    source
        .relations
        .iter()
        .filter(|relation| {
            relation.target_id == revision_id
                && relation.relation == "revision"
                && source
                    .tags
                    .get(&relation.source_id)
                    .is_some_and(|tags| tags.contains("wiki") && !tags.contains("revision"))
                && source
                    .properties
                    .get(&relation.source_id)
                    .and_then(|properties| properties.get("id"))
                    .and_then(bson::Bson::as_str)
                    == Some(page_id)
        })
        .count()
}

fn valid_wiki_revision_relation(
    source: &LegacyEntityStorageSnapshot,
    relation: &keel_core::LegacyEntityStorageRelation,
) -> bool {
    if relation.relation != "revision" || relation.source_id == relation.target_id {
        return false;
    }
    let Some(source_tags) = source.tags.get(&relation.source_id) else {
        return false;
    };
    let Some(target_tags) = source.tags.get(&relation.target_id) else {
        return false;
    };
    let source_is_page = source_tags.contains("wiki") && !source_tags.contains("revision");
    let source_is_revision = source_tags.contains("wiki") && source_tags.contains("revision");
    if !(source_is_page || source_is_revision)
        || !target_tags.contains("wiki")
        || !target_tags.contains("revision")
    {
        return false;
    }
    let source_id = source
        .properties
        .get(&relation.source_id)
        .and_then(|properties| properties.get("id"))
        .and_then(bson::Bson::as_str);
    let target_id = source
        .properties
        .get(&relation.target_id)
        .and_then(|properties| properties.get("id"))
        .and_then(bson::Bson::as_str);
    source_id.is_some_and(|source_id| {
        !source_id.is_empty()
            && Some(source_id) == target_id
            && matching_page_parent_count(source, relation.target_id) == 1
            && (!source_is_revision || matching_page_parent_count(source, relation.source_id) == 1)
    })
}

fn nonzero_integer(value: &bson::Bson) -> Option<u64> {
    let value = match value {
        bson::Bson::Int32(value) => u64::try_from(*value).ok()?,
        bson::Bson::Int64(value) => u64::try_from(*value).ok()?,
        bson::Bson::Double(value)
            if value.is_finite()
                && value.fract() == 0.0
                && *value >= 1.0
                && *value < i64::MAX as f64 =>
        {
            *value as u64
        }
        _ => return None,
    };
    (value > 0).then_some(value)
}

fn valid_legacy_timestamp(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() != 23
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
        || bytes[19] != b'.'
    {
        return false;
    }
    let number = |start, end| {
        value
            .get(start..end)
            .and_then(|part| part.parse::<u32>().ok())
    };
    let (Some(year), Some(month), Some(day), Some(hour), Some(minute), Some(second)) = (
        number(0, 4),
        number(5, 7),
        number(8, 10),
        number(11, 13),
        number(14, 16),
        number(17, 19),
    ) else {
        return false;
    };
    let Some(millis) = number(20, 23) else {
        return false;
    };
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    year > 0 && day > 0 && day <= days && hour < 24 && minute < 60 && second < 60 && millis < 1000
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct LegacyPassSecImportReport {
    pub buckets_imported: usize,
    pub buckets_unchanged: usize,
    pub entries_imported: usize,
    pub entries_unchanged: usize,
    pub target_bucket_sequence_high_water: Option<i64>,
    pub target_sequence_high_water: Option<i64>,
}

#[derive(Debug)]
pub enum LegacyPassSecImportError {
    InvalidSnapshot {
        entity: &'static str,
        index: usize,
        reason: &'static str,
    },
    Conflict {
        entity: &'static str,
        id: i64,
    },
    Database(sqlx::Error),
}

impl fmt::Display for LegacyPassSecImportError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSnapshot {
                entity,
                index,
                reason,
            } => {
                write!(
                    formatter,
                    "PassSec {entity} record {index} is invalid: {reason}"
                )
            }
            Self::Conflict { entity, id } => {
                write!(
                    formatter,
                    "PassSec {entity} {id} conflicts with the destination"
                )
            }
            Self::Database(error) => write!(formatter, "database operation failed: {error}"),
        }
    }
}

impl Error for LegacyPassSecImportError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Database(error) => Some(error),
            _ => None,
        }
    }
}

impl From<sqlx::Error> for LegacyPassSecImportError {
    fn from(error: sqlx::Error) -> Self {
        Self::Database(error)
    }
}

pub async fn import_legacy_passec_buckets(
    pool: &PgPool,
    snapshot: &LegacyPassSecImportSnapshot,
) -> Result<LegacyPassSecImportReport, LegacyPassSecImportError> {
    validate_import_snapshot(snapshot)?;
    let mut transaction = pool.begin().await?;
    sqlx::query("LOCK TABLE passsec_buckets, passsec_entries IN SHARE ROW EXCLUSIVE MODE")
        .execute(&mut *transaction)
        .await?;
    let mut report = LegacyPassSecImportReport::default();
    for (index, bucket) in snapshot.buckets.iter().enumerate() {
        let id =
            i64::try_from(bucket.id).map_err(|_| LegacyPassSecImportError::InvalidSnapshot {
                entity: "bucket",
                index: index + 1,
                reason: "ID is out of range",
            })?;
        let owner_exists: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM users WHERE id = $1)")
                .bind(&bucket.owner_id)
                .fetch_one(&mut *transaction)
                .await?;
        if !owner_exists {
            return Err(LegacyPassSecImportError::InvalidSnapshot {
                entity: "bucket",
                index: index + 1,
                reason: "owner is not present in the target database",
            });
        }
        let existing = sqlx::query("SELECT owner_id, title FROM passsec_buckets WHERE id = $1")
            .bind(id)
            .fetch_optional(&mut *transaction)
            .await?;
        if let Some(row) = existing {
            let owner_id: String = row.try_get("owner_id")?;
            let title: String = row.try_get("title")?;
            if owner_id != bucket.owner_id || title != bucket.title {
                return Err(LegacyPassSecImportError::Conflict {
                    entity: "bucket",
                    id,
                });
            }
            report.buckets_unchanged += 1;
        } else {
            sqlx::query("INSERT INTO passsec_buckets (id, owner_id, title) VALUES ($1, $2, $3)")
                .bind(id)
                .bind(&bucket.owner_id)
                .bind(&bucket.title)
                .execute(&mut *transaction)
                .await?;
            report.buckets_imported += 1;
        }
        for entry in &bucket.entries {
            let entry_id =
                i64::try_from(entry.id).map_err(|_| LegacyPassSecImportError::InvalidSnapshot {
                    entity: "entry",
                    index: index + 1,
                    reason: "ID is out of range",
                })?;
            let existing = sqlx::query(
                r#"SELECT bucket_id, content,
                   to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS') AS timestamp
                   FROM passsec_entries WHERE id = $1"#,
            )
            .bind(entry_id)
            .fetch_optional(&mut *transaction)
            .await?;
            if let Some(row) = existing {
                let bucket_id: i64 = row.try_get("bucket_id")?;
                let content: String = row.try_get("content")?;
                let timestamp: String = row.try_get("timestamp")?;
                if bucket_id != id || content != entry.content || timestamp != entry.timestamp {
                    return Err(LegacyPassSecImportError::Conflict {
                        entity: "entry",
                        id: entry_id,
                    });
                }
                report.entries_unchanged += 1;
            } else {
                sqlx::query(
                    "INSERT INTO passsec_entries (id, bucket_id, content, created_at) \
                     VALUES ($1, $2, $3, $4::timestamp AT TIME ZONE 'UTC')",
                )
                .bind(entry_id)
                .bind(id)
                .bind(&entry.content)
                .bind(&entry.timestamp)
                .execute(&mut *transaction)
                .await?;
                report.entries_imported += 1;
            }
        }
    }
    if let Some(source_bucket_max) = snapshot.buckets.iter().map(|bucket| bucket.id).max() {
        let source_bucket_max = i64::try_from(source_bucket_max).map_err(|_| {
            LegacyPassSecImportError::InvalidSnapshot {
                entity: "bucket",
                index: 1,
                reason: "ID is out of range",
            }
        })?;
        let sequence_value: i64 = sqlx::query_scalar(
            "SELECT setval(pg_get_serial_sequence('passsec_buckets', 'id'), \
             GREATEST((SELECT last_value FROM passsec_buckets_id_seq), \
             COALESCE((SELECT MAX(id) FROM passsec_buckets), 1), $1), true)",
        )
        .bind(source_bucket_max)
        .fetch_one(&mut *transaction)
        .await?;
        report.target_bucket_sequence_high_water = Some(sequence_value);
    }
    if snapshot.sequence_high_water.is_some()
        || snapshot
            .buckets
            .iter()
            .any(|bucket| !bucket.entries.is_empty())
    {
        let source_high_water = snapshot
            .sequence_high_water
            .map(i64::try_from)
            .transpose()
            .map_err(|_| LegacyPassSecImportError::InvalidSnapshot {
                entity: "sequence",
                index: 1,
                reason: "high-water mark is out of range",
            })?
            .unwrap_or(1);
        let sequence_value: i64 = sqlx::query_scalar(
            "SELECT setval(pg_get_serial_sequence('passsec_entries', 'id'), \
             GREATEST((SELECT last_value FROM passsec_entries_id_seq), \
             COALESCE((SELECT MAX(id) FROM passsec_entries), 1), $1), true)",
        )
        .bind(source_high_water)
        .fetch_one(&mut *transaction)
        .await?;
        report.target_sequence_high_water = Some(sequence_value);
    }
    transaction.commit().await?;
    Ok(report)
}

fn validate_import_snapshot(
    snapshot: &LegacyPassSecImportSnapshot,
) -> Result<(), LegacyPassSecImportError> {
    let mut bucket_ids = BTreeSet::new();
    let mut entry_ids = BTreeSet::new();
    for (offset, bucket) in snapshot.buckets.iter().enumerate() {
        let index = offset + 1;
        if bucket.id == 0 || i64::try_from(bucket.id).is_err() || !bucket_ids.insert(bucket.id) {
            return Err(LegacyPassSecImportError::InvalidSnapshot {
                entity: "bucket",
                index,
                reason: "ID is invalid or duplicated",
            });
        }
        if bucket.owner_id.is_empty() || bucket.title.chars().count() > 9999 {
            return Err(LegacyPassSecImportError::InvalidSnapshot {
                entity: "bucket",
                index,
                reason: "owner or title is invalid",
            });
        }
        for entry in &bucket.entries {
            if entry.id == 0
                || i64::try_from(entry.id).is_err()
                || !entry_ids.insert(entry.id)
                || entry.content.len() > 1_000_000
                || !valid_legacy_timestamp(&entry.timestamp)
            {
                return Err(LegacyPassSecImportError::InvalidSnapshot {
                    entity: "entry",
                    index,
                    reason: "ID, content, or timestamp is invalid or duplicated",
                });
            }
        }
    }
    if snapshot
        .sequence_high_water
        .is_some_and(|value| i64::try_from(value).is_err())
    {
        return Err(LegacyPassSecImportError::InvalidSnapshot {
            entity: "sequence",
            index: 1,
            reason: "high-water mark is out of range",
        });
    }
    Ok(())
}
