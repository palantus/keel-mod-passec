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
    let entry_ids = ids_with_tag(source, "passec-entry");
    for id in bucket_ids.union(&entry_ids) {
        let expected_tag = if bucket_ids.contains(id) && !entry_ids.contains(id) {
            "passec-bucket"
        } else if entry_ids.contains(id) && !bucket_ids.contains(id) {
            "passec-entry"
        } else {
            return Err(LegacyPassSecConversionError::UnsupportedTag { id: *id });
        };
        if source
            .tags
            .get(id)
            .is_none_or(|tags| tags.len() != 1 || !tags.contains(expected_tag))
        {
            return Err(LegacyPassSecConversionError::UnsupportedTag { id: *id });
        }
        if source
            .history
            .get(id)
            .is_some_and(|history| !history.is_empty())
        {
            return Err(LegacyPassSecConversionError::UnsupportedHistory { id: *id });
        }
        if source.blobs.contains(id) {
            return Err(LegacyPassSecConversionError::UnsupportedBlob { id: *id });
        }
    }
    let mut owners = BTreeMap::new();
    let mut parents = BTreeMap::new();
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
            return Err(LegacyPassSecConversionError::UnsupportedRelation {
                id: if entry_ids.contains(&relation.source_id) {
                    relation.source_id
                } else {
                    relation.target_id
                },
            });
        }
    }

    let mut buckets = Vec::with_capacity(bucket_ids.len());
    let mut seen_entries = BTreeSet::new();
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
            if properties
                .keys()
                .any(|field| !matches!(field.as_str(), "id" | "content" | "timestamp"))
            {
                return Err(LegacyPassSecConversionError::InvalidEntry {
                    id: *entry_id,
                    field: "unsupported property",
                });
            }
            let id = properties.get("id").and_then(nonzero_integer).ok_or(
                LegacyPassSecConversionError::InvalidEntry {
                    id: *entry_id,
                    field: "id",
                },
            )?;
            if !seen_entries.insert(id) {
                return Err(LegacyPassSecConversionError::DuplicateIdentifier { entity: "entry" });
            }
            let content = properties
                .get("content")
                .and_then(bson::Bson::as_str)
                .filter(|content| content.len() <= 1_000_000)
                .ok_or(LegacyPassSecConversionError::InvalidEntry {
                    id: *entry_id,
                    field: "content",
                })?;
            let timestamp = properties
                .get("timestamp")
                .and_then(bson::Bson::as_str)
                .filter(|timestamp| valid_legacy_timestamp(timestamp))
                .ok_or(LegacyPassSecConversionError::InvalidEntry {
                    id: *entry_id,
                    field: "timestamp",
                })?;
            entries.push(LegacyPassSecEntrySnapshot {
                id,
                content: content.to_owned(),
                timestamp: timestamp.to_owned(),
            });
        }
        entries.sort_by_key(|entry| entry.id);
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
        sequence_high_water: source.number_sequences.get("passec").copied(),
    })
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
