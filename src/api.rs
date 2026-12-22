use axum::{
    Extension, Json, Router,
    extract::{DefaultBodyLimit, Path, State},
    http::StatusCode,
    routing::{get, patch, post},
};
use keel_core::{AppState, AuthenticatedUser};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{PgPool, Row};
use std::collections::HashSet;

use crate::KeyVerifier;

type ApiResult = Result<Json<Value>, StatusCode>;
const MAX_IMPORT_BODY_BYTES: usize = 32 * 1024 * 1024;
const MAX_IMPORT_JSON_BYTES: usize = 16 * 1024 * 1024;
const MAX_IMPORT_BUCKETS: usize = 100;
const MAX_IMPORT_EVENTS: usize = 10_000;
const MAX_IMPORT_CONTENT_BYTES: usize = 1_000_000;

pub(crate) fn read_routes() -> Router<AppState> {
    Router::new()
        .route("/passec/buckets", get(list_buckets))
        .route("/passec/buckets/{id}", get(get_bucket))
        .route("/passec/buckets/{id}/entries", get(list_entries))
        .route(
            "/passec/buckets/{id}/entries/since/{since}",
            get(entries_since),
        )
}

pub(crate) fn write_routes() -> Router<AppState> {
    Router::new()
        .route("/passec/buckets", post(create_bucket))
        .route(
            "/passec/buckets/{id}",
            patch(update_bucket).delete(delete_bucket),
        )
        .route(
            "/passec/buckets/{id}/key-verifier",
            post(enroll_key_verifier),
        )
        .route("/passec/buckets/{id}/entries", post(append_entry))
        .route(
            "/passec/buckets/import",
            post(import_json_buckets).layer(DefaultBodyLimit::max(MAX_IMPORT_BODY_BYTES)),
        )
        .route("/passec/buckets/{id}/entries/{entry}", get(get_entry))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateBucket {
    title: Option<String>,
    #[serde(rename = "keyVerifier")]
    key_verifier: Option<KeyVerifier>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateBucket {
    title: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EnrollKeyVerifier {
    #[serde(rename = "keyVerifier")]
    key_verifier: KeyVerifier,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AppendEntry {
    content: String,
    #[serde(rename = "lastKnownId")]
    last_known_id: Option<i64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ImportJsonRequest {
    #[serde(rename = "type")]
    import_type: String,
    json: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ImportedBucket {
    #[serde(default)]
    title: Option<String>,
    #[serde(rename = "keyVerifier", default)]
    key_verifier: Option<KeyVerifier>,
    items: Vec<ImportedEvent>,
    #[serde(rename = "id", default)]
    _source_id: Option<i64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ImportedEvent {
    id: i64,
    content: String,
    #[serde(rename = "timestamp", default)]
    _timestamp: Option<String>,
}

#[derive(Clone)]
struct BucketRecord {
    id: i64,
    title: String,
    verifier: Option<KeyVerifier>,
}

async fn list_buckets(
    State(state): State<AppState>,
    Extension(user): Extension<AuthenticatedUser>,
) -> ApiResult {
    let rows = sqlx::query("SELECT id FROM passsec_buckets WHERE owner_id = $1 ORDER BY id")
        .bind(&user.id)
        .fetch_all(&state.pool)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let mut buckets = Vec::with_capacity(rows.len());
    for row in rows {
        let id: i64 = row
            .try_get("id")
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        let bucket = owned_bucket(&state.pool, id, &user.id).await?;
        buckets.push(bucket_json(&state.pool, bucket).await?);
    }
    Ok(Json(Value::Array(buckets)))
}

async fn get_bucket(
    State(state): State<AppState>,
    Extension(user): Extension<AuthenticatedUser>,
    Path(id): Path<i64>,
) -> ApiResult {
    let bucket = owned_bucket(&state.pool, id, &user.id).await?;
    Ok(Json(bucket_json(&state.pool, bucket).await?))
}

async fn create_bucket(
    State(state): State<AppState>,
    Extension(user): Extension<AuthenticatedUser>,
    Json(input): Json<CreateBucket>,
) -> ApiResult {
    let title = input.title.unwrap_or_else(|| "New bucket".to_owned());
    if title.chars().count() > 9999 {
        return Err(StatusCode::BAD_REQUEST);
    }
    let verifier = input.key_verifier.map(encode_verifier).transpose()?;
    let row = match verifier {
        Some((version, salt, proof)) => {
            sqlx::query(
                "INSERT INTO passsec_buckets \
                 (owner_id, title, key_verifier_version, key_verifier_salt, key_verifier) \
                 VALUES ($1, $2, $3, $4, $5) RETURNING id",
            )
            .bind(&user.id)
            .bind(title)
            .bind(version)
            .bind(salt)
            .bind(proof)
            .fetch_one(&state.pool)
            .await
        }
        None => {
            sqlx::query(
                "INSERT INTO passsec_buckets (owner_id, title) VALUES ($1, $2) RETURNING id",
            )
            .bind(&user.id)
            .bind(title)
            .fetch_one(&state.pool)
            .await
        }
    }
    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let id: i64 = row
        .try_get("id")
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let bucket = owned_bucket(&state.pool, id, &user.id).await?;
    Ok(Json(bucket_json(&state.pool, bucket).await?))
}

async fn update_bucket(
    State(state): State<AppState>,
    Extension(user): Extension<AuthenticatedUser>,
    Path(id): Path<i64>,
    Json(input): Json<UpdateBucket>,
) -> ApiResult {
    let bucket = owned_bucket(&state.pool, id, &user.id).await?;
    if let Some(title) = input.title {
        if title.chars().count() > 9999 {
            return Err(StatusCode::BAD_REQUEST);
        }
        sqlx::query("UPDATE passsec_buckets SET title = $1, updated_at = now() WHERE id = $2")
            .bind(title)
            .bind(bucket.id)
            .execute(&state.pool)
            .await
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    }
    let bucket = owned_bucket(&state.pool, id, &user.id).await?;
    Ok(Json(bucket_json(&state.pool, bucket).await?))
}

async fn delete_bucket(
    State(state): State<AppState>,
    Extension(user): Extension<AuthenticatedUser>,
    Path(id): Path<i64>,
) -> ApiResult {
    let bucket = owned_bucket(&state.pool, id, &user.id).await?;
    sqlx::query("DELETE FROM passsec_buckets WHERE id = $1")
        .bind(bucket.id)
        .execute(&state.pool)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(json!(true)))
}

async fn import_json_buckets(
    State(state): State<AppState>,
    Extension(user): Extension<AuthenticatedUser>,
    Json(input): Json<ImportJsonRequest>,
) -> ApiResult {
    if input.import_type != "json" {
        return Err(StatusCode::NOT_IMPLEMENTED);
    }
    let buckets = parse_json_import(&input.json)?;
    let mut transaction = state
        .pool
        .begin()
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    for bucket in buckets {
        let title = bucket.title.unwrap_or_else(|| "New bucket".to_owned());
        let new_bucket_id: i64 =
            match bucket.key_verifier {
                Some(verifier) => {
                    let (version, salt, proof) = encode_verifier(verifier)?;
                    sqlx::query_scalar(
                        "INSERT INTO passsec_buckets \
                     (owner_id, title, key_verifier_version, key_verifier_salt, key_verifier) \
                     VALUES ($1, $2, $3, $4, $5) RETURNING id",
                    )
                    .bind(&user.id)
                    .bind(title)
                    .bind(version)
                    .bind(salt)
                    .bind(proof)
                    .fetch_one(&mut *transaction)
                    .await
                }
                None => sqlx::query_scalar(
                    "INSERT INTO passsec_buckets (owner_id, title) VALUES ($1, $2) RETURNING id",
                )
                .bind(&user.id)
                .bind(title)
                .fetch_one(&mut *transaction)
                .await,
            }
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        for event in bucket.items {
            sqlx::query("INSERT INTO passsec_entries (bucket_id, content) VALUES ($1, $2)")
                .bind(new_bucket_id)
                .bind(event.content)
                .execute(&mut *transaction)
                .await
                .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        }
    }
    transaction
        .commit()
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(json!({"success": true})))
}

fn parse_json_import(input: &str) -> Result<Vec<ImportedBucket>, StatusCode> {
    if input.is_empty() || input.len() > MAX_IMPORT_JSON_BYTES {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let value: Value = serde_json::from_str(input).map_err(|_| StatusCode::BAD_REQUEST)?;
    let source_buckets = value.as_array().ok_or(StatusCode::BAD_REQUEST)?;
    if source_buckets.is_empty() || source_buckets.len() > MAX_IMPORT_BUCKETS {
        return Err(StatusCode::BAD_REQUEST);
    }
    let mut total_events = 0_usize;
    let mut total_content_bytes = 0_usize;
    for bucket in source_buckets {
        let items = bucket
            .get("items")
            .and_then(Value::as_array)
            .ok_or(StatusCode::BAD_REQUEST)?;
        total_events = total_events
            .checked_add(items.len())
            .ok_or(StatusCode::PAYLOAD_TOO_LARGE)?;
        if total_events > MAX_IMPORT_EVENTS {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
        for item in items {
            let content = item
                .get("content")
                .and_then(Value::as_str)
                .ok_or(StatusCode::BAD_REQUEST)?;
            if content.is_empty() || content.len() > MAX_IMPORT_CONTENT_BYTES {
                return Err(StatusCode::BAD_REQUEST);
            }
            total_content_bytes = total_content_bytes
                .checked_add(content.len())
                .ok_or(StatusCode::PAYLOAD_TOO_LARGE)?;
            if total_content_bytes > MAX_IMPORT_JSON_BYTES {
                return Err(StatusCode::PAYLOAD_TOO_LARGE);
            }
        }
    }
    let mut buckets: Vec<ImportedBucket> =
        serde_json::from_value(value).map_err(|_| StatusCode::BAD_REQUEST)?;
    for bucket in &mut buckets {
        if bucket
            .title
            .as_ref()
            .is_some_and(|title| title.chars().count() > 9999)
            || bucket
                .key_verifier
                .as_ref()
                .is_some_and(|verifier| encode_verifier(verifier.clone()).is_err())
        {
            return Err(StatusCode::BAD_REQUEST);
        }
        let mut source_ids = HashSet::with_capacity(bucket.items.len());
        for event in &bucket.items {
            if event.id <= 0
                || !source_ids.insert(event.id)
                || event.content.is_empty()
                || event.content.len() > MAX_IMPORT_CONTENT_BYTES
            {
                return Err(StatusCode::BAD_REQUEST);
            }
        }
        bucket.items.sort_by_key(|event| event.id);
    }
    Ok(buckets)
}

async fn enroll_key_verifier(
    State(state): State<AppState>,
    Extension(user): Extension<AuthenticatedUser>,
    Path(id): Path<i64>,
    Json(input): Json<EnrollKeyVerifier>,
) -> ApiResult {
    let bucket = owned_bucket(&state.pool, id, &user.id).await?;
    let (version, salt, proof) = encode_verifier(input.key_verifier.clone())?;
    let updated = sqlx::query(
        "UPDATE passsec_buckets \
         SET key_verifier_version = $1, key_verifier_salt = $2, key_verifier = $3, updated_at = now() \
         WHERE id = $4 AND owner_id = $5 AND key_verifier_version IS NULL",
    )
    .bind(version)
    .bind(&salt)
    .bind(&proof)
    .bind(bucket.id)
    .bind(&user.id)
    .execute(&state.pool)
    .await
    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    if updated.rows_affected() == 1 {
        return Ok(Json(json!({"keyVerifier": input.key_verifier})));
    }

    let current = owned_bucket(&state.pool, id, &user.id).await?;
    if current.verifier.as_ref() == Some(&input.key_verifier) {
        return Ok(Json(json!({"keyVerifier": input.key_verifier})));
    }
    Err(StatusCode::CONFLICT)
}

async fn append_entry(
    State(state): State<AppState>,
    Extension(user): Extension<AuthenticatedUser>,
    Path(id): Path<i64>,
    Json(input): Json<AppendEntry>,
) -> ApiResult {
    let bucket = owned_bucket(&state.pool, id, &user.id).await?;
    if input.content.is_empty() || input.content.len() > MAX_IMPORT_CONTENT_BYTES {
        return Err(StatusCode::BAD_REQUEST);
    }
    let row = sqlx::query(
        "INSERT INTO passsec_entries (bucket_id, content) VALUES ($1, $2) \
         RETURNING id, to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD') || 'T' || to_char(created_at AT TIME ZONE 'UTC', 'HH24:MI:SS.MS') || 'Z' AS created_at, content",
    )
    .bind(bucket.id)
    .bind(input.content)
    .fetch_one(&state.pool)
    .await
    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let entry = entry_json(&row)?;
    let entries = match input.last_known_id.filter(|last_id| *last_id != 0) {
        Some(last_id) => entries_after(&state.pool, bucket.id, last_id).await?,
        None => vec![entry],
    };
    Ok(Json(Value::Array(entries)))
}

async fn list_entries(
    State(state): State<AppState>,
    Extension(user): Extension<AuthenticatedUser>,
    Path(id): Path<i64>,
) -> ApiResult {
    let bucket = owned_bucket(&state.pool, id, &user.id).await?;
    Ok(Json(Value::Array(
        entries_after(&state.pool, bucket.id, 0).await?,
    )))
}

async fn entries_since(
    State(state): State<AppState>,
    Extension(user): Extension<AuthenticatedUser>,
    Path((id, since)): Path<(i64, i64)>,
) -> ApiResult {
    let bucket = owned_bucket(&state.pool, id, &user.id).await?;
    Ok(Json(Value::Array(
        entries_after(&state.pool, bucket.id, since).await?,
    )))
}

async fn get_entry(
    State(state): State<AppState>,
    Extension(user): Extension<AuthenticatedUser>,
    Path((id, entry_id)): Path<(i64, i64)>,
) -> ApiResult {
    let bucket = owned_bucket(&state.pool, id, &user.id).await?;
    let row = sqlx::query(
        "SELECT id, to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD') || chr(84) || \
         to_char(created_at AT TIME ZONE 'UTC', 'HH24:MI:SS.MS') || chr(90) AS created_at, content \
         FROM passsec_entries WHERE bucket_id = $1 AND id = $2",
    )
    .bind(bucket.id)
    .bind(entry_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
    .ok_or(StatusCode::NOT_FOUND)?;
    Ok(Json(entry_json(&row)?))
}

async fn owned_bucket(pool: &PgPool, id: i64, user_id: &str) -> Result<BucketRecord, StatusCode> {
    let row = sqlx::query(
        "SELECT id, owner_id, title, key_verifier_version, key_verifier_salt, key_verifier \
         FROM passsec_buckets WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(pool)
    .await
    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
    .ok_or(StatusCode::NOT_FOUND)?;
    let owner_id: String = row
        .try_get("owner_id")
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    if owner_id != user_id {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let version: Option<i16> = row
        .try_get("key_verifier_version")
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let verifier = match version {
        Some(version) => {
            let salt: Vec<u8> = row
                .try_get("key_verifier_salt")
                .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
            let proof: Vec<u8> = row
                .try_get("key_verifier")
                .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
            Some(
                KeyVerifier::from_bytes(version as u16, &salt, &proof)
                    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?,
            )
        }
        None => None,
    };
    Ok(BucketRecord {
        id: row
            .try_get("id")
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?,
        title: row
            .try_get("title")
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?,
        verifier,
    })
}

async fn bucket_json(pool: &PgPool, bucket: BucketRecord) -> Result<Value, StatusCode> {
    let events = entries_after(pool, bucket.id, 0).await?;
    let mut value = json!({
        "id": bucket.id,
        "title": bucket.title,
        "items": events
    });
    if let Some(verifier) = bucket.verifier {
        value["keyVerifier"] =
            serde_json::to_value(verifier).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    }
    Ok(value)
}

async fn entries_after(
    pool: &PgPool,
    bucket_id: i64,
    after_id: i64,
) -> Result<Vec<Value>, StatusCode> {
    let rows = sqlx::query(
        "SELECT id, to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD') || chr(84) || \
         to_char(created_at AT TIME ZONE 'UTC', 'HH24:MI:SS.MS') || chr(90) AS created_at, content \
         FROM passsec_entries WHERE bucket_id = $1 AND id > $2 ORDER BY id",
    )
    .bind(bucket_id)
    .bind(after_id)
    .fetch_all(pool)
    .await
    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    rows.iter().map(entry_json).collect()
}

fn entry_json(row: &sqlx::postgres::PgRow) -> Result<Value, StatusCode> {
    let id: i64 = row
        .try_get("id")
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let created_at: String = row
        .try_get("created_at")
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let content: String = row
        .try_get("content")
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(json!({
        "id": id,
        "timestamp": created_at,
        "content": content
    }))
}

fn encode_verifier(verifier: KeyVerifier) -> Result<(i16, Vec<u8>, Vec<u8>), StatusCode> {
    let (salt, proof) = verifier.decode().map_err(|_| StatusCode::BAD_REQUEST)?;
    Ok((verifier.version as i16, salt, proof))
}
