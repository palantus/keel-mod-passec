use std::{env, error::Error, io};

use keel_core::{read_legacy_entity_storage_directory, run_migrations_with_modules};
use keel_mod_passec::{
    extract_legacy_passec_buckets, import_legacy_passec_buckets, module_definition,
};
use sqlx::postgres::PgPoolOptions;

const MAX_RECORD_LENGTH: usize = 8 * 1024 * 1024;
const USAGE: &str = "usage: import-legacy-passec <storage-directory> --confirm-partial";

fn main() {
    if let Err(error) = run() {
        eprintln!("{error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), Box<dyn Error>> {
    let arguments = env::args().skip(1).collect::<Vec<_>>();
    let source = parse_arguments(&arguments).map_err(io::Error::other)?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    runtime.block_on(import_source(source))
}

fn parse_arguments(arguments: &[String]) -> Result<&str, &'static str> {
    match arguments {
        [source, confirmation] if confirmation == "--confirm-partial" => Ok(source),
        _ => Err(USAGE),
    }
}

async fn import_source(source: &str) -> Result<(), Box<dyn Error>> {
    let (storage, source_report) = read_legacy_entity_storage_directory(source, MAX_RECORD_LENGTH)?;
    let snapshots = extract_legacy_passec_buckets(&storage)?;
    let bucket_count = snapshots.buckets.len();
    let entry_count = snapshots
        .buckets
        .iter()
        .map(|bucket| bucket.entries.len())
        .sum::<usize>();
    drop(storage);

    let database_url =
        env::var("DATABASE_URL").map_err(|_| io::Error::other("DATABASE_URL must be set"))?;
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&database_url)
        .await?;
    run_migrations_with_modules(&pool, &[module_definition()], &["passec".to_owned()]).await?;
    let report = import_legacy_passec_buckets(&pool, &snapshots).await?;

    for file in &source_report.files {
        println!("source_file={} records={}", file.file_name, file.records);
    }
    println!(
        "legacy PassSec import: buckets={} entries={} synthesized_timestamps={} skipped_missing_timestamp_entries={} duplicate_event_id_groups={} remapped_event_ids={} ignored_cross_module_relations={} skipped_non_passsec_entries={} buckets_imported={} buckets_unchanged={} entries_imported={} entries_unchanged={} bucket_sequence_preserved={} entry_sequence_preserved={}",
        bucket_count,
        entry_count,
        snapshots.synthesized_timestamps,
        snapshots.skipped_missing_timestamp_entries,
        snapshots.duplicate_event_id_groups,
        snapshots.remapped_event_ids,
        snapshots.ignored_cross_module_relations,
        snapshots.skipped_non_passsec_entries,
        report.buckets_imported,
        report.buckets_unchanged,
        report.entries_imported,
        report.entries_unchanged,
        report.target_bucket_sequence_high_water.is_some(),
        report.target_sequence_high_water.is_some(),
    );
    println!(
        "only supported owner-linked PassSec buckets and opaque encrypted events were imported; source user records must already exist in PostgreSQL; all other source entities and relationships remain outside this partial import"
    );
    pool.close().await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{USAGE, parse_arguments};

    #[test]
    fn legacy_passec_import_requires_explicit_partial_confirmation() {
        let source = "/safe/storage".to_owned();
        assert_eq!(parse_arguments(std::slice::from_ref(&source)), Err(USAGE));
        assert_eq!(
            parse_arguments(&[source, "--confirm-partial".to_owned()]),
            Ok("/safe/storage")
        );
    }
}
