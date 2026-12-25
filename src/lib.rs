mod api;
mod key_verifier;
mod legacy_import;

use keel_core::{DataTypeDefinition, ModuleDefinition};
use std::sync::LazyLock;

pub use key_verifier::{KeyVerifier, KeyVerifierError};
pub use legacy_import::{
    LegacyPassSecBucketSnapshot, LegacyPassSecConversionError, LegacyPassSecEntrySnapshot,
    LegacyPassSecImportError, LegacyPassSecImportReport, LegacyPassSecImportSnapshot,
    extract_legacy_passec_buckets, import_legacy_passec_buckets,
};

pub const MANIFEST_YAML: &str = include_str!("../keel.mod.yaml");

static MIGRATOR: LazyLock<sqlx::migrate::Migrator> = LazyLock::new(|| {
    let mut migrator = sqlx::migrate!("./migrations");
    migrator.dangerous_set_table_name("_sqlx_passec_migrations");
    migrator
});

pub fn module_definition() -> ModuleDefinition {
    ModuleDefinition::new(
        "passec",
        MANIFEST_YAML,
        api::read_routes(),
        Some("passec.read"),
    )
    .with_version(env!("CARGO_PKG_VERSION"))
    .with_openapi_fragment(include_str!("api/openapi.yaml"))
    .with_permission_routes("passec.edit", api::write_routes())
    .with_data_type(
        DataTypeDefinition::new(
            "passec-bucket",
            "Password bucket",
            "passec/buckets",
            "id",
            "title",
        )
        .with_ui_path("passwords")
        .with_permission("passec.read"),
    )
    .with_migrations(&MIGRATOR)
    .with_web_assets(std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("www"))
}

#[cfg(test)]
mod tests {
    use super::KeyVerifier;

    #[test]
    fn version_one_verifier_round_trips_binary_salt_and_proof() {
        let salt = (0_u8..16).collect::<Vec<_>>();
        let verifier = (16_u8..48).collect::<Vec<_>>();
        let metadata = KeyVerifier::from_bytes(1, &salt, &verifier).expect("valid metadata");

        let (actual_salt, actual_verifier) = metadata.decode().expect("decode metadata");
        assert_eq!(actual_salt, salt);
        assert_eq!(actual_verifier, verifier);
    }

    #[test]
    fn verifier_rejects_unsupported_derivation_version() {
        let salt = [0_u8; 16];
        let verifier = [1_u8; 32];

        assert!(KeyVerifier::from_bytes(2, &salt, &verifier).is_err());
    }

    #[test]
    fn verifier_rejects_incorrect_salt_or_proof_length() {
        assert!(KeyVerifier::from_bytes(1, &[0_u8; 15], &[1_u8; 32]).is_err());
        assert!(KeyVerifier::from_bytes(1, &[0_u8; 16], &[1_u8; 31]).is_err());
    }

    #[test]
    fn verifier_rejects_malformed_serialized_metadata() {
        let metadata: KeyVerifier = serde_json::from_value(serde_json::json!({
            "version": 1,
            "salt": "not base64!",
            "verifier": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        }))
        .expect("shape is valid JSON");

        assert!(metadata.decode().is_err());
    }

    #[test]
    fn verifier_debug_output_does_not_expose_proof_material() {
        let metadata = KeyVerifier::from_bytes(1, &[7_u8; 16], &[9_u8; 32]).unwrap();
        let debug = format!("{metadata:?}");

        assert!(!debug.contains(&metadata.salt));
        assert!(!debug.contains(&metadata.verifier));
        assert!(debug.contains("REDACTED"));
    }
}
