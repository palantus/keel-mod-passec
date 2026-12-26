use keel_core::run_migrations_with_modules;
use keel_mod_passec::module_definition;
use sqlx::postgres::PgPoolOptions;

#[tokio::test]
#[ignore = "requires a fresh disposable PostgreSQL database; set TEST_DATABASE_URL and run with --ignored"]
async fn fresh_database_seeds_passec_role_and_permission_links() {
    let url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL must be set");
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .expect("fresh disposable PostgreSQL must be reachable");
    let modules = [module_definition()];

    run_migrations_with_modules(&pool, &modules, &["passec".to_owned()])
        .await
        .expect("Core and PassSec migrations should run on an empty database");
    run_migrations_with_modules(&pool, &modules, &["passec".to_owned()])
        .await
        .expect("Core and PassSec migrations should be idempotent");

    let role_exists: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM roles WHERE id = 'passec')")
            .fetch_one(&pool)
            .await
            .expect("read PassSec role");
    assert!(role_exists, "PassSec default role should exist");

    let permissions: Vec<String> = sqlx::query_scalar(
        "SELECT permission_id FROM role_permissions WHERE role_id = 'passec' ORDER BY permission_id",
    )
    .fetch_all(&pool)
    .await
    .expect("read PassSec role permissions");
    assert_eq!(permissions, ["passec.edit", "passec.read"]);

    let catalog_permissions: Vec<String> = sqlx::query_scalar(
        "SELECT id FROM permissions WHERE id IN ('passec.read', 'passec.edit') ORDER BY id",
    )
    .fetch_all(&pool)
    .await
    .expect("read PassSec permission catalog");
    assert_eq!(catalog_permissions, ["passec.edit", "passec.read"]);
}
