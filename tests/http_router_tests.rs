use pkgd_registry_server::build_router;
use pkgd_registry_server::models::PackageManifest;
use pkgd_registry_server::state::AppState;
use sqlx::postgres::PgPoolOptions;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use tera::Tera;
use tokio::sync::RwLock;

async fn spawn_test_server(state: Arc<AppState>) -> String {
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    format!("http://{}", addr)
}

fn build_lazy_state(initial_packages: HashMap<String, PackageManifest>) -> Arc<AppState> {
    let pool = PgPoolOptions::new()
        .connect_lazy("postgres://postgres:postgres@127.0.0.1:1/pkgd_unused")
        .unwrap();
    let tera = Tera::new("templates/**/*").unwrap();
    Arc::new(AppState {
        tera,
        package_index: RwLock::new(initial_packages),
        file_map: RwLock::new(HashMap::new()),
        package_locks: RwLock::new(HashMap::new()),
        db: pool,
    })
}

#[tokio::test]
async fn test_router_search_and_robots_txt() {
    let mut index = HashMap::new();
    index.insert(
        "@alice/my-tool".to_string(),
        PackageManifest {
            name: "@alice/my-tool".to_string(),
            version: "1.2.3".to_string(),
            description: Some("A fast CLI utility".to_string()),
            author: Some("alice".to_string()),
            checksum: None,
            dependencies: None,
            signature: None,
            targets: None,
            is_deprecated: false,
            deprecation_message: None,
        },
    );

    let base_url = spawn_test_server(build_lazy_state(index)).await;
    let client = reqwest::Client::new();

    // Search API returns matching JSON
    let resp = client
        .get(format!("{}/api/search?q=fast", base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let pkgs: Vec<PackageManifest> = resp.json().await.unwrap();
    assert_eq!(pkgs.len(), 1);
    assert_eq!(pkgs[0].name, "@alice/my-tool");

    // robots.txt works
    let robots = client
        .get(format!("{}/robots.txt", base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(robots.status(), 200);
    let body = robots.text().await.unwrap();
    assert!(body.contains("User-agent: *"));
}

#[tokio::test]
async fn test_router_api_errors_return_json_and_proper_status_codes() {
    let base_url = spawn_test_server(build_lazy_state(HashMap::new())).await;
    let client = reqwest::Client::new();

    // Unauthenticated DELETE /api/packages/@alice/tool must return 401 JSON (not 500 HTML)
    let del_resp = client
        .delete(format!("{}/api/packages/@alice/tool", base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(del_resp.status(), 401);
    let content_type = del_resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        content_type.contains("application/json"),
        "Expected JSON error response, got Content-Type: {}",
        content_type
    );
    let json_body: serde_json::Value = del_resp.json().await.unwrap();
    assert!(json_body.get("error").is_some());

    // Invalid package name returns 404 JSON
    let bad_pkg = client
        .get(format!("{}/api/packages/invalid$$name", base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_pkg.status(), 404);
    let bad_pkg_json: serde_json::Value = bad_pkg.json().await.unwrap();
    assert!(bad_pkg_json.get("error").is_some());

    // Invalid filename on /download/ returns 404 JSON
    let bad_dl = client
        .get(format!("{}/download/..%2F..%2Fetc%2Fpasswd", base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_dl.status(), 404);

    // Unauthenticated admin endpoints return 401
    let admin_resp = client
        .get(format!("{}/api/admin/dashboard", base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(admin_resp.status(), 401);
}

#[test]
fn test_sqlx_migrations_files_are_ordered_and_complete() {
    let migrations_dir = std::path::Path::new("migrations");
    assert!(migrations_dir.is_dir(), "migrations/ directory must exist");

    let mut files: Vec<String> = std::fs::read_dir(migrations_dir)
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().to_string())
        .filter(|n| n.ends_with(".sql"))
        .collect();
    files.sort();

    assert_eq!(
        files,
        vec![
            "0001_initial_schema.sql",
            "0002_hash_api_tokens.sql",
            "0003_constraints_and_foreign_keys.sql",
            "0004_indexes.sql",
        ]
    );

    let m2 = std::fs::read_to_string(migrations_dir.join("0002_hash_api_tokens.sql")).unwrap();
    assert!(m2.contains("token_hash"));
    assert!(m2.contains("DROP COLUMN token"));

    let m3 = std::fs::read_to_string(migrations_dir.join("0003_constraints_and_foreign_keys.sql")).unwrap();
    assert!(m3.contains("chk_users_role"));
    assert!(m3.contains("chk_users_tier"));
    assert!(m3.contains("ON UPDATE CASCADE ON DELETE CASCADE"));

    let m4 = std::fs::read_to_string(migrations_dir.join("0004_indexes.sql")).unwrap();
    assert!(m4.contains("idx_org_name_lower"));
    assert!(m4.contains("idx_users_username_lower"));
    assert!(m4.contains("idx_packages_namespace"));
    assert!(m4.contains("idx_packages_updated_at_desc"));
    assert!(m4.contains("idx_package_owners_user_id"));
}

#[tokio::test]
async fn test_db_backed_migrations_auth_admin_scopes_and_cascades_if_configured() {
    let Ok(db_url) = std::env::var("TEST_DATABASE_URL") else {
        // Skipped when no PostgreSQL instance is configured in the environment.
        // CI runs this test with a PostgreSQL 15 service container.
        return;
    };

    let pool = PgPoolOptions::new()
        .max_connections(5)
        .connect(&db_url)
        .await
        .expect("Failed to connect to TEST_DATABASE_URL");

    // Verify migrations apply cleanly and are idempotent
    pkgd_registry_server::run_migrations(&pool)
        .await
        .expect("First migration run should succeed");
    pkgd_registry_server::run_migrations(&pool)
        .await
        .expect("Repeated migration run should be idempotent");

    let tera = Tera::new("templates/**/*").unwrap();
    let state = Arc::new(AppState {
        tera,
        package_index: RwLock::new(HashMap::new()),
        file_map: RwLock::new(HashMap::new()),
        package_locks: RwLock::new(HashMap::new()),
        db: pool.clone(),
    });
    let base_url = spawn_test_server(state).await;
    let client = reqwest::Client::new();

    let suffix = &pkgd_registry_server::utils::generate_token_id()[..8];
    let username = format!("ituser_{}", suffix);

    // 1. Register user (session token stored hashed in api_tokens)
    let reg = client
        .post(format!("{}/api/register", base_url))
        .json(&serde_json::json!({
            "username": username,
            "password": "supersecretpassword123"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(reg.status(), 200);
    let reg_body: serde_json::Value = reg.json().await.unwrap();
    let session_token = reg_body["token"].as_str().unwrap().to_string();

    // Verify api_tokens stores token_hash and list_tokens never exposes raw token
    let tokens_resp = client
        .get(format!("{}/api/profile/tokens", base_url))
        .header("Authorization", format!("Bearer {}", session_token))
        .send()
        .await
        .unwrap();
    assert_eq!(tokens_resp.status(), 200);
    let tokens_list: Vec<serde_json::Value> = tokens_resp.json().await.unwrap();
    assert!(!tokens_list.is_empty());
    assert_ne!(tokens_list[0]["token"].as_str().unwrap(), session_token);
    assert!(tokens_list[0]["token"].as_str().unwrap().ends_with("..."));

    // 2. Promote user to staff/admin directly in DB
    sqlx::query("UPDATE users SET tier = 'staff', role = 'admin' WHERE username = $1")
        .bind(&username)
        .execute(&pool)
        .await
        .unwrap();

    // 3. Create a publish-only PAT (no 'admin' scope)
    let pat_resp = client
        .post(format!("{}/api/v1/tokens", base_url))
        .header("Authorization", format!("Bearer {}", session_token))
        .json(&serde_json::json!({
            "name": "publish-only",
            "scopes": ["publish"]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(pat_resp.status(), 200);
    let pat_json: serde_json::Value = pat_resp.json().await.unwrap();
    let publish_pat = pat_json["token"].as_str().unwrap().to_string();

    // 4. Legacy admin endpoint MUST reject staff user with publish-only PAT (403)
    let forbidden_admin = client
        .get(format!("{}/api/admin/dashboard", base_url))
        .header("Authorization", format!("Bearer {}", publish_pat))
        .send()
        .await
        .unwrap();
    assert_eq!(forbidden_admin.status(), 403);

    // 5. Session token (full scopes) succeeds on admin endpoint (even with page=0 clamped to 1)
    let ok_admin = client
        .get(format!("{}/api/admin/dashboard?page=0&limit=500", base_url))
        .header("Authorization", format!("Bearer {}", session_token))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_admin.status(), 200);

    // 6. Verify FK cascade deletes on packages remove yanks, channels, and webhooks
    let pkg_name = format!("@{}/cascade-pkg", username);
    sqlx::query("INSERT INTO packages (name, namespace, package_name, is_deprecated, deprecation_message) VALUES ($1, $2, 'cascade-pkg', TRUE, 'old')")
        .bind(&pkg_name)
        .bind(format!("@{}", username))
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO package_yanks (package_name, version, reason) VALUES ($1, '1.0.0', 'bug')")
        .bind(&pkg_name)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO webhooks (package_id, url) VALUES ($1, 'https://hooks.example.com/test')")
        .bind(&pkg_name)
        .execute(&pool)
        .await
        .unwrap();

    sqlx::query("DELETE FROM packages WHERE name = $1")
        .bind(&pkg_name)
        .execute(&pool)
        .await
        .unwrap();

    let orphan_yanks: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM package_yanks WHERE package_name = $1")
        .bind(&pkg_name)
        .fetch_one(&pool)
        .await
        .unwrap();
    let orphan_hooks: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM webhooks WHERE package_id = $1")
        .bind(&pkg_name)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(orphan_yanks, 0);
    assert_eq!(orphan_hooks, 0);

    // 7. Logout with PAT revokes the PAT
    let logout_pat = client
        .post(format!("{}/api/logout", base_url))
        .header("Authorization", format!("Bearer {}", publish_pat))
        .send()
        .await
        .unwrap();
    assert_eq!(logout_pat.status(), 200);

    let after_logout = client
        .get(format!("{}/api/v1/whoami", base_url))
        .header("Authorization", format!("Bearer {}", publish_pat))
        .send()
        .await
        .unwrap();
    assert_eq!(after_logout.status(), 401);

    // 8. Deleting user cascades to api_tokens
    let user_id: i64 = sqlx::query_scalar("SELECT id FROM users WHERE username = $1")
        .bind(&username)
        .fetch_one(&pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(user_id)
        .execute(&pool)
        .await
        .unwrap();
    let orphan_tokens: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM api_tokens WHERE user_id = $1")
        .bind(user_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(orphan_tokens, 0);
}
