mod error;
mod models;
mod state;
mod utils;
mod handlers;
mod scanner;

use axum::{
    routing::{get, post},
    Router,
    extract::DefaultBodyLimit,
};
use sqlx::postgres::PgPoolOptions;
use std::sync::Arc;
use tokio::sync::RwLock;
use tera::Tera;
use tower_http::services::ServeDir;
use tower_http::trace::TraceLayer;
use std::net::SocketAddr;
use tower_governor::{governor::GovernorConfigBuilder, GovernorLayer, key_extractor::SmartIpKeyExtractor};
use tracing::info;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

use crate::state::AppState;
use crate::utils::{build_initial_index, migrate_storage};
use crate::handlers::{
    auth::{
        login_handler, logout_handler, register_handler, get_profile_handler, 
        update_bio_handler, regenerate_token_handler, update_profile_handler,
        update_password_handler, list_tokens_handler, create_token_handler, revoke_token_handler,
        list_public_keys_handler, add_public_key_handler, delete_public_key_handler,
        list_v1_tokens_handler, create_v1_token_handler, revoke_v1_token_handler, whoami_handler,
    },
    package::{
        download_handler, publish_handler, search_api_handler, 
        package_api_handler,
        get_author_keys_handler
    },
    web::{
        home_handler, login_page_handler, register_page_handler, user_profile_web_handler,
        dashboard_page_handler, profile_edit_page_handler, package_web_handler,
        install_sh_handler, tos_handler, privacy_handler, org_profile_web_handler,
        robots_txt_handler, sitemap_xml_handler,
    },
    admin::{
        api_dashboard_handler, api_list_users_handler, toggle_verify_handler,
        upgrade_user_handler, admin_delete_package_handler, toggle_user_verify_handler,
        toggle_safety_handler, toggle_suspension_handler, admin_badges_handler, admin_role_handler,
        api_list_orgs_handler, toggle_org_verify_handler, admin_delete_org_handler, api_audit_logs_handler,
    },
    channels::v1_packages_dispatcher,
    orgs::{
        create_org_handler, list_user_orgs_handler, get_org_details_handler,
        update_org_handler, list_org_members_handler, add_org_member_handler,
        update_org_member_role_handler, remove_org_member_handler,
        list_org_tokens_handler, create_org_token_handler, revoke_org_token_handler,
        list_org_webhooks_handler, create_org_webhook_handler, delete_org_webhook_handler,
    },
};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Primitive log that works before tracing is initialized
    println!("--- PKGD REGISTRY SERVER STARTING ---");

    tracing_subscriber::registry()
        .with(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "pkgd_registry_server=debug,tower_http=debug".into()),
        )
        .with(tracing_subscriber::fmt::layer())
        .init();

    let args: Vec<String> = std::env::args().collect();

    let database_url = std::env::var("DATABASE_URL")
        .unwrap_or_else(|_| "postgres://postgres:postgres@localhost:5432/pkgd_registry".to_string());

    tracing::info!("Starting initialization sequence...");
    tracing::info!("Connecting to database: {}", database_url);

    let mut db_pool = None;
    for i in 1..=30 {
        match PgPoolOptions::new()
            .max_connections(10)
            .acquire_timeout(std::time::Duration::from_secs(5))
            .connect(&database_url)
            .await
        {
            Ok(pool) => {
                db_pool = Some(pool);
                tracing::info!("Successfully connected to database on attempt {}", i);
                break;
            }
            Err(e) => {
                if i == 30 {
                    tracing::error!("CRITICAL: Failed to connect to database after 30 attempts: {}", e);
                    return Err(e.into());
                }
                tracing::warn!("Database connection attempt {} failed: {}. Retrying in 2s...", i, e);
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            }
        }
    }
    let db_pool = db_pool.unwrap();
    
    tracing::info!("Ensuring database tables exist...");
    let tables = [
        "CREATE TABLE IF NOT EXISTS users (
            id BIGSERIAL PRIMARY KEY,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'user',
            badges TEXT NOT NULL DEFAULT '[]',
            tier TEXT NOT NULL DEFAULT 'member',
            bio TEXT DEFAULT '',
            avatar_url TEXT,
            github_url TEXT,
            twitter_url TEXT,
            website_url TEXT,
            is_verified BOOLEAN DEFAULT FALSE,
            is_suspended BOOLEAN DEFAULT FALSE
        )",
        "CREATE TABLE IF NOT EXISTS api_tokens (
            token TEXT PRIMARY KEY,
            user_id BIGINT NOT NULL REFERENCES users(id),
            name TEXT DEFAULT 'Default Token',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )",
        "CREATE TABLE IF NOT EXISTS personal_access_tokens (
            id TEXT PRIMARY KEY,
            user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            name TEXT NOT NULL,
            token_prefix TEXT NOT NULL,
            token_hash TEXT NOT NULL,
            scopes TEXT NOT NULL,
            expires_at TIMESTAMP,
            last_used_at TIMESTAMP,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )",
        "CREATE TABLE IF NOT EXISTS organizations (
            id BIGSERIAL PRIMARY KEY,
            name TEXT UNIQUE NOT NULL,
            display_name TEXT NOT NULL,
            bio TEXT DEFAULT '',
            avatar_url TEXT,
            website_url TEXT,
            is_verified BOOLEAN DEFAULT FALSE,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )",
        "CREATE TABLE IF NOT EXISTS organization_members (
            org_id BIGINT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
            user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            role TEXT NOT NULL DEFAULT 'member',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (org_id, user_id)
        )",
        "CREATE TABLE IF NOT EXISTS organization_tokens (
            id TEXT PRIMARY KEY,
            org_id BIGINT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
            name TEXT NOT NULL,
            token_prefix TEXT NOT NULL,
            token_hash TEXT NOT NULL,
            scopes TEXT NOT NULL,
            expires_at TIMESTAMP,
            last_used_at TIMESTAMP,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )",
        "CREATE TABLE IF NOT EXISTS package_owners (
            package_name TEXT NOT NULL,
            namespace TEXT NOT NULL DEFAULT '@global',
            user_id BIGINT REFERENCES users(id),
            org_id BIGINT REFERENCES organizations(id),
            PRIMARY KEY (package_name, namespace)
        )",
        "CREATE TABLE IF NOT EXISTS packages (
            name TEXT PRIMARY KEY,
            namespace TEXT DEFAULT '@global',
            package_name TEXT,
            downloads BIGINT DEFAULT 0,
            is_verified BOOLEAN DEFAULT FALSE,
            safety_status TEXT DEFAULT 'safe',
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )",
        "CREATE TABLE IF NOT EXISTS package_channels (
            id BIGSERIAL PRIMARY KEY,
            package_id TEXT NOT NULL REFERENCES packages(name) ON DELETE CASCADE,
            name TEXT NOT NULL,
            visibility TEXT NOT NULL DEFAULT 'public',
            enrollment_mode TEXT NOT NULL DEFAULT 'open',
            rollout_percent INTEGER NOT NULL DEFAULT 100,
            target_version TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(package_id, name)
        )",
        "CREATE TABLE IF NOT EXISTS channel_memberships (
            channel_id BIGINT NOT NULL REFERENCES package_channels(id) ON DELETE CASCADE,
            user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            status TEXT NOT NULL DEFAULT 'pending',
            request_note TEXT,
            reviewed_by BIGINT REFERENCES users(id),
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (channel_id, user_id)
        )",
        "CREATE TABLE IF NOT EXISTS user_public_keys (
            id BIGSERIAL PRIMARY KEY,
            user_id BIGINT NOT NULL REFERENCES users(id),
            key_name TEXT NOT NULL,
            public_key TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )",
        "CREATE TABLE IF NOT EXISTS package_yanks (
            package_name TEXT NOT NULL,
            version TEXT NOT NULL,
            yanked_by BIGINT REFERENCES users(id),
            reason TEXT DEFAULT '',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (package_name, version)
        )",
        "CREATE TABLE IF NOT EXISTS audit_logs (
            id BIGSERIAL PRIMARY KEY,
            actor_id BIGINT,
            actor_name TEXT NOT NULL,
            action TEXT NOT NULL,
            target_type TEXT NOT NULL,
            target_id TEXT NOT NULL,
            details TEXT DEFAULT '',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )",
        "CREATE TABLE IF NOT EXISTS webhooks (
            id BIGSERIAL PRIMARY KEY,
            package_id TEXT,
            org_id BIGINT REFERENCES organizations(id) ON DELETE CASCADE,
            url TEXT NOT NULL,
            events TEXT NOT NULL DEFAULT '[\"publish\",\"yank\",\"transfer\"]',
            secret TEXT,
            created_by BIGINT REFERENCES users(id),
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )"
    ];

    for table_query in tables {
        sqlx::query(table_query)
            .execute(&db_pool)
            .await
            .map_err(|e| {
                tracing::error!("Failed to create table: {}", e);
                e
            })?;
    }

    // Migration for new user and token columns - simplified and robust
    tracing::info!("Checking for schema migrations...");
    let migrations = [
        "ALTER TABLE users ADD COLUMN IF NOT EXISTS role TEXT NOT NULL DEFAULT 'user'",
        "ALTER TABLE users ADD COLUMN IF NOT EXISTS badges TEXT NOT NULL DEFAULT '[]'",
        "ALTER TABLE users ADD COLUMN IF NOT EXISTS avatar_url TEXT",
        "ALTER TABLE users ADD COLUMN IF NOT EXISTS github_url TEXT",
        "ALTER TABLE users ADD COLUMN IF NOT EXISTS twitter_url TEXT",
        "ALTER TABLE users ADD COLUMN IF NOT EXISTS website_url TEXT",
        "ALTER TABLE users ADD COLUMN IF NOT EXISTS is_verified BOOLEAN DEFAULT FALSE",
        "ALTER TABLE users ADD COLUMN IF NOT EXISTS is_suspended BOOLEAN DEFAULT FALSE",
        "ALTER TABLE api_tokens ADD COLUMN IF NOT EXISTS name TEXT DEFAULT 'Default Token'",
        "ALTER TABLE api_tokens ADD COLUMN IF NOT EXISTS created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP",
        "ALTER TABLE packages ADD COLUMN IF NOT EXISTS updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP",
        "ALTER TABLE packages ADD COLUMN IF NOT EXISTS safety_status TEXT DEFAULT 'safe'",
        "ALTER TABLE packages ADD COLUMN IF NOT EXISTS namespace TEXT DEFAULT '@global'",
        "ALTER TABLE packages ADD COLUMN IF NOT EXISTS package_name TEXT",
        "ALTER TABLE packages ADD COLUMN IF NOT EXISTS is_deprecated BOOLEAN DEFAULT FALSE",
        "ALTER TABLE packages ADD COLUMN IF NOT EXISTS deprecation_message TEXT DEFAULT ''",
        "ALTER TABLE package_owners ADD COLUMN IF NOT EXISTS namespace TEXT DEFAULT '@global'",
        "ALTER TABLE package_owners ADD COLUMN IF NOT EXISTS org_id BIGINT REFERENCES organizations(id)",
        "ALTER TABLE package_owners ALTER COLUMN user_id DROP NOT NULL",
        // Fix for primary key in package_owners to support namespacing
        "DO $$ 
         BEGIN 
            IF EXISTS (SELECT 1 FROM information_schema.table_constraints WHERE constraint_name = 'package_owners_pkey' AND table_name = 'package_owners') THEN
                -- Check if the PK is already composite (includes namespace)
                IF (SELECT count(*) FROM information_schema.key_column_usage WHERE table_name = 'package_owners' AND constraint_name = 'package_owners_pkey') = 1 THEN
                    ALTER TABLE package_owners DROP CONSTRAINT package_owners_pkey;
                    ALTER TABLE package_owners ADD PRIMARY KEY (package_name, namespace);
                END IF;
            END IF;
         END $$;",
        "CREATE INDEX IF NOT EXISTS idx_pat_token_hash ON personal_access_tokens(token_hash);",
        "CREATE INDEX IF NOT EXISTS idx_channels_pkg ON package_channels(package_id);",
        "CREATE INDEX IF NOT EXISTS idx_org_members_user ON organization_members(user_id);",
        "CREATE INDEX IF NOT EXISTS idx_org_tokens_hash ON organization_tokens(token_hash);",
        "CREATE INDEX IF NOT EXISTS idx_org_name ON organizations(name);",
        "CREATE INDEX IF NOT EXISTS idx_audit_logs_created ON audit_logs(created_at DESC);",
        "CREATE INDEX IF NOT EXISTS idx_package_yanks_pkg ON package_yanks(package_name);",
        "CREATE INDEX IF NOT EXISTS idx_webhooks_pkg ON webhooks(package_id);",
        "CREATE INDEX IF NOT EXISTS idx_webhooks_org ON webhooks(org_id);",
    ];

    for q in migrations {
        if let Err(e) = sqlx::query(q).execute(&db_pool).await {
            tracing::warn!("Migration query '{}' failed (possibly already applied): {}", q, e);
        }
    }

    // Migrate existing user roles & badges
    let user_rows = sqlx::query_as::<_, (i64, String, bool, String, String)>(
        "SELECT id, tier, is_verified, role, badges FROM users"
    )
    .fetch_all(&db_pool)
    .await;

    if let Ok(rows) = user_rows {
        for (id, tier, is_verified, role, badges_str) in rows {
            let mut badges: Vec<String> = serde_json::from_str(&badges_str).unwrap_or_default();
            let mut new_role = role.clone();

            if tier == "staff" && (role == "user" || role.is_empty()) {
                new_role = "admin".to_string();
            }

            // Preserve existing verified, partner, supporter assignments
            if (is_verified || tier == "verified") && !badges.contains(&"verified".to_string()) {
                badges.push("verified".to_string());
            }
            if tier == "partner" && !badges.contains(&"partner".to_string()) {
                badges.push("partner".to_string());
            }
            if tier == "supporter" && !badges.contains(&"supporter".to_string()) {
                badges.push("supporter".to_string());
            }

            let new_badges_json = serde_json::to_string(&badges).unwrap_or_else(|_| "[]".to_string());
            if new_role != role || new_badges_json != badges_str {
                let _ = sqlx::query("UPDATE users SET role = $1, badges = $2 WHERE id = $3")
                    .bind(&new_role)
                    .bind(&new_badges_json)
                    .bind(id)
                    .execute(&db_pool)
                    .await;
            }
        }
    }

    // Ensure every existing package automatically has a 'stable' channel
    let existing_packages = sqlx::query_scalar::<_, String>("SELECT name FROM packages")
        .fetch_all(&db_pool)
        .await
        .unwrap_or_default();

    for pkg_name in existing_packages {
        let latest_v = crate::utils::get_latest_version(&pkg_name);
        let _ = sqlx::query(
            "INSERT INTO package_channels (package_id, name, visibility, enrollment_mode, rollout_percent, target_version)
             VALUES ($1, 'stable', 'public', 'open', 100, $2)
             ON CONFLICT (package_id, name) DO NOTHING"
        )
        .bind(&pkg_name)
        .bind(latest_v)
        .execute(&db_pool)
        .await;
    }


    tracing::info!("Migrating local storage...");
    migrate_storage();

    if args.len() >= 4 && args[1] == "admin-upgrade" {
        let username = &args[2];
        let tier = &args[3];
        
        let valid_tiers = ["member", "supporter", "partner", "verified", "staff"];
        if !valid_tiers.contains(&tier.as_str()) {
            eprintln!("Invalid tier: {}. Valid tiers: {:?}", tier, valid_tiers);
            return Ok(());
        }

        let result = sqlx::query("UPDATE users SET tier = $1 WHERE username = $2")
            .bind(tier)
            .bind(username)
            .execute(&db_pool)
            .await?;

        if result.rows_affected() == 0 {
            eprintln!("User \"{}\" not found.", username);
        } else {
            println!("User \"{}\" upgraded to tier \"{}\".", username, tier);
        }
        return Ok(());
    }

    tracing::info!("Compiling templates and indexing packages...");
    let mut tera = match Tera::new("templates/**/*") {
        Ok(t) => t,
        Err(e) => {
            tracing::error!("CRITICAL: Failed to compile templates: {}", e);
            // Print details to stderr as well for container logs
            eprintln!("Tera compilation error: {}", e);
            std::process::exit(1);
        }
    };
    tera.autoescape_on(vec!["html", "xml"]);
    let mut initial_file_map = std::collections::HashMap::new();
    let initial_index = build_initial_index(&mut initial_file_map);

    let shared_state = Arc::new(AppState { 
        tera,
        package_index: RwLock::new(initial_index),
        file_map: RwLock::new(initial_file_map),
        db: db_pool,
    });

    let auth_governor_conf = Arc::new(
        GovernorConfigBuilder::default()
            .key_extractor(SmartIpKeyExtractor)
            .per_second(2)
            .burst_size(5)
            .finish()
            .unwrap(),
    );

    let app = Router::new()
        .route("/", get(home_handler))

        .route("/register", get(register_page_handler))
        .route("/login", get(login_page_handler))

        .route("/users/{username}", get(user_profile_web_handler))
        .route("/orgs/{name}", get(org_profile_web_handler))
        .route("/dashboard", get(dashboard_page_handler))
        .route("/settings", get(profile_edit_page_handler))

        .route("/api/register", post(register_handler).layer(GovernorLayer { config: auth_governor_conf.clone() }))
        .route("/api/login", post(login_handler).layer(GovernorLayer { config: auth_governor_conf }))
        .route("/api/logout", post(logout_handler))
        .route("/api/profile", get(get_profile_handler))
        .route("/api/profile/bio", post(update_bio_handler))
        .route("/api/profile/token", post(regenerate_token_handler))
        .route("/api/profile/update", post(update_profile_handler))
        .route("/api/profile/password", post(update_password_handler))
        .route("/api/profile/tokens", get(list_tokens_handler).post(create_token_handler))
        .route("/api/profile/tokens/{token}", axum::routing::delete(revoke_token_handler))
        .route("/api/v1/tokens", get(list_v1_tokens_handler).post(create_v1_token_handler))
        .route("/api/v1/tokens/{id}", axum::routing::delete(revoke_v1_token_handler))
        .route("/api/v1/whoami", get(whoami_handler))
        .route("/api/v1/orgs", get(list_user_orgs_handler).post(create_org_handler))
        .route("/api/v1/orgs/{name}", get(get_org_details_handler).patch(update_org_handler))
        .route("/api/v1/orgs/{name}/members", get(list_org_members_handler).post(add_org_member_handler))
        .route("/api/v1/orgs/{name}/members/{username}", axum::routing::patch(update_org_member_role_handler).delete(remove_org_member_handler))
        .route("/api/v1/orgs/{name}/tokens", get(list_org_tokens_handler).post(create_org_token_handler))
        .route("/api/v1/orgs/{name}/tokens/{id}", axum::routing::delete(revoke_org_token_handler))
        .route("/api/v1/orgs/{name}/webhooks", get(list_org_webhooks_handler).post(create_org_webhook_handler))
        .route("/api/v1/orgs/{name}/webhooks/{id}", axum::routing::delete(delete_org_webhook_handler))
        .route("/api/v1/admin/users/{username}/badges", post(admin_badges_handler))
        .route("/api/v1/admin/users/{username}/role", post(admin_role_handler))
        .route("/api/v1/packages/{*path}", axum::routing::any(v1_packages_dispatcher))
        .route("/api/profile/keys", get(list_public_keys_handler).post(add_public_key_handler))
        .route("/api/profile/keys/{key}", axum::routing::delete(delete_public_key_handler))
        .route("/api/authors/{author_name}/keys", get(get_author_keys_handler))
        .route("/api/admin/dashboard", get(api_dashboard_handler))
        .route("/api/admin/users", get(api_list_users_handler))
        .route("/api/admin/verify", post(toggle_verify_handler))
        .route("/api/admin/verify-user", post(toggle_user_verify_handler))
        .route("/api/admin/safety", post(toggle_safety_handler))
        .route("/api/admin/suspend", post(toggle_suspension_handler))
        .route("/api/admin/upgrade-user", post(upgrade_user_handler))
        .route("/api/admin/packages/{*name}", axum::routing::delete(admin_delete_package_handler))
        .route("/api/admin/orgs", get(api_list_orgs_handler))
        .route("/api/admin/verify-org", post(toggle_org_verify_handler))
        .route("/api/admin/orgs/{name}", axum::routing::delete(admin_delete_org_handler))
        .route("/api/admin/audit-logs", get(api_audit_logs_handler))

        .route("/packages/{*path}", get(package_web_handler))
        .route("/install.sh", get(install_sh_handler))
        .route("/robots.txt", get(robots_txt_handler))
        .route("/sitemap.xml", get(sitemap_xml_handler))
        .route("/tos", get(tos_handler))
        .route("/privacy", get(privacy_handler))
        .nest_service("/docs", ServeDir::new("docs/build"))
        
        .route("/api/search", get(search_api_handler))
        .route("/api/packages/{*path}", 
            get(package_api_handler)
            .delete(package_api_handler)
        )

        .route("/api/publish", post(publish_handler).layer(DefaultBodyLimit::max(50 * 1024 * 1024)))
        .route("/download/{*file}", get(download_handler))
        .layer(TraceLayer::new_for_http())
        .layer(DefaultBodyLimit::max(50 * 1024 * 1024))
        .with_state(shared_state);

    let listener = tokio::net::TcpListener::bind("0.0.0.0:9999").await?;
    info!("Registry Server running on http://0.0.0.0:9999");
    axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).await?;

    Ok(())
}
