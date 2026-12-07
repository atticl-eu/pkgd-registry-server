use sqlx::postgres::PgPoolOptions;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use tera::Tera;
use tokio::sync::RwLock;
use tracing::info;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

use pkgd_registry_server::{build_router, run_migrations};
use pkgd_registry_server::state::AppState;
use pkgd_registry_server::utils::{build_initial_index, get_latest_version, migrate_storage};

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
    
    tracing::info!("Running database migrations...");
    run_migrations(&db_pool).await.map_err(|e| {
        tracing::error!("CRITICAL: Database migration failed: {}", e);
        e
    })?;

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
        let latest_v = get_latest_version(&pkg_name);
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

        let result = sqlx::query(
            "UPDATE users
             SET tier = $1,
                 role = CASE WHEN $1 = 'staff' THEN 'admin' WHEN role = 'admin' THEN 'user' ELSE role END
             WHERE username = $2"
        )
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
    let mut initial_file_map = HashMap::new();
    let initial_index = build_initial_index(&mut initial_file_map);

    let shared_state = Arc::new(AppState {
        tera,
        package_index: RwLock::new(initial_index),
        file_map: RwLock::new(initial_file_map),
        package_locks: RwLock::new(HashMap::new()),
        db: db_pool,
    });

    let app = build_router(shared_state);

    let listener = tokio::net::TcpListener::bind("0.0.0.0:9999").await?;
    info!("Registry Server running on http://0.0.0.0:9999");
    axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).await?;

    Ok(())
}
