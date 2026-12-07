pub mod error;
pub mod models;
pub mod state;
pub mod utils;
pub mod handlers;
pub mod scanner;

use axum::{
    extract::DefaultBodyLimit,
    routing::{get, post},
    Router,
};
use std::sync::Arc;
use tower_governor::{
    governor::GovernorConfigBuilder, key_extractor::SmartIpKeyExtractor, GovernorLayer,
};
use tower_http::services::ServeDir;
use tower_http::trace::TraceLayer;

use crate::handlers::{
    admin::{
        admin_badges_handler, admin_delete_org_handler, admin_delete_package_handler,
        admin_delete_user_handler, admin_reset_password_handler,
        admin_revoke_user_sessions_handler, admin_role_handler, admin_toggle_deprecate_handler,
        api_audit_logs_handler, api_dashboard_handler, api_list_orgs_handler,
        api_list_users_handler, toggle_org_verify_handler, toggle_safety_handler,
        toggle_suspension_handler, toggle_user_verify_handler, toggle_verify_handler,
        upgrade_user_handler,
    },
    auth::{
        add_public_key_handler, create_token_handler, create_v1_token_handler,
        delete_public_key_handler, get_profile_handler, list_public_keys_handler,
        list_tokens_handler, list_v1_tokens_handler, login_handler, logout_handler,
        regenerate_token_handler, register_handler, revoke_token_handler, revoke_v1_token_handler,
        update_bio_handler, update_password_handler, update_profile_handler, whoami_handler,
    },
    channels::v1_packages_dispatcher,
    orgs::{
        add_org_member_handler, create_org_handler, create_org_token_handler,
        create_org_webhook_handler, delete_org_webhook_handler, get_org_details_handler,
        list_org_members_handler, list_org_tokens_handler, list_org_webhooks_handler,
        list_user_orgs_handler, remove_org_member_handler, revoke_org_token_handler,
        update_org_handler, update_org_member_role_handler,
    },
    package::{
        download_handler, get_author_keys_handler, package_api_handler, publish_handler,
        search_api_handler,
    },
    web::{
        dashboard_page_handler, home_handler, install_sh_handler, login_page_handler,
        org_profile_web_handler, package_web_handler, privacy_handler, profile_edit_page_handler,
        register_page_handler, robots_txt_handler, sitemap_xml_handler, tos_handler,
        user_profile_web_handler,
    },
};
use crate::state::AppState;

/// Runs all versioned PostgreSQL migrations embedded from `./migrations`.
/// Fails fast if any migration fails so the server never boots with a broken schema.
pub async fn run_migrations(pool: &sqlx::PgPool) -> Result<(), sqlx::migrate::MigrateError> {
    sqlx::migrate!("./migrations").run(pool).await
}

/// Constructs the full Axum application router with rate limiting, body limits, and tracing.
pub fn build_router(shared_state: Arc<AppState>) -> Router {
    let auth_governor_conf = Arc::new(
        GovernorConfigBuilder::default()
            .key_extractor(SmartIpKeyExtractor)
            .per_second(2)
            .burst_size(5)
            .finish()
            .unwrap(),
    );

    let write_governor_conf = Arc::new(
        GovernorConfigBuilder::default()
            .key_extractor(SmartIpKeyExtractor)
            .per_second(2)
            .burst_size(10)
            .finish()
            .unwrap(),
    );

    Router::new()
        .route("/", get(home_handler))
        .route("/register", get(register_page_handler))
        .route("/login", get(login_page_handler))
        .route("/users/{username}", get(user_profile_web_handler))
        .route("/orgs/{name}", get(org_profile_web_handler))
        .route("/dashboard", get(dashboard_page_handler))
        .route("/settings", get(profile_edit_page_handler))
        .route(
            "/api/register",
            post(register_handler).layer(GovernorLayer {
                config: auth_governor_conf.clone(),
            }),
        )
        .route(
            "/api/login",
            post(login_handler).layer(GovernorLayer {
                config: auth_governor_conf.clone(),
            }),
        )
        .route("/api/logout", post(logout_handler))
        .route("/api/profile", get(get_profile_handler))
        .route("/api/profile/bio", post(update_bio_handler))
        .route("/api/profile/token", post(regenerate_token_handler))
        .route("/api/profile/update", post(update_profile_handler))
        .route(
            "/api/profile/password",
            post(update_password_handler).layer(GovernorLayer {
                config: auth_governor_conf,
            }),
        )
        .route(
            "/api/profile/tokens",
            get(list_tokens_handler).post(create_token_handler),
        )
        .route(
            "/api/profile/tokens/{token}",
            axum::routing::delete(revoke_token_handler),
        )
        .route(
            "/api/v1/tokens",
            get(list_v1_tokens_handler)
                .post(create_v1_token_handler)
                .layer(GovernorLayer {
                    config: write_governor_conf.clone(),
                }),
        )
        .route(
            "/api/v1/tokens/{id}",
            axum::routing::delete(revoke_v1_token_handler),
        )
        .route("/api/v1/whoami", get(whoami_handler))
        .route(
            "/api/v1/orgs",
            get(list_user_orgs_handler).post(create_org_handler),
        )
        .route(
            "/api/v1/orgs/{name}",
            get(get_org_details_handler).patch(update_org_handler),
        )
        .route(
            "/api/v1/orgs/{name}/members",
            get(list_org_members_handler).post(add_org_member_handler),
        )
        .route(
            "/api/v1/orgs/{name}/members/{username}",
            axum::routing::patch(update_org_member_role_handler).delete(remove_org_member_handler),
        )
        .route(
            "/api/v1/orgs/{name}/tokens",
            get(list_org_tokens_handler).post(create_org_token_handler),
        )
        .route(
            "/api/v1/orgs/{name}/tokens/{id}",
            axum::routing::delete(revoke_org_token_handler),
        )
        .route(
            "/api/v1/orgs/{name}/webhooks",
            get(list_org_webhooks_handler).post(create_org_webhook_handler),
        )
        .route(
            "/api/v1/orgs/{name}/webhooks/{id}",
            axum::routing::delete(delete_org_webhook_handler),
        )
        .route(
            "/api/v1/admin/users/{username}/badges",
            post(admin_badges_handler),
        )
        .route(
            "/api/v1/admin/users/{username}/role",
            post(admin_role_handler),
        )
        .route(
            "/api/v1/packages/{*path}",
            axum::routing::any(v1_packages_dispatcher),
        )
        .route(
            "/api/profile/keys",
            get(list_public_keys_handler).post(add_public_key_handler),
        )
        .route(
            "/api/profile/keys/{key}",
            axum::routing::delete(delete_public_key_handler),
        )
        .route(
            "/api/authors/{author_name}/keys",
            get(get_author_keys_handler),
        )
        .route("/api/admin/dashboard", get(api_dashboard_handler))
        .route("/api/admin/users", get(api_list_users_handler))
        .route(
            "/api/admin/users/{username}",
            axum::routing::delete(admin_delete_user_handler),
        )
        .route(
            "/api/admin/users/{username}/revoke-sessions",
            post(admin_revoke_user_sessions_handler),
        )
        .route(
            "/api/admin/users/{username}/reset-password",
            post(admin_reset_password_handler),
        )
        .route("/api/admin/deprecate", post(admin_toggle_deprecate_handler))
        .route("/api/admin/verify", post(toggle_verify_handler))
        .route("/api/admin/verify-user", post(toggle_user_verify_handler))
        .route("/api/admin/safety", post(toggle_safety_handler))
        .route("/api/admin/suspend", post(toggle_suspension_handler))
        .route("/api/admin/upgrade-user", post(upgrade_user_handler))
        .route(
            "/api/admin/packages/{*name}",
            axum::routing::delete(admin_delete_package_handler),
        )
        .route("/api/admin/orgs", get(api_list_orgs_handler))
        .route("/api/admin/verify-org", post(toggle_org_verify_handler))
        .route(
            "/api/admin/orgs/{name}",
            axum::routing::delete(admin_delete_org_handler),
        )
        .route("/api/admin/audit-logs", get(api_audit_logs_handler))
        .route("/packages/{*path}", get(package_web_handler))
        .route("/install.sh", get(install_sh_handler))
        .route("/robots.txt", get(robots_txt_handler))
        .route("/sitemap.xml", get(sitemap_xml_handler))
        .route("/tos", get(tos_handler))
        .route("/privacy", get(privacy_handler))
        .nest_service("/docs", ServeDir::new("docs/build"))
        .route("/api/search", get(search_api_handler))
        .route(
            "/api/packages/{*path}",
            get(package_api_handler).delete(package_api_handler),
        )
        .route(
            "/api/publish",
            post(publish_handler).layer(GovernorLayer {
                config: write_governor_conf,
            }),
        )
        .route("/download/{*file}", get(download_handler))
        .layer(TraceLayer::new_for_http())
        .layer(DefaultBodyLimit::max(50 * 1024 * 1024))
        .with_state(shared_state)
}
