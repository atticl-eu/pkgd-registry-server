use axum::{
    extract::{State, Query, Path},
    http::StatusCode,
    Json,
    response::{IntoResponse, Response},
};
use std::sync::Arc;
use crate::state::{AppState, AuthenticatedUser};
use crate::models::{
    PackageDisplay, UserDisplay, UpgradeRequest, VerifyRequest, 
    AdminPaginationParams, PaginatedResponse, UserVerifyRequest,
    UpdateSafetyRequest, UpdateSuspensionRequest, AdminBadgesRequest,
    AdminRoleRequest, AdminOrgDisplay, VerifyOrgRequest, AuditLogEntry,
};
use crate::utils::{split_package_name, is_valid_package_name, record_audit_log};

pub async fn toggle_safety_handler(
    State(state): State<Arc<AppState>>,
    user: AuthenticatedUser,
    Json(payload): Json<UpdateSafetyRequest>,
) -> Result<StatusCode, StatusCode> {
    if user.tier != "staff" {
        return Err(StatusCode::FORBIDDEN);
    }

    sqlx::query("UPDATE packages SET safety_status = $1 WHERE name = $2")
        .bind(&payload.safety_status)
        .bind(&payload.name)
        .execute(&state.db)
        .await
        .map_err(|e| {
            tracing::error!("Failed to update safety status: {}", e);
            StatusCode::INTERNAL_SERVER_ERROR
        })?;

    record_audit_log(
        state.db.clone(),
        Some(user.id),
        &user.username,
        "package.safety",
        "package",
        &payload.name,
        format!("status={}", payload.safety_status),
    );

    Ok(StatusCode::OK)
}

pub async fn toggle_suspension_handler(
    State(state): State<Arc<AppState>>,
    user: AuthenticatedUser,
    Json(payload): Json<UpdateSuspensionRequest>,
) -> Result<StatusCode, StatusCode> {
    if user.tier != "staff" {
        return Err(StatusCode::FORBIDDEN);
    }

    sqlx::query("UPDATE users SET is_suspended = $1 WHERE username = $2")
        .bind(payload.is_suspended)
        .bind(&payload.username)
        .execute(&state.db)
        .await
        .map_err(|e| {
            tracing::error!("Failed to update suspension status: {}", e);
            StatusCode::INTERNAL_SERVER_ERROR
        })?;

    record_audit_log(
        state.db.clone(),
        Some(user.id),
        &user.username,
        if payload.is_suspended { "user.suspend" } else { "user.unsuspend" },
        "user",
        &payload.username,
        "",
    );

    Ok(StatusCode::OK)
}

pub async fn api_dashboard_handler(
    State(state): State<Arc<AppState>>,
    user: AuthenticatedUser,
    Query(params): Query<AdminPaginationParams>,
) -> Result<Json<PaginatedResponse<PackageDisplay>>, StatusCode> {
    if user.tier != "staff" {
        return Err(StatusCode::FORBIDDEN);
    }

    let limit = params.limit.unwrap_or(10) as i64;
    let page = params.page.unwrap_or(1);
    let offset = ((page - 1) as i64) * limit;
    let search = params.q.unwrap_or_default();
    let search_pattern = format!("%{}%", search);

    let db_packages: Vec<(String, String, String, i64, bool, String)> = sqlx::query_as(
        "SELECT name, namespace, package_name, downloads, is_verified, safety_status FROM packages WHERE name ILIKE $1 ORDER BY name ASC LIMIT $2 OFFSET $3"
    )
    .bind(&search_pattern)
    .bind(limit)
    .bind(offset)
    .fetch_all(&state.db)
    .await
    .map_err(|e| {
        tracing::error!("Database error in api_dashboard_handler (fetch packages): {}", e);
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM packages WHERE name ILIKE $1")
        .bind(&search_pattern)
        .fetch_one(&state.db)
        .await
        .map_err(|e| {
            tracing::error!("Database error in api_dashboard_handler (count packages): {}", e);
            StatusCode::INTERNAL_SERVER_ERROR
        })?;

    let mut packages = Vec::new();
    for (name, namespace, package_name, downloads, is_verified, safety_status) in db_packages {
        packages.push(PackageDisplay {
            name,
            namespace,
            package_name,
            version: "".to_string(),
            description: "".to_string(),
            author: "".to_string(),
            author_badges: Vec::new(),
            downloads,
            is_verified,
            is_author_verified: false,
            safety_status,
        });
    }

    Ok(Json(PaginatedResponse {
        items: packages,
        total,
        page,
        total_pages: ((total as f64) / (limit as f64)).ceil() as u32,
    }))
}

pub async fn api_list_users_handler(
    State(state): State<Arc<AppState>>,
    user: AuthenticatedUser,
    Query(params): Query<AdminPaginationParams>,
) -> Result<Json<PaginatedResponse<UserDisplay>>, StatusCode> {
    if user.tier != "staff" {
        return Err(StatusCode::FORBIDDEN);
    }

    let limit = params.limit.unwrap_or(10) as i64;
    let page = params.page.unwrap_or(1);
    let offset = ((page - 1) as i64) * limit;
    let search = params.q.unwrap_or_default();
    let search_pattern = format!("%{}%", search);

    let users: Vec<UserDisplay> = sqlx::query_as::<_, UserDisplay>(
        "SELECT username, role, badges, tier, is_verified, is_suspended FROM users WHERE username ILIKE $1 ORDER BY username ASC LIMIT $2 OFFSET $3"
    )
    .bind(&search_pattern)
    .bind(limit)
    .bind(offset)
    .fetch_all(&state.db)
    .await
    .map_err(|e| {
        tracing::error!("Database error in api_list_users_handler (fetch users): {}", e);
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE username ILIKE $1")
        .bind(&search_pattern)
        .fetch_one(&state.db)
        .await
        .map_err(|e| {
            tracing::error!("Database error in api_list_users_handler (count users): {}", e);
            StatusCode::INTERNAL_SERVER_ERROR
        })?;

    Ok(Json(PaginatedResponse {
        items: users,
        total,
        page,
        total_pages: ((total as f64) / (limit as f64)).ceil() as u32,
    }))
}

pub async fn admin_delete_package_handler(
    State(state): State<Arc<AppState>>,
    user: AuthenticatedUser,
    Path(name): Path<String>,
) -> Result<impl IntoResponse, StatusCode> {
    if user.tier != "staff" {
        return Err(StatusCode::FORBIDDEN);
    }

    if !is_valid_package_name(&name) {
        return Err(StatusCode::BAD_REQUEST);
    }

    tracing::info!("Staff member {} is deleting package '{}'", user.username, name);

    let (namespace, pkg_name) = split_package_name(&name);
    tracing::debug!("Admin delete split: namespace='{}', pkg_name='{}'", namespace, pkg_name);

    sqlx::query("DELETE FROM package_owners WHERE (package_name = $1 AND namespace = $2) OR package_name = $3")
        .bind(&pkg_name)
        .bind(&namespace)
        .bind(&name)
        .execute(&state.db)
        .await
        .map_err(|e| {
            tracing::error!("Database error in admin_delete_package_handler (delete owners): {}", e);
            StatusCode::INTERNAL_SERVER_ERROR
        })?;

    sqlx::query("DELETE FROM packages WHERE name = $1")
        .bind(&name)
        .execute(&state.db)
        .await
        .map_err(|e| {
            tracing::error!("Database error in admin_delete_package_handler (delete package): {}", e);
            StatusCode::INTERNAL_SERVER_ERROR
        })?;

    {
        let mut index = state.package_index.write().await;
        index.remove(&name);
    }

    let pkg_dir = format!("./storage/packages/{}/{}", namespace, pkg_name);
    let path = std::path::Path::new(&pkg_dir);
    if path.exists() {
        if let Ok(canonical) = path.canonicalize() {
            let storage_root = std::fs::canonicalize("./storage/packages")
                .unwrap_or_else(|_| std::path::PathBuf::from("./storage/packages"));
            if canonical.starts_with(&storage_root) {
                std::fs::remove_dir_all(canonical).map_err(|e| {
                    tracing::error!("File system error in admin_delete_package_handler (remove dir): {}", e);
                    StatusCode::INTERNAL_SERVER_ERROR
                })?;
            }
        }
    }

    Ok((StatusCode::OK, "Package deleted successfully"))
}

pub async fn upgrade_user_handler(
    State(state): State<Arc<AppState>>,
    user: AuthenticatedUser,
    Json(payload): Json<UpgradeRequest>,
) -> Result<StatusCode, StatusCode> {
    if user.tier != "staff" {
        return Err(StatusCode::FORBIDDEN);
    }

    let valid_tiers = ["member", "supporter", "partner", "verified", "staff"];
    if !valid_tiers.contains(&payload.tier.as_str()) {
        return Err(StatusCode::BAD_REQUEST);
    }

    sqlx::query("UPDATE users SET tier = $1 WHERE username = $2")
        .bind(payload.tier)
        .bind(payload.username)
        .execute(&state.db)
        .await
        .map_err(|e| {
            tracing::error!("Database error in upgrade_user_handler: {}", e);
            StatusCode::INTERNAL_SERVER_ERROR
        })?;

    Ok(StatusCode::OK)
}

pub async fn toggle_verify_handler(
    State(state): State<Arc<AppState>>,
    user: AuthenticatedUser,
    Json(payload): Json<VerifyRequest>,
) -> Result<StatusCode, StatusCode> {
    if user.tier != "staff" {
        return Err(StatusCode::FORBIDDEN);
    }

    sqlx::query("UPDATE packages SET is_verified = $1 WHERE name = $2")
        .bind(payload.verified)
        .bind(&payload.name)
        .execute(&state.db)
        .await
        .map_err(|e| {
            tracing::error!("Database error in toggle_verify_handler: {}", e);
            StatusCode::INTERNAL_SERVER_ERROR
        })?;

    Ok(StatusCode::OK)
}

pub async fn toggle_user_verify_handler(
    State(state): State<Arc<AppState>>,
    user: AuthenticatedUser,
    Json(payload): Json<UserVerifyRequest>,
) -> Result<StatusCode, StatusCode> {
    if user.tier != "staff" {
        return Err(StatusCode::FORBIDDEN);
    }

    sqlx::query("UPDATE users SET is_verified = $1 WHERE username = $2")
        .bind(payload.verified)
        .bind(&payload.username)
        .execute(&state.db)
        .await
        .map_err(|e| {
            tracing::error!("Database error in toggle_user_verify_handler: {}", e);
            StatusCode::INTERNAL_SERVER_ERROR
        })?;

    Ok(StatusCode::OK)
}

pub async fn admin_badges_handler(
    State(state): State<Arc<AppState>>,
    user: AuthenticatedUser,
    Path(username): Path<String>,
    Json(payload): Json<AdminBadgesRequest>,
) -> Result<Response, StatusCode> {
    if !user.is_moderator_or_admin() || !user.has_scope("admin") {
        return Err(StatusCode::FORBIDDEN);
    }

    let user_row: Option<(i64, String)> = sqlx::query_as(
        "SELECT id, badges FROM users WHERE username = $1"
    )
    .bind(&username)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| {
        tracing::error!("Database error in admin_badges_handler: {}", e);
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    let (target_id, badges_str) = user_row.ok_or(StatusCode::NOT_FOUND)?;
    let mut badges = crate::utils::parse_json_strings(&badges_str);

    if let Some(new_badges) = payload.badges {
        for b in &new_badges {
            if !crate::models::VALID_BADGES.contains(&b.as_str()) {
                return Err(StatusCode::BAD_REQUEST);
            }
        }
        badges = new_badges;
    } else if let Some(badge) = payload.badge {
        let badge = badge.to_lowercase();
        if !crate::models::VALID_BADGES.contains(&badge.as_str()) {
            return Err(StatusCode::BAD_REQUEST);
        }
        let action = payload.action.as_deref().unwrap_or("grant");
        if action == "grant" {
            if !badges.contains(&badge) {
                badges.push(badge);
            }
        } else if action == "revoke" {
            badges.retain(|b| b != &badge);
        } else {
            return Err(StatusCode::BAD_REQUEST);
        }
    } else {
        return Err(StatusCode::BAD_REQUEST);
    }

    let updated_badges_json = serde_json::to_string(&badges).unwrap_or_else(|_| "[]".to_string());
    sqlx::query("UPDATE users SET badges = $1 WHERE id = $2")
        .bind(&updated_badges_json)
        .bind(target_id)
        .execute(&state.db)
        .await
        .map_err(|e| {
            tracing::error!("Failed to update user badges: {}", e);
            StatusCode::INTERNAL_SERVER_ERROR
        })?;

    record_audit_log(
        state.db.clone(),
        Some(user.id),
        &user.username,
        "user.badges",
        "user",
        &username,
        &updated_badges_json,
    );

    Ok(Json(serde_json::json!({
        "username": username,
        "badges": badges,
    })).into_response())
}

pub async fn admin_role_handler(
    State(state): State<Arc<AppState>>,
    user: AuthenticatedUser,
    Path(username): Path<String>,
    Json(payload): Json<AdminRoleRequest>,
) -> Result<Response, StatusCode> {
    if !user.is_admin() || !user.has_scope("admin") {
        return Err(StatusCode::FORBIDDEN);
    }

    let role = payload.role.to_lowercase();
    if !crate::models::VALID_ROLES.contains(&role.as_str()) {
        return Err(StatusCode::BAD_REQUEST);
    }

    let result = sqlx::query("UPDATE users SET role = $1 WHERE username = $2")
        .bind(&role)
        .bind(&username)
        .execute(&state.db)
        .await
        .map_err(|e| {
            tracing::error!("Failed to update user role: {}", e);
            StatusCode::INTERNAL_SERVER_ERROR
        })?;

    if result.rows_affected() == 0 {
        return Err(StatusCode::NOT_FOUND);
    }

    record_audit_log(
        state.db.clone(),
        Some(user.id),
        &user.username,
        "user.role",
        "user",
        &username,
        format!("role={}", role),
    );

    Ok(Json(serde_json::json!({
        "username": username,
        "role": role,
    })).into_response())
}

pub async fn api_list_orgs_handler(
    State(state): State<Arc<AppState>>,
    user: AuthenticatedUser,
    Query(params): Query<AdminPaginationParams>,
) -> Result<Json<PaginatedResponse<AdminOrgDisplay>>, StatusCode> {
    if !user.is_moderator_or_admin() || !user.has_scope("admin") {
        return Err(StatusCode::FORBIDDEN);
    }

    let page = params.page.unwrap_or(1).max(1);
    let limit = params.limit.unwrap_or(10).clamp(1, 100);
    let offset = (page - 1) * limit;
    let search_query = params.q.unwrap_or_default();
    let search_pattern = format!("%{}%", search_query);

    let total: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM organizations WHERE name ILIKE $1 OR display_name ILIKE $1"
    )
    .bind(&search_pattern)
    .fetch_one(&state.db)
    .await
    .map_err(|e| {
        tracing::error!("Database error (org count): {}", e);
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    let items: Vec<AdminOrgDisplay> = sqlx::query_as(
        "SELECT o.id, o.name, o.display_name, o.is_verified,
                (SELECT COUNT(*) FROM organization_members om WHERE om.org_id = o.id) AS member_count,
                (SELECT COUNT(*) FROM packages p WHERE p.namespace = '@' || o.name) AS package_count,
                o.created_at
         FROM organizations o
         WHERE o.name ILIKE $1 OR o.display_name ILIKE $1
         ORDER BY o.created_at DESC
         LIMIT $2 OFFSET $3"
    )
    .bind(&search_pattern)
    .bind(limit as i64)
    .bind(offset as i64)
    .fetch_all(&state.db)
    .await
    .map_err(|e| {
        tracing::error!("Database error (org list): {}", e);
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    let total_pages = ((total as f64) / (limit as f64)).ceil() as u32;

    Ok(Json(PaginatedResponse {
        items,
        total,
        page,
        total_pages: total_pages.max(1),
    }))
}

pub async fn toggle_org_verify_handler(
    State(state): State<Arc<AppState>>,
    user: AuthenticatedUser,
    Json(payload): Json<VerifyOrgRequest>,
) -> Result<StatusCode, StatusCode> {
    if !user.is_moderator_or_admin() || !user.has_scope("admin") {
        return Err(StatusCode::FORBIDDEN);
    }

    let res = sqlx::query("UPDATE organizations SET is_verified = $1 WHERE LOWER(name) = LOWER($2)")
        .bind(payload.verified)
        .bind(&payload.name)
        .execute(&state.db)
        .await
        .map_err(|e| {
            tracing::error!("Failed to update org verification: {}", e);
            StatusCode::INTERNAL_SERVER_ERROR
        })?;

    if res.rows_affected() == 0 {
        return Err(StatusCode::NOT_FOUND);
    }

    record_audit_log(
        state.db.clone(),
        Some(user.id),
        &user.username,
        if payload.verified { "org.verify" } else { "org.unverify" },
        "organization",
        &payload.name,
        "",
    );

    Ok(StatusCode::OK)
}

pub async fn admin_delete_org_handler(
    State(state): State<Arc<AppState>>,
    user: AuthenticatedUser,
    Path(name): Path<String>,
) -> Result<StatusCode, StatusCode> {
    if !user.is_admin() || !user.has_scope("admin") {
        return Err(StatusCode::FORBIDDEN);
    }

    let res = sqlx::query("DELETE FROM organizations WHERE LOWER(name) = LOWER($1)")
        .bind(&name)
        .execute(&state.db)
        .await
        .map_err(|e| {
            tracing::error!("Failed to delete org: {}", e);
            StatusCode::INTERNAL_SERVER_ERROR
        })?;

    if res.rows_affected() == 0 {
        return Err(StatusCode::NOT_FOUND);
    }

    record_audit_log(
        state.db.clone(),
        Some(user.id),
        &user.username,
        "org.delete",
        "organization",
        &name,
        "",
    );

    Ok(StatusCode::OK)
}

pub async fn api_audit_logs_handler(
    State(state): State<Arc<AppState>>,
    user: AuthenticatedUser,
    Query(params): Query<AdminPaginationParams>,
) -> Result<Json<PaginatedResponse<AuditLogEntry>>, StatusCode> {
    if !user.is_moderator_or_admin() || !user.has_scope("admin") {
        return Err(StatusCode::FORBIDDEN);
    }

    let page = params.page.unwrap_or(1).max(1);
    let limit = params.limit.unwrap_or(25).clamp(1, 100);
    let offset = (page - 1) * limit;
    let search_query = params.q.unwrap_or_default();
    let search_pattern = format!("%{}%", search_query);

    let total: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit_logs WHERE actor_name ILIKE $1 OR action ILIKE $1 OR target_id ILIKE $1"
    )
    .bind(&search_pattern)
    .fetch_one(&state.db)
    .await
    .map_err(|e| {
        tracing::error!("Database error (audit count): {}", e);
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    let items: Vec<AuditLogEntry> = sqlx::query_as(
        "SELECT id, actor_id, actor_name, action, target_type, target_id, COALESCE(details, '') AS details, created_at
         FROM audit_logs
         WHERE actor_name ILIKE $1 OR action ILIKE $1 OR target_id ILIKE $1
         ORDER BY created_at DESC
         LIMIT $2 OFFSET $3"
    )
    .bind(&search_pattern)
    .bind(limit as i64)
    .bind(offset as i64)
    .fetch_all(&state.db)
    .await
    .map_err(|e| {
        tracing::error!("Database error (audit list): {}", e);
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    let total_pages = ((total as f64) / (limit as f64)).ceil() as u32;

    Ok(Json(PaginatedResponse {
        items,
        total,
        page,
        total_pages: total_pages.max(1),
    }))
}

