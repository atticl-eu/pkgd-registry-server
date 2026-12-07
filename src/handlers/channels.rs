use axum::{
    extract::{Path, State, Json},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use std::sync::Arc;
use crate::state::{AppState, AuthenticatedUser, OptionalAuthenticatedUser};
use crate::models::{
    PackageChannel, CreateChannelRequest, UpdateChannelRequest,
    ChannelRequestPayload, ChannelMemberReviewRequest, PromoteChannelRequest,
    ChannelMembershipItem, VALID_VISIBILITIES, VALID_ENROLLMENT_MODES,
};
use crate::utils::split_package_name;

/// Helper: check if authenticated user owns the package (or is an org maintainer/admin/owner or system admin).
/// Does NOT check PAT scopes so callers can enforce the appropriate scope for their endpoint.
pub async fn is_package_owner(
    state: &AppState,
    user: &AuthenticatedUser,
    package_name_or_id: &str,
) -> Result<bool, StatusCode> {
    if user.is_admin() {
        return Ok(true);
    }

    let (namespace, pkg_name) = split_package_name(package_name_or_id);

    // Check if namespace is an organization
    if namespace.starts_with('@') && namespace != "@global" {
        let org_slug = &namespace[1..];
        let org_id: Option<i64> = sqlx::query_scalar("SELECT id FROM organizations WHERE LOWER(name) = LOWER($1)")
            .bind(org_slug)
            .fetch_optional(&state.db)
            .await
            .unwrap_or(None);

        if let Some(oid) = org_id {
            if user.org_id == Some(oid) {
                return Ok(true);
            }
            let member_role: Option<String> = sqlx::query_scalar(
                "SELECT role FROM organization_members WHERE org_id = $1 AND user_id = $2"
            )
            .bind(oid)
            .bind(user.id)
            .fetch_optional(&state.db)
            .await
            .unwrap_or(None);

            if let Some(role) = member_role
                && (role == "owner" || role == "admin" || role == "maintainer") {
                    return Ok(true);
                }
            return Ok(false);
        }
    }

    let owner: Option<i64> = sqlx::query_scalar(
        "SELECT user_id FROM package_owners WHERE package_name = $1 AND namespace = $2"
    )
    .bind(&pkg_name)
    .bind(&namespace)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| {
        tracing::error!("Database error checking package ownership: {}", e);
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    if let Some(owner_uid) = owner
        && owner_uid == user.id {
            return Ok(true);
        }

    // Also check direct package name match if stored that way
    let owner_direct: Option<i64> = sqlx::query_scalar(
        "SELECT user_id FROM package_owners WHERE package_name = $1"
    )
    .bind(package_name_or_id)
    .fetch_optional(&state.db)
    .await
    .unwrap_or(None);

    if let Some(owner_uid) = owner_direct
        && owner_uid == user.id {
            return Ok(true);
        }

    Ok(false)
}

/// Helper: check if authenticated user owns the package or is admin, and has `channel:manage` scope.
pub async fn check_package_ownership(
    state: &AppState,
    user: &AuthenticatedUser,
    package_name_or_id: &str,
) -> Result<(), StatusCode> {
    if !user.has_scope("channel:manage") {
        return Err(StatusCode::FORBIDDEN);
    }

    if is_package_owner(state, user, package_name_or_id).await? {
        Ok(())
    } else {
        Err(StatusCode::FORBIDDEN)
    }
}

/// GET /api/v1/packages/:pkg/channels
pub async fn list_package_channels_handler(
    State(state): State<Arc<AppState>>,
    OptionalAuthenticatedUser(user): OptionalAuthenticatedUser,
    package: String,
) -> Result<Response, StatusCode> {
    // Check channels for this package
    let channels: Vec<PackageChannel> = sqlx::query_as(
        "SELECT id, package_id, name, visibility, enrollment_mode, rollout_percent, target_version, created_at, updated_at
         FROM package_channels
         WHERE package_id = $1
         ORDER BY id ASC"
    )
    .bind(&package)
    .fetch_all(&state.db)
    .await
    .map_err(|e| {
        tracing::error!("Database error listing package channels: {}", e);
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    let is_owner_or_admin = match &user {
        Some(u) => is_package_owner(&state, u, &package).await.unwrap_or(false),
        None => false,
    };

    let mut filtered = Vec::new();
    for ch in channels {
        if ch.visibility == "private" && !is_owner_or_admin {
            // Check if user is approved tester
            if let Some(ref u) = user {
                let status: Option<String> = sqlx::query_scalar(
                    "SELECT status FROM channel_memberships WHERE channel_id = $1 AND user_id = $2"
                )
                .bind(ch.id)
                .bind(u.id)
                .fetch_optional(&state.db)
                .await
                .unwrap_or(None);

                if status.as_deref() == Some("approved") {
                    filtered.push(ch);
                }
            }
        } else {
            filtered.push(ch);
        }
    }

    Ok(Json(filtered).into_response())
}

/// POST /api/v1/packages/:pkg/channels
pub async fn create_package_channel_handler(
    State(state): State<Arc<AppState>>,
    user: AuthenticatedUser,
    package: String,
    Json(payload): Json<CreateChannelRequest>,
) -> Result<Response, StatusCode> {
    check_package_ownership(&state, &user, &package).await?;

    let name = payload.name.trim().to_lowercase();
    if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
        return Err(StatusCode::BAD_REQUEST);
    }

    let visibility = payload.visibility.to_lowercase();
    if !VALID_VISIBILITIES.contains(&visibility.as_str()) {
        return Err(StatusCode::BAD_REQUEST);
    }

    let enrollment_mode = payload.enrollment_mode.to_lowercase();
    if !VALID_ENROLLMENT_MODES.contains(&enrollment_mode.as_str()) {
        return Err(StatusCode::BAD_REQUEST);
    }

    let rollout = payload.rollout_percent.clamp(1, 100);

    let channel: PackageChannel = sqlx::query_as(
        "INSERT INTO package_channels (package_id, name, visibility, enrollment_mode, rollout_percent, target_version)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (package_id, name) DO UPDATE SET
            visibility = $3,
            enrollment_mode = $4,
            rollout_percent = $5,
            target_version = COALESCE($6, package_channels.target_version),
            updated_at = CURRENT_TIMESTAMP
         RETURNING id, package_id, name, visibility, enrollment_mode, rollout_percent, target_version, created_at, updated_at"
    )
    .bind(&package)
    .bind(&name)
    .bind(&visibility)
    .bind(&enrollment_mode)
    .bind(rollout)
    .bind(&payload.target_version)
    .fetch_one(&state.db)
    .await
    .map_err(|e| {
        tracing::error!("Database error creating package channel: {}", e);
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    Ok((StatusCode::CREATED, Json(channel)).into_response())
}

/// PATCH /api/v1/packages/:pkg/channels/:channel
pub async fn update_package_channel_handler(
    State(state): State<Arc<AppState>>,
    user: AuthenticatedUser,
    package: String,
    channel_name: String,
    Json(payload): Json<UpdateChannelRequest>,
) -> Result<Response, StatusCode> {
    check_package_ownership(&state, &user, &package).await?;

    let existing: Option<PackageChannel> = sqlx::query_as(
        "SELECT id, package_id, name, visibility, enrollment_mode, rollout_percent, target_version, created_at, updated_at
         FROM package_channels
         WHERE package_id = $1 AND name = $2"
    )
    .bind(&package)
    .bind(&channel_name)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| {
        tracing::error!("Database error fetching channel for update: {}", e);
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    let existing = existing.ok_or(StatusCode::NOT_FOUND)?;

    let visibility = match payload.visibility {
        Some(v) => {
            let v = v.to_lowercase();
            if !VALID_VISIBILITIES.contains(&v.as_str()) {
                return Err(StatusCode::BAD_REQUEST);
            }
            v
        }
        None => existing.visibility,
    };

    let enrollment_mode = match payload.enrollment_mode {
        Some(e) => {
            let e = e.to_lowercase();
            if !VALID_ENROLLMENT_MODES.contains(&e.as_str()) {
                return Err(StatusCode::BAD_REQUEST);
            }
            e
        }
        None => existing.enrollment_mode,
    };

    let rollout = match payload.rollout_percent {
        Some(r) => r.clamp(1, 100),
        None => existing.rollout_percent,
    };

    let target_version = match payload.target_version {
        Some(v) => Some(v),
        None => existing.target_version,
    };

    let updated: PackageChannel = sqlx::query_as(
        "UPDATE package_channels
         SET visibility = $1, enrollment_mode = $2, rollout_percent = $3, target_version = $4, updated_at = CURRENT_TIMESTAMP
         WHERE id = $5
         RETURNING id, package_id, name, visibility, enrollment_mode, rollout_percent, target_version, created_at, updated_at"
    )
    .bind(&visibility)
    .bind(&enrollment_mode)
    .bind(rollout)
    .bind(&target_version)
    .bind(existing.id)
    .fetch_one(&state.db)
    .await
    .map_err(|e| {
        tracing::error!("Database error updating channel: {}", e);
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    Ok(Json(updated).into_response())
}

/// GET /api/v1/packages/:pkg/channels/:channel/requests
pub async fn list_channel_requests_handler(
    State(state): State<Arc<AppState>>,
    user: AuthenticatedUser,
    package: String,
    channel_name: String,
) -> Result<Response, StatusCode> {
    check_package_ownership(&state, &user, &package).await?;

    let channel_id: Option<i64> = sqlx::query_scalar(
        "SELECT id FROM package_channels WHERE package_id = $1 AND name = $2"
    )
    .bind(&package)
    .bind(&channel_name)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| {
        tracing::error!("Database error finding channel: {}", e);
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    let channel_id = channel_id.ok_or(StatusCode::NOT_FOUND)?;

    let rows: Vec<(String, String, String, Option<String>, chrono::NaiveDateTime)> = sqlx::query_as(
        "SELECT u.username, u.badges, cm.status, cm.request_note, cm.updated_at
         FROM channel_memberships cm
         JOIN users u ON u.id = cm.user_id
         WHERE cm.channel_id = $1
         ORDER BY cm.updated_at DESC"
    )
    .bind(channel_id)
    .fetch_all(&state.db)
    .await
    .map_err(|e| {
        tracing::error!("Database error listing channel requests: {}", e);
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    let items: Vec<ChannelMembershipItem> = rows
        .into_iter()
        .map(|(username, badges_str, status, request_note, updated_at)| {
            let badges = crate::utils::parse_json_strings(&badges_str);
            ChannelMembershipItem {
                username,
                badges,
                status,
                request_note,
                updated_at,
            }
        })
        .collect();

    Ok(Json(items).into_response())
}

/// POST /api/v1/packages/:pkg/channels/:channel/members/:username
pub async fn review_channel_member_handler(
    State(state): State<Arc<AppState>>,
    user: AuthenticatedUser,
    package: String,
    channel_name: String,
    target_username: String,
    Json(payload): Json<ChannelMemberReviewRequest>,
) -> Result<Response, StatusCode> {
    check_package_ownership(&state, &user, &package).await?;

    let channel_id: Option<i64> = sqlx::query_scalar(
        "SELECT id FROM package_channels WHERE package_id = $1 AND name = $2"
    )
    .bind(&package)
    .bind(&channel_name)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| {
        tracing::error!("Database error finding channel: {}", e);
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    let channel_id = channel_id.ok_or(StatusCode::NOT_FOUND)?;

    // Find target user
    let target_user: Option<(i64, String)> = sqlx::query_as(
        "SELECT id, badges FROM users WHERE username = $1"
    )
    .bind(&target_username)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| {
        tracing::error!("Database error finding target user: {}", e);
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    let (target_id, target_badges_str) = target_user.ok_or(StatusCode::NOT_FOUND)?;

    let status = match (payload.action.as_deref(), payload.status.as_deref()) {
        (Some("approve"), _) | (Some("invite"), _) | (_, Some("approved")) => "approved",
        (Some("deny"), _) | (_, Some("denied")) => "denied",
        (Some("revoke"), _) | (_, Some("revoked")) => "revoked",
        _ => return Err(StatusCode::BAD_REQUEST),
    };

    // Upsert membership
    sqlx::query(
        "INSERT INTO channel_memberships (channel_id, user_id, status, reviewed_by, updated_at)
         VALUES ($1, $2, $3, $4, CURRENT_TIMESTAMP)
         ON CONFLICT (channel_id, user_id) DO UPDATE SET
            status = $3,
            reviewed_by = $4,
            updated_at = CURRENT_TIMESTAMP"
    )
    .bind(channel_id)
    .bind(target_id)
    .bind(status)
    .bind(user.id)
    .execute(&state.db)
    .await
    .map_err(|e| {
        tracing::error!("Database error updating channel membership: {}", e);
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    // Auto-append the beta_tester badge to the user on approval if not already present
    if status == "approved" {
        let mut badges = crate::utils::parse_json_strings(&target_badges_str);
        if !badges.contains(&"beta_tester".to_string()) {
            badges.push("beta_tester".to_string());
            let updated_badges = serde_json::to_string(&badges).unwrap_or_else(|_| "[]".to_string());
            let _ = sqlx::query("UPDATE users SET badges = $1 WHERE id = $2")
                .bind(updated_badges)
                .bind(target_id)
                .execute(&state.db)
                .await;
            tracing::info!("Granted 'beta_tester' badge to user '{}' on channel approval", target_username);
        }
    }

    Ok(Json(serde_json::json!({
        "message": format!("Membership status for {} updated to {}", target_username, status),
        "status": status,
        "username": target_username,
        "channel": channel_name
    })).into_response())
}

/// POST /api/v1/packages/:pkg/channels/:channel/promote
pub async fn promote_channel_handler(
    State(state): State<Arc<AppState>>,
    user: AuthenticatedUser,
    package: String,
    from_channel_name: String,
    Json(payload): Json<PromoteChannelRequest>,
) -> Result<Response, StatusCode> {
    check_package_ownership(&state, &user, &package).await?;

    let to_channel_name = payload.to_channel
        .or(payload.target_channel)
        .ok_or(StatusCode::BAD_REQUEST)?;

    // Fetch source channel
    let from_channel: Option<PackageChannel> = sqlx::query_as(
        "SELECT id, package_id, name, visibility, enrollment_mode, rollout_percent, target_version, created_at, updated_at
         FROM package_channels
         WHERE package_id = $1 AND name = $2"
    )
    .bind(&package)
    .bind(&from_channel_name)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| {
        tracing::error!("Database error finding source channel: {}", e);
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    let from_channel = from_channel.ok_or(StatusCode::NOT_FOUND)?;
    let target_version = from_channel.target_version.ok_or(StatusCode::BAD_REQUEST)?;

    let rollout = payload.rollout_percent.unwrap_or(100).clamp(1, 100);

    // Promote to destination channel (create if doesn't exist)
    let dest_channel: PackageChannel = sqlx::query_as(
        "INSERT INTO package_channels (package_id, name, visibility, enrollment_mode, rollout_percent, target_version)
         VALUES ($1, $2, 'public', 'open', $3, $4)
         ON CONFLICT (package_id, name) DO UPDATE SET
            target_version = $4,
            rollout_percent = $3,
            updated_at = CURRENT_TIMESTAMP
         RETURNING id, package_id, name, visibility, enrollment_mode, rollout_percent, target_version, created_at, updated_at"
    )
    .bind(&package)
    .bind(&to_channel_name)
    .bind(rollout)
    .bind(&target_version)
    .fetch_one(&state.db)
    .await
    .map_err(|e| {
        tracing::error!("Database error promoting channel: {}", e);
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    tracing::info!("Promoted package '{}' version {} from channel '{}' to '{}'",
        package, target_version, from_channel_name, to_channel_name);

    Ok(Json(serde_json::json!({
        "message": format!("Successfully promoted version {} to channel {}", target_version, to_channel_name),
        "channel": dest_channel
    })).into_response())
}

/// POST /api/v1/packages/:pkg/channels/:channel/request
pub async fn request_channel_access_handler(
    State(state): State<Arc<AppState>>,
    user: AuthenticatedUser,
    package: String,
    channel_name: String,
    payload: Option<Json<ChannelRequestPayload>>,
) -> Result<Response, StatusCode> {
    if !user.has_scope("channel:beta") {
        return Err(StatusCode::FORBIDDEN);
    }

    let channel: Option<PackageChannel> = sqlx::query_as(
        "SELECT id, package_id, name, visibility, enrollment_mode, rollout_percent, target_version, created_at, updated_at
         FROM package_channels
         WHERE package_id = $1 AND name = $2"
    )
    .bind(&package)
    .bind(&channel_name)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| {
        tracing::error!("Database error finding channel: {}", e);
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    let channel = channel.ok_or(StatusCode::NOT_FOUND)?;

    // Access rules:
    // 1. Return 404 if visibility == 'private' (unless user is already approved or owner)
    if channel.visibility == "private" {
        let is_owner = is_package_owner(&state, &user, &package).await.unwrap_or(false);
        if !is_owner {
            return Err(StatusCode::NOT_FOUND);
        }
    }

    // 2. Return 403 Forbidden if enrollment_mode == 'invite_only' (requests disabled)
    if channel.enrollment_mode == "invite_only" {
        return Err(StatusCode::FORBIDDEN);
    }

    let note = payload.and_then(|p| p.note.clone());

    // 3. If open enrollment -> auto-approve!
    let status = if channel.enrollment_mode == "open" {
        "approved"
    } else {
        "pending"
    };

    sqlx::query(
        "INSERT INTO channel_memberships (channel_id, user_id, status, request_note, updated_at)
         VALUES ($1, $2, $3, $4, CURRENT_TIMESTAMP)
         ON CONFLICT (channel_id, user_id) DO UPDATE SET
            status = $3,
            request_note = COALESCE($4, channel_memberships.request_note),
            updated_at = CURRENT_TIMESTAMP"
    )
    .bind(channel.id)
    .bind(user.id)
    .bind(status)
    .bind(&note)
    .execute(&state.db)
    .await
    .map_err(|e| {
        tracing::error!("Database error saving channel request: {}", e);
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    if status == "approved" {
        // Auto-grant beta_tester badge if not present
        if !user.badges.contains(&"beta_tester".to_string()) {
            let mut badges = user.badges.clone();
            badges.push("beta_tester".to_string());
            let updated_badges = serde_json::to_string(&badges).unwrap_or_else(|_| "[]".to_string());
            let _ = sqlx::query("UPDATE users SET badges = $1 WHERE id = $2")
                .bind(updated_badges)
                .bind(user.id)
                .execute(&state.db)
                .await;
        }
    }

    Ok(Json(serde_json::json!({
        "message": if status == "approved" { "Successfully enrolled in channel" } else { "Join request submitted. Pending maintainer approval." },
        "status": status,
        "channel": channel_name,
        "package": package
    })).into_response())
}

/// Dispatcher for /api/v1/packages/{*path}
pub async fn v1_packages_dispatcher(
    State(state): State<Arc<AppState>>,
    method: axum::http::Method,
    OptionalAuthenticatedUser(user): OptionalAuthenticatedUser,
    Path(full_path): Path<String>,
    body: axum::body::Bytes,
) -> Result<Response, StatusCode> {
    // Determine package name and channel subpath
    let (package, subpath) = if full_path.starts_with('@') {
        let parts: Vec<&str> = full_path.splitn(3, '/').collect();
        if parts.len() < 3 {
            return Err(StatusCode::NOT_FOUND);
        }
        let pkg = format!("{}/{}", parts[0], parts[1]);
        (pkg, parts[2].to_string())
    } else {
        let parts: Vec<&str> = full_path.splitn(2, '/').collect();
        if parts.len() < 2 {
            return Err(StatusCode::NOT_FOUND);
        }
        (parts[0].to_string(), parts[1].to_string())
    };

    // Subpath matching:
    // 1. "channels" (GET / POST)
    if subpath == "channels" {
        if method == axum::http::Method::GET {
            return list_package_channels_handler(State(state), OptionalAuthenticatedUser(user), package).await;
        } else if method == axum::http::Method::POST {
            let u = user.ok_or(StatusCode::UNAUTHORIZED)?;
            let payload: CreateChannelRequest = serde_json::from_slice(&body).map_err(|_| StatusCode::BAD_REQUEST)?;
            return create_package_channel_handler(State(state), u, package, Json(payload)).await;
        }
    }

    // 2. "channels/{channel}/requests" (GET)
    if subpath.starts_with("channels/") && subpath.ends_with("/requests") {
        let middle = &subpath["channels/".len()..subpath.len() - "/requests".len()];
        let channel_name = middle.to_string();
        if method == axum::http::Method::GET {
            let u = user.ok_or(StatusCode::UNAUTHORIZED)?;
            return list_channel_requests_handler(State(state), u, package, channel_name).await;
        }
    }

    // 3. "channels/{channel}/members/{username}" (POST)
    if subpath.starts_with("channels/") && subpath.contains("/members/") {
        let after = &subpath["channels/".len()..];
        let parts: Vec<&str> = after.splitn(3, '/').collect();
        if parts.len() == 3 && parts[1] == "members" {
            let channel_name = parts[0].to_string();
            let target_username = parts[2].to_string();
            if method == axum::http::Method::POST {
                let u = user.ok_or(StatusCode::UNAUTHORIZED)?;
                let payload: ChannelMemberReviewRequest = serde_json::from_slice(&body).map_err(|_| StatusCode::BAD_REQUEST)?;
                return review_channel_member_handler(State(state), u, package, channel_name, target_username, Json(payload)).await;
            }
        }
    }

    // 4. "channels/{channel}/promote" (POST)
    if subpath.starts_with("channels/") && subpath.ends_with("/promote") {
        let middle = &subpath["channels/".len()..subpath.len() - "/promote".len()];
        let channel_name = middle.to_string();
        if method == axum::http::Method::POST {
            let u = user.ok_or(StatusCode::UNAUTHORIZED)?;
            let payload: PromoteChannelRequest = serde_json::from_slice(&body).map_err(|_| StatusCode::BAD_REQUEST)?;
            return promote_channel_handler(State(state), u, package, channel_name, Json(payload)).await;
        }
    }

    // 5. "channels/{channel}/request" (POST)
    if subpath.starts_with("channels/") && subpath.ends_with("/request") {
        let middle = &subpath["channels/".len()..subpath.len() - "/request".len()];
        let channel_name = middle.to_string();
        if method == axum::http::Method::POST {
            let u = user.ok_or(StatusCode::UNAUTHORIZED)?;
            let payload: Option<ChannelRequestPayload> = serde_json::from_slice(&body).ok();
            return request_channel_access_handler(State(state), u, package, channel_name, payload.map(Json)).await;
        }
    }

    // 6. "channels/{channel}" (PATCH)
    if subpath.starts_with("channels/") && !subpath["channels/".len()..].contains('/') {
        let channel_name = subpath["channels/".len()..].to_string();
        if method == axum::http::Method::PATCH {
            let u = user.ok_or(StatusCode::UNAUTHORIZED)?;
            let payload: UpdateChannelRequest = serde_json::from_slice(&body).map_err(|_| StatusCode::BAD_REQUEST)?;
            return update_package_channel_handler(State(state), u, package, channel_name, Json(payload)).await;
        }
    }

    // 7. "yank/{version}" (POST / DELETE)
    if let Some(stripped) = subpath.strip_prefix("yank/") {
        let version = stripped.to_string();
        if !version.is_empty() && !version.contains('/') {
            if method == axum::http::Method::POST {
                let u = user.ok_or(StatusCode::UNAUTHORIZED)?;
                let payload: Option<crate::models::YankRequest> = serde_json::from_slice(&body).ok();
                return crate::handlers::package::yank_version_handler(
                    State(state),
                    u,
                    package,
                    version,
                    payload.and_then(|p| p.reason),
                ).await;
            } else if method == axum::http::Method::DELETE {
                let u = user.ok_or(StatusCode::UNAUTHORIZED)?;
                return crate::handlers::package::unyank_version_handler(State(state), u, package, version).await;
            }
        }
    }

    // 8. "yanks" (GET)
    if subpath == "yanks" && method == axum::http::Method::GET {
        return crate::handlers::package::list_yanks_handler(State(state), package).await;
    }

    // 9. "transfer" (POST)
    if subpath == "transfer" && method == axum::http::Method::POST {
        let u = user.ok_or(StatusCode::UNAUTHORIZED)?;
        let payload: crate::models::TransferPackageRequest = serde_json::from_slice(&body).map_err(|_| StatusCode::BAD_REQUEST)?;
        return crate::handlers::package::transfer_package_handler(State(state), u, package, Json(payload)).await;
    }

    // 10. "deprecate" (POST / DELETE)
    if subpath == "deprecate" {
        if method == axum::http::Method::POST {
            let u = user.ok_or(StatusCode::UNAUTHORIZED)?;
            let payload: crate::models::DeprecatePackageRequest = serde_json::from_slice(&body).unwrap_or(crate::models::DeprecatePackageRequest { message: None });
            return crate::handlers::package::deprecate_package_handler(State(state), u, package, Json(payload)).await;
        } else if method == axum::http::Method::DELETE {
            let u = user.ok_or(StatusCode::UNAUTHORIZED)?;
            return crate::handlers::package::undeprecate_package_handler(State(state), u, package).await;
        }
    }

    // 11. "webhooks" (GET / POST)
    if subpath == "webhooks" {
        if method == axum::http::Method::GET {
            let u = user.ok_or(StatusCode::UNAUTHORIZED)?;
            return crate::handlers::package::list_package_webhooks_handler(State(state), u, package).await;
        } else if method == axum::http::Method::POST {
            let u = user.ok_or(StatusCode::UNAUTHORIZED)?;
            let payload: crate::models::CreateWebhookRequest = serde_json::from_slice(&body).map_err(|_| StatusCode::BAD_REQUEST)?;
            return crate::handlers::package::create_package_webhook_handler(State(state), u, package, Json(payload)).await;
        }
    }

    // 12. "webhooks/{id}" (DELETE)
    if subpath.starts_with("webhooks/") && method == axum::http::Method::DELETE
        && let Ok(webhook_id) = subpath["webhooks/".len()..].parse::<i64>() {
            let u = user.ok_or(StatusCode::UNAUTHORIZED)?;
            return crate::handlers::package::delete_package_webhook_handler(State(state), u, package, webhook_id).await;
        }

    Err(StatusCode::NOT_FOUND)
}

