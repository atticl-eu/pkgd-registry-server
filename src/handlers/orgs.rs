use axum::{
    extract::{Path, State, Json},
    http::StatusCode,
    response::IntoResponse,
};
use std::sync::Arc;
use regex::Regex;
use rand::{distributions::Alphanumeric, Rng};
use md5;

use crate::state::{AppState, AuthenticatedUser, OptionalAuthenticatedUser};
use crate::models::{
    CreateOrgRequest, UpdateOrgRequest, AddOrgMemberRequest, UpdateOrgMemberRequest,
    CreateOrgTokenRequest, OrgTokenResponse, OrgTokenListItem, OrgTokenDisplay,
    OrganizationDisplay, OrganizationMemberDisplay, OrganizationDetailsResponse,
    PackageDisplay, VALID_ORG_ROLES, VALID_SCOPES,
};

pub async fn get_user_org_role(db: &sqlx::PgPool, org_id: i64, user_id: i64) -> Option<String> {
    sqlx::query_scalar("SELECT role FROM organization_members WHERE org_id = $1 AND user_id = $2")
        .bind(org_id)
        .bind(user_id)
        .fetch_optional(db)
        .await
        .unwrap_or(None)
}

/// POST /api/v1/orgs - Create a new organization
pub async fn create_org_handler(
    State(state): State<Arc<AppState>>,
    user: AuthenticatedUser,
    Json(payload): Json<CreateOrgRequest>,
) -> impl IntoResponse {
    let name = payload.name.trim().to_lowercase();
    if name.len() < 3 || name.len() > 32 {
        return (StatusCode::BAD_REQUEST, "Organization name must be between 3 and 32 characters.").into_response();
    }

    let slug_regex = Regex::new(r"^[a-zA-Z0-9_-]+$").unwrap();
    if !slug_regex.is_match(&name) {
        return (StatusCode::BAD_REQUEST, "Organization name can only contain letters, numbers, underscores, and hyphens.").into_response();
    }

    if name.contains("pkgd") && !user.is_admin() {
        return (StatusCode::BAD_REQUEST, "Organization name cannot contain 'pkgd'.").into_response();
    }

    if name == "global" {
        return (StatusCode::BAD_REQUEST, "Organization name 'global' is reserved.").into_response();
    }

    if crate::utils::is_reserved_scope(&name) && !user.is_admin() {
        return (StatusCode::BAD_REQUEST, "This organization/scope name is reserved for staff/internal use.").into_response();
    }

    // Check collision with users
    let user_exists: Option<i64> = sqlx::query_scalar("SELECT id FROM users WHERE LOWER(username) = LOWER($1)")
        .bind(&name)
        .fetch_optional(&state.db)
        .await
        .unwrap_or(None);
    if user_exists.is_some() {
        return (StatusCode::CONFLICT, "Name is already taken by a user.").into_response();
    }

    // Check collision with existing organizations
    let org_exists: Option<i64> = sqlx::query_scalar("SELECT id FROM organizations WHERE LOWER(name) = LOWER($1)")
        .bind(&name)
        .fetch_optional(&state.db)
        .await
        .unwrap_or(None);
    if org_exists.is_some() {
        return (StatusCode::CONFLICT, "Organization name is already taken.").into_response();
    }

    let display_name = payload.display_name.unwrap_or_else(|| name.clone());
    let bio = payload.bio.unwrap_or_default();
    let avatar_url = payload.avatar_url.unwrap_or_else(|| {
        format!("https://www.gravatar.com/avatar/{:x}?d=identicon", md5::compute(&name))
    });

    let mut tx = match state.db.begin().await {
        Ok(t) => t,
        Err(e) => {
            tracing::error!("Failed to begin transaction: {}", e);
            return (StatusCode::INTERNAL_SERVER_ERROR, "Database transaction error.").into_response();
        }
    };

    let org_row: Result<(i64, chrono::NaiveDateTime), _> = sqlx::query_as(
        "INSERT INTO organizations (name, display_name, bio, avatar_url, website_url)
         VALUES ($1, $2, $3, $4, $5)
         RETURNING id, created_at"
    )
    .bind(&name)
    .bind(&display_name)
    .bind(&bio)
    .bind(&avatar_url)
    .bind(payload.website_url.as_deref())
    .fetch_one(&mut *tx)
    .await;

    let (org_id, created_at) = match org_row {
        Ok(r) => r,
        Err(e) => {
            tracing::error!("Failed to insert organization: {}", e);
            let _ = tx.rollback().await;
            return (StatusCode::INTERNAL_SERVER_ERROR, "Failed to create organization.").into_response();
        }
    };

    // Add creator as owner
    let member_insert = sqlx::query(
        "INSERT INTO organization_members (org_id, user_id, role) VALUES ($1, $2, 'owner')"
    )
    .bind(org_id)
    .bind(user.id)
    .execute(&mut *tx)
    .await;

    if let Err(e) = member_insert {
        tracing::error!("Failed to insert org owner: {}", e);
        let _ = tx.rollback().await;
        return (StatusCode::INTERNAL_SERVER_ERROR, "Failed to add organization owner.").into_response();
    }

    if let Err(e) = tx.commit().await {
        tracing::error!("Failed to commit transaction: {}", e);
        return (StatusCode::INTERNAL_SERVER_ERROR, "Failed to commit transaction.").into_response();
    }

    tracing::info!("User '{}' created organization '{}' (id: {})", user.username, name, org_id);

    let display = OrganizationDisplay {
        id: org_id,
        name,
        display_name,
        bio,
        avatar_url: Some(avatar_url),
        website_url: payload.website_url,
        is_verified: false,
        member_count: 1,
        package_count: 0,
        created_at,
    };

    (StatusCode::CREATED, Json(display)).into_response()
}

/// GET /api/v1/orgs - List organizations the authenticated user belongs to
pub async fn list_user_orgs_handler(
    State(state): State<Arc<AppState>>,
    user: AuthenticatedUser,
) -> impl IntoResponse {
    let rows = sqlx::query_as::<_, (i64, String, String, String, Option<String>, Option<String>, bool, chrono::NaiveDateTime, i64, i64)>(
        "SELECT o.id, o.name, o.display_name, o.bio, o.avatar_url, o.website_url, o.is_verified, o.created_at,
                (SELECT COUNT(*) FROM organization_members om WHERE om.org_id = o.id) AS member_count,
                (SELECT COUNT(*) FROM packages p WHERE p.namespace = '@' || o.name) AS package_count
         FROM organizations o
         JOIN organization_members om ON om.org_id = o.id
         WHERE om.user_id = $1
         ORDER BY o.name ASC"
    )
    .bind(user.id)
    .fetch_all(&state.db)
    .await;

    match rows {
        Ok(list) => {
            let res: Vec<OrganizationDisplay> = list.into_iter().map(|(id, name, display_name, bio, avatar_url, website_url, is_verified, created_at, member_count, package_count)| {
                OrganizationDisplay {
                    id,
                    name,
                    display_name,
                    bio,
                    avatar_url,
                    website_url,
                    is_verified,
                    member_count,
                    package_count,
                    created_at,
                }
            }).collect();
            Json(res).into_response()
        }
        Err(e) => {
            tracing::error!("Error listing user organizations: {}", e);
            (StatusCode::INTERNAL_SERVER_ERROR, "Database error.").into_response()
        }
    }
}

/// GET /api/v1/orgs/:name - View organization profile, members, and packages
pub async fn get_org_details_handler(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
    opt_user: OptionalAuthenticatedUser,
) -> impl IntoResponse {
    let org_row = sqlx::query_as::<_, (i64, String, String, String, Option<String>, Option<String>, bool, chrono::NaiveDateTime, i64, i64)>(
        "SELECT o.id, o.name, o.display_name, o.bio, o.avatar_url, o.website_url, o.is_verified, o.created_at,
                (SELECT COUNT(*) FROM organization_members om WHERE om.org_id = o.id) AS member_count,
                (SELECT COUNT(*) FROM packages p WHERE p.namespace = '@' || o.name) AS package_count
         FROM organizations o
         WHERE LOWER(o.name) = LOWER($1)"
    )
    .bind(&name)
    .fetch_optional(&state.db)
    .await;

    let (id, org_name, display_name, bio, avatar_url, website_url, is_verified, created_at, member_count, package_count) = match org_row {
        Ok(Some(row)) => row,
        Ok(None) => return (StatusCode::NOT_FOUND, "Organization not found.").into_response(),
        Err(e) => {
            tracing::error!("Error fetching organization: {}", e);
            return (StatusCode::INTERNAL_SERVER_ERROR, "Database error.").into_response();
        }
    };

    let org_display = OrganizationDisplay {
        id,
        name: org_name.clone(),
        display_name,
        bio,
        avatar_url,
        website_url,
        is_verified,
        member_count,
        package_count,
        created_at,
    };

    // Fetch members
    let member_rows = sqlx::query_as::<_, (i64, String, String, Option<String>, String, chrono::NaiveDateTime)>(
        "SELECT u.id, u.username, om.role, u.avatar_url, u.badges, om.created_at
         FROM organization_members om
         JOIN users u ON u.id = om.user_id
         WHERE om.org_id = $1
         ORDER BY CASE om.role 
             WHEN 'owner' THEN 1 
             WHEN 'admin' THEN 2 
             WHEN 'maintainer' THEN 3 
             ELSE 4 END, u.username ASC"
    )
    .bind(id)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();

    let members: Vec<OrganizationMemberDisplay> = member_rows.into_iter().map(|(user_id, username, role, avatar_url, badges_str, joined_at)| {
        OrganizationMemberDisplay {
            user_id,
            username,
            role,
            avatar_url,
            badges: crate::utils::parse_json_strings(&badges_str),
            joined_at,
        }
    }).collect();

    // Fetch packages
    let namespace = format!("@{}", org_name);
    let pkg_rows = sqlx::query_as::<_, (String, Option<String>, i64, bool, String)>(
        "SELECT name, package_name, downloads, is_verified, safety_status
         FROM packages
         WHERE namespace = $1
         ORDER BY downloads DESC"
    )
    .bind(&namespace)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();

    let index = state.package_index.read().await;
    let mut packages = Vec::new();
    for (name, pkg_name, downloads, is_pkg_verified, safety_status) in pkg_rows {
        let (ns, p_name) = (namespace.clone(), pkg_name.unwrap_or_else(|| name.clone()));
        let mut author = org_name.clone();
        let mut author_badges = Vec::new();
        if is_verified {
            author_badges.push("verified".to_string());
        }
        let mut version = "0.1.0".to_string();
        let mut description = String::new();

        if let Some(m) = index.get(&name) {
            version = m.version.clone();
            if let Some(ref d) = m.description {
                description = d.clone();
            }
            if let Some(ref a) = m.author {
                author = a.clone();
            }
        }

        packages.push(PackageDisplay {
            name,
            namespace: ns,
            package_name: p_name,
            version,
            description,
            author,
            author_badges,
            downloads,
            is_verified: is_pkg_verified,
            is_author_verified: is_verified,
            safety_status,
        });
    }

    // Determine caller's role if authenticated
    let user_role = if let Some(ref u) = opt_user.0 {
        if u.is_admin() {
            Some("admin".to_string())
        } else if u.org_id == Some(id) {
            Some("maintainer".to_string())
        } else {
            members.iter().find(|m| m.user_id == u.id).map(|m| m.role.clone())
        }
    } else {
        None
    };

    Json(OrganizationDetailsResponse {
        organization: org_display,
        members,
        packages,
        user_role,
    }).into_response()
}

/// PATCH /api/v1/orgs/:name - Update organization profile
pub async fn update_org_handler(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
    user: AuthenticatedUser,
    Json(payload): Json<UpdateOrgRequest>,
) -> impl IntoResponse {
    let org_row: Option<(i64, String, String, String, Option<String>, Option<String>, bool, chrono::NaiveDateTime)> = sqlx::query_as(
        "SELECT id, name, display_name, bio, avatar_url, website_url, is_verified, created_at FROM organizations WHERE LOWER(name) = LOWER($1)"
    )
    .bind(&name)
    .fetch_optional(&state.db)
    .await
    .unwrap_or(None);

    let (org_id, org_name, cur_display, cur_bio, cur_avatar, cur_website, is_verified, created_at) = match org_row {
        Some(o) => o,
        None => return (StatusCode::NOT_FOUND, "Organization not found.").into_response(),
    };

    // Permission check: owner or admin in the org, or system admin
    let role = get_user_org_role(&state.db, org_id, user.id).await;
    let is_authorized = user.is_admin() || role.as_deref() == Some("owner") || role.as_deref() == Some("admin");
    if !is_authorized {
        return (StatusCode::FORBIDDEN, "Only organization owners or admins can update organization details.").into_response();
    }

    let new_display = payload.display_name.unwrap_or(cur_display);
    let new_bio = payload.bio.unwrap_or(cur_bio);
    let new_avatar = payload.avatar_url.or(cur_avatar);
    let new_website = payload.website_url.or(cur_website);

    let update_res = sqlx::query(
        "UPDATE organizations SET display_name = $1, bio = $2, avatar_url = $3, website_url = $4 WHERE id = $5"
    )
    .bind(&new_display)
    .bind(&new_bio)
    .bind(&new_avatar)
    .bind(&new_website)
    .bind(org_id)
    .execute(&state.db)
    .await;

    if let Err(e) = update_res {
        tracing::error!("Error updating organization {}: {}", org_name, e);
        return (StatusCode::INTERNAL_SERVER_ERROR, "Database error updating organization.").into_response();
    }

    let member_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM organization_members WHERE org_id = $1")
        .bind(org_id)
        .fetch_one(&state.db)
        .await
        .unwrap_or(0);

    let package_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM packages WHERE namespace = $1")
        .bind(format!("@{}", org_name))
        .fetch_one(&state.db)
        .await
        .unwrap_or(0);

    Json(OrganizationDisplay {
        id: org_id,
        name: org_name,
        display_name: new_display,
        bio: new_bio,
        avatar_url: new_avatar,
        website_url: new_website,
        is_verified,
        member_count,
        package_count,
        created_at,
    }).into_response()
}

/// GET /api/v1/orgs/:name/members - List members of an organization
pub async fn list_org_members_handler(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
) -> impl IntoResponse {
    let org_id: Option<i64> = sqlx::query_scalar("SELECT id FROM organizations WHERE LOWER(name) = LOWER($1)")
        .bind(&name)
        .fetch_optional(&state.db)
        .await
        .unwrap_or(None);

    let org_id = match org_id {
        Some(id) => id,
        None => return (StatusCode::NOT_FOUND, "Organization not found.").into_response(),
    };

    let member_rows = sqlx::query_as::<_, (i64, String, String, Option<String>, String, chrono::NaiveDateTime)>(
        "SELECT u.id, u.username, om.role, u.avatar_url, u.badges, om.created_at
         FROM organization_members om
         JOIN users u ON u.id = om.user_id
         WHERE om.org_id = $1
         ORDER BY CASE om.role 
             WHEN 'owner' THEN 1 
             WHEN 'admin' THEN 2 
             WHEN 'maintainer' THEN 3 
             ELSE 4 END, u.username ASC"
    )
    .bind(org_id)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();

    let members: Vec<OrganizationMemberDisplay> = member_rows.into_iter().map(|(user_id, username, role, avatar_url, badges_str, joined_at)| {
        OrganizationMemberDisplay {
            user_id,
            username,
            role,
            avatar_url,
            badges: crate::utils::parse_json_strings(&badges_str),
            joined_at,
        }
    }).collect();

    Json(members).into_response()
}

/// POST /api/v1/orgs/:name/members - Add or update a member in an organization
pub async fn add_org_member_handler(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
    user: AuthenticatedUser,
    Json(payload): Json<AddOrgMemberRequest>,
) -> impl IntoResponse {
    let org_id: Option<i64> = sqlx::query_scalar("SELECT id FROM organizations WHERE LOWER(name) = LOWER($1)")
        .bind(&name)
        .fetch_optional(&state.db)
        .await
        .unwrap_or(None);

    let org_id = match org_id {
        Some(id) => id,
        None => return (StatusCode::NOT_FOUND, "Organization not found.").into_response(),
    };

    let role = payload.role.to_lowercase();
    if !VALID_ORG_ROLES.contains(&role.as_str()) {
        return (StatusCode::BAD_REQUEST, "Invalid role. Must be 'owner', 'admin', 'maintainer', or 'member'.").into_response();
    }

    // Permission check: caller must be owner or admin
    let caller_role = get_user_org_role(&state.db, org_id, user.id).await;
    let is_owner = user.is_admin() || caller_role.as_deref() == Some("owner");
    let is_admin = is_owner || caller_role.as_deref() == Some("admin");

    if !is_admin {
        return (StatusCode::FORBIDDEN, "Only organization owners or admins can add members.").into_response();
    }

    // Only owners can grant the 'owner' role
    if role == "owner" && !is_owner {
        return (StatusCode::FORBIDDEN, "Only an organization owner can grant the owner role.").into_response();
    }

    // Find target user
    let target_user: Option<i64> = sqlx::query_scalar("SELECT id FROM users WHERE LOWER(username) = LOWER($1)")
        .bind(&payload.username)
        .fetch_optional(&state.db)
        .await
        .unwrap_or(None);

    let target_uid = match target_user {
        Some(id) => id,
        None => return (StatusCode::NOT_FOUND, "Target user not found.").into_response(),
    };

    let insert_res = sqlx::query(
        "INSERT INTO organization_members (org_id, user_id, role)
         VALUES ($1, $2, $3)
         ON CONFLICT (org_id, user_id) DO UPDATE SET role = EXCLUDED.role"
    )
    .bind(org_id)
    .bind(target_uid)
    .bind(&role)
    .execute(&state.db)
    .await;

    match insert_res {
        Ok(_) => {
            tracing::info!("User '{}' added/updated user '{}' in org '{}' with role '{}'", user.username, payload.username, name, role);
            (StatusCode::OK, "Member added successfully.").into_response()
        }
        Err(e) => {
            tracing::error!("Error adding member to org {}: {}", name, e);
            (StatusCode::INTERNAL_SERVER_ERROR, "Database error adding member.").into_response()
        }
    }
}

/// PATCH /api/v1/orgs/:name/members/:username - Change a member's role
pub async fn update_org_member_role_handler(
    State(state): State<Arc<AppState>>,
    Path((name, target_username)): Path<(String, String)>,
    user: AuthenticatedUser,
    Json(payload): Json<UpdateOrgMemberRequest>,
) -> impl IntoResponse {
    let org_id: Option<i64> = sqlx::query_scalar("SELECT id FROM organizations WHERE LOWER(name) = LOWER($1)")
        .bind(&name)
        .fetch_optional(&state.db)
        .await
        .unwrap_or(None);

    let org_id = match org_id {
        Some(id) => id,
        None => return (StatusCode::NOT_FOUND, "Organization not found.").into_response(),
    };

    let new_role = payload.role.to_lowercase();
    if !VALID_ORG_ROLES.contains(&new_role.as_str()) {
        return (StatusCode::BAD_REQUEST, "Invalid role. Must be 'owner', 'admin', 'maintainer', or 'member'.").into_response();
    }

    let caller_role = get_user_org_role(&state.db, org_id, user.id).await;
    let is_owner = user.is_admin() || caller_role.as_deref() == Some("owner");

    if !is_owner {
        return (StatusCode::FORBIDDEN, "Only organization owners can modify member roles.").into_response();
    }

    let target_user: Option<i64> = sqlx::query_scalar("SELECT id FROM users WHERE LOWER(username) = LOWER($1)")
        .bind(&target_username)
        .fetch_optional(&state.db)
        .await
        .unwrap_or(None);

    let target_uid = match target_user {
        Some(id) => id,
        None => return (StatusCode::NOT_FOUND, "Target user not found.").into_response(),
    };

    let target_cur_role = get_user_org_role(&state.db, org_id, target_uid).await;
    if target_cur_role.is_none() {
        return (StatusCode::NOT_FOUND, "User is not a member of this organization.").into_response();
    }

    // If target was owner and is being demoted, ensure at least one owner remains
    if target_cur_role.as_deref() == Some("owner") && new_role != "owner" {
        let owner_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM organization_members WHERE org_id = $1 AND role = 'owner'")
            .bind(org_id)
            .fetch_one(&state.db)
            .await
            .unwrap_or(0);
        if owner_count <= 1 {
            return (StatusCode::BAD_REQUEST, "Cannot demote the last owner of an organization.").into_response();
        }
    }

    let update_res = sqlx::query("UPDATE organization_members SET role = $1 WHERE org_id = $2 AND user_id = $3")
        .bind(&new_role)
        .bind(org_id)
        .bind(target_uid)
        .execute(&state.db)
        .await;

    match update_res {
        Ok(_) => {
            tracing::info!("User '{}' updated role of '{}' in org '{}' to '{}'", user.username, target_username, name, new_role);
            (StatusCode::OK, "Member role updated successfully.").into_response()
        }
        Err(e) => {
            tracing::error!("Error updating member role: {}", e);
            (StatusCode::INTERNAL_SERVER_ERROR, "Database error updating member role.").into_response()
        }
    }
}

/// DELETE /api/v1/orgs/:name/members/:username - Remove a member or leave organization
pub async fn remove_org_member_handler(
    State(state): State<Arc<AppState>>,
    Path((name, target_username)): Path<(String, String)>,
    user: AuthenticatedUser,
) -> impl IntoResponse {
    let org_id: Option<i64> = sqlx::query_scalar("SELECT id FROM organizations WHERE LOWER(name) = LOWER($1)")
        .bind(&name)
        .fetch_optional(&state.db)
        .await
        .unwrap_or(None);

    let org_id = match org_id {
        Some(id) => id,
        None => return (StatusCode::NOT_FOUND, "Organization not found.").into_response(),
    };

    let target_user: Option<i64> = sqlx::query_scalar("SELECT id FROM users WHERE LOWER(username) = LOWER($1)")
        .bind(&target_username)
        .fetch_optional(&state.db)
        .await
        .unwrap_or(None);

    let target_uid = match target_user {
        Some(id) => id,
        None => return (StatusCode::NOT_FOUND, "Target user not found.").into_response(),
    };

    let target_role = match get_user_org_role(&state.db, org_id, target_uid).await {
        Some(r) => r,
        None => return (StatusCode::NOT_FOUND, "User is not a member of this organization.").into_response(),
    };

    let caller_role = get_user_org_role(&state.db, org_id, user.id).await;
    let is_self = user.id == target_uid;
    let is_owner = user.is_admin() || caller_role.as_deref() == Some("owner");
    let is_admin = is_owner || caller_role.as_deref() == Some("admin");

    if !is_self && !is_admin {
        return (StatusCode::FORBIDDEN, "Permission denied to remove this member.").into_response();
    }

    // Admins cannot remove owners
    if !is_owner && target_role == "owner" {
        return (StatusCode::FORBIDDEN, "Admins cannot remove organization owners.").into_response();
    }

    // If target is an owner, prevent removing if they are the last owner
    if target_role == "owner" {
        let owner_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM organization_members WHERE org_id = $1 AND role = 'owner'")
            .bind(org_id)
            .fetch_one(&state.db)
            .await
            .unwrap_or(0);
        if owner_count <= 1 {
            return (StatusCode::BAD_REQUEST, "Cannot remove the last owner of an organization.").into_response();
        }
    }

    let delete_res = sqlx::query("DELETE FROM organization_members WHERE org_id = $1 AND user_id = $2")
        .bind(org_id)
        .bind(target_uid)
        .execute(&state.db)
        .await;

    match delete_res {
        Ok(_) => {
            tracing::info!("User '{}' removed from org '{}'", target_username, name);
            (StatusCode::OK, "Member removed successfully.").into_response()
        }
        Err(e) => {
            tracing::error!("Error removing member: {}", e);
            (StatusCode::INTERNAL_SERVER_ERROR, "Database error removing member.").into_response()
        }
    }
}

/// GET /api/v1/orgs/:name/tokens - List CI/CD robot tokens for an organization
pub async fn list_org_tokens_handler(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
    user: AuthenticatedUser,
) -> impl IntoResponse {
    let org_id: Option<i64> = sqlx::query_scalar("SELECT id FROM organizations WHERE LOWER(name) = LOWER($1)")
        .bind(&name)
        .fetch_optional(&state.db)
        .await
        .unwrap_or(None);

    let org_id = match org_id {
        Some(id) => id,
        None => return (StatusCode::NOT_FOUND, "Organization not found.").into_response(),
    };

    let caller_role = get_user_org_role(&state.db, org_id, user.id).await;
    let is_authorized = user.is_admin() || caller_role.as_deref() == Some("owner") || caller_role.as_deref() == Some("admin");
    if !is_authorized {
        return (StatusCode::FORBIDDEN, "Only organization owners or admins can manage organization tokens.").into_response();
    }

    let rows = sqlx::query_as::<_, OrgTokenListItem>(
        "SELECT id, name, token_prefix, scopes, expires_at, last_used_at, created_at
         FROM organization_tokens
         WHERE org_id = $1
         ORDER BY created_at DESC"
    )
    .bind(org_id)
    .fetch_all(&state.db)
    .await;

    match rows {
        Ok(items) => {
            let res: Vec<OrgTokenDisplay> = items.into_iter().map(|item| {
                let scopes = crate::utils::parse_json_strings(&item.scopes);
                OrgTokenDisplay {
                    id: item.id,
                    name: item.name,
                    token_prefix: item.token_prefix,
                    scopes,
                    expires_at: item.expires_at,
                    last_used_at: item.last_used_at,
                    created_at: item.created_at,
                }
            }).collect();
            Json(res).into_response()
        }
        Err(e) => {
            tracing::error!("Error listing org tokens: {}", e);
            (StatusCode::INTERNAL_SERVER_ERROR, "Database error listing organization tokens.").into_response()
        }
    }
}

/// POST /api/v1/orgs/:name/tokens - Create a new CI/CD robot token for an organization
pub async fn create_org_token_handler(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
    user: AuthenticatedUser,
    Json(payload): Json<CreateOrgTokenRequest>,
) -> impl IntoResponse {
    let org_row: Option<(i64, String)> = sqlx::query_as("SELECT id, name FROM organizations WHERE LOWER(name) = LOWER($1)")
        .bind(&name)
        .fetch_optional(&state.db)
        .await
        .unwrap_or(None);

    let (org_id, org_name) = match org_row {
        Some(r) => r,
        None => return (StatusCode::NOT_FOUND, "Organization not found.").into_response(),
    };

    let caller_role = get_user_org_role(&state.db, org_id, user.id).await;
    let is_authorized = user.is_admin() || caller_role.as_deref() == Some("owner") || caller_role.as_deref() == Some("admin");
    if !is_authorized {
        return (StatusCode::FORBIDDEN, "Only organization owners or admins can create organization tokens.").into_response();
    }

    let random_str: String = rand::thread_rng()
        .sample_iter(&Alphanumeric)
        .take(32)
        .map(char::from)
        .collect();
    let raw_token = format!("pkgd_org_{}", random_str);
    let token_prefix = raw_token[..13].to_string(); // e.g. "pkgd_org_a1b2"
    let token_hash = crate::utils::hash_token(&raw_token);
    let id = format!("{:x}", md5::compute(format!("{}:{}", org_id, random_str)));

    let valid_scopes = if payload.scopes.is_empty() {
        vec!["publish".to_string()]
    } else {
        payload.scopes
            .into_iter()
            .filter(|s| VALID_SCOPES.contains(&s.as_str()))
            .collect()
    };
    let scopes_json = serde_json::to_string(&valid_scopes).unwrap_or_else(|_| "[]".to_string());

    let expires_at = payload.expires_in_days.map(|days| {
        chrono::Utc::now().naive_utc() + chrono::Duration::days(days)
    });

    let token_name = if payload.name.trim().is_empty() {
        "CI Token".to_string()
    } else {
        payload.name.trim().to_string()
    };

    let row_res: Result<(String, String, String, Option<chrono::NaiveDateTime>, chrono::NaiveDateTime), _> = sqlx::query_as(
        "INSERT INTO organization_tokens (id, org_id, name, token_prefix, token_hash, scopes, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         RETURNING id, name, token_prefix, expires_at, created_at"
    )
    .bind(&id)
    .bind(org_id)
    .bind(&token_name)
    .bind(&token_prefix)
    .bind(&token_hash)
    .bind(&scopes_json)
    .bind(expires_at)
    .fetch_one(&state.db)
    .await;

    match row_res {
        Ok((id, name, token_prefix, expires_at, created_at)) => {
            tracing::info!("Created org token '{}' for organization '{}'", name, org_name);
            (StatusCode::CREATED, Json(OrgTokenResponse {
                id,
                org_name,
                name,
                token: raw_token,
                token_prefix,
                scopes: valid_scopes,
                expires_at,
                created_at,
            })).into_response()
        }
        Err(e) => {
            tracing::error!("Error creating org token: {}", e);
            (StatusCode::INTERNAL_SERVER_ERROR, "Database error creating organization token.").into_response()
        }
    }
}

/// DELETE /api/v1/orgs/:name/tokens/:id - Revoke an organization token
pub async fn revoke_org_token_handler(
    State(state): State<Arc<AppState>>,
    Path((name, token_id)): Path<(String, String)>,
    user: AuthenticatedUser,
) -> impl IntoResponse {
    let org_id: Option<i64> = sqlx::query_scalar("SELECT id FROM organizations WHERE LOWER(name) = LOWER($1)")
        .bind(&name)
        .fetch_optional(&state.db)
        .await
        .unwrap_or(None);

    let org_id = match org_id {
        Some(id) => id,
        None => return (StatusCode::NOT_FOUND, "Organization not found.").into_response(),
    };

    let caller_role = get_user_org_role(&state.db, org_id, user.id).await;
    let is_authorized = user.is_admin() || caller_role.as_deref() == Some("owner") || caller_role.as_deref() == Some("admin");
    if !is_authorized {
        return (StatusCode::FORBIDDEN, "Only organization owners or admins can revoke organization tokens.").into_response();
    }

    let delete_res = sqlx::query("DELETE FROM organization_tokens WHERE id = $1 AND org_id = $2")
        .bind(&token_id)
        .bind(org_id)
        .execute(&state.db)
        .await;

    match delete_res {
        Ok(r) if r.rows_affected() > 0 => {
            (StatusCode::OK, "Organization token revoked successfully.").into_response()
        }
        Ok(_) => {
            (StatusCode::NOT_FOUND, "Token not found.").into_response()
        }
        Err(e) => {
            tracing::error!("Error revoking org token: {}", e);
            (StatusCode::INTERNAL_SERVER_ERROR, "Database error revoking token.").into_response()
        }
    }
}

/// GET /api/v1/orgs/:name/webhooks
pub async fn list_org_webhooks_handler(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
    user: AuthenticatedUser,
) -> impl IntoResponse {
    let org_id: Option<i64> = sqlx::query_scalar("SELECT id FROM organizations WHERE LOWER(name) = LOWER($1)")
        .bind(&name)
        .fetch_optional(&state.db)
        .await
        .unwrap_or(None);

    let org_id = match org_id {
        Some(id) => id,
        None => return (StatusCode::NOT_FOUND, "Organization not found.").into_response(),
    };

    let caller_role = get_user_org_role(&state.db, org_id, user.id).await;
    let is_authorized = user.is_admin() || caller_role.as_deref() == Some("owner") || caller_role.as_deref() == Some("admin");
    if !is_authorized {
        return (StatusCode::FORBIDDEN, "Only organization owners or admins can manage webhooks.").into_response();
    }

    let rows: Vec<(i64, String, String, chrono::NaiveDateTime)> = sqlx::query_as(
        "SELECT id, url, events, created_at FROM webhooks WHERE org_id = $1 ORDER BY created_at DESC"
    )
    .bind(org_id)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();

    let list: Vec<crate::models::WebhookDisplay> = rows
        .into_iter()
        .map(|(id, url, events_str, created_at)| crate::models::WebhookDisplay {
            id,
            url,
            events: crate::utils::parse_json_strings(&events_str),
            created_at,
        })
        .collect();

    Json(list).into_response()
}

/// POST /api/v1/orgs/:name/webhooks
pub async fn create_org_webhook_handler(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
    user: AuthenticatedUser,
    Json(payload): Json<crate::models::CreateWebhookRequest>,
) -> impl IntoResponse {
    let org_id: Option<i64> = sqlx::query_scalar("SELECT id FROM organizations WHERE LOWER(name) = LOWER($1)")
        .bind(&name)
        .fetch_optional(&state.db)
        .await
        .unwrap_or(None);

    let org_id = match org_id {
        Some(id) => id,
        None => return (StatusCode::NOT_FOUND, "Organization not found.").into_response(),
    };

    let caller_role = get_user_org_role(&state.db, org_id, user.id).await;
    let is_authorized = user.is_admin() || caller_role.as_deref() == Some("owner") || caller_role.as_deref() == Some("admin");
    if !is_authorized {
        return (StatusCode::FORBIDDEN, "Only organization owners or admins can create webhooks.").into_response();
    }

    let url = payload.url.trim().to_string();
    if !url.starts_with("https://") && !url.starts_with("http://") {
        return (StatusCode::BAD_REQUEST, "Webhook URL must start with http:// or https://").into_response();
    }

    let valid_events: Vec<String> = if payload.events.is_empty() {
        vec!["publish".to_string(), "yank".to_string(), "transfer".to_string()]
    } else {
        payload
            .events
            .into_iter()
            .filter(|e| e == "*" || crate::models::VALID_WEBHOOK_EVENTS.contains(&e.as_str()))
            .collect()
    };
    let events_json = serde_json::to_string(&valid_events).unwrap_or_else(|_| "[]".to_string());

    let row_res: Result<(i64, chrono::NaiveDateTime), _> = sqlx::query_as(
        "INSERT INTO webhooks (org_id, url, events, secret, created_by)
         VALUES ($1, $2, $3, $4, $5)
         RETURNING id, created_at"
    )
    .bind(org_id)
    .bind(&url)
    .bind(&events_json)
    .bind(payload.secret.as_deref())
    .bind(user.id)
    .fetch_one(&state.db)
    .await;

    match row_res {
        Ok((id, created_at)) => (StatusCode::CREATED, Json(crate::models::WebhookDisplay {
            id,
            url,
            events: valid_events,
            created_at,
        })).into_response(),
        Err(e) => {
            tracing::error!("Error creating org webhook: {}", e);
            (StatusCode::INTERNAL_SERVER_ERROR, "Database error creating webhook.").into_response()
        }
    }
}

/// DELETE /api/v1/orgs/:name/webhooks/:id
pub async fn delete_org_webhook_handler(
    State(state): State<Arc<AppState>>,
    Path((name, webhook_id)): Path<(String, i64)>,
    user: AuthenticatedUser,
) -> impl IntoResponse {
    let org_id: Option<i64> = sqlx::query_scalar("SELECT id FROM organizations WHERE LOWER(name) = LOWER($1)")
        .bind(&name)
        .fetch_optional(&state.db)
        .await
        .unwrap_or(None);

    let org_id = match org_id {
        Some(id) => id,
        None => return (StatusCode::NOT_FOUND, "Organization not found.").into_response(),
    };

    let caller_role = get_user_org_role(&state.db, org_id, user.id).await;
    let is_authorized = user.is_admin() || caller_role.as_deref() == Some("owner") || caller_role.as_deref() == Some("admin");
    if !is_authorized {
        return (StatusCode::FORBIDDEN, "Only organization owners or admins can delete webhooks.").into_response();
    }

    let res = sqlx::query("DELETE FROM webhooks WHERE id = $1 AND org_id = $2")
        .bind(webhook_id)
        .bind(org_id)
        .execute(&state.db)
        .await;

    match res {
        Ok(r) if r.rows_affected() > 0 => (StatusCode::OK, "Webhook deleted.").into_response(),
        Ok(_) => (StatusCode::NOT_FOUND, "Webhook not found.").into_response(),
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "Database error deleting webhook.").into_response(),
    }
}
