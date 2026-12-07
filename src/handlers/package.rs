use axum::{
    extract::{Multipart, Path, State, Query},
    http::{StatusCode, Method},
    response::{IntoResponse, Response},
    Json,
};
use std::sync::Arc;
use crate::state::{AppState, AuthenticatedUser, OptionalAuthenticatedUser};
use crate::models::{PackageManifest, SearchParams, AuthorKeysResponse, PublicKeyEntry, PackageChannel};
use crate::error::ApiError;
use crate::utils::{
    atomic_write_file, file_map_key, get_all_versions, is_valid_filename,
    is_valid_package_name, should_replace_manifest, split_package_name,
};
use crate::scanner::scan_package;

async fn check_package_safety(state: &AppState, name: &str) -> Result<(), ApiError> {
    let safety: Option<String> = sqlx::query_scalar("SELECT safety_status FROM packages WHERE name = $1")
        .bind(name)
        .fetch_optional(&state.db)
        .await
        .map_err(|e| ApiError::InternalError(e.to_string()))?;

    if safety.as_deref() == Some("malware") {
        return Err(ApiError::Forbidden(
            "This package has been blocked due to malware detection.".to_string(),
        ));
    }
    Ok(())
}

async fn verify_version_access(
    state: &AppState,
    user: Option<&AuthenticatedUser>,
    pkg_name: &str,
    version: &str,
) -> Result<(), ApiError> {
    let channels: Vec<(String, String, i64)> = sqlx::query_as(
        "SELECT visibility, enrollment_mode, id FROM package_channels WHERE package_id = $1 AND target_version = $2"
    )
    .bind(pkg_name)
    .bind(version)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();

    if channels.is_empty() {
        return Ok(());
    }

    let has_public_open = channels
        .iter()
        .any(|(vis, enr, _)| vis == "public" && enr == "open");
    if has_public_open {
        return Ok(());
    }

    let u = user.ok_or_else(|| {
        ApiError::Forbidden("Authentication required to access this release channel.".to_string())
    })?;

    let is_owner = crate::handlers::channels::is_package_owner(state, u, pkg_name)
        .await
        .unwrap_or(false);
    if is_owner {
        return Ok(());
    }

    let channel_ids: Vec<i64> = channels.iter().map(|(_, _, id)| *id).collect();
    let is_approved: bool = sqlx::query_scalar(
        "SELECT EXISTS(
             SELECT 1 FROM channel_memberships
             WHERE channel_id = ANY($1) AND user_id = $2 AND status = 'approved'
         )"
    )
    .bind(&channel_ids)
    .bind(u.id)
    .fetch_one(&state.db)
    .await
    .unwrap_or(false);

    if is_approved {
        return Ok(());
    }

    Err(ApiError::Forbidden(
        "Access to this release channel is restricted to approved testers.".to_string(),
    ))
}

#[derive(serde::Deserialize, Default, Clone, Debug)]
pub struct ChannelQueryParams {
    pub channel: Option<String>,
    pub client_id: Option<String>,
}

pub async fn package_api_handler(
    State(state): State<Arc<AppState>>,
    method: Method,
    OptionalAuthenticatedUser(user): OptionalAuthenticatedUser,
    Query(query): Query<ChannelQueryParams>,
    Path(path): Path<String>,
) -> Result<Response, ApiError> {
    tracing::debug!("Package API request: method={}, path='{}'", method, path);
    // Dispatch based on path and method
    
    // 1. Download: "@cvrf/router/1.0.0/download" or "router/1.0.0/download"
    if path.ends_with("/download") {
        let trimmed_path = &path[..path.len() - 9]; // Remove "/download"
        if let Some(idx) = trimmed_path.rfind('/') {
             let name = &trimmed_path[..idx];
             let version = &trimmed_path[idx+1..];
             
             return package_version_download_handler(State(state), OptionalAuthenticatedUser(user), Path((name.to_string(), version.to_string()))).await;
        }
    }

    // 2. Versions: "@cvrf/router/versions" or "router/versions"
    if path.ends_with("/versions") {
        let name = &path[..path.len() - 9]; // Remove "/versions"
        return package_versions_list_api_handler(
            State(state),
            OptionalAuthenticatedUser(user),
            Path(name.to_string()),
        )
        .await
        .map(|j| j.into_response());
    }

    // 3. Delete: DELETE "@cvrf/router" or "router"
    if method == Method::DELETE {
        let user = user.ok_or_else(|| ApiError::Unauthorized("Missing or invalid token.".to_string()))?;
        return delete_package_handler(State(state), user, Path(path)).await.map(|r| r.into_response());
    }

    // 4. Specific Version Manifest: "@cvrf/router/1.0.0" or "router/1.0.0"
    if let Some(idx) = path.rfind('/') {
        let potential_version = &path[idx+1..];
        let is_namespaced_only = path.starts_with('@') && path.chars().filter(|&c| c == '/').count() == 1;
        
        if !is_namespaced_only && semver::Version::parse(potential_version).is_ok() {
            let name = &path[..idx];
            return package_version_api_handler(
                State(state),
                OptionalAuthenticatedUser(user),
                Path((name.to_string(), potential_version.to_string())),
            )
            .await;
        }
    }

    // 5. Latest Manifest: "@cvrf/router" or "router"
    package_latest_api_handler(State(state), OptionalAuthenticatedUser(user), Query(query), Path(path)).await
}

pub async fn package_versions_list_api_handler(
    State(state): State<Arc<AppState>>,
    OptionalAuthenticatedUser(user): OptionalAuthenticatedUser,
    Path(name): Path<String>,
) -> Result<Json<Vec<String>>, ApiError> {
    if !is_valid_package_name(&name) {
        return Err(ApiError::NotFound("Package not found.".to_string()));
    }
    check_package_safety(&state, &name).await?;

    let name_for_fs = name.clone();
    let all_versions = tokio::task::spawn_blocking(move || get_all_versions(&name_for_fs))
        .await
        .map_err(|e| ApiError::InternalError(e.to_string()))?;

    if all_versions.is_empty() {
        return Err(ApiError::NotFound("Package not found.".to_string()));
    }

    let yanked: Vec<String> = sqlx::query_scalar(
        "SELECT version FROM package_yanks WHERE package_name = $1"
    )
    .bind(&name)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();

    let mut visible = Vec::new();
    for ver in all_versions {
        if yanked.contains(&ver) {
            continue;
        }
        if verify_version_access(&state, user.as_ref(), &name, &ver).await.is_ok() {
            visible.push(ver);
        }
    }

    if visible.is_empty() {
        return Err(ApiError::NotFound("No accessible versions found.".to_string()));
    }
    Ok(Json(visible))
}


pub async fn package_version_download_handler(
    State(state): State<Arc<AppState>>,
    OptionalAuthenticatedUser(user): OptionalAuthenticatedUser,
    Path((name, version)): Path<(String, String)>,
) -> Result<Response, ApiError> {
    if !is_valid_package_name(&name) || semver::Version::parse(&version).is_err() {
        return Err(ApiError::NotFound("Package or version not found.".to_string()));
    }

    let (namespace, pkg_name) = split_package_name(&name);
    check_package_safety(&state, &name).await?;
    verify_version_access(&state, user.as_ref(), &name, &version).await?;

    let ns_clone = namespace.clone();
    let pkg_clone = pkg_name.clone();
    let ver_clone = version.clone();
    let (actual_filename, file_bytes) = tokio::task::spawn_blocking(move || -> Result<(String, Vec<u8>), ApiError> {
        let storage_root = std::fs::canonicalize("./storage/packages")
            .unwrap_or_else(|_| std::path::PathBuf::from("./storage/packages"));
        let version_dir = format!("./storage/packages/{}/{}/{}", ns_clone, pkg_clone, ver_clone);
        let canonical_version_dir = std::path::Path::new(&version_dir)
            .canonicalize()
            .map_err(|_| ApiError::NotFound("Package version not found.".to_string()))?;

        if !canonical_version_dir.starts_with(&storage_root) {
            return Err(ApiError::NotFound("Package version not found.".to_string()));
        }

        let mut target_file_path = None;
        let mut actual_filename = String::new();

        if let Ok(entries) = std::fs::read_dir(&canonical_version_dir) {
            for entry in entries.filter_map(Result::ok) {
                let fname = entry.file_name().to_string_lossy().to_string();
                if fname.ends_with(".tar.gz") {
                    target_file_path = Some(entry.path());
                    actual_filename = fname;
                    break;
                }
            }
        }

        let pkg_path = target_file_path
            .ok_or_else(|| ApiError::NotFound("Package archive not found.".to_string()))?;
        let file_bytes = std::fs::read(pkg_path)?;
        Ok((actual_filename, file_bytes))
    })
    .await
    .map_err(|e| ApiError::InternalError(e.to_string()))??;

    sqlx::query(
        "INSERT INTO packages (name, namespace, package_name, downloads)
         VALUES ($1, $2, $3, 1)
         ON CONFLICT(name) DO UPDATE SET downloads = COALESCE(packages.downloads, 0) + 1"
    )
        .bind(&name)
        .bind(&namespace)
        .bind(&pkg_name)
        .execute(&state.db)
        .await
        .map_err(|e| ApiError::InternalError(e.to_string()))?;

    // Serve it back using the real, dynamic filename!
    let headers = [
        ("content-type", "application/gzip"),
        ("content-disposition", &format!("attachment; filename=\"{}\"", actual_filename)),
    ];

    Ok((headers, file_bytes).into_response())
}

pub async fn publish_handler(
    State(state): State<Arc<AppState>>,
    user: AuthenticatedUser,
    mut multipart: Multipart,
) -> Result<impl IntoResponse, StatusCode> {
    if !user.has_scope("publish") {
        tracing::warn!("User {} tried to publish without 'publish' scope", user.username);
        return Err(StatusCode::FORBIDDEN);
    }

    tracing::info!("User {} is attempting to publish...", user.username);

    let mut manifest_json = None;
    let mut file_bytes = None;
    let mut filename = None;
    let mut channel_name = None;

    while let Some(field) = multipart.next_field().await.map_err(|_| StatusCode::BAD_REQUEST)? {
        let name = field.name().unwrap_or("").to_string();

        if name == "manifest" {
            let text = field.text().await.map_err(|_| StatusCode::BAD_REQUEST)?;
            manifest_json = Some(text);
        } else if name == "tarball" {
            filename = field.file_name().map(|s| s.to_string());
            let data = field.bytes().await.map_err(|_| StatusCode::BAD_REQUEST)?;
            file_bytes = Some(data);
        } else if name == "channel" {
            let text = field.text().await.map_err(|_| StatusCode::BAD_REQUEST)?;
            let text = text.trim().to_lowercase();
            if !text.is_empty() {
                channel_name = Some(text);
            }
        }
    }

    if let (Some(manifest_str), Some(bytes)) = (manifest_json, file_bytes) {
        let mut manifest: PackageManifest = serde_json::from_str(&manifest_str)
            .map_err(|e| {
                tracing::error!("Failed to parse manifest: {}", e);
                StatusCode::BAD_REQUEST
            })?;

        if !is_valid_package_name(&manifest.name) {
            tracing::warn!("User {} tried to publish with invalid package name '{}'", user.username, manifest.name);
            return Err(StatusCode::BAD_REQUEST);
        }

        if semver::Version::parse(&manifest.version).is_err() {
            tracing::warn!("User {} tried to publish with invalid semver '{}'", user.username, manifest.version);
            return Err(StatusCode::BAD_REQUEST);
        }

        // Auto-namespace unscoped package names to @username (or @org if using an org token)
        // Explicit @global/<pkg> stays in @global (for staff/verified).
        let auto_prefix_ns: Option<String> = if !manifest.name.starts_with('@') {
            let ns_slug = if user.org_id.is_some() {
                user.username.trim_start_matches("org:").to_string()
            } else {
                user.username.clone()
            };
            manifest.name = format!("@{}/{}", ns_slug, manifest.name);
            Some(ns_slug)
        } else {
            None
        };

        let (namespace, pkg_name) = split_package_name(&manifest.name);

        // Authorization: User must own the namespace
        // Rule:
        // 1. Every user owns @username.
        // 2. Staff/verified can publish to @global.
        // 3. Organization members with owner/admin/maintainer or org token can publish to @orgname.
        let user_namespace = format!("@{}", user.username);
        let mut org_id_opt: Option<i64> = None;

        if namespace == user_namespace {
            // Authorized personal namespace
        } else if namespace == "@global" {
            if user.tier != "staff" && user.tier != "verified" && !user.is_admin() {
                tracing::warn!("User {} tried to publish to @global but is not authorized.", user.username);
                return Err(StatusCode::FORBIDDEN);
            }
        } else if let Some(org_slug) = namespace.strip_prefix('@') {
            let org_id: Option<i64> = sqlx::query_scalar("SELECT id FROM organizations WHERE LOWER(name) = LOWER($1)")
                .bind(org_slug)
                .fetch_optional(&state.db)
                .await
                .map_err(|e| {
                    tracing::error!("Database error checking org: {}", e);
                    StatusCode::INTERNAL_SERVER_ERROR
                })?;

            if let Some(oid) = org_id {
                let mut authorized = false;
                if user.is_admin() || user.org_id == Some(oid) {
                    authorized = true;
                } else {
                    let role: Option<String> = sqlx::query_scalar(
                        "SELECT role FROM organization_members WHERE org_id = $1 AND user_id = $2"
                    )
                    .bind(oid)
                    .bind(user.id)
                    .fetch_optional(&state.db)
                    .await
                    .unwrap_or(None);

                    if let Some(r) = role
                        && (r == "owner" || r == "admin" || r == "maintainer") {
                            authorized = true;
                        }
                }

                if !authorized {
                    tracing::warn!("User {} unauthorized to publish to organization namespace '{}'", user.username, namespace);
                    return Err(StatusCode::FORBIDDEN);
                }
                org_id_opt = Some(oid);
            } else {
                tracing::warn!("User {} tried to publish to non-existent or unauthorized namespace '{}'", user.username, namespace);
                return Err(StatusCode::FORBIDDEN);
            }
        } else {
            tracing::warn!("User {} tried to publish to unauthorized namespace '{}'", user.username, namespace);
            return Err(StatusCode::FORBIDDEN);
        }

        // Restricted name check: only staff/admins or authorized @pkgd org publishers can use "pkgd" in package names
        let is_authorized_pkgd_org = org_id_opt.is_some() && (namespace.eq_ignore_ascii_case("@pkgd") || namespace.to_lowercase().starts_with("@pkgd-"));
        if manifest.name.to_lowercase().contains("pkgd") && !user.is_admin() && !is_authorized_pkgd_org {
             tracing::warn!("User {} tried to publish package with restricted name '{}'", user.username, manifest.name);
             return Err(StatusCode::FORBIDDEN);
        }

        // Malware scan before processing (offloaded to blocking pool to avoid starving Tokio workers)
        let bytes_for_scan = bytes.clone();
        let scan_result = tokio::task::spawn_blocking(move || scan_package(&bytes_for_scan))
            .await
            .map_err(|e| {
                tracing::error!("Malware scan task failed: {}", e);
                StatusCode::INTERNAL_SERVER_ERROR
            })?;
        let safety_status = if scan_result.is_clean {
            "safe"
        } else if scan_result.threats.iter().any(|t| t.to_lowercase().contains("malware") || t.to_lowercase().contains("eicar")) {
            "malware"
        } else {
            "unsure"
        };

        if safety_status == "malware" {
            tracing::error!("CRITICAL: Malware detected in upload from user {}. Suspending user and blocking package.", user.username);
            
            // Suspend the user
            let _ = sqlx::query("UPDATE users SET is_suspended = TRUE WHERE id = $1")
                .bind(user.id)
                .execute(&state.db)
                .await;

            return Err(StatusCode::FORBIDDEN);
        }

        let owner: Option<(Option<i64>, Option<i64>)> = sqlx::query_as(
            "SELECT user_id, org_id FROM package_owners WHERE package_name = $1 AND namespace = $2"
        )
        .bind(&pkg_name)
        .bind(&namespace)
        .fetch_optional(&state.db)
        .await
        .map_err(|e| {
            tracing::error!("Database error (owner check): {}", e);
            StatusCode::INTERNAL_SERVER_ERROR
        })?;

        if let Some((owner_uid, owner_oid)) = owner {
            if let Some(oid) = owner_oid {
                // Org-owned package: check if user is authorized for this org
                let mut authorized = false;
                if user.is_admin() || user.org_id == Some(oid) {
                    authorized = true;
                } else {
                    let role: Option<String> = sqlx::query_scalar(
                        "SELECT role FROM organization_members WHERE org_id = $1 AND user_id = $2"
                    )
                    .bind(oid)
                    .bind(user.id)
                    .fetch_optional(&state.db)
                    .await
                    .unwrap_or(None);

                    if let Some(r) = role
                        && (r == "owner" || r == "admin" || r == "maintainer") {
                            authorized = true;
                        }
                }
                if !authorized {
                    tracing::warn!("User {} tried to publish org package '{}' without permission", user.username, manifest.name);
                    return Err(StatusCode::FORBIDDEN);
                }
            } else if let Some(uid) = owner_uid {
                let org_authorized = org_id_opt.is_some();
                if uid != user.id && !user.is_admin() && !org_authorized {
                    tracing::warn!("User {} tried to publish '{}' which they do not own!", user.username, manifest.name);
                    return Err(StatusCode::FORBIDDEN);
                }
            }
        } else {
            let publisher_uid = if user.id > 0 { Some(user.id) } else { None };
            sqlx::query("INSERT INTO package_owners (package_name, namespace, user_id, org_id) VALUES ($1, $2, $3, $4)")
                .bind(&pkg_name)
                .bind(&namespace)
                .bind(publisher_uid)
                .bind(org_id_opt)
                .execute(&state.db)
                .await
                .map_err(|e| {
                    tracing::error!("Database error (owner insert): {}", e);
                    StatusCode::INTERNAL_SERVER_ERROR
                })?;
            tracing::info!("Claimed ownership of new package '{}' (org: {:?}, user: {:?})", manifest.name, org_id_opt, publisher_uid);
        }

        // Acquire per-package lock to serialize concurrent multi-arch merges & manifest writes
        let pkg_lock = state.lock_package(&manifest.name).await;
        let _pkg_guard = pkg_lock.lock().await;

        sqlx::query("INSERT INTO packages (name, namespace, package_name, safety_status) VALUES ($1, $2, $3, $4) ON CONFLICT(name) DO UPDATE SET updated_at = CURRENT_TIMESTAMP, safety_status = $4, namespace = $2, package_name = $3")
            .bind(&manifest.name)
            .bind(&namespace)
            .bind(&pkg_name)
            .bind(safety_status)
            .execute(&state.db)
            .await
            .map_err(|e| {
                tracing::error!("Database error (package upsert): {}", e);
                StatusCode::INTERNAL_SERVER_ERROR
            })?;

        // Save the tarball with its original filename (important for multi-arch)
        let raw_save_filename = match filename {
            Some(f) if is_valid_filename(&f) => f,
            _ => format!("{}-{}.tar.gz", manifest.name.replace('/', "_"), manifest.version),
        };
        let save_filename = match &auto_prefix_ns {
            Some(ns_slug) if !raw_save_filename.starts_with('@') => {
                format!("@{}_{}", ns_slug, raw_save_filename)
            }
            _ => raw_save_filename,
        };

        let pkg_dir = format!("./storage/packages/{}/{}/{}", namespace, pkg_name, manifest.version);
        let manifest_path = format!("{}/package.json", pkg_dir);
        let full_save_path = format!("{}/{}", pkg_dir, save_filename);

        let pkg_dir_fs = pkg_dir.clone();
        let manifest_path_fs = manifest_path.clone();
        let full_save_path_fs = full_save_path.clone();
        let incoming_manifest = manifest.clone();
        let bytes_for_write = bytes.clone();

        manifest = tokio::task::spawn_blocking(move || -> Result<PackageManifest, StatusCode> {
            let mut merged_manifest = incoming_manifest;
            if std::path::Path::new(&manifest_path_fs).exists() {
                tracing::info!(
                    "Version {} of {} already exists. Merging targets...",
                    merged_manifest.version,
                    merged_manifest.name
                );
                let existing_manifest_str = std::fs::read_to_string(&manifest_path_fs).map_err(|e| {
                    tracing::error!("File error (read existing manifest): {}", e);
                    StatusCode::INTERNAL_SERVER_ERROR
                })?;
                let mut existing_manifest: PackageManifest =
                    serde_json::from_str(&existing_manifest_str).map_err(|e| {
                        tracing::error!("JSON error (parse existing manifest): {}", e);
                        StatusCode::INTERNAL_SERVER_ERROR
                    })?;

                if let Some(new_targets) = merged_manifest.targets {
                    let targets = existing_manifest
                        .targets
                        .get_or_insert_with(std::collections::HashMap::new);
                    for (target, info) in new_targets {
                        targets.insert(target, info);
                    }
                }
                merged_manifest = existing_manifest;
            } else {
                std::fs::create_dir_all(&pkg_dir_fs).map_err(|e| {
                    tracing::error!("File error (create pkg dir): {}", e);
                    StatusCode::INTERNAL_SERVER_ERROR
                })?;
            }

            atomic_write_file(std::path::Path::new(&full_save_path_fs), &bytes_for_write).map_err(|e| {
                tracing::error!("File error (write tarball): {}", e);
                StatusCode::INTERNAL_SERVER_ERROR
            })?;

            let updated_json = serde_json::to_string_pretty(&merged_manifest).map_err(|e| {
                tracing::error!("JSON error (serialize merged manifest): {}", e);
                StatusCode::INTERNAL_SERVER_ERROR
            })?;
            atomic_write_file(std::path::Path::new(&manifest_path_fs), updated_json.as_bytes()).map_err(|e| {
                tracing::error!("File error (write merged manifest): {}", e);
                StatusCode::INTERNAL_SERVER_ERROR
            })?;

            Ok(merged_manifest)
        })
        .await
        .map_err(|e| {
            tracing::error!("Publish disk task failed: {}", e);
            StatusCode::INTERNAL_SERVER_ERROR
        })??;

        // Update file map under collision-free scoped key
        {
            let mut map = state.file_map.write().await;
            map.insert(file_map_key(&namespace, &pkg_name, &save_filename), full_save_path);
        }

        // Update package_index only if candidate version >= existing semver
        {
            let mut index = state.package_index.write().await;
            if should_replace_manifest(index.get(&manifest.name), &manifest) {
                index.insert(manifest.name.clone(), manifest.clone());
            }
        }

        // Update release channels
        let target_channel = channel_name.unwrap_or_else(|| "stable".to_string());
        
        // Ensure stable channel exists for this package
        let _ = sqlx::query(
            "INSERT INTO package_channels (package_id, name, visibility, enrollment_mode, rollout_percent, target_version)
             VALUES ($1, 'stable', 'public', 'open', 100, $2)
             ON CONFLICT (package_id, name) DO NOTHING"
        )
        .bind(&manifest.name)
        .bind(&manifest.version)
        .execute(&state.db)
        .await;

        // Upsert target channel target_version
        let _ = sqlx::query(
            "INSERT INTO package_channels (package_id, name, visibility, enrollment_mode, rollout_percent, target_version)
             VALUES ($1, $2, 'public', 'open', 100, $3)
             ON CONFLICT (package_id, name) DO UPDATE SET
                target_version = $3,
                updated_at = CURRENT_TIMESTAMP"
        )
        .bind(&manifest.name)
        .bind(&target_channel)
        .bind(&manifest.version)
        .execute(&state.db)
        .await;

        crate::utils::record_audit_log(
            state.db.clone(),
            if user.id > 0 { Some(user.id) } else { None },
            &user.username,
            "package.publish",
            "package",
            format!("{}@{}", manifest.name, manifest.version),
            format!("channel={}", target_channel),
        );
        crate::utils::dispatch_webhooks(
            state.db.clone(),
            &manifest.name,
            "publish",
            &user.username,
            format!("v{} on {}", manifest.version, target_channel),
        );

        return Ok((StatusCode::CREATED, "Package published successfully!"));
    }

    Err(StatusCode::BAD_REQUEST)
}

pub async fn download_handler(
    State(state): State<Arc<AppState>>,
    OptionalAuthenticatedUser(user): OptionalAuthenticatedUser,
    Path(file): Path<String>,
) -> Result<Response, ApiError> {
    // Support both bare filename (`foo-1.0.0.tar.gz`) and scoped path (`@ns/pkg/foo-1.0.0.tar.gz`)
    let (scoped_lookup, bare_filename) = if file.contains('/') {
        let parts: Vec<&str> = file.split('/').collect();
        if parts.len() == 3
            && is_valid_filename(parts[0])
            && is_valid_filename(parts[1])
            && is_valid_filename(parts[2])
        {
            (Some(file.clone()), parts[2].to_string())
        } else {
            return Err(ApiError::NotFound("File not found.".to_string()));
        }
    } else {
        if !is_valid_filename(&file) {
            return Err(ApiError::NotFound("File not found.".to_string()));
        }
        (None, file.clone())
    };

    // Check file_map first for high-performance lookup of multi-arch files
    let path_from_map = {
        let map = state.file_map.read().await;
        if let Some(ref scoped) = scoped_lookup {
            map.get(scoped).cloned()
        } else {
            let suffix = format!("/{}", bare_filename);
            map.iter()
                .find(|(k, _)| *k == &bare_filename || k.ends_with(&suffix))
                .map(|(_, v)| v.clone())
        }
    };

    let bare_for_fs = bare_filename.clone();
    let target_path = tokio::task::spawn_blocking(move || -> Result<std::path::PathBuf, ApiError> {
        let storage_root = std::fs::canonicalize("./storage")
            .unwrap_or_else(|_| std::path::PathBuf::from("./storage"));

        if let Some(path) = path_from_map {
            let p = std::path::PathBuf::from(path);
            if let Ok(canonical) = p.canonicalize()
                && canonical.starts_with(&storage_root) && canonical.is_file() {
                    return Ok(canonical);
                }
        }

        let fallback_name = if bare_for_fs.starts_with('@') {
            bare_for_fs
                .split_once('_')
                .map(|(ns, rest)| (ns.to_string(), rest.to_string()))
        } else {
            None
        };

        // Safe search in storage/packages for a file with this filename (or post-transfer legacy filename)
        let packages_dir = storage_root.join("packages");
        if packages_dir.exists() {
            let mut stack = vec![packages_dir];
            while let Some(dir) = stack.pop() {
                if let Ok(entries) = std::fs::read_dir(dir) {
                    for entry in entries.filter_map(Result::ok) {
                        let p = entry.path();
                        if p.is_dir() {
                            stack.push(p);
                        } else {
                            let fname = p.file_name().and_then(|s| s.to_str());
                            let is_exact = fname == Some(bare_for_fs.as_str());
                            let is_transferred_match = match (&fallback_name, fname) {
                                (Some((ns, rest)), Some(f)) => {
                                    f == rest && p.to_string_lossy().contains(&format!("/{}/", ns))
                                }
                                _ => false,
                            };
                            if (is_exact || is_transferred_match)
                                && let Ok(canonical) = p.canonicalize()
                                    && canonical.starts_with(&storage_root) && canonical.is_file() {
                                        return Ok(canonical);
                                    }
                        }
                    }
                }
            }
        }
        Err(ApiError::NotFound("File not found.".to_string()))
    })
    .await
    .map_err(|e| ApiError::InternalError(e.to_string()))??;

    // Extract namespace, package name, and version from target_path:
    // path structure: ./storage/packages/<namespace>/<pkg_name>/<version>/<filename>
    let (pkg_ns, pkg_short_name, pkg_full_name, version) = {
        let comps: Vec<String> = target_path.components()
            .map(|c| c.as_os_str().to_string_lossy().to_string())
            .collect();
        if comps.len() >= 4 {
            let ver = comps[comps.len() - 2].clone();
            let pkg = comps[comps.len() - 3].clone();
            let ns = comps[comps.len() - 4].clone();
            // Prefer exact manifest.name from sibling package.json if available
            let manifest_name = match target_path.parent() {
                Some(dir) => tokio::fs::read_to_string(dir.join("package.json"))
                    .await
                    .ok()
                    .and_then(|raw| serde_json::from_str::<PackageManifest>(&raw).ok())
                    .map(|m| m.name),
                None => None,
            };
            let full = manifest_name.unwrap_or_else(|| {
                if ns.starts_with('@') {
                    format!("{}/{}", ns, pkg)
                } else {
                    pkg.clone()
                }
            });
            (ns, pkg, full, ver)
        } else {
            (String::new(), String::new(), String::new(), String::new())
        }
    };

    // Enforce malware block and release channel gating
    if !pkg_full_name.is_empty() {
        check_package_safety(&state, &pkg_full_name).await?;
        if !version.is_empty() {
            verify_version_access(&state, user.as_ref(), &pkg_full_name, &version).await?;
        }
    }

    let file_bytes = tokio::fs::read(&target_path).await?;

    // Increment download count reliably for both scoped (`@ns/pkg`) and legacy `@global` (`pkg`) rows
    if !pkg_full_name.is_empty() {
        let update_res = sqlx::query(
            "UPDATE packages
             SET downloads = COALESCE(downloads, 0) + 1
             WHERE name = $1
                OR (namespace = $2 AND package_name = $3)
                OR ($2 = '@global' AND name = $3)"
        )
        .bind(&pkg_full_name)
        .bind(&pkg_ns)
        .bind(&pkg_short_name)
        .execute(&state.db)
        .await;

        match update_res {
            Ok(r) if r.rows_affected() == 0 => {
                if let Err(e) = sqlx::query(
                    "INSERT INTO packages (name, namespace, package_name, downloads)
                     VALUES ($1, $2, $3, 1)
                     ON CONFLICT (name) DO UPDATE SET downloads = COALESCE(packages.downloads, 0) + 1"
                )
                .bind(&pkg_full_name)
                .bind(&pkg_ns)
                .bind(&pkg_short_name)
                .execute(&state.db)
                .await
                {
                    tracing::warn!("Failed to upsert download count for '{}': {}", pkg_full_name, e);
                }
            }
            Err(e) => {
                tracing::warn!("Failed to increment download count for '{}': {}", pkg_full_name, e);
            }
            Ok(_) => {}
        }
    }

    let headers = [
        ("content-type", "application/gzip"),
        ("content-disposition", &format!("attachment; filename=\"{}\"", bare_filename)),
    ];

    Ok((headers, file_bytes).into_response())
}

pub async fn package_latest_api_handler(
    State(state): State<Arc<AppState>>,
    OptionalAuthenticatedUser(user): OptionalAuthenticatedUser,
    Query(query): Query<ChannelQueryParams>,
    Path(name): Path<String>,
) -> Result<Response, ApiError> {
    if !is_valid_package_name(&name) {
        return Err(ApiError::NotFound("Package not found.".to_string()));
    }
    check_package_safety(&state, &name).await?;

    let target_channel_name = query.channel.as_deref().unwrap_or("stable");
    
    // Look up channel
    let channel_opt: Option<PackageChannel> = sqlx::query_as(
        "SELECT id, package_id, name, visibility, enrollment_mode, rollout_percent, target_version, created_at, updated_at
         FROM package_channels
         WHERE package_id = $1 AND name = $2"
    )
    .bind(&name)
    .bind(target_channel_name)
    .fetch_optional(&state.db)
    .await
    .unwrap_or(None);

    let chosen_version = if let Some(channel) = channel_opt {
        // If visibility is private: check permission
        if channel.visibility == "private" {
            let is_allowed = match &user {
                Some(u) => {
                    let is_owner = crate::handlers::channels::is_package_owner(&state, u, &name)
                        .await
                        .unwrap_or(false);
                    if is_owner {
                        true
                    } else {
                        let status: Option<String> = sqlx::query_scalar(
                            "SELECT status FROM channel_memberships WHERE channel_id = $1 AND user_id = $2"
                        )
                        .bind(channel.id)
                        .bind(u.id)
                        .fetch_optional(&state.db)
                        .await
                        .unwrap_or(None);
                        status.as_deref() == Some("approved")
                    }
                }
                None => false,
            };

            if !is_allowed {
                return Err(ApiError::NotFound("Package or channel not found.".to_string()));
            }
        }

        // Canary rollout check
        if channel.rollout_percent < 100 {
            let client_id = query.client_id
                .or_else(|| user.as_ref().map(|u| u.username.clone()))
                .unwrap_or_else(|| "anonymous_client".to_string());
            
            let is_in_bucket = crate::utils::is_bucketed_for_canary(
                &name,
                &channel.name,
                &client_id,
                channel.rollout_percent,
            );

            if is_in_bucket {
                channel.target_version
            } else {
                // Fallback to stable channel's target_version
                let stable_target: Option<String> = sqlx::query_scalar(
                    "SELECT target_version FROM package_channels WHERE package_id = $1 AND name = 'stable'"
                )
                .bind(&name)
                .fetch_optional(&state.db)
                .await
                .unwrap_or(None);
                stable_target
            }
        } else {
            channel.target_version
        }
    } else if target_channel_name != "stable" {
        return Err(ApiError::NotFound("Release channel not found.".to_string()));
    } else {
        None
    };

    let yanked_versions: Vec<String> = sqlx::query_scalar(
        "SELECT version FROM package_yanks WHERE package_name = $1"
    )
    .bind(&name)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();

    let latest = match chosen_version {
        Some(v) if !yanked_versions.contains(&v) => Some(v),
        Some(_) if target_channel_name != "stable" => {
            // Do not leak versions from other channels when an explicit channel's target is yanked
            None
        }
        _ => {
            let name_for_fs = name.clone();
            let all_versions = tokio::task::spawn_blocking(move || get_all_versions(&name_for_fs))
                .await
                .map_err(|e| ApiError::InternalError(e.to_string()))?;

            let mut found = None;
            for v in all_versions {
                if yanked_versions.contains(&v) {
                    continue;
                }
                if verify_version_access(&state, user.as_ref(), &name, &v).await.is_ok() {
                    found = Some(v);
                    break;
                }
            }
            found
        }
    }
    .ok_or_else(|| ApiError::NotFound("No accessible version found.".to_string()))?;

    let (namespace, pkg_name) = split_package_name(&name);
    let manifest_path = format!("./storage/packages/{}/{}/{}/package.json", namespace, pkg_name, latest);
    
    let raw_json = tokio::fs::read_to_string(manifest_path).await?;
    let mut manifest: PackageManifest = serde_json::from_str(&raw_json)?;

    if let Ok(Some((is_dep, dep_msg))) = sqlx::query_as::<_, (bool, Option<String>)>(
        "SELECT COALESCE(is_deprecated, FALSE), deprecation_message FROM packages WHERE name = $1"
    )
    .bind(&name)
    .fetch_optional(&state.db)
    .await
    {
        manifest.is_deprecated = is_dep;
        manifest.deprecation_message = dep_msg.filter(|s| !s.is_empty());
    }
    
    Ok(Json(manifest).into_response())
}


pub async fn package_version_api_handler(
    State(state): State<Arc<AppState>>,
    OptionalAuthenticatedUser(user): OptionalAuthenticatedUser,
    Path((name, version)): Path<(String, String)>,
) -> Result<Response, ApiError> {
    if !is_valid_package_name(&name) || semver::Version::parse(&version).is_err() {
        return Err(ApiError::NotFound("Package or version not found.".to_string()));
    }
    check_package_safety(&state, &name).await?;
    verify_version_access(&state, user.as_ref(), &name, &version).await?;

    let (namespace, pkg_name) = split_package_name(&name);
    let manifest_path = format!("./storage/packages/{}/{}/{}/package.json", namespace, pkg_name, version);
    
    let raw_json = tokio::fs::read_to_string(manifest_path).await?;
    let mut manifest: PackageManifest = serde_json::from_str(&raw_json)?;

    if let Ok(Some((is_dep, dep_msg))) = sqlx::query_as::<_, (bool, Option<String>)>(
        "SELECT COALESCE(is_deprecated, FALSE), deprecation_message FROM packages WHERE name = $1"
    )
    .bind(&name)
    .fetch_optional(&state.db)
    .await
    {
        manifest.is_deprecated = is_dep;
        manifest.deprecation_message = dep_msg.filter(|s| !s.is_empty());
    }
    
    Ok(Json(manifest).into_response())
}

pub async fn search_api_handler(
    State(state): State<Arc<AppState>>,
    Query(params): Query<SearchParams>,
) -> Result<Json<Vec<PackageManifest>>, ApiError> {
    let query = params.q.to_lowercase();

    let index = state.package_index.read().await;

    let results: Vec<PackageManifest> = index.values()
        .filter(|pkg| {
            pkg.name.to_lowercase().contains(&query) ||
            pkg.description.as_deref().unwrap_or("").to_lowercase().contains(&query)
        })
        .cloned()
        .collect();

    Ok(Json(results))
}

pub async fn delete_package_handler(
    State(state): State<Arc<AppState>>,
    user: AuthenticatedUser,
    Path(name): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    if !user.has_scope("publish") {
        return Err(ApiError::Forbidden(
            "Token lacks required 'publish' scope to delete packages.".to_string(),
        ));
    }

    if !is_valid_package_name(&name) {
        return Err(ApiError::NotFound("Package not found.".to_string()));
    }

    tracing::info!("User {} is attempting to delete package '{}'...", user.username, name);

    let (namespace, pkg_name) = split_package_name(&name);
    tracing::debug!("Split name: namespace='{}', pkg_name='{}'", namespace, pkg_name);

    // Try finding owner with split name (modern namespacing)
    let mut owner_id: Option<i64> = sqlx::query_scalar("SELECT user_id FROM package_owners WHERE package_name = $1 AND namespace = $2")
        .bind(&pkg_name)
        .bind(&namespace)
        .fetch_optional(&state.db)
        .await
        .map_err(|e| {
            tracing::error!("Database error in delete_package_handler (modern owner fetch): {}", e);
            ApiError::InternalError(e.to_string())
        })?;

    tracing::debug!("Modern owner lookup result: {:?}", owner_id);

    // If not found, try finding owner with full name as package_name (legacy/migration edge case)
    if owner_id.is_none() {
        owner_id = sqlx::query_scalar("SELECT user_id FROM package_owners WHERE package_name = $1")
            .bind(&name)
            .fetch_optional(&state.db)
            .await
            .ok()
            .flatten();
        tracing::debug!("Legacy owner lookup result (name='{}'): {:?}", name, owner_id);
    }

    let mut is_authorized = user.is_admin();
    if !is_authorized && namespace.starts_with('@') && namespace != "@global" {
        let org_slug = &namespace[1..];
        let org_id: Option<i64> = sqlx::query_scalar("SELECT id FROM organizations WHERE LOWER(name) = LOWER($1)")
            .bind(org_slug)
            .fetch_optional(&state.db)
            .await
            .unwrap_or(None);

        if let Some(oid) = org_id {
            if user.org_id == Some(oid) {
                is_authorized = true;
            } else {
                let role: Option<String> = sqlx::query_scalar(
                    "SELECT role FROM organization_members WHERE org_id = $1 AND user_id = $2"
                )
                .bind(oid)
                .bind(user.id)
                .fetch_optional(&state.db)
                .await
                .unwrap_or(None);

                if let Some(r) = role
                    && (r == "owner" || r == "admin") {
                        is_authorized = true;
                    }
            }
        }
    }

    if !is_authorized {
        match owner_id {
            Some(uid) if uid == user.id => {
                tracing::info!("Authorized: User {} owns package '{}'", user.username, name);
            }
            Some(uid) => {
                tracing::warn!("Forbidden: User {} (id={}) tried to delete '{}' owned by id={}", user.username, user.id, name, uid);
                return Err(ApiError::Forbidden("You do not own this package.".to_string()));
            }
            None => {
                tracing::warn!("Delete failed: Package '{}' (ns: {}, name: {}) not found in owners table.", name, namespace, pkg_name);
                return Err(ApiError::NotFound("Package not found.".to_string()));
            }
        }
    }

    let pkg_lock = state.lock_package(&name).await;
    let _pkg_guard = pkg_lock.lock().await;

    sqlx::query("DELETE FROM package_owners WHERE (package_name = $1 AND namespace = $2) OR package_name = $3")
        .bind(&pkg_name)
        .bind(&namespace)
        .bind(&name)
        .execute(&state.db)
        .await
        .map_err(|e| ApiError::InternalError(e.to_string()))?;

    sqlx::query("DELETE FROM packages WHERE name = $1")
        .bind(&name)
        .execute(&state.db)
        .await
        .map_err(|e| ApiError::InternalError(e.to_string()))?;

    {
        let mut index = state.package_index.write().await;
        index.remove(&name);
    }

    let pkg_dir = format!("./storage/packages/{}/{}", namespace, pkg_name);
    {
        let mut map = state.file_map.write().await;
        let path_prefix = format!("{}/", pkg_dir);
        let key_prefix = format!("{}/{}/", namespace, pkg_name);
        map.retain(|k, v| !k.starts_with(&key_prefix) && !v.starts_with(&path_prefix) && v != &pkg_dir);
    }

    let pkg_dir_fs = pkg_dir.clone();
    tokio::task::spawn_blocking(move || -> std::io::Result<()> {
        let path = std::path::Path::new(&pkg_dir_fs);
        if path.exists()
            && let Ok(canonical) = path.canonicalize() {
                let storage_root = std::fs::canonicalize("./storage/packages")
                    .unwrap_or_else(|_| std::path::PathBuf::from("./storage/packages"));
                if canonical.starts_with(&storage_root) {
                    std::fs::remove_dir_all(canonical)?;
                }
            }
        Ok(())
    })
    .await
    .map_err(|e| ApiError::InternalError(e.to_string()))?
    .map_err(|e| ApiError::InternalError(e.to_string()))?;

    tracing::info!("Package '{}' deleted by user {}", name, user.username);
    crate::utils::record_audit_log(
        state.db.clone(),
        if user.id > 0 { Some(user.id) } else { None },
        &user.username,
        "package.delete",
        "package",
        &name,
        "",
    );
    Ok((StatusCode::OK, "Package deleted successfully"))
}

pub async fn get_author_keys_handler(
    State(state): State<Arc<AppState>>,
    Path(author_name): Path<String>,
) -> Result<Json<AuthorKeysResponse>, ApiError> {
    if !crate::utils::is_valid_identifier(&author_name) {
        return Err(ApiError::NotFound("Author not found.".to_string()));
    }
    let keys: Vec<PublicKeyEntry> = sqlx::query_as(
        "SELECT uk.key_name as name, uk.public_key as key 
         FROM user_public_keys uk
         JOIN users u ON uk.user_id = u.id
         WHERE u.username = $1
         ORDER BY uk.created_at DESC"
    )
    .bind(&author_name)
    .fetch_all(&state.db)
    .await
    .map_err(|e| ApiError::InternalError(e.to_string()))?;

    Ok(Json(AuthorKeysResponse {
        author: author_name,
        keys,
    }))
}

/// POST /api/v1/packages/{pkg}/yank/{version}
pub async fn yank_version_handler(
    State(state): State<Arc<AppState>>,
    user: crate::state::AuthenticatedUser,
    package: String,
    version: String,
    reason: Option<String>,
) -> Result<Response, StatusCode> {
    if !user.has_scope("publish") {
        return Err(StatusCode::FORBIDDEN);
    }
    if !crate::handlers::channels::is_package_owner(&state, &user, &package).await? {
        return Err(StatusCode::FORBIDDEN);
    }

    let pkg_for_fs = package.clone();
    let versions = tokio::task::spawn_blocking(move || crate::utils::get_all_versions(&pkg_for_fs))
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    if !versions.contains(&version) {
        return Err(StatusCode::NOT_FOUND);
    }

    let reason_str = reason.unwrap_or_default();
    let actor_uid = if user.id > 0 { Some(user.id) } else { None };

    sqlx::query(
        "INSERT INTO package_yanks (package_name, version, yanked_by, reason)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (package_name, version) DO UPDATE SET reason = EXCLUDED.reason, yanked_by = EXCLUDED.yanked_by"
    )
    .bind(&package)
    .bind(&version)
    .bind(actor_uid)
    .bind(&reason_str)
    .execute(&state.db)
    .await
    .map_err(|e| {
        tracing::error!("Database error yanking version: {}", e);
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    crate::utils::record_audit_log(
        state.db.clone(),
        actor_uid,
        &user.username,
        "package.yank",
        "package",
        format!("{}@{}", package, version),
        &reason_str,
    );
    crate::utils::dispatch_webhooks(
        state.db.clone(),
        &package,
        "yank",
        &user.username,
        format!("v{} {}", version, reason_str),
    );

    Ok(Json(serde_json::json!({
        "message": format!("Version {} of '{}' has been yanked.", version, package),
        "package": package,
        "version": version,
        "yanked": true
    })).into_response())
}

/// DELETE /api/v1/packages/{pkg}/yank/{version}
pub async fn unyank_version_handler(
    State(state): State<Arc<AppState>>,
    user: crate::state::AuthenticatedUser,
    package: String,
    version: String,
) -> Result<Response, StatusCode> {
    if !user.has_scope("publish") {
        return Err(StatusCode::FORBIDDEN);
    }
    if !crate::handlers::channels::is_package_owner(&state, &user, &package).await? {
        return Err(StatusCode::FORBIDDEN);
    }

    let res = sqlx::query("DELETE FROM package_yanks WHERE package_name = $1 AND version = $2")
        .bind(&package)
        .bind(&version)
        .execute(&state.db)
        .await
        .map_err(|e| {
            tracing::error!("Database error unyanking version: {}", e);
            StatusCode::INTERNAL_SERVER_ERROR
        })?;

    if res.rows_affected() == 0 {
        return Err(StatusCode::NOT_FOUND);
    }

    let actor_uid = if user.id > 0 { Some(user.id) } else { None };
    crate::utils::record_audit_log(
        state.db.clone(),
        actor_uid,
        &user.username,
        "package.unyank",
        "package",
        format!("{}@{}", package, version),
        "",
    );
    crate::utils::dispatch_webhooks(
        state.db.clone(),
        &package,
        "unyank",
        &user.username,
        format!("v{}", version),
    );

    Ok(Json(serde_json::json!({
        "message": format!("Version {} of '{}' has been unyanked.", version, package),
        "package": package,
        "version": version,
        "yanked": false
    })).into_response())
}

/// GET /api/v1/packages/{pkg}/yanks
pub async fn list_yanks_handler(
    State(state): State<Arc<AppState>>,
    package: String,
) -> Result<Response, StatusCode> {
    let rows: Vec<(String, String, chrono::NaiveDateTime)> = sqlx::query_as(
        "SELECT version, COALESCE(reason, ''), created_at FROM package_yanks WHERE package_name = $1 ORDER BY created_at DESC"
    )
    .bind(&package)
    .fetch_all(&state.db)
    .await
    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    let list: Vec<serde_json::Value> = rows
        .into_iter()
        .map(|(version, reason, created_at)| {
            serde_json::json!({
                "version": version,
                "reason": reason,
                "created_at": created_at,
            })
        })
        .collect();

    Ok(Json(list).into_response())
}

/// POST /api/v1/packages/{pkg}/transfer
pub async fn transfer_package_handler(
    State(state): State<Arc<AppState>>,
    user: crate::state::AuthenticatedUser,
    package: String,
    Json(payload): Json<crate::models::TransferPackageRequest>,
) -> Result<Response, StatusCode> {
    if !user.has_scope("publish") {
        return Err(StatusCode::FORBIDDEN);
    }
    if !crate::handlers::channels::is_package_owner(&state, &user, &package).await? {
        return Err(StatusCode::FORBIDDEN);
    }

    let target_org_slug = payload.target_org.trim().trim_start_matches('@').to_lowercase();
    let org_row: Option<(i64, String)> = sqlx::query_as(
        "SELECT id, name FROM organizations WHERE LOWER(name) = LOWER($1)"
    )
    .bind(&target_org_slug)
    .fetch_optional(&state.db)
    .await
    .unwrap_or(None);

    let (org_id, org_name) = org_row.ok_or(StatusCode::NOT_FOUND)?;

    // Caller must be owner or admin of target org (or system admin)
    if !user.is_admin() && user.org_id != Some(org_id) {
        let role: Option<String> = sqlx::query_scalar(
            "SELECT role FROM organization_members WHERE org_id = $1 AND user_id = $2"
        )
        .bind(org_id)
        .bind(user.id)
        .fetch_optional(&state.db)
        .await
        .unwrap_or(None);

        match role.as_deref() {
            Some("owner") | Some("admin") => {}
            _ => return Err(StatusCode::FORBIDDEN),
        }
    }

    let (old_ns, pkg_name) = split_package_name(&package);
    let new_ns = format!("@{}", org_name);
    let new_full_name = format!("{}/{}", new_ns, pkg_name);

    if package == new_full_name {
        return Err(StatusCode::BAD_REQUEST);
    }

    // Acquire per-package locks in deterministic order to prevent races with concurrent publishes
    let (first_key, second_key) = if package.to_lowercase() <= new_full_name.to_lowercase() {
        (package.clone(), new_full_name.clone())
    } else {
        (new_full_name.clone(), package.clone())
    };
    let lock1 = state.lock_package(&first_key).await;
    let lock2 = state.lock_package(&second_key).await;
    let _g1 = lock1.lock().await;
    let _g2 = lock2.lock().await;

    // Check target package name doesn't already exist
    let exists: Option<String> = sqlx::query_scalar("SELECT name FROM packages WHERE name = $1")
        .bind(&new_full_name)
        .fetch_optional(&state.db)
        .await
        .unwrap_or(None);
    if exists.is_some() {
        return Err(StatusCode::CONFLICT);
    }

    let mut tx = state.db.begin().await.map_err(|e| {
        tracing::error!("Transfer begin tx error: {}", e);
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    // Insert new package row first so package_channels/yanks/webhooks FKs are satisfied during transfer
    let inserted = sqlx::query(
        "INSERT INTO packages (name, namespace, package_name, downloads, is_verified, safety_status, is_deprecated, deprecation_message, updated_at)
         SELECT $1, $2, $3, downloads, is_verified, safety_status, COALESCE(is_deprecated, FALSE), COALESCE(deprecation_message, ''), CURRENT_TIMESTAMP
         FROM packages WHERE name = $4"
    )
    .bind(&new_full_name)
    .bind(&new_ns)
    .bind(&pkg_name)
    .bind(&package)
    .execute(&mut *tx)
    .await
    .map_err(|e| {
        tracing::error!("Transfer insert new package error: {}", e);
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    if inserted.rows_affected() == 0 {
        return Err(StatusCode::NOT_FOUND);
    }

    sqlx::query("UPDATE package_channels SET package_id = $1 WHERE package_id = $2")
        .bind(&new_full_name)
        .bind(&package)
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            tracing::error!("Transfer update channels error: {}", e);
            StatusCode::INTERNAL_SERVER_ERROR
        })?;

    sqlx::query("UPDATE package_owners SET namespace = $1, org_id = $2 WHERE (package_name = $3 AND namespace = $4) OR package_name = $5")
        .bind(&new_ns)
        .bind(org_id)
        .bind(&pkg_name)
        .bind(&old_ns)
        .bind(&package)
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            tracing::error!("Transfer update owners error: {}", e);
            StatusCode::INTERNAL_SERVER_ERROR
        })?;

    sqlx::query("UPDATE package_yanks SET package_name = $1 WHERE package_name = $2")
        .bind(&new_full_name)
        .bind(&package)
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            tracing::error!("Transfer update yanks error: {}", e);
            StatusCode::INTERNAL_SERVER_ERROR
        })?;

    sqlx::query("UPDATE webhooks SET package_id = $1 WHERE package_id = $2")
        .bind(&new_full_name)
        .bind(&package)
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            tracing::error!("Transfer update webhooks error: {}", e);
            StatusCode::INTERNAL_SERVER_ERROR
        })?;

    sqlx::query("DELETE FROM packages WHERE name = $1")
        .bind(&package)
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            tracing::error!("Transfer delete old package error: {}", e);
            StatusCode::INTERNAL_SERVER_ERROR
        })?;

    tx.commit().await.map_err(|e| {
        tracing::error!("Transfer commit tx error: {}", e);
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    // Move storage directory, atomically update manifests on disk, and rebuild in-memory index
    let old_ns_fs = old_ns.clone();
    let new_ns_fs = new_ns.clone();
    let pkg_name_fs = pkg_name.clone();
    let package_fs = package.clone();
    let new_full_name_fs = new_full_name.clone();

    let (new_index, new_file_map) = tokio::task::spawn_blocking(move || {
        let old_dir = std::path::PathBuf::from(format!("./storage/packages/{}/{}", old_ns_fs, pkg_name_fs));
        let new_parent = std::path::PathBuf::from(format!("./storage/packages/{}", new_ns_fs));
        let new_dir = new_parent.join(&pkg_name_fs);

        if old_dir.exists() {
            let _ = std::fs::create_dir_all(&new_parent);
            if std::fs::rename(&old_dir, &new_dir).is_ok() {
                let old_prefix = format!("{}-", package_fs.replace('/', "_"));
                let new_prefix = format!("{}-", new_full_name_fs.replace('/', "_"));

                if let Ok(entries) = std::fs::read_dir(&new_dir) {
                    for ver_entry in entries.filter_map(Result::ok) {
                        let ver_path = ver_entry.path();
                        if ver_path.is_dir()
                            && let Ok(files) = std::fs::read_dir(&ver_path) {
                                for f in files.filter_map(Result::ok) {
                                    let fp = f.path();
                                    if fp.extension().and_then(|e| e.to_str()) == Some("json") {
                                        if let Ok(json_str) = std::fs::read_to_string(&fp)
                                            && let Ok(mut manifest) = serde_json::from_str::<PackageManifest>(&json_str) {
                                                manifest.name = new_full_name_fs.clone();
                                                if let Ok(updated) = serde_json::to_string_pretty(&manifest) {
                                                    let _ = atomic_write_file(&fp, updated.as_bytes());
                                                }
                                            }
                                    } else if let Some(fname) = fp.file_name().and_then(|s| s.to_str())
                                        && fname.ends_with(".tar.gz") && fname.starts_with(&old_prefix) {
                                            let new_fname = format!("{}{}", new_prefix, &fname[old_prefix.len()..]);
                                            let _ = std::fs::rename(&fp, ver_path.join(new_fname));
                                        }
                                }
                            }
                    }
                }
            }
        }

        let mut new_file_map = std::collections::HashMap::new();
        let new_index = crate::utils::build_initial_index(&mut new_file_map);
        (new_index, new_file_map)
    })
    .await
    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    {
        let mut idx_w = state.package_index.write().await;
        *idx_w = new_index;
        let mut map_w = state.file_map.write().await;
        *map_w = new_file_map;
    }

    let actor_uid = if user.id > 0 { Some(user.id) } else { None };
    crate::utils::record_audit_log(
        state.db.clone(),
        actor_uid,
        &user.username,
        "package.transfer",
        "package",
        &new_full_name,
        format!("from={}", package),
    );
    crate::utils::dispatch_webhooks(
        state.db.clone(),
        &new_full_name,
        "transfer",
        &user.username,
        format!("from={}", package),
    );

    Ok(Json(serde_json::json!({
        "message": format!("Transferred '{}' to '{}'.", package, new_full_name),
        "old_name": package,
        "new_name": new_full_name,
    })).into_response())
}

/// POST /api/v1/packages/{pkg}/deprecate
pub async fn deprecate_package_handler(
    State(state): State<Arc<AppState>>,
    user: crate::state::AuthenticatedUser,
    package: String,
    Json(payload): Json<crate::models::DeprecatePackageRequest>,
) -> Result<Response, StatusCode> {
    if !user.has_scope("publish") {
        return Err(StatusCode::FORBIDDEN);
    }
    if !crate::handlers::channels::is_package_owner(&state, &user, &package).await? {
        return Err(StatusCode::FORBIDDEN);
    }

    let msg = payload.message.unwrap_or_default().trim().to_string();
    let res = sqlx::query(
        "UPDATE packages SET is_deprecated = TRUE, deprecation_message = $1, updated_at = CURRENT_TIMESTAMP WHERE name = $2"
    )
    .bind(&msg)
    .bind(&package)
    .execute(&state.db)
    .await
    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    if res.rows_affected() == 0 {
        return Err(StatusCode::NOT_FOUND);
    }

    let actor_uid = if user.id > 0 { Some(user.id) } else { None };
    crate::utils::record_audit_log(
        state.db.clone(),
        actor_uid,
        &user.username,
        "package.deprecate",
        "package",
        &package,
        &msg,
    );
    crate::utils::dispatch_webhooks(
        state.db.clone(),
        &package,
        "deprecate",
        &user.username,
        &msg,
    );

    Ok(Json(serde_json::json!({
        "message": format!("Package '{}' marked as deprecated.", package),
        "package": package,
        "is_deprecated": true,
        "deprecation_message": msg,
    })).into_response())
}

/// DELETE /api/v1/packages/{pkg}/deprecate
pub async fn undeprecate_package_handler(
    State(state): State<Arc<AppState>>,
    user: crate::state::AuthenticatedUser,
    package: String,
) -> Result<Response, StatusCode> {
    if !user.has_scope("publish") {
        return Err(StatusCode::FORBIDDEN);
    }
    if !crate::handlers::channels::is_package_owner(&state, &user, &package).await? {
        return Err(StatusCode::FORBIDDEN);
    }

    let res = sqlx::query(
        "UPDATE packages SET is_deprecated = FALSE, deprecation_message = '', updated_at = CURRENT_TIMESTAMP WHERE name = $1"
    )
    .bind(&package)
    .execute(&state.db)
    .await
    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    if res.rows_affected() == 0 {
        return Err(StatusCode::NOT_FOUND);
    }

    let actor_uid = if user.id > 0 { Some(user.id) } else { None };
    crate::utils::record_audit_log(
        state.db.clone(),
        actor_uid,
        &user.username,
        "package.undeprecate",
        "package",
        &package,
        "",
    );

    Ok(Json(serde_json::json!({
        "message": format!("Deprecation removed from '{}'.", package),
        "package": package,
        "is_deprecated": false,
    })).into_response())
}

/// GET /api/v1/packages/{pkg}/webhooks
pub async fn list_package_webhooks_handler(
    State(state): State<Arc<AppState>>,
    user: crate::state::AuthenticatedUser,
    package: String,
) -> Result<Response, StatusCode> {
    if !user.has_scope("publish") && !user.has_scope("channel:manage") {
        return Err(StatusCode::FORBIDDEN);
    }
    if !crate::handlers::channels::is_package_owner(&state, &user, &package).await? {
        return Err(StatusCode::FORBIDDEN);
    }

    let rows: Vec<(i64, String, String, chrono::NaiveDateTime)> = sqlx::query_as(
        "SELECT id, url, events, created_at FROM webhooks WHERE package_id = $1 ORDER BY created_at DESC"
    )
    .bind(&package)
    .fetch_all(&state.db)
    .await
    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    let list: Vec<crate::models::WebhookDisplay> = rows
        .into_iter()
        .map(|(id, url, events_str, created_at)| crate::models::WebhookDisplay {
            id,
            url,
            events: crate::utils::parse_json_strings(&events_str),
            created_at,
        })
        .collect();

    Ok(Json(list).into_response())
}

/// POST /api/v1/packages/{pkg}/webhooks
pub async fn create_package_webhook_handler(
    State(state): State<Arc<AppState>>,
    user: crate::state::AuthenticatedUser,
    package: String,
    Json(payload): Json<crate::models::CreateWebhookRequest>,
) -> Result<Response, StatusCode> {
    if !user.has_scope("publish") && !user.has_scope("channel:manage") {
        return Err(StatusCode::FORBIDDEN);
    }
    if !crate::handlers::channels::is_package_owner(&state, &user, &package).await? {
        return Err(StatusCode::FORBIDDEN);
    }

    let url = payload.url.trim().to_string();
    if crate::utils::validate_webhook_url(&url).await.is_err() {
        return Err(StatusCode::BAD_REQUEST);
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
    let actor_uid = if user.id > 0 { Some(user.id) } else { None };

    let row: (i64, chrono::NaiveDateTime) = sqlx::query_as(
        "INSERT INTO webhooks (package_id, url, events, secret, created_by)
         VALUES ($1, $2, $3, $4, $5)
         RETURNING id, created_at"
    )
    .bind(&package)
    .bind(&url)
    .bind(&events_json)
    .bind(payload.secret.as_deref())
    .bind(actor_uid)
    .fetch_one(&state.db)
    .await
    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    Ok((StatusCode::CREATED, Json(crate::models::WebhookDisplay {
        id: row.0,
        url,
        events: valid_events,
        created_at: row.1,
    })).into_response())
}

/// DELETE /api/v1/packages/{pkg}/webhooks/{id}
pub async fn delete_package_webhook_handler(
    State(state): State<Arc<AppState>>,
    user: crate::state::AuthenticatedUser,
    package: String,
    webhook_id: i64,
) -> Result<Response, StatusCode> {
    if !user.has_scope("publish") && !user.has_scope("channel:manage") {
        return Err(StatusCode::FORBIDDEN);
    }
    if !crate::handlers::channels::is_package_owner(&state, &user, &package).await? {
        return Err(StatusCode::FORBIDDEN);
    }

    let res = sqlx::query("DELETE FROM webhooks WHERE id = $1 AND package_id = $2")
        .bind(webhook_id)
        .bind(&package)
        .execute(&state.db)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    if res.rows_affected() == 0 {
        return Err(StatusCode::NOT_FOUND);
    }

    Ok((StatusCode::OK, "Webhook deleted.").into_response())
}
