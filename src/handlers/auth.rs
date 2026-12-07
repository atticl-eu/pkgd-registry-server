use axum::{
    extract::{State, Path},
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use std::sync::Arc;
use sqlx::Row;
use crate::state::{AppState, AuthenticatedUser};
use crate::models::{
    AuthRequest, AuthResponse, ApiLoginResponse, BioRequest, ProfileEditResponse,
    UpdateProfileRequest, UpdatePasswordRequest, CreateTokenRequest, TokenDisplay,
    PublicKeyEntry, AddKeyRequest, CreatePatRequest, PatResponse, PatListItem,
    PatDisplay, WhoamiResponse,
};
use argon2::{
    password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2
};
use rand::{distributions::Alphanumeric, Rng};
use regex::Regex;
use md5;

pub async fn register_handler(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<AuthRequest>,
) -> impl IntoResponse {
    if payload.username.len() < 3 || payload.username.len() > 32 {
        return (StatusCode::BAD_REQUEST, "Username must be between 3 and 32 characters.").into_response();
    }

    let username_regex = Regex::new(r"^[a-zA-Z0-9_-]+$").unwrap();
    if !username_regex.is_match(&payload.username) {
        return (StatusCode::BAD_REQUEST, "Username can only contain letters, numbers, underscores, and hyphens.").into_response();
    }

    if payload.username.to_lowercase().contains("pkgd") {
        return (StatusCode::BAD_REQUEST, "Username cannot contain 'pkgd'.").into_response();
    }

    if payload.username.eq_ignore_ascii_case("global") {
        return (StatusCode::BAD_REQUEST, "Username 'global' is reserved.").into_response();
    }

    if crate::utils::is_reserved_scope(&payload.username) {
        return (StatusCode::BAD_REQUEST, "This username/scope is reserved for staff/internal use.").into_response();
    }

    if payload.password.len() < 8 || payload.password.len() > 128 {
        return (StatusCode::BAD_REQUEST, "Password must be between 8 and 128 characters.").into_response();
    }

    // Check if name is already reserved by an organization
    let org_exists: Option<i64> = sqlx::query_scalar("SELECT id FROM organizations WHERE LOWER(name) = LOWER($1)")
        .bind(&payload.username)
        .fetch_optional(&state.db)
        .await
        .unwrap_or(None);
    if org_exists.is_some() {
        return (StatusCode::CONFLICT, "Username is already reserved by an organization.").into_response();
    }

    let salt = SaltString::generate(&mut OsRng);
    let argon2 = Argon2::default();

    let password_hash = match argon2.hash_password(payload.password.as_bytes(), &salt) {
        Ok(h) => h.to_string(),
        Err(e) => {
            tracing::error!("Password hashing failed: {}", e);
            return (StatusCode::INTERNAL_SERVER_ERROR, "Internal server error during password hashing.").into_response();
        }
    };

    // Simple Gravatar URL generation
    let avatar_url = format!("https://www.gravatar.com/avatar/{:x}?d=identicon", md5::compute(payload.username.to_lowercase()));

    let result = sqlx::query(
        "INSERT INTO users (username, password_hash, avatar_url) VALUES ($1, $2, $3) RETURNING id")
        .bind(&payload.username)
        .bind(&password_hash)
        .bind(avatar_url)
        .fetch_one(&state.db)
        .await;

    match result {
        Ok(row) => {
            let user_id: i64 = row.get(0);
            tracing::info!("New user registered: {}", payload.username);
            
            // Auto-login after registration (store SHA-256 hash only)
            let token: String = rand::thread_rng()
                .sample_iter(&Alphanumeric)
                .take(32)
                .map(char::from)
                .collect();
            let token_id = crate::utils::generate_token_id();
            let token_prefix = token[..8].to_string();
            let token_hash = crate::utils::hash_token(&token);

            let _ = sqlx::query(
                "INSERT INTO api_tokens (id, user_id, name, token_prefix, token_hash) VALUES ($1, $2, $3, $4, $5)"
            )
                .bind(&token_id)
                .bind(user_id)
                .bind("Initial Session Token")
                .bind(&token_prefix)
                .bind(&token_hash)
                .execute(&state.db)
                .await;

            Json(AuthResponse {
                token,
                message: "User created and logged in successfully.".to_string(),
            }).into_response()
        }
        Err(e) => {
            tracing::error!("Registration database error: {}", e);
            if let Some(db_err) = e.as_database_error()
                && db_err.is_unique_violation() {
                    return (StatusCode::CONFLICT, "Username is already taken.").into_response();
                }
            (StatusCode::INTERNAL_SERVER_ERROR, "Registration failed due to a server database error.").into_response()
        }
    }
}

pub async fn login_handler(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<AuthRequest>,
) -> Result<Json<ApiLoginResponse>, StatusCode> {
    
    let user_result = sqlx::query_as::<_, (i64, String, bool)>(
        "SELECT id, password_hash, is_suspended FROM users WHERE username = $1"
    )
    .bind(&payload.username)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| {
        tracing::error!("Login database error (user fetch): {}", e);
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    let (user_id, stored_hash, is_suspended) = user_result.ok_or(StatusCode::UNAUTHORIZED)?;

    if is_suspended {
        tracing::warn!("Suspended user '{}' attempted to log in", payload.username);
        return Err(StatusCode::FORBIDDEN);
    }

    let parsed_hash = PasswordHash::new(&stored_hash)
        .map_err(|e| {
            tracing::error!("Invalid stored password hash: {}", e);
            StatusCode::INTERNAL_SERVER_ERROR
        })?;

    let is_valid = Argon2::default()
        .verify_password(payload.password.as_bytes(), &parsed_hash)
        .is_ok();

    if !is_valid {
        return Err(StatusCode::UNAUTHORIZED);
    }

    let token: String = rand::thread_rng()
        .sample_iter(&Alphanumeric)
        .take(32)
        .map(char::from)
        .collect();
    let token_id = crate::utils::generate_token_id();
    let token_prefix = token[..8].to_string();
    let token_hash = crate::utils::hash_token(&token);

    sqlx::query(
        "INSERT INTO api_tokens (id, user_id, name, token_prefix, token_hash) VALUES ($1, $2, $3, $4, $5)"
    )
        .bind(&token_id)
        .bind(user_id)
        .bind("Web Session")
        .bind(&token_prefix)
        .bind(&token_hash)
        .execute(&state.db)
        .await
        .map_err(|e| {
            tracing::error!("Login database error (token insert): {}", e);
            StatusCode::INTERNAL_SERVER_ERROR
        })?;

    tracing::info!("User {} successfully logged in.", payload.username);

    Ok(Json(ApiLoginResponse {
        token,
    }))
}

pub async fn logout_handler(
    State(state): State<Arc<AppState>>,
    user: AuthenticatedUser,
) -> Result<impl IntoResponse, StatusCode> {
    if user.token.starts_with("pkgd_pat_") {
        let token_hash = crate::utils::hash_token(&user.token);
        sqlx::query("DELETE FROM personal_access_tokens WHERE token_hash = $1")
            .bind(&token_hash)
            .execute(&state.db)
            .await
            .map_err(|e| {
                tracing::error!("Logout database error (PAT): {}", e);
                StatusCode::INTERNAL_SERVER_ERROR
            })?;
    } else if user.token.starts_with("pkgd_org_") {
        let token_hash = crate::utils::hash_token(&user.token);
        sqlx::query("DELETE FROM organization_tokens WHERE token_hash = $1")
            .bind(&token_hash)
            .execute(&state.db)
            .await
            .map_err(|e| {
                tracing::error!("Logout database error (Org token): {}", e);
                StatusCode::INTERNAL_SERVER_ERROR
            })?;
    } else {
        let token_hash = crate::utils::hash_token(&user.token);
        sqlx::query("DELETE FROM api_tokens WHERE token_hash = $1")
            .bind(&token_hash)
            .execute(&state.db)
            .await
            .map_err(|e| {
                tracing::error!("Logout database error: {}", e);
                StatusCode::INTERNAL_SERVER_ERROR
            })?;
    }

    tracing::info!("User {} logged out.", user.username);
    Ok((StatusCode::OK, "Logged out successfully."))
}

pub async fn get_profile_handler(
    State(state): State<Arc<AppState>>,
    user: AuthenticatedUser,
) -> Result<Json<ProfileEditResponse>, StatusCode> {
    #[allow(clippy::type_complexity)]
    let row: (String, String, Option<String>, Option<String>, Option<String>, Option<String>, bool, bool) = sqlx::query_as(
        "SELECT bio, tier, avatar_url, github_url, twitter_url, website_url, is_verified, is_suspended FROM users WHERE id = $1"
    )
    .bind(user.id)
    .fetch_one(&state.db)
    .await
    .map_err(|e| {
        tracing::error!("Failed to fetch user profile for settings: {}", e);
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    Ok(Json(ProfileEditResponse {
        username: user.username,
        tier: row.1,
        bio: row.0,
        avatar_url: row.2,
        github_url: row.3,
        twitter_url: row.4,
        website_url: row.5,
        is_verified: row.6,
        is_suspended: row.7,
        token: user.token,
    }))
}

pub async fn update_bio_handler(
    State(state): State<Arc<AppState>>,
    user: AuthenticatedUser,
    Json(payload): Json<BioRequest>,
) -> Result<impl IntoResponse, StatusCode> {
    sqlx::query("UPDATE users SET bio = $1 WHERE id = $2")
        .bind(&payload.bio)
        .bind(user.id)
        .execute(&state.db)
        .await
        .map_err(|e| {
            tracing::error!("Failed to update bio: {}", e);
            StatusCode::INTERNAL_SERVER_ERROR
        })?;

    Ok((StatusCode::OK, "Bio updated successfully."))
}

pub fn normalize_optional_url(field_name: &str, url_opt: Option<String>) -> Result<Option<String>, String> {
    let Some(raw) = url_opt else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }

    let lower = trimmed.to_ascii_lowercase();
    let (scheme, rest) = if lower.starts_with("https://") {
        ("https://", &trimmed["https://".len()..])
    } else if lower.starts_with("http://") {
        ("http://", &trimmed["http://".len()..])
    } else if !trimmed.contains("://")
        && !trimmed.contains(':')
        && trimmed.contains('.')
        && !trimmed.starts_with('/')
        && !trimmed.starts_with('@')
    {
        ("https://", trimmed)
    } else {
        return Err(format!("{} must be a valid http:// or https:// URL.", field_name));
    };

    if rest.is_empty() || rest.chars().any(char::is_whitespace) {
        return Err(format!("{} must be a valid http:// or https:// URL.", field_name));
    }

    Ok(Some(format!("{}{}", scheme, rest)))
}

pub async fn update_profile_handler(
    State(state): State<Arc<AppState>>,
    user: AuthenticatedUser,
    Json(payload): Json<UpdateProfileRequest>,
) -> Response {
    let has_avatar = payload.avatar_url.is_some();
    let has_github = payload.github_url.is_some();
    let has_twitter = payload.twitter_url.is_some();
    let has_website = payload.website_url.is_some();

    let mut urls: [Option<String>; 4] = [None, None, None, None];
    for (slot, (label, raw)) in urls.iter_mut().zip([
        ("Avatar URL", payload.avatar_url),
        ("GitHub URL", payload.github_url),
        ("Twitter URL", payload.twitter_url),
        ("Website URL", payload.website_url),
    ]) {
        *slot = match normalize_optional_url(label, raw) {
            Ok(v) => v,
            Err(msg) => return (StatusCode::BAD_REQUEST, msg).into_response(),
        };
    }
    let [avatar_url, github_url, twitter_url, website_url] = urls;

    if let Err(e) = sqlx::query(
        "UPDATE users
         SET bio = COALESCE($1, bio),
             avatar_url = CASE WHEN $2 THEN $3 ELSE avatar_url END,
             github_url = CASE WHEN $4 THEN $5 ELSE github_url END,
             twitter_url = CASE WHEN $6 THEN $7 ELSE twitter_url END,
             website_url = CASE WHEN $8 THEN $9 ELSE website_url END
         WHERE id = $10",
    )
    .bind(payload.bio)
    .bind(has_avatar)
    .bind(avatar_url)
    .bind(has_github)
    .bind(github_url)
    .bind(has_twitter)
    .bind(twitter_url)
    .bind(has_website)
    .bind(website_url)
    .bind(user.id)
    .execute(&state.db)
    .await
    {
        tracing::error!("Failed to update profile: {}", e);
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }

    (StatusCode::OK, "Profile updated successfully.").into_response()
}


pub async fn update_password_handler(
    State(state): State<Arc<AppState>>,
    user: AuthenticatedUser,
    Json(payload): Json<UpdatePasswordRequest>,
) -> Result<impl IntoResponse, StatusCode> {
    let stored_hash: String = sqlx::query_scalar("SELECT password_hash FROM users WHERE id = $1")
        .bind(user.id)
        .fetch_one(&state.db)
        .await
        .map_err(|e| {
            tracing::error!("Database error in update_password_handler (fetch hash): {}", e);
            StatusCode::INTERNAL_SERVER_ERROR
        })?;

    let parsed_hash = PasswordHash::new(&stored_hash)
        .map_err(|e| {
            tracing::error!("Error parsing password hash in update_password_handler: {}", e);
            StatusCode::INTERNAL_SERVER_ERROR
        })?;

    if Argon2::default().verify_password(payload.old_password.as_bytes(), &parsed_hash).is_err() {
        return Err(StatusCode::UNAUTHORIZED);
    }

    if payload.new_password.len() < 8 || payload.new_password.len() > 128 {
        return Err(StatusCode::BAD_REQUEST);
    }

    let salt = SaltString::generate(&mut OsRng);
    let new_hash = Argon2::default()
        .hash_password(payload.new_password.as_bytes(), &salt)
        .map_err(|e| {
            tracing::error!("Error hashing new password in update_password_handler: {}", e);
            StatusCode::INTERNAL_SERVER_ERROR
        })?
        .to_string();

    sqlx::query("UPDATE users SET password_hash = $1 WHERE id = $2")
        .bind(new_hash)
        .bind(user.id)
        .execute(&state.db)
        .await
        .map_err(|e| {
            tracing::error!("Database error in update_password_handler (update hash): {}", e);
            StatusCode::INTERNAL_SERVER_ERROR
        })?;

    Ok((StatusCode::OK, "Password updated successfully."))
}

pub async fn list_tokens_handler(
    State(state): State<Arc<AppState>>,
    user: AuthenticatedUser,
) -> Result<Json<Vec<TokenDisplay>>, StatusCode> {
    let tokens: Vec<TokenDisplay> = sqlx::query_as(
        "SELECT id, token_prefix || '...' AS token, token_prefix, name, created_at
         FROM api_tokens
         WHERE user_id = $1
         ORDER BY created_at DESC"
    )
        .bind(user.id)
        .fetch_all(&state.db)
        .await
        .map_err(|e| {
            tracing::error!("Database error in list_tokens_handler: {}", e);
            StatusCode::INTERNAL_SERVER_ERROR
        })?;

    Ok(Json(tokens))
}

pub async fn create_token_handler(
    State(state): State<Arc<AppState>>,
    user: AuthenticatedUser,
    Json(payload): Json<CreateTokenRequest>,
) -> Result<Json<TokenDisplay>, StatusCode> {
    let token: String = rand::thread_rng()
        .sample_iter(&Alphanumeric)
        .take(32)
        .map(char::from)
        .collect();
    let token_id = crate::utils::generate_token_id();
    let token_prefix = token[..8].to_string();
    let token_hash = crate::utils::hash_token(&token);
    
    let name = if payload.name.trim().is_empty() { "New Token".to_string() } else { payload.name };
    
    let row: (String, String, String, chrono::NaiveDateTime) = sqlx::query_as(
        "INSERT INTO api_tokens (id, user_id, name, token_prefix, token_hash)
         VALUES ($1, $2, $3, $4, $5)
         RETURNING id, token_prefix, name, created_at"
    )
        .bind(&token_id)
        .bind(user.id)
        .bind(name)
        .bind(&token_prefix)
        .bind(&token_hash)
        .fetch_one(&state.db)
        .await
        .map_err(|e| {
            tracing::error!("Database error in create_token_handler: {}", e);
            StatusCode::INTERNAL_SERVER_ERROR
        })?;

    Ok(Json(TokenDisplay {
        id: row.0,
        token,
        token_prefix: row.1,
        name: row.2,
        created_at: row.3,
    }))
}

pub async fn revoke_token_handler(
    State(state): State<Arc<AppState>>,
    user: AuthenticatedUser,
    Path(token): Path<String>,
) -> Result<impl IntoResponse, StatusCode> {
    let token_hash = crate::utils::hash_token(&token);
    let result = sqlx::query(
        "DELETE FROM api_tokens WHERE (id = $1 OR token_hash = $2) AND user_id = $3"
    )
        .bind(&token)
        .bind(&token_hash)
        .bind(user.id)
        .execute(&state.db)
        .await
        .map_err(|e| {
            tracing::error!("Database error in revoke_token_handler: {}", e);
            StatusCode::INTERNAL_SERVER_ERROR
        })?;

    if result.rows_affected() == 0 {
        return Err(StatusCode::NOT_FOUND);
    }

    Ok((StatusCode::OK, "Token revoked successfully."))
}

pub async fn whoami_handler(
    user: AuthenticatedUser,
) -> Result<Json<WhoamiResponse>, StatusCode> {
    Ok(Json(WhoamiResponse {
        username: user.username,
        role: user.role,
        badges: user.badges,
        tier: user.tier,
    }))
}

pub async fn list_v1_tokens_handler(
    State(state): State<Arc<AppState>>,
    user: AuthenticatedUser,
) -> Result<Json<Vec<PatDisplay>>, StatusCode> {
    let rows: Vec<PatListItem> = sqlx::query_as(
        "SELECT id, name, token_prefix, scopes, expires_at, last_used_at, created_at
         FROM personal_access_tokens
         WHERE user_id = $1
         ORDER BY created_at DESC"
    )
    .bind(user.id)
    .fetch_all(&state.db)
    .await
    .map_err(|e| {
        tracing::error!("Database error listing PATs: {}", e);
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    let result: Vec<PatDisplay> = rows
        .into_iter()
        .map(|row| {
            let scopes = crate::utils::parse_json_strings(&row.scopes);
            PatDisplay {
                id: row.id,
                name: row.name,
                token_prefix: row.token_prefix,
                scopes,
                expires_at: row.expires_at,
                last_used_at: row.last_used_at,
                created_at: row.created_at,
            }
        })
        .collect();

    Ok(Json(result))
}

pub async fn create_v1_token_handler(
    State(state): State<Arc<AppState>>,
    user: AuthenticatedUser,
    Json(payload): Json<CreatePatRequest>,
) -> Result<Json<PatResponse>, StatusCode> {
    let random_str: String = rand::thread_rng()
        .sample_iter(&Alphanumeric)
        .take(32)
        .map(char::from)
        .collect();
    let raw_token = format!("pkgd_pat_{}", random_str);
    let token_prefix = raw_token[..13].to_string(); // e.g. "pkgd_pat_a1b2"
    let token_hash = crate::utils::hash_token(&raw_token);

    let id = crate::utils::generate_token_id();

    let valid_scopes = if payload.scopes.is_empty() {
        vec!["publish".to_string()]
    } else {
        payload.scopes
            .into_iter()
            .filter(|s| crate::models::VALID_SCOPES.contains(&s.as_str()))
            .collect()
    };
    let scopes_json = serde_json::to_string(&valid_scopes).unwrap_or_else(|_| "[]".to_string());

    let expires_at = payload.expires_in_days.map(|days| {
        chrono::Utc::now().naive_utc() + chrono::Duration::days(days)
    });

    let name = if payload.name.trim().is_empty() {
        "CLI Token".to_string()
    } else {
        payload.name.trim().to_string()
    };

    let row: (String, String, String, String, Option<chrono::NaiveDateTime>, chrono::NaiveDateTime) = sqlx::query_as(
        "INSERT INTO personal_access_tokens (id, user_id, name, token_prefix, token_hash, scopes, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         RETURNING id, name, token_prefix, scopes, expires_at, created_at"
    )
    .bind(&id)
    .bind(user.id)
    .bind(&name)
    .bind(&token_prefix)
    .bind(&token_hash)
    .bind(&scopes_json)
    .bind(expires_at)
    .fetch_one(&state.db)
    .await
    .map_err(|e| {
        tracing::error!("Database error creating PAT: {}", e);
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    Ok(Json(PatResponse {
        id: row.0,
        name: row.1,
        token: raw_token,
        token_prefix: row.2,
        scopes: valid_scopes,
        expires_at: row.4,
        created_at: row.5,
    }))
}

pub async fn revoke_v1_token_handler(
    State(state): State<Arc<AppState>>,
    user: AuthenticatedUser,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, StatusCode> {
    let result = sqlx::query(
        "DELETE FROM personal_access_tokens WHERE id = $1 AND user_id = $2"
    )
    .bind(&id)
    .bind(user.id)
    .execute(&state.db)
    .await
    .map_err(|e| {
        tracing::error!("Database error revoking PAT: {}", e);
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    if result.rows_affected() == 0 {
        return Err(StatusCode::NOT_FOUND);
    }

    Ok((StatusCode::OK, "Token revoked successfully."))
}


pub async fn regenerate_token_handler(
    State(state): State<Arc<AppState>>,
    user: AuthenticatedUser,
) -> Result<Json<AuthResponse>, StatusCode> {
    // Delete current token by hash
    let current_hash = crate::utils::hash_token(&user.token);
    sqlx::query("DELETE FROM api_tokens WHERE token_hash = $1")
        .bind(&current_hash)
        .execute(&state.db)
        .await
        .map_err(|e| {
            tracing::error!("Failed to delete old token: {}", e);
            StatusCode::INTERNAL_SERVER_ERROR
        })?;

    // Generate new token and store SHA-256 hash only
    let token: String = rand::thread_rng()
        .sample_iter(&Alphanumeric)
        .take(32)
        .map(char::from)
        .collect();
    let token_id = crate::utils::generate_token_id();
    let token_prefix = token[..8].to_string();
    let token_hash = crate::utils::hash_token(&token);

    sqlx::query(
        "INSERT INTO api_tokens (id, user_id, name, token_prefix, token_hash) VALUES ($1, $2, $3, $4, $5)"
    )
        .bind(&token_id)
        .bind(user.id)
        .bind("Regenerated Token")
        .bind(&token_prefix)
        .bind(&token_hash)
        .execute(&state.db)
        .await
        .map_err(|e| {
            tracing::error!("Failed to insert new token: {}", e);
            StatusCode::INTERNAL_SERVER_ERROR
        })?;

    Ok(Json(AuthResponse {
        token,
        message: "New token generated successfully. Previous token invalidated.".to_string(),
    }))
}

pub async fn list_public_keys_handler(
    State(state): State<Arc<AppState>>,
    user: AuthenticatedUser,
) -> Result<Json<Vec<PublicKeyEntry>>, StatusCode> {
    let keys: Vec<PublicKeyEntry> = sqlx::query_as("SELECT key_name as name, public_key as key FROM user_public_keys WHERE user_id = $1 ORDER BY created_at DESC")
        .bind(user.id)
        .fetch_all(&state.db)
        .await
        .map_err(|e| {
            tracing::error!("Failed to list public keys: {}", e);
            StatusCode::INTERNAL_SERVER_ERROR
        })?;

    Ok(Json(keys))
}

pub async fn add_public_key_handler(
    State(state): State<Arc<AppState>>,
    user: AuthenticatedUser,
    Json(payload): Json<AddKeyRequest>,
) -> Result<Json<PublicKeyEntry>, StatusCode> {
    // Basic validation for hex string (32-byte Ed25519 public key = 64 hex chars)
    if payload.public_key.len() != 64 || !payload.public_key.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(StatusCode::BAD_REQUEST);
    }

    let row: (String, String) = sqlx::query_as("INSERT INTO user_public_keys (user_id, key_name, public_key) VALUES ($1, $2, $3) RETURNING key_name, public_key")
        .bind(user.id)
        .bind(&payload.name)
        .bind(&payload.public_key)
        .fetch_one(&state.db)
        .await
        .map_err(|e| {
            tracing::error!("Failed to add public key: {}", e);
            StatusCode::INTERNAL_SERVER_ERROR
        })?;

    Ok(Json(PublicKeyEntry {
        name: row.0,
        key: row.1,
    }))
}

pub async fn delete_public_key_handler(
    State(state): State<Arc<AppState>>,
    user: AuthenticatedUser,
    Path(key): Path<String>,
) -> Result<impl IntoResponse, StatusCode> {
    let result = sqlx::query("DELETE FROM user_public_keys WHERE user_id = $1 AND public_key = $2")
        .bind(user.id)
        .bind(&key)
        .execute(&state.db)
        .await
        .map_err(|e| {
            tracing::error!("Failed to delete public key: {}", e);
            StatusCode::INTERNAL_SERVER_ERROR
        })?;

    if result.rows_affected() == 0 {
        return Err(StatusCode::NOT_FOUND);
    }

    Ok((StatusCode::OK, "Public key deleted successfully."))
}
