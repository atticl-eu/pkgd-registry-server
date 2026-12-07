use axum::{
    extract::FromRequestParts,
    http::{request::Parts, StatusCode},
};
use sqlx::postgres::PgPool;
use std::sync::Arc;
use tokio::sync::RwLock;
use std::collections::HashMap;
use tera::Tera;
use crate::models::PackageManifest;

pub struct AppState {
    pub tera: Tera,
    pub package_index: RwLock<HashMap<String, PackageManifest>>,
    pub file_map: RwLock<HashMap<String, String>>,
    pub package_locks: RwLock<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    pub db: PgPool,
}

impl AppState {
    pub async fn lock_package(&self, package_name: &str) -> Arc<tokio::sync::Mutex<()>> {
        let key = package_name.to_lowercase();
        {
            let locks = self.package_locks.read().await;
            if let Some(lock) = locks.get(&key) {
                return Arc::clone(lock);
            }
        }
        let mut locks = self.package_locks.write().await;
        Arc::clone(
            locks
                .entry(key)
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
        )
    }
}

#[derive(Clone, Debug)]
pub struct AuthenticatedUser {
    pub id: i64, 
    pub username: String,
    pub role: String,
    pub badges: Vec<String>,
    pub scopes: Vec<String>,
    pub tier: String,
    pub is_pat: bool,
    pub token: String,
    pub org_id: Option<i64>,
}

impl AuthenticatedUser {
    pub fn has_scope(&self, scope: &str) -> bool {
        if !self.is_pat {
            return true;
        }
        self.scopes.iter().any(|s| s == scope || s == "admin")
    }

    pub fn is_admin(&self) -> bool {
        self.role == "admin" || self.tier == "staff"
    }

    pub fn is_moderator_or_admin(&self) -> bool {
        self.role == "admin" || self.role == "moderator" || self.tier == "staff"
    }
}

pub struct OptionalAuthenticatedUser(pub Option<AuthenticatedUser>);

fn extract_token_from_parts(parts: &Parts) -> Option<String> {
    if let Some(auth_header) = parts.headers.get("Authorization")
        .and_then(|h| h.to_str().ok())
        .filter(|h| h.starts_with("Bearer "))
    {
        return Some(auth_header.trim_start_matches("Bearer ").trim().to_string());
    }

    // Fallback to cookie
    if let Some(cookie_header) = parts.headers.get("Cookie").and_then(|h| h.to_str().ok()) {
        for cookie in cookie_header.split(';') {
            let parts: Vec<&str> = cookie.trim().splitn(2, '=').collect();
            if parts.len() == 2 {
                let name = parts[0].trim();
                let value = parts[1].trim();
                if name == "token" || name == "pkgd_token" || name == "session" {
                    return Some(value.to_string());
                }
            }
        }
    }

    None
}

impl FromRequestParts<Arc<AppState>> for AuthenticatedUser {
    type Rejection = StatusCode;

    async fn from_request_parts(parts: &mut Parts, state: &Arc<AppState>) -> Result<Self, Self::Rejection> {
        let token = extract_token_from_parts(parts).ok_or(StatusCode::UNAUTHORIZED)?;

        if token.starts_with("pkgd_pat_") {
            let token_hash = crate::utils::hash_token(&token);
            let user_opt = sqlx::query_as::<_, (i64, String, String, String, String, bool, String, Option<chrono::NaiveDateTime>, String)>(
                "SELECT users.id, users.username, users.role, users.badges, users.tier, users.is_suspended, pat.scopes, pat.expires_at, pat.id
                 FROM personal_access_tokens pat
                 JOIN users ON users.id = pat.user_id
                 WHERE pat.token_hash = $1"
            )
            .bind(&token_hash)
            .fetch_optional(&state.db)
            .await
            .map_err(|e| {
                tracing::error!("Database error during PAT authentication: {}", e);
                StatusCode::INTERNAL_SERVER_ERROR
            })?;

            let (id, username, role, badges_str, tier, is_suspended, scopes_str, expires_at, pat_id) = 
                user_opt.ok_or(StatusCode::UNAUTHORIZED)?;

            if is_suspended {
                tracing::warn!("Suspended user '{}' attempted access with PAT", username);
                return Err(StatusCode::FORBIDDEN);
            }

            if let Some(exp) = expires_at
                && exp < chrono::Utc::now().naive_utc() {
                    tracing::warn!("Expired PAT used by user '{}'", username);
                    return Err(StatusCode::UNAUTHORIZED);
                }

            // Update last_used_at
            let db_clone = state.db.clone();
            tokio::spawn(async move {
                let _ = sqlx::query("UPDATE personal_access_tokens SET last_used_at = CURRENT_TIMESTAMP WHERE id = $1")
                    .bind(pat_id)
                    .execute(&db_clone)
                    .await;
            });

            let badges = crate::utils::parse_json_strings(&badges_str);
            let scopes = crate::utils::parse_json_strings(&scopes_str);

            Ok(AuthenticatedUser {
                id,
                username,
                role,
                badges,
                scopes,
                tier,
                is_pat: true,
                token,
                org_id: None,
            })
        } else if token.starts_with("pkgd_org_") {
            let token_hash = crate::utils::hash_token(&token);
            let org_token_opt = sqlx::query_as::<_, (String, i64, String, String, Option<chrono::NaiveDateTime>)>(
                "SELECT ot.id, ot.org_id, orgs.name, ot.scopes, ot.expires_at
                 FROM organization_tokens ot
                 JOIN organizations orgs ON orgs.id = ot.org_id
                 WHERE ot.token_hash = $1"
            )
            .bind(&token_hash)
            .fetch_optional(&state.db)
            .await
            .map_err(|e| {
                tracing::error!("Database error during Org token authentication: {}", e);
                StatusCode::INTERNAL_SERVER_ERROR
            })?;

            let (token_id, org_id, org_name, scopes_str, expires_at) = 
                org_token_opt.ok_or(StatusCode::UNAUTHORIZED)?;

            if let Some(exp) = expires_at
                && exp < chrono::Utc::now().naive_utc() {
                    tracing::warn!("Expired Org token used for org '{}'", org_name);
                    return Err(StatusCode::UNAUTHORIZED);
                }

            let db_clone = state.db.clone();
            tokio::spawn(async move {
                let _ = sqlx::query("UPDATE organization_tokens SET last_used_at = CURRENT_TIMESTAMP WHERE id = $1")
                    .bind(token_id)
                    .execute(&db_clone)
                    .await;
            });

            let scopes = crate::utils::parse_json_strings(&scopes_str);

            Ok(AuthenticatedUser {
                id: 0,
                username: format!("org:{}", org_name),
                role: "maintainer".to_string(),
                badges: vec![],
                scopes,
                tier: "member".to_string(),
                is_pat: true,
                token,
                org_id: Some(org_id),
            })
        } else {
            let token_hash = crate::utils::hash_token(&token);
            let user_opt = sqlx::query_as::<_, (i64, String, String, String, String, bool, Option<chrono::NaiveDateTime>)>(
                "SELECT users.id, users.username, users.role, users.badges, users.tier, users.is_suspended, api_tokens.expires_at
                 FROM api_tokens
                 JOIN users ON users.id = api_tokens.user_id
                 WHERE api_tokens.token_hash = $1"
            )
            .bind(&token_hash)
            .fetch_optional(&state.db)
            .await
            .map_err(|e| {
                tracing::error!("Database error during session authentication: {}", e);
                StatusCode::INTERNAL_SERVER_ERROR
            })?;

            let (id, username, role, badges_str, tier, is_suspended, expires_at) =
                user_opt.ok_or(StatusCode::UNAUTHORIZED)?;

            if is_suspended {
                tracing::warn!("Suspended user '{}' attempted access with session token", username);
                return Err(StatusCode::FORBIDDEN);
            }

            if let Some(exp) = expires_at
                && exp < chrono::Utc::now().naive_utc()
            {
                tracing::warn!("Expired session token used by user '{}'", username);
                return Err(StatusCode::UNAUTHORIZED);
            }

            let badges = crate::utils::parse_json_strings(&badges_str);

            Ok(AuthenticatedUser {
                id,
                username,
                role,
                badges,
                scopes: crate::models::VALID_SCOPES.iter().map(|&s| s.to_string()).collect(),
                tier,
                is_pat: false,
                token,
                org_id: None,
            })
        }
    }
}

impl FromRequestParts<Arc<AppState>> for OptionalAuthenticatedUser {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, state: &Arc<AppState>) -> Result<Self, Self::Rejection> {
        let res = AuthenticatedUser::from_request_parts(parts, state).await.ok();
        Ok(OptionalAuthenticatedUser(res))
    }
}
