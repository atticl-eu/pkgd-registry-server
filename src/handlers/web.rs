use axum::{
    extract::{Path, State},
    http::{header, HeaderMap},
    response::{Html, IntoResponse, Response},
};
use std::collections::HashSet;
use std::sync::Arc;
use tera::Context;
use tracing::error;
use crate::state::AppState;
use crate::error::AppError;
use crate::models::{PackageDisplay, PackageManifest, ProfilePackage};
use crate::utils::{get_latest_version, get_all_versions, split_package_name, is_valid_package_name};
use md5;

fn resolve_base_url(headers: &HeaderMap) -> String {
    if let Ok(env_url) = std::env::var("BASE_URL") {
        let trimmed = env_url.trim().trim_end_matches('/');
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }

    let host = headers
        .get("x-forwarded-host")
        .or_else(|| headers.get(header::HOST))
        .and_then(|v| v.to_str().ok())
        .map(|s| s.split(',').next().unwrap_or("").trim())
        .filter(|s| !s.is_empty());

    if let Some(host) = host
        && host.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == ':') {
            let proto = headers
                .get("x-forwarded-proto")
                .and_then(|v| v.to_str().ok())
                .map(|s| s.split(',').next().unwrap_or("").trim())
                .filter(|p| *p == "http" || *p == "https")
                .unwrap_or_else(|| {
                    if host.starts_with("localhost") || host.starts_with("127.0.0.1") {
                        "http"
                    } else {
                        "https"
                    }
                });
            return format!("{}://{}", proto, host);
        }

    "https://pkgd.cc".to_string()
}

fn clean_meta_description(text: &str, max_chars: usize) -> String {
    let normalized: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
    let count = normalized.chars().count();
    if count <= max_chars || max_chars == 0 {
        return normalized;
    }
    let mut out: String = normalized.chars().take(max_chars.saturating_sub(1)).collect();
    out.push('…');
    out
}

fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

fn resolve_avatar_url(avatar_url: Option<String>, seed: &str) -> String {
    avatar_url
        .filter(|s| {
            let t = s.trim();
            t.starts_with("https://") || t.starts_with("http://")
        })
        .unwrap_or_else(|| {
            format!(
                "https://www.gravatar.com/avatar/{:x}?d=identicon",
                md5::compute(seed.to_lowercase())
            )
        })
}

fn serialize_json_ld(value: &serde_json::Value) -> String {
    serde_json::to_string(value)
        .unwrap_or_else(|_| "{}".to_string())
        .replace("</", "<\\/")
}

pub async fn home_handler(
    headers: HeaderMap,
    State(state): State<Arc<AppState>>,
) -> Result<Html<String>, AppError> {
    let mut packages = Vec::new();
    
    let recent_result = sqlx::query_as::<_, (String, i64, bool, String)>("SELECT name, downloads, is_verified, safety_status FROM packages ORDER BY updated_at DESC LIMIT 10")
        .fetch_all(&state.db)
        .await;

    match recent_result {
        Ok(recent_packages) => {
            let index = state.package_index.read().await;

            // Batch-load author verification & badges in a single query instead of 2N queries
            let author_names: Vec<String> = recent_packages
                .iter()
                .filter_map(|(name, _, _, _)| {
                    index.get(name).and_then(|pkg| pkg.author.clone())
                })
                .collect::<std::collections::HashSet<_>>()
                .into_iter()
                .collect();

            let mut author_meta: std::collections::HashMap<String, (bool, Vec<String>)> =
                std::collections::HashMap::new();
            if !author_names.is_empty() {
                let rows: Vec<(String, bool, String)> = sqlx::query_as(
                    "SELECT username, is_verified, badges FROM users WHERE username = ANY($1)"
                )
                .bind(&author_names)
                .fetch_all(&state.db)
                .await
                .unwrap_or_default();

                for (uname, verified, badges_raw) in rows {
                    let parsed = crate::utils::parse_json_strings(&badges_raw);
                    author_meta.insert(uname, (verified, crate::utils::get_priority_badges(&parsed, 3)));
                }
            }

            for (name, downloads, is_verified, safety_status) in recent_packages {
                if let Some(pkg) = index.get(&name) {
                    let (is_author_verified, top_badges) = pkg
                        .author
                        .as_deref()
                        .and_then(|a| author_meta.get(a))
                        .cloned()
                        .unwrap_or_else(|| (false, Vec::new()));

                    let (namespace, package_name) = split_package_name(&pkg.name);
                    packages.push(PackageDisplay {
                        name: pkg.name.clone(),
                        namespace,
                        package_name,
                        version: pkg.version.clone(),
                        description: pkg.description.as_deref().unwrap_or("").to_string(),
                        author: pkg.author.as_deref().unwrap_or("").to_string(),
                        author_badges: top_badges,
                        downloads,
                        is_verified,
                        is_author_verified,
                        safety_status,
                    });
                }
            }
        },
        Err(e) => {
            error!("Database error in home_handler: {}", e);
            let index = state.package_index.read().await;
            for pkg in index.values().take(10) {
                let (namespace, package_name) = split_package_name(&pkg.name);
                packages.push(PackageDisplay {
                    name: pkg.name.clone(),
                    namespace,
                    package_name,
                    version: pkg.version.clone(),
                    description: pkg.description.as_deref().unwrap_or("").to_string(),
                    author: pkg.author.as_deref().unwrap_or("").to_string(),
                    author_badges: Vec::new(),
                    downloads: 0,
                    is_verified: false,
                    is_author_verified: false,
                    safety_status: "safe".to_string(),
                });
            }
        }
    }

    let base_url = resolve_base_url(&headers);
    let canonical_url = format!("{}/", base_url);
    let json_ld = serialize_json_ld(&serde_json::json!({
        "@context": "https://schema.org",
        "@type": "WebSite",
        "name": "pkgd Registry",
        "url": &canonical_url,
        "description": "Discover, install, and publish packages with pkgd Registry — the open-source package registry and CLI for Linux.",
        "potentialAction": {
            "@type": "SearchAction",
            "target": format!("{}/packages/{{search_term_string}}", base_url),
            "query-input": "required name=search_term_string"
        }
    }));

    let mut context = Context::new();
    context.insert("packages", &packages);
    context.insert("base_url", &base_url);
    context.insert("canonical_url", &canonical_url);
    context.insert("json_ld", &json_ld);
    let html_content = state.tera.render("index.html", &context)?;
    Ok(Html(html_content))
}

pub async fn register_page_handler(
    headers: HeaderMap,
    State(state): State<Arc<AppState>>,
) -> Result<Html<String>, AppError> {
    let base_url = resolve_base_url(&headers);
    let mut context = Context::new();
    context.insert("canonical_url", &format!("{}/register", base_url));
    let html_content = state.tera.render("register.html", &context)?;
    Ok(Html(html_content))
}

pub async fn login_page_handler(
    headers: HeaderMap,
    State(state): State<Arc<AppState>>,
) -> Result<Html<String>, AppError> {
    let base_url = resolve_base_url(&headers);
    let mut context = Context::new();
    context.insert("canonical_url", &format!("{}/login", base_url));
    let html_content = state.tera.render("login.html", &context)?;
    Ok(Html(html_content))
}

pub async fn install_sh_handler() -> Result<Response, AppError> {
    let content = std::fs::read_to_string("install.sh")
        .map_err(|e| {
            tracing::error!("Failed to read install.sh: {}", e);
            AppError::NotFound
        })?;

    Ok((
        [("content-type", "text/x-sh")],
        content,
    ).into_response())
}

pub async fn tos_handler(
    headers: HeaderMap,
    State(state): State<Arc<AppState>>,
) -> Result<Html<String>, AppError> {
    let base_url = resolve_base_url(&headers);
    let mut context = Context::new();
    context.insert("canonical_url", &format!("{}/tos", base_url));
    let html_content = state.tera.render("tos.html", &context)?;
    Ok(Html(html_content))
}

pub async fn privacy_handler(
    headers: HeaderMap,
    State(state): State<Arc<AppState>>,
) -> Result<Html<String>, AppError> {
    let base_url = resolve_base_url(&headers);
    let mut context = Context::new();
    context.insert("canonical_url", &format!("{}/privacy", base_url));
    let html_content = state.tera.render("privacy.html", &context)?;
    Ok(Html(html_content))
}

pub async fn robots_txt_handler(headers: HeaderMap) -> impl IntoResponse {
    let base_url = resolve_base_url(&headers);
    let body = format!(
        "User-agent: *\n\
         Allow: /\n\
         Disallow: /api/\n\
         Disallow: /dashboard\n\
         Disallow: /settings\n\
         Disallow: /download/\n\
         \n\
         Sitemap: {}/sitemap.xml\n",
        base_url
    );
    ([(header::CONTENT_TYPE, "text/plain; charset=utf-8")], body)
}

pub async fn sitemap_xml_handler(
    headers: HeaderMap,
    State(state): State<Arc<AppState>>,
) -> Result<Response, AppError> {
    let base_url = resolve_base_url(&headers);
    let mut xml = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\">\n");

    let static_pages = [
        ("/", "daily", "1.0"),
        ("/tos", "monthly", "0.3"),
        ("/privacy", "monthly", "0.3"),
    ];
    for (path, changefreq, priority) in static_pages {
        let loc = xml_escape(&format!("{}{}", base_url, path));
        xml.push_str(&format!(
            "  <url><loc>{}</loc><changefreq>{}</changefreq><priority>{}</priority></url>\n",
            loc, changefreq, priority
        ));
    }

    let db_packages: Vec<(String, Option<chrono::NaiveDateTime>)> = sqlx::query_as(
        "SELECT name, updated_at FROM packages WHERE COALESCE(safety_status, 'safe') != 'malware' ORDER BY updated_at DESC"
    )
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();

    let mut seen_packages = HashSet::new();
    for (name, updated_at) in db_packages {
        seen_packages.insert(name.clone());
        let loc = xml_escape(&format!("{}/packages/{}", base_url, name));
        let lastmod = updated_at
            .map(|dt| format!("<lastmod>{}</lastmod>", dt.format("%Y-%m-%d")))
            .unwrap_or_default();
        xml.push_str(&format!(
            "  <url><loc>{}</loc>{}<changefreq>weekly</changefreq><priority>0.8</priority></url>\n",
            loc, lastmod
        ));
    }

    {
        let index = state.package_index.read().await;
        for name in index.keys() {
            if !seen_packages.contains(name) {
                let loc = xml_escape(&format!("{}/packages/{}", base_url, name));
                xml.push_str(&format!(
                    "  <url><loc>{}</loc><changefreq>weekly</changefreq><priority>0.8</priority></url>\n",
                    loc
                ));
            }
        }
    }

    let usernames: Vec<String> = sqlx::query_scalar(
        "SELECT username FROM users WHERE COALESCE(is_suspended, FALSE) = FALSE ORDER BY id ASC"
    )
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();

    for uname in usernames {
        let loc = xml_escape(&format!("{}/users/{}", base_url, uname));
        xml.push_str(&format!(
            "  <url><loc>{}</loc><changefreq>weekly</changefreq><priority>0.6</priority></url>\n",
            loc
        ));
    }

    let orgs: Vec<String> = sqlx::query_scalar("SELECT name FROM organizations ORDER BY id ASC")
        .fetch_all(&state.db)
        .await
        .unwrap_or_default();

    for org_name in orgs {
        let loc = xml_escape(&format!("{}/orgs/{}", base_url, org_name));
        xml.push_str(&format!(
            "  <url><loc>{}</loc><changefreq>weekly</changefreq><priority>0.6</priority></url>\n",
            loc
        ));
    }

    xml.push_str("</urlset>\n");

    Ok(([(header::CONTENT_TYPE, "application/xml; charset=utf-8")], xml).into_response())
}

pub async fn user_profile_web_handler(
    headers: HeaderMap,
    Path(username): Path<String>,
    State(state): State<Arc<AppState>>,
) -> Result<Response, AppError> {
    let user_record: Option<(i64, String, String, String, String, String, Option<String>, Option<String>, Option<String>, Option<String>, bool, bool)> = sqlx::query_as(
        "SELECT id, username, role, badges, tier, bio, avatar_url, github_url, twitter_url, website_url, is_verified, is_suspended FROM users WHERE username = $1"
    )
    .bind(&username)
    .fetch_optional(&state.db)
    .await
    .map_err(|_| AppError::InternalError("Database error".to_string()))?;

    let (user_id, user_username, user_role, user_badges_str, user_tier, user_bio, avatar_url, github_url, twitter_url, website_url, is_verified, is_suspended) = match user_record {
        Some(u) => u,
        None => return Ok(AppError::NotFound.into_response()),
    };

    let mut packages = Vec::new();
    let mut total_downloads: i64 = 0;
    
    let db_packages: Vec<(String, String, i64, bool, String)> = sqlx::query_as(
        "SELECT p.name, p.package_name, p.downloads, p.is_verified, p.safety_status
         FROM packages p
         JOIN package_owners po
           ON p.package_name = po.package_name AND p.namespace = po.namespace
         WHERE po.user_id = $1
         ORDER BY p.downloads DESC"
    )
    .bind(user_id)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();

    for (full_name, pkg_name, downloads, is_verified, safety_status) in db_packages {
        let (namespace, _) = split_package_name(&full_name);
        total_downloads += downloads;
        packages.push(ProfilePackage { 
            name: full_name, 
            namespace,
            package_name: pkg_name,
            downloads,
            is_verified,
            safety_status,
        });
    }

    let badges = crate::utils::parse_json_strings(&user_badges_str);

    let base_url = resolve_base_url(&headers);
    let canonical_url = format!("{}/users/{}", base_url, user_username);
    let resolved_avatar = resolve_avatar_url(avatar_url, &user_username);
    let page_title = format!("{} | pkgd Registry", user_username);
    let meta_description = if user_bio.trim().is_empty() {
        format!(
            "{} on pkgd Registry — {} published packages and {} total downloads.",
            user_username,
            packages.len(),
            total_downloads
        )
    } else {
        clean_meta_description(&user_bio, 160)
    };
    let json_ld = serialize_json_ld(&serde_json::json!({
        "@context": "https://schema.org",
        "@type": "ProfilePage",
        "url": &canonical_url,
        "mainEntity": {
            "@type": "Person",
            "name": &user_username,
            "description": &meta_description,
            "image": &resolved_avatar,
            "url": &canonical_url
        }
    }));

    let safe_url = |u: Option<String>| u.filter(|s| s.starts_with("https://") || s.starts_with("http://"));
    let mut context = Context::new();
    context.insert("username", &user_username);
    context.insert("role", &user_role);
    context.insert("badges", &badges);
    context.insert("tier", &user_tier);
    context.insert("bio", &user_bio);
    context.insert("avatar_url", &resolved_avatar);
    context.insert("github_url", &safe_url(github_url));
    context.insert("twitter_url", &safe_url(twitter_url));
    context.insert("website_url", &safe_url(website_url));
    context.insert("is_verified", &is_verified);
    context.insert("is_suspended", &is_suspended);
    context.insert("packages", &packages);
    context.insert("total_downloads", &total_downloads);
    context.insert("canonical_url", &canonical_url);
    context.insert("page_title", &page_title);
    context.insert("meta_description", &meta_description);
    context.insert("json_ld", &json_ld);

    let organizations: Vec<String> = sqlx::query_scalar(
        "SELECT o.name
         FROM organizations o
         JOIN organization_members om ON om.org_id = o.id
         WHERE om.user_id = $1
         ORDER BY o.name ASC"
    )
    .bind(user_id)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();
    context.insert("organizations", &organizations);

    let html_content = state.tera.render("profile.html", &context)?;
    Ok(Html(html_content).into_response())
}

pub async fn org_profile_web_handler(
    headers: HeaderMap,
    Path(name): Path<String>,
    State(state): State<Arc<AppState>>,
) -> Result<Response, AppError> {
    let clean_name = name.trim_start_matches('@');
    let org_row: Option<(i64, String, String, String, Option<String>, Option<String>, bool)> = sqlx::query_as(
        "SELECT id, name, display_name, bio, avatar_url, website_url, is_verified FROM organizations WHERE LOWER(name) = LOWER($1)"
    )
    .bind(clean_name)
    .fetch_optional(&state.db)
    .await
    .map_err(|_| AppError::InternalError("Database error".to_string()))?;

    let (org_id, org_name, display_name, bio, avatar_url, website_url, is_verified) = match org_row {
        Some(o) => o,
        None => return Ok(AppError::NotFound.into_response()),
    };

    let db_packages: Vec<(String, String, i64, bool, String)> = sqlx::query_as(
        "SELECT name, COALESCE(package_name, name), downloads, is_verified, safety_status
         FROM packages
         WHERE namespace = $1
         ORDER BY downloads DESC"
    )
    .bind(format!("@{}", org_name))
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();

    let mut packages = Vec::new();
    let mut total_downloads: i64 = 0;
    for (full_name, pkg_name, downloads, is_pkg_verified, safety_status) in db_packages {
        let (namespace, _) = split_package_name(&full_name);
        total_downloads += downloads;
        packages.push(ProfilePackage { 
            name: full_name, 
            namespace,
            package_name: pkg_name,
            downloads,
            is_verified: is_pkg_verified,
            safety_status,
        });
    }

    let members: Vec<String> = sqlx::query_scalar(
        "SELECT u.username FROM organization_members om JOIN users u ON u.id = om.user_id WHERE om.org_id = $1 ORDER BY CASE om.role WHEN 'owner' THEN 1 WHEN 'admin' THEN 2 WHEN 'maintainer' THEN 3 ELSE 4 END, u.username ASC"
    )
    .bind(org_id)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();

    let mut badges = Vec::new();
    if is_verified {
        badges.push("verified".to_string());
    }
    badges.push("organization".to_string());

    let base_url = resolve_base_url(&headers);
    let canonical_url = format!("{}/orgs/{}", base_url, org_name);
    let resolved_avatar = resolve_avatar_url(avatar_url, &org_name);
    let page_title = format!("{} (@{}) | pkgd Registry", display_name, org_name);
    let meta_description = if bio.trim().is_empty() {
        format!(
            "{} (@{}) organization on pkgd Registry — {} published packages and {} total downloads.",
            display_name,
            org_name,
            packages.len(),
            total_downloads
        )
    } else {
        clean_meta_description(&bio, 160)
    };
    let json_ld = serialize_json_ld(&serde_json::json!({
        "@context": "https://schema.org",
        "@type": "ProfilePage",
        "url": &canonical_url,
        "mainEntity": {
            "@type": "Organization",
            "name": &display_name,
            "alternateName": format!("@{}", org_name),
            "description": &meta_description,
            "image": &resolved_avatar,
            "url": &canonical_url
        }
    }));

    let mut context = Context::new();
    context.insert("username", &format!("@{}", org_name));
    context.insert("display_name", &display_name);
    context.insert("role", &"Organization".to_string());
    context.insert("badges", &badges);
    context.insert("tier", &"Organization".to_string());
    context.insert("bio", &bio);
    context.insert("avatar_url", &resolved_avatar);
    context.insert("github_url", &None::<String>);
    context.insert("twitter_url", &None::<String>);
    context.insert("website_url", &website_url);
    context.insert("is_verified", &is_verified);
    context.insert("is_suspended", &false);
    context.insert("packages", &packages);
    context.insert("total_downloads", &total_downloads);
    context.insert("members", &members);
    context.insert("canonical_url", &canonical_url);
    context.insert("page_title", &page_title);
    context.insert("meta_description", &meta_description);
    context.insert("json_ld", &json_ld);

    let html_content = state.tera.render("profile.html", &context)?;
    Ok(Html(html_content).into_response())
}

pub async fn dashboard_page_handler(
    State(state): State<Arc<AppState>>,
) -> Result<Html<String>, AppError> {
    let context = Context::new();
    let html_content = state.tera.render("dashboard.html", &context)?;
    Ok(Html(html_content))
}

pub async fn profile_edit_page_handler(
    State(state): State<Arc<AppState>>,
) -> Result<Html<String>, AppError> {
    let context = Context::new();
    let html_content = state.tera.render("profile_edit.html", &context)?;
    Ok(Html(html_content))
}

pub async fn package_web_handler(
    headers: HeaderMap,
    Path(path): Path<String>,
    State(state): State<Arc<AppState>>,
) -> Result<Response, AppError> {
    // path can be:
    // "@cvrf/router" -> latest
    // "@cvrf/router/1.0.0" -> specific version
    // "router" -> latest (@global)
    // "router/1.0.0" -> specific version (@global)

    // Check if the last part is a version
    let (name, version) = if let Some(idx) = path.rfind('/') {
        let potential_version = &path[idx+1..];
        // If it starts with @ and only has one slash, it's just the name (e.g. @cvrf/router)
        if path.starts_with('@') && path.chars().filter(|&c| c == '/').count() == 1 {
            (path.as_str(), None)
        } else if !path.starts_with('@') && path.chars().filter(|&c| c == '/').count() == 0 {
            // Should not happen with rfind, but for safety
            (path.as_str(), None)
        } else {
            // It has enough slashes to potentially have a version
            if semver::Version::parse(potential_version).is_ok() {
                (&path[..idx], Some(potential_version))
            } else {
                (path.as_str(), None)
            }
        }
    } else {
        (path.as_str(), None)
    };

    if !is_valid_package_name(name) {
        return Err(AppError::NotFound);
    }

    let version = match version {
        Some(v) => {
            if semver::Version::parse(v).is_err() {
                return Err(AppError::NotFound);
            }
            v.to_string()
        }
        None => get_latest_version(name).ok_or(AppError::NotFound)?,
    };

    let (namespace, pkg_name) = split_package_name(name);
    let manifest_path = format!("./storage/packages/{}/{}/{}/package.json", namespace, pkg_name, version);

    if !std::path::Path::new(&manifest_path).exists() {
         return Err(AppError::NotFound);
    }

    let raw_json = std::fs::read_to_string(manifest_path)?;
    let manifest: PackageManifest = serde_json::from_str(&raw_json)?;

    let db_pkg: (i64, bool, String, bool, String) = sqlx::query_as(
        "SELECT downloads, is_verified, safety_status, COALESCE(is_deprecated, FALSE), COALESCE(deprecation_message, '') FROM packages WHERE name = $1"
    )
        .bind(name)
        .fetch_optional(&state.db)
        .await
        .map_err(|e| AppError::InternalError(e.to_string()))?
        .unwrap_or((0, false, "safe".to_string(), false, String::new()));

    let versions = get_all_versions(name);

    let author_badges_raw: Option<String> = if let Some(ref author_name) = manifest.author {
        sqlx::query_scalar("SELECT badges FROM users WHERE username = $1")
            .bind(author_name)
            .fetch_optional(&state.db)
            .await
            .ok()
            .flatten()
    } else {
        None
    };
    let author_badges = author_badges_raw
        .map(|s| crate::utils::parse_json_strings(&s))
        .unwrap_or_default();
    let top_author_badges = crate::utils::get_priority_badges(&author_badges, 3);

    let channels: Vec<crate::models::PackageChannel> = sqlx::query_as(
        "SELECT id, package_id, name, visibility, enrollment_mode, rollout_percent, target_version, created_at, updated_at
         FROM package_channels
         WHERE package_id = $1 AND visibility != 'private'
         ORDER BY id ASC"
    )
    .bind(name)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();

    let yank_rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT version, COALESCE(reason, '') FROM package_yanks WHERE package_name = $1"
    )
    .bind(name)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();
    let yanked_versions: Vec<String> = yank_rows.iter().map(|(v, _)| v.clone()).collect();
    let yank_reason: String = yank_rows
        .iter()
        .find(|(v, _)| v == &manifest.version)
        .map(|(_, r)| r.clone())
        .unwrap_or_default();
    let is_yanked = yanked_versions.contains(&manifest.version);
    let readme = crate::utils::find_package_readme(&manifest.name, &manifest.version);

    let display_name = format!("{}/{}", namespace, pkg_name);
    let base_url = resolve_base_url(&headers);
    let canonical_url = format!("{}/packages/{}", base_url, manifest.name);
    let raw_desc = manifest.description.as_deref().unwrap_or("").trim();
    let meta_description = if raw_desc.is_empty() {
        format!(
            "Install {} v{} from the pkgd Registry. View dependencies, release channels, and documentation.",
            display_name, manifest.version
        )
    } else {
        clean_meta_description(raw_desc, 160)
    };

    let mut pkg_ld = serde_json::json!({
        "@context": "https://schema.org",
        "@type": "SoftwareApplication",
        "name": &manifest.name,
        "softwareVersion": &manifest.version,
        "applicationCategory": "DeveloperApplication",
        "operatingSystem": "Linux",
        "url": &canonical_url,
        "description": &meta_description,
        "interactionStatistic": {
            "@type": "InteractionCounter",
            "interactionType": "https://schema.org/DownloadAction",
            "userInteractionCount": db_pkg.0
        }
    });
    if let Some(ref author_name) = manifest.author
        && !author_name.trim().is_empty() {
            pkg_ld["author"] = serde_json::json!({
                "@type": "Person",
                "name": author_name,
                "url": format!("{}/users/{}", base_url, author_name)
            });
        }
    let json_ld = serialize_json_ld(&pkg_ld);

    let mut context = Context::new();
    context.insert("manifest", &manifest);
    context.insert("display_name", &display_name);
    context.insert("raw_json", &raw_json);
    context.insert("downloads", &db_pkg.0);
    context.insert("is_verified", &db_pkg.1);
    context.insert("safety_status", &db_pkg.2);
    context.insert("is_deprecated", &db_pkg.3);
    context.insert("deprecation_message", &db_pkg.4);
    context.insert("versions", &versions);
    context.insert("author_badges", &top_author_badges);
    context.insert("channels", &channels);
    context.insert("yanked_versions", &yanked_versions);
    context.insert("is_yanked", &is_yanked);
    context.insert("yank_reason", &yank_reason);
    context.insert("readme", &readme);
    context.insert("canonical_url", &canonical_url);
    context.insert("meta_description", &meta_description);
    context.insert("json_ld", &json_ld);

    let html_content = state.tera.render("package.html", &context)?;
    Ok(Html(html_content).into_response())
}
