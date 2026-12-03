use std::collections::HashMap;
use crate::models::PackageManifest;

pub fn split_package_name(name: &str) -> (String, String) {
    if name.starts_with('@') {
        if let Some(idx) = name.find('/') {
            let namespace = &name[..idx];
            let package_name = &name[idx + 1..];
            return (namespace.to_string(), package_name.to_string());
        } else {
            // It's just a namespace like "@atticl"
            return (name.to_string(), "".to_string());
        }
    }
    ("@global".to_string(), name.to_string())
}

pub fn is_valid_package_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 100 {
        return false;
    }
    if name.starts_with('@') {
        let parts: Vec<&str> = name.split('/').collect();
        if parts.len() != 2 {
            return false;
        }
        let ns = parts[0].strip_prefix('@').unwrap_or("");
        let pkg = parts[1];
        !ns.is_empty() && is_valid_identifier(ns) && !pkg.is_empty() && is_valid_identifier(pkg)
    } else {
        is_valid_identifier(name)
    }
}

pub fn is_valid_identifier(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

pub fn is_valid_filename(fname: &str) -> bool {
    !fname.is_empty()
        && !fname.contains('/')
        && !fname.contains('\\')
        && !fname.contains("..")
        && fname.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.' || c == '@')
}

pub fn migrate_storage() {
    let storage_dir = std::path::Path::new("./storage");
    let packages_dir = storage_dir.join("packages");
    
    if !packages_dir.exists() {
        let _ = std::fs::create_dir_all(&packages_dir);
    }
}

pub fn build_initial_index(file_map: &mut HashMap<String, String>) -> HashMap<String, PackageManifest> {
    let mut index: HashMap<String, PackageManifest> = HashMap::new();
    let root = std::path::Path::new("./storage/packages");
    
    if !root.exists() {
        let _ = std::fs::create_dir_all(root);
        return index;
    }

    fn walk_dir(dir: &std::path::Path, index: &mut HashMap<String, PackageManifest>, file_map: &mut HashMap<String, String>) {
        if let Ok(entries) = std::fs::read_dir(dir) {
            for entry in entries.filter_map(Result::ok) {
                let path = entry.path();
                if path.is_dir() {
                    walk_dir(&path, index, file_map);
                } else {
                    let file_name = entry.file_name().to_string_lossy().to_string();
                    if file_name.ends_with(".json") {
                        if let Ok(json) = std::fs::read_to_string(&path) {
                            if let Ok(manifest) = serde_json::from_str::<PackageManifest>(&json) {
                                let should_insert = match index.get(&manifest.name) {
                                    None => true,
                                    Some(existing) => {
                                        if let (Ok(new_v), Ok(old_v)) = (
                                            semver::Version::parse(&manifest.version),
                                            semver::Version::parse(&existing.version)
                                        ) {
                                            new_v > old_v
                                        } else {
                                            true
                                        }
                                    }
                                };

                                if should_insert {
                                    index.insert(manifest.name.clone(), manifest);
                                }
                            }
                        }
                    } else if file_name.ends_with(".tar.gz") {
                        // Store the full path for this filename
                        file_map.insert(file_name, path.to_string_lossy().to_string());
                    }
                }
            }
        }
    }

    walk_dir(root, &mut index, file_map);
    println!("Loaded {} unique packages and {} files into memory.", index.len(), file_map.len());
    index
}

pub fn get_all_versions(pkg_name: &str) -> Vec<String> {
    let mut versions = Vec::new();
    let (namespace, name) = split_package_name(pkg_name);
    let pkg_path = format!("./storage/packages/{}/{}", namespace, name);
    
    if let Ok(entries) = std::fs::read_dir(pkg_path) {
        for entry in entries.filter_map(Result::ok) {
            if let Ok(version_str) = entry.file_name().into_string() {
                if let Ok(version) = semver::Version::parse(&version_str) {
                    versions.push(version);
                }
            }
        }
    }

    versions.sort_by(|a, b| b.cmp(a)); // Newest first
    versions.into_iter().map(|v| v.to_string()).collect()
}

pub fn get_latest_version(pkg_name: &str) -> Option<String> {
    let mut versions = Vec::new();
    let (namespace, name) = split_package_name(pkg_name);
    let pkg_path = format!("./storage/packages/{}/{}", namespace, name);
    
    let entries = std::fs::read_dir(pkg_path).ok()?;

    for entry in entries.filter_map(Result::ok) {
        if let Ok(version_str) = entry.file_name().into_string() {
            if let Ok(version) = semver::Version::parse(&version_str) {
                versions.push(version);
            }
        }
    }

    versions.into_iter().max().map(|v| v.to_string())
}

pub fn hash_token(token: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    hex::encode(hasher.finalize())
}

pub fn is_bucketed_for_canary(
    package_id: &str,
    channel_name: &str,
    client_id_or_user_id: &str,
    rollout_percent: i32,
) -> bool {
    if rollout_percent >= 100 {
        return true;
    }
    if rollout_percent <= 0 {
        return false;
    }
    use sha2::{Digest, Sha256};
    let key = format!("{}:{}:{}", package_id, channel_name, client_id_or_user_id);
    let mut hasher = Sha256::new();
    hasher.update(key.as_bytes());
    let hash = hasher.finalize();
    let bucket = u32::from_be_bytes([hash[0], hash[1], hash[2], hash[3]]) % 100;
    bucket < (rollout_percent as u32)
}

pub fn get_priority_badges(badges: &[String], limit: usize) -> Vec<String> {
    use crate::models::BADGE_PRIORITY;
    let mut sorted: Vec<String> = Vec::new();
    for &p in BADGE_PRIORITY {
        if badges.iter().any(|b| b == p) {
            sorted.push(p.to_string());
            if sorted.len() >= limit {
                break;
            }
        }
    }
    for b in badges {
        if !sorted.contains(b) && sorted.len() < limit {
            sorted.push(b.clone());
        }
    }
    sorted
}

pub fn parse_json_strings(s: &str) -> Vec<String> {
    serde_json::from_str::<Vec<String>>(s).unwrap_or_default()
}

pub fn record_audit_log(
    db: sqlx::PgPool,
    actor_id: Option<i64>,
    actor_name: impl Into<String>,
    action: impl Into<String>,
    target_type: impl Into<String>,
    target_id: impl Into<String>,
    details: impl Into<String>,
) {
    let actor_name = actor_name.into();
    let action = action.into();
    let target_type = target_type.into();
    let target_id = target_id.into();
    let details = details.into();

    tokio::spawn(async move {
        if let Err(e) = sqlx::query(
            "INSERT INTO audit_logs (actor_id, actor_name, action, target_type, target_id, details)
             VALUES ($1, $2, $3, $4, $5, $6)"
        )
        .bind(actor_id)
        .bind(&actor_name)
        .bind(&action)
        .bind(&target_type)
        .bind(&target_id)
        .bind(&details)
        .execute(&db)
        .await
        {
            tracing::warn!("Failed to record audit log: {}", e);
        }
    });
}

pub fn extract_readme_from_tar_gz(tar_gz_path: &std::path::Path) -> Option<String> {
    use flate2::read::GzDecoder;
    use std::io::Read;
    use tar::Archive;

    let file = std::fs::File::open(tar_gz_path).ok()?;
    let gz = GzDecoder::new(file);
    let mut archive = Archive::new(gz);

    let entries = archive.entries().ok()?;
    for entry in entries.filter_map(Result::ok) {
        let path = entry.path().ok()?;
        let clean = path.to_string_lossy().trim_start_matches("./").to_string();
        if clean.eq_ignore_ascii_case("README.md") || clean.eq_ignore_ascii_case("README") {
            let mut content = String::new();
            let mut limited = entry.take(64 * 1024); // Cap at 64KB
            if limited.read_to_string(&mut content).is_ok() && !content.trim().is_empty() {
                return Some(content);
            }
        }
    }
    None
}

pub fn find_package_readme(pkg_name: &str, version: &str) -> Option<String> {
    let (ns, p) = split_package_name(pkg_name);
    let candidates = [
        std::path::PathBuf::from(format!("./storage/packages/{}/{}/{}", ns, p, version)),
        std::path::PathBuf::from(format!("./storage/packages/{}/{}", pkg_name, version)),
    ];

    for dir in &candidates {
        if let Ok(entries) = std::fs::read_dir(dir) {
            for entry in entries.filter_map(Result::ok) {
                let path = entry.path();
                if path.extension().and_then(|e| e.to_str()) == Some("gz")
                    || path.to_string_lossy().ends_with(".tar.gz")
                {
                    if let Some(readme) = extract_readme_from_tar_gz(&path) {
                        return Some(readme);
                    }
                }
            }
        }
    }
    None
}

pub fn dispatch_webhooks(
    db: sqlx::PgPool,
    package_name: impl Into<String>,
    event: impl Into<String>,
    actor: impl Into<String>,
    details: impl Into<String>,
) {
    let package_name = package_name.into();
    let event = event.into();
    let actor = actor.into();
    let details = details.into();

    tokio::spawn(async move {
        let (namespace, _) = split_package_name(&package_name);
        let org_id: Option<i64> = if namespace.starts_with('@') && namespace != "@global" {
            let org_slug = &namespace[1..];
            sqlx::query_scalar("SELECT id FROM organizations WHERE LOWER(name) = LOWER($1)")
                .bind(org_slug)
                .fetch_optional(&db)
                .await
                .unwrap_or(None)
        } else {
            None
        };

        let hooks: Vec<(String, String, Option<String>)> = sqlx::query_as(
            "SELECT url, events, secret FROM webhooks
             WHERE package_id = $1 OR ($2::BIGINT IS NOT NULL AND org_id = $2)"
        )
        .bind(&package_name)
        .bind(org_id)
        .fetch_all(&db)
        .await
        .unwrap_or_default();

        if hooks.is_empty() {
            return;
        }

        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(5))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());

        for (url, events_json, secret) in hooks {
            let events = parse_json_strings(&events_json);
            if !events.is_empty() && !events.iter().any(|e| e == &event || e == "*") {
                continue;
            }
            if !url.starts_with("https://") && !url.starts_with("http://") {
                continue;
            }

            let is_discord = url.contains("discord.com/api/webhooks") || url.contains("discordapp.com/api/webhooks");
            let body = if is_discord {
                let desc = if details.is_empty() {
                    format!("Triggered by **{}**", actor)
                } else {
                    format!("Triggered by **{}** — `{}`", actor, details)
                };
                serde_json::json!({
                    "embeds": [{
                        "title": format!("[pkgd] {} on {}", event, package_name),
                        "description": desc,
                        "color": 9395197
                    }]
                })
            } else {
                serde_json::json!({
                    "event": event,
                    "package": package_name,
                    "actor": actor,
                    "details": details,
                    "timestamp": chrono::Utc::now().to_rfc3339()
                })
            };

            let mut req = client.post(&url).json(&body);
            if let Some(sec) = secret.filter(|s| !s.is_empty()) {
                let sig_input = format!("{}:{}:{}", sec, event, package_name);
                req = req.header("X-Pkgd-Signature", hash_token(&sig_input));
            }
            if let Err(e) = req.send().await {
                tracing::warn!("Webhook delivery to '{}' failed: {}", url, e);
            }
        }
    });
}

pub const RESERVED_SCOPES: &[&str] = &[
    "pkgd", "pkg", "pkgs", "pkgd-official", "pkgd-core", "pkgd-team", "pkgd-staff",
    "pkgd-cli", "pkgd-sdk", "official", "core", "system", "internal", "staff",
    "admin", "admins", "administrator", "mod", "mods", "moderator", "moderators",
    "team", "support", "security", "ops", "infra", "dev", "devs", "root", "owner",
    "founder", "bot", "bots", "sagitta", "baseos", "pebble", "nwrk", "ntp",
    "atticl", "atticllabs", "atlassian", "std", "builtin", "lib", "runtime",
    "kernel", "cli", "api", "sdk", "registry", "mirror", "proxy", "cdn",
    "status", "docs", "help", "auth", "oauth", "billing", "enterprise", "pro",
    "verified", "trusted", "test", "testing", "example", "examples", "demo",
    "sandbox", "staging", "anonymous", "anon", "guest", "user", "users",
    "unknown", "null", "undefined", "void", "none", "default", "public",
    "private", "local", "localhost",
];

/// Normalize a scope/username by trimming whitespace and leading `@`, lowercasing,
/// and stripping leading/trailing underscores or hyphens.
pub fn normalize_scope_name(name: &str) -> String {
    name.trim()
        .trim_start_matches('@')
        .to_lowercase()
        .trim_matches(|c| c == '_' || c == '-')
        .to_string()
}

/// Returns true if the normalized scope/username is reserved for staff/internal use.
pub fn is_reserved_scope(name: &str) -> bool {
    let normalized = normalize_scope_name(name);
    !normalized.is_empty() && RESERVED_SCOPES.contains(&normalized.as_str())
}

