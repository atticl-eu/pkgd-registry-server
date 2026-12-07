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

/// Returns true if `candidate` should replace `existing` in `package_index`.
/// Allows updating the same version (e.g., multi-arch target merges) and upgrading to newer
/// semver versions, while preventing older versions or prereleases from regressing the index.
pub fn should_replace_manifest(existing: Option<&PackageManifest>, candidate: &PackageManifest) -> bool {
    match existing {
        None => true,
        Some(old) => {
            if let (Ok(new_v), Ok(old_v)) = (
                semver::Version::parse(&candidate.version),
                semver::Version::parse(&old.version),
            ) {
                new_v >= old_v
            } else {
                true
            }
        }
    }
}

/// Builds a collision-free scoped key for `file_map`: `<namespace>/<pkg_name>/<file_name>`.
pub fn file_map_key(namespace: &str, pkg_name: &str, file_name: &str) -> String {
    format!("{}/{}/{}", namespace, pkg_name, file_name)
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
                        if let Ok(json) = std::fs::read_to_string(&path)
                            && let Ok(manifest) = serde_json::from_str::<PackageManifest>(&json)
                                && should_replace_manifest(index.get(&manifest.name), &manifest) {
                                    index.insert(manifest.name.clone(), manifest);
                                }
                    } else if file_name.ends_with(".tar.gz") {
                        // Store under scoped key `<namespace>/<pkg_name>/<file_name>` to prevent cross-package collisions
                        let comps: Vec<String> = path
                            .components()
                            .map(|c| c.as_os_str().to_string_lossy().to_string())
                            .collect();
                        let key = if comps.len() >= 4 {
                            let pkg = &comps[comps.len() - 3];
                            let ns = &comps[comps.len() - 4];
                            file_map_key(ns, pkg, &file_name)
                        } else {
                            file_name
                        };
                        file_map.insert(key, path.to_string_lossy().to_string());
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
            if let Ok(version_str) = entry.file_name().into_string()
                && let Ok(version) = semver::Version::parse(&version_str) {
                    versions.push(version);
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
        if let Ok(version_str) = entry.file_name().into_string()
            && let Ok(version) = semver::Version::parse(&version_str) {
                versions.push(version);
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

/// Computes RFC 2104 HMAC-SHA256 hex digest of `message` using `secret`.
pub fn hmac_sha256_hex(secret: &[u8], message: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    const BLOCK_SIZE: usize = 64;

    let mut key_block = [0u8; BLOCK_SIZE];
    if secret.len() > BLOCK_SIZE {
        let hashed = Sha256::digest(secret);
        key_block[..hashed.len()].copy_from_slice(&hashed);
    } else {
        key_block[..secret.len()].copy_from_slice(secret);
    }

    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(message);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    hex::encode(outer.finalize())
}

/// Returns true if an IP address is loopback, private, link-local, metadata, or otherwise
/// unsafe for outbound webhook delivery.
pub fn is_forbidden_webhook_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let octets = v4.octets();
            let is_cgnat = octets[0] == 100 && (octets[1] & 0xc0) == 64; // 100.64.0.0/10
            let is_benchmark = octets[0] == 198 && (octets[1] & 0xfe) == 18; // 198.18.0.0/15
            let is_reserved = octets[0] >= 240; // 240.0.0.0/4
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_unspecified()
                || v4.is_multicast()
                || is_cgnat
                || is_benchmark
                || is_reserved
        }
        std::net::IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_forbidden_webhook_ip(std::net::IpAddr::V4(mapped));
            }
            let segs = v6.segments();
            let is_unique_local = (segs[0] & 0xfe00) == 0xfc00; // fc00::/7
            let is_link_local = (segs[0] & 0xffc0) == 0xfe80; // fe80::/10
            let is_documentation = segs[0] == 0x2001 && segs[1] == 0x0db8; // 2001:db8::/32
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || is_unique_local
                || is_link_local
                || is_documentation
        }
    }
}

/// Validates webhook URL syntax and rejects obvious local/private literal hosts without DNS.
pub fn validate_webhook_url_syntax(raw_url: &str) -> Result<(reqwest::Url, String, u16), String> {
    let url = reqwest::Url::parse(raw_url.trim())
        .map_err(|_| "Webhook URL is not a valid URL.".to_string())?;

    if url.scheme() != "https" && url.scheme() != "http" {
        return Err("Webhook URL must use http:// or https://.".to_string());
    }

    if !url.username().is_empty() || url.password().is_some() {
        return Err("Webhook URL must not contain embedded credentials.".to_string());
    }

    let host_str = url
        .host_str()
        .ok_or_else(|| "Webhook URL must include a host.".to_string())?
        .to_string();

    if let Ok(ip) = host_str.trim_matches(|c| c == '[' || c == ']').parse::<std::net::IpAddr>() {
        if is_forbidden_webhook_ip(ip) {
            return Err("Webhook URL cannot target private, loopback, or link-local IP addresses.".to_string());
        }
    } else {
        let lower = host_str.to_ascii_lowercase();
        let trimmed = lower.trim_end_matches('.');
        if trimmed == "localhost"
            || trimmed.ends_with(".localhost")
            || trimmed.ends_with(".local")
            || trimmed.ends_with(".internal")
        {
            return Err("Webhook URL cannot target local or internal hostnames.".to_string());
        }
    }

    let port = url
        .port_or_known_default()
        .ok_or_else(|| "Webhook URL has an unsupported port.".to_string())?;

    Ok((url, host_str, port))
}

/// Validates a webhook URL and resolves its DNS records to ensure none point to private/internal IPs.
pub async fn validate_webhook_url(
    raw_url: &str,
) -> Result<(reqwest::Url, String, Vec<std::net::SocketAddr>), String> {
    let (url, host, port) = validate_webhook_url_syntax(raw_url)?;
    let addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host((host.as_str(), port))
        .await
        .map_err(|_| "Webhook host could not be resolved.".to_string())?
        .collect();

    if addrs.is_empty() {
        return Err("Webhook host resolved to no addresses.".to_string());
    }

    for addr in &addrs {
        if is_forbidden_webhook_ip(addr.ip()) {
            return Err("Webhook host resolves to a forbidden private or internal IP address.".to_string());
        }
    }

    Ok((url, host, addrs))
}

/// Generates a cryptographically random 32-character hex token ID (128 bits of entropy).
pub fn generate_token_id() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

/// Writes `content` to `dest` atomically via a temporary file in the same directory + rename.
pub fn atomic_write_file(dest: &std::path::Path, content: &[u8]) -> std::io::Result<()> {
    let parent = dest.parent().unwrap_or_else(|| std::path::Path::new("."));
    let file_name = dest
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("tmp");
    let tmp_name = format!(".{}.{}.tmp", file_name, generate_token_id());
    let tmp_path = parent.join(tmp_name);
    std::fs::write(&tmp_path, content)?;
    if let Err(e) = std::fs::rename(&tmp_path, dest) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }
    Ok(())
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
                if (path.extension().and_then(|e| e.to_str()) == Some("gz")
                    || path.to_string_lossy().ends_with(".tar.gz"))
                    && let Some(readme) = extract_readme_from_tar_gz(&path) {
                        return Some(readme);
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

        for (url, events_json, secret) in hooks {
            let events = parse_json_strings(&events_json);
            if !events.is_empty() && !events.iter().any(|e| e == &event || e == "*") {
                continue;
            }

            let (validated_url, host, addrs) = match validate_webhook_url(&url).await {
                Ok(v) => v,
                Err(reason) => {
                    tracing::warn!("Blocked webhook delivery to '{}': {}", url, reason);
                    continue;
                }
            };

            let client = match reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(5))
                .redirect(reqwest::redirect::Policy::none())
                .resolve_to_addrs(&host, &addrs)
                .build()
            {
                Ok(c) => c,
                Err(e) => {
                    tracing::warn!("Failed to build HTTP client for webhook '{}': {}", url, e);
                    continue;
                }
            };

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

            let payload_bytes = match serde_json::to_vec(&body) {
                Ok(b) => b,
                Err(e) => {
                    tracing::warn!("Failed to serialize webhook payload: {}", e);
                    continue;
                }
            };

            let mut req = client
                .post(validated_url)
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(payload_bytes.clone());
            if let Some(sec) = secret.filter(|s| !s.is_empty()) {
                let sig = hmac_sha256_hex(sec.as_bytes(), &payload_bytes);
                req = req.header("X-Pkgd-Signature", format!("sha256={}", sig));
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

