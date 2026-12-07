use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct TargetInfo {
    pub checksum: Option<String>,
    pub signature: Option<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct PackageManifest {
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub author: Option<String>,
    #[serde(default)]
    pub checksum: Option<String>,
    #[serde(default)]
    pub dependencies: Option<Vec<String>>,
    #[serde(default)]
    pub signature: Option<String>,
    #[serde(default)]
    pub targets: Option<std::collections::HashMap<String, TargetInfo>>,
    #[serde(default)]
    pub is_deprecated: bool,
    #[serde(default)]
    pub deprecation_message: Option<String>,
}

#[derive(Deserialize)]
pub struct SearchParams {
    pub q: String,
}

#[derive(Deserialize)]
pub struct AuthRequest {
    pub username: String,
    pub password: String,
}

#[derive(Serialize, Deserialize)]
pub struct AuthResponse {
    pub token: String,
    pub message: String,
}

#[derive(Serialize)]
pub struct ApiLoginResponse {
    pub token: String,
}

#[allow(dead_code)]
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum UserTier {
    Member,
    Supporter,
    Partner,
    Verified,
    Staff,
}

impl From<String> for UserTier {
    fn from(s: String) -> Self {
        match s.as_str() {
            "verified" => UserTier::Verified,
            "partner" => UserTier::Partner,
            "supporter" => UserTier::Supporter,
            "staff" => UserTier::Staff,
            _ => UserTier::Member,
        }
    }
}

#[allow(dead_code)]
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct UserProfile {
    pub username: String,
    pub tier: UserTier,
    pub bio: String,
    pub avatar_url: Option<String>,
    pub github_url: Option<String>,
    pub twitter_url: Option<String>,
    pub website_url: Option<String>,
    pub packages: Vec<String>,
    pub total_downloads: i64,
}

#[derive(Deserialize)]
pub struct UpdateProfileRequest {
    pub bio: Option<String>,
    pub avatar_url: Option<String>,
    pub github_url: Option<String>,
    pub twitter_url: Option<String>,
    pub website_url: Option<String>,
}

#[derive(Deserialize)]
pub struct UpdatePasswordRequest {
    pub old_password: String,
    pub new_password: String,
}

#[derive(Deserialize)]
pub struct CreateTokenRequest {
    pub name: String,
}

#[derive(Serialize, sqlx::FromRow)]
pub struct TokenDisplay {
    pub id: String,
    pub token: String,
    pub token_prefix: String,
    pub name: String,
    pub created_at: chrono::NaiveDateTime,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct PackageDisplay {
    pub name: String,
    pub namespace: String,
    pub package_name: String,
    pub version: String,
    pub description: String,
    pub author: String,
    #[serde(default)]
    pub author_badges: Vec<String>,
    pub downloads: i64,
    pub is_verified: bool,
    pub is_author_verified: bool,
    pub safety_status: String,
}

#[derive(Serialize)]
pub struct ProfilePackage {
    pub name: String,
    pub namespace: String,
    pub package_name: String,
    pub downloads: i64,
    pub is_verified: bool,
    pub safety_status: String,
}

#[derive(Serialize, sqlx::FromRow)]
pub struct UserDisplay {
    pub username: String,
    #[sqlx(default)]
    pub role: String,
    #[sqlx(default)]
    pub badges: String,
    pub tier: String,
    pub is_verified: bool,
    pub is_suspended: bool,
}

#[derive(Deserialize)]
pub struct UpgradeRequest {
    pub username: String,
    pub tier: String,
}

#[derive(Deserialize)]
pub struct VerifyRequest {
    pub name: String,
    pub verified: bool,
}

#[derive(Deserialize)]
pub struct UserVerifyRequest {
    pub username: String,
    pub verified: bool,
}

#[derive(Deserialize)]
pub struct UpdateSafetyRequest {
    pub name: String,
    pub safety_status: String,
}

#[derive(Deserialize)]
pub struct UpdateSuspensionRequest {
    pub username: String,
    pub is_suspended: bool,
}

#[derive(Deserialize)]
pub struct BioRequest {
    pub bio: String,
}

#[derive(Serialize)]
pub struct ProfileEditResponse {
    pub username: String,
    pub tier: String,
    pub bio: String,
    pub avatar_url: Option<String>,
    pub github_url: Option<String>,
    pub twitter_url: Option<String>,
    pub website_url: Option<String>,
    pub is_verified: bool,
    pub is_suspended: bool,
    pub token: String,
}

#[derive(Deserialize, Debug)]
pub struct AdminPaginationParams {
    pub q: Option<String>,
    pub page: Option<u32>,
    pub limit: Option<u32>,
    pub filter: Option<String>,
}

#[derive(Deserialize)]
pub struct AdminResetPasswordRequest {
    pub new_password: String,
}

#[derive(Deserialize)]
pub struct AdminDeprecateRequest {
    pub name: String,
    pub is_deprecated: bool,
    pub message: Option<String>,
}

#[derive(Serialize)]
pub struct PaginatedResponse<T> {
    pub items: Vec<T>,
    pub total: i64,
    pub page: u32,
    pub total_pages: u32,
}

#[derive(Serialize, Deserialize, sqlx::FromRow)]
pub struct PublicKeyEntry {
    pub name: String,
    pub key: String,
}

#[derive(Serialize, Deserialize)]
pub struct AuthorKeysResponse {
    pub author: String,
    pub keys: Vec<PublicKeyEntry>,
}

#[derive(Deserialize)]
pub struct AddKeyRequest {
    pub name: String,
    pub public_key: String,
}

// -------------------------------------------------------------
// Roles, Badges, Scopes & Channel Constants
// -------------------------------------------------------------
pub const VALID_ROLES: &[&str] = &["user", "moderator", "admin"];

pub const VALID_BADGES: &[&str] = &[
    "official",
    "verified",
    "partner",
    "vendor",
    "supporter",
    "beta_tester",
    "contributor",
    "audited",
];

// Display priority for author badges (top 2-3 inline on package cards)
pub const BADGE_PRIORITY: &[&str] = &[
    "official",
    "verified",
    "partner",
    "vendor",
    "audited",
    "contributor",
    "supporter",
    "beta_tester",
];

pub const VALID_SCOPES: &[&str] = &[
    "publish",
    "channel:manage",
    "channel:beta",
    "download:paid",
    "admin",
];

pub const VALID_VISIBILITIES: &[&str] = &["public", "unlisted", "private"];
pub const VALID_ENROLLMENT_MODES: &[&str] = &["open", "requestable", "invite_only"];
#[allow(dead_code)]
pub const VALID_MEMBERSHIP_STATUSES: &[&str] = &["pending", "approved", "denied", "revoked"];

// -------------------------------------------------------------
// Scoped Personal Access Tokens (PATs)
// -------------------------------------------------------------
#[derive(Deserialize)]
pub struct CreatePatRequest {
    pub name: String,
    pub scopes: Vec<String>,
    pub expires_in_days: Option<i64>,
}

#[derive(Serialize)]
pub struct PatResponse {
    pub id: String,
    pub name: String,
    pub token: String,
    pub token_prefix: String,
    pub scopes: Vec<String>,
    pub expires_at: Option<chrono::NaiveDateTime>,
    pub created_at: chrono::NaiveDateTime,
}

#[derive(Serialize, sqlx::FromRow)]
pub struct PatListItem {
    pub id: String,
    pub name: String,
    pub token_prefix: String,
    pub scopes: String,
    pub expires_at: Option<chrono::NaiveDateTime>,
    pub last_used_at: Option<chrono::NaiveDateTime>,
    pub created_at: chrono::NaiveDateTime,
}

#[derive(Serialize)]
pub struct PatDisplay {
    pub id: String,
    pub name: String,
    pub token_prefix: String,
    pub scopes: Vec<String>,
    pub expires_at: Option<chrono::NaiveDateTime>,
    pub last_used_at: Option<chrono::NaiveDateTime>,
    pub created_at: chrono::NaiveDateTime,
}

#[derive(Deserialize)]
pub struct AdminBadgesRequest {
    pub action: Option<String>, // "grant" | "revoke"
    pub badge: Option<String>,
    pub badges: Option<Vec<String>>,
}

#[derive(Deserialize)]
pub struct AdminRoleRequest {
    pub role: String,
}

#[derive(Serialize)]
pub struct WhoamiResponse {
    pub username: String,
    pub role: String,
    pub badges: Vec<String>,
    pub tier: String,
}

// -------------------------------------------------------------
// Release Channels & Tester Memberships
// -------------------------------------------------------------
#[derive(Serialize, Deserialize, sqlx::FromRow, Clone, Debug)]
pub struct PackageChannel {
    pub id: i64,
    pub package_id: String,
    pub name: String,
    pub visibility: String,
    pub enrollment_mode: String,
    pub rollout_percent: i32,
    pub target_version: Option<String>,
    pub created_at: chrono::NaiveDateTime,
    pub updated_at: chrono::NaiveDateTime,
}

#[derive(Deserialize)]
pub struct CreateChannelRequest {
    pub name: String,
    #[serde(default = "default_visibility")]
    pub visibility: String,
    #[serde(default = "default_enrollment")]
    pub enrollment_mode: String,
    #[serde(default = "default_rollout")]
    pub rollout_percent: i32,
    pub target_version: Option<String>,
}

fn default_visibility() -> String { "public".to_string() }
fn default_enrollment() -> String { "open".to_string() }
fn default_rollout() -> i32 { 100 }

#[derive(Deserialize)]
pub struct UpdateChannelRequest {
    pub visibility: Option<String>,
    pub enrollment_mode: Option<String>,
    pub rollout_percent: Option<i32>,
    pub target_version: Option<String>,
}

#[derive(Deserialize)]
pub struct ChannelRequestPayload {
    pub note: Option<String>,
}

#[derive(Deserialize)]
pub struct ChannelMemberReviewRequest {
    pub action: Option<String>, // "approve" | "deny" | "invite" | "revoke"
    pub status: Option<String>, // "approved" | "denied" | "revoked"
}

#[derive(Deserialize)]
pub struct PromoteChannelRequest {
    pub to_channel: Option<String>,
    pub target_channel: Option<String>,
    pub rollout_percent: Option<i32>,
}

#[derive(Serialize)]
pub struct ChannelMembershipItem {
    pub username: String,
    pub badges: Vec<String>,
    pub status: String,
    pub request_note: Option<String>,
    pub updated_at: chrono::NaiveDateTime,
}

// -------------------------------------------------------------
// Organizations & Teams
// -------------------------------------------------------------
pub const VALID_ORG_ROLES: &[&str] = &["owner", "admin", "maintainer", "member"];

#[allow(dead_code)]
#[derive(Serialize, Deserialize, Debug, Clone, sqlx::FromRow)]
pub struct Organization {
    pub id: i64,
    pub name: String,
    pub display_name: String,
    pub bio: String,
    pub avatar_url: Option<String>,
    pub website_url: Option<String>,
    pub is_verified: bool,
    pub created_at: chrono::NaiveDateTime,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct OrganizationDisplay {
    pub id: i64,
    pub name: String,
    pub display_name: String,
    pub bio: String,
    pub avatar_url: Option<String>,
    pub website_url: Option<String>,
    pub is_verified: bool,
    pub member_count: i64,
    pub package_count: i64,
    pub created_at: chrono::NaiveDateTime,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct OrganizationMemberDisplay {
    pub user_id: i64,
    pub username: String,
    pub role: String,
    pub avatar_url: Option<String>,
    pub badges: Vec<String>,
    pub joined_at: chrono::NaiveDateTime,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct OrganizationDetailsResponse {
    pub organization: OrganizationDisplay,
    pub members: Vec<OrganizationMemberDisplay>,
    pub packages: Vec<PackageDisplay>,
    pub user_role: Option<String>,
}

#[derive(Deserialize, Debug)]
pub struct CreateOrgRequest {
    pub name: String,
    pub display_name: Option<String>,
    pub bio: Option<String>,
    pub avatar_url: Option<String>,
    pub website_url: Option<String>,
}

#[derive(Deserialize, Debug)]
pub struct UpdateOrgRequest {
    pub display_name: Option<String>,
    pub bio: Option<String>,
    pub avatar_url: Option<String>,
    pub website_url: Option<String>,
}

#[derive(Deserialize, Debug)]
pub struct AddOrgMemberRequest {
    pub username: String,
    #[serde(default = "default_member_role")]
    pub role: String,
}

fn default_member_role() -> String {
    "member".to_string()
}

#[derive(Deserialize, Debug)]
pub struct UpdateOrgMemberRequest {
    pub role: String,
}

#[derive(Deserialize, Debug)]
pub struct CreateOrgTokenRequest {
    pub name: String,
    #[serde(default)]
    pub scopes: Vec<String>,
    pub expires_in_days: Option<i64>,
}

#[derive(Serialize, Debug)]
pub struct OrgTokenResponse {
    pub id: String,
    pub org_name: String,
    pub name: String,
    pub token: String,
    pub token_prefix: String,
    pub scopes: Vec<String>,
    pub expires_at: Option<chrono::NaiveDateTime>,
    pub created_at: chrono::NaiveDateTime,
}

#[derive(Serialize, Debug, sqlx::FromRow)]
pub struct OrgTokenListItem {
    pub id: String,
    pub name: String,
    pub token_prefix: String,
    pub scopes: String,
    pub expires_at: Option<chrono::NaiveDateTime>,
    pub last_used_at: Option<chrono::NaiveDateTime>,
    pub created_at: chrono::NaiveDateTime,
}

#[derive(Serialize, Debug)]
pub struct OrgTokenDisplay {
    pub id: String,
    pub name: String,
    pub token_prefix: String,
    pub scopes: Vec<String>,
    pub expires_at: Option<chrono::NaiveDateTime>,
    pub last_used_at: Option<chrono::NaiveDateTime>,
    pub created_at: chrono::NaiveDateTime,
}

// -------------------------------------------------------------
// Yanking, Package Transfer & Audit Logs
// -------------------------------------------------------------
#[derive(Deserialize, Debug)]
pub struct YankRequest {
    pub reason: Option<String>,
}

#[derive(Deserialize, Debug)]
pub struct TransferPackageRequest {
    pub target_org: String,
}

#[derive(Deserialize, Debug)]
pub struct VerifyOrgRequest {
    pub name: String,
    pub verified: bool,
}

#[derive(Serialize, Debug, sqlx::FromRow)]
pub struct AdminOrgDisplay {
    pub id: i64,
    pub name: String,
    pub display_name: String,
    pub is_verified: bool,
    pub member_count: i64,
    pub package_count: i64,
    pub created_at: chrono::NaiveDateTime,
}

#[derive(Serialize, Debug, sqlx::FromRow)]
pub struct AuditLogEntry {
    pub id: i64,
    pub actor_id: Option<i64>,
    pub actor_name: String,
    pub action: String,
    pub target_type: String,
    pub target_id: String,
    pub details: String,
    pub created_at: chrono::NaiveDateTime,
}

// -------------------------------------------------------------
// Webhooks & Package Deprecation
// -------------------------------------------------------------
pub const VALID_WEBHOOK_EVENTS: &[&str] = &["publish", "yank", "unyank", "transfer", "deprecate", "channel.promote"];

#[derive(Deserialize, Debug)]
pub struct DeprecatePackageRequest {
    pub message: Option<String>,
}

#[derive(Deserialize, Debug)]
pub struct CreateWebhookRequest {
    pub url: String,
    #[serde(default)]
    pub events: Vec<String>,
    pub secret: Option<String>,
}

#[derive(Serialize, Debug)]
pub struct WebhookDisplay {
    pub id: i64,
    pub url: String,
    pub events: Vec<String>,
    pub created_at: chrono::NaiveDateTime,
}


