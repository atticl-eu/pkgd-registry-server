use pkgd_registry_server::models::{
    BADGE_PRIORITY, VALID_BADGES, VALID_ENROLLMENT_MODES, VALID_ROLES, VALID_SCOPES,
    VALID_VISIBILITIES,
};
use pkgd_registry_server::state::AuthenticatedUser;
use pkgd_registry_server::utils::{
    get_priority_badges, hash_token, is_bucketed_for_canary, is_reserved_scope,
    normalize_scope_name, parse_json_strings, RESERVED_SCOPES,
};

#[test]
fn test_reserved_scopes_list_and_normalization() {
    let expected_reserved = [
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

    assert_eq!(RESERVED_SCOPES.len(), expected_reserved.len());

    for scope in expected_reserved {
        assert!(
            is_reserved_scope(scope),
            "Expected '{}' to be reserved",
            scope
        );
        // Case-insensitive + leading/trailing underscores/hyphens
        let upper = format!("__{}--", scope.to_uppercase());
        assert!(
            is_reserved_scope(&upper),
            "Expected normalized '{}' to be reserved",
            upper
        );
        let prefixed = format!("@-_{}_-", scope);
        assert!(
            is_reserved_scope(&prefixed),
            "Expected '@' prefixed '{}' to be reserved",
            prefixed
        );
    }

    assert_eq!(normalize_scope_name("  @__PkgD-Official-- "), "pkgd-official");

    // Non-reserved regular usernames / orgs should be allowed
    assert!(!is_reserved_scope("alice"));
    assert!(!is_reserved_scope("acme-corp"));
    assert!(!is_reserved_scope("my_cool_org"));
}

#[test]
fn test_pat_token_hashing_and_scoping() {
    let raw_pat = "pkgd_pat_a1b2c3d4e5f6g7h8i9j0";
    assert!(raw_pat.starts_with("pkgd_pat_"));
    let prefix = &raw_pat[..13];
    assert_eq!(prefix, "pkgd_pat_a1b2");

    let hash1 = hash_token(raw_pat);
    let hash2 = hash_token(raw_pat);
    assert_eq!(hash1, hash2);
    assert_eq!(hash1.len(), 64); // SHA-256 hex digest
    assert_ne!(hash1, hash_token("pkgd_pat_different"));

    let scoped_user = AuthenticatedUser {
        id: 1,
        username: "alice".to_string(),
        role: "user".to_string(),
        badges: vec![],
        scopes: vec!["publish".to_string(), "channel:beta".to_string()],
        tier: "member".to_string(),
        is_pat: true,
        token: raw_pat.to_string(),
        org_id: None,
    };

    assert!(scoped_user.has_scope("publish"));
    assert!(scoped_user.has_scope("channel:beta"));
    assert!(!scoped_user.has_scope("channel:manage"));
    assert!(!scoped_user.has_scope("admin"));
    assert!(!scoped_user.is_admin());
    assert!(!scoped_user.is_moderator_or_admin());

    let admin_pat_user = AuthenticatedUser {
        id: 2,
        username: "staff_admin".to_string(),
        role: "admin".to_string(),
        badges: vec!["official".to_string()],
        scopes: vec!["admin".to_string()],
        tier: "staff".to_string(),
        is_pat: true,
        token: "pkgd_pat_admin".to_string(),
        org_id: None,
    };

    assert!(admin_pat_user.has_scope("publish"));
    assert!(admin_pat_user.has_scope("channel:manage"));
    assert!(admin_pat_user.is_admin());
    assert!(admin_pat_user.is_moderator_or_admin());
}

#[test]
fn test_stackable_badges_priority_and_parsing() {
    assert!(VALID_ROLES.contains(&"user"));
    assert!(VALID_ROLES.contains(&"moderator"));
    assert!(VALID_ROLES.contains(&"admin"));

    for badge in [
        "official",
        "verified",
        "partner",
        "vendor",
        "supporter",
        "beta_tester",
        "contributor",
        "audited",
    ] {
        assert!(VALID_BADGES.contains(&badge));
    }

    let parsed = parse_json_strings(r#"["supporter","official","beta_tester","verified"]"#);
    assert_eq!(parsed.len(), 4);

    let top2 = get_priority_badges(&parsed, 2);
    assert_eq!(top2.len(), 2);
    assert_eq!(top2[0], BADGE_PRIORITY[0]); // official
    assert_eq!(top2[1], BADGE_PRIORITY[1]); // verified

    assert!(parse_json_strings("invalid-json").is_empty());
}

#[test]
fn test_deterministic_canary_bucketing() {
    // 0% rollout should never match; 100% should always match
    for i in 0..50 {
        let client = format!("user_{}", i);
        assert!(!is_bucketed_for_canary("pkg", "canary", &client, 0));
        assert!(is_bucketed_for_canary("pkg", "canary", &client, 100));
    }

    // Deterministic across repeated calls
    let first = is_bucketed_for_canary("@acme/tool", "canary", "alice", 25);
    for _ in 0..10 {
        assert_eq!(
            first,
            is_bucketed_for_canary("@acme/tool", "canary", "alice", 25)
        );
    }

    // Distribution check for 50% rollout over 1000 clients
    let hits = (0..1000)
        .filter(|i| is_bucketed_for_canary("@acme/tool", "canary", &format!("client_{}", i), 50))
        .count();
    assert!(
        (420..=580).contains(&hits),
        "Expected ~500 hits for 50% rollout, got {}",
        hits
    );
}

#[test]
fn test_channel_and_scope_constants() {
    assert!(VALID_VISIBILITIES.contains(&"public"));
    assert!(VALID_VISIBILITIES.contains(&"unlisted"));
    assert!(VALID_VISIBILITIES.contains(&"private"));

    assert!(VALID_ENROLLMENT_MODES.contains(&"open"));
    assert!(VALID_ENROLLMENT_MODES.contains(&"requestable"));
    assert!(VALID_ENROLLMENT_MODES.contains(&"invite_only"));

    assert!(VALID_SCOPES.contains(&"publish"));
    assert!(VALID_SCOPES.contains(&"channel:manage"));
    assert!(VALID_SCOPES.contains(&"channel:beta"));
    assert!(VALID_SCOPES.contains(&"download:paid"));
    assert!(VALID_SCOPES.contains(&"admin"));
}
