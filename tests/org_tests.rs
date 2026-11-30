use pkgd_registry_server::models::*;
use pkgd_registry_server::utils::split_package_name;
use regex::Regex;

#[test]
fn test_org_namespace_splitting() {
    let (ns, name) = split_package_name("@acme/tool");
    assert_eq!(ns, "@acme");
    assert_eq!(name, "tool");

    let (ns2, name2) = split_package_name("@deepmind/antigravity-cli");
    assert_eq!(ns2, "@deepmind");
    assert_eq!(name2, "antigravity-cli");

    let (ns3, name3) = split_package_name("standalone-pkg");
    assert_eq!(ns3, "@global");
    assert_eq!(name3, "standalone-pkg");
}

#[test]
fn test_valid_org_roles() {
    assert!(VALID_ORG_ROLES.contains(&"owner"));
    assert!(VALID_ORG_ROLES.contains(&"admin"));
    assert!(VALID_ORG_ROLES.contains(&"maintainer"));
    assert!(VALID_ORG_ROLES.contains(&"member"));
    assert!(!VALID_ORG_ROLES.contains(&"guest"));
}

#[test]
fn test_org_slug_validation() {
    let slug_regex = Regex::new(r"^[a-zA-Z0-9_-]+$").unwrap();

    let valid_names = ["acme", "my-org", "team_123", "Rust-Foundation", "deepmind_org"];
    for name in valid_names {
        assert!(name.len() >= 3 && name.len() <= 32);
        assert!(slug_regex.is_match(name), "Expected valid slug: {}", name);
    }

    let invalid_names = ["a", "ab", "has spaces", "invalid@char", "slash/name", "exclamation!"];
    for name in invalid_names {
        let is_valid = name.len() >= 3 && name.len() <= 32 && slug_regex.is_match(name);
        assert!(!is_valid, "Expected invalid slug: {}", name);
    }
}

#[test]
fn test_create_org_request_serialization() {
    let json_data = r#"{
        "name": "acme-corp",
        "display_name": "ACME Corporation",
        "bio": "Building anvils since 1949",
        "website_url": "https://acme.example.com"
    }"#;

    let req: CreateOrgRequest = serde_json::from_str(json_data).expect("Failed to deserialize CreateOrgRequest");
    assert_eq!(req.name, "acme-corp");
    assert_eq!(req.display_name.as_deref(), Some("ACME Corporation"));
    assert_eq!(req.bio.as_deref(), Some("Building anvils since 1949"));
    assert_eq!(req.website_url.as_deref(), Some("https://acme.example.com"));
    assert!(req.avatar_url.is_none());
}

#[test]
fn test_add_org_member_request_defaults() {
    let json_data = r#"{"username": "alice"}"#;
    let req: AddOrgMemberRequest = serde_json::from_str(json_data).expect("Failed to deserialize AddOrgMemberRequest");
    assert_eq!(req.username, "alice");
    assert_eq!(req.role, "member");

    let json_with_role = r#"{"username": "bob", "role": "admin"}"#;
    let req2: AddOrgMemberRequest = serde_json::from_str(json_with_role).unwrap();
    assert_eq!(req2.username, "bob");
    assert_eq!(req2.role, "admin");
}

#[test]
fn test_org_token_serialization() {
    let token_resp = OrgTokenResponse {
        id: "tok_123".to_string(),
        org_name: "acme".to_string(),
        name: "CI Token".to_string(),
        token: "pkgd_org_abcdef1234567890".to_string(),
        token_prefix: "pkgd_org_abcd".to_string(),
        scopes: vec!["publish".to_string(), "channel:manage".to_string()],
        expires_at: None,
        created_at: chrono::Utc::now().naive_utc(),
    };

    let serialized = serde_json::to_string(&token_resp).expect("Failed to serialize OrgTokenResponse");
    assert!(serialized.contains("pkgd_org_abcdef1234567890"));
    assert!(serialized.contains("publish"));
    assert!(serialized.contains("channel:manage"));
}

#[test]
fn test_organization_details_response() {
    let now = chrono::Utc::now().naive_utc();
    let org_display = OrganizationDisplay {
        id: 1,
        name: "acme".to_string(),
        display_name: "Acme Corp".to_string(),
        bio: "Anvils & Rockets".to_string(),
        avatar_url: None,
        website_url: Some("https://acme.com".to_string()),
        is_verified: true,
        member_count: 2,
        package_count: 1,
        created_at: now,
    };

    let member = OrganizationMemberDisplay {
        user_id: 42,
        username: "coyote".to_string(),
        role: "owner".to_string(),
        avatar_url: None,
        badges: vec!["verified".to_string()],
        joined_at: now,
    };

    let pkg = PackageDisplay {
        name: "@acme/rocket".to_string(),
        namespace: "@acme".to_string(),
        package_name: "rocket".to_string(),
        version: "1.0.0".to_string(),
        description: "Acme rocket".to_string(),
        author: "acme".to_string(),
        author_badges: vec!["verified".to_string()],
        downloads: 100,
        is_verified: true,
        is_author_verified: true,
        safety_status: "safe".to_string(),
    };

    let details = OrganizationDetailsResponse {
        organization: org_display,
        members: vec![member],
        packages: vec![pkg],
        user_role: Some("owner".to_string()),
    };

    let json = serde_json::to_string(&details).unwrap();
    assert!(json.contains("@acme/rocket"));
    assert!(json.contains("coyote"));
    assert!(json.contains("owner"));
    assert!(json.contains("Acme Corp"));
}

#[test]
fn test_yank_and_transfer_models() {
    let yank: YankRequest = serde_json::from_str(r#"{"reason": "broken build"}"#).unwrap();
    assert_eq!(yank.reason.as_deref(), Some("broken build"));

    let transfer: TransferPackageRequest = serde_json::from_str(r#"{"target_org": "acme"}"#).unwrap();
    assert_eq!(transfer.target_org, "acme");

    let audit = AuditLogEntry {
        id: 1,
        actor_id: Some(7),
        actor_name: "atticl".to_string(),
        action: "package.yank".to_string(),
        target_type: "package".to_string(),
        target_id: "@acme/tool@1.0.0".to_string(),
        details: "critical bug".to_string(),
        created_at: chrono::Utc::now().naive_utc(),
    };
    let s = serde_json::to_string(&audit).unwrap();
    assert!(s.contains("package.yank"));
    assert!(s.contains("@acme/tool@1.0.0"));
}

#[test]
fn test_extract_readme_from_tar_gz() {
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use tar::Builder;

    let tmp_path = std::env::temp_dir().join("pkgd_test_readme.tar.gz");
    {
        let file = std::fs::File::create(&tmp_path).unwrap();
        let enc = GzEncoder::new(file, Compression::default());
        let mut tar = Builder::new(enc);

        let data = b"# My Tool\n\nHello from README!";
        let mut header = tar::Header::new_gnu();
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        tar.append_data(&mut header, "README.md", &data[..]).unwrap();
        tar.finish().unwrap();
    }

    let extracted = pkgd_registry_server::utils::extract_readme_from_tar_gz(&tmp_path);
    let _ = std::fs::remove_file(&tmp_path);
    assert_eq!(extracted.as_deref(), Some("# My Tool\n\nHello from README!"));
}

#[test]
fn test_webhook_and_deprecation_models() {
    assert!(VALID_WEBHOOK_EVENTS.contains(&"publish"));
    assert!(VALID_WEBHOOK_EVENTS.contains(&"yank"));
    assert!(VALID_WEBHOOK_EVENTS.contains(&"deprecate"));

    let dep: DeprecatePackageRequest = serde_json::from_str(r#"{"message": "Use @org/new"}"#).unwrap();
    assert_eq!(dep.message.as_deref(), Some("Use @org/new"));

    let hook_req: CreateWebhookRequest = serde_json::from_str(
        r#"{"url": "https://discord.com/api/webhooks/123/abc", "events": ["publish", "yank"]}"#
    ).unwrap();
    assert_eq!(hook_req.url, "https://discord.com/api/webhooks/123/abc");
    assert_eq!(hook_req.events, vec!["publish", "yank"]);

    let disp = WebhookDisplay {
        id: 1,
        url: hook_req.url,
        events: hook_req.events,
        created_at: chrono::Utc::now().naive_utc(),
    };
    let json = serde_json::to_string(&disp).unwrap();
    assert!(json.contains("discord.com"));
}
