use pkgd_registry_server::models::PackageManifest;
use pkgd_registry_server::utils::{
    atomic_write_file, file_map_key, generate_token_id, hmac_sha256_hex, is_forbidden_webhook_ip,
    should_replace_manifest, validate_webhook_url_syntax,
};
use std::net::IpAddr;

#[test]
fn test_hmac_sha256_rfc4231_vectors() {
    // RFC 4231 Test Case 1
    let key = vec![0x0bu8; 20];
    let data = b"Hi There";
    assert_eq!(
        hmac_sha256_hex(&key, data),
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
    );

    // RFC 4231 Test Case 2
    assert_eq!(
        hmac_sha256_hex(b"Jefe", b"what do ya want for nothing?"),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );

    // Key longer than 64-byte block size (RFC 4231 Test Case 6)
    let long_key = vec![0xaau8; 131];
    let msg = b"Test Using Larger Than Block-Size Key - Hash Key First";
    assert_eq!(
        hmac_sha256_hex(&long_key, msg),
        "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
    );
}

#[test]
fn test_forbidden_webhook_ips() {
    let forbidden = [
        "127.0.0.1",
        "127.0.1.1",
        "10.0.0.1",
        "172.16.0.5",
        "192.168.1.1",
        "169.254.169.254", // Cloud metadata
        "100.64.0.1",      // CGNAT
        "0.0.0.0",
        "::1",
        "fc00::1",
        "fe80::1",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
    ];
    for ip_str in forbidden {
        let ip: IpAddr = ip_str.parse().unwrap();
        assert!(
            is_forbidden_webhook_ip(ip),
            "Expected {} to be forbidden",
            ip_str
        );
    }

    let allowed = ["1.1.1.1", "8.8.8.8", "93.184.216.34", "2606:4700:4700::1111"];
    for ip_str in allowed {
        let ip: IpAddr = ip_str.parse().unwrap();
        assert!(
            !is_forbidden_webhook_ip(ip),
            "Expected {} to be allowed",
            ip_str
        );
    }
}

#[test]
fn test_webhook_url_syntax_ssrf_checks() {
    let bad_urls = [
        "http://127.0.0.1:9999/hook",
        "http://localhost:5432/",
        "https://sub.localhost/hook",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.2/internal",
        "http://[::1]:8080/hook",
        "http://db.internal:5432/",
        "http://service.local/hook",
        "ftp://example.com/file",
        "https://user:pass@example.com/hook",
        "not-a-url",
    ];

    for url in bad_urls {
        assert!(
            validate_webhook_url_syntax(url).is_err(),
            "Expected '{}' to be rejected",
            url
        );
    }

    assert!(validate_webhook_url_syntax("https://hooks.example.com/pkgd").is_ok());
    assert!(validate_webhook_url_syntax("https://1.1.1.1/webhook").is_ok());
}

#[test]
fn test_should_replace_manifest_semver_rules() {
    let make_manifest = |ver: &str| PackageManifest {
        name: "@alice/tool".to_string(),
        version: ver.to_string(),
        description: None,
        author: None,
        checksum: None,
        dependencies: None,
        signature: None,
        targets: None,
        is_deprecated: false,
        deprecation_message: None,
    };

    let v1 = make_manifest("1.0.0");
    let v1_patch = make_manifest("1.0.1");
    let v2 = make_manifest("2.0.0");
    let v2_pre = make_manifest("2.0.0-alpha.1");

    assert!(should_replace_manifest(None, &v1));
    assert!(should_replace_manifest(Some(&v1), &v1_patch));
    assert!(should_replace_manifest(Some(&v1_patch), &v1_patch)); // same version multi-arch merge
    assert!(should_replace_manifest(Some(&v1_patch), &v2));
    assert!(!should_replace_manifest(Some(&v2), &v1_patch)); // older patch must not regress
    assert!(!should_replace_manifest(Some(&v2), &v2_pre)); // prerelease must not regress stable
}

#[test]
fn test_scoped_file_map_key_prevents_collisions() {
    let k1 = file_map_key("@alice", "tool", "release.tar.gz");
    let k2 = file_map_key("@bob", "tool", "release.tar.gz");
    assert_ne!(k1, k2);
    assert_eq!(k1, "@alice/tool/release.tar.gz");
}

#[test]
fn test_generate_token_id_is_random_hex() {
    let id1 = generate_token_id();
    let id2 = generate_token_id();
    assert_eq!(id1.len(), 32);
    assert!(id1.chars().all(|c| c.is_ascii_hexdigit()));
    assert_ne!(id1, id2);
}

#[test]
fn test_atomic_write_file_leaves_no_temp_files() {
    let dir = std::env::temp_dir().join(format!("pkgd_atomic_test_{}", generate_token_id()));
    std::fs::create_dir_all(&dir).unwrap();
    let target = dir.join("package.json");

    atomic_write_file(&target, b"{\"name\":\"test\"}").unwrap();
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "{\"name\":\"test\"}");

    // Overwrite atomically
    atomic_write_file(&target, b"{\"name\":\"updated\"}").unwrap();
    assert_eq!(
        std::fs::read_to_string(&target).unwrap(),
        "{\"name\":\"updated\"}"
    );

    let entries: Vec<_> = std::fs::read_dir(&dir).unwrap().collect();
    assert_eq!(entries.len(), 1, "No leftover temp files should remain");

    let _ = std::fs::remove_dir_all(&dir);
}
