use pkgd_registry_server::handlers::auth::normalize_optional_url;

#[test]
fn test_normalize_optional_url_valid_cases() {
    assert_eq!(normalize_optional_url("Avatar URL", None).unwrap(), None);
    assert_eq!(
        normalize_optional_url("Avatar URL", Some("   ".to_string())).unwrap(),
        None
    );
    assert_eq!(
        normalize_optional_url("Avatar URL", Some("  HTTPS://Example.COM/pic.png  ".to_string()))
            .unwrap(),
        Some("https://Example.COM/pic.png".to_string())
    );
    assert_eq!(
        normalize_optional_url("Avatar URL", Some("HTTP://example.com/a.jpg".to_string())).unwrap(),
        Some("http://example.com/a.jpg".to_string())
    );
    assert_eq!(
        normalize_optional_url("Avatar URL", Some("i.imgur.com/abc.png".to_string())).unwrap(),
        Some("https://i.imgur.com/abc.png".to_string())
    );
}

#[test]
fn test_normalize_optional_url_invalid_cases() {
    let err_data = normalize_optional_url(
        "Avatar URL",
        Some("data:image/png;base64,iVBORw0KGgo=".to_string()),
    )
    .unwrap_err();
    assert!(err_data.contains("Avatar URL"));

    let err_js =
        normalize_optional_url("Website URL", Some("javascript:alert(1)".to_string())).unwrap_err();
    assert!(err_js.contains("Website URL"));

    let err_handle =
        normalize_optional_url("Twitter URL", Some("@alice".to_string())).unwrap_err();
    assert!(err_handle.contains("Twitter URL"));

    assert!(normalize_optional_url("Avatar URL", Some("https://".to_string())).is_err());
    assert!(
        normalize_optional_url("Avatar URL", Some("https://example.com/a b.png".to_string()))
            .is_err()
    );
}
