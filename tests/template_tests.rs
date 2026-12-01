use chrono::Utc;
use pkgd_registry_server::error::AppError;
use pkgd_registry_server::models::{PackageChannel, PackageDisplay, PackageManifest, ProfilePackage};
use tera::{Context, Tera};

fn load_tera() -> Tera {
    let mut tera = Tera::new("templates/**/*").expect("Failed to compile templates");
    tera.autoescape_on(vec!["html", "xml"]);
    tera
}

#[test]
fn test_render_profile_user_current_context() {
    let tera = load_tera();
    let mut ctx = Context::new();
    ctx.insert("username", "alice");
    ctx.insert("role", "user");
    ctx.insert("badges", &vec!["verified".to_string(), "contributor".to_string()]);
    ctx.insert("tier", "member");
    ctx.insert("bio", "");
    ctx.insert("avatar_url", "https://example.com/a.png");
    ctx.insert("github_url", &None::<String>);
    ctx.insert("twitter_url", &None::<String>);
    ctx.insert("website_url", &None::<String>);
    ctx.insert("is_verified", &true);
    ctx.insert("is_suspended", &false);
    ctx.insert(
        "packages",
        &vec![ProfilePackage {
            name: "@alice/tool".to_string(),
            namespace: "@alice".to_string(),
            package_name: "tool".to_string(),
            downloads: 42,
            is_verified: false,
            safety_status: "safe".to_string(),
        }],
    );
    ctx.insert("total_downloads", &42i64);
    ctx.insert("canonical_url", "https://pkgd.cc/users/alice");
    ctx.insert("page_title", "alice | pkgd Registry");
    ctx.insert("meta_description", "alice on pkgd Registry");
    ctx.insert("json_ld", "{}");
    ctx.insert("organizations", &Vec::<String>::new());

    let html = tera.render("profile.html", &ctx).expect("profile.html user render failed");
    assert!(html.contains("alice on pkgd Registry"));
}

#[test]
fn test_render_profile_without_seo_vars() {
    let tera = load_tera();
    let mut ctx = Context::new();
    ctx.insert("username", "bob");
    ctx.insert("role", "user");
    ctx.insert("badges", &Vec::<String>::new());
    ctx.insert("tier", "member");
    ctx.insert("bio", "Systems programmer");
    ctx.insert("avatar_url", "https://example.com/b.png");
    ctx.insert("github_url", &None::<String>);
    ctx.insert("twitter_url", &None::<String>);
    ctx.insert("website_url", &None::<String>);
    ctx.insert("is_verified", &false);
    ctx.insert("is_suspended", &false);
    ctx.insert("packages", &Vec::<ProfilePackage>::new());
    ctx.insert("total_downloads", &0i64);
    ctx.insert("organizations", &Vec::<String>::new());

    let html = tera
        .render("profile.html", &ctx)
        .expect("profile.html without SEO vars failed");
    assert!(html.contains("Systems programmer"));
}

#[test]
fn test_render_profile_org_current_context() {
    let tera = load_tera();
    let mut ctx = Context::new();
    ctx.insert("username", "@acme");
    ctx.insert("display_name", "Acme Corp");
    ctx.insert("role", "Organization");
    ctx.insert("badges", &vec!["organization".to_string()]);
    ctx.insert("tier", "Organization");
    ctx.insert("bio", "Acme bio");
    ctx.insert("avatar_url", "https://example.com/a.png");
    ctx.insert("github_url", &None::<String>);
    ctx.insert("twitter_url", &None::<String>);
    ctx.insert("website_url", &None::<String>);
    ctx.insert("is_verified", &false);
    ctx.insert("is_suspended", &false);
    ctx.insert("packages", &Vec::<ProfilePackage>::new());
    ctx.insert("total_downloads", &0i64);
    ctx.insert("members", &vec!["alice".to_string()]);
    ctx.insert("canonical_url", "https://pkgd.cc/orgs/acme");
    ctx.insert("page_title", "Acme Corp (@acme) | pkgd Registry");
    ctx.insert("meta_description", "Acme bio");
    ctx.insert("json_ld", "{}");

    let html = tera.render("profile.html", &ctx).expect("profile.html org render failed");
    assert!(html.contains("Acme bio"));
}

#[test]
fn test_render_package_current_context_minimal_and_full() {
    let tera = load_tera();
    let minimal_manifest = PackageManifest {
        name: "@alice/tool".to_string(),
        version: "1.0.0".to_string(),
        description: None,
        author: None,
        checksum: None,
        dependencies: None,
        signature: None,
        targets: None,
        is_deprecated: false,
        deprecation_message: None,
    };

    let mut ctx = Context::new();
    ctx.insert("manifest", &minimal_manifest);
    ctx.insert("display_name", "@alice/tool");
    ctx.insert("raw_json", "{}");
    ctx.insert("downloads", &0i64);
    ctx.insert("is_verified", &false);
    ctx.insert("safety_status", "safe");
    ctx.insert("is_deprecated", &false);
    ctx.insert("deprecation_message", "");
    ctx.insert("versions", &vec!["1.0.0".to_string()]);
    ctx.insert("author_badges", &Vec::<String>::new());
    ctx.insert("channels", &Vec::<PackageChannel>::new());
    ctx.insert("yanked_versions", &Vec::<String>::new());
    ctx.insert("is_yanked", &false);
    ctx.insert("readme", &None::<String>);
    ctx.insert("canonical_url", "https://pkgd.cc/packages/@alice/tool");
    ctx.insert("meta_description", "Install @alice/tool");
    ctx.insert("json_ld", "{}");

    tera.render("package.html", &ctx)
        .expect("package.html minimal render failed");

    let now = Utc::now().naive_utc();
    let full_manifest = PackageManifest {
        name: "@alice/tool".to_string(),
        version: "1.2.0".to_string(),
        description: Some("A handy CLI tool".to_string()),
        author: Some("alice".to_string()),
        checksum: Some("abc".to_string()),
        dependencies: Some(vec!["@global/core".to_string()]),
        signature: None,
        targets: None,
        is_deprecated: true,
        deprecation_message: Some("Use @alice/tool-v2".to_string()),
    };
    ctx.insert("manifest", &full_manifest);
    ctx.insert("is_verified", &true);
    ctx.insert("safety_status", "unsure");
    ctx.insert("is_deprecated", &true);
    ctx.insert("deprecation_message", "Use @alice/tool-v2");
    ctx.insert("versions", &vec!["1.2.0".to_string(), "1.0.0".to_string()]);
    ctx.insert("author_badges", &vec!["verified".to_string()]);
    ctx.insert(
        "channels",
        &vec![PackageChannel {
            id: 1,
            package_id: "@alice/tool".to_string(),
            name: "stable".to_string(),
            visibility: "public".to_string(),
            enrollment_mode: "open".to_string(),
            rollout_percent: 50,
            target_version: Some("1.2.0".to_string()),
            created_at: now,
            updated_at: now,
        }],
    );
    ctx.insert("yanked_versions", &vec!["1.2.0".to_string()]);
    ctx.insert("is_yanked", &true);
    ctx.insert("readme", &Some("# Tool\n\nDocs".to_string()));

    tera.render("package.html", &ctx)
        .expect("package.html full render failed");
}

#[test]
fn test_render_package_without_seo_vars() {
    let tera = load_tera();
    let manifest = PackageManifest {
        name: "@alice/tool".to_string(),
        version: "1.0.0".to_string(),
        description: Some("Fallback description test".to_string()),
        author: Some("alice".to_string()),
        checksum: None,
        dependencies: None,
        signature: None,
        targets: None,
        is_deprecated: false,
        deprecation_message: None,
    };

    let mut ctx = Context::new();
    ctx.insert("manifest", &manifest);
    ctx.insert("raw_json", "{}");
    ctx.insert("downloads", &5i64);
    ctx.insert("is_verified", &false);
    ctx.insert("safety_status", "safe");
    ctx.insert("is_deprecated", &false);
    ctx.insert("deprecation_message", "");
    ctx.insert("versions", &vec!["1.0.0".to_string()]);
    ctx.insert("author_badges", &Vec::<String>::new());
    ctx.insert("channels", &Vec::<PackageChannel>::new());
    ctx.insert("yanked_versions", &Vec::<String>::new());
    ctx.insert("is_yanked", &false);
    ctx.insert("readme", &None::<String>);

    let html = tera
        .render("package.html", &ctx)
        .expect("package.html without SEO vars failed");
    assert!(html.contains("Fallback description test"));
}

#[test]
fn test_render_other_templates() {
    let tera = load_tera();

    let mut index_ctx = Context::new();
    index_ctx.insert(
        "packages",
        &vec![PackageDisplay {
            name: "@alice/tool".to_string(),
            namespace: "@alice".to_string(),
            package_name: "tool".to_string(),
            version: "1.0.0".to_string(),
            description: "Tool desc".to_string(),
            author: "alice".to_string(),
            author_badges: vec!["verified".to_string()],
            downloads: 10,
            is_verified: true,
            is_author_verified: true,
            safety_status: "safe".to_string(),
        }],
    );
    tera.render("index.html", &index_ctx).expect("index.html failed");

    let empty = Context::new();
    for tmpl in [
        "login.html",
        "register.html",
        "tos.html",
        "privacy.html",
        "dashboard.html",
        "profile_edit.html",
    ] {
        tera.render(tmpl, &empty)
            .unwrap_or_else(|e| panic!("{} failed: {:?}", tmpl, e));
    }
}

#[test]
fn test_tera_error_preserves_source_chain() {
    let mut tera = Tera::default();
    tera.add_raw_template("broken.html", "{{ missing_var }}")
        .unwrap();
    let err = tera.render("broken.html", &Context::new()).unwrap_err();
    match AppError::from(err) {
        AppError::InternalError(msg) => {
            assert!(
                msg.contains("missing_var"),
                "Expected inner variable name in error message, got: {}",
                msg
            );
        }
        _ => panic!("Expected AppError::InternalError"),
    }
}
