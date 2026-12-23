//! Generate `ui/dist/index.html` (gitignored) by inlining vendor + css + app.js
//! into the `ui/index.html` shell; the Rust code embeds it via `include_str!`.
//! This crate is a dependency of `nyams`, so this script runs first. Writes
//! only when bytes differ, so an unchanged UI forces no recompiles.
//!
//! {{NONCE}} (CSP) and {{CSRF}} (per-session) placeholders MUST survive:
//! without them scripts are CSP-blocked / POSTs are rejected. Fail loudly.

use std::fs;
use std::path::{Path, PathBuf};

fn read(path: &Path) -> String {
    fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("build: cannot read {}: {e}", path.display()))
}

fn inline(html: &str, tag: &str, replacement: &str) -> String {
    assert!(
        html.contains(tag),
        "build: {tag:?} not found in index.html — refusing to ship a partial page"
    );
    html.replace(tag, replacement)
}

fn main() {
    let manifest = PathBuf::from(
        std::env::var("CARGO_MANIFEST_DIR").expect("build: CARGO_MANIFEST_DIR not set"),
    );
    let ui = manifest.join("../../ui");
    let inputs = [
        "index.html",
        "styles.css",
        "app.js",
        "vendor/preact.min.js",
        "vendor/hooks.umd.js",
        "vendor/htm.umd.js",
    ];
    for input in inputs {
        println!("cargo:rerun-if-changed={}", ui.join(input).display());
    }
    println!("cargo:rerun-if-changed=build.rs");
    // Regenerate a deleted dist instead of failing `include_str!`.
    let dist_dir = ui.join("dist");
    let dist = dist_dir.join("index.html");
    println!("cargo:rerun-if-changed={}", dist.display());

    let mut html = read(&ui.join("index.html"));
    html = inline(
        &html,
        "<link rel=\"stylesheet\" href=\"styles.css\">",
        &format!("<style>\n{}</style>", read(&ui.join("styles.css"))),
    );
    for src in [
        "vendor/preact.min.js",
        "vendor/hooks.umd.js",
        "vendor/htm.umd.js",
        "app.js",
    ] {
        html = inline(
            &html,
            &format!("<script src=\"{src}\"></script>"),
            &format!(
                "<script nonce=\"{{{{NONCE}}}}\">\n{}\n</script>",
                read(&ui.join(src))
            ),
        );
    }

    for placeholder in ["{{NONCE}}", "{{CSRF}}"] {
        assert!(
            html.contains(placeholder),
            "build: {placeholder} placeholder missing from dist/index.html — \
             the dashboard server substitutes it per session; without it \
             the page is broken (CSP-blocked scripts / no CSRF token)"
        );
    }
    assert!(
        html.contains("const CSRF = '{{CSRF}}';"),
        "build: CSRF token declaration missing from dist/index.html"
    );
    // Every inline script needs the nonce placeholder, incl. the theme
    // script, or CSP silently blocks it.
    let mut rest = html.as_str();
    while let Some(start) = rest.find("<script") {
        let tail = &rest[start..];
        let end = tail
            .find('>')
            .unwrap_or_else(|| panic!("build: unterminated <script tag in dist/index.html"));
        let tag = &tail[..=end];
        assert_eq!(
            tag, "<script nonce=\"{{NONCE}}\">",
            "build: script tag without nonce placeholder: {tag:?}"
        );
        rest = &tail[end + 1..];
    }
    // No demo/personal data in the shipped page, ever: a broken API
    // must render an honest error, not somebody's filesystem layout.
    for banned in ["/mnt/disk1", "pedram", "const DEMO"] {
        assert!(
            !html.contains(banned),
            "build: banned demo/personal string in dist/index.html: {banned:?}"
        );
    }

    if fs::read_to_string(&dist).is_ok_and(|existing| existing == html) {
        return;
    }
    fs::create_dir_all(&dist_dir)
        .unwrap_or_else(|e| panic!("build: cannot create {}: {e}", dist_dir.display()));
    // Atomic replace: rustc never embeds a half-written page.
    let tmp = dist_dir.join(format!(".index.html.tmp-{}", std::process::id()));
    fs::write(&tmp, &html)
        .unwrap_or_else(|e| panic!("build: cannot write {}: {e}", tmp.display()));
    fs::rename(&tmp, &dist).unwrap_or_else(|e| {
        let _ = fs::remove_file(&tmp);
        panic!("build: cannot rename {} to {}: {e}", tmp.display(), dist.display())
    });
}
