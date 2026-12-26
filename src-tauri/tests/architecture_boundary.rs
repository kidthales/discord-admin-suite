use std::fs;
use std::path::{Path, PathBuf};

const FORBIDDEN_PATTERNS: &[(&str, &str)] = &[
    ("tauri::", "direct tauri:: reference"),
    ("use tauri", "tauri import"),
    ("extern crate tauri", "tauri extern crate"),
    ("OnceLock", "ambient OnceLock static"),
    ("LazyLock", "ambient LazyLock static"),
    ("lazy_static", "ambient lazy_static macro"),
];

fn strip_rust_comments(source: &str) -> String {
    let mut out = String::with_capacity(source.len());
    let chars: Vec<char> = source.chars().collect();
    let mut i = 0;

    while i < chars.len() {
        if i + 1 < chars.len() && chars[i] == '/' && chars[i + 1] == '/' {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if i + 1 < chars.len() && chars[i] == '/' && chars[i + 1] == '*' {
            i += 2;
            let mut depth = 1usize;
            while i + 1 < chars.len() && depth > 0 {
                if chars[i] == '/' && chars[i + 1] == '*' {
                    depth += 1;
                    i += 2;
                } else if chars[i] == '*' && chars[i + 1] == '/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            continue;
        }
        out.push(chars[i]);
        i += 1;
    }

    out
}

fn find_violations(source: &str) -> Vec<&'static str> {
    let code = strip_rust_comments(source);
    let mut violations = Vec::new();

    for &(pattern, label) in FORBIDDEN_PATTERNS {
        if code.contains(pattern) {
            violations.push(label);
        }
    }

    violations
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) -> std::io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            collect_rs_files(&path, out)?;
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
    Ok(())
}

#[test]
fn discord_core_has_no_tauri_imports_or_global_credential_statics() {
    let core_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("src")
        .join("discord_core");
    assert!(
        core_dir.is_dir(),
        "expected discord_core directory at {}",
        core_dir.display()
    );

    let mut files = Vec::new();
    let read_res = collect_rs_files(&core_dir, &mut files);
    assert!(read_res.is_ok(), "failed to walk discord_core: {read_res:?}");
    assert!(!files.is_empty(), "expected at least one .rs file in discord_core");

    let mut failures = Vec::new();
    for file in files {
        let content = match fs::read_to_string(&file) {
            Ok(c) => c,
            Err(err) => {
                failures.push(format!("{}: read error: {err}", file.display()));
                continue;
            }
        };
        for violation in find_violations(&content) {
            failures.push(format!("{}: forbidden {violation}", file.display()));
        }
    }

    assert!(
        failures.is_empty(),
        "architectural boundary violations in discord_core:\n{}",
        failures.join("\n")
    );
}

#[test]
fn boundary_scanner_catches_tauri_and_global_statics() {
    assert!(!find_violations("use tauri::State;").is_empty());
    assert!(!find_violations("fn f(app: tauri::AppHandle) {}").is_empty());
    assert!(!find_violations("static TOKEN: OnceLock<String> = OnceLock::new();").is_empty());
    assert!(!find_violations("static TOKEN: LazyLock<String> = LazyLock::new(String::new);").is_empty());
}

#[test]
fn boundary_scanner_ignores_doc_comments_and_clean_code() {
    let clean = r#"
        //! Mentions tauri:: and OnceLock and LazyLock only in comments.
        /* Block comment with use tauri::Manager; */
        pub struct VaultId(pub String);
    "#;
    assert!(find_violations(clean).is_empty());
}
