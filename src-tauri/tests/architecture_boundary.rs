use std::fs;
use std::path::{Path, PathBuf};

const MAX_TRAVERSAL_DEPTH: usize = 5;

const FORBIDDEN_PATTERNS: &[(&str, &str)] = &[
    ("tauri::", "direct tauri:: reference"),
    ("use tauri", "tauri import"),
    ("extern crate tauri", "tauri extern crate"),
    ("tauri_plugin_", "tauri plugin crate reference"),
    ("OnceLock", "ambient OnceLock static"),
    ("OnceCell", "ambient OnceCell static"),
    ("LazyLock", "ambient LazyLock static"),
    ("lazy_static", "ambient lazy_static macro"),
    ("thread_local!", "ambient thread_local! macro"),
    ("static mut", "mutable global static"),
];

fn try_consume_raw_string(chars: &[char], start: usize, out: &mut String) -> Option<usize> {
    let mut i = start;
    if i >= chars.len() {
        return None;
    }
    if (chars[i] == 'b' || chars[i] == 'c') && i + 1 < chars.len() && chars[i + 1] == 'r' {
        i += 2;
    } else if chars[i] == 'r' {
        i += 1;
    } else {
        return None;
    }

    // Only treat as a raw string if not preceded by an identifier char.
    if start > 0 && (chars[start - 1].is_alphanumeric() || chars[start - 1] == '_') {
        return None;
    }

    let mut hashes = 0usize;
    while i < chars.len() && chars[i] == '#' {
        hashes += 1;
        i += 1;
    }
    if i >= chars.len() || chars[i] != '"' {
        return None;
    }

    // Consume opening prefix and opening quote.
    for &c in &chars[start..=i] {
        out.push(c);
    }
    i += 1;

    while i < chars.len() {
        let ch = chars[i];
        out.push(ch);
        i += 1;
        if ch == '"' {
            let mut matched = 0usize;
            while matched < hashes && i + matched < chars.len() && chars[i + matched] == '#' {
                matched += 1;
            }
            if matched == hashes {
                for _ in 0..hashes {
                    out.push('#');
                }
                return Some(i + hashes);
            }
        }
    }

    Some(chars.len())
}

fn try_consume_char_literal(chars: &[char], start: usize, out: &mut String) -> Option<usize> {
    if start >= chars.len() || chars[start] != '\'' {
        return None;
    }
    let mut i = start + 1;
    if i >= chars.len() {
        return None;
    }
    if chars[i] == '\\' {
        i += 1;
        if i >= chars.len() || chars[i] == '\n' {
            return None;
        }
        // Consume the escaped character itself so '\'' does not terminate early.
        i += 1;
        // Remainder of escape sequence such as '\x7f' or '\u{1F600}'
        while i < chars.len() && chars[i] != '\'' && chars[i] != '\n' {
            i += 1;
        }
        if i < chars.len() && chars[i] == '\'' {
            for &c in &chars[start..=i] {
                out.push(c);
            }
            return Some(i + 1);
        }
        return None;
    }
    // Single character literal 'x' (distinguished from lifetime 'a by immediate closing quote).
    if i + 1 < chars.len() && chars[i] != '\'' && chars[i] != '\n' && chars[i + 1] == '\'' {
        for &c in &chars[start..=i + 1] {
            out.push(c);
        }
        return Some(i + 2);
    }
    None
}

fn strip_rust_comments(source: &str) -> String {
    let mut out = String::with_capacity(source.len());
    let chars: Vec<char> = source.chars().collect();
    let mut i = 0;

    while i < chars.len() {
        if let Some(next_i) = try_consume_raw_string(&chars, i, &mut out) {
            i = next_i;
            continue;
        }
        if chars[i] == '"' {
            out.push(chars[i]);
            i += 1;
            while i < chars.len() {
                let ch = chars[i];
                out.push(ch);
                i += 1;
                if ch == '\\' && i < chars.len() {
                    out.push(chars[i]);
                    i += 1;
                } else if ch == '"' {
                    break;
                }
            }
            continue;
        }
        if let Some(next_i) = try_consume_char_literal(&chars, i, &mut out) {
            i = next_i;
            continue;
        }
        if i + 1 < chars.len() && chars[i] == '/' && chars[i + 1] == '/' {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if i + 1 < chars.len() && chars[i] == '/' && chars[i + 1] == '*' {
            i += 2;
            let mut depth = 1usize;
            while i < chars.len() && depth > 0 {
                if i + 1 < chars.len() && chars[i] == '/' && chars[i + 1] == '*' {
                    depth += 1;
                    i += 2;
                } else if i + 1 < chars.len() && chars[i] == '*' && chars[i + 1] == '/' {
                    depth -= 1;
                    i += 2;
                } else {
                    if chars[i] == '\n' {
                        out.push('\n');
                    }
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

fn collect_rs_files(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) -> std::io::Result<()> {
    if depth > MAX_TRAVERSAL_DEPTH {
        return Ok(());
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        if file_type.is_symlink() {
            continue;
        }
        let path = entry.path();
        if file_type.is_dir() {
            collect_rs_files(&path, depth + 1, out)?;
        } else if file_type.is_file() && path.extension().and_then(|e| e.to_str()) == Some("rs") {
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
    let read_res = collect_rs_files(&core_dir, 0, &mut files);
    assert!(
        read_res.is_ok(),
        "failed to walk discord_core: {read_res:?}"
    );
    assert!(
        !files.is_empty(),
        "expected at least one .rs file in discord_core"
    );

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
    assert!(!find_violations("use tauri_plugin_single_instance::init;").is_empty());
    assert!(!find_violations("static TOKEN: OnceLock<String> = OnceLock::new();").is_empty());
    assert!(!find_violations("static TOKEN: OnceCell<String> = OnceCell::new();").is_empty());
    assert!(
        !find_violations("static TOKEN: LazyLock<String> = LazyLock::new(String::new);").is_empty()
    );
    assert!(!find_violations("thread_local! { static TOKEN: String = String::new(); }").is_empty());
    assert!(!find_violations("static mut TOKEN: Option<String> = None;").is_empty());
}

#[test]
fn boundary_scanner_is_not_blinded_by_string_or_char_literals() {
    let with_glob_mime = r#"
        const ACCEPT_MEDIA: &str = "image/*";
        use tauri::Manager;
        static BOT_TOKEN: OnceLock<String> = OnceLock::new();
    "#;
    let glob_violations = find_violations(with_glob_mime);
    assert!(glob_violations.contains(&"tauri import"));
    assert!(glob_violations.contains(&"ambient OnceLock static"));

    let with_url_same_line =
        r#"const API: &str = "https://discord.com/api/v10"; use tauri::State;"#;
    assert!(find_violations(with_url_same_line).contains(&"tauri import"));

    let with_raw_string = r###"
        const PATTERN: &str = r#"/* not a comment"#;
        static TOKEN: OnceCell<String> = OnceCell::new();
    "###;
    assert!(find_violations(with_raw_string).contains(&"ambient OnceCell static"));

    let with_char_and_lifetime = r#"
        fn quote<'a>(s: &'a str) -> char { let _ = '"'; let _ = '/'; s.chars().next().unwrap_or(' ') }
        use tauri::AppHandle;
    "#;
    assert!(find_violations(with_char_and_lifetime).contains(&"tauri import"));

    let with_escaped_single_quote = r#"
        const QUOTES: [char; 2] = ['\'','"'];
        const GLOB: &str = "image/*";
        use tauri::AppHandle;
    "#;
    assert!(find_violations(with_escaped_single_quote).contains(&"tauri import"));
}

#[test]
fn boundary_scanner_ignores_doc_comments_and_clean_code() {
    let clean = r#"
        //! Mentions tauri:: and OnceLock and LazyLock only in comments.
        /* Block comment with use tauri::Manager; */
        pub const ACCEPT_MEDIA: &str = "image/*";
        pub const API_BASE: &str = "https://discord.com/api/v10";
        pub struct VaultId<'a>(pub &'a str);
    "#;
    assert!(find_violations(clean).is_empty());
}
