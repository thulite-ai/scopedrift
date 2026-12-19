//! Source hygiene and policy checks for `scopedrift`.
//!
//! Enforces:
//! - Zero `unsafe` keyword anywhere in the crate (every `.rs` file under the
//!   package root and every target resolved by `cargo metadata`).
//! - `#![forbid(unsafe_code)]` at crate roots (`src/lib.rs` and `src/main.rs`)
//!   and no attribute loosening `unsafe_code` anywhere.
//! - Matching `[workspace.lints.*]` and `[lints.*]` tables in `Cargo.toml`.
//! - Zero dependencies, zero build scripts, zero symlinks, and no `#[path]` or
//!   `include!` smuggling.

#![forbid(unsafe_code)]
#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "source hygiene scanner over repository files: any violation fails the test immediately"
)]

use std::fs;
use std::path::{Path, PathBuf};

const ROOT: &str = env!("CARGO_MANIFEST_DIR");

fn rust_files() -> Vec<String> {
    fn walk(dir: &Path, root: &Path, out: &mut Vec<PathBuf>) {
        let entries =
            fs::read_dir(dir).unwrap_or_else(|e| panic!("cannot list {}: {e}", dir.display()));
        for entry in entries {
            let entry = entry.unwrap_or_else(|e| panic!("cannot list {}: {e}", dir.display()));
            let path = entry.path();
            if dir == root && (entry.file_name() == "target" || entry.file_name() == ".git") {
                continue;
            }
            let kind = entry
                .file_type()
                .unwrap_or_else(|e| panic!("cannot stat {}: {e}", path.display()));
            assert!(!kind.is_symlink(), "{} is a symbolic link", path.display());
            if kind.is_dir() {
                walk(&path, root, out);
            } else if path.extension().is_some_and(|x| x == "rs") {
                out.push(path);
            }
        }
    }
    let root = Path::new(ROOT);
    let mut found = Vec::new();
    walk(root, root, &mut found);
    found.extend(metadata_sources());
    let mut names: Vec<String> = found
        .iter()
        .map(|p| {
            p.strip_prefix(root)
                .unwrap_or(p)
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    names.sort();
    names.dedup();
    names
}

fn metadata() -> String {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let out = std::process::Command::new(cargo)
        .args([
            "metadata",
            "--offline",
            "--locked",
            "--no-deps",
            "--format-version",
            "1",
            "--manifest-path",
        ])
        .arg(Path::new(ROOT).join("Cargo.toml"))
        .output()
        .expect("cannot run cargo metadata");
    assert!(
        out.status.success(),
        "cargo metadata failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).expect("cargo metadata is not UTF-8")
}

fn json_strings(json: &str, key: &str) -> Vec<String> {
    let needle = format!("\"{key}\":\"");
    let mut out = Vec::new();
    for (at, hit) in json.match_indices(&needle) {
        let mut value = String::new();
        let mut chars = json[at + hit.len()..].chars();
        while let Some(ch) = chars.next() {
            match ch {
                '"' => break,
                '\\' => match chars.next() {
                    Some('n') => value.push('\n'),
                    Some('t') => value.push('\t'),
                    Some('u') => {
                        let hex: String = chars.by_ref().take(4).collect();
                        let code = u32::from_str_radix(&hex, 16).expect("a \\u escape");
                        value.push(char::from_u32(code).expect("a scalar value"));
                    }
                    Some(other) => value.push(other),
                    None => panic!("unterminated string in cargo metadata"),
                },
                other => value.push(other),
            }
        }
        out.push(value);
    }
    out
}

fn metadata_sources() -> Vec<PathBuf> {
    let json = metadata();
    assert_eq!(
        json_strings(&json, "manifest_path").len(),
        1,
        "workspace must hold this one package"
    );
    assert!(
        !json.contains("\"custom-build\""),
        "package must not have a build script"
    );
    let sources: Vec<PathBuf> = json_strings(&json, "src_path")
        .into_iter()
        .map(PathBuf::from)
        .collect();
    let root = fs::canonicalize(ROOT).expect("package root");
    for src in &sources {
        let real = fs::canonicalize(src)
            .unwrap_or_else(|e| panic!("target {} is unreadable: {e}", src.display()));
        assert!(
            real.starts_with(&root),
            "target {} is outside the package",
            src.display()
        );
    }
    sources
}

fn read(rel: &str) -> String {
    fs::read_to_string(Path::new(ROOT).join(rel))
        .unwrap_or_else(|e| panic!("cannot read {rel}: {e}"))
}

fn code_only(src: &str) -> String {
    let c: Vec<char> = src.chars().collect();
    let mut out = String::with_capacity(src.len());
    let mut i = 0;
    let blank = |ch: char| if ch == '\n' { '\n' } else { ' ' };
    while i < c.len() {
        let ch = c[i];
        let next = c.get(i + 1).copied();
        if ch == '/' && next == Some('/') {
            while i < c.len() && c[i] != '\n' {
                out.push(' ');
                i += 1;
            }
        } else if ch == '/' && next == Some('*') {
            let mut depth = 0usize;
            while i < c.len() {
                if c[i] == '/' && c.get(i + 1) == Some(&'*') {
                    depth += 1;
                    out.push_str("  ");
                    i += 2;
                } else if c[i] == '*' && c.get(i + 1) == Some(&'/') {
                    depth -= 1;
                    out.push_str("  ");
                    i += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    out.push(blank(c[i]));
                    i += 1;
                }
            }
        } else if let Some(end) = raw_string_end(&c, i) {
            out.extend(c[i..end].iter().map(|&x| blank(x)));
            i = end;
        } else if ch == '"' {
            out.push(' ');
            i += 1;
            while i < c.len() && c[i] != '"' {
                if c[i] == '\\' && i + 1 < c.len() {
                    out.push(blank(c[i]));
                    i += 1;
                }
                out.push(blank(c[i]));
                i += 1;
            }
            out.push(' ');
            i += 1;
        } else if ch == '\'' {
            let literal_end = if next == Some('\\') {
                (i + 3..c.len().min(i + 14)).find(|&j| c[j] == '\'')
            } else if c.get(i + 2) == Some(&'\'') {
                Some(i + 2)
            } else {
                None
            };
            if let Some(end) = literal_end {
                out.extend(std::iter::repeat_n(' ', end + 1 - i));
                i = end + 1;
            } else {
                out.push(ch);
                i += 1;
            }
        } else {
            out.push(ch);
            i += 1;
        }
    }
    out
}

fn raw_string_end(c: &[char], i: usize) -> Option<usize> {
    if i > 0 && (c[i - 1].is_alphanumeric() || c[i - 1] == '_') {
        return None;
    }
    let r = match c.get(i)? {
        'r' => i,
        'b' | 'c' if c.get(i + 1) == Some(&'r') => i + 1,
        _ => return None,
    };
    let mut quote = r + 1;
    while c.get(quote) == Some(&'#') {
        quote += 1;
    }
    if c.get(quote) != Some(&'"') {
        return None;
    }
    let hashes = quote - r - 1;
    let mut j = quote + 1;
    while j < c.len() && !(c[j] == '"' && (0..hashes).all(|k| c.get(j + 1 + k) == Some(&'#'))) {
        j += 1;
    }
    Some((j + 1 + hashes).min(c.len()))
}

fn words(code: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    for (n, line) in code.lines().enumerate() {
        let mut word = String::new();
        for ch in line.chars().chain(std::iter::once(' ')) {
            if ch.is_alphanumeric() || ch == '_' {
                word.push(ch);
            } else if !word.is_empty() {
                out.push((n + 1, std::mem::take(&mut word)));
            }
        }
    }
    out
}

fn squeeze(code: &str) -> String {
    code.chars().filter(|c| !c.is_whitespace()).collect()
}

#[test]
fn zero_unsafe_anywhere_in_package() {
    let files = rust_files();
    assert!(
        files.len() >= 15,
        "suspiciously few files scanned: {files:?}"
    );
    for file in &files {
        let code = code_only(&read(file));
        for (line, word) in words(&code) {
            assert_ne!(word, "unsafe", "{file}:{line}: `unsafe` is forbidden");
        }
        let squeezed = squeeze(&code);
        let is_word_char = |c: char| c.is_alphanumeric() || c == '_';
        for (at, hit) in squeezed.match_indices("unsafe_code") {
            let before = squeezed.get(..at).unwrap_or("");
            let after = squeezed.get(at + hit.len()..).unwrap_or("");
            if before.chars().next_back().is_some_and(is_word_char)
                || after.chars().next().is_some_and(is_word_char)
            {
                continue;
            }
            assert!(
                before.ends_with("forbid("),
                "{file}: `unsafe_code` may only appear inside `forbid(...)`"
            );
        }
    }

    // The lab is a separate package, absent from the published crate.
    let lab = "examples/wasm-lab/src/main.rs";
    let lab = Path::new(ROOT).join(lab).exists().then_some(lab);
    for root_file in ["src/lib.rs", "src/main.rs"].into_iter().chain(lab) {
        let squeezed = squeeze(&code_only(&read(root_file)));
        assert!(
            squeezed.contains("#![forbid(unsafe_code)]"),
            "{root_file} must declare #![forbid(unsafe_code)]"
        );
    }
}

struct Table {
    name: String,
    array: bool,
    lines: Vec<String>,
}

fn tables(manifest: &str) -> Vec<Table> {
    let mut out = vec![Table {
        name: String::new(),
        array: false,
        lines: Vec::new(),
    }];
    for raw in manifest.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') {
            let head = line.split('#').next().unwrap_or("").trim();
            let array = head.starts_with("[[");
            let name: String = head
                .trim_start_matches('[')
                .trim_end_matches(']')
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect();
            out.push(Table {
                name,
                array,
                lines: Vec::new(),
            });
        } else if let Some(table) = out.last_mut() {
            table.lines.push(line.to_owned());
        }
    }
    out
}

fn key_of(line: &str) -> Option<&str> {
    line.split_once('=').map(|(k, _)| k.trim())
}

fn table<'a>(all: &'a [Table], name: &str) -> &'a Table {
    let mut found = all.iter().filter(|t| t.name == name);
    let first = found.next().unwrap_or_else(|| panic!("no [{name}]"));
    assert!(found.next().is_none(), "[{name}] twice");
    first
}

const ALLOWED_TABLES: [&str; 11] = [
    "",
    "workspace",
    "workspace.lints.rust",
    "workspace.lints.clippy",
    "profile.release",
    "profile.dev",
    "profile.test",
    "package",
    "package.metadata.binstall",
    "lints.rust",
    "lints.clippy",
];

const ALLOWED_PACKAGE_KEYS: [&str; 12] = [
    "name",
    "version",
    "edition",
    "rust-version",
    "license",
    "authors",
    "repository",
    "description",
    "readme",
    "keywords",
    "categories",
    "exclude",
];

fn manifest_problem(manifest: &str) -> Option<String> {
    let all = tables(manifest);
    for t in &all {
        if t.array {
            return Some(format!("[[{}]] adds a target or patch", t.name));
        }
        if t.name == "dependencies" {
            if let Some(line) = t.lines.first() {
                return Some(format!("[dependencies] lists: {line}"));
            }
        } else if !ALLOWED_TABLES.contains(&t.name.as_str()) {
            return Some(format!("[{}] is not an allowed manifest table", t.name));
        }
        match t.name.as_str() {
            "" | "dependencies" => {
                if let Some(line) = t.lines.first() {
                    return Some(format!("a key outside any table: {line}"));
                }
            }
            "workspace" => {
                for line in &t.lines {
                    let key = key_of(line);
                    if !matches!(key, Some("resolver" | "members" | "lints")) && key.is_some() {
                        return Some(format!("[workspace] key {line}"));
                    }
                }
                if !t.lines.iter().any(|l| squeeze(l) == "members=[\".\"]") {
                    return Some(String::from("[workspace] members must be exactly the root"));
                }
            }
            "package" => {
                for line in &t.lines {
                    if let Some(key) = key_of(line)
                        && !ALLOWED_PACKAGE_KEYS.contains(&key)
                    {
                        return Some(format!("[package] key `{key}` is not allowed"));
                    }
                }
            }
            // Where `cargo binstall` finds the release archives; cargo ignores it.
            "package.metadata.binstall" => {
                for line in &t.lines {
                    if !matches!(key_of(line), Some("pkg-url" | "bin-dir" | "pkg-fmt")) {
                        return Some(format!("[package.metadata.binstall] key {line}"));
                    }
                }
            }
            _ => {}
        }
    }
    None
}

// Cargo flattens workspace policy into a generated manifest. Check its
// effective settings as well as the author's policy in the original file.
fn source_manifest() -> String {
    let effective = read("Cargo.toml");
    if !effective.starts_with("# THIS FILE IS AUTOMATICALLY GENERATED BY CARGO")
        || !Path::new(ROOT).join(".cargo_vcs_info.json").is_file()
    {
        return effective;
    }
    let all = tables(&effective);
    assert!(
        table(&all, "package")
            .lines
            .iter()
            .any(|s| s == "build = false")
    );
    assert!(
        table(&all, "lints.rust")
            .lines
            .iter()
            .any(|s| s == "unsafe_code = \"forbid\"")
    );
    assert!(!metadata().contains("\"custom-build\""));
    read("Cargo.toml.orig")
}

#[test]
fn package_lints_match_workspace_lints_and_forbid_unsafe() {
    let manifest = source_manifest();
    let all = tables(&manifest);
    for kind in ["rust", "clippy"] {
        let workspace = &table(&all, &format!("workspace.lints.{kind}")).lines;
        let package = &table(&all, &format!("lints.{kind}")).lines;
        assert!(!package.is_empty(), "[lints.{kind}] is empty");
        assert_eq!(package, workspace, "[lints.{kind}] drifted from workspace");
    }
    assert!(
        table(&all, "lints.rust")
            .lines
            .iter()
            .any(|l| l == "unsafe_code = \"forbid\"")
    );
}

#[test]
fn manifest_has_no_dependencies_targets_or_build_script() {
    let manifest = source_manifest();
    assert_eq!(manifest_problem(&manifest), None);
    assert!(!Path::new(ROOT).join("build.rs").exists());
    let json = metadata();
    assert!(
        json.contains("\"dependencies\":[]"),
        "cargo sees a dependency: {json}"
    );
}

fn smuggling(code: &str) -> Option<String> {
    let squeezed = squeeze(code);
    let word = |c: char| c.is_alphanumeric() || c == '_';
    for (at, _) in squeezed.match_indices("path=") {
        let before = squeezed.get(..at).unwrap_or("");
        if before.ends_with("#[") || before.ends_with("#![") || before.ends_with([',', '(']) {
            return Some(String::from("a `path` attribute"));
        }
    }
    for name in ["include", "include_str", "include_bytes"] {
        for (at, _) in squeezed.match_indices(&format!("{name}!")) {
            let before = squeezed.get(..at).unwrap_or("");
            if !before.chars().next_back().is_some_and(word) {
                return Some(format!("`{name}!`"));
            }
        }
    }
    None
}

#[test]
fn no_file_pulls_in_another_by_path_or_include() {
    for file in rust_files() {
        let code = code_only(&read(&file));
        assert_eq!(smuggling(&code), None, "{file}");
    }
}

#[test]
fn manifest_and_scanner_self_checks() {
    let base = "[workspace]\nresolver = \"3\"\nmembers = [\".\"]\n\n[package]\nname = \"x\"\n\n[dependencies]\n";
    assert_eq!(manifest_problem(base), None);
    for extra in [
        "serde = \"1\"\n",
        "\n[dev-dependencies]\nserde = \"1\"\n",
        "\n[build-dependencies]\ncc = \"1\"\n",
        "\n[[bin]]\nname = \"y\"\npath = \"y.rs\"\n",
        "\n[patch.crates-io]\nserde = { path = \"x\" }\n",
    ] {
        assert!(
            manifest_problem(&format!("{base}{extra}")).is_some(),
            "missed: {extra}"
        );
    }

    let sample = "// unsafe\nlet s = \"unsafe\";\nlet r = r#\"unsafe\"#;\nunsafe { go() }\n";
    let hits: Vec<_> = words(&code_only(sample))
        .into_iter()
        .filter(|(_, w)| w == "unsafe")
        .collect();
    assert_eq!(hits, [(4, String::from("unsafe"))]);
    assert!(smuggling(&code_only("#[path = \"../x.rs\"]\nmod x;")).is_some());
    assert!(smuggling(&code_only("include!(\"x.rs\");")).is_some());
}
