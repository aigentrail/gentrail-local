//! Production module DAG checker. Rejects circular dependencies (SCCs of size
//! >= 2) across `crate::` and `super::` imports within each workspace crate.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

type Result<T> = std::result::Result<T, Box<dyn Error>>;
const FILE_BYTES_MAX: u64 = 2 * 1024 * 1024;
const FILES_PER_CRATE_MAX: usize = 512;

pub(crate) fn check_workspace() -> Result<usize> {
    let mut roots = Vec::new();
    if Path::new("src").is_dir() {
        roots.push(("root".to_owned(), PathBuf::from("src")));
    }
    if Path::new("crates").is_dir() {
        let mut crate_dirs = Vec::new();
        for entry in fs::read_dir("crates")? {
            let entry = entry?;
            let src = entry.path().join("src");
            if src.is_dir()
                && let Some(name) = entry.file_name().to_str()
            {
                crate_dirs.push((name.to_owned(), src));
            }
        }
        crate_dirs.sort();
        roots.extend(crate_dirs);
    }
    let mut total_modules = 0_usize;
    let mut violations = Vec::new();
    for (name, root) in roots {
        let (modules, cycles) = check_crate_dir(&root)?;
        total_modules += modules;
        for cycle in cycles {
            violations.push(format!("{name}: {}", cycle.join(" <-> ")));
        }
    }
    if !violations.is_empty() {
        return Err(format!("module cycle(s) detected:\n  {}", violations.join("\n  ")).into());
    }
    Ok(total_modules)
}

fn check_crate_dir(root: &Path) -> Result<(usize, Vec<Vec<String>>)> {
    let mut files = BTreeMap::new();
    collect_rs_files(root, root, &mut files)?;
    let mut sources = BTreeMap::new();
    for (module, path) in &files {
        let mut content = String::new();
        fs::File::open(path)?
            .take(FILE_BYTES_MAX + 1)
            .read_to_string(&mut content)?;
        if content.len() as u64 > FILE_BYTES_MAX {
            return Err(format!("{} exceeds 2 MiB limit", path.display()).into());
        }
        sources.insert(module.clone(), content);
    }
    let cycles = find_cycles(&sources);
    Ok((sources.len(), cycles))
}

fn collect_rs_files(root: &Path, dir: &Path, out: &mut BTreeMap<String, PathBuf>) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            collect_rs_files(root, &path, out)?;
            continue;
        }
        if path.extension().is_none_or(|ext| ext != "rs") {
            continue;
        }
        if let Some(stem) = path.file_stem().and_then(|s| s.to_str())
            && (stem == "tests" || stem.ends_with("_tests"))
        {
            continue;
        }
        if out.len() >= FILES_PER_CRATE_MAX {
            return Err(format!(
                "{} exceeds {FILES_PER_CRATE_MAX} Rust files",
                root.display()
            )
            .into());
        }
        let rel = path.strip_prefix(root)?;
        let mut parts: Vec<String> = rel
            .with_extension("")
            .components()
            .filter_map(|c| c.as_os_str().to_str().map(str::to_owned))
            .collect();
        if parts
            .last()
            .is_some_and(|last| matches!(last.as_str(), "mod" | "lib" | "main"))
        {
            parts.pop();
        }
        let module = if parts.is_empty() {
            "root".to_owned()
        } else {
            parts.join("::")
        };
        out.insert(module, path);
    }
    Ok(())
}

pub(crate) fn find_cycles(sources: &BTreeMap<String, String>) -> Vec<Vec<String>> {
    let modules: BTreeSet<&str> = sources.keys().map(String::as_str).collect();
    let mut adj: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for (module, raw) in sources {
        let cleaned = strip_non_prod(raw);
        let mut targets = BTreeSet::new();
        for path in extract_module_paths(&cleaned) {
            if let Some(target) = resolve_target(module, &path, &modules) {
                targets.insert(target);
            }
        }
        adj.insert(module.as_str(), targets);
    }
    tarjan_sccs(&modules, &adj)
}

/// Remove comments, string/char literals, and `#[cfg(test)]`-annotated items so
/// only production Rust tokens remain.
fn strip_non_prod(source: &str) -> String {
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0_usize;
    while i < len {
        // Line comment
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'/') {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            out.push(' ');
            continue;
        }
        // Nested block comment
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i += 2;
            let mut depth = 1_u32;
            while i < len && depth > 0 {
                if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            out.push(' ');
            continue;
        }
        // Raw string literal: r"...", r#"..."#, br"...", cr"..."
        if let Some(next) = skip_raw_string(bytes, i) {
            out.push(' ');
            i = next;
            continue;
        }
        // Byte/normal string literal
        if bytes[i] == b'"' {
            i += 1;
            while i < len {
                if bytes[i] == b'\\' {
                    i = (i + 2).min(len);
                } else if bytes[i] == b'"' {
                    i += 1;
                    break;
                } else {
                    i += 1;
                }
            }
            out.push(' ');
            continue;
        }
        // Char literal (avoid lifetimes like `'a` or `'static`)
        if bytes[i] == b'\'' {
            if bytes.get(i + 1) == Some(&b'\\') {
                i += 2;
                while i < len && bytes[i] != b'\'' && bytes[i] != b'\n' {
                    i += 1;
                }
                if i < len && bytes[i] == b'\'' {
                    i += 1;
                }
                out.push(' ');
                continue;
            } else if let Some(ch) = source.get(i + 1..).and_then(|s| s.chars().next())
                && bytes.get(i + 1 + ch.len_utf8()) == Some(&b'\'')
            {
                i += 2 + ch.len_utf8();
                out.push(' ');
                continue;
            }
        }
        // `#[cfg(test)]` item skipping
        if bytes[i] == b'#'
            && bytes.get(i + 1) == Some(&b'[')
            && let Some(attr_end) = match_cfg_test_attr(bytes, i)
        {
            i = skip_annotated_item(bytes, attr_end);
            out.push(' ');
            continue;
        }
        let ch = source[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn skip_raw_string(bytes: &[u8], start: usize) -> Option<usize> {
    let mut i = start;
    if matches!(bytes[i], b'b' | b'c') && bytes.get(i + 1) == Some(&b'r') {
        if start > 0 && is_ident_byte(bytes[start - 1]) {
            return None;
        }
        i += 2;
    } else if bytes[i] == b'r' {
        if start > 0 && is_ident_byte(bytes[start - 1]) {
            return None;
        }
        i += 1;
    } else {
        return None;
    }
    let mut hashes = 0_usize;
    while bytes.get(i) == Some(&b'#') {
        hashes += 1;
        i += 1;
    }
    if bytes.get(i) != Some(&b'"') {
        return None;
    }
    i += 1;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            let mut matched = 0_usize;
            while matched < hashes && bytes.get(i + 1 + matched) == Some(&b'#') {
                matched += 1;
            }
            if matched == hashes {
                return Some(i + 1 + hashes);
            }
        }
        i += 1;
    }
    Some(bytes.len())
}

fn match_cfg_test_attr(bytes: &[u8], start: usize) -> Option<usize> {
    let rest = bytes.get(start + 2..)?;
    let end_rel = rest.iter().position(|&b| b == b']')?;
    let inside = std::str::from_utf8(&rest[..end_rel]).ok()?;
    let compact: String = inside.chars().filter(|c| !c.is_whitespace()).collect();
    (compact == "cfg(test)").then_some(start + 2 + end_rel + 1)
}

fn skip_annotated_item(bytes: &[u8], mut i: usize) -> usize {
    let len = bytes.len();
    loop {
        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        // Skip comments between attributes and item
        if bytes.get(i) == Some(&b'/') && bytes.get(i + 1) == Some(&b'/') {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Skip chained attributes like `#[allow(...)]`
        if bytes.get(i) == Some(&b'#') && bytes.get(i + 1) == Some(&b'[') {
            i += 2;
            let mut brackets = 1_u32;
            while i < len && brackets > 0 {
                match bytes[i] {
                    b'[' => brackets += 1,
                    b']' => brackets -= 1,
                    _ => {}
                }
                i += 1;
            }
            continue;
        }
        break;
    }
    let mut braces = 0_u32;
    let mut seen_brace = false;
    while i < len {
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'/') {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i += 2;
            let mut depth = 1_u32;
            while i < len && depth > 0 {
                if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            continue;
        }
        if let Some(next) = skip_raw_string(bytes, i) {
            i = next;
            continue;
        }
        if bytes[i] == b'"' {
            i += 1;
            while i < len {
                if bytes[i] == b'\\' {
                    i = (i + 2).min(len);
                } else if bytes[i] == b'"' {
                    i += 1;
                    break;
                } else {
                    i += 1;
                }
            }
            continue;
        }
        match bytes[i] {
            b';' if !seen_brace => return i + 1,
            b'{' => {
                seen_brace = true;
                braces += 1;
            }
            b'}' if seen_brace => {
                braces -= 1;
                if braces == 0 {
                    return i + 1;
                }
            }
            _ => {}
        }
        i += 1;
    }
    len
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn extract_module_paths(cleaned: &str) -> Vec<Vec<String>> {
    let bytes = cleaned.as_bytes();
    let len = bytes.len();
    let mut paths = Vec::new();
    let mut i = 0_usize;
    while i < len {
        let prefix = if bytes[i..].starts_with(b"crate::")
            && (i == 0 || !is_ident_byte(bytes[i - 1]))
        {
            i += b"crate::".len();
            "crate"
        } else if bytes[i..].starts_with(b"super::") && (i == 0 || !is_ident_byte(bytes[i - 1])) {
            i += b"super::".len();
            "super"
        } else {
            i += 1;
            continue;
        };
        let mut base = vec![prefix.to_owned()];
        loop {
            while i < len && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < len && bytes[i] == b'{' {
                if let Some((group, end)) = read_brace_group(cleaned, i) {
                    expand_group(&base, group, &mut paths);
                    i = end;
                }
                break;
            }
            let start = i;
            while i < len && is_ident_byte(bytes[i]) {
                i += 1;
            }
            if start == i {
                break;
            }
            base.push(cleaned[start..i].to_owned());
            let save = i;
            while i < len && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if bytes[i..].starts_with(b"::") {
                i += 2;
            } else {
                i = save;
                paths.push(base);
                break;
            }
        }
    }
    paths
}

fn read_brace_group(text: &str, open: usize) -> Option<(&str, usize)> {
    let bytes = text.as_bytes();
    let mut depth = 0_u32;
    for (offset, &byte) in bytes[open..].iter().enumerate() {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Some((&text[open + 1..open + offset], open + offset + 1));
                }
            }
            _ => {}
        }
    }
    None
}

fn expand_group(base: &[String], group: &str, out: &mut Vec<Vec<String>>) {
    let mut depth = 0_u32;
    let mut part_start = 0_usize;
    let bytes = group.as_bytes();
    for (idx, &byte) in bytes.iter().enumerate() {
        match byte {
            b'{' => depth += 1,
            b'}' => depth = depth.saturating_sub(1),
            b',' if depth == 0 => {
                expand_item(base, &group[part_start..idx], out);
                part_start = idx + 1;
            }
            _ => {}
        }
    }
    expand_item(base, &group[part_start..], out);
}

fn expand_item(base: &[String], raw_item: &str, out: &mut Vec<Vec<String>>) {
    let item = raw_item.trim();
    if item.is_empty() || item == "self" || item == "*" {
        out.push(base.to_vec());
        return;
    }
    if let Some(brace_pos) = item.find('{') {
        let prefix = item[..brace_pos].trim().trim_end_matches("::");
        let mut next = base.to_vec();
        for seg in prefix.split("::").map(str::trim).filter(|s| !s.is_empty()) {
            next.push(seg.to_owned());
        }
        if let Some((inner, _)) = read_brace_group(item, brace_pos) {
            expand_group(&next, inner, out);
        }
        return;
    }
    let without_alias = item.split_whitespace().next().unwrap_or("");
    let mut next = base.to_vec();
    for seg in without_alias.split("::").filter(|s| !s.is_empty()) {
        next.push(seg.to_owned());
    }
    out.push(next);
}

fn resolve_target<'a>(
    current: &str,
    path: &[String],
    modules: &BTreeSet<&'a str>,
) -> Option<&'a str> {
    let first = path.first()?.as_str();
    let mut resolved: Vec<&str> = if first == "crate" {
        Vec::new()
    } else if first == "super" {
        let mut parent: Vec<&str> = if current == "root" {
            Vec::new()
        } else {
            current.split("::").collect()
        };
        parent.pop();
        parent
    } else {
        return None;
    };
    for seg in &path[1..] {
        if seg == "super" {
            resolved.pop();
        } else if seg != "self" {
            resolved.push(seg.as_str());
        }
    }
    for prefix_len in (1..=resolved.len()).rev() {
        let candidate = resolved[..prefix_len].join("::");
        if let Some(&target) = modules.get(candidate.as_str())
            && target != current
        {
            return Some(target);
        }
    }
    None
}

fn tarjan_sccs<'a>(
    modules: &BTreeSet<&'a str>,
    adj: &BTreeMap<&'a str, BTreeSet<&'a str>>,
) -> Vec<Vec<String>> {
    struct State<'a> {
        next_index: u32,
        indices: BTreeMap<&'a str, u32>,
        lowlink: BTreeMap<&'a str, u32>,
        stack: Vec<&'a str>,
        on_stack: BTreeSet<&'a str>,
        sccs: Vec<Vec<String>>,
    }

    fn visit<'a>(v: &'a str, adj: &BTreeMap<&'a str, BTreeSet<&'a str>>, st: &mut State<'a>) {
        let idx = st.next_index;
        st.next_index += 1;
        st.indices.insert(v, idx);
        st.lowlink.insert(v, idx);
        st.stack.push(v);
        st.on_stack.insert(v);
        if let Some(neighbors) = adj.get(v) {
            for &w in neighbors {
                if !st.indices.contains_key(w) {
                    visit(w, adj, st);
                    let low_w = st.lowlink.get(w).copied().unwrap_or(u32::MAX);
                    if let Some(low_v) = st.lowlink.get_mut(v) {
                        *low_v = (*low_v).min(low_w);
                    }
                } else if st.on_stack.contains(w) {
                    let idx_w = st.indices.get(w).copied().unwrap_or(u32::MAX);
                    if let Some(low_v) = st.lowlink.get_mut(v) {
                        *low_v = (*low_v).min(idx_w);
                    }
                }
            }
        }
        if st.lowlink.get(v) == st.indices.get(v) {
            let mut comp = Vec::new();
            while let Some(w) = st.stack.pop() {
                st.on_stack.remove(w);
                comp.push(w.to_owned());
                if w == v {
                    break;
                }
            }
            if comp.len() > 1 {
                comp.sort();
                st.sccs.push(comp);
            }
        }
    }

    let mut st = State {
        next_index: 0,
        indices: BTreeMap::new(),
        lowlink: BTreeMap::new(),
        stack: Vec::new(),
        on_stack: BTreeSet::new(),
        sccs: Vec::new(),
    };
    for &module in modules {
        if !st.indices.contains_key(module) {
            visit(module, adj, &mut st);
        }
    }
    st.sccs.sort();
    st.sccs
}

#[cfg(test)]
mod tests {
    use super::*;

    // Exhaustive: Verify DAG detection accepts acyclic crates, ignores comments/strings/cfg(test),
    // and rejects direct, transitive, and grouped-use production module cycles.
    #[test]
    fn dag_checker_rejects_cycles_and_ignores_test_code() {
        let acyclic = BTreeMap::from([
            (
                "a".into(),
                "use crate::b::foo;\n// crate::a::self\nconst ELLIPSIS: char = '…';\nconst S: &str = \"crate::c::x\";".into(),
            ),
            (
                "b".into(),
                "use crate::c::bar;\n#[cfg(test)]\nmod tests { use crate::a::baz; }".into(),
            ),
            ("c".into(), "pub fn bar() {}".into()),
        ]);
        assert!(find_cycles(&acyclic).is_empty());

        let direct = BTreeMap::from([
            ("a".into(), "use crate::b::foo;".into()),
            ("b".into(), "use crate::a::bar;".into()),
        ]);
        assert_eq!(find_cycles(&direct), vec![vec!["a", "b"]]);

        let grouped_transitive = BTreeMap::from([
            ("a".into(), "use crate::{b::x, d::y};".into()),
            ("b".into(), "use crate::c::z;".into()),
            ("c".into(), "use crate::a::w;".into()),
            ("d".into(), "pub fn y() {}".into()),
        ]);
        assert_eq!(find_cycles(&grouped_transitive), vec![vec!["a", "b", "c"]]);
    }
}
