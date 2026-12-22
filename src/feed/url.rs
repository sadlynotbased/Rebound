//! RFC 3986 reference resolution for links found in feeds.

/// Resolve `reference` against `base` following RFC 3986 section 5.2.
///
/// Absolute references are returned unchanged; relative paths, including
/// root-relative and scheme-relative ones, are joined to the base.
pub(super) fn resolve_url(base: &str, reference: &str) -> String {
    let reference = reference.trim();
    if reference.is_empty() {
        return base.to_string();
    }
    let (ref_scheme, ref_authority, ref_path, ref_query, ref_fragment) = split_url(reference);
    if ref_scheme.is_some() {
        return reference.to_string();
    }
    let (base_scheme, base_authority, base_path, base_query, _) = split_url(base);
    let (authority, path, query) = if ref_authority.is_some() {
        (ref_authority, remove_dot_segments(ref_path), ref_query)
    } else if ref_path.is_empty() {
        (
            base_authority,
            base_path.to_string(),
            ref_query.or(base_query),
        )
    } else if ref_path.starts_with('/') {
        (base_authority, remove_dot_segments(ref_path), ref_query)
    } else {
        let merged = merge_path(base_authority, base_path, ref_path);
        (base_authority, remove_dot_segments(&merged), ref_query)
    };

    let mut out = String::new();
    if let Some(scheme) = base_scheme {
        out.push_str(scheme);
        out.push(':');
    }
    if let Some(authority) = authority {
        out.push_str("//");
        out.push_str(authority);
    }
    out.push_str(&path);
    if let Some(query) = query {
        out.push('?');
        out.push_str(query);
    }
    if let Some(fragment) = ref_fragment {
        out.push('#');
        out.push_str(fragment);
    }
    out
}

/// Split a URL into scheme, authority, path, query and fragment.
fn split_url(url: &str) -> (Option<&str>, Option<&str>, &str, Option<&str>, Option<&str>) {
    let (rest, fragment) = split_once_opt(url, '#');
    let (rest, query) = split_once_opt(rest, '?');
    let (scheme, rest) = match rest.find(':') {
        Some(index) if is_scheme(&rest[..index]) => (Some(&rest[..index]), &rest[index + 1..]),
        _ => (None, rest),
    };
    let (authority, path) = match rest.strip_prefix("//") {
        Some(after) => match after.find('/') {
            Some(index) => (Some(&after[..index]), &after[index..]),
            None => (Some(after), ""),
        },
        None => (None, rest),
    };
    (scheme, authority, path, query, fragment)
}

/// Split on the first `separator`, keeping the remainder optional.
fn split_once_opt(input: &str, separator: char) -> (&str, Option<&str>) {
    match input.split_once(separator) {
        Some((before, after)) => (before, Some(after)),
        None => (input, None),
    }
}

/// Whether `text` looks like a URI scheme (`ALPHA *( ALPHA / DIGIT / +-." )`).
fn is_scheme(text: &str) -> bool {
    let mut chars = text.chars();
    matches!(chars.next(), Some(first) if first.is_ascii_alphabetic())
        && chars.all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '+' | '-' | '.'))
}

/// Join a relative reference onto the base path (RFC 3986 section 5.3).
fn merge_path(authority: Option<&str>, base_path: &str, reference: &str) -> String {
    if authority.is_some() && base_path.is_empty() {
        let mut merged = String::from("/");
        merged.push_str(reference);
        return merged;
    }
    match base_path.rfind('/') {
        Some(index) => {
            let mut merged = String::from(&base_path[..=index]);
            merged.push_str(reference);
            merged
        }
        None => reference.to_string(),
    }
}

/// Remove `.` and `..` segments from a path (RFC 3986 section 5.2.4).
fn remove_dot_segments(path: &str) -> String {
    let absolute = path.starts_with('/');
    let trailing = path.ends_with('/') || path.ends_with("/.") || path.ends_with("/..");
    let mut segments: Vec<&str> = Vec::new();
    for segment in path.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            other => segments.push(other),
        }
    }
    let mut out = String::new();
    if absolute {
        out.push('/');
    }
    out.push_str(&segments.join("/"));
    if trailing && !out.ends_with('/') {
        out.push('/');
    }
    out
}
