//! A small XML parser and the RSS/Atom entry extraction built on it.

use super::types::{FeedEntry, FeedError};
use super::url::resolve_url;

/// Deepest element nesting accepted. Feeds are shallow, so this bounds the
/// parser's stack use (and the recursive walk over the tree).
const MAX_DEPTH: usize = 128;

/// Most elements accepted in one document, bounding the size of the tree.
const MAX_NODES: usize = 100_000;

/// Longest entity reference body we look for. Valid references such as
/// `&#x10FFFF;` are short, so a distant `;` is not treated as a terminator.
const MAX_ENTITY_LEN: usize = 32;

/// Parse an RSS or Atom document into entries.
pub(super) fn parse_feed_xml(body: &str, base: &str) -> Result<Vec<FeedEntry>, FeedError> {
    let root = parse_xml(body)?;
    let mut entries = Vec::new();
    collect_entries(&root, base, &mut entries);
    Ok(entries)
}

/// Walk the document collecting `item` (RSS) and `entry` (Atom) elements.
fn collect_entries(node: &Node, base: &str, entries: &mut Vec<FeedEntry>) {
    for child in &node.children {
        if child.name == "item" || child.name == "entry" {
            if let Some(entry) = entry_from_node(child, base) {
                entries.push(entry);
            }
        } else {
            collect_entries(child, base, entries);
        }
    }
}

/// Read one RSS item or Atom entry, requiring a torrent link.
fn entry_from_node(node: &Node, base: &str) -> Option<FeedEntry> {
    let link = entry_link(node)?;
    Some(FeedEntry {
        title: node.child_text("title"),
        torrent_url: resolve_url(base, &link),
        published: node
            .child_text("pubDate")
            .or_else(|| node.child_text("published"))
            .or_else(|| node.child_text("updated"))
            .or_else(|| node.child_text("date")),
        torrent: None,
    })
}

/// The torrent URL of an item/entry.
///
/// RSS enclosures and Atom `rel="enclosure"` (or BitTorrent-typed) links come
/// first because they point at the media; a plain link or guid is the fallback.
fn entry_link(node: &Node) -> Option<String> {
    if let Some(url) = node
        .children_named("enclosure")
        .find_map(|enclosure| enclosure.attr("url"))
    {
        return Some(url.to_string());
    }

    let links: Vec<&Node> = node.children_named("link").collect();
    let preferred = links.iter().copied().find(|link| {
        matches!(link.attr("rel"), Some("enclosure"))
            || matches!(link.attr("type"), Some(kind) if kind.contains("bittorrent"))
    });
    let chosen = preferred
        .or_else(|| {
            links
                .iter()
                .copied()
                .find(|link| matches!(link.attr("rel"), None | Some("alternate")))
        })
        .or_else(|| links.first().copied());
    if let Some(href) = chosen.and_then(|link| link.attr("href")) {
        return Some(href.to_string());
    }

    node.child_text("link").or_else(|| node.child_text("guid"))
}

/// A minimal XML element tree.
#[derive(Debug)]
pub(super) struct Node {
    /// Local name, with any namespace prefix removed.
    name: String,
    attrs: Vec<(String, String)>,
    text: String,
    children: Vec<Node>,
}

impl Node {
    fn new(name: String) -> Self {
        Node {
            name,
            attrs: Vec::new(),
            text: String::new(),
            children: Vec::new(),
        }
    }

    /// The element's local name.
    pub(super) fn name(&self) -> &str {
        &self.name
    }

    /// Direct child elements.
    pub(super) fn children(&self) -> &[Node] {
        &self.children
    }

    /// The value of an attribute by local name.
    pub(super) fn attr(&self, name: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }

    /// Iterate over direct children with a local name.
    pub(super) fn children_named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Node> {
        self.children.iter().filter(move |node| node.name == name)
    }

    /// The element's trimmed text, when it is not empty.
    pub(super) fn trimmed_text(&self) -> Option<String> {
        let text = self.text.trim();
        (!text.is_empty()).then(|| text.to_string())
    }

    /// The trimmed text of the first child with a local name.
    pub(super) fn child_text(&self, name: &str) -> Option<String> {
        self.children
            .iter()
            .find(|node| node.name == name)?
            .trimmed_text()
    }
}

/// Parse a small, well-formed XML document into a tree.
///
/// This is deliberately not a general XML parser: it understands elements,
/// attributes, text, CDATA, comments, declarations and the predefined
/// entities, which is everything RSS and Atom feeds need. A stray or
/// mismatched tag is reported as [`FeedError::Malformed`].
pub(super) fn parse_xml(input: &str) -> Result<Node, FeedError> {
    let mut root = Node::new(String::new());
    let mut stack: Vec<Node> = Vec::new();
    let mut rest = input;
    let mut nodes = 0usize;

    while !rest.is_empty() {
        if let Some(after) = rest.strip_prefix("<!--") {
            let end = after
                .find("-->")
                .ok_or_else(|| malformed("unterminated comment"))?;
            rest = &after[end + 3..];
        } else if let Some(after) = rest.strip_prefix("<![CDATA[") {
            let end = after
                .find("]]>")
                .ok_or_else(|| malformed("unterminated CDATA section"))?;
            append_raw_text(&mut stack, &mut root, &after[..end]);
            rest = &after[end + 3..];
        } else if rest.starts_with("<?") {
            let end = rest
                .find("?>")
                .ok_or_else(|| malformed("unterminated declaration"))?;
            rest = &rest[end + 2..];
        } else if rest.starts_with("<!") {
            let end = rest
                .find('>')
                .ok_or_else(|| malformed("unterminated declaration"))?;
            rest = &rest[end + 1..];
        } else if let Some(after) = rest.strip_prefix("</") {
            let end = after
                .find('>')
                .ok_or_else(|| malformed("unterminated closing tag"))?;
            let name = local_name(after[..end].trim()).to_string();
            let node = stack
                .pop()
                .ok_or_else(|| malformed("unexpected closing tag"))?;
            if node.name != name {
                return Err(malformed("mismatched closing tag"));
            }
            attach(&mut stack, &mut root, node);
            rest = &after[end + 1..];
        } else if rest.starts_with('<') {
            let end = tag_end(rest).ok_or_else(|| malformed("unterminated tag"))?;
            let inner = &rest[1..end];
            let self_closing = inner.ends_with('/');
            let inner = inner.trim_end_matches('/');
            let (name, attrs) = parse_tag(inner)?;
            nodes += 1;
            if nodes > MAX_NODES {
                return Err(malformed("too many elements"));
            }
            let node = Node {
                name,
                attrs,
                text: String::new(),
                children: Vec::new(),
            };
            if self_closing {
                attach(&mut stack, &mut root, node);
            } else {
                if stack.len() >= MAX_DEPTH {
                    return Err(malformed("element nesting is too deep"));
                }
                stack.push(node);
            }
            rest = &rest[end + 1..];
        } else {
            let end = rest.find('<').unwrap_or(rest.len());
            append_text(&mut stack, &mut root, &rest[..end]);
            rest = &rest[end..];
        }
    }

    if !stack.is_empty() {
        return Err(malformed("unclosed tag"));
    }
    Ok(root)
}

/// Build a malformed-feed error.
fn malformed(message: &str) -> FeedError {
    FeedError::Malformed(message.to_string())
}

/// Append decoded character data to the innermost open element.
fn append_text(stack: &mut [Node], root: &mut Node, text: &str) {
    append_str(stack, root, &decode_entities(text));
}

/// Append character data verbatim (the content of a CDATA section).
fn append_raw_text(stack: &mut [Node], root: &mut Node, text: &str) {
    append_str(stack, root, text);
}

/// Append already-decoded text to the innermost open element.
fn append_str(stack: &mut [Node], root: &mut Node, text: &str) {
    match stack.last_mut() {
        Some(node) => node.text.push_str(text),
        None => root.text.push_str(text),
    }
}

/// Attach a finished element to its parent.
fn attach(stack: &mut [Node], root: &mut Node, node: Node) {
    match stack.last_mut() {
        Some(parent) => parent.children.push(node),
        None => root.children.push(node),
    }
}

/// The byte index of the `>` that ends the tag starting at `input[0]`,
/// ignoring `>` inside quoted attribute values.
fn tag_end(input: &str) -> Option<usize> {
    let mut quote = None;
    for (index, ch) in input.char_indices() {
        match quote {
            Some(open) if ch == open => quote = None,
            Some(_) => {}
            None if ch == '"' || ch == '\'' => quote = Some(ch),
            None if ch == '>' => return Some(index),
            None => {}
        }
    }
    None
}

/// Parse a tag body (between `<` and `>`) into a local name and attributes.
fn parse_tag(inner: &str) -> Result<(String, Vec<(String, String)>), FeedError> {
    let inner = inner.trim();
    let (name, rest) = match inner.find(char::is_whitespace) {
        Some(index) => (&inner[..index], &inner[index..]),
        None => (inner, ""),
    };
    if name.is_empty() {
        return Err(malformed("tag without a name"));
    }
    Ok((local_name(name).to_string(), parse_attributes(rest)?))
}

/// Parse `key="value"` attribute pairs.
fn parse_attributes(input: &str) -> Result<Vec<(String, String)>, FeedError> {
    let mut attrs = Vec::new();
    let mut rest = input.trim_start();
    while !rest.is_empty() {
        let eq = rest
            .find('=')
            .ok_or_else(|| malformed("attribute without a value"))?;
        let key = rest[..eq].trim();
        rest = rest[eq + 1..].trim_start();
        let open = rest
            .chars()
            .next()
            .filter(|ch| *ch == '"' || *ch == '\'')
            .ok_or_else(|| malformed("unquoted attribute value"))?;
        let body = &rest[1..];
        let end = body
            .find(open)
            .ok_or_else(|| malformed("unterminated attribute value"))?;
        attrs.push((local_name(key).to_string(), decode_entities(&body[..end])));
        rest = body[end + 1..].trim_start();
    }
    Ok(attrs)
}

/// Strip a namespace prefix from an element or attribute name.
fn local_name(name: &str) -> &str {
    name.rsplit(':').next().unwrap_or(name)
}

/// Decode the predefined XML entities and numeric character references.
///
/// The search for the terminating `;` is bounded to [`MAX_ENTITY_LEN`], so a
/// hostile document full of bare `&` characters stays linear instead of
/// rescanning the rest of the input for each one.
fn decode_entities(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(index) = rest.find('&') {
        out.push_str(&rest[..index]);
        let after = &rest[index + 1..];
        let end = after.find(';').filter(|end| *end <= MAX_ENTITY_LEN);
        let Some(end) = end else {
            out.push('&');
            rest = after;
            continue;
        };
        match entity_char(&after[..end]) {
            Some(ch) => {
                out.push(ch);
                rest = &after[end + 1..];
            }
            None => {
                out.push('&');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

/// Map an entity name or `#nnn`/`#xhh` reference to a character.
fn entity_char(entity: &str) -> Option<char> {
    match entity {
        "amp" => Some('&'),
        "lt" => Some('<'),
        "gt" => Some('>'),
        "quot" => Some('"'),
        "apos" => Some('\''),
        _ => {
            let code = if let Some(hex) = entity
                .strip_prefix("#x")
                .or_else(|| entity.strip_prefix("#X"))
            {
                u32::from_str_radix(hex, 16).ok()?
            } else {
                let decimal = entity.strip_prefix('#')?;
                decimal.parse().ok()?
            };
            char::from_u32(code)
        }
    }
}
