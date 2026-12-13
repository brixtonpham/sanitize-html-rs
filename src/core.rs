use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use html5ever::interface::Attribute;
use html5ever::parse_fragment;
use html5ever::tendril::TendrilSink;
use html5ever::{local_name, namespace_url, ns, ParseOpts, QualName};
use markup5ever_rcdom::{Handle, NodeData, RcDom};
use regex::Regex;
use url::Url;

pub const MAX_HARD_DEPTH: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DisallowedTagsMode {
    Discard,
    CompletelyDiscard,
    Escape,
    RecursiveEscape,
}

#[derive(Debug, Clone)]
pub enum AllowedAttrRule {
    Any(String),
    Glob {
        raw: String,
        regex: Regex,
    },
    Constrained {
        name: String,
        multiple: bool,
        values: HashSet<String>,
    },
}

impl AllowedAttrRule {
    pub fn from_name(name: String) -> Self {
        if name.contains('*') {
            let mut pat = String::from("^");
            for ch in name.chars() {
                if ch == '*' {
                    pat.push_str(".*");
                } else {
                    pat.push_str(&regex::escape(&ch.to_string()));
                }
            }
            pat.push('$');
            if let Ok(re) = Regex::new(&pat) {
                return AllowedAttrRule::Glob {
                    raw: name,
                    regex: re,
                };
            }
        }
        AllowedAttrRule::Any(name)
    }

    pub fn matches_name(&self, attr_name: &str) -> bool {
        match self {
            AllowedAttrRule::Any(n) => n == attr_name,
            AllowedAttrRule::Glob { regex, .. } => regex.is_match(attr_name),
            AllowedAttrRule::Constrained { name, .. } => name == attr_name,
        }
    }

    pub fn exact_name(&self) -> Option<&str> {
        match self {
            AllowedAttrRule::Any(n) => Some(n.as_str()),
            _ => None,
        }
    }

    pub fn allows_value(&self, val: &str) -> bool {
        match self {
            AllowedAttrRule::Any(_) | AllowedAttrRule::Glob { .. } => true,
            AllowedAttrRule::Constrained {
                multiple, values, ..
            } => {
                if *multiple {
                    val.split_whitespace().all(|tok| values.contains(tok))
                } else {
                    values.contains(val)
                }
            }
        }
    }
}

#[derive(Debug, Clone)]
pub enum ClassMatcher {
    AllowAll,
    Patterns {
        exact: HashSet<String>,
        regexes: Vec<Regex>,
    },
}

impl ClassMatcher {
    pub fn matches(&self, token: &str) -> bool {
        match self {
            ClassMatcher::AllowAll => true,
            ClassMatcher::Patterns { exact, regexes } => {
                exact.contains(token) || regexes.iter().any(|re| re.is_match(token))
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct SanitizeOptions {
    /// `None` means `allowedTags: false` (allow all tags).
    pub allowed_tags: Option<HashSet<String>>,
    pub disallowed_tags_mode: DisallowedTagsMode,
    /// `None` means `allowedAttributes: false` (allow all attributes).
    pub allowed_attributes: Option<HashMap<String, Vec<AllowedAttrRule>>>,
    pub self_closing: HashSet<String>,
    pub allowed_schemes: HashSet<String>,
    pub allowed_schemes_by_tag: HashMap<String, HashSet<String>>,
    pub allowed_schemes_applied_to_attributes: HashSet<String>,
    pub allow_protocol_relative: bool,
    pub allowed_classes: HashMap<String, ClassMatcher>,
    pub allowed_styles: HashMap<String, HashMap<String, Vec<Regex>>>,
    pub non_text_tags: HashSet<String>,
    pub enforce_html_boundary: bool,
    pub nesting_limit: Option<usize>,
    pub allowed_iframe_hostnames: Option<HashSet<String>>,
    pub allowed_iframe_domains: Option<HashSet<String>>,
    pub allowed_iframe_relative_urls: bool,
    pub allowed_script_hostnames: Option<HashSet<String>>,
    pub allowed_script_domains: Option<HashSet<String>>,
    pub transform_tags: HashMap<String, String>,
}

impl Default for SanitizeOptions {
    fn default() -> Self {
        let allowed_tags: HashSet<String> = [
            "address",
            "article",
            "aside",
            "footer",
            "header",
            "h1",
            "h2",
            "h3",
            "h4",
            "h5",
            "h6",
            "hgroup",
            "main",
            "nav",
            "section",
            "blockquote",
            "dd",
            "div",
            "dl",
            "dt",
            "figcaption",
            "figure",
            "hr",
            "li",
            "menu",
            "ol",
            "p",
            "pre",
            "ul",
            "a",
            "abbr",
            "b",
            "bdi",
            "bdo",
            "br",
            "cite",
            "code",
            "data",
            "dfn",
            "em",
            "i",
            "kbd",
            "mark",
            "q",
            "rb",
            "rp",
            "rt",
            "rtc",
            "ruby",
            "s",
            "samp",
            "small",
            "span",
            "strong",
            "sub",
            "sup",
            "time",
            "u",
            "var",
            "wbr",
            "caption",
            "col",
            "colgroup",
            "table",
            "tbody",
            "td",
            "tfoot",
            "th",
            "thead",
            "tr",
        ]
        .into_iter()
        .map(String::from)
        .collect();

        let mut allowed_attributes: HashMap<String, Vec<AllowedAttrRule>> = HashMap::new();
        allowed_attributes.insert(
            "a".into(),
            ["href", "name", "target"]
                .into_iter()
                .map(|s| AllowedAttrRule::Any(s.into()))
                .collect(),
        );
        allowed_attributes.insert(
            "img".into(),
            [
                "src", "srcset", "alt", "title", "width", "height", "loading",
            ]
            .into_iter()
            .map(|s| AllowedAttrRule::Any(s.into()))
            .collect(),
        );

        let self_closing: HashSet<String> = [
            "img", "br", "hr", "area", "base", "basefont", "input", "link", "meta", "col",
        ]
        .into_iter()
        .map(String::from)
        .collect();

        let allowed_schemes: HashSet<String> = ["http", "https", "ftp", "mailto", "tel"]
            .into_iter()
            .map(String::from)
            .collect();

        let allowed_schemes_applied_to_attributes: HashSet<String> = [
            "href",
            "src",
            "cite",
            "action",
            "formaction",
            "data",
            "xlink:href",
            "poster",
            "background",
            "ping",
            "longdesc",
            "usemap",
            "codebase",
            "classid",
            "archive",
            "profile",
            "manifest",
            "itemid",
            "dynsrc",
            "lowsrc",
        ]
        .into_iter()
        .map(String::from)
        .collect();

        let non_text_tags: HashSet<String> = ["style", "script", "textarea", "option", "noscript"]
            .into_iter()
            .map(String::from)
            .collect();

        Self {
            allowed_tags: Some(allowed_tags),
            disallowed_tags_mode: DisallowedTagsMode::Discard,
            allowed_attributes: Some(allowed_attributes),
            self_closing,
            allowed_schemes,
            allowed_schemes_by_tag: HashMap::new(),
            allowed_schemes_applied_to_attributes,
            allow_protocol_relative: true,
            allowed_classes: HashMap::new(),
            allowed_styles: HashMap::new(),
            non_text_tags,
            enforce_html_boundary: false,
            nesting_limit: None,
            allowed_iframe_hostnames: None,
            allowed_iframe_domains: None,
            allowed_iframe_relative_urls: false,
            allowed_script_hostnames: None,
            allowed_script_domains: None,
            transform_tags: HashMap::new(),
        }
    }
}

pub struct Sanitizer {
    opts: Arc<SanitizeOptions>,
    use_ammonia: bool,
}

impl Sanitizer {
    pub fn new(opts: SanitizeOptions) -> Self {
        let use_ammonia = can_use_ammonia(&opts);
        Self {
            opts: Arc::new(opts),
            use_ammonia,
        }
    }

    pub fn sanitize(&self, dirty: &str) -> String {
        if dirty.is_empty() {
            return String::new();
        }
        if self.use_ammonia {
            if let Some(out) = clean_with_ammonia(dirty, &self.opts) {
                return out;
            }
        }
        let input: Cow<'_, str> = if self.opts.enforce_html_boundary {
            extract_html_boundary(dirty)
        } else {
            Cow::Borrowed(dirty)
        };
        if input.is_empty() {
            return String::new();
        }
        sanitize_with_html5ever(&input, &self.opts)
    }
}

fn can_use_ammonia(opts: &SanitizeOptions) -> bool {
    if opts.disallowed_tags_mode != DisallowedTagsMode::Discard
        || opts.enforce_html_boundary
        || opts.nesting_limit.is_some()
        || !opts.transform_tags.is_empty()
        || !opts.allowed_styles.is_empty()
        || !opts.allowed_schemes_by_tag.is_empty()
        || opts.allowed_iframe_hostnames.is_some()
        || opts.allowed_iframe_domains.is_some()
        || opts.allowed_script_hostnames.is_some()
        || opts.allowed_script_domains.is_some()
        || !opts.allow_protocol_relative
    {
        return false;
    }
    let Some(allowed_tags) = opts.allowed_tags.as_ref() else {
        return false;
    };
    let Some(allowed_attrs) = opts.allowed_attributes.as_ref() else {
        return false;
    };
    for rules in allowed_attrs.values() {
        if rules.iter().any(|r| r.exact_name().is_none()) {
            return false;
        }
    }
    if !opts.allowed_classes.is_empty() {
        // Avoid ammonia's panic when `class` appears in both `allowed_attributes` and `allowed_classes`,
        // or when wildcard/regex class rules are used.
        for (tag, matcher) in &opts.allowed_classes {
            if tag == "*" {
                return false;
            }
            match matcher {
                ClassMatcher::AllowAll => return false,
                ClassMatcher::Patterns { regexes, .. } if !regexes.is_empty() => return false,
                _ => {}
            }
        }
        let class_in_attrs = allowed_attrs
            .values()
            .any(|rules| rules.iter().any(|r| r.exact_name() == Some("class")));
        if class_in_attrs {
            return false;
        }
    }
    // Always route sensitive/rawtext/foreign/SMIL/template elements through our strict html5ever walker.
    for sensitive in [
        "iframe",
        "script",
        "svg",
        "math",
        "style",
        "noscript",
        "xmp",
        "meta",
        "template",
        "animate",
        "set",
        "animatemotion",
        "animatetransform",
    ] {
        if allowed_tags.contains(sensitive) {
            return false;
        }
    }
    !(allowed_tags.contains("img")
        && allowed_attrs
            .values()
            .any(|rules| rules.iter().any(|r| r.exact_name() == Some("srcset"))))
}

fn clean_with_ammonia(dirty: &str, opts: &Arc<SanitizeOptions>) -> Option<String> {
    let allowed_tags = opts.allowed_tags.as_ref()?;
    let allowed_attrs = opts.allowed_attributes.as_ref()?;

    let mut builder = ammonia::Builder::empty();
    let tag_refs: HashSet<&str> = allowed_tags.iter().map(String::as_str).collect();
    builder.tags(tag_refs);

    let scheme_refs: HashSet<&str> = opts.allowed_schemes.iter().map(String::as_str).collect();
    builder.url_schemes(scheme_refs);

    let mut clean_content: HashSet<&str> = opts
        .non_text_tags
        .iter()
        .filter(|t| !allowed_tags.contains(*t))
        .map(String::as_str)
        .collect();
    if !allowed_tags.contains("xmp") {
        clean_content.insert("xmp");
    }
    builder.clean_content_tags(clean_content);

    if let Some(global_rules) = allowed_attrs.get("*") {
        let g: HashSet<&str> = global_rules
            .iter()
            .filter_map(AllowedAttrRule::exact_name)
            .collect();
        builder.generic_attributes(g);
    }

    let mut tag_attr_map: HashMap<&str, HashSet<&str>> = HashMap::new();
    for (tag, rules) in allowed_attrs {
        if tag == "*" {
            continue;
        }
        let set: HashSet<&str> = rules
            .iter()
            .filter_map(AllowedAttrRule::exact_name)
            .collect();
        tag_attr_map.insert(tag.as_str(), set);
    }
    builder.tag_attributes(tag_attr_map);

    if !opts.allowed_classes.is_empty() {
        let mut class_map: HashMap<&str, HashSet<&str>> = HashMap::new();
        for (tag, matcher) in &opts.allowed_classes {
            if let ClassMatcher::Patterns { exact, .. } = matcher {
                class_map.insert(tag.as_str(), exact.iter().map(String::as_str).collect());
            }
        }
        builder.allowed_classes(class_map);
    }

    builder.link_rel(None);
    builder.strip_comments(true);
    builder.url_relative(ammonia::UrlRelative::PassThrough);
    let opts_filter = Arc::clone(opts);
    builder.attribute_filter(move |tag, attr, value| {
        if attr == "srcset" {
            return filter_srcset(tag, value, &opts_filter).map(Cow::Owned);
        }
        if opts_filter
            .allowed_schemes_applied_to_attributes
            .contains(attr)
            && !is_url_allowed(tag, attr, value, &opts_filter)
        {
            return None;
        }
        Some(Cow::Borrowed(value))
    });

    Some(builder.clean(dirty).to_string())
}

/// Extract content inside `<html>...</html>` while properly respecting quoted attribute values
/// (so `>` inside `<html data-x=">">` does not break boundary extraction) and tag name boundaries
/// (so `<htmlfoo>` does not match `<html>`).
fn extract_html_boundary(dirty: &str) -> Cow<'_, str> {
    let bytes = dirty.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    let mut content_start: Option<usize> = None;

    while i + 5 <= len {
        if bytes[i] == b'<'
            && bytes[i + 1..i + 5].eq_ignore_ascii_case(b"html")
            && (i + 5 == len
                || matches!(
                    bytes[i + 5],
                    b'>' | b'/' | b' ' | b'\t' | b'\n' | b'\r' | b'\x0c'
                ))
        {
            let mut j = i + 5;
            let mut quote: Option<u8> = None;
            while j < len {
                let b = bytes[j];
                if let Some(q) = quote {
                    if b == q {
                        quote = None;
                    }
                } else if b == b'"' || b == b'\'' {
                    quote = Some(b);
                } else if b == b'>' {
                    content_start = Some(j + 1);
                    break;
                }
                j += 1;
            }
            break;
        }
        i += 1;
    }

    let Some(start) = content_start else {
        return Cow::Borrowed(dirty);
    };
    let lower_rest = dirty[start..].to_ascii_lowercase();
    let end = lower_rest
        .rfind("</html>")
        .map(|rel| start + rel)
        .unwrap_or(len);
    Cow::Borrowed(&dirty[start..end])
}

/// Strip ASCII control chars, whitespace, and Unicode replacement char (`U+FFFD`) before
/// URL/scheme inspection to defeat `j\ta\nv\ra\x00script:` smuggling.
fn strip_url_control_chars(raw: &str) -> String {
    raw.trim()
        .chars()
        .filter(|&c| {
            let code = c as u32;
            code > 0x20 && code != 0x7F && c != '\u{FFFD}'
        })
        .collect()
}

fn filter_srcset(tag: &str, raw_value: &str, opts: &SanitizeOptions) -> Option<String> {
    let mut kept: Vec<&str> = Vec::new();
    for candidate in raw_value.split(',') {
        let trimmed = candidate.trim();
        if trimmed.is_empty() {
            continue;
        }
        // Reject candidates containing ASCII control chars or U+FFFD anywhere in the URL portion
        // (e.g. `java\tscript:alert(1) 1x`).
        if trimmed.chars().any(|c| {
            let code = c as u32;
            (code < 0x20 && c != ' ') || code == 0x7F || c == '\u{FFFD}'
        }) {
            continue;
        }
        let url_part = trimmed.split(' ').next().unwrap_or("");
        if url_part.is_empty() {
            continue;
        }
        if is_single_url_allowed(tag, url_part, opts) {
            kept.push(trimmed);
        }
    }
    if kept.is_empty() {
        None
    } else {
        Some(kept.join(", "))
    }
}

pub fn is_url_allowed(tag: &str, attr: &str, raw_value: &str, opts: &SanitizeOptions) -> bool {
    let trimmed = raw_value.trim();

    if attr == "values" {
        return trimmed
            .split(';')
            .all(|part| is_single_url_allowed(tag, part, opts));
    }

    if attr == "ping" {
        return trimmed
            .split_whitespace()
            .all(|part| is_single_url_allowed(tag, part, opts));
    }

    is_single_url_allowed(tag, trimmed, opts)
}

fn is_single_url_allowed(tag: &str, raw: &str, opts: &SanitizeOptions) -> bool {
    let cleaned = strip_url_control_chars(raw);
    if cleaned.is_empty() {
        // Empty src="" is treated as a relative URL for iframe/script host restrictions.
        if tag == "iframe"
            && (opts.allowed_iframe_hostnames.is_some() || opts.allowed_iframe_domains.is_some())
        {
            return opts.allowed_iframe_relative_urls;
        }
        if tag == "script"
            && (opts.allowed_script_hostnames.is_some() || opts.allowed_script_domains.is_some())
        {
            return false;
        }
        return true;
    }

    let normalized_slashes = cleaned.replace('\\', "/");
    if normalized_slashes.starts_with("//") {
        if !opts.allow_protocol_relative {
            return false;
        }
        return check_host_restrictions(tag, &format!("https:{normalized_slashes}"), opts);
    }

    if let Some(colon_idx) = normalized_slashes.find(':') {
        let prefix = &normalized_slashes[..colon_idx];
        let is_scheme = !prefix.is_empty()
            && !prefix.contains('/')
            && !prefix.contains('?')
            && !prefix.contains('#')
            && prefix.as_bytes()[0].is_ascii_alphabetic()
            && prefix
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'));
        if is_scheme {
            let scheme = prefix.to_ascii_lowercase();
            let allowed = opts
                .allowed_schemes_by_tag
                .get(tag)
                .unwrap_or(&opts.allowed_schemes);
            if !allowed.contains(&scheme) {
                return false;
            }
            return check_host_restrictions(tag, &normalized_slashes, opts);
        }
    }

    if tag == "iframe"
        && (opts.allowed_iframe_hostnames.is_some() || opts.allowed_iframe_domains.is_some())
    {
        return opts.allowed_iframe_relative_urls;
    }
    if tag == "script"
        && (opts.allowed_script_hostnames.is_some() || opts.allowed_script_domains.is_some())
    {
        return false;
    }
    true
}

fn host_matches_lists(
    host_lower: &str,
    hostnames: &Option<HashSet<String>>,
    domains: &Option<HashSet<String>>,
) -> bool {
    let host_ok = hostnames.as_ref().is_some_and(|hs| hs.contains(host_lower));
    let domain_ok = domains.as_ref().is_some_and(|ds| {
        ds.iter().any(|d| {
            let d = d.to_ascii_lowercase();
            host_lower == d || host_lower.ends_with(&format!(".{d}"))
        })
    });
    host_ok || domain_ok
}

fn check_host_restrictions(tag: &str, url_str: &str, opts: &SanitizeOptions) -> bool {
    let (hostnames, domains) = if tag == "iframe"
        && (opts.allowed_iframe_hostnames.is_some() || opts.allowed_iframe_domains.is_some())
    {
        (&opts.allowed_iframe_hostnames, &opts.allowed_iframe_domains)
    } else if tag == "script"
        && (opts.allowed_script_hostnames.is_some() || opts.allowed_script_domains.is_some())
    {
        (&opts.allowed_script_hostnames, &opts.allowed_script_domains)
    } else {
        return true;
    };

    let Ok(parsed) = Url::parse(url_str) else {
        return false;
    };
    if !matches!(parsed.scheme(), "http" | "https") {
        return false;
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return false;
    }
    let Some(host) = parsed.host_str() else {
        return false;
    };
    host_matches_lists(&host.to_ascii_lowercase(), hostnames, domains)
}

fn filter_classes(tag: &str, value: &str, opts: &SanitizeOptions) -> Option<String> {
    let matcher = opts
        .allowed_classes
        .get(tag)
        .or_else(|| opts.allowed_classes.get("*"));
    let Some(matcher) = matcher else {
        return Some(value.to_string());
    };
    let kept: Vec<&str> = value
        .split_whitespace()
        .filter(|tok| matcher.matches(tok))
        .collect();
    if kept.is_empty() {
        None
    } else {
        Some(kept.join(" "))
    }
}

/// Strip CSS `/* ... */` comments (including unclosed trailing `/* ...`) before splitting
/// declarations and validating values.
fn strip_css_comments(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    while i < len {
        if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < len && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            if i + 1 < len {
                i += 2;
            } else {
                break;
            }
        } else {
            let ch = input[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn is_dangerous_css_value(val: &str) -> bool {
    let compact: String = val
        .chars()
        .filter(|c| !c.is_whitespace() && (*c as u32) > 0x20)
        .collect::<String>()
        .to_ascii_lowercase();
    compact.contains("expression(")
        || compact.contains("-moz-binding")
        || compact.contains("javascript:")
        || compact.contains("vbscript:")
        || compact.contains("behavior:")
        || compact.contains("@import")
}

fn filter_styles(tag: &str, value: &str, opts: &SanitizeOptions) -> Option<String> {
    let tag_rules = opts.allowed_styles.get(tag);
    let global_rules = opts.allowed_styles.get("*");
    let cleaned = strip_css_comments(value);

    if tag_rules.is_none() && global_rules.is_none() {
        if is_dangerous_css_value(&cleaned) {
            return None;
        }
        return Some(value.to_string());
    }
    let mut kept: Vec<String> = Vec::new();
    for decl in cleaned.split(';') {
        let decl = decl.trim();
        if decl.is_empty() {
            continue;
        }
        let Some((prop, val)) = decl.split_once(':') else {
            continue;
        };
        let prop_lower = prop.trim().to_ascii_lowercase();
        let val_trim = val.trim();
        if is_dangerous_css_value(val_trim) {
            continue;
        }
        let patterns = tag_rules
            .and_then(|m| m.get(&prop_lower))
            .or_else(|| global_rules.and_then(|m| m.get(&prop_lower)));
        if let Some(regexes) = patterns {
            if regexes.iter().any(|re| re.is_match(val_trim)) {
                kept.push(format!("{prop_lower}:{val_trim}"));
            }
        }
    }
    if kept.is_empty() {
        None
    } else {
        Some(kept.join(";"))
    }
}

fn is_meta_refresh_dangerous(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|a| {
        a.name.local.as_ref().eq_ignore_ascii_case("http-equiv")
            && a.value.trim().eq_ignore_ascii_case("refresh")
    })
}

/// Iteratively tear down `RcDom` children on the heap so dropping deeply nested DOM trees
/// never causes a recursive `Drop` stack overflow.
fn drain_dom_iteratively(root: &Handle) {
    let mut stack: Vec<Handle> = Vec::new();
    stack.extend(root.children.borrow_mut().drain(..));
    while let Some(node) = stack.pop() {
        stack.extend(node.children.borrow_mut().drain(..));
        if let NodeData::Element {
            ref template_contents,
            ..
        } = node.data
        {
            if let Some(tpl) = template_contents.borrow_mut().take() {
                stack.push(tpl);
            }
        }
    }
}

fn sanitize_with_html5ever(input: &str, opts: &SanitizeOptions) -> String {
    let mut parse_opts = ParseOpts::default();
    parse_opts.tree_builder.scripting_enabled = true;

    let context_name = QualName::new(None, ns!(html), local_name!("body"));
    let dom = parse_fragment(RcDom::default(), parse_opts, context_name, vec![])
        .from_utf8()
        .read_from(&mut input.as_bytes())
        .unwrap_or_default();

    let mut out = String::with_capacity(input.len());
    for child in dom.document.children.borrow().iter() {
        if let NodeData::Element { ref name, .. } = child.data {
            if name.local.as_ref() == "html" {
                for grand in child.children.borrow().iter() {
                    walk_node(grand, opts, 0, false, false, &mut out);
                }
                continue;
            }
        }
        walk_node(child, opts, 0, false, false, &mut out);
    }
    drain_dom_iteratively(&dom.document);
    out
}

fn walk_node(
    handle: &Handle,
    opts: &SanitizeOptions,
    depth: usize,
    escape_subtree: bool,
    in_style: bool,
    out: &mut String,
) {
    if depth >= MAX_HARD_DEPTH {
        return;
    }
    match &handle.data {
        NodeData::Document => {
            for child in handle.children.borrow().iter() {
                walk_node(child, opts, depth, escape_subtree, in_style, out);
            }
        }
        NodeData::Text { contents } => {
            if in_style {
                // Escape `<` inside `<style>` rawtext as `\3c ` to defeat `<math><mtext><style>` mXSS.
                for ch in contents.borrow().chars() {
                    if ch == '<' {
                        out.push_str("\\3c ");
                    } else {
                        out.push(ch);
                    }
                }
            } else {
                escape_text(&contents.borrow(), out);
            }
        }
        NodeData::Comment { .. }
        | NodeData::Doctype { .. }
        | NodeData::ProcessingInstruction { .. } => {}
        NodeData::Element {
            name,
            attrs,
            template_contents,
            ..
        } => {
            let orig_tag = name.local.as_ref().to_ascii_lowercase();
            let tag = opts
                .transform_tags
                .get(&orig_tag)
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_else(|| orig_tag.clone());

            let allowed = opts
                .allowed_tags
                .as_ref()
                .is_none_or(|set| set.contains(&tag));

            let over_nesting = opts.nesting_limit.is_some_and(|limit| depth >= limit);

            if tag == "meta" && is_meta_refresh_dangerous(&attrs.borrow()) {
                return;
            }

            if !allowed || escape_subtree || over_nesting {
                let is_discard_mode = matches!(
                    opts.disallowed_tags_mode,
                    DisallowedTagsMode::Discard | DisallowedTagsMode::CompletelyDiscard
                );
                if is_discard_mode && (opts.non_text_tags.contains(&orig_tag) || orig_tag == "xmp")
                {
                    return;
                }
                match opts.disallowed_tags_mode {
                    DisallowedTagsMode::CompletelyDiscard => return,
                    DisallowedTagsMode::Discard => {
                        for child in handle.children.borrow().iter() {
                            walk_node(child, opts, depth + 1, escape_subtree, in_style, out);
                        }
                    }
                    DisallowedTagsMode::Escape | DisallowedTagsMode::RecursiveEscape => {
                        let next_escape = opts.disallowed_tags_mode
                            == DisallowedTagsMode::RecursiveEscape
                            || escape_subtree;
                        write_escaped_open_tag(&orig_tag, &attrs.borrow(), out);
                        if !is_void_element(&orig_tag) {
                            for child in handle.children.borrow().iter() {
                                walk_node(child, opts, depth + 1, next_escape, false, out);
                            }
                            out.push_str("&lt;/");
                            out.push_str(&orig_tag);
                            out.push_str("&gt;");
                        }
                    }
                }
                return;
            }

            let borrowed_attrs = attrs.borrow();
            let filtered = filter_element_attrs(&tag, &borrowed_attrs, opts);

            out.push('<');
            out.push_str(&tag);
            for (k, v) in &filtered {
                out.push(' ');
                out.push_str(k);
                out.push_str("=\"");
                escape_attr_value(v, out);
                out.push('"');
            }
            if opts.self_closing.contains(&tag) || is_void_element(&tag) {
                out.push_str(" />");
                return;
            }
            out.push('>');

            // Never emit raw inline `<script>` or `<noscript>` children when in `non_text_tags`
            // (matches upstream sanitize-html & defeats inline script / noscript mXSS).
            let strip_allowed_children = (tag == "script"
                && (opts.non_text_tags.contains("script")
                    || opts.allowed_script_hostnames.is_some()
                    || opts.allowed_script_domains.is_some()))
                || (tag == "noscript" && opts.non_text_tags.contains("noscript"));

            if !strip_allowed_children {
                let child_in_style = tag == "style";
                for child in handle.children.borrow().iter() {
                    walk_node(child, opts, depth + 1, false, child_in_style, out);
                }
                if let Some(ref tpl_doc) = *template_contents.borrow() {
                    for child in tpl_doc.children.borrow().iter() {
                        walk_node(child, opts, depth + 1, false, false, out);
                    }
                }
            }

            out.push_str("</");
            out.push_str(&tag);
            out.push('>');
        }
    }
}

fn filter_element_attrs(
    tag: &str,
    attrs: &[Attribute],
    opts: &SanitizeOptions,
) -> Vec<(String, String)> {
    let mut result = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    for attr in attrs {
        let local = attr.name.local.as_ref().to_ascii_lowercase();
        let attr_name = if attr.name.ns == ns!(xlink) {
            format!("xlink:{local}")
        } else {
            local
        };
        if !seen.insert(attr_name.clone()) {
            continue;
        }

        let mut value = attr.value.to_string();

        if let Some(ref allowed_map) = opts.allowed_attributes {
            let tag_rule = allowed_map
                .get(tag)
                .and_then(|rules| rules.iter().find(|r| r.matches_name(&attr_name)));
            let global_rule = allowed_map
                .get("*")
                .and_then(|rules| rules.iter().find(|r| r.matches_name(&attr_name)));
            let matched = tag_rule.or(global_rule);

            let class_implicitly_allowed = attr_name == "class"
                && (opts.allowed_classes.contains_key(tag)
                    || opts.allowed_classes.contains_key("*"));

            if let Some(rule) = matched {
                if !rule.allows_value(&value) {
                    continue;
                }
            } else if !class_implicitly_allowed {
                continue;
            }
        }

        if attr_name == "srcset" {
            match filter_srcset(tag, &value, opts) {
                Some(filtered_srcset) => value = filtered_srcset,
                None => continue,
            }
        } else {
            let is_url_attr = opts
                .allowed_schemes_applied_to_attributes
                .contains(&attr_name)
                || (matches!(
                    tag,
                    "animate" | "set" | "animatemotion" | "animatetransform"
                ) && matches!(
                    attr_name.as_str(),
                    "from" | "to" | "values" | "href" | "xlink:href"
                ));

            if is_url_attr && !is_url_allowed(tag, &attr_name, &value, opts) {
                continue;
            }
        }

        if attr_name == "class" {
            match filter_classes(tag, &value, opts) {
                Some(filtered_cls) => value = filtered_cls,
                None => continue,
            }
        }

        if attr_name == "style" {
            match filter_styles(tag, &value, opts) {
                Some(filtered_style) => value = filtered_style,
                None => continue,
            }
        }

        result.push((attr_name, value));
    }

    result
}

fn is_void_element(tag: &str) -> bool {
    matches!(
        tag,
        "area"
            | "base"
            | "br"
            | "col"
            | "embed"
            | "hr"
            | "img"
            | "input"
            | "link"
            | "meta"
            | "param"
            | "source"
            | "track"
            | "wbr"
    )
}

fn escape_text(text: &str, out: &mut String) {
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(ch),
        }
    }
}

fn escape_attr_value(val: &str, out: &mut String) {
    for ch in val.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '"' => out.push_str("&quot;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(ch),
        }
    }
}

fn write_escaped_open_tag(tag: &str, attrs: &[Attribute], out: &mut String) {
    out.push_str("&lt;");
    out.push_str(tag);
    for attr in attrs {
        out.push(' ');
        out.push_str(attr.name.local.as_ref());
        out.push_str("=&quot;");
        escape_attr_value(&attr.value, out);
        out.push_str("&quot;");
    }
    out.push_str("&gt;");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_strips_script_and_preserves_safe_html() {
        let s = Sanitizer::new(SanitizeOptions::default());
        let out = s.sanitize("<p>Hello <b>world</b><script>alert(1)</script></p>");
        assert_eq!(out, "<p>Hello <b>world</b></p>");
    }

    #[test]
    fn p0_1_allowed_classes_with_class_attr_does_not_abort() {
        let mut opts = SanitizeOptions::default();
        opts.allowed_attributes
            .as_mut()
            .unwrap()
            .insert("p".into(), vec![AllowedAttrRule::Any("class".into())]);
        opts.allowed_classes.insert(
            "p".into(),
            ClassMatcher::Patterns {
                exact: ["foo".into()].into_iter().collect(),
                regexes: vec![],
            },
        );
        let s = Sanitizer::new(opts);
        assert_eq!(
            s.sanitize("<p class=\"foo bar\">hi</p>"),
            "<p class=\"foo\">hi</p>"
        );
    }

    #[test]
    fn p0_2_script_inline_body_stripped_when_script_allowed() {
        let mut opts = SanitizeOptions::default();
        opts.allowed_tags.as_mut().unwrap().insert("script".into());
        opts.allowed_attributes
            .as_mut()
            .unwrap()
            .insert("script".into(), vec![AllowedAttrRule::Any("src".into())]);
        opts.allowed_script_hostnames = Some(["cdn.example.com".into()].into_iter().collect());
        let s = Sanitizer::new(opts);
        assert_eq!(
            s.sanitize("<script src=\"https://evil.com/x.js\">alert(1)</script>"),
            "<script></script>"
        );
    }

    #[test]
    fn p0_3_noscript_xmp_math_style_mxss_blocked() {
        let opts = SanitizeOptions {
            allowed_tags: Some(
                ["noscript", "xmp", "math", "mtext", "style", "img"]
                    .into_iter()
                    .map(String::from)
                    .collect(),
            ),
            ..SanitizeOptions::default()
        };
        let s = Sanitizer::new(opts);
        assert_eq!(
            s.sanitize("<noscript><img src=x onerror=alert(1)></noscript>"),
            "<noscript></noscript>"
        );
        assert_eq!(
            s.sanitize("<xmp><img src=x onerror=alert(1)></xmp>"),
            "<xmp>&lt;img src=x onerror=alert(1)&gt;</xmp>"
        );
        let math_out =
            s.sanitize("<math><mtext><style><img src=x onerror=alert(1)></style></mtext></math>");
        assert!(!math_out.contains("<img"), "got: {math_out}");
    }

    #[test]
    fn cve_2026_44990_xmp_rawtext_neutralized() {
        let s = Sanitizer::new(SanitizeOptions::default());
        let out = s.sanitize("<xmp><img src=x onerror=alert(1)></xmp>");
        assert!(!out.contains("<img"), "got: {out}");
        assert!(!out.contains("onerror="), "got: {out}");
    }

    #[test]
    fn cve_2026_63670_textarea_closing_slash_neutralized() {
        let s = Sanitizer::new(SanitizeOptions::default());
        let out = s.sanitize("<textarea></textarea/><script>alert(1)</script>");
        assert!(!out.contains("<script"), "got: {out}");
    }

    #[test]
    fn cve_2026_113654_noscript_content_stripped() {
        let s = Sanitizer::new(SanitizeOptions::default());
        let out = s.sanitize("<noscript><img src=x onerror=alert(1)></noscript>");
        assert!(!out.contains("<img"), "got: {out}");
    }

    #[test]
    fn cve_2026_113661_meta_refresh_blocked_even_when_meta_allowed() {
        let mut opts = SanitizeOptions::default();
        opts.allowed_tags.as_mut().unwrap().insert("meta".into());
        let s = Sanitizer::new(opts);
        let out = s.sanitize("<meta http-equiv=\"refresh\" content=\"0;url=javascript:alert(1)\">");
        assert!(!out.contains("javascript:"), "got: {out}");
        assert!(!out.contains("<meta"), "got: {out}");
    }

    #[test]
    fn cve_2026_113657_smil_javascript_blocked() {
        let mut opts = SanitizeOptions::default();
        let tags = opts.allowed_tags.as_mut().unwrap();
        tags.insert("svg".into());
        tags.insert("animate".into());
        tags.insert("animatetransform".into());
        opts.allowed_attributes.as_mut().unwrap().insert(
            "animate".into(),
            ["attributename", "values", "from", "to"]
                .into_iter()
                .map(|x| AllowedAttrRule::Any(x.into()))
                .collect(),
        );
        opts.allowed_attributes.as_mut().unwrap().insert(
            "animatetransform".into(),
            vec![AllowedAttrRule::Any("from".into())],
        );
        let s = Sanitizer::new(opts);
        let out = s.sanitize(
            "<svg><animate attributeName=\"href\" values=\"https://ok.com;javascript:alert(1)\" /><animatetransform from=\"javascript:alert(2)\"></animatetransform></svg>",
        );
        assert!(!out.contains("javascript:"), "got: {out}");
    }

    #[test]
    fn cve_2026_113650_nesting_limit_caps_depth() {
        let opts = SanitizeOptions {
            nesting_limit: Some(3),
            ..SanitizeOptions::default()
        };
        let s = Sanitizer::new(opts);
        let dirty = "<div><div><div><div><div>deep</div></div></div></div></div>";
        let out = s.sanitize(dirty);
        assert!(out.contains("deep"));
        assert_eq!(out.matches("<div>").count(), 3);
    }

    #[test]
    fn iframe_hostname_domain_empty_src_and_userinfo_spoof_blocked() {
        let mut opts = SanitizeOptions::default();
        opts.allowed_tags.as_mut().unwrap().insert("iframe".into());
        opts.allowed_attributes
            .as_mut()
            .unwrap()
            .insert("iframe".into(), vec![AllowedAttrRule::Any("src".into())]);
        opts.allowed_iframe_domains = Some(["youtube.com".into()].into_iter().collect());
        let s = Sanitizer::new(opts);

        let ok = s.sanitize("<iframe src=\"https://www.youtube.com/embed/123\"></iframe>");
        assert!(
            ok.contains("https://www.youtube.com/embed/123"),
            "got: {ok}"
        );

        let evil = s.sanitize("<iframe src=\"https://evil.com/x\"></iframe>");
        assert!(!evil.contains("evil.com"), "got: {evil}");

        let empty = s.sanitize("<iframe src=\"\"></iframe>");
        assert_eq!(empty, "<iframe></iframe>");
    }

    #[test]
    fn control_char_javascript_scheme_blocked() {
        let s = Sanitizer::new(SanitizeOptions::default());
        let out = s.sanitize("<a href=\"j\ta\nv\ra\x00script:alert(1)\">click</a>");
        assert!(!out.contains("href="), "got: {out}");
    }
}
