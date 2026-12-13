use std::collections::{HashMap, HashSet};

use napi::bindgen_prelude::*;
use napi_derive::napi;
use regex::Regex;

use crate::core::{AllowedAttrRule, ClassMatcher, DisallowedTagsMode, SanitizeOptions, Sanitizer};

#[napi(object)]
pub struct JsAttrRule {
    pub name: String,
    pub multiple: Option<bool>,
    pub values: Option<Vec<String>>,
}

#[napi(object)]
pub struct JsAttrEntry {
    pub tag: String,
    pub rules: Vec<JsAttrRule>,
}

#[napi(object)]
pub struct JsStringListEntry {
    pub key: String,
    pub values: Vec<String>,
}

#[napi(object)]
pub struct JsClassEntry {
    pub tag: String,
    pub allow_all: bool,
    pub exact: Vec<String>,
    pub regexes: Vec<String>,
}

#[napi(object)]
pub struct JsStylePropEntry {
    pub prop: String,
    pub regexes: Vec<String>,
}

#[napi(object)]
pub struct JsStyleTagEntry {
    pub tag: String,
    pub props: Vec<JsStylePropEntry>,
}

#[napi(object)]
pub struct JsTransformEntry {
    pub from: String,
    pub to: String,
}

#[napi(object)]
pub struct JsSanitizeOptions {
    pub allow_all_tags: Option<bool>,
    pub allowed_tags: Option<Vec<String>>,
    pub disallowed_tags_mode: Option<String>,
    pub allow_all_attributes: Option<bool>,
    pub allowed_attributes: Option<Vec<JsAttrEntry>>,
    pub self_closing: Option<Vec<String>>,
    pub allowed_schemes: Option<Vec<String>>,
    pub allowed_schemes_by_tag: Option<Vec<JsStringListEntry>>,
    pub allowed_schemes_applied_to_attributes: Option<Vec<String>>,
    pub allow_protocol_relative: Option<bool>,
    pub allowed_classes: Option<Vec<JsClassEntry>>,
    pub allowed_styles: Option<Vec<JsStyleTagEntry>>,
    pub non_text_tags: Option<Vec<String>>,
    pub enforce_html_boundary: Option<bool>,
    pub nesting_limit: Option<u32>,
    pub allowed_iframe_hostnames: Option<Vec<String>>,
    pub allowed_iframe_domains: Option<Vec<String>>,
    pub allowed_iframe_relative_urls: Option<bool>,
    pub allowed_script_hostnames: Option<Vec<String>>,
    pub allowed_script_domains: Option<Vec<String>>,
    pub transform_tags: Option<Vec<JsTransformEntry>>,
}

fn compile_regex(pattern: &str) -> Result<Regex> {
    Regex::new(pattern).map_err(|e| Error::from_reason(format!("Invalid regex `{pattern}`: {e}")))
}

fn build_options(js: Option<JsSanitizeOptions>) -> Result<SanitizeOptions> {
    let mut opts = SanitizeOptions::default();
    let Some(js) = js else {
        return Ok(opts);
    };

    if js.allow_all_tags.unwrap_or(false) {
        opts.allowed_tags = None;
    } else if let Some(tags) = js.allowed_tags {
        opts.allowed_tags = Some(
            tags.into_iter()
                .map(|t| t.to_ascii_lowercase())
                .collect::<HashSet<_>>(),
        );
    }

    if let Some(mode) = js.disallowed_tags_mode {
        opts.disallowed_tags_mode = match mode.as_str() {
            "discard" => DisallowedTagsMode::Discard,
            "completelyDiscard" => DisallowedTagsMode::CompletelyDiscard,
            "escape" => DisallowedTagsMode::Escape,
            "recursiveEscape" => DisallowedTagsMode::RecursiveEscape,
            other => {
                return Err(Error::from_reason(format!(
                    "Invalid disallowedTagsMode: {other}"
                )))
            }
        };
    }

    if js.allow_all_attributes.unwrap_or(false) {
        opts.allowed_attributes = None;
    } else if let Some(entries) = js.allowed_attributes {
        let mut map: HashMap<String, Vec<AllowedAttrRule>> = HashMap::new();
        for entry in entries {
            let tag = entry.tag.to_ascii_lowercase();
            let mut rules = Vec::with_capacity(entry.rules.len());
            for r in entry.rules {
                let name = r.name.to_ascii_lowercase();
                if let Some(vals) = r.values {
                    rules.push(AllowedAttrRule::Constrained {
                        name,
                        multiple: r.multiple.unwrap_or(false),
                        values: vals.into_iter().collect(),
                    });
                } else {
                    rules.push(AllowedAttrRule::from_name(name));
                }
            }
            map.insert(tag, rules);
        }
        opts.allowed_attributes = Some(map);
    }

    if let Some(sc) = js.self_closing {
        opts.self_closing = sc.into_iter().map(|s| s.to_ascii_lowercase()).collect();
    }

    if let Some(schemes) = js.allowed_schemes {
        opts.allowed_schemes = schemes
            .into_iter()
            .map(|s| s.to_ascii_lowercase())
            .collect();
    }

    if let Some(by_tag) = js.allowed_schemes_by_tag {
        let mut map = HashMap::new();
        for entry in by_tag {
            map.insert(
                entry.key.to_ascii_lowercase(),
                entry
                    .values
                    .into_iter()
                    .map(|s| s.to_ascii_lowercase())
                    .collect(),
            );
        }
        opts.allowed_schemes_by_tag = map;
    }

    if let Some(applied) = js.allowed_schemes_applied_to_attributes {
        opts.allowed_schemes_applied_to_attributes = applied
            .into_iter()
            .map(|s| s.to_ascii_lowercase())
            .collect();
    }

    if let Some(pr) = js.allow_protocol_relative {
        opts.allow_protocol_relative = pr;
    }

    if let Some(classes) = js.allowed_classes {
        let mut map = HashMap::new();
        for entry in classes {
            let tag = entry.tag.to_ascii_lowercase();
            let matcher = if entry.allow_all {
                ClassMatcher::AllowAll
            } else {
                let mut regexes = Vec::with_capacity(entry.regexes.len());
                for pat in entry.regexes {
                    regexes.push(compile_regex(&pat)?);
                }
                ClassMatcher::Patterns {
                    exact: entry.exact.into_iter().collect(),
                    regexes,
                }
            };
            map.insert(tag, matcher);
        }
        opts.allowed_classes = map;
    }

    if let Some(styles) = js.allowed_styles {
        let mut map: HashMap<String, HashMap<String, Vec<Regex>>> = HashMap::new();
        for tag_entry in styles {
            let mut prop_map = HashMap::new();
            for prop_entry in tag_entry.props {
                let mut regexes = Vec::with_capacity(prop_entry.regexes.len());
                for pat in prop_entry.regexes {
                    regexes.push(compile_regex(&pat)?);
                }
                prop_map.insert(prop_entry.prop.to_ascii_lowercase(), regexes);
            }
            map.insert(tag_entry.tag.to_ascii_lowercase(), prop_map);
        }
        opts.allowed_styles = map;
    }

    if let Some(nt) = js.non_text_tags {
        opts.non_text_tags = nt.into_iter().map(|s| s.to_ascii_lowercase()).collect();
    }

    if let Some(ehb) = js.enforce_html_boundary {
        opts.enforce_html_boundary = ehb;
    }

    if let Some(nl) = js.nesting_limit {
        opts.nesting_limit = Some(nl as usize);
    }

    if let Some(hosts) = js.allowed_iframe_hostnames {
        opts.allowed_iframe_hostnames =
            Some(hosts.into_iter().map(|h| h.to_ascii_lowercase()).collect());
    }

    if let Some(domains) = js.allowed_iframe_domains {
        opts.allowed_iframe_domains = Some(
            domains
                .into_iter()
                .map(|d| d.to_ascii_lowercase())
                .collect(),
        );
    }

    if let Some(rel) = js.allowed_iframe_relative_urls {
        opts.allowed_iframe_relative_urls = rel;
    }

    if let Some(hosts) = js.allowed_script_hostnames {
        opts.allowed_script_hostnames =
            Some(hosts.into_iter().map(|h| h.to_ascii_lowercase()).collect());
    }

    if let Some(domains) = js.allowed_script_domains {
        opts.allowed_script_domains = Some(
            domains
                .into_iter()
                .map(|d| d.to_ascii_lowercase())
                .collect(),
        );
    }

    if let Some(transforms) = js.transform_tags {
        let mut map = HashMap::new();
        for entry in transforms {
            map.insert(
                entry.from.to_ascii_lowercase(),
                entry.to.to_ascii_lowercase(),
            );
        }
        opts.transform_tags = map;
    }

    Ok(opts)
}

#[napi]
pub struct NativeSanitizer {
    inner: Sanitizer,
}

#[napi]
impl NativeSanitizer {
    #[napi(constructor)]
    pub fn new(options: Option<JsSanitizeOptions>) -> Result<Self> {
        let opts = build_options(options)?;
        Ok(Self {
            inner: Sanitizer::new(opts),
        })
    }

    #[napi]
    pub fn sanitize(&self, dirty: String) -> String {
        self.inner.sanitize(&dirty)
    }
}

#[napi]
pub fn sanitize_native(dirty: String, options: Option<JsSanitizeOptions>) -> Result<String> {
    let opts = build_options(options)?;
    let sanitizer = Sanitizer::new(opts);
    Ok(sanitizer.sanitize(&dirty))
}
