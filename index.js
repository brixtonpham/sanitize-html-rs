'use strict';

const { NativeSanitizer, sanitizeNative } = require('./native.js');

const DEFAULTS = Object.freeze({
  allowedTags: [
    'address', 'article', 'aside', 'footer', 'header', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6',
    'hgroup', 'main', 'nav', 'section', 'blockquote', 'dd', 'div', 'dl', 'dt', 'figcaption',
    'figure', 'hr', 'li', 'menu', 'ol', 'p', 'pre', 'ul', 'a', 'abbr', 'b', 'bdi', 'bdo', 'br',
    'cite', 'code', 'data', 'dfn', 'em', 'i', 'kbd', 'mark', 'q', 'rb', 'rp', 'rt', 'rtc',
    'ruby', 's', 'samp', 'small', 'span', 'strong', 'sub', 'sup', 'time', 'u', 'var', 'wbr',
    'caption', 'col', 'colgroup', 'table', 'tbody', 'td', 'tfoot', 'th', 'thead', 'tr',
  ],
  disallowedTagsMode: 'discard',
  allowedAttributes: {
    a: ['href', 'name', 'target'],
    img: ['src', 'srcset', 'alt', 'title', 'width', 'height', 'loading'],
  },
  selfClosing: ['img', 'br', 'hr', 'area', 'base', 'basefont', 'input', 'link', 'meta', 'col'],
  allowedSchemes: ['http', 'https', 'ftp', 'mailto', 'tel'],
  allowedSchemesByTag: {},
  allowedSchemesAppliedToAttributes: [
    'href', 'src', 'cite', 'action', 'formaction', 'data', 'xlink:href', 'poster', 'background',
    'ping', 'longdesc', 'usemap', 'codebase', 'classid', 'archive', 'profile', 'manifest',
    'itemid', 'dynsrc', 'lowsrc',
  ],
  allowProtocolRelative: true,
  nonTextTags: ['style', 'script', 'textarea', 'option', 'noscript'],
  enforceHtmlBoundary: false,
  allowedIframeRelativeUrls: false,
});

const VOID_TAGS = new Set([
  'area', 'base', 'basefont', 'br', 'col', 'embed', 'hr', 'img', 'input', 'link', 'meta',
  'param', 'source', 'track', 'wbr',
]);

const MEDIA_TAGS = new Set(['img', 'audio', 'video', 'picture', 'svg', 'iframe']);

function regexToRustPattern(re) {
  if (typeof re === 'string') return re;
  if (re instanceof RegExp) {
    let flags = '';
    if (re.ignoreCase) flags += 'i';
    if (re.multiline) flags += 'm';
    if (re.dotAll) flags += 's';
    return flags ? `(?${flags})${re.source}` : re.source;
  }
  throw new TypeError(`Expected RegExp or string pattern, got ${typeof re}`);
}

function splitOptions(options) {
  if (!options) {
    return { nativeOpts: undefined, fnTransforms: null, exclusiveFilter: null, textFilter: null };
  }

  const nativeOpts = {};
  let fnTransforms = null;

  if (options.allowedTags === false) {
    nativeOpts.allowAllTags = true;
  } else if (Array.isArray(options.allowedTags)) {
    nativeOpts.allowedTags = options.allowedTags.map(String);
  }

  if (options.disallowedTagsMode !== undefined) {
    nativeOpts.disallowedTagsMode = String(options.disallowedTagsMode);
  }

  if (options.allowedAttributes === false) {
    nativeOpts.allowAllAttributes = true;
  } else if (options.allowedAttributes && typeof options.allowedAttributes === 'object') {
    const entries = [];
    for (const [tag, list] of Object.entries(options.allowedAttributes)) {
      if (!Array.isArray(list)) continue;
      const rules = [];
      for (const item of list) {
        if (typeof item === 'string') {
          rules.push({ name: item });
        } else if (item && typeof item === 'object' && typeof item.name === 'string') {
          rules.push({
            name: item.name,
            multiple: Boolean(item.multiple),
            values: Array.isArray(item.values) ? item.values.map(String) : undefined,
          });
        }
      }
      entries.push({ tag, rules });
    }
    nativeOpts.allowedAttributes = entries;
  }

  if (Array.isArray(options.selfClosing)) {
    nativeOpts.selfClosing = options.selfClosing.map(String);
  }

  if (Array.isArray(options.allowedSchemes)) {
    nativeOpts.allowedSchemes = options.allowedSchemes.map(String);
  }

  if (options.allowedSchemesByTag && typeof options.allowedSchemesByTag === 'object') {
    nativeOpts.allowedSchemesByTag = Object.entries(options.allowedSchemesByTag)
      .filter(([, v]) => Array.isArray(v))
      .map(([key, values]) => ({ key, values: values.map(String) }));
  }

  if (Array.isArray(options.allowedSchemesAppliedToAttributes)) {
    nativeOpts.allowedSchemesAppliedToAttributes =
      options.allowedSchemesAppliedToAttributes.map(String);
  }

  if (typeof options.allowProtocolRelative === 'boolean') {
    nativeOpts.allowProtocolRelative = options.allowProtocolRelative;
  }

  if (options.allowedClasses && typeof options.allowedClasses === 'object') {
    const entries = [];
    for (const [tag, spec] of Object.entries(options.allowedClasses)) {
      if (spec === true) {
        entries.push({ tag, allowAll: true, exact: [], regexes: [] });
      } else if (Array.isArray(spec)) {
        const exact = [];
        const regexes = [];
        for (const item of spec) {
          if (item instanceof RegExp) {
            regexes.push(regexToRustPattern(item));
          } else if (typeof item === 'string') {
            if (item.includes('*')) {
              const escaped = item.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*');
              regexes.push(`^${escaped}$`);
            } else {
              exact.push(item);
            }
          }
        }
        entries.push({ tag, allowAll: false, exact, regexes });
      }
    }
    nativeOpts.allowedClasses = entries;
  }

  if (options.allowedStyles && typeof options.allowedStyles === 'object') {
    const entries = [];
    for (const [tag, propMap] of Object.entries(options.allowedStyles)) {
      if (!propMap || typeof propMap !== 'object') continue;
      const props = [];
      for (const [prop, pats] of Object.entries(propMap)) {
        if (!Array.isArray(pats)) continue;
        props.push({ prop, regexes: pats.map(regexToRustPattern) });
      }
      entries.push({ tag, props });
    }
    nativeOpts.allowedStyles = entries;
  }

  if (Array.isArray(options.nonTextTags)) {
    nativeOpts.nonTextTags = options.nonTextTags.map(String);
  }

  if (typeof options.enforceHtmlBoundary === 'boolean') {
    nativeOpts.enforceHtmlBoundary = options.enforceHtmlBoundary;
  }

  if (
    typeof options.nestingLimit === 'number' &&
    Number.isFinite(options.nestingLimit) &&
    options.nestingLimit >= 0
  ) {
    nativeOpts.nestingLimit = Math.floor(options.nestingLimit);
  }

  if (Array.isArray(options.allowedIframeHostnames)) {
    nativeOpts.allowedIframeHostnames = options.allowedIframeHostnames.map(String);
  }

  if (Array.isArray(options.allowedIframeDomains)) {
    nativeOpts.allowedIframeDomains = options.allowedIframeDomains.map(String);
  }

  if (typeof options.allowedIframeRelativeUrls === 'boolean') {
    nativeOpts.allowedIframeRelativeUrls = options.allowedIframeRelativeUrls;
  }

  if (Array.isArray(options.allowedScriptHostnames)) {
    nativeOpts.allowedScriptHostnames = options.allowedScriptHostnames.map(String);
  }

  if (Array.isArray(options.allowedScriptDomains)) {
    nativeOpts.allowedScriptDomains = options.allowedScriptDomains.map(String);
  }

  if (options.transformTags && typeof options.transformTags === 'object') {
    const strTransforms = [];
    for (const [from, target] of Object.entries(options.transformTags)) {
      if (typeof target === 'string') {
        strTransforms.push({ from, to: target });
      } else if (typeof target === 'function') {
        if (!fnTransforms) fnTransforms = Object.create(null);
        fnTransforms[from.toLowerCase()] = target;
      }
    }
    if (strTransforms.length > 0) {
      nativeOpts.transformTags = strTransforms;
    }
  }

  const exclusiveFilter =
    typeof options.exclusiveFilter === 'function' ? options.exclusiveFilter : null;
  const textFilter = typeof options.textFilter === 'function' ? options.textFilter : null;

  return { nativeOpts, fnTransforms, exclusiveFilter, textFilter };
}

function decodeEntities(str) {
  return str
    .replace(/&quot;/gi, '"')
    .replace(/&#39;|&apos;/gi, "'")
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&amp;/gi, '&');
}

function escapeAttr(val) {
  return String(val)
    .replace(/&/g, '&amp;')
    .replace(/"/g, '&quot;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

function parseAttrsLinear(raw) {
  const attribs = Object.create(null);
  let i = 0;
  const len = raw.length;
  while (i < len) {
    while (i < len && /\s/.test(raw[i])) i++;
    if (i >= len || raw[i] === '/') break;
    const nameStart = i;
    while (i < len && !/[\s=/>]/.test(raw[i])) i++;
    const name = raw.slice(nameStart, i).toLowerCase();
    while (i < len && /\s/.test(raw[i])) i++;
    let value = '';
    if (i < len && raw[i] === '=') {
      i++;
      while (i < len && /\s/.test(raw[i])) i++;
      if (i < len && (raw[i] === '"' || raw[i] === "'")) {
        const q = raw[i++];
        const valStart = i;
        while (i < len && raw[i] !== q) i++;
        value = decodeEntities(raw.slice(valStart, i));
        if (i < len) i++;
      } else {
        const valStart = i;
        while (i < len && !/[\s>]/.test(raw[i])) i++;
        value = decodeEntities(raw.slice(valStart, i));
      }
    }
    if (name) attribs[name] = value;
  }
  return attribs;
}

/**
 * Linear-time O(N) HTML tokenizer + stack tree builder used ONLY when optional JS callbacks
 * (`transformTags` functions, `exclusiveFilter`, `textFilter`) are provided.
 * Zero backtracking regexes (immune to O(N^2) ReDoS on void tags).
 */
function parseSimpleTree(html) {
  const root = { type: 'root', tag: '', attribs: Object.create(null), children: [] };
  const stack = [root];
  const len = html.length;
  let i = 0;

  while (i < len) {
    const lt = html.indexOf('<', i);
    if (lt === -1) {
      stack[stack.length - 1].children.push({ type: 'text', text: html.slice(i) });
      break;
    }
    if (lt > i) {
      stack[stack.length - 1].children.push({ type: 'text', text: html.slice(i, lt) });
    }
    // Find matching `>` respecting quotes.
    let j = lt + 1;
    let quote = '';
    while (j < len) {
      const ch = html[j];
      if (quote) {
        if (ch === quote) quote = '';
      } else if (ch === '"' || ch === "'") {
        quote = ch;
      } else if (ch === '>') {
        break;
      }
      j++;
    }
    if (j >= len) {
      stack[stack.length - 1].children.push({ type: 'text', text: html.slice(lt) });
      break;
    }
    const inner = html.slice(lt + 1, j);
    i = j + 1;

    if (inner.startsWith('!') || inner.startsWith('?')) {
      continue;
    }
    if (inner.startsWith('/')) {
      const closeTag = inner.slice(1).trim().toLowerCase();
      for (let s = stack.length - 1; s >= 1; s--) {
        if (stack[s].tag === closeTag) {
          stack.length = s;
          break;
        }
      }
      continue;
    }
    const selfClose = inner.endsWith('/');
    const body = selfClose ? inner.slice(0, -1) : inner;
    let nameEnd = 0;
    while (nameEnd < body.length && !/\s/.test(body[nameEnd])) nameEnd++;
    const tag = body.slice(0, nameEnd).toLowerCase();
    if (!tag || !/^[a-z][a-z0-9-]*$/i.test(tag)) {
      stack[stack.length - 1].children.push({ type: 'text', text: html.slice(lt, i) });
      continue;
    }
    const attribs = parseAttrsLinear(body.slice(nameEnd));
    const node = { type: 'elem', tag, attribs, children: [], void: selfClose || VOID_TAGS.has(tag) };
    stack[stack.length - 1].children.push(node);
    if (!node.void) {
      stack.push(node);
    }
  }
  return root;
}

function collectText(node) {
  if (node.type === 'text') return node.text;
  let acc = '';
  for (const ch of node.children) acc += collectText(ch);
  return acc;
}

function collectMediaChildren(node) {
  const media = [];
  for (const ch of node.children) {
    if (ch.type === 'elem' && MEDIA_TAGS.has(ch.tag)) {
      media.push({ tag: ch.tag, attribs: { ...ch.attribs }, text: collectText(ch), mediaChildren: [] });
    }
  }
  return media;
}

function renderWithCallbacks(node, fnTransforms, exclusiveFilter, textFilter, parentTag) {
  if (node.type === 'text') {
    return textFilter ? String(textFilter(node.text, parentTag)) : node.text;
  }
  if (node.type === 'root') {
    let out = '';
    for (const ch of node.children) {
      out += renderWithCallbacks(ch, fnTransforms, exclusiveFilter, textFilter, '');
    }
    return out;
  }

  let tag = node.tag;
  let attribs = { ...node.attribs };
  let overrideText;

  if (fnTransforms) {
    const fn = fnTransforms[tag] || fnTransforms['*'];
    if (fn) {
      const res = fn(tag, attribs);
      if (res && res.tagName) {
        tag = String(res.tagName).toLowerCase();
        attribs = res.attribs ? { ...res.attribs } : {};
        if (res.text !== undefined) overrideText = String(res.text);
      }
    }
  }

  if (exclusiveFilter) {
    const frame = {
      tag,
      attribs,
      text: overrideText !== undefined ? overrideText : collectText(node),
      mediaChildren: collectMediaChildren(node),
    };
    if (exclusiveFilter(frame)) return '';
  }

  const attrStr = Object.entries(attribs)
    .map(([k, v]) => ` ${k}="${escapeAttr(v)}"`)
    .join('');

  if (node.void || VOID_TAGS.has(tag)) {
    return `<${tag}${attrStr} />`;
  }

  let inner;
  if (overrideText !== undefined) {
    inner = overrideText;
  } else {
    inner = '';
    for (const ch of node.children) {
      inner += renderWithCallbacks(ch, fnTransforms, exclusiveFilter, textFilter, tag);
    }
  }
  return `<${tag}${attrStr}>${inner}</${tag}>`;
}

const DEFAULT_SANITIZER = new NativeSanitizer(undefined);

function createSanitizer(options) {
  const { nativeOpts, fnTransforms, exclusiveFilter, textFilter } = splitOptions(options);
  const native = new NativeSanitizer(nativeOpts);
  const hasPreTransform = Boolean(fnTransforms);
  const hasPostCallbacks = Boolean(exclusiveFilter || textFilter);

  const sanitize = (dirty) => {
    if (dirty === null || dirty === undefined) return '';
    const input = String(dirty);
    if (!input) return '';
    if (!hasPreTransform && !hasPostCallbacks) {
      return native.sanitize(input);
    }
    let working = input;
    if (hasPreTransform) {
      working = renderWithCallbacks(parseSimpleTree(working), fnTransforms, null, null, '');
    }
    let result = native.sanitize(working);
    if (hasPostCallbacks) {
      result = renderWithCallbacks(parseSimpleTree(result), null, exclusiveFilter, textFilter, '');
      // Defense-in-depth: re-sanitize callback output through Rust so JS hooks cannot inject XSS.
      result = native.sanitize(result);
    }
    return result;
  };
  sanitize.sanitize = sanitize;
  return sanitize;
}

function sanitizeHtml(dirty, options) {
  if (dirty === null || dirty === undefined) return '';
  const input = String(dirty);
  if (!input) return '';
  if (!options) {
    return DEFAULT_SANITIZER.sanitize(input);
  }
  const { nativeOpts, fnTransforms, exclusiveFilter, textFilter } = splitOptions(options);
  if (!fnTransforms && !exclusiveFilter && !textFilter) {
    return sanitizeNative(input, nativeOpts);
  }
  return createSanitizer(options)(input);
}

function simpleTransform(newTagName, attribs, merge = true) {
  return (tagName, origAttribs) => {
    const merged = merge ? { ...origAttribs, ...(attribs || {}) } : { ...(attribs || {}) };
    return { tagName: newTagName || tagName, attribs: merged };
  };
}

sanitizeHtml.defaults = DEFAULTS;
sanitizeHtml.simpleTransform = simpleTransform;
sanitizeHtml.createSanitizer = createSanitizer;
sanitizeHtml.sanitizeHtml = sanitizeHtml;
sanitizeHtml.default = sanitizeHtml;

module.exports = sanitizeHtml;
