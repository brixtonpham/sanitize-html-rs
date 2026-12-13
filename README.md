# sanitize-html-rs

Fast, HTML5-spec-compliant Rust drop-in replacement for Node.js [`sanitize-html`](https://github.com/apostrophecms/sanitize-html), backed by [`ammonia`](https://docs.rs/ammonia), [`html5ever`](https://docs.rs/html5ever), and [NAPI-RS](https://napi.rs).

## Benchmarks

Measured on Apple Silicon (`darwin arm64`, Node `v26.13.1`, `sanitize-html-rs 0.1.0` vs `sanitize-html 2.18.2` vs `DOMPurify 3.5.1 + jsdom`, warmed up, median latency via [`demos/bench_sanitize.mjs`](demos/bench_sanitize.mjs)):

| Workload | Size | `sanitize-html` | `DOMPurify+jsdom` | `sanitize-html-rs` | vs `sanitize-html` | vs `DOMPurify` |
|---|---:|---:|---:|---:|---:|---:|
| Blog / CMS HTML | 13.0 KB | 0.801 ms | 7.133 ms | 0.352 ms | **2.3x** | **20.2x** |
| LLM Markdown HTML | 40.1 KB | 1.810 ms | 16.459 ms | 0.976 ms | **1.9x** | **16.9x** |
| Adversarial XSS payload | 36.4 KB | 1.077 ms | 16.900 ms | 0.868 ms | **1.2x** | **19.5x** |

## Features

- **Drop-in `sanitize-html` API**: `sanitizeHtml(dirty, options)`, `sanitizeHtml.defaults`, `sanitizeHtml.simpleTransform`, and `sanitizeHtml.createSanitizer(options)` for zero-overhead reuse.
- **WHATWG HTML5 spec-compliant parsing**: backed by `html5ever` + `ammonia` — immune to parser-differential XSS (`<xmp>`, `</textarea/>`, `<noscript>`, `<math><mtext><style>`, `<meta http-equiv="refresh">`, SVG SMIL `javascript:`, control-char/backslash/userinfo URL smuggling).
- **Zero runtime npm dependencies**: declarative options cross FFI once (`string -> string`); optional JS hooks (`transformTags` functions, `exclusiveFilter`, `textFilter`) use a linear-time O(N) walker with defense-in-depth Rust re-sanitization.
- **Full declarative option parity**: `allowedTags`, `disallowedTagsMode`, `allowedAttributes` (including wildcards like `data-*` and value allowlists), `allowedSchemes`, `allowedSchemesByTag`, `allowedSchemesAppliedToAttributes`, `allowProtocolRelative`, `allowedClasses`, `allowedStyles`, `nonTextTags`, `enforceHtmlBoundary`, `nestingLimit`, `allowedIframeHostnames`, `allowedIframeDomains`, `allowedIframeRelativeUrls`, `allowedScriptHostnames`, `allowedScriptDomains`, and `transformTags`.

## Installation

```bash
npm install sanitize-html-rs
```

## Quick Start

```js
const sanitizeHtml = require('sanitize-html-rs');

// Drop-in replacement
const clean = sanitizeHtml('<p>Hello <script>alert(1)</script><b>world</b></p>');
// => '<p>Hello <b>world</b></p>'

// Reusable sanitizer fast path
const cleanPost = sanitizeHtml.createSanitizer({
  allowedTags: ['p', 'b', 'i', 'a', 'code', 'pre'],
  allowedAttributes: { a: ['href'] },
});
const out = cleanPost('<p><a href="javascript:alert(1)">bad</a> <b>ok</b></p>');
// => '<p><a>bad</a> <b>ok</b></p>'
```

## License

MIT
