import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import sanitizeHtml from '../index.js';

describe('blind audit P0/P1 regression suite', () => {
  it('P0-1: allowedClasses + class in allowedAttributes does not abort process', () => {
    const out = sanitizeHtml('<p class="foo bar">hi</p>', {
      allowedAttributes: { p: ['class'] },
      allowedClasses: { p: ['foo'] },
    });
    assert.equal(out, '<p class="foo">hi</p>');
  });

  it('P0-2: inline <script> body stripped even when script is allowed', () => {
    const opts = {
      allowedTags: ['script'],
      allowedAttributes: { script: ['src'] },
      allowedScriptHostnames: ['cdn.example.com'],
    };
    assert.equal(sanitizeHtml('<script>alert(1)</script>', opts), '<script></script>');
    assert.equal(
      sanitizeHtml('<script src="https://evil.com/x.js">alert(1)</script>', opts),
      '<script></script>',
    );
  });

  it('P0-3: <noscript>, <xmp>, and <math><mtext><style> mXSS neutralized when allowed', () => {
    assert.equal(
      sanitizeHtml('<noscript><img src=x onerror=alert(1)></noscript>', {
        allowedTags: ['noscript'],
      }),
      '<noscript></noscript>',
    );
    assert.equal(
      sanitizeHtml('<xmp><img src=x onerror=alert(1)></xmp>', {
        allowedTags: ['xmp'],
      }),
      '<xmp>&lt;img src=x onerror=alert(1)&gt;</xmp>',
    );
    const mathOut = sanitizeHtml(
      '<math><mtext><style><img src=x onerror=alert(1)></style></mtext></math>',
      { allowedTags: ['math', 'mtext', 'style', 'img'], allowedAttributes: { img: ['src'] } },
    );
    assert.ok(!mathOut.includes('<img'), mathOut);
  });

  it('P0-4: SMIL animatetransform/animatemotion javascript: URLs stripped', () => {
    const out = sanitizeHtml('<animatetransform from="javascript:alert(1)"></animatetransform>', {
      allowedTags: ['animatetransform'],
      allowedAttributes: { animatetransform: ['from'] },
    });
    assert.ok(!out.includes('javascript:'), out);
  });

  it('P0-5: allowedIframeDomains blocks untrusted hosts and allows subdomains', () => {
    const opts = {
      allowedTags: ['iframe'],
      allowedAttributes: { iframe: ['src'] },
      allowedIframeDomains: ['youtube.com'],
    };
    assert.equal(
      sanitizeHtml('<iframe src="https://evil.com/x"></iframe>', opts),
      '<iframe></iframe>',
    );
    assert.equal(
      sanitizeHtml('<iframe src="https://www.youtube.com/embed/1"></iframe>', opts),
      '<iframe src="https://www.youtube.com/embed/1"></iframe>',
    );
  });

  it('P0-6: linear-time JS callbacks immune to O(N^2) ReDoS on void tags', () => {
    const payload = '<br>'.repeat(20000);
    const t0 = performance.now();
    const out = sanitizeHtml(payload, { exclusiveFilter: () => false });
    const elapsed = performance.now() - t0;
    assert.ok(out.length > 0);
    assert.ok(elapsed < 1000, `expected linear time (<1000ms), took ${elapsed.toFixed(1)}ms`);
  });

  it('P1-2: JS transformTags works on disallowed source tag, void tags, nested same tags, and entities', () => {
    assert.equal(
      sanitizeHtml('<ol><li>hi</li></ol>', {
        allowedTags: ['ul', 'li'],
        transformTags: { ol: (_t, a) => ({ tagName: 'ul', attribs: a }) },
      }),
      '<ul><li>hi</li></ul>',
    );
    assert.equal(
      sanitizeHtml('<img src="https://example.com/a.png" />', {
        allowedTags: ['img'],
        allowedAttributes: { img: ['src', 'alt'] },
        transformTags: { img: sanitizeHtml.simpleTransform('img', { alt: 'pic' }) },
      }),
      '<img src="https://example.com/a.png" alt="pic">',
    );
    assert.equal(
      sanitizeHtml('<div><div>inner</div></div>', {
        allowedTags: ['section'],
        transformTags: { div: (_t, a) => ({ tagName: 'section', attribs: a }) },
      }),
      '<section><section>inner</section></section>',
    );
    const ampOut = sanitizeHtml('<a href="https://a.com/?x=1&amp;y=2">go</a>', {
      allowedAttributes: { a: ['href', 'rel'] },
      transformTags: { a: sanitizeHtml.simpleTransform('a', { rel: 'nofollow' }) },
    });
    assert.ok(!ampOut.includes('&amp;amp;'), ampOut);
  });

  it('P1-3: wildcard data-* attributes supported', () => {
    assert.equal(
      sanitizeHtml('<div data-id="123" data-role="nav" onclick="x()">hi</div>', {
        allowedAttributes: { div: ['data-*'] },
      }),
      '<div data-id="123" data-role="nav">hi</div>',
    );
  });

  it('P1-4: CSS comments stripped and expression() blocked in style', () => {
    assert.equal(
      sanitizeHtml('<p style="color: /*x*/red">x</p>', {
        allowedAttributes: { p: ['style'] },
        allowedStyles: { '*': { color: [/^red$/] } },
      }),
      '<p style="color:red">x</p>',
    );
    assert.equal(
      sanitizeHtml('<p style="color: red expression(alert(1))">x</p>', {
        allowedAttributes: { p: ['style'] },
        allowedStyles: { '*': { color: [/red/] } },
      }),
      '<p>x</p>',
    );
  });

  it('P1-5: srcset keeps valid candidates and drops bad/tab-smuggled entries', () => {
    assert.equal(
      sanitizeHtml('<img srcset="https://ok.com/a.png 1x, javascript:alert(1) 2x">', {
        allowedTags: ['img'],
        allowedAttributes: { img: ['srcset'] },
      }),
      '<img srcset="https://ok.com/a.png 1x" />',
    );
    assert.equal(
      sanitizeHtml('<img srcset="java\tscript:alert(1) 1x">', {
        allowedTags: ['img'],
        allowedAttributes: { img: ['srcset'] },
      }),
      '<img />',
    );
  });

  it('P1-6: <template> contents preserved when template is allowed', () => {
    assert.equal(
      sanitizeHtml('<template><p>hi</p></template>', { allowedTags: ['template', 'p'] }),
      '<template><p>hi</p></template>',
    );
  });

  it('P1-7: enforceHtmlBoundary handles > inside attribute values', () => {
    assert.equal(
      sanitizeHtml('<html data-x=">"><p>hi</p></html>', { enforceHtmlBoundary: true }),
      '<p>hi</p>',
    );
  });

  it('P1-8: empty iframe src="" stripped under allowedIframeHostnames', () => {
    assert.equal(
      sanitizeHtml('<iframe src=""></iframe>', {
        allowedTags: ['iframe'],
        allowedAttributes: { iframe: ['src'] },
        allowedIframeHostnames: ['www.youtube.com'],
      }),
      '<iframe></iframe>',
    );
  });

  it('P1-9: disallowedTagsMode escape escapes <script> instead of dropping it', () => {
    assert.equal(
      sanitizeHtml('<script>alert(1)</script>', { disallowedTagsMode: 'escape' }),
      '&lt;script&gt;alert(1)&lt;/script&gt;',
    );
  });
});
