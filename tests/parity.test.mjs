import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import upstream from 'sanitize-html';
import sanitizeHtml from '../index.js';

describe('differential parity with sanitize-html', () => {
  const basicCases = [
    ['plain text', 'Hello world'],
    ['basic formatting', '<p>Hello <b>bold</b> and <em>italic</em></p>'],
    ['script stripped', '<div>Safe<script>alert(1)</script> text</div>'],
    ['style stripped', '<style>body{display:none}</style><p>Keep</p>'],
    ['safe link', '<a href="https://example.com" target="_blank">link</a>'],
    ['javascript link stripped', '<a href="javascript:alert(1)">click</a>'],
    ['vbscript link stripped', '<a href="vbscript:msgbox(1)">click</a>'],
    ['data link stripped', '<a href="data:text/html,<script>alert(1)</script>">click</a>'],
    ['mailto allowed', '<a href="mailto:user@example.com">email</a>'],
    ['event handlers stripped', '<div onclick="alert(1)" onmouseover="x()">hi</div>'],
    ['table structure preserved', '<table><thead><tr><th>A</th></tr></thead><tbody><tr><td>1</td></tr></tbody></table>'],
    ['comments stripped', '<!-- secret --><p>Visible</p>'],
    ['empty and nullish', ''],
  ];

  for (const [name, dirty] of basicCases) {
    it(`matches upstream on: ${name}`, () => {
      assert.equal(sanitizeHtml(dirty), upstream(dirty));
    });
  }

  it('handles null and undefined inputs cleanly', () => {
    assert.equal(sanitizeHtml(null), '');
    assert.equal(sanitizeHtml(undefined), '');
  });

  it('supports reusable createSanitizer() fast path', () => {
    const clean = sanitizeHtml.createSanitizer({
      allowedTags: ['b', 'i', 'a'],
      allowedAttributes: { a: ['href'] },
    });
    assert.equal(clean('<p><b>Hi</b> <a href="https://example.com" onclick="x()">ok</a></p>'), '<b>Hi</b> <a href="https://example.com">ok</a>');
    assert.equal(clean.sanitize('<script>bad()</script><i>good</i>'), '<i>good</i>');
  });

  it('supports disallowedTagsMode: completelyDiscard, escape, recursiveEscape', () => {
    const dirty = '<div><foo><bar>hi</bar></foo></div>';
    assert.equal(
      sanitizeHtml(dirty, { allowedTags: ['div'], disallowedTagsMode: 'completelyDiscard' }),
      '<div></div>',
    );
    assert.equal(
      sanitizeHtml('<div><script>alert(1)</script><foo>hi</foo></div>', {
        allowedTags: ['div'],
        disallowedTagsMode: 'escape',
      }),
      '<div>&lt;script&gt;alert(1)&lt;/script&gt;&lt;foo&gt;hi&lt;/foo&gt;</div>',
    );
    assert.equal(
      sanitizeHtml('<div><foo><b>nested</b></foo></div>', {
        allowedTags: ['div', 'b'],
        disallowedTagsMode: 'recursiveEscape',
      }),
      '<div>&lt;foo&gt;&lt;b&gt;nested&lt;/b&gt;&lt;/foo&gt;</div>',
    );
  });

  it('supports allowedClasses (exact, wildcard, regex, boolean)', () => {
    const html = '<p class="prose badge-primary evil-cls">text</p>';
    assert.equal(
      sanitizeHtml(html, {
        allowedClasses: { p: ['prose', 'badge-*'] },
      }),
      '<p class="prose badge-primary">text</p>',
    );
    assert.equal(
      sanitizeHtml(html, {
        allowedClasses: { p: [/^badge-/] },
      }),
      '<p class="badge-primary">text</p>',
    );
    assert.equal(
      sanitizeHtml(html, {
        allowedClasses: { '*': true },
      }),
      '<p class="prose badge-primary evil-cls">text</p>',
    );
  });

  it('supports allowedStyles with regex validation', () => {
    const html = '<p style="color: #ff00aa; background: url(javascript:alert(1)); text-align: center">hi</p>';
    const out = sanitizeHtml(html, {
      allowedAttributes: { p: ['style'] },
      allowedStyles: {
        '*': {
          color: [/^#[0-9a-f]{6}$/i],
          'text-align': [/^(left|right|center)$/],
        },
      },
    });
    assert.equal(out, '<p style="color:#ff00aa;text-align:center">hi</p>');
  });

  it('supports allowedAttributes constrained values & allowedSchemesByTag', () => {
    const html = '<a href="data:image/png;base64,AA==" target="_blank" rel="noopener evil">ok</a>';
    const out = sanitizeHtml(html, {
      allowedAttributes: {
        a: [
          'href',
          { name: 'target', values: ['_blank', '_self'] },
          { name: 'rel', multiple: true, values: ['noopener', 'noreferrer'] },
        ],
      },
      allowedSchemesByTag: { a: ['https', 'data'] },
    });
    assert.equal(out, '<a href="data:image/png;base64,AA==" target="_blank">ok</a>');
  });

  it('supports allowProtocolRelative: false', () => {
    const html = '<a href="//evil.example.com/x">link</a><a href="https://good.example.com">ok</a>';
    const out = sanitizeHtml(html, { allowProtocolRelative: false });
    assert.equal(out, '<a>link</a><a href="https://good.example.com">ok</a>');
  });

  it('supports enforceHtmlBoundary', () => {
    const html = 'before<html><body><p>inside</p></body></html>after';
    assert.equal(sanitizeHtml(html, { enforceHtmlBoundary: true }), '<p>inside</p>');
  });

  it('supports transformTags (string map and function), simpleTransform, exclusiveFilter, textFilter', () => {
    assert.equal(
      sanitizeHtml('<b>bold</b>', { transformTags: { b: 'strong' } }),
      '<strong>bold</strong>',
    );
    assert.equal(
      sanitizeHtml('<a href="https://example.com">x</a>', {
        allowedAttributes: { a: ['href', 'rel'] },
        transformTags: { a: sanitizeHtml.simpleTransform('a', { rel: 'nofollow' }) },
      }),
      '<a href="https://example.com" rel="nofollow">x</a>',
    );
    assert.equal(
      sanitizeHtml('<p>keep</p><p>   </p>', {
        exclusiveFilter: (frame) => frame.tag === 'p' && !frame.text.trim(),
      }),
      '<p>keep</p>',
    );
    assert.equal(
      sanitizeHtml('<p>hello world</p>', {
        textFilter: (text) => text.replace('world', 'rust'),
      }),
      '<p>hello rust</p>',
    );
  });

  it('exposes upstream-compatible defaults object', () => {
    assert.ok(Array.isArray(sanitizeHtml.defaults.allowedTags));
    assert.ok(sanitizeHtml.defaults.allowedTags.includes('p'));
    assert.equal(sanitizeHtml.defaults.disallowedTagsMode, 'discard');
  });
});
