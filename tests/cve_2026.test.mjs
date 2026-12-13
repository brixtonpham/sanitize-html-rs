import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import sanitizeHtml from '../index.js';

describe('2026 CVE security oracle regressions', () => {
  it('CVE-2026-44990: <xmp> rawtext injection cannot smuggle executable tags', () => {
    const out = sanitizeHtml('<xmp><img src=x onerror=alert(1)></xmp>');
    assert.ok(!out.includes('<img'), `unexpected img tag: ${out}`);
    assert.ok(!out.includes('onerror='), `unexpected onerror: ${out}`);
  });

  it('CVE-2026-113650: deep iframe / DOM nesting capped by nestingLimit without crash', () => {
    const deep = '<div>'.repeat(200) + 'payload' + '</div>'.repeat(200);
    const out = sanitizeHtml(deep, { nestingLimit: 10 });
    assert.ok(out.includes('payload'));
    assert.equal((out.match(/<div>/g) || []).length, 10);

    const deepIframes = '<iframe>'.repeat(300) + 'x' + '</iframe>'.repeat(300);
    const outIframe = sanitizeHtml(deepIframes, {
      allowedTags: ['iframe'],
      nestingLimit: 5,
    });
    assert.ok((outIframe.match(/<iframe/g) || []).length <= 5);
  });

  it('CVE-2026-113657 & CVE-2026-84371: SVG SMIL javascript: URLs blocked', () => {
    const payload =
      '<svg><a xlink:href="javascript:alert(1)"><text>x</text></a>' +
      '<animate attributeName="href" values="https://ok.com;javascript:alert(1)" />' +
      '<set attributeName="href" to="javascript:alert(2)" /></svg>';
    const defaultOut = sanitizeHtml(payload);
    assert.ok(!defaultOut.includes('javascript:'), defaultOut);

    const permissiveOut = sanitizeHtml(payload, {
      allowedTags: ['svg', 'a', 'animate', 'set', 'text'],
      allowedAttributes: {
        a: ['href', 'xlink:href'],
        animate: ['attributename', 'values', 'from', 'to'],
        set: ['attributename', 'to'],
      },
    });
    assert.ok(!permissiveOut.includes('javascript:'), permissiveOut);
  });

  it('CVE-2026-113661: <meta http-equiv="refresh"> blocked even when meta is allowed', () => {
    const payload = '<meta http-equiv="refresh" content="0;url=javascript:alert(1)">';
    assert.equal(sanitizeHtml(payload), '');
    const withMeta = sanitizeHtml(payload, {
      allowedTags: ['meta'],
      allowedAttributes: { meta: ['http-equiv', 'content'] },
    });
    assert.ok(!withMeta.includes('javascript:'), withMeta);
    assert.ok(!withMeta.includes('<meta'), withMeta);
  });

  it('CVE-2026-113654: nonTextTags / <noscript> content stripped cleanly', () => {
    const payload = '<noscript><img src=x onerror=alert(1)></noscript><p>safe</p>';
    assert.equal(sanitizeHtml(payload), '<p>safe</p>');
  });

  it('CVE-2026-63670: </textarea/> malformed closing tag cannot break out', () => {
    const payload = '<textarea></textarea/><script>alert(1)</script><p>ok</p>';
    const out = sanitizeHtml(payload);
    assert.ok(!out.includes('<script'), out);
    assert.ok(!out.includes('alert(1)'), out);
  });

  it('CVE-2026-40186: iframe & script hostname bypass via userinfo / backslashes blocked', () => {
    const opts = {
      allowedTags: ['iframe', 'script'],
      allowedAttributes: { iframe: ['src'], script: ['src'] },
      allowedIframeHostnames: ['www.youtube.com'],
      allowedScriptHostnames: ['cdn.example.com'],
      allowedScriptDomains: ['trusted.org'],
    };

    assert.ok(
      sanitizeHtml('<iframe src="https://www.youtube.com/embed/abc"></iframe>', opts).includes(
        'https://www.youtube.com/embed/abc',
      ),
    );
    assert.ok(
      !sanitizeHtml('<iframe src="https://evil.com@www.youtube.com/embed/abc"></iframe>', opts).includes(
        'evil.com',
      ),
    );
    assert.ok(
      !sanitizeHtml('<iframe src="https://evil.com\\@www.youtube.com/embed/abc"></iframe>', opts).includes(
        'evil.com',
      ),
    );
    assert.ok(
      sanitizeHtml('<script src="https://sub.trusted.org/app.js"></script>', opts).includes(
        'https://sub.trusted.org/app.js',
      ),
    );
    assert.ok(
      !sanitizeHtml('<script src="https://eviltrusted.org/app.js"></script>', opts).includes(
        'eviltrusted.org',
      ),
    );
  });

  it('CVE-2026-53606: control-character scheme smuggling & backslash protocol-relative URLs blocked', () => {
    const ctrl = sanitizeHtml('<a href="j\ta\nv\ra\x00script:alert(1)">click</a>');
    assert.ok(!ctrl.includes('href='), ctrl);

    const slash = sanitizeHtml('<a href="/\\evil.com/xss">click</a>', {
      allowProtocolRelative: false,
    });
    assert.ok(!slash.includes('href='), slash);
  });
});
