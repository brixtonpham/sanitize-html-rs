import { performance } from 'node:perf_hooks';
import os from 'node:os';
import { createRequire } from 'node:module';
import sanitizeHtmlUpstream from 'sanitize-html';
import createDOMPurify from 'dompurify';
import { JSDOM } from 'jsdom';
import sanitizeHtmlRs from '../index.js';

const require = createRequire(import.meta.url);
const rsPkg = require('../package.json');
const upPkg = require('sanitize-html/package.json');

const jsdomWindow = new JSDOM('').window;
const DOMPurify = createDOMPurify(jsdomWindow);
const dpVersion = DOMPurify.version || '3.x';

function makeBlogHtml(sections) {
  const parts = ['<article class="post"><h1>Quarterly Systems Report</h1>'];
  for (let i = 0; i < sections; i++) {
    parts.push(
      `<section><h2>Section ${i}</h2>` +
        `<p>Paragraph with <strong>bold</strong>, <em>emphasis</em>, and ` +
        `<a href="https://example.com/doc/${i}" target="_blank" onclick="alert(1)">reference ${i}</a>.</p>` +
        `<ul><li>Item A</li><li>Item B <code>fn main()</code></li></ul>` +
        `<script>console.log("xss ${i}")</script></section>`,
    );
  }
  parts.push('</article>');
  return parts.join('\n');
}

function makeLlmMarkdownHtml(blocks) {
  const parts = [];
  for (let i = 0; i < blocks; i++) {
    parts.push(
      `<h3>Answer Block ${i}</h3>` +
        `<p>Here is a code sample and summary with <a href="javascript:alert(${i})">bad link</a> ` +
        `and <a href="https://docs.rs/ammonia">docs</a>:</p>` +
        `<pre><code>const x = ${i} &lt; 100 &amp;&amp; true;</code></pre>` +
        `<blockquote><p>Note: always sanitize untrusted HTML.</p></blockquote>`,
    );
  }
  return parts.join('\n');
}

function makeAdversarialHtml(repeats) {
  const chunk =
    '<xmp><img src=x onerror=alert(1)></xmp>' +
    '<noscript><img src=x onerror=alert(2)></noscript>' +
    '<textarea></textarea/><script>alert(3)</script>' +
    '<svg><animate attributeName="href" values="javascript:alert(4)"/></svg>' +
    '<a href="j\ta\nv\ra\x00script:alert(5)">smuggled</a>' +
    '<div onclick="x()" onmouseover="y()"><p>Safe text</p></div>';
  return chunk.repeat(repeats);
}

function medianMs(fn, warmup, runs) {
  for (let i = 0; i < warmup; i++) fn();
  const samples = [];
  for (let i = 0; i < runs; i++) {
    const t0 = performance.now();
    fn();
    samples.push(performance.now() - t0);
  }
  samples.sort((a, b) => a - b);
  return samples[Math.floor(samples.length / 2)];
}

const reusableRs = sanitizeHtmlRs.createSanitizer();

const workloads = [
  ['Blog / CMS HTML (15 KB)', makeBlogHtml(45), 10, 50],
  ['LLM Markdown HTML (40 KB)', makeLlmMarkdownHtml(140), 5, 30],
  ['Adversarial XSS payload (35 KB)', makeAdversarialHtml(120), 5, 30],
];

console.log(
  `Environment: Node ${process.version} | ${os.platform()} ${os.arch()} | ` +
    `sanitize-html-rs ${rsPkg.version} vs sanitize-html ${upPkg.version} vs DOMPurify ${dpVersion}+jsdom\n`,
);
console.log(
  `${'Workload'.padEnd(34)} ${'Size'.padStart(8)} ${'sanitize-html'.padStart(14)} ${'DOMPurify+jsdom'.padStart(16)} ${'sanitize-html-rs'.padStart(17)} ${'vs s-h'.padStart(8)} ${'vs DP'.padStart(8)}`,
);
console.log('-'.repeat(110));

for (const [label, html, warmup, runs] of workloads) {
  const sizeKb = `${(Buffer.byteLength(html) / 1024).toFixed(1)} KB`;
  const shMs = medianMs(() => sanitizeHtmlUpstream(html), warmup, runs);
  const dpMs = medianMs(() => DOMPurify.sanitize(html), warmup, runs);
  const rsMs = medianMs(() => reusableRs(html), warmup, runs);
  const vsSh = `${(shMs / rsMs).toFixed(1)}x`;
  const vsDp = `${(dpMs / rsMs).toFixed(1)}x`;
  console.log(
    `${label.padEnd(34)} ${sizeKb.padStart(8)} ${shMs.toFixed(3).padStart(11)} ms ${dpMs.toFixed(3).padStart(13)} ms ${rsMs.toFixed(3).padStart(14)} ms ${vsSh.padStart(8)} ${vsDp.padStart(8)}`,
  );
}
