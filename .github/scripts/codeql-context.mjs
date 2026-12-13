// DevGuard 1.20.x reads rule.fullDescription and region.snippet, not contextRegion.
// Never read arbitrary paths named by a SARIF file or execute analyzed code.
import {execFileSync} from 'node:child_process';
import {readFileSync, realpathSync, statSync} from 'node:fs';
import path from 'node:path';
import assert from 'node:assert/strict';

const sourceFile = /\.(?:[cm]?[jt]sx?|java|kt[s]?|swift|rb|gemspec|ya?ml|gradle|groovy|py|go|rs|cpp|cs|h|c|m|mm|php|html|vue|svelte)$/i;
const sensitive = /(?:password|passwd|secret|authorization|access[_-]?key|api[_-]?key|private[_-]?key|token|bearer|cookie|credential|connectionstring|:\/\/[^\s/]+:[^\s/]+@|[A-Za-z0-9_+\/=-]{36,})/i;
const literal = /["'`]|(?:secret|key|password|token|passwd|authorization|cookie)[\w-]*\s*[:=]|\b(?:bearer|basic)\s+|[A-Za-z0-9_+\/=-]{36,}/i;
const context = 5;

export function sourceReader(root, packages, tracked) {
  root = realpathSync(root);
  const cache = new Map();
  return uri => {
    if (cache.has(uri)) return cache.get(uri);
    const file = decodeURIComponent(uri);
    assert(!/[\x00-\x1f\\:]/.test(file) && !path.isAbsolute(file) &&
      !file.split('/').some(s => !s || s === '.' || s === '..'), 'Unsafe SARIF source path');
    const dependency = file.startsWith('node_modules/');
    let origin = 'Kode proyek';
    if (dependency) {
      const key = file.match(/^node_modules\/(?:@[^/]+\/)?[^/]+(?=\/)/)?.[0];
      const pkg = packages[key];
      assert(pkg?.integrity && !pkg.link, 'Dependency is not integrity-locked');
      origin = 'Dependency npm · ' + key.slice('node_modules/'.length);
    }
    const entry = {origin, dependency};
    cache.set(uri, entry);
    if ((!dependency && !tracked.has(file)) || !sourceFile.test(file)) return entry;
    const target = path.resolve(root, file);
    const rel = path.relative(root, target);
    assert(!rel.startsWith('..') && !path.isAbsolute(rel));
    try {
      assert.equal(realpathSync(target), target, 'Refusing to follow symlinks');
      const stat = statSync(target);
      if (!stat.isFile() || stat.size > 4 * 1024 * 1024) return entry;
      const text = readFileSync(target, 'utf8');
      if (text.includes('\0')) return entry;
      let pem = false;
      entry.lines = text.split(/\r?\n/).map(line => {
        if (/-----BEGIN .*PRIVATE KEY/.test(line)) pem = true;
        const mask = pem || (sensitive.test(line) && literal.test(line));
        if (/-----END .*PRIVATE KEY/.test(line)) pem = false;
        return mask ? '[redacted]' : line.slice(0, 450);
      });
    } catch (error) {
      if (error.code !== 'ENOENT') throw error;
    }
    return entry;
  };
}

export function readCheckout() {
  const tracked = execFileSync('git', ['ls-files', '-z'], {encoding: 'utf8'}).split('\0');
  const {packages} = JSON.parse(readFileSync('package-lock.json', 'utf8'));
  return sourceReader(process.cwd(), packages, new Set(tracked));
}

export function excerpt(lines, region) {
  const start = region?.startLine;
  const end = region?.endLine ?? start;
  if (!lines || !Number.isInteger(start) || !Number.isInteger(end) ||
      start < 1 || end < start || end > lines.length) return null;
  // Bound extremely long regions and keep the exact SARIF range separately.
  const last = Math.min(end, start + 9);
  const before = lines.slice(Math.max(0, start - context - 1), start - 1);
  const hit = lines.slice(start - 1, last);
  const after = lines.slice(last, last + context);
  const join = block => block.map(line => line.replaceAll('+++', '+\u200b++')).join('\n');
  // DevGuard's renderer strips +++ and offsets the gutter by the marked lines.
  // The markers share line breaks with the context to avoid phantom rows.
  const snippet = join(before) + '+++\n' + join(hit) + '\n+++' + join(after);
  return Buffer.byteLength(snippet) <= 10240 ? snippet : null;
}

export function explain(rule) {
  const help = rule.help?.markdown || rule.help?.text || '';
  const summary = rule.fullDescription?.text || rule.shortDescription?.text || rule.id;
  const title = help.match(/^#\s+(.+)$/m)?.[1] || rule.shortDescription?.text || rule.name || rule.id;
  const recommendation = help.split(/^##\s+Recommendation\s*$/mi)[1]?.split(/^##\s/m)[0].trim();
  const score = rule.properties?.['security-severity'];
  const tags = (rule.properties?.tags || []).filter(t => /^external\/cwe\/cwe-\d+$/i.test(t))
    .map(t => t.split('/').at(-1).toUpperCase());
  const meta = [score && 'Security severity ' + score + '/10', ...tags].filter(Boolean).join(' · ');
  const intro = help.split(/\n##\s/)[0].replace(/^# .*\n/, '').trim();
  const advice = recommendation || help || 'Periksa kondisi yang dilaporkan dan uji perubahan dengan kasus regresi.';
  const markdown = [meta, '**Masalah dan dampak**', intro || summary,
    '**Cara memperbaiki**', advice, '**Verifikasi**',
    'Uji perilaku sebelum dan sesudah perubahan, lalu jalankan ulang CodeQL dan periksa lokasi yang sama.']
    .filter(Boolean).join('\n\n');
  return {...rule, name: title, fullDescription: {text: summary, markdown}};
}

export function describe(message, source) {
  const guidance = source.dependency
    ? 'Cek apakah aplikasi memakai fungsi ini. Cari rilis dengan perbaikan dari pengelola paket, lalu uji kompatibilitasnya. Hindari mengedit node_modules langsung.'
    : 'Periksa baris yang disorot dan ikuti rekomendasi di Rule Details.';
  const display = sensitive.test(message) && literal.test(message) ? 'Lihat Rule Details untuk penjelasan.' : message;
  return '**' + source.origin + '**\n' + display + '\n' + guidance;
}
