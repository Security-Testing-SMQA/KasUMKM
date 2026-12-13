import assert from 'node:assert/strict';
import {test} from 'node:test';
import {mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {describe, excerpt, explain, sourceReader} from './codeql-context.mjs';

test('preserves the DevGuard line offset and both sides of a multiline hit', () => {
  const lines = Array.from({length: 24}, (_, i) => 'line ' + (i + 1));
  const text = excerpt(lines, {startLine: 8, endLine: 9});
  const [before, match, after] = text.split('+++');
  assert.equal(before.split('\n').length, 5);
  assert.equal(match, '\nline 8\nline 9\n');
  assert.equal(after.split('\n').length, 5);
  assert.equal(text.replaceAll('+++', ''), lines.slice(2, 14).join('\n'));
  assert.equal(excerpt(lines, {startLine: 30}), null);
  assert.equal(excerpt(lines, {startLine: 8, endLine: 6}), null);
  assert(excerpt(lines, {startLine: 1}).includes('line 1\n+++line 2'));
  assert(excerpt(lines, {startLine: 24}).endsWith('line 24\n+++'));
});

test('only reads tracked sources and locked packages and masks sensitive values', t => {
  const root = mkdtempSync(join(tmpdir(), 'report-'));
  t.after(() => rmSync(root, {recursive: true, force: true}));
  const code = 'const token = "hidden";\r\napply(secretKey, x ? y : z);\r\n-----BEGIN PRIVATE KEY-----\nvalue\n-----END PRIVATE KEY-----';
  writeFileSync(join(root, 'a.js'), code);
  mkdirSync(join(root, 'node_modules/demo'), {recursive: true});
  writeFileSync(join(root, 'node_modules/demo/b.java'), 'example');
  const read = sourceReader(root, {'node_modules/demo': {integrity: 'locked'}}, new Set(['a.js', 'link.js']));
  assert.deepEqual(read('a.js').lines, ['[redacted]', 'apply(secretKey, x ? y : z);', '[redacted]', '[redacted]', '[redacted]']);
  assert.equal(read('untracked.js').lines, undefined);
  assert.equal(read('node_modules/demo/b.java').lines[0], 'example');
  assert.match(describe('Test', read('node_modules/demo/b.java')), /npm dependency/);
  for (const path of ['../a.js', '%2E%2E/a.js', '/etc/passwd', 'node_modules/other/a.ts', 'C:%5Ca.js']) {
    assert.throws(() => read(path));
  }
  if (process.platform !== 'win32') {
    symlinkSync('a.js', join(root, 'link.js'));
    assert.throws(() => read('link.js'));
  }
});

test('exposes CodeQL guidance in Rule Details without discarding original help', () => {
  const help = {markdown: '# Title\n\nImpact.\n## Recommendation\n\nFix.\nCheck.\n## Example\nExample code'};
  const rule = explain({id: 'demo', help, properties: {'security-severity': '5.0'}});
  assert.equal(rule.name, 'Title');
  assert.match(rule.fullDescription.markdown, /5.0\/10[\s\S]*Impact.[\s\S]*Fix.\nCheck./);
  assert(!rule.fullDescription.markdown.includes('Example code'));
  assert.equal(rule.help, help);
  assert(explain({id: 'demo'}).fullDescription.markdown.includes('How to verify'));
});
