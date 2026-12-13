// Only publish complete snapshots. DevGuard treats missing results as resolved.
import {execFileSync} from 'node:child_process';
import {writeFileSync} from 'node:fs';
import assert from 'node:assert/strict';
import {describe, excerpt, explain, readCheckout} from './codeql-context.mjs';

const {GITHUB_REPOSITORY: repo, GITHUB_SHA: sha, GITHUB_REF: ref} = process.env;
const languages = ['actions', 'java-kotlin', 'javascript-typescript', 'ruby', 'swift'];
const api = (path, accept = 'application/vnd.github+json') =>
  JSON.parse(execFileSync('gh', ['api', `repos/${repo}/code-scanning/${path}`, '-H', `Accept: ${accept}`],
    {maxBuffer: 64 * 1024 * 1024}));
assert.equal(ref, 'refs/heads/main');
assert.equal(execFileSync('git', ['rev-parse', 'HEAD'], {encoding: 'utf8'}).trim(), sha);
const analyses = api(`analyses?ref=${encodeURIComponent(ref)}&tool_name=CodeQL&per_page=100`);
const runs = [];
const source = readCheckout();
let snippets = 0;
let locationsSeen = 0;
for (const language of languages) {
  const match = analyses.find(a => a.commit_sha === sha && a.ref === ref &&
    a.analysis_key === '.github/workflows/codeql.yml:analyze' &&
    a.category === '/language:' + language);
  assert(match && !match.error, 'Missing successful analysis for ' + language);
  const report = api('analyses/' + match.id, 'application/sarif+json');
  assert.equal(report.version, '2.1.0');
  assert(report.runs.length > 0);
  for (const run of report.runs) {
    assert.equal(run.tool.driver.name, 'CodeQL');
    assert(Array.isArray(run.results));
    // GitHub stores rules in extensions. DevGuard reads only driver.rules.
    const rules = new Map([run.tool.driver, ...(run.tool.extensions || [])]
      .flatMap(pack => pack.rules || []).map(rule => [rule.id, rule]));
    const used = new Set();
    const results = run.results.map(({ruleId, message, locations, level}) => {
      assert(rules.has(ruleId) && message.text && locations?.length);
      used.add(ruleId);
      const first = source(locations[0].physicalLocation.artifactLocation.uri);
      return {ruleId, message: {text: describe(message.text, first)}, level, partialFingerprints: {commitSha: sha},
        locations: locations.map(({physicalLocation: {artifactLocation, region}}) => {
          assert(artifactLocation.uri);
          const text = excerpt(source(artifactLocation.uri).lines, region);
          locationsSeen++;
          if (text) snippets++;
          return {physicalLocation: {artifactLocation: {uri: artifactLocation.uri},
            region: region && {startLine: region.startLine, endLine: region.endLine ?? region.startLine,
              snippet: {text: text ?? '[No snippet is available for this location]'},
              startColumn: region.startColumn, endColumn: region.endColumn}}};
        })};
    });
    runs.push({tool: {driver: {name: 'CodeQL', rules: [...used].map(id => explain(rules.get(id)))}}, results});
  }
  console.log(language, 'verified analysis', match.id);
}
console.log('CodeQL source excerpts:', snippets, 'of', locationsSeen);
if (snippets !== locationsSeen) console.warn('::warning::Some source excerpts were unavailable. Check the scanned revision and dependency lock.');
writeFileSync(process.argv[2], JSON.stringify({version: '2.1.0', runs}));
