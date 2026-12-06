import fs from 'node:fs';
import path from 'node:path';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { root, run, toolchain, sha256 } from './toolchain.mjs';
import { inspectElf } from './inspect-elf.mjs';
import { makeProtocolFixtures } from './protocol-fixtures.mjs';
const corpus = makeProtocolFixtures();
const { ldc } = toolchain();
const native = path.join(root, 'build/native/protocol-tests');
fs.mkdirSync(path.dirname(native), { recursive: true });
run(ldc, ['-O2', '-boundscheck=on', '-Isource', '-i', 'tests/protocol_test.d', '-of=' + native]);
const nativeResult = JSON.parse(run(native, ['build/fixtures/protocol-native.tsv']));
assert.equal(nativeResult.native_cases, corpus.nativeCases);
const artifact = 'build/sbf/protocol_entry.so';
const bytes = fs.readFileSync(path.join(root, artifact));
inspectElf(bytes);
const report = JSON.parse(fs.readFileSync(path.join(root, 'build/sbf/protocol-build-report.json')));
assert.equal(sha256(bytes), report.artifactSha256, 'stale artifact');
for (const [file, digest] of Object.entries(report.sourceDigests))
  assert.equal(sha256(fs.readFileSync(path.join(root, file))), digest, 'rebuild after changing ' + file);
execFileSync('cargo', ['build', '--locked', '--release', '--manifest-path', 'tests/sbf-runner/Cargo.toml'], { cwd: root, env: { ...process.env, CARGO_TARGET_DIR: path.join(root, 'build/sbf-runner') }, stdio: 'inherit', timeout: 120000 });
const runner = path.join(root, 'build/sbf-runner/release/aea-sbf-probe-runner');
const result = JSON.parse(run(runner, [artifact, 'build/fixtures/protocol-sbf.tsv', '--raw']));
assert.equal(result.runs, corpus.sbfCases * 4);
assert(result.input_postimage_checked && result.return_bytes_checked);
// A runner that ignores return bytes or account writes must fail these controls.
const rows = fs.readFileSync(path.join(root, 'build/fixtures/protocol-sbf.tsv'), 'utf8').trim().split('\n');
const sample = rows.find(row => row.startsWith('oracle-get-0\t')).split('\t');
for (const field of [3, 5]) {
  const changed = [...sample]; const bad = Buffer.from(changed[field], 'hex'); bad[0] ^= 1; changed[field] = bad.toString('hex');
  const file = path.join(root, 'build/fixtures/protocol-negative.tsv');
  fs.writeFileSync(file, changed.join('\t') + '\n');
  const failed = spawnSync(runner, [artifact, file, '--raw'], { cwd: root, encoding: 'utf8', timeout: 120000 });
  assert.notEqual(failed.status, 0, 'runner accepted damaged expectation');
  assert.match(failed.stderr, field === 3 ? /return bytes/ : /account postimage/);
}
const sources = ['scripts/protocol-fixtures.mjs', 'tests/protocol_test.d', 'scripts/test-protocol.mjs', 'tests/sbf-runner/src/main.rs', 'tests/sbf-runner/Cargo.lock'];
const evidence = {
  capturedAt: new Date().toISOString(), artifactSha256: sha256(bytes),
  runtime: 'solana-sbpf 0.11.1, isolated test context', rustc: run('rustc', ['--version']).trim(),
  sourceDigests: Object.fromEntries(sources.map(p => [p, sha256(fs.readFileSync(path.join(root, p)))])),
  fixtureDigests: Object.fromEntries(['protocol-native.tsv', 'protocol-sbf.tsv'].map(p => [p, sha256(fs.readFileSync(path.join(root, 'build/fixtures', p)))])),
  corpus, nativeResult, result, runnerNegativeControls: 2,
  liveSlonanaExecution: false, cpiExecution: false,
};
fs.writeFileSync(path.join(root, 'build/sbf/protocol-execution-report.json'), JSON.stringify(evidence, null, 2) + '\n');
console.log(JSON.stringify(evidence, null, 2));
