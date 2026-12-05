import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { root, run, sha256 } from './toolchain.mjs';
import { makeFixtures } from './fixtures.mjs';
import { inspectElf } from './inspect-elf.mjs';
import assert from 'node:assert/strict';
makeFixtures();
const artifact = path.join(root, 'build/sbf/aggregate_entry.so');
const bytes = fs.readFileSync(artifact);
inspectElf(bytes);
const report = JSON.parse(fs.readFileSync(path.join(root, 'build/sbf/build-report.json')));
assert.equal(sha256(bytes), report.artifactSha256, 'stale or replaced artifact');
for (const [file, digest] of Object.entries(report.sourceDigests))
  assert.equal(sha256(fs.readFileSync(path.join(root, file))), digest, 'rebuild after changing ' + file);
// Negative controls: artifact verification must reject damaged architecture,
// missing syscall identity, and writable executable memory.
const wrongMachine = Buffer.from(bytes); wrongMachine.writeUInt16LE(247, 18);
assert.throws(() => inspectElf(wrongMachine));
const badImport = Buffer.from(bytes);
const syscall = badImport.indexOf(Buffer.from('sol_set_return_data\0'));
assert(syscall >= 0); badImport[syscall] = 'x'.charCodeAt(0);
assert.throws(() => inspectElf(badImport));
const writable = Buffer.from(bytes);
const shoff = Number(writable.readBigUInt64LE(40));
const shcount = writable.readUInt16LE(60);
for (let i = 0; i < shcount; i++) {
  const p = shoff + 64 * i + 8;
  if (writable.readBigUInt64LE(p) & 4n) { writable.writeBigUInt64LE(writable.readBigUInt64LE(p) | 1n, p); break; }
}
assert.throws(() => inspectElf(writable));
execFileSync('cargo', ['build', '--locked', '--release', '--manifest-path', 'tests/sbf-runner/Cargo.toml'], { cwd: root, env: { ...process.env, CARGO_TARGET_DIR: path.join(root, 'build/sbf-runner') }, stdio: 'inherit', timeout: 120000 });
const output = run(path.join(root, 'build/sbf-runner/release/aea-sbf-probe-runner'), [artifact, path.join(root, 'build/fixtures/aggregate.tsv')]);
const result = JSON.parse(output);
assert.equal(result.runs, 2148);
assert.equal(result.return_bytes_checked, true);
const evidence = { capturedAt: new Date().toISOString(), artifactSha256: sha256(bytes), runtime: 'solana-sbpf 0.11.1, isolated test context', rustc: run('rustc', ['--version']).trim(), cargoLockSha256: sha256(fs.readFileSync(path.join(root, 'tests/sbf-runner/Cargo.lock'))), runnerSourceSha256: sha256(fs.readFileSync(path.join(root, 'tests/sbf-runner/src/main.rs'))), fixtureSha256: sha256(fs.readFileSync(path.join(root, 'build/fixtures/aggregate.tsv'))), result, structuralNegativeControls: 3, liveSlonanaExecution: false };
fs.writeFileSync(path.join(root, 'build/sbf/execution-report.json'), JSON.stringify(evidence, null, 2) + '\n');
console.log(JSON.stringify(evidence, null, 2));
