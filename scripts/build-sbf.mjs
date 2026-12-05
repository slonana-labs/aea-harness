import fs from 'node:fs';
import path from 'node:path';
import { root, toolchain, run, sha256 } from './toolchain.mjs';
import { inspectElf } from './inspect-elf.mjs';
const { ldc, linker, script, lock } = toolchain();
const out = path.join(root, 'build/sbf');
fs.mkdirSync(out, { recursive: true });
const object = path.join(out, 'aggregate_entry.o');
const artifact = path.join(out, 'aggregate_entry.so');
const flags = ['-betterC', '-Oz', '-boundscheck=off', '-mtriple=bpfel-none-none', '--bpf-stack-size=4096', '-Isource', '-i', '--singleobj', '-c', 'probes/aggregate_entry.d', '-of=' + object];
run(ldc, flags);
const bytes = fs.readFileSync(object);
if (bytes.subarray(0, 6).toString('hex') !== '7f454c460201' || bytes.readUInt16LE(16) !== 1 || bytes.readUInt16LE(18) !== 247)
  throw new Error('Expected unpatched ELF64 little-endian EM_BPF relocatable object');
// Slonana's documented D build bridge; this alone does not prove runtime safety.
bytes.writeUInt16LE(0x107, 18);
fs.writeFileSync(object, bytes);
run(linker, ['-z', 'notext', '-T', script, '--shared', '--Bsymbolic', '--entry=entrypoint', object, '-o', artifact]);
const elf = fs.readFileSync(artifact);
const inspection = inspectElf(elf);
const sources = ['source/aea/aggregate.d', 'probes/aggregate_entry.d', 'vendor/slonana/sbf.ld', 'scripts/build-sbf.mjs', 'scripts/inspect-elf.mjs'];
const report = { profile: 'zero-account aggregate probe; no custody or autonomous runtime', toolchain: lock, flags: flags.slice(0, -1), sourceDigests: Object.fromEntries(sources.map(p => [p, sha256(fs.readFileSync(path.join(root, p)))])), artifactSha256: sha256(elf), inspection };
fs.writeFileSync(path.join(out, 'build-report.json'), JSON.stringify(report, null, 2) + '\n');
console.log(JSON.stringify({ artifact: 'build/sbf/aggregate_entry.so', sha256: report.artifactSha256, ...inspection }, null, 2));
