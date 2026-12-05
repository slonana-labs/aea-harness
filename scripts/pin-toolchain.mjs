// Explicit maintainer action; builds never rewrite this lock automatically.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { sha256, resolveTool, run } from './toolchain.mjs';
const ldc = resolveTool(process.env.LDC ?? 'ldc2');
const linker = resolveTool(process.env.SBF_LINKER ?? path.join(os.homedir(), '.cache/solana/v1.52/platform-tools/llvm/bin/ld.lld'));
const lock = {
  profile: 'M0 D betterC / SBF v0; not a live-runtime attestation',
  ldc: { version: run(ldc, ['--version']).split('\n').slice(0, 3).join('\n'), sha256: sha256(fs.readFileSync(ldc)), source: 'https://github.com/ldc-developers/ldc/releases/tag/v1.41.0' },
  linker: { version: run(linker, ['--version']).trim(), sha256: sha256(fs.readFileSync(linker)), source: 'https://github.com/anza-xyz/platform-tools/releases/tag/v1.52' },
  linkerScript: { sha256: sha256(fs.readFileSync('vendor/slonana/sbf.ld')), sourceRepository: 'https://github.com/slonana-labs/slonana.cpp', sourceCommit: '75bb6b25b1a6670cf243b0f4c5b43be05a8b612b', sourcePath: 'examples/d-contracts/sbf-druntime/sbf.ld', license: 'vendor/slonana/LICENSE' },
  stackFrameBytes: 4096,
};
fs.writeFileSync('toolchain/lock.json', JSON.stringify(lock, null, 2) + '\n');
