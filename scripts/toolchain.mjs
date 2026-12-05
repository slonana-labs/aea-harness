import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
export const root = path.resolve(import.meta.dirname, '..');
export const sha256 = bytes => crypto.createHash('sha256').update(bytes).digest('hex');
export function resolveTool(name) {
  const candidates = name.includes('/') ? [name] : (process.env.PATH ?? '').split(path.delimiter).map(p => path.join(p, name));
  for (const p of candidates) { try { fs.accessSync(p, fs.constants.X_OK); return path.resolve(p); } catch {} }
  throw new Error('Executable not found: ' + name);
}
export function toolchain() {
  const lock = JSON.parse(fs.readFileSync(path.join(root, 'toolchain/lock.json')));
  const ldc = resolveTool(process.env.LDC ?? 'ldc2');
  const linker = resolveTool(process.env.SBF_LINKER ?? path.join(os.homedir(), '.cache/solana/v1.52/platform-tools/llvm/bin/ld.lld'));
  for (const [key, executable] of [['ldc', ldc], ['linker', linker]]) {
    if (sha256(fs.readFileSync(executable)) !== lock[key].sha256)
      throw new Error(key + ' differs from toolchain/lock.json; review and pin the compiler before building');
  }
  const script = path.join(root, 'vendor/slonana/sbf.ld');
  if (sha256(fs.readFileSync(script)) !== lock.linkerScript.sha256) throw new Error('Linker script digest mismatch');
  return { ldc, linker, script, lock };
}
export function run(command, args) {
  return execFileSync(command, args, { cwd: root, encoding: 'utf8', timeout: 120_000, maxBuffer: 8 * 1024 * 1024 });
}
