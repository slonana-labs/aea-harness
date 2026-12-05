import fs from 'node:fs';
import path from 'node:path';
import { root } from './toolchain.mjs';
export function makeFixtures() {
  const max = (1n << 64n) - 1n;
  let seed = 0xaea2026;
  function random() { seed ^= seed << 13; seed ^= seed >>> 17; seed ^= seed << 5; return seed >>> 0; }
  const record = (id, value) => ({ id: Buffer.alloc(32, id), value: BigInt(value) });
  function encode(records, unit = 0) {
    const b = Buffer.alloc(3 + 40 * records.length);
    b.set([1, unit, records.length]);
    records.forEach((r, i) => { r.id.copy(b, 3 + i * 40); b.writeBigUInt64LE(r.value, 35 + i * 40); });
    return b;
  }
  function expected(records, unit = 0) {
    const sorted = [...records].sort((a, b) => Buffer.compare(a.id, b.id));
    const total = records.reduce((s, r) => s + r.value, 0n);
    const values = records.map(r => r.value);
    const b = Buffer.concat([encode(sorted, unit), Buffer.alloc(24)]);
    const tail = b.length - 24;
    b.writeBigUInt64LE(total, tail);
    b.writeBigUInt64LE(values.reduce((a, c) => a < c ? a : c), tail + 8);
    b.writeBigUInt64LE(values.reduce((a, c) => a > c ? a : c), tail + 16);
    return b;
  }
  const cases = [];
  const valid = (name, records, unit = 0) => cases.push({ name, input: encode(records, unit), status: 0, output: expected(records, unit) });
  const invalid = (name, input, status) => cases.push({ name, input, status, output: Buffer.alloc(0) });
  valid('reference', [record(3, 21), record(1, 7), record(2, 13)]);
  valid('max-value', [record(255, max)], 1);
  valid('max-plus-zero', [record(255, max), record(0, 0)], 1);
  valid('zeros', [record(2, 0), record(1, 0)]);
  valid('maximum-payload', Array.from({ length: 8 }, (_, i) => record(8 - i, i + 1)));
  // Equal prefixes force comparison past byte zero, including the last byte.
  const similar = Array.from({ length: 8 }, (_, i) => { const r = record(0, i); r.id[31] = 8 - i; return r; });
  valid('equal-prefixes', similar);
  for (let i = 0; i < 200; i++) {
    const records = Array.from({ length: 1 + random() % 8 }, (_, j) => {
      const id = Buffer.from(Array.from({ length: 32 }, () => random() & 255));
      id[0] = j; // guaranteed unique despite the deterministic generator
      return { id, value: (BigInt(random()) << 20n) + BigInt(random()) };
    });
    valid('generated-' + i, records, i % 2);
  }
  const full = cases.find(c => c.name === 'maximum-payload').input;
  for (let length = 0; length < full.length; length++) invalid('truncated-' + length, full.subarray(0, length), 1);
  invalid('trailing', Buffer.concat([full, Buffer.from([0])]), 1);
  invalid('version', Buffer.from([2, 0, 1]), 2);
  invalid('unit', Buffer.from([1, 2, 1]), 3);
  invalid('zero-count', Buffer.from([1, 0, 0]), 4);
  invalid('large-count', Buffer.from([1, 0, 9]), 4);
  invalid('duplicate', encode([record(1, 4), record(2, 3), record(1, 2)]), 5);
  invalid('overflow', encode([record(1, max), record(2, 1)]), 6);
  const out = path.join(root, 'build/fixtures');
  fs.mkdirSync(out, { recursive: true });
  fs.writeFileSync(path.join(out, 'aggregate.tsv'), cases.map(c => [c.name, c.input.toString('hex') || '-', c.status, c.output.toString('hex') || '-'].join('\t')).join('\n') + '\n');
  for (const name of ['reference', 'maximum-payload', 'max-value', 'equal-prefixes', 'duplicate', 'overflow', 'trailing', 'zero-count']) {
    const c = cases.find(c => c.name === name);
    fs.writeFileSync(path.join(out, name + '.json'), JSON.stringify({ program_id: 'DozgQiYtGbdyniV2T74xMdmjZJvYDzoRFFqw7UR5MwPK', accounts: [], instruction_data: [...c.input] }) + '\n');
  }
  return cases;
}
