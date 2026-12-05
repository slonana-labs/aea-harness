// Read-only protocol observation. Never signs, funds, simulates or sends a transaction.
import fs from 'node:fs';
import path from 'node:path';
import { root, sha256 } from './toolchain.mjs';
const endpoint = process.env.SLON_RPC ?? 'https://rpc.slonana.com';
const expectedGenesis = '91Jih1Tm7RSi8Df2WBQV7CyYpubhPsMiPDnMGjm93x2n';
const features = [
  ['http_oracle', 'Cu7EepxcnvNv6ZihdcrMCwsdWT7mFcTXd82rd59d1K8H'],
  ['timer_program_cpi', '9qgq7EnBgo5puGuD17BtFgePqcH382jv9XumY6LoeLrk'],
  ['http_oracle_cpi', 'F3BhLzYCdNHxVhNiKKc4HnCgfvfe3jveEyy7TK8RVbSM'],
  ['http_oracle_post_4k', 'CqNpvsa5G9fpdkj51W1EopWTgcEX4wL2CoNdM1n1xFQM'],
];
const observations = [];
let nextId = 0;
async function rpc(method, params = []) {
  const request = { jsonrpc: '2.0', id: ++nextId, method, params };
  const response = await fetch(endpoint, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(request), signal: AbortSignal.timeout(20000) });
  if (!response.ok) throw new Error(method + ': HTTP ' + response.status);
  const raw = await response.text();
  const value = JSON.parse(raw);
  if (value.id !== request.id || value.error || !Object.hasOwn(value, 'result')) throw new Error(method + ': invalid/error RPC response');
  observations.push({ capturedAt: new Date().toISOString(), request, response: value, responseSha256: sha256(JSON.stringify(value)) });
  return value.result;
}
const genesis = await rpc('getGenesisHash');
if (genesis !== expectedGenesis) throw new Error('Wrong network genesis; refusing to inspect ' + endpoint);
const [version, slot, accounts, ...rent] = await Promise.all([
  rpc('getVersion'), rpc('getSlot', [{ commitment: 'finalized' }]),
  rpc('getMultipleAccounts', [features.map(f => f[1]), { commitment: 'finalized', encoding: 'base64' }]),
  ...[64, 323, 347, 4096, 8192].map(bytes => rpc('getMinimumBalanceForRentExemption', [bytes, { commitment: 'finalized' }])),
]);
if (!Number.isSafeInteger(slot) || !Array.isArray(accounts?.value) || accounts.value.length !== features.length) throw new Error('Invalid slot/account shape');
const checks = features.map(([name, address], i) => {
  const account = accounts.value[i];
  if (!account || account.owner !== 'Feature111111111111111111111111111111111111' || account.executable || account.data?.[1] !== 'base64') return { name, address, valid: false };
  const data = Buffer.from(account.data[0], 'base64');
  const activeAt = data.length === 9 && data[0] === 1 ? data.readBigUInt64LE(1) : null;
  return { name, address, owner: account.owner, dataBytes: data.length, activeAt: activeAt?.toString() ?? null, valid: activeAt !== null && activeAt <= BigInt(slot) };
});
const report = { capturedAt: new Date().toISOString(), endpoint, expectedGenesis, genesis, version, finalizedSlot: slot, atomicSnapshot: false, runtimeExecutionProven: false, features: checks, rentExamples: [64, 323, 347, 4096, 8192].map((bytes, i) => ({ bytes, lamports: rent[i] })), observations: observations.sort((a, b) => a.request.id - b.request.id) };
const out = path.join(root, 'build/network-observation.json');
fs.mkdirSync(path.dirname(out), { recursive: true });
fs.writeFileSync(out, JSON.stringify(report, null, 2) + '\n');
console.log(JSON.stringify({ output: 'build/network-observation.json', genesis, runtimeVersion: version['slonana-core'], finalizedSlot: slot, features: checks }, null, 2));
if (checks.some(f => !f.valid)) throw new Error('Feature account check failed; see observation report');
