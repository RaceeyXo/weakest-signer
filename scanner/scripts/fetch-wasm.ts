/** Saves contract code from mainnet as <dir>/<hash>.wasm, checking each file against its hash. */
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { rpc } from '@stellar/stellar-sdk';
import { NETWORKS } from '../src/network.js';

const [dir, ...hashes] = process.argv.slice(2);
if (!dir || hashes.length === 0) throw new Error('usage: fetch-wasm <dir> <wasm hash>...');
mkdirSync(dir, { recursive: true });
const server = new rpc.Server(NETWORKS.mainnet!.rpcUrl);
for (const hash of hashes) {
  const file = join(dir, `${hash}.wasm`);
  if (existsSync(file)) continue;
  const wasm = await server.getContractWasmByHash(hash, 'hex');
  const got = createHash('sha256').update(wasm).digest('hex');
  if (got !== hash) throw new Error(`asked for ${hash}, got ${got}`);
  writeFileSync(file, wasm);
  console.log(`${hash} ${wasm.length} bytes`);
}
