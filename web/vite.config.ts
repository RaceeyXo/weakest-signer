import { readFileSync, readdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vite';

// The page reuses the scanner's analysis code from ../scanner/src, so there
// is one implementation of every rule. Both must load the same SDK copy.
const sdk = fileURLToPath(new URL('../scanner/node_modules/@stellar/stellar-sdk', import.meta.url));

// The first screen shows the committed mainnet results (results/mainnet), read
// at build time, so its numbers are always the ones in the repo.
const results = fileURLToPath(new URL('../results/mainnet/', import.meta.url));
const scanned = /Scanned (\d{4}-\d{2}-\d{2})/.exec(readFileSync(`${results}README.md`, 'utf8'))?.[1];
if (!scanned) throw new Error('results/mainnet/README.md has no scan date');
const board = {
  scanned,
  assets: readdirSync(results)
    .filter((f) => f.endsWith('.json'))
    .map((f) => {
      const { subject, keyCounts } = JSON.parse(readFileSync(results + f, 'utf8'));
      return { subject, min: keyCounts.mint.min, max: keyCounts.mint.max };
    }),
};

export default defineConfig({
  define: { __BOARD__: JSON.stringify(board) },
  base: './',
  resolve: { alias: { '@stellar/stellar-sdk': sdk } },
  server: { fs: { allow: ['..'] } },
  build: { outDir: 'dist', target: 'es2022' },
});
