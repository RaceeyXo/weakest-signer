import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vite';

// The page reuses the scanner's analysis code from ../scanner/src, so there
// is one implementation of every rule. Both must load the same SDK copy.
const sdk = fileURLToPath(new URL('../scanner/node_modules/@stellar/stellar-sdk', import.meta.url));

export default defineConfig({
  base: './',
  resolve: { alias: { '@stellar/stellar-sdk': sdk } },
  server: { fs: { allow: ['..'] } },
  build: { outDir: 'dist', target: 'es2022' },
});
