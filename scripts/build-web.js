'use strict';

/**
 * Bundles SuperDex's pure-BigInt Hybrid CLOB + AMM + Multi-Hop engine and Zero-Backend
 * Ed25519 Client SDK into `web/superdex-browser.js` for the serverless static trading terminal.
 *
 * Uses `esbuild` (devDependency) with `--platform=browser`, zero Node polyfills.
 */

const fs = require('fs');
const path = require('path');
const esbuild = require('esbuild');

function buildWebBundle({ rootDir = path.resolve(__dirname, '..') } = {}) {
  const entryFile = path.join(rootDir, 'sdk', 'browser-entry.js');
  const outFile = path.join(rootDir, 'web', 'superdex-browser.js');
  fs.mkdirSync(path.dirname(outFile), { recursive: true });

  esbuild.buildSync({
    entryPoints: [entryFile],
    bundle: true,
    minify: true,
    platform: 'browser',
    target: 'es2020',
    format: 'iife',
    globalName: 'SuperDexSDK',
    inject: [path.join(rootDir, 'sdk', 'browser-buffer.js')],
    alias: {
      crypto: path.join(rootDir, 'sdk', 'browser-crypto.js'),
    },
    outfile: outFile,
    logLevel: 'silent',
  });

  const bytes = fs.statSync(outFile).size;
  return { outFile, bytes, kb: Math.round((bytes / 1024) * 10) / 10 };
}

if (require.main === module) {
  const info = buildWebBundle();
  console.log(`Built serverless browser SDK bundle -> ${info.outFile} (${info.kb} KiB, zero Node polyfills)`);
}

module.exports = { buildWebBundle };
