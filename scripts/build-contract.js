'use strict';

/**
 * Single-file Node-20 CommonJS sealed HotPocket contract packager for SuperDex.
 *
 * Uses `esbuild` (devDependency) to bundle `src/index.js` + `@noble/curves` +
 * `hotpocket-nodejs-contract` into ONE self-contained `dist/index.js` compatible
 * with Sashimono's `Node.js v20.4.0` (zero `node_modules/`, zero `.wasm`/`.node` bloat),
 * stamps its SHA-256 `expectedCodeHash` into `dist/superdex.config.json`, writes
 * hardened `dist/hp.cfg.override`, and self-verifies the seal.
 */

const fs = require('fs');
const path = require('path');
const esbuild = require('esbuild');
const { computeSrcCodeHash, verifySealedCodeHash } = require('../src/bridge/mesh-bridge');

function buildContract({
  rootDir = path.resolve(__dirname, '..'),
  outDir = null,
  configInputPath = null,
  configOverrides = null,
} = {}) {
  const targetDir = outDir ? path.resolve(outDir) : path.join(rootDir, 'dist');
  fs.rmSync(targetDir, { recursive: true, force: true });
  fs.mkdirSync(targetDir, { recursive: true });

  const bundleFile = path.join(targetDir, 'index.js');

  // 1. Bundle into a single pure-JS Node-20 CJS file (resolves @noble/curves ESM cleanly on Node v20.4.0!)
  esbuild.buildSync({
    entryPoints: [path.join(rootDir, 'src', 'index.js')],
    bundle: true,
    platform: 'node',
    target: 'node20',
    format: 'cjs',
    outfile: bundleFile,
    logLevel: 'silent',
  });

  // 2. Write hardened dist/hp.cfg.override pointing bin_args to index.js
  const hpCfg = JSON.parse(fs.readFileSync(path.join(rootDir, 'config', 'hp.cfg.override'), 'utf8'));
  hpCfg.contract.bin_args = 'index.js';
  fs.writeFileSync(path.join(targetDir, 'hp.cfg.override'), JSON.stringify(hpCfg, null, 2) + '\n');

  // 3. Compute deterministic SHA-256 seal over dist/index.js and stamp into dist/superdex.config.json
  const codeHash = computeSrcCodeHash(targetDir, bundleFile);
  const cfgPath = configInputPath || (
    fs.existsSync(path.join(rootDir, 'superdex.config.json'))
      ? path.join(rootDir, 'superdex.config.json')
      : path.join(rootDir, 'config', 'superdex.config.example.json')
  );
  const superdexCfg = {
    ...JSON.parse(fs.readFileSync(cfgPath, 'utf8')),
    ...(configOverrides || {}),
    expectedCodeHash: codeHash,
  };
  fs.writeFileSync(path.join(targetDir, 'superdex.config.json'), JSON.stringify(superdexCfg, null, 2) + '\n');

  // 4. Self-verify the seal immediately
  verifySealedCodeHash(targetDir, codeHash, bundleFile);

  const bytes = fs.statSync(bundleFile).size;
  return {
    outDir: targetDir,
    bundleFile,
    codeHash,
    totalKb: Math.round(bytes / 1024),
  };
}

if (require.main === module) {
  const args = process.argv.slice(2);
  let outDir = null;
  let configInputPath = null;
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--out' && args[i + 1]) outDir = args[++i];
    else if (args[i] === '--config' && args[i + 1]) configInputPath = args[++i];
  }
  const info = buildContract({ outDir, configInputPath });
  console.log(`Built sealed Node-20 CJS SuperDex contract -> ${info.outDir}`);
  console.log(`  Bundle       : dist/index.js (${info.totalKb} KiB single-file, zero node_modules/)`);
  console.log(`  Code SHA-256 : ${info.codeHash}`);
}

module.exports = { buildContract };
