#!/usr/bin/env node
'use strict';

/**
 * SuperDex Zero-Dependency Evernode Sashimono Bundle Packager & BSON Uploader
 *
 * Packages the sealed single-file Node-20 CJS contract (`dist/index.js`), stamped
 * `dist/superdex.config.json`, hardened `hp.cfg.override`, and `install.sh` (`0o755`)
 * into a byte-deterministic ZIP archive (`dist/superdex-sashimono-bundle.zip`) compatible
 * with Sashimono's `/usr/bin/unzip` and BSON bootstrap upload protocol.
 *
 * Usage:
 *   node deploy/testnet/sashimono-bundle.js [--config config/superdex.config.testnet.json] [--verify-unzip]
 *   SUPERDEX_OWNER_PRIV_HEX=<hex> node deploy/testnet/sashimono-bundle.js --upload wss://<host>:<port> [--contract-id <uuid>] [--node-pubkey <ed...>]
 */

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
const { spawnSync } = require('child_process');

const { buildContract } = require('../../scripts/build-contract');
const { buildWebBundle } = require('../../scripts/build-web');

const ROOT = path.resolve(__dirname, '..', '..');
const HPCORE_066_IMAGE = 'ghcr.io/evrpanel/hpcore:0.6.6-ubt.24-njs.20';
const SASHIMONO_FALLBACK_IMAGE = 'docker.io/evernode/sashimono:hp.latest-ubt.20.04-njs.20';

function resolveLocalHpcoreImage() {
  if (process.env.SUPERDEX_SASHIMONO_IMAGE) return process.env.SUPERDEX_SASHIMONO_IMAGE;
  for (const bin of ['podman', 'docker']) {
    const chk = spawnSync(bin, ['image', 'exists', HPCORE_066_IMAGE], { stdio: 'ignore' });
    if (chk.status === 0) return HPCORE_066_IMAGE;
    const chkLegacy = spawnSync(bin, ['image', 'exists', SASHIMONO_FALLBACK_IMAGE], { stdio: 'ignore' });
    if (chkLegacy.status === 0) return SASHIMONO_FALLBACK_IMAGE;
  }
  return HPCORE_066_IMAGE;
}

const SASHIMONO_IMAGE = resolveLocalHpcoreImage();

// ---------------------------------------------------------------------------
// 1. Deterministic Zero-Dependency ZIP Builder (DEFLATE + CRC32 + Unix Mode)
// ---------------------------------------------------------------------------
const CRC_TABLE = new Uint32Array(256);
for (let i = 0; i < 256; i++) {
  let c = i;
  for (let k = 0; k < 8; k++) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
  CRC_TABLE[i] = c >>> 0;
}

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

function buildDeterministicZip(entries) {
  const sorted = (entries || [])
    .map((e) => ({
      name: String(e.name || '').replace(/^\/+/, '').replace(/\\/g, '/'),
      data: Buffer.isBuffer(e.data) ? e.data : Buffer.from(String(e.data ?? ''), 'utf8'),
      mode: Number(e.mode ?? 0o644),
    }))
    .filter((e) => e.name.length > 0)
    .sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));

  const localParts = [];
  const centralParts = [];
  let offset = 0;

  // Fixed DOS timestamp (2026-01-01 00:00:00) for byte-identical deterministic archives
  const dosTime = 0x0000;
  const dosDate = ((2026 - 1980) << 9) | (1 << 5) | 1;

  for (const entry of sorted) {
    const nameBuf = Buffer.from(entry.name, 'utf8');
    const uncompressed = entry.data;
    const compressed = zlib.deflateRawSync(uncompressed, { level: 6 });
    const useDeflate = compressed.length < uncompressed.length;
    const payload = useDeflate ? compressed : uncompressed;
    const method = useDeflate ? 8 : 0;
    const crc = crc32(uncompressed);

    const lfh = Buffer.alloc(30);
    lfh.writeUInt32LE(0x04034b50, 0);
    lfh.writeUInt16LE(20, 4);
    lfh.writeUInt16LE(0x0800, 6);
    lfh.writeUInt16LE(method, 8);
    lfh.writeUInt16LE(dosTime, 10);
    lfh.writeUInt16LE(dosDate, 12);
    lfh.writeUInt32LE(crc, 14);
    lfh.writeUInt32LE(payload.length, 18);
    lfh.writeUInt32LE(uncompressed.length, 22);
    lfh.writeUInt16LE(nameBuf.length, 26);
    lfh.writeUInt16LE(0, 28);
    localParts.push(lfh, nameBuf, payload);

    const cdh = Buffer.alloc(46);
    cdh.writeUInt32LE(0x02014b50, 0);
    cdh.writeUInt16LE((3 << 8) | 20, 4);
    cdh.writeUInt16LE(20, 6);
    cdh.writeUInt16LE(0x0800, 8);
    cdh.writeUInt16LE(method, 10);
    cdh.writeUInt16LE(dosTime, 12);
    cdh.writeUInt16LE(dosDate, 14);
    cdh.writeUInt32LE(crc, 16);
    cdh.writeUInt32LE(payload.length, 20);
    cdh.writeUInt32LE(uncompressed.length, 24);
    cdh.writeUInt16LE(nameBuf.length, 28);
    cdh.writeUInt16LE(0, 30);
    cdh.writeUInt16LE(0, 32);
    cdh.writeUInt16LE(0, 34);
    cdh.writeUInt16LE(0, 36);
    const unixAttr = ((0o100000 | (entry.mode & 0o777)) << 16) >>> 0;
    cdh.writeUInt32LE(unixAttr, 38);
    cdh.writeUInt32LE(offset, 42);
    centralParts.push(cdh, nameBuf);
    offset += lfh.length + nameBuf.length + payload.length;
  }

  const centralDir = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(sorted.length, 8);
  eocd.writeUInt16LE(sorted.length, 10);
  eocd.writeUInt32LE(centralDir.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);
  return Buffer.concat([...localParts, centralDir, eocd]);
}

// ---------------------------------------------------------------------------
// 2. Minimal Zero-Dependency BSON Encoder/Decoder for Sashimono Bootstrap Upload
// ---------------------------------------------------------------------------
function encodeBsonUploadDocument(zipBuffer) {
  const parts = [];
  // Field 1: type = "upload" (0x02 UTF-8 string)
  const typeVal = Buffer.from('upload\0', 'utf8');
  const typeLen = Buffer.alloc(4);
  typeLen.writeInt32LE(typeVal.length, 0);
  parts.push(Buffer.from([0x02]), Buffer.from('type\0', 'utf8'), typeLen, typeVal);

  // Field 2: content = Binary(subtype 0x00, zipBuffer) (0x05 binary)
  const binLen = Buffer.alloc(4);
  binLen.writeInt32LE(zipBuffer.length, 0);
  parts.push(Buffer.from([0x05]), Buffer.from('content\0', 'utf8'), binLen, Buffer.from([0x00]), zipBuffer);

  const body = Buffer.concat(parts);
  const total = Buffer.alloc(4);
  total.writeInt32LE(4 + body.length + 1, 0);
  return Buffer.concat([total, body, Buffer.from([0x00])]);
}

function decodeFlatBsonDocument(buf) {
  const b = Buffer.isBuffer(buf) ? buf : Buffer.from(buf);
  const docLen = b.readInt32LE(0);
  if (docLen !== b.length || b[b.length - 1] !== 0x00) {
    throw new Error(`Invalid BSON document framing (declared=${docLen}, actual=${b.length})`);
  }
  const out = {};
  let off = 4;
  while (off < b.length - 1) {
    const type = b[off++];
    const nul = b.indexOf(0x00, off);
    if (nul === -1) throw new Error('Unterminated BSON field name');
    const key = b.subarray(off, nul).toString('utf8');
    off = nul + 1;
    if (type === 0x02) {
      const len = b.readInt32LE(off);
      off += 4;
      out[key] = b.subarray(off, off + len - 1).toString('utf8');
      off += len;
    } else if (type === 0x05) {
      const len = b.readInt32LE(off);
      off += 4;
      off += 1; // subtype
      out[key] = Buffer.from(b.subarray(off, off + len));
      off += len;
    } else if (type === 0x08) {
      out[key] = b[off++] !== 0;
    } else if (type === 0x10) {
      out[key] = b.readInt32LE(off);
      off += 4;
    } else if (type === 0x12) {
      out[key] = b.readBigInt64LE(off);
      off += 8;
    } else if (type === 0x01) {
      out[key] = b.readDoubleLE(off);
      off += 8;
    } else if (type === 0x0a) {
      out[key] = null;
    } else if (type === 0x03 || type === 0x04) {
      const subLen = b.readInt32LE(off);
      out[key] = decodeFlatBsonDocument(b.subarray(off, off + subLen));
      off += subLen;
    } else {
      throw new Error(`Unsupported BSON type 0x${type.toString(16)} for key "${key}"`);
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// 3. Sashimono Bundle Packager + Container `/usr/bin/unzip -t` Verification
// ---------------------------------------------------------------------------
function collectWebFilesRecursive(baseDir, relPrefix = '') {
  const entries = [];
  if (!fs.existsSync(baseDir)) return entries;
  for (const item of fs.readdirSync(baseDir, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : 1))) {
    const full = path.join(baseDir, item.name);
    const rel = relPrefix ? `${relPrefix}/${item.name}` : item.name;
    if (item.isDirectory()) {
      entries.push(...collectWebFilesRecursive(full, rel));
    } else if (item.isFile()) {
      entries.push({ name: `.superdex-web/web/${rel}`, data: fs.readFileSync(full), mode: 0o644 });
    }
  }
  return entries;
}

function buildSashimonoBundle({
  rootDir = ROOT,
  configPath = null,
  configOverrides = {},
  unl = null,
  knownPeers = null,
  roundtime = null,
  thresholdPct = null,
  consensusMode = null,
  nplMode = null,
  outDir = null,
  outZipPath = null,
  verifyUnzip = false,
  keyDirEnv = null,
  includeWebTerminal = null,
  clusterWebMeta = null,
} = {}) {
  let fileConfig = {};
  if (configPath) {
    fileConfig = JSON.parse(fs.readFileSync(path.resolve(configPath), 'utf8'));
  }

  const built = buildContract({
    rootDir,
    outDir: outDir || path.join(rootDir, 'dist'),
    configOverrides: { ...fileConfig, ...configOverrides },
  });

  const hpOverride = JSON.parse(fs.readFileSync(path.join(rootDir, 'config', 'hp.cfg.override'), 'utf8'));
  hpOverride.contract = {
    ...hpOverride.contract,
    bin_path: '/usr/bin/node',
    bin_args: 'index.js',
    environment: {
      ...(keyDirEnv ? { SUPERDEX_KEY_DIR: keyDirEnv } : {}),
      SUPERDEX_CACHE_DIR: '/contract/cache',
    },
    consensus: {
      ...hpOverride.contract.consensus,
      ...(consensusMode ? { mode: consensusMode } : {}),
      ...(roundtime ? { roundtime: Number(roundtime) } : {}),
      ...(thresholdPct ? { threshold: Number(thresholdPct) } : {}),
    },
    ...(nplMode ? { npl: { ...hpOverride.contract.npl, mode: nplMode } } : {}),
  };
  if (Array.isArray(unl) && unl.length > 0) {
    hpOverride.contract.unl = [...unl].sort();
  }
  if (Array.isArray(knownPeers) && knownPeers.length > 0) {
    hpOverride.mesh = { ...hpOverride.mesh, known_peers: knownPeers };
  }

  const bundleWeb = includeWebTerminal !== null ? Boolean(includeWebTerminal) : Boolean(clusterWebMeta);
  const installLines = [
    '#!/bin/sh',
    'set -e',
    'mkdir -p -m 700 /contract/keys /contract/cache',
    'if [ -d /var/tmp ] && [ -w /var/tmp ]; then mkdir -p -m 700 /var/tmp/superdex-keys || true; fi',
  ];
  if (bundleWeb) {
    installLines.push(
      'if [ -f ./.superdex-web/sashimono-web-daemon.js ]; then',
      '  mkdir -p /contract/web-terminal /contract/cache',
      '  if [ -f /contract/web-terminal/web-daemon.pid ]; then OLD_PID=$(cat /contract/web-terminal/web-daemon.pid 2>/dev/null || true); if [ -n "$OLD_PID" ]; then kill "$OLD_PID" 2>/dev/null || true; fi; rm -f /contract/web-terminal/web-daemon.pid; fi',
      '  cp -r ./.superdex-web/* /contract/web-terminal/',
      '  if [ -x /bin/bash ]; then',
      '    /bin/bash -c \'cd /contract/web-terminal && if [ -d /proc/$$/fd ]; then for p in /proc/$$/fd/*; do fd=${p##*/}; case "$fd" in ""|*[!0-9]*) continue ;; esac; [ "$fd" -gt 2 ] && eval "exec ${fd}>&-" 2>/dev/null || true; done; else for ((fd=3; fd<128; fd++)); do eval "exec ${fd}>&-" 2>/dev/null || true; done; fi; if [ -x /usr/bin/setsid ]; then /usr/bin/setsid /usr/bin/node /contract/web-terminal/sashimono-web-daemon.js >>/contract/cache/web-daemon.log 2>&1 </dev/null & else nohup /usr/bin/node /contract/web-terminal/sashimono-web-daemon.js >>/contract/cache/web-daemon.log 2>&1 </dev/null & fi; echo $! > /contract/web-terminal/web-daemon.pid\'',
      '  else',
      '    sh -c \'cd /contract/web-terminal && for fd in 3 4 5 6 7 8 9; do eval "exec ${fd}>&-" 2>/dev/null || true; done; if [ -x /usr/bin/setsid ]; then /usr/bin/setsid /usr/bin/node /contract/web-terminal/sashimono-web-daemon.js >>/contract/cache/web-daemon.log 2>&1 </dev/null & else nohup /usr/bin/node /contract/web-terminal/sashimono-web-daemon.js >>/contract/cache/web-daemon.log 2>&1 </dev/null & fi; echo $! > /contract/web-terminal/web-daemon.pid\'',
      '  fi',
      'fi'
    );
  }
  installLines.push('exit 0', '');
  const installSh = installLines.join('\n');

  const zipEntries = [
    { name: 'index.js', data: fs.readFileSync(built.bundleFile), mode: 0o644 },
    { name: 'superdex.config.json', data: fs.readFileSync(path.join(built.outDir, 'superdex.config.json')), mode: 0o644 },
    { name: 'hp.cfg.override', data: Buffer.from(JSON.stringify(hpOverride, null, 2) + '\n', 'utf8'), mode: 0o644 },
    { name: 'install.sh', data: Buffer.from(installSh, 'utf8'), mode: 0o755 },
  ];

  if (bundleWeb) {
    const webDir = path.join(rootDir, 'web');
    if (!fs.existsSync(path.join(webDir, 'superdex-browser.js'))) {
      buildWebBundle({ rootDir });
    }
    const daemonSrc = path.join(rootDir, 'deploy', 'sashimono-web-daemon.js');
    if (!fs.existsSync(daemonSrc)) {
      throw new Error(`Missing embedded web daemon source: ${daemonSrc}`);
    }
    const { operatorToken: _neverPackPlaintext, ...safeMeta } = clusterWebMeta || {};
    zipEntries.push(
      { name: '.superdex-web/sashimono-web-daemon.js', data: fs.readFileSync(daemonSrc), mode: 0o755 },
      { name: '.superdex-web/cluster-web.json', data: Buffer.from(JSON.stringify(safeMeta, null, 2) + '\n', 'utf8'), mode: 0o644 },
      ...collectWebFilesRecursive(webDir)
    );
  }

  const zipBuffer = buildDeterministicZip(zipEntries);

  const zipPath = outZipPath || path.join(built.outDir, 'superdex-sashimono-bundle.zip');
  fs.mkdirSync(path.dirname(zipPath), { recursive: true });
  fs.writeFileSync(zipPath, zipBuffer);
  const zipSha256 = crypto.createHash('sha256').update(zipBuffer).digest('hex');

  let unzipVerified = false;
  if (verifyUnzip) {
    const runtime = spawnSync('podman', ['--version'], { stdio: 'ignore' }).status === 0 ? 'podman' : 'docker';
    const res = spawnSync(
      runtime,
      [
        'run', '--rm', '--security-opt', 'label=disable',
        '--entrypoint', '/usr/bin/unzip',
        '-v', `${path.dirname(zipPath)}:/bundle:ro`,
        SASHIMONO_IMAGE,
        '-t', `/bundle/${path.basename(zipPath)}`,
      ],
      { encoding: 'utf8' }
    );
    if (res.status !== 0 || !String(res.stdout || '').includes('No errors detected')) {
      throw new Error(`Sashimono /usr/bin/unzip -t failed: ${res.stdout || ''}${res.stderr || ''}`);
    }
    unzipVerified = true;
  }

  return {
    zipPath,
    zipBuffer,
    zipKb: Math.round(zipBuffer.length / 1024),
    zipSha256,
    codeHash: built.codeHash,
    bundleFile: built.bundleFile,
    outDir: built.outDir,
    unzipVerified,
  };
}

// ---------------------------------------------------------------------------
// 4. Live Evernode Sashimono BSON Bootstrap Uploader
// ---------------------------------------------------------------------------
async function uploadSashimonoBundle({
  wsUrl,
  ownerPrivateKeyHex,
  zipBuffer,
  contractId = null,
  nodePubKey = null,
  timeoutMs = 45000,
}) {
  const HotPocket = require('hotpocket-js-client');
  const prevTls = process.env.NODE_TLS_REJECT_UNAUTHORIZED;
  if (nodePubKey) process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
  let client;
  let ok;
  try {
    const hpKeys = await HotPocket.generateKeys(ownerPrivateKeyHex);
    client = await HotPocket.createClient([wsUrl], hpKeys, {
      protocol: HotPocket.protocols.bson,
      connectionTimeoutMs: 15000,
      ...(contractId ? { contractId } : {}),
      ...(nodePubKey ? { trustedServerKeys: [nodePubKey] } : {}),
    });
    ok = await client.connect();
  } finally {
    if (prevTls === undefined) delete process.env.NODE_TLS_REJECT_UNAUTHORIZED;
    else process.env.NODE_TLS_REJECT_UNAUTHORIZED = prevTls;
  }
  if (!ok) throw new Error(`Failed to connect to Sashimono bootstrap contract at ${wsUrl}`);

  try {
    return await new Promise(async (resolve, reject) => {
      let settled = false;
      let accepted = false;
      let postAcceptTimer = null;
      const done = (err, val) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        if (postAcceptTimer) clearTimeout(postAcceptTimer);
        if (err) reject(err);
        else resolve(val);
      };
      const timer = setTimeout(() => done(new Error(`Upload timed out after ${timeoutMs}ms`)), timeoutMs);

      client.on(HotPocket.events.unlChange, () => {
        if (accepted) done(null, { type: 'uploadResult', status: 'ok', via: 'unlChange' });
      });

      client.on(HotPocket.events.contractOutput, (res) => {
        for (const out of res.outputs || []) {
          try {
            const parsed = Buffer.isBuffer(out) || out instanceof Uint8Array ? decodeFlatBsonDocument(out) : out;
            if (parsed && parsed.type === 'uploadResult') {
              if (parsed.status === 'ok') return done(null, parsed);
              return done(new Error(`Sashimono upload rejected: ${JSON.stringify(parsed)}`));
            }
          } catch {
            // ignore unrelated output
          }
        }
      });

      try {
        const bsonDoc = encodeBsonUploadDocument(zipBuffer);
        const sub = await client.submitContractInput(bsonDoc, null, 10, true);
        const st = await sub.submissionStatus;
        if (st?.status !== 'accepted') {
          return done(new Error(`Bootstrap input rejected: ${JSON.stringify(st)}`));
        }
        accepted = true;
        postAcceptTimer = setTimeout(
          () => done(null, { type: 'uploadResult', status: 'accepted_transitioning' }),
          18000
        );
      } catch (err) {
        done(err);
      }
    });
  } finally {
    await client.close().catch(() => {});
  }
}

function parseCli(argv) {
  const opts = { config: null, verifyUnzip: false, upload: null, contractId: null, nodePubKey: null };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--config' && argv[i + 1]) opts.config = argv[++i];
    else if (a === '--verify-unzip') opts.verifyUnzip = true;
    else if (a === '--upload' && argv[i + 1]) opts.upload = argv[++i];
    else if (a === '--contract-id' && argv[i + 1]) opts.contractId = argv[++i];
    else if (a === '--node-pubkey' && argv[i + 1]) opts.nodePubKey = argv[++i];
  }
  return opts;
}

if (require.main === module) {
  (async () => {
    const opts = parseCli(process.argv.slice(2));
    const res = buildSashimonoBundle({
      configPath: opts.config,
      verifyUnzip: opts.verifyUnzip,
    });
    console.log(`Built Evernode Sashimono bundle -> ${res.zipPath}`);
    console.log(`  ZIP Size     : ${res.zipKb} KiB (sha256=${res.zipSha256.slice(0, 16)}...)`);
    console.log(`  Code SHA-256 : ${res.codeHash}`);
    console.log(`  Unzip Check  : ${res.unzipVerified ? 'PASS (verified inside Sashimono /usr/bin/unzip)' : 'skipped'}`);

    if (opts.upload) {
      const ownerPriv = process.env.SUPERDEX_OWNER_PRIV_HEX;
      if (!ownerPriv) throw new Error('Set SUPERDEX_OWNER_PRIV_HEX to upload bundle to Sashimono');
      console.log(`Uploading bundle to ${opts.upload}...`);
      const up = await uploadSashimonoBundle({
        wsUrl: opts.upload,
        ownerPrivateKeyHex: ownerPriv,
        zipBuffer: res.zipBuffer,
        contractId: opts.contractId,
        nodePubKey: opts.nodePubKey,
      });
      console.log(`Upload result: ${JSON.stringify(up)}`);
    }
  })().catch((err) => {
    console.error('sashimono-bundle failed:', err.message);
    process.exit(1);
  });
}

module.exports = {
  crc32,
  buildDeterministicZip,
  encodeBsonUploadDocument,
  decodeFlatBsonDocument,
  buildSashimonoBundle,
  uploadSashimonoBundle,
};
