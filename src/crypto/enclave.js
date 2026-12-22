'use strict';

/**
 * SuperDex Zero-Dependency Safe Enclave & hpcore-0.6.6 Security Module
 *
 * Bridges SuperDex's dynamic threshold key shares (`btc-schnorr.json`, `ed25519.json`,
 * `l1-signer.json`) and deployment tooling with `evrpanel/sashimono` Safe Enclave hosts:
 *
 * 1. AES-256-GCM + HKDF-SHA256 envelope encryption backed by Docker Swarm's in-RAM
 *    `/run/secrets/superdex_kek` wrapping key (rejects 1st-boot `placeholder-only`).
 * 2. Exact zero-dependency libsodium `crypto_box_seal` / `crypto_box_seal_open`
 *    (Ed25519->X25519 + Blake2b-192 + HSalsa20 + XSalsa20-Poly1305) compatible with
 *    `evrpanel/sashimono/dependencies/swarm_autolock.py` (`swmkey_instanceKey.txt`).
 * 3. RSA-PSS Integrity Check & pinned AppArmor/Yama/TEE host attestation verifier
 *    matching `evrpanel/sashimono/docs/host-hardening.md` (version=3.1).
 * 4. Sashimono image-tag settings builder (`--seclevel--high`, `--sec--superdex_kek`,
 *    `--vol--keys`, `--extend--all`) and node-local `/run/secrets/superdex_rpc` loader.
 */

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { ed25519, x25519 } = require('@noble/curves/ed25519.js');
const { blake2b } = require('@noble/hashes/blake2.js');

const DEFAULT_KEK_PATH = '/run/secrets/superdex_kek';
const DEFAULT_RPC_SECRETS_PATH = '/run/secrets/superdex_rpc';
const PLACEHOLDER_SECRET = 'placeholder-only';
const ENVELOPE_AAD_PREFIX = 'superdex-safe-enclave-v1:';
const ENVELOPE_ALG = 'AES-256-GCM-HKDF-SHA256';
const DEFAULT_SAFE_ENCLAVE_IMAGE = 'ghcr.io/evrpanel/hpcore:0.6.6-ubt.24-njs.20';

function getDefaultRamKekPath() {
  if (process.env.SUPERDEX_RAM_KEK_FILE) return process.env.SUPERDEX_RAM_KEK_FILE;
  const uid = typeof process.getuid === 'function' ? process.getuid() : 0;
  return `/dev/shm/superdex_kek_${uid}`;
}

function decodeMountInfoOctal(str) {
  return String(str || '').replace(/\\([0-7]{3})/g, (_, oct) => String.fromCharCode(parseInt(oct, 8)));
}

function inspectPathMountInfo(targetPath, mountInfoText = null) {
  if (!targetPath) return null;
  let text = mountInfoText;
  if (text === null || text === undefined) {
    try {
      if (!fs.existsSync('/proc/self/mountinfo')) return null;
      text = fs.readFileSync('/proc/self/mountinfo', 'utf8');
    } catch {
      return null;
    }
  }
  const abs = path.resolve(String(targetPath));
  let best = null;
  for (const rawLine of String(text).split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const sepIdx = line.indexOf(' - ');
    if (sepIdx === -1) continue;
    const left = line.slice(0, sepIdx).split(' ');
    const right = line.slice(sepIdx + 3).split(' ');
    if (left.length < 5 || right.length < 2) continue;
    const mountPoint = decodeMountInfoOctal(left[4]);
    const fsType = right[0];
    const mountSource = decodeMountInfoOctal(right[1]);
    const matches =
      mountPoint === '/' ||
      abs === mountPoint ||
      abs.startsWith(mountPoint.endsWith('/') ? mountPoint : `${mountPoint}/`);
    if (matches && (!best || mountPoint.length > best.mountPoint.length)) {
      best = { mountPoint, fsType, mountSource };
    }
  }
  return best;
}

function isIsolatedKeysDirectory(keyDir, { mountInfoText = null } = {}) {
  if (!keyDir) return { isolated: false, mountPoint: null, fsType: null };
  const resolved = path.resolve(String(keyDir));
  const mi = inspectPathMountInfo(resolved, mountInfoText);
  if (resolved === '/keys' || resolved.startsWith('/keys/')) {
    return {
      isolated: true,
      mountPoint: mi?.mountPoint || '/keys',
      fsType: mi?.fsType || null,
    };
  }
  const mp = mi?.mountPoint || null;
  const outsideContract =
    resolved !== '/contract' &&
    !resolved.startsWith('/contract/') &&
    Boolean(mp) &&
    mp !== '/' &&
    mp !== '/contract' &&
    !mp.startsWith('/contract/');
  const subKeyRoot = mp ? path.join(mp, 'superdex-keys') : null;
  const subTmpKeyRoot = mp ? path.join(mp, 'tmp', 'superdex-keys') : null;
  const isolated = Boolean(
    outsideContract &&
    (
      mp === '/var/tmp' ||
      mp === '/keys' ||
      (mp === '/var' && (resolved === '/var/tmp/superdex-keys' || resolved.startsWith('/var/tmp/superdex-keys/'))) ||
      (subKeyRoot && (resolved === subKeyRoot || resolved.startsWith(`${subKeyRoot}/`))) ||
      (subTmpKeyRoot && (resolved === subTmpKeyRoot || resolved.startsWith(`${subTmpKeyRoot}/`)))
    )
  );
  return {
    isolated,
    mountPoint: mp,
    fsType: mi?.fsType || null,
  };
}

function isVerifiedRamTmpfsPath(filePath, { mountInfoText = null, allowNonTmpfsForTest = false } = {}) {
  if (allowNonTmpfsForTest === true) return true;
  if (!filePath) return false;
  const mi = inspectPathMountInfo(path.dirname(path.resolve(String(filePath))), mountInfoText);
  return Boolean(mi && String(mi.fsType || '').toLowerCase() === 'tmpfs');
}

function readSashimonoEnvVars(stateDir = null) {
  const merged = {};
  const candidates = ['/contract/env.vars'];
  if (stateDir) {
    const marker = `${path.sep}contract_fs${path.sep}`;
    const root = String(stateDir).includes(marker)
      ? String(stateDir).split(marker)[0]
      : path.resolve(String(stateDir), '..');
    const candidate = path.join(root, 'env.vars');
    if (!candidates.includes(candidate)) candidates.unshift(candidate);
  }
  for (const envFile of candidates) {
    try {
      if (!fs.existsSync(envFile)) continue;
      const text = fs.readFileSync(envFile, 'utf8');
      for (const rawLine of text.split(/\r?\n/)) {
        const line = rawLine.trim();
        if (!line || line.startsWith('#')) continue;
        const clean = line.startsWith('export ') ? line.slice(7).trim() : line;
        const eq = clean.indexOf('=');
        if (eq <= 0) continue;
        const key = clean.slice(0, eq).trim();
        let val = clean.slice(eq + 1).trim();
        if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
          val = val.slice(1, -1);
        }
        if (key && !(key in merged)) merged[key] = val;
      }
    } catch {
      // best effort
    }
  }
  for (const [k, v] of Object.entries(process.env)) {
    if (v !== undefined) merged[k] = v;
  }
  return merged;
}

// Pinned known-good AppArmor profile SHA-256 hashes from evrpanel/sashimono docs/host-hardening.md (version=3.1)
const KNOWN_APPARMOR_PROFILE_HASHES = {
  api: [
    '1d27f157e9c4392d01b7be53d2cebb0284ee150713c35c9da6a2de09cce98abd', // Ubuntu 24.04 (abi <abi/4.0>)
    '5927e72241850528194827689f159e05e6f6ef581dd6553a95677dce48b21365', // Ubuntu 20.04 (legacy 2.13)
  ],
  ssh: [
    '18f86ef8bb923cb2d5fdf2d1ab474fcd39cdece960d5cb9c635708199753d0a2', // Ubuntu 24.04 (abi <abi/4.0>)
    '491b67f087b3e51a1fc5db39be4ccd606eb49070dfbddc6a665ad496454c6c29', // Ubuntu 20.04 (legacy 2.13)
  ],
};

// Reserved host-managed env keys from evrpanel/sashimono docs/image-tag-settings.md (Section 4)
const RESERVED_SASHIMONO_ENV_KEYS = new Set([
  'IMAGE_DIGEST',
  'HOST_DOMAIN_ADDRESS',
  'XAHAU_NODE',
  'CUSTOM_DOMAIN_ADDRESS',
  'INSTANCE_PUBKEY',
  'RAM_QUOTA',
  'RAM_QUOTA_BYTES',
  'DISK_QUOTA',
  'DISK_QUOTA_BYTES',
  'DISK_USED',
  'DISK_USED_BYTES',
  'DISK_FREE',
  'DISK_FREE_BYTES',
  'EXTERNAL_PEER_PORT',
  'INTERNAL_PEER_PORT',
  'EXTERNAL_USER_PORT',
  'INTERNAL_USER_PORT',
  'EXTERNAL_GPTCP1_PORT',
  'INTERNAL_GPTCP1_PORT',
  'EXTERNAL_GPUDP1_PORT',
  'INTERNAL_GPUDP1_PORT',
  'EXTERNAL_GPTCP2_PORT',
  'INTERNAL_GPTCP2_PORT',
  'EXTERNAL_GPUDP2_PORT',
  'INTERNAL_GPUDP2_PORT',
  'PROXY_BLOCK_EXPLOITS',
  'INTERNAL_SECURITY_LEVEL',
  'INTERNAL_SWARMUNLOCK_API',
]);

// ---------------------------------------------------------------------------
// 1. Swarm Secret KEK Loader & AES-256-GCM + HKDF-SHA256 Envelope Encryption
// ---------------------------------------------------------------------------
function decodeKekMaterial(rawTextOrBuf) {
  if (Buffer.isBuffer(rawTextOrBuf) || rawTextOrBuf instanceof Uint8Array) {
    const rawBuf = Buffer.from(rawTextOrBuf);
    const asText = rawBuf.toString('utf8').trim();
    if (!asText || asText === PLACEHOLDER_SECRET) {
      return { status: asText === PLACEHOLDER_SECRET ? 'placeholder' : 'empty', key: null };
    }
    // Check if the buffer contains ASCII hex/base64 text or raw binary bytes
    if (/^[0-9a-fA-F]{64,128}$/.test(asText) && asText.length % 2 === 0) {
      return { status: 'ok', key: Buffer.from(asText, 'hex') };
    }
    if (/^[A-Za-z0-9+/=_-]{43,128}$/.test(asText)) {
      const b64 = Buffer.from(asText.replace(/-/g, '+').replace(/_/g, '/'), 'base64');
      if (b64.length >= 32) return { status: 'ok', key: b64 };
    }
    if (rawBuf.length >= 32) {
      return { status: 'ok', key: rawBuf };
    }
    return { status: 'weak', key: null };
  }

  const trimmed = String(rawTextOrBuf || '').trim();
  if (!trimmed) return { status: 'empty', key: null };
  if (trimmed === PLACEHOLDER_SECRET) return { status: 'placeholder', key: null };

  if (/^[0-9a-fA-F]{64,128}$/.test(trimmed) && trimmed.length % 2 === 0) {
    return { status: 'ok', key: Buffer.from(trimmed, 'hex') };
  }
  if (/^[A-Za-z0-9+/=_-]{43,128}$/.test(trimmed)) {
    const b64 = Buffer.from(trimmed.replace(/-/g, '+').replace(/_/g, '/'), 'base64');
    if (b64.length >= 32) return { status: 'ok', key: b64 };
  }
  const utf8 = Buffer.from(trimmed, 'utf8');
  if (utf8.length >= 32) return { status: 'ok', key: utf8 };
  return { status: 'weak', key: null };
}

function loadEnclaveKekWithSource(opts = {}) {
  const {
    kekPath = null,
    kekBuffer = null,
    ramKekPath = null,
    requireKek = false,
    disableRamKekFallback = false,
    mountInfoText = null,
    allowNonTmpfsForTest = false,
  } = opts;

  if (kekBuffer !== null && kekBuffer !== undefined) {
    const dec = decodeKekMaterial(kekBuffer);
    if (dec.status === 'ok' && dec.key.length >= 32) return { key: dec.key, source: 'buffer' };
    if (dec.status === 'placeholder') {
      if (requireKek) throw new Error('enclave_kek_placeholder_unrotated');
      return { key: null, source: null };
    }
    throw new Error('enclave_kek_too_weak');
  }

  // Priority 1: Docker Swarm Secret (`/run/secrets/superdex_kek` or explicit `kekPath`)
  let sawPlaceholder = false;
  const resolvedPath = kekPath || process.env.SUPERDEX_KEK_FILE || DEFAULT_KEK_PATH;
  if (fs.existsSync(resolvedPath)) {
    const raw = fs.readFileSync(resolvedPath);
    const dec = decodeKekMaterial(raw);
    raw.fill(0);
    if (dec.status === 'ok' && dec.key.length >= 32) {
      return { key: dec.key, source: 'swarm_secret' };
    }
    if (dec.status === 'placeholder') {
      sawPlaceholder = true;
    } else if (dec.status === 'weak') {
      throw new Error('enclave_kek_too_weak');
    }
  }

  // Priority 2: Verified kernel in-RAM `tmpfs` KEK (`/dev/shm/superdex_kek_<uid>` or explicit `ramKekPath`)
  const allowDefaultRamPath =
    Boolean(ramKekPath) ||
    (!kekPath && !process.env.SUPERDEX_KEK_FILE) ||
    Boolean(kekPath && path.resolve(String(kekPath)) === DEFAULT_KEK_PATH);
  if (!disableRamKekFallback && allowDefaultRamPath) {
    const resolvedRamPath = ramKekPath || getDefaultRamKekPath();
    if (fs.existsSync(resolvedRamPath)) {
      if (!isVerifiedRamTmpfsPath(resolvedRamPath, { mountInfoText, allowNonTmpfsForTest })) {
        throw new Error('enclave_ram_tmpfs_unavailable');
      }
      const rawRam = fs.readFileSync(resolvedRamPath);
      const decRam = decodeKekMaterial(rawRam);
      rawRam.fill(0);
      if (decRam.status === 'ok' && decRam.key.length >= 32) {
        return { key: decRam.key, source: 'ram_tmpfs' };
      }
      if (decRam.status === 'weak') {
        throw new Error('enclave_kek_too_weak');
      }
    }
  }

  if (requireKek) {
    throw new Error(sawPlaceholder ? 'enclave_kek_placeholder_unrotated' : 'enclave_kek_required');
  }
  return { key: null, source: null };
}

function loadEnclaveKek(opts = {}) {
  return loadEnclaveKekWithSource(opts).key;
}

function sealJsonObject(obj, kekBuf, { label = 'keyshare' } = {}) {
  if (!Buffer.isBuffer(kekBuf) || kekBuf.length < 32) {
    throw new Error('enclave_kek_too_weak');
  }
  const cleanLabel = String(label || 'keyshare');
  const salt = crypto.randomBytes(16);
  const iv = crypto.randomBytes(12);
  const aadStr = `${ENVELOPE_AAD_PREFIX}${cleanLabel}`;
  const aadBuf = Buffer.from(aadStr, 'utf8');
  const derived = Buffer.from(crypto.hkdfSync('sha256', kekBuf, salt, aadBuf, 32));
  const plainBuf = Buffer.from(JSON.stringify(obj), 'utf8');

  try {
    const cipher = crypto.createCipheriv('aes-256-gcm', derived, iv);
    cipher.setAAD(aadBuf);
    const enc = Buffer.concat([cipher.update(plainBuf), cipher.final()]);
    const tag = cipher.getAuthTag();
    return {
      version: 1,
      sealed: true,
      alg: ENVELOPE_ALG,
      label: cleanLabel,
      saltHex: salt.toString('hex'),
      ivHex: iv.toString('hex'),
      tagHex: tag.toString('hex'),
      ciphertextHex: enc.toString('hex'),
    };
  } finally {
    derived.fill(0);
    plainBuf.fill(0);
  }
}

function unsealJsonObject(envelope, kekBuf, { expectedLabel = null } = {}) {
  if (!envelope || envelope.sealed !== true || envelope.alg !== ENVELOPE_ALG) {
    throw new Error('enclave_invalid_envelope');
  }
  if (!Buffer.isBuffer(kekBuf) || kekBuf.length < 32) {
    throw new Error('enclave_kek_missing_for_sealed_share');
  }
  const label = String(envelope.label || '');
  if (expectedLabel && label !== String(expectedLabel)) {
    throw new Error('enclave_decryption_failed');
  }

  const salt = Buffer.from(String(envelope.saltHex || ''), 'hex');
  const iv = Buffer.from(String(envelope.ivHex || ''), 'hex');
  const tag = Buffer.from(String(envelope.tagHex || ''), 'hex');
  const ciphertext = Buffer.from(String(envelope.ciphertextHex || ''), 'hex');
  if (salt.length !== 16 || iv.length !== 12 || tag.length !== 16) {
    throw new Error('enclave_decryption_failed');
  }

  const aadBuf = Buffer.from(`${ENVELOPE_AAD_PREFIX}${label}`, 'utf8');
  const derived = Buffer.from(crypto.hkdfSync('sha256', kekBuf, salt, aadBuf, 32));
  let plainBuf = null;
  try {
    const decipher = crypto.createDecipheriv('aes-256-gcm', derived, iv);
    decipher.setAAD(aadBuf);
    decipher.setAuthTag(tag);
    plainBuf = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    return JSON.parse(plainBuf.toString('utf8'));
  } catch {
    throw new Error('enclave_decryption_failed');
  } finally {
    derived.fill(0);
    if (plainBuf) plainBuf.fill(0);
  }
}

function writeFileAtomic0600(filePath, contentStr) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true, mode: 0o700 });
  const tmp = `${filePath}.${process.pid}.${crypto.randomBytes(6).toString('hex')}.tmp`;
  fs.writeFileSync(tmp, contentStr, { mode: 0o600 });
  fs.chmodSync(tmp, 0o600);
  fs.renameSync(tmp, filePath);
  return filePath;
}

function writeSealedJsonAtomic(filePath, obj, enclaveOpts = {}) {
  const kek = loadEnclaveKek(enclaveOpts);
  try {
    const label = enclaveOpts.label || path.basename(filePath);
    const outObj = kek ? sealJsonObject(obj, kek, { label }) : obj;
    return writeFileAtomic0600(filePath, JSON.stringify(outObj, null, 2));
  } finally {
    if (kek) kek.fill(0);
  }
}

function readSealedJson(filePath, enclaveOpts = {}) {
  if (!fs.existsSync(filePath)) return null;
  const raw = JSON.parse(fs.readFileSync(filePath, 'utf8'));
  const expectedLabel = enclaveOpts.expectedLabel || enclaveOpts.label || path.basename(filePath);

  if (raw && raw.sealed === true) {
    const kek = loadEnclaveKek({ ...enclaveOpts, requireKek: true });
    try {
      return unsealJsonObject(raw, kek, { expectedLabel });
    } finally {
      if (kek) kek.fill(0);
    }
  }

  // Plaintext JSON on disk: reject when rejectUnsealedOnDisk is explicitly set, or auto-seal when KEK is mounted
  if (enclaveOpts.rejectUnsealedOnDisk === true) {
    throw new Error(`enclave_unsealed_plaintext_rejected:${expectedLabel}`);
  }
  const kek = loadEnclaveKek(enclaveOpts);
  try {
    if (kek && enclaveOpts.autoSealPlaintext !== false) {
      const sealed = sealJsonObject(raw, kek, { label: expectedLabel });
      writeFileAtomic0600(filePath, JSON.stringify(sealed, null, 2));
    }
    return raw;
  } finally {
    if (kek) kek.fill(0);
  }
}

function inspectKeyDirPosture(keyDir, enclaveOpts = {}) {
  let kekPresent = false;
  let kekSource = null;
  try {
    const res = loadEnclaveKekWithSource({ ...enclaveOpts, requireKek: false });
    if (res.key) {
      kekPresent = true;
      kekSource = res.source;
      res.key.fill(0);
    }
  } catch {
    kekPresent = false;
    kekSource = null;
  }

  const keyFiles = ['btc-schnorr.json', 'ed25519.json', 'l1-signer.json', 'cluster-meta.json', 'xmr-view.json'];
  let filesTotal = 0;
  let filesSealed = 0;
  if (keyDir && fs.existsSync(keyDir)) {
    for (const fname of keyFiles) {
      const full = path.join(keyDir, fname);
      if (!fs.existsSync(full)) continue;
      filesTotal += 1;
      try {
        const parsed = JSON.parse(fs.readFileSync(full, 'utf8'));
        if (parsed && parsed.sealed === true && parsed.alg === ENVELOPE_ALG) {
          filesSealed += 1;
        }
      } catch {
        // leave uncounted
      }
    }
  }

  const isoInfo = isIsolatedKeysDirectory(keyDir, {
    mountInfoText: enclaveOpts.mountInfoText ?? null,
  });
  const envVars = readSashimonoEnvVars(enclaveOpts.stateDir || null);

  return {
    kekPresent,
    kekSource,
    requireKek: Boolean(enclaveOpts.requireKek),
    isolatedKeysVolume: isoInfo.isolated,
    keyDirMountPoint: isoInfo.mountPoint,
    keyDirFsType: isoInfo.fsType,
    filesTotal,
    filesSealed,
    allSealed: filesTotal > 0 && filesSealed === filesTotal,
    securityLevel: envVars.INTERNAL_SECURITY_LEVEL || null,
  };
}

// ---------------------------------------------------------------------------
// 2. Zero-Dependency Libsodium crypto_box_seal / crypto_box_seal_open
//    (Exact XSalsa20-Poly1305 + Blake2b-192 + Ed25519->X25519 for swarm_autolock.py)
// ---------------------------------------------------------------------------
const SALSA20_SIGMA = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574]; // "expand 32-byte k"
const POLY1305_P = (1n << 130n) - 5n;

function rotl32(v, n) {
  return ((v << n) | (v >>> (32 - n))) >>> 0;
}

function salsa20Rounds(x) {
  for (let i = 0; i < 10; i++) {
    // Column round
    x[4] ^= rotl32((x[0] + x[12]) >>> 0, 7);
    x[8] ^= rotl32((x[4] + x[0]) >>> 0, 9);
    x[12] ^= rotl32((x[8] + x[4]) >>> 0, 13);
    x[0] ^= rotl32((x[12] + x[8]) >>> 0, 18);

    x[9] ^= rotl32((x[5] + x[1]) >>> 0, 7);
    x[13] ^= rotl32((x[9] + x[5]) >>> 0, 9);
    x[1] ^= rotl32((x[13] + x[9]) >>> 0, 13);
    x[5] ^= rotl32((x[1] + x[13]) >>> 0, 18);

    x[14] ^= rotl32((x[10] + x[6]) >>> 0, 7);
    x[2] ^= rotl32((x[14] + x[10]) >>> 0, 9);
    x[6] ^= rotl32((x[2] + x[14]) >>> 0, 13);
    x[10] ^= rotl32((x[6] + x[2]) >>> 0, 18);

    x[3] ^= rotl32((x[15] + x[11]) >>> 0, 7);
    x[7] ^= rotl32((x[3] + x[15]) >>> 0, 9);
    x[11] ^= rotl32((x[7] + x[3]) >>> 0, 13);
    x[15] ^= rotl32((x[11] + x[7]) >>> 0, 18);

    // Row round
    x[1] ^= rotl32((x[0] + x[3]) >>> 0, 7);
    x[2] ^= rotl32((x[1] + x[0]) >>> 0, 9);
    x[3] ^= rotl32((x[2] + x[1]) >>> 0, 13);
    x[0] ^= rotl32((x[3] + x[2]) >>> 0, 18);

    x[6] ^= rotl32((x[5] + x[4]) >>> 0, 7);
    x[7] ^= rotl32((x[6] + x[5]) >>> 0, 9);
    x[4] ^= rotl32((x[7] + x[6]) >>> 0, 13);
    x[5] ^= rotl32((x[4] + x[7]) >>> 0, 18);

    x[11] ^= rotl32((x[10] + x[9]) >>> 0, 7);
    x[8] ^= rotl32((x[11] + x[10]) >>> 0, 9);
    x[9] ^= rotl32((x[8] + x[11]) >>> 0, 13);
    x[10] ^= rotl32((x[9] + x[8]) >>> 0, 18);

    x[12] ^= rotl32((x[15] + x[14]) >>> 0, 7);
    x[13] ^= rotl32((x[12] + x[15]) >>> 0, 9);
    x[14] ^= rotl32((x[13] + x[12]) >>> 0, 13);
    x[15] ^= rotl32((x[14] + x[13]) >>> 0, 18);
  }
}

function hsalsa20(in16, key32) {
  const x = new Uint32Array(16);
  x[0] = SALSA20_SIGMA[0];
  x[1] = key32.readUInt32LE(0);
  x[2] = key32.readUInt32LE(4);
  x[3] = key32.readUInt32LE(8);
  x[4] = key32.readUInt32LE(12);
  x[5] = SALSA20_SIGMA[1];
  x[6] = in16.readUInt32LE(0);
  x[7] = in16.readUInt32LE(4);
  x[8] = in16.readUInt32LE(8);
  x[9] = in16.readUInt32LE(12);
  x[10] = SALSA20_SIGMA[2];
  x[11] = key32.readUInt32LE(16);
  x[12] = key32.readUInt32LE(20);
  x[13] = key32.readUInt32LE(24);
  x[14] = key32.readUInt32LE(28);
  x[15] = SALSA20_SIGMA[3];

  salsa20Rounds(x);

  const out = Buffer.alloc(32);
  const picks = [0, 5, 10, 15, 6, 7, 8, 9];
  for (let i = 0; i < 8; i++) out.writeUInt32LE(x[picks[i]] >>> 0, i * 4);
  return out;
}

function salsa20Block(key32, nonce8, counterBig) {
  const init = new Uint32Array(16);
  init[0] = SALSA20_SIGMA[0];
  init[1] = key32.readUInt32LE(0);
  init[2] = key32.readUInt32LE(4);
  init[3] = key32.readUInt32LE(8);
  init[4] = key32.readUInt32LE(12);
  init[5] = SALSA20_SIGMA[1];
  init[6] = nonce8.readUInt32LE(0);
  init[7] = nonce8.readUInt32LE(4);
  init[8] = Number(counterBig & 0xffffffffn) >>> 0;
  init[9] = Number((counterBig >> 32n) & 0xffffffffn) >>> 0;
  init[10] = SALSA20_SIGMA[2];
  init[11] = key32.readUInt32LE(16);
  init[12] = key32.readUInt32LE(20);
  init[13] = key32.readUInt32LE(24);
  init[14] = key32.readUInt32LE(28);
  init[15] = SALSA20_SIGMA[3];

  const x = new Uint32Array(init);
  salsa20Rounds(x);

  const out = Buffer.alloc(64);
  for (let i = 0; i < 16; i++) {
    out.writeUInt32LE((x[i] + init[i]) >>> 0, i * 4);
  }
  return out;
}

function leBytesToBigInt(buf) {
  let acc = 0n;
  for (let i = buf.length - 1; i >= 0; i--) {
    acc = (acc << 8n) | BigInt(buf[i]);
  }
  return acc;
}

function poly1305Mac(msgBuf, key32) {
  const rBytes = Buffer.from(key32.subarray(0, 16));
  rBytes[3] &= 15;
  rBytes[7] &= 15;
  rBytes[11] &= 15;
  rBytes[15] &= 15;
  rBytes[4] &= 252;
  rBytes[8] &= 252;
  rBytes[12] &= 252;

  const r = leBytesToBigInt(rBytes);
  const s = leBytesToBigInt(key32.subarray(16, 32));
  let acc = 0n;

  for (let off = 0; off < msgBuf.length; off += 16) {
    const chunk = msgBuf.subarray(off, Math.min(off + 16, msgBuf.length));
    const n = leBytesToBigInt(chunk) + (1n << BigInt(8 * chunk.length));
    acc = ((acc + n) * r) % POLY1305_P;
  }

  let tagBig = (acc + s) & ((1n << 128n) - 1n);
  const tag = Buffer.alloc(16);
  for (let i = 0; i < 16; i++) {
    tag[i] = Number(tagBig & 0xffn);
    tagBig >>= 8n;
  }
  return tag;
}

function xsalsa20SecretBoxSeal(plainBuf, nonce24, boxKey32) {
  const subkey = hsalsa20(nonce24.subarray(0, 16), boxKey32);
  const nonce8 = nonce24.subarray(16, 24);
  const block0 = salsa20Block(subkey, nonce8, 0n);
  const polyKey = block0.subarray(0, 32);

  const cipher = Buffer.alloc(plainBuf.length);
  let pos = 0;
  // First 32 bytes come from block0[32..64]
  const firstChunk = Math.min(32, plainBuf.length);
  for (let i = 0; i < firstChunk; i++) {
    cipher[i] = plainBuf[i] ^ block0[32 + i];
  }
  pos += firstChunk;

  let counter = 1n;
  while (pos < plainBuf.length) {
    const blk = salsa20Block(subkey, nonce8, counter++);
    const take = Math.min(64, plainBuf.length - pos);
    for (let i = 0; i < take; i++) {
      cipher[pos + i] = plainBuf[pos + i] ^ blk[i];
    }
    pos += take;
  }

  const tag = poly1305Mac(cipher, polyKey);
  subkey.fill(0);
  block0.fill(0);
  return Buffer.concat([tag, cipher]);
}

function xsalsa20SecretBoxOpen(tagAndCipher, nonce24, boxKey32) {
  if (tagAndCipher.length < 16) throw new Error('sealed_box_too_short');
  const tag = tagAndCipher.subarray(0, 16);
  const cipher = tagAndCipher.subarray(16);

  const subkey = hsalsa20(nonce24.subarray(0, 16), boxKey32);
  const nonce8 = nonce24.subarray(16, 24);
  const block0 = salsa20Block(subkey, nonce8, 0n);
  const polyKey = block0.subarray(0, 32);

  try {
    const expectedTag = poly1305Mac(cipher, polyKey);
    if (!crypto.timingSafeEqual(expectedTag, tag)) {
      throw new Error('sealed_box_mac_verification_failed');
    }

    const plain = Buffer.alloc(cipher.length);
    let pos = 0;
    const firstChunk = Math.min(32, cipher.length);
    for (let i = 0; i < firstChunk; i++) {
      plain[i] = cipher[i] ^ block0[32 + i];
    }
    pos += firstChunk;

    let counter = 1n;
    while (pos < cipher.length) {
      const blk = salsa20Block(subkey, nonce8, counter++);
      const take = Math.min(64, cipher.length - pos);
      for (let i = 0; i < take; i++) {
        plain[pos + i] = cipher[pos + i] ^ blk[i];
      }
      pos += take;
    }
    return plain;
  } finally {
    subkey.fill(0);
    block0.fill(0);
  }
}

function normalizeEd25519Pub32(pubHexOrBytes) {
  if (Buffer.isBuffer(pubHexOrBytes) || pubHexOrBytes instanceof Uint8Array) {
    const b = Buffer.from(pubHexOrBytes);
    if (b.length === 33 && b[0] === 0xed) return b.subarray(1);
    if (b.length !== 32) throw new Error(`Invalid Ed25519 public key length: ${b.length}`);
    return b;
  }
  let s = String(pubHexOrBytes || '').trim().toLowerCase();
  if (s.length === 66 && s.startsWith('ed')) s = s.slice(2);
  if (!/^[0-9a-f]{64}$/.test(s)) throw new Error('Invalid Ed25519 public key hex');
  return Buffer.from(s, 'hex');
}

function normalizeEd25519Seed32(seedHexOrBytes) {
  if (Buffer.isBuffer(seedHexOrBytes) || seedHexOrBytes instanceof Uint8Array) {
    const b = Buffer.from(seedHexOrBytes);
    if (b.length !== 32) throw new Error(`Invalid Ed25519 secret seed length: ${b.length}`);
    return b;
  }
  const s = String(seedHexOrBytes || '').trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(s)) throw new Error('Invalid Ed25519 secret seed hex');
  return Buffer.from(s, 'hex');
}

function isAllZero(buf) {
  let acc = 0;
  for (let i = 0; i < buf.length; i++) acc |= buf[i];
  return acc === 0;
}

/**
 * Exact libsodium `crypto_box_seal` compatible with `evrpanel/sashimono/dependencies/swarm_autolock.py`.
 */
function sealSwarmKeyForEd25519Pub(plainStrOrBuf, ed25519Pub, { ephemeralPriv32 = null } = {}) {
  const edPub32 = normalizeEd25519Pub32(ed25519Pub);
  const recipientX25519Pub = Buffer.from(ed25519.utils.toMontgomery(Uint8Array.from(edPub32)));
  const ephPriv = ephemeralPriv32 ? Buffer.from(ephemeralPriv32) : crypto.randomBytes(32);
  const ephPub = Buffer.from(x25519.getPublicKey(Uint8Array.from(ephPriv)));

  const shared = Buffer.from(x25519.getSharedSecret(Uint8Array.from(ephPriv), Uint8Array.from(recipientX25519Pub)));
  if (isAllZero(shared)) throw new Error('x25519_low_order_point');

  const nonce24 = Buffer.from(blake2b(Uint8Array.from(Buffer.concat([ephPub, recipientX25519Pub])), { dkLen: 24 }));
  const boxKey = hsalsa20(Buffer.alloc(16, 0), shared);
  const plainBuf = Buffer.isBuffer(plainStrOrBuf) ? plainStrOrBuf : Buffer.from(String(plainStrOrBuf), 'utf8');

  try {
    const boxed = xsalsa20SecretBoxSeal(plainBuf, nonce24, boxKey);
    const out = Buffer.concat([ephPub, boxed]);
    return {
      sealedBytes: out,
      sealedBase64: out.toString('base64'),
    };
  } finally {
    shared.fill(0);
    boxKey.fill(0);
    if (!ephemeralPriv32) ephPriv.fill(0);
  }
}

/**
 * Exact libsodium `crypto_box_seal_open` decrypting `swmkey_instanceKey.txt` with the tenant's Ed25519 key.
 */
function openSwarmSealedKey(sealedBase64OrBuf, ed25519Seed32, { validateSwarmKeyFormat = true } = {}) {
  const sealed = Buffer.isBuffer(sealedBase64OrBuf)
    ? sealedBase64OrBuf
    : Buffer.from(String(sealedBase64OrBuf || '').trim(), 'base64');
  if (sealed.length < 48) throw new Error('sealed_box_too_short');

  const seed32 = normalizeEd25519Seed32(ed25519Seed32);
  const edPub32 = Buffer.from(ed25519.getPublicKey(Uint8Array.from(seed32)));
  const recipientX25519Pub = Buffer.from(ed25519.utils.toMontgomery(Uint8Array.from(edPub32)));
  const recipientX25519Priv = Buffer.from(ed25519.utils.toMontgomerySecret(Uint8Array.from(seed32)));

  const ephPub = sealed.subarray(0, 32);
  const tagAndCipher = sealed.subarray(32);

  const shared = Buffer.from(x25519.getSharedSecret(Uint8Array.from(recipientX25519Priv), Uint8Array.from(ephPub)));
  if (isAllZero(shared)) throw new Error('x25519_low_order_point');

  const nonce24 = Buffer.from(blake2b(Uint8Array.from(Buffer.concat([ephPub, recipientX25519Pub])), { dkLen: 24 }));
  const boxKey = hsalsa20(Buffer.alloc(16, 0), shared);

  try {
    const plain = xsalsa20SecretBoxOpen(tagAndCipher, nonce24, boxKey);
    const text = plain.toString('utf8').trim();
    if (validateSwarmKeyFormat && !/^SWMKEY-1-[A-Za-z0-9+/=_-]{16,}$/.test(text)) {
      throw new Error('invalid_swarm_unlock_key_format');
    }
    return text;
  } finally {
    recipientX25519Priv.fill(0);
    shared.fill(0);
    boxKey.fill(0);
  }
}

function extractRawEd25519NodePriv32(privHexOrBuf) {
  if (Buffer.isBuffer(privHexOrBuf) || privHexOrBuf instanceof Uint8Array) {
    const b = Buffer.from(privHexOrBuf);
    if (b.length === 32) return b;
    if (b.length === 33 && b[0] === 0xed) return Buffer.from(b.subarray(1, 33));
    if (b.length === 64) return Buffer.from(b.subarray(0, 32));
    if (b.length === 65 && b[0] === 0xed) return Buffer.from(b.subarray(1, 33));
    throw new Error(`Invalid Ed25519 node private key length: ${b.length}`);
  }
  let s = String(privHexOrBuf || '').trim().toLowerCase();
  if ((s.length === 66 || s.length === 130) && s.startsWith('ed')) s = s.slice(2);
  if (/^[0-9a-f]{128}$/.test(s)) return Buffer.from(s.slice(0, 64), 'hex');
  if (/^[0-9a-f]{64}$/.test(s)) return Buffer.from(s, 'hex');
  throw new Error('Invalid Ed25519 node private key hex');
}

function sealKekForValidatorNode(kekBufOrHex, nodePubKeyHex) {
  const dec = decodeKekMaterial(kekBufOrHex);
  if (dec.status !== 'ok' || !dec.key || dec.key.length < 32) {
    throw new Error('enclave_kek_too_weak');
  }
  const kekHex = dec.key.toString('hex');
  dec.key.fill(0);
  const cleanNodePub = String(nodePubKeyHex || '').trim().toLowerCase();
  const sealed = sealSwarmKeyForEd25519Pub(kekHex, cleanNodePub);
  return {
    sealedBase64: sealed.sealedBase64,
    nodePublicKey: cleanNodePub,
  };
}

function provisionValidatorRamKek({
  payload,
  signatureHex,
  ownerPubKeyHex,
  expectedContractId = null,
  nodePublicKey,
  nodePrivateKey,
  verifyOwnerSigFn,
  enclaveOpts = {},
  nowMs = Date.now(),
}) {
  if (!ownerPubKeyHex) throw new Error('enclave_owner_pubkey_not_configured');
  if (!nodePublicKey || !nodePrivateKey) throw new Error('enclave_node_keys_unavailable');
  if (!payload || typeof payload !== 'object' || payload.action !== 'enclave_provision_kek') {
    throw new Error('invalid_enclave_kek_payload');
  }
  const cleanNodePub = String(nodePublicKey).trim().toLowerCase();
  const payloadNodePub = String(payload.nodePublicKey || '').trim().toLowerCase();
  if (payloadNodePub !== cleanNodePub) {
    throw new Error('enclave_kek_node_mismatch');
  }
  if (expectedContractId && String(payload.contractId || '') !== String(expectedContractId)) {
    throw new Error('enclave_kek_contract_mismatch');
  }
  const ts = Number(payload.timestampMs || 0);
  if (!Number.isFinite(ts) || Math.abs(Number(nowMs) - ts) > 300_000) {
    throw new Error('enclave_kek_timestamp_expired');
  }
  if (typeof verifyOwnerSigFn !== 'function' || !verifyOwnerSigFn(payload, signatureHex, ownerPubKeyHex)) {
    throw new Error('unauthorized_owner_signature');
  }
  if (!payload.sealedKekBase64 || typeof payload.sealedKekBase64 !== 'string') {
    throw new Error('missing_sealed_kek');
  }

  const ramPath = enclaveOpts.ramKekPath || getDefaultRamKekPath();
  if (!isVerifiedRamTmpfsPath(ramPath, {
    mountInfoText: enclaveOpts.mountInfoText ?? null,
    allowNonTmpfsForTest: Boolean(enclaveOpts.allowNonTmpfsForTest),
  })) {
    throw new Error('enclave_ram_tmpfs_unavailable');
  }
  if (fs.existsSync(ramPath) && enclaveOpts.rotateExisting !== true && payload.rotateExisting !== true) {
    throw new Error('enclave_kek_already_provisioned');
  }
  const tsTrackPath = `${ramPath}.last_ts`;
  if (fs.existsSync(tsTrackPath)) {
    const prevTs = Number(fs.readFileSync(tsTrackPath, 'utf8').trim() || 0);
    if (Number.isFinite(prevTs) && ts <= prevTs) {
      throw new Error('enclave_kek_timestamp_not_monotonic');
    }
  }

  const priv32 = extractRawEd25519NodePriv32(nodePrivateKey);
  let decoded = null;
  try {
    const kekText = openSwarmSealedKey(payload.sealedKekBase64, priv32, { validateSwarmKeyFormat: false });
    decoded = decodeKekMaterial(kekText);
    if (decoded.status !== 'ok' || !decoded.key || decoded.key.length < 32) {
      throw new Error('enclave_kek_too_weak');
    }
    writeFileAtomic0600(ramPath, decoded.key.toString('hex'));
    writeFileAtomic0600(tsTrackPath, String(ts));
    return {
      ok: true,
      kekSource: 'ram_tmpfs',
      ramKekPath: ramPath,
    };
  } finally {
    priv32.fill(0);
    if (decoded?.key) decoded.key.fill(0);
  }
}

// ---------------------------------------------------------------------------
// 3. Safe Enclave Host Hardening & RSA-PSS Integrity Check Verifier
// ---------------------------------------------------------------------------
function verifySafeEnclaveAttestation(
  integrityReport,
  {
    signatureBase64 = null,
    publicKeyPem = null,
    signedRaw = null,
    requireSignature = false,
    requireTee = false,
    allowedApiHashes = null,
    allowedSshHashes = null,
  } = {}
) {
  const errors = [];
  let signatureVerified = false;

  if (requireSignature || (signatureBase64 && publicKeyPem)) {
    if (!signatureBase64 || !publicKeyPem) {
      errors.push('missing_rsa_pss_signature_or_pubkey');
    } else {
      try {
        const payloadBytes = Buffer.isBuffer(signedRaw)
          ? signedRaw
          : Buffer.from(typeof signedRaw === 'string' ? signedRaw : JSON.stringify(integrityReport), 'utf8');
        const sigBuf = Buffer.from(String(signatureBase64).trim(), 'base64');
        const ok = crypto.verify(
          'sha256',
          payloadBytes,
          {
            key: publicKeyPem,
            padding: crypto.constants.RSA_PKCS1_PSS_PADDING,
            saltLength: crypto.constants.RSA_PSS_SALTLEN_AUTO,
          },
          sigBuf
        );
        if (!ok) errors.push('invalid_rsa_pss_signature');
        else signatureVerified = true;
      } catch {
        errors.push('invalid_rsa_pss_signature');
      }
    }
  }

  const h = integrityReport?.hostHardening;
  if (!h || typeof h !== 'object') {
    errors.push('missing_hostHardening_telemetry');
    return { ok: false, errors, teeType: 'none', signatureVerified };
  }

  if (h.apparmorEnabled !== true) errors.push('apparmor_not_enabled');
  if (h.apiConfined !== true) errors.push('evernode_api_not_confined');
  const apiProf = String(h.apiProfile || '');
  if (!apiProf.includes('sashimono-evernode-api') || !apiProf.includes('enforce')) {
    errors.push(`invalid_api_profile:${apiProf || 'none'}`);
  }
  if (h.sshGuardLoaded !== true) errors.push('ssh_guard_not_loaded');
  if (h.sshDaemonConfined !== true) errors.push('sshd_not_confined');
  if (Number(h.unconfinedAdminSessions) !== 0) {
    errors.push(`unconfined_admin_sessions:${h.unconfinedAdminSessions}`);
  }
  if (Number(h.ptraceScope) !== 3 || h.ptraceLocked !== true) {
    errors.push(`yama_ptrace_not_locked:${h.ptraceScope}`);
  }

  const apiAllow = new Set((allowedApiHashes || KNOWN_APPARMOR_PROFILE_HASHES.api).map((x) => String(x).toLowerCase()));
  const sshAllow = new Set((allowedSshHashes || KNOWN_APPARMOR_PROFILE_HASHES.ssh).map((x) => String(x).toLowerCase()));
  const apiHash = String(h.apiProfileHash || '').toLowerCase();
  const sshHash = String(h.sshProfileHash || '').toLowerCase();
  if (!apiAllow.has(apiHash)) errors.push(`untrusted_api_profile_hash:${apiHash || 'missing'}`);
  if (!sshAllow.has(sshHash)) errors.push(`untrusted_ssh_profile_hash:${sshHash || 'missing'}`);

  const teeType = String(h.teeType || 'none').toLowerCase();
  if (requireTee && !['sev-snp', 'tdx'].includes(teeType)) {
    errors.push(`hardware_tee_required_got:${teeType}`);
  }

  return {
    ok: errors.length === 0,
    errors,
    teeType,
    signatureVerified,
  };
}

function inspectPublicEvrPanelTelemetry(apiJson, { allowedApiHashes = null, allowedSshHashes = null } = {}) {
  const apiVersion = apiJson?.apiVersion ?? null;
  const evernodeVersion = apiJson?.version ?? null;
  const cpuModelName = apiJson?.cpuModelName || null;
  const userInstallVersion = apiJson?.userinstall?.version ?? null;
  const tee = apiJson?.tee && typeof apiJson.tee === 'object'
    ? {
        supported: Boolean(apiJson.tee.supported),
        type: String(apiJson.tee.type || 'none').toLowerCase(),
        tsmConfigfs: Boolean(apiJson.tee.tsmConfigfs),
        provider: apiJson.tee.provider || null,
        device: apiJson.tee.device || null,
      }
    : { supported: false, type: 'none', tsmConfigfs: false, provider: null, device: null };

  const hasHostHardening = Boolean(apiJson?.hostHardening && typeof apiJson.hostHardening === 'object');
  const attestation = hasHostHardening
    ? verifySafeEnclaveAttestation(
        { hostHardening: apiJson.hostHardening },
        { requireSignature: false, requireTee: false, allowedApiHashes, allowedSshHashes }
      )
    : { ok: false, errors: ['missing_hostHardening_telemetry'], teeType: tee.type, signatureVerified: false };

  return {
    apiVersion,
    evernodeVersion,
    userInstallVersion,
    cpuModelName,
    hostHardeningPresent: hasHostHardening,
    hostHardeningVerified: attestation.ok,
    hostHardeningErrors: attestation.errors,
    hostHardening: hasHostHardening ? apiJson.hostHardening : null,
    tee,
  };
}

// ---------------------------------------------------------------------------
// 4. Safe Enclave Image-Tag Settings Builder & Node-Local RPC Secrets Loader
// ---------------------------------------------------------------------------
function escapeSashimonoTagValue(val) {
  // Exact inverse of Sashimono decode_tag_value (docs/image-tag-settings.md Section 2):
  //   '...' -> '$', '..' -> '-', '___' -> '/', '__' -> ' '
  return String(val)
    .replace(/\$/g, '...')
    .replace(/-/g, '..')
    .replace(/\//g, '___')
    .replace(/ /g, '__');
}

function normalizeAndValidateCustomDomain(domain) {
  let clean = String(domain || '').trim().toLowerCase();
  clean = clean.replace(/^https?:\/\//i, '');
  clean = clean.replace(/\/+$/, '');
  clean = clean.replace(/\.+$/, '');
  if (!clean) {
    throw new Error('Custom domain cannot be empty');
  }
  if (clean.length > 253) {
    throw new Error(`Custom domain exceeds 253 characters: ${clean}`);
  }
  if (clean.includes('--')) {
    throw new Error(`Custom domain must not contain "--" (reserved Sashimono switch delimiter): ${clean}`);
  }
  if (clean.includes('/') || clean.includes(':') || clean.includes('*') || /\s/.test(clean)) {
    throw new Error(`Custom domain must be a bare FQDN without scheme, port, wildcard, or path: ${domain}`);
  }
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(clean)) {
    throw new Error(`Custom domain must be a public FQDN, not an IP literal: ${clean}`);
  }
  if (
    clean === 'localhost' ||
    clean.endsWith('.localhost') ||
    clean.endsWith('.local') ||
    clean.endsWith('.internal') ||
    clean.endsWith('.lan') ||
    clean.endsWith('.home.arpa') ||
    clean.endsWith('.arpa')
  ) {
    throw new Error(`Custom domain must be a publicly routable FQDN: ${clean}`);
  }
  if (!/^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(clean)) {
    throw new Error(`Invalid custom domain FQDN: ${domain}`);
  }
  return clean;
}

function buildSafeEnclaveImageRef({
  baseImage = DEFAULT_SAFE_ENCLAVE_IMAGE,
  secLevel = 'high',
  secrets = ['superdex_kek', 'superdex_rpc'],
  volumes = ['keys'],
  extend = 'all',
  readOnly = false,
  securityApi = null,
  domain = null,
  subdomain = null,
  ssl = null,
  proxySsl = null,
  dnsMode = null,
  crowdsec = null,
  env = {},
  numberedSwitches = false,
} = {}) {
  const cleanBase = String(baseImage || '').trim();
  if (!cleanBase || cleanBase.includes('--')) {
    throw new Error(`Invalid baseImage (must not already contain '--'): ${baseImage}`);
  }

  // Validate Docker <tag> length <= 128 chars
  const lastSlash = cleanBase.lastIndexOf('/');
  const lastColon = cleanBase.lastIndexOf(':');
  if (lastColon > lastSlash) {
    const tag = cleanBase.slice(lastColon + 1);
    if (!/^[A-Za-z0-9_.-]{1,128}$/.test(tag)) {
      throw new Error(`Invalid Docker image tag: ${tag}`);
    }
  }

  const parts = [cleanBase];
  if (secLevel !== null && secLevel !== undefined && secLevel !== '') {
    const normLevel = String(secLevel).toLowerCase();
    if (!['none', 'low', 'mid', 'high'].includes(normLevel)) {
      throw new Error(`Unsupported Safe Enclave secLevel: ${secLevel}`);
    }
    parts.push(`--seclevel--${normLevel}`);
  }

  if (securityApi) {
    if (!/^https:\/\/[A-Za-z0-9.-]+(:\d+)?(\/.*)?$/.test(String(securityApi))) {
      throw new Error(`securityApi must be a public HTTPS URL: ${securityApi}`);
    }
    parts.push(`--securityapi--${escapeSashimonoTagValue(securityApi)}`);
  }

  if (readOnly) {
    parts.push('--readonly--true');
  }

  if (domain) {
    // Upstream user-install.sh validates --domain--<fqdn> literally against DOMAIN_REGEX (single hyphens preserved)
    const cleanDomain = normalizeAndValidateCustomDomain(domain);
    parts.push(`--domain--${cleanDomain}`);
  }

  if (subdomain) {
    const cleanSub = String(subdomain).trim().toLowerCase();
    if (!cleanSub || cleanSub.includes('--') || !/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(cleanSub)) {
      throw new Error(`Invalid custom subdomain label: ${subdomain}`);
    }
    parts.push(`--subdomain--${cleanSub}`);
  }

  if (ssl === false) {
    parts.push('--ssl--false');
  }

  if (proxySsl === false) {
    parts.push('--proxyssl--false');
  }

  if (dnsMode) {
    const cleanDns = String(dnsMode).trim().toLowerCase();
    if (!cleanDns || cleanDns.includes('--') || !/^[a-z0-9_-]{1,32}$/.test(cleanDns)) {
      throw new Error(`Invalid --dns mode: ${dnsMode}`);
    }
    parts.push(`--dns--${cleanDns}`);
  }

  if (crowdsec === false) {
    parts.push('--crowdsec--false');
  }

  if (extend) {
    const list = Array.isArray(extend) ? extend : [extend];
    for (const item of list) {
      const clean = String(item).trim();
      if (!clean) continue;
      if (clean !== 'all' && clean !== 'access' && !/^r[1-9A-HJ-NP-Za-km-z]{24,34}$/.test(clean)) {
        throw new Error(`Invalid --extend target: ${clean}`);
      }
      parts.push(`--extend--${clean}`);
    }
  }

  let volIdx = 1;
  for (const vol of volumes || []) {
    const cleanVol = String(vol || '').trim().replace(/^\/+/, '');
    if (!cleanVol || cleanVol === 'home' || cleanVol === 'contract' || cleanVol.includes('..')) {
      throw new Error(`Invalid Safe Enclave volume path: ${vol}`);
    }
    if (!/^[a-zA-Z0-9._/-]{1,64}$/.test(cleanVol)) {
      throw new Error(`Invalid Safe Enclave volume characters: ${vol}`);
    }
    const flag = numberedSwitches ? `--vol${volIdx++}--` : '--vol--';
    parts.push(`${flag}${escapeSashimonoTagValue(cleanVol)}`);
  }

  let secIdx = 1;
  for (const sec of secrets || []) {
    const cleanSec = String(sec || '').trim();
    if (!/^[a-zA-Z0-9._-]{1,64}$/.test(cleanSec)) {
      throw new Error(`Invalid Safe Enclave secret name: ${sec}`);
    }
    if (['none', 'low', 'mid', 'high'].includes(cleanSec.toLowerCase())) {
      throw new Error(`Ambiguous legacy secret name not allowed: ${cleanSec}`);
    }
    const flag = numberedSwitches ? `--sec${secIdx++}--` : '--sec--';
    parts.push(`${flag}${cleanSec}`);
  }

  let envIdx = 1;
  for (const [k, v] of Object.entries(env || {})) {
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(k)) {
      throw new Error(`Invalid environment variable key: ${k}`);
    }
    if (RESERVED_SASHIMONO_ENV_KEYS.has(k)) {
      throw new Error(`Reserved Sashimono host env key rejected: ${k}`);
    }
    const flag = numberedSwitches ? `--env${envIdx++}--` : '--env--';
    parts.push(`${flag}${k}-${escapeSashimonoTagValue(v)}`);
  }

  return parts.join('');
}

function loadEnclaveRpcSecrets(secretPath = null) {
  const resolved = secretPath || process.env.SUPERDEX_RPC_SECRETS_FILE || DEFAULT_RPC_SECRETS_PATH;
  if (!fs.existsSync(resolved)) return {};
  const rawText = fs.readFileSync(resolved, 'utf8').trim();
  if (!rawText || rawText === PLACEHOLDER_SECRET) return {};
  const parsed = JSON.parse(rawText);
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('enclave_rpc_secrets_invalid_json');
  }
  return parsed;
}

module.exports = {
  DEFAULT_KEK_PATH,
  DEFAULT_RPC_SECRETS_PATH,
  PLACEHOLDER_SECRET,
  ENVELOPE_ALG,
  DEFAULT_SAFE_ENCLAVE_IMAGE,
  KNOWN_APPARMOR_PROFILE_HASHES,
  RESERVED_SASHIMONO_ENV_KEYS,
  getDefaultRamKekPath,
  inspectPathMountInfo,
  isIsolatedKeysDirectory,
  isVerifiedRamTmpfsPath,
  readSashimonoEnvVars,
  loadEnclaveKekWithSource,
  loadEnclaveKek,
  sealJsonObject,
  unsealJsonObject,
  writeSealedJsonAtomic,
  readSealedJson,
  inspectKeyDirPosture,
  hsalsa20,
  poly1305Mac,
  normalizeEd25519Pub32,
  extractRawEd25519NodePriv32,
  sealSwarmKeyForEd25519Pub,
  openSwarmSealedKey,
  sealKekForValidatorNode,
  provisionValidatorRamKek,
  verifySafeEnclaveAttestation,
  inspectPublicEvrPanelTelemetry,
  escapeSashimonoTagValue,
  normalizeAndValidateCustomDomain,
  buildSafeEnclaveImageRef,
  loadEnclaveRpcSecrets,
};
