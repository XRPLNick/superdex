'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const fs = require('fs');
const http = require('http');
const os = require('os');
const path = require('path');
const { ed25519 } = require('@noble/curves/ed25519.js');

const {
  PLACEHOLDER_SECRET,
  KNOWN_APPARMOR_PROFILE_HASHES,
  loadEnclaveKek,
  loadEnclaveKekWithSource,
  writeSealedJsonAtomic,
  readSealedJson,
  inspectKeyDirPosture,
  inspectPathMountInfo,
  isIsolatedKeysDirectory,
  sealKekForValidatorNode,
  inspectPublicEvrPanelTelemetry,
  hsalsa20,
  poly1305Mac,
  sealSwarmKeyForEd25519Pub,
  openSwarmSealedKey,
  verifySafeEnclaveAttestation,
  escapeSashimonoTagValue,
  normalizeAndValidateCustomDomain,
  buildSafeEnclaveImageRef,
  loadEnclaveRpcSecrets,
} = require('../src/crypto/enclave');
const { canonicalStringify } = require('../src/core/superdex');
const { runFrostDkg, saveKeyShareAtomic, loadKeyShare } = require('../src/crypto/frost');
const { ensureLocalL1Signer } = require('../src/bridge/npl-bus');
const {
  isLocalDaemonUrl,
  normalizeEndpointList,
  mergeRpcConfigSecrets,
  MoneroDaemonRpcAdapter,
  SuperDexLiveBridge,
} = require('../src/bridge/rpc-adapters');
const { resolveRuntimeDirs, handleReadRequest, runHotPocketRound } = require('../src/hp-runtime');
const { attestAndUnlockSafeEnclaveNode } = require('../deploy/mainnet/run-mainnet');

const BASE_CONFIG = JSON.parse(
  fs.readFileSync(path.join(__dirname, '..', 'config', 'superdex.config.example.json'), 'utf8')
);

function hashDir(dir) {
  const h = crypto.createHash('sha256');
  const walk = (d, rel) => {
    for (const name of fs.readdirSync(d).sort()) {
      const full = path.join(d, name);
      const st = fs.statSync(full);
      if (st.isDirectory()) walk(full, `${rel}${name}/`);
      else {
        h.update(`${rel}${name}\0`);
        h.update(fs.readFileSync(full));
        h.update('\0');
      }
    }
  };
  walk(dir, '');
  return h.digest('hex');
}

function startJsonServer(handler) {
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        const bodyText = Buffer.concat(chunks).toString('utf8');
        try {
          const out = handler(req, bodyText);
          res.writeHead(out.status || 200, { 'Content-Type': 'application/json' });
          res.end(typeof out.raw === 'string' ? out.raw : JSON.stringify(out.body));
        } catch (err) {
          res.writeHead(500, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: err.message }));
        }
      });
    });
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      resolve({
        url: `http://127.0.0.1:${port}`,
        close: () => new Promise((r) => server.close(r)),
      });
    });
  });
}

class AsyncNplPipe {
  constructor(nodePubKeys) {
    this.nodePubKeys = [...nodePubKeys].sort();
    this.subs = new Map();
    this.queues = new Map();
  }

  subscribe(pubKey, cb) {
    this.subs.set(pubKey, cb);
    const q = this.queues.get(pubKey) || [];
    this.queues.delete(pubKey);
    for (const [sender, buf] of q) {
      setImmediate(() => cb({ publicKey: sender, activeOn: 0 }, Buffer.from(buf)));
    }
  }

  send(senderPubKey, msg) {
    const buf = Buffer.isBuffer(msg) ? msg : Buffer.from(String(msg), 'utf8');
    for (const target of this.nodePubKeys) {
      const cb = this.subs.get(target);
      if (cb) setImmediate(() => cb({ publicKey: senderPubKey, activeOn: 0 }, Buffer.from(buf)));
      else {
        const q = this.queues.get(target) || [];
        q.push([senderPubKey, Buffer.from(buf)]);
        this.queues.set(target, q);
      }
    }
  }
}

function makeRoundCtx({ nodePubKey, nodePrivKey = null, contractId = 'test-contract', pipe, lclSeqNo, timestamp, readonly = false, mode = null, nonConsensusRounds = 0, userMessages = [] }) {
  const memberList = pipe.nodePubKeys.map((pk) => ({ publicKey: pk, activeOn: 0 }));
  const replies = [];
  const users = userMessages.map((um) => ({
    publicKey: um.publicKey,
    inputs: [Buffer.from(JSON.stringify(um.payload), 'utf8')],
    send: async (buf) => {
      replies.push({ to: um.publicKey, data: JSON.parse(Buffer.from(buf).toString('utf8')) });
    },
  }));
  return {
    readonly,
    ...(mode ? { mode } : {}),
    nonConsensusRounds,
    contractId,
    publicKey: nodePubKey,
    ...(nodePrivKey ? { privateKey: nodePrivKey } : {}),
    lclSeqNo,
    timestamp,
    unl: {
      list: () => memberList,
      send: async (msg) => pipe.send(nodePubKey, msg),
      onMessage: (cb) => pipe.subscribe(nodePubKey, cb),
    },
    users: {
      list: () => users,
      read: async (inp) => inp,
    },
    _replies: replies,
  };
}

describe('evrpanel Safe Enclave & hpcore-0.6.6 Integration', () => {
  it('envelope-encrypts FROST & L1 signing shares with /run/secrets/superdex_kek, blocks placeholders/swaps, and auto-migrates legacy shares', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'superdex-enclave-kek-'));
    try {
      const kekFile = path.join(tmp, 'superdex_kek');
      const placeholderFile = path.join(tmp, 'placeholder_kek');
      const weakFile = path.join(tmp, 'weak_kek');
      const missingFile = path.join(tmp, 'does_not_exist');
      const keyDir = path.join(tmp, 'keys');

      const kekHex = crypto.randomBytes(32).toString('hex');
      fs.writeFileSync(kekFile, kekHex + '\n', { mode: 0o400 });
      fs.writeFileSync(placeholderFile, PLACEHOLDER_SECRET, { mode: 0o400 });
      fs.writeFileSync(weakFile, 'short-key', { mode: 0o400 });

      // 1. Reject 1st-boot `placeholder-only`, missing KEK under requireKek, and weak keys
      assert.equal(loadEnclaveKek({ kekPath: placeholderFile, requireKek: false }), null);
      assert.throws(() => loadEnclaveKek({ kekPath: placeholderFile, requireKek: true }), /enclave_kek_placeholder_unrotated/);
      assert.throws(() => loadEnclaveKek({ kekPath: missingFile, requireKek: true }), /enclave_kek_required/);
      assert.throws(() => loadEnclaveKek({ kekPath: weakFile, requireKek: false }), /enclave_kek_too_weak/);

      // 2. Seal real 4-of-5 schnorr_FROST + ed25519_FROST + L1 MultiSign keys on disk
      const dkgBtc = runFrostDkg({ curve: 'schnorr', min: 4, max: 5, merkleRoot: Buffer.alloc(32, 0x11), sessionId: 'enc-btc' });
      const dkgEd = runFrostDkg({ curve: 'ed25519', min: 4, max: 5, sessionId: 'enc-ed' });
      const enclaveOpts = { kekPath: kekFile, requireKek: true };

      const btcPath = saveKeyShareAtomic(keyDir, 'btc-schnorr.json', dkgBtc.packages[0], enclaveOpts);
      const edPath = saveKeyShareAtomic(keyDir, 'ed25519.json', dkgEd.packages[0], enclaveOpts);
      const l1 = ensureLocalL1Signer(keyDir, enclaveOpts);

      const btcDiskText = fs.readFileSync(btcPath, 'utf8');
      const edDiskText = fs.readFileSync(edPath, 'utf8');
      const l1DiskText = fs.readFileSync(path.join(keyDir, 'l1-signer.json'), 'utf8');

      // Zero plaintext key shares or private keys anywhere on disk!
      const btcShareHex = Buffer.from(dkgBtc.packages[0].secret.signingShare).toString('hex');
      const edShareHex = Buffer.from(dkgEd.packages[0].secret.signingShare).toString('hex');
      assert.equal(btcDiskText.includes(btcShareHex), false, 'BTC FROST share MUST NOT appear in plaintext on disk');
      assert.equal(edDiskText.includes(edShareHex), false, 'Ed25519 FROST share MUST NOT appear in plaintext on disk');
      assert.equal(l1DiskText.includes(l1.privKeyHex), false, 'L1 MultiSign privKey MUST NOT appear in plaintext on disk');
      assert.equal(JSON.parse(btcDiskText).sealed, true);
      assert.equal(JSON.parse(l1DiskText).sealed, true);

      // Cleanly decrypts with matching KEK & label
      const loadedBtc = loadKeyShare(keyDir, 'btc-schnorr.json', enclaveOpts);
      assert.equal(Buffer.from(loadedBtc.secret.signingShare).toString('hex'), btcShareHex);
      const loadedL1 = ensureLocalL1Signer(keyDir, enclaveOpts);
      assert.equal(loadedL1.privKeyHex, l1.privKeyHex);

      // Fail closed if Swarm locks (KEK missing)
      assert.throws(() => loadKeyShare(keyDir, 'btc-schnorr.json', { kekPath: missingFile }), /enclave_kek_required/);

      // AAD binds filename label: swapping btc-schnorr.json over ed25519.json MUST fail decryption!
      const swapDir = path.join(tmp, 'swap-attack');
      fs.mkdirSync(swapDir, { recursive: true });
      fs.copyFileSync(btcPath, path.join(swapDir, 'ed25519.json'));
      assert.throws(() => loadKeyShare(swapDir, 'ed25519.json', enclaveOpts), /enclave_decryption_failed/);

      // Tampering with GCM auth tag MUST fail!
      const tampered = JSON.parse(btcDiskText);
      tampered.tagHex = (tampered.tagHex.startsWith('ff') ? '00' : 'ff') + tampered.tagHex.slice(2);
      const tamPath = path.join(swapDir, 'btc-schnorr.json');
      fs.writeFileSync(tamPath, JSON.stringify(tampered));
      assert.throws(() => readSealedJson(tamPath, { ...enclaveOpts, expectedLabel: 'btc-schnorr.json' }), /enclave_decryption_failed/);

      // Legacy plaintext share auto-migrates in-place when KEK is mounted
      const legacyDir = path.join(tmp, 'legacy-migrate');
      saveKeyShareAtomic(legacyDir, 'btc-schnorr.json', dkgBtc.packages[1], { kekPath: missingFile, requireKek: false });
      assert.equal(JSON.parse(fs.readFileSync(path.join(legacyDir, 'btc-schnorr.json'), 'utf8')).sealed, undefined);
      const migrated = loadKeyShare(legacyDir, 'btc-schnorr.json', enclaveOpts);
      assert.equal(Buffer.from(migrated.secret.signingShare).toString('hex'), Buffer.from(dkgBtc.packages[1].secret.signingShare).toString('hex'));
      assert.equal(JSON.parse(fs.readFileSync(path.join(legacyDir, 'btc-schnorr.json'), 'utf8')).sealed, true);

      const posture = inspectKeyDirPosture(keyDir, enclaveOpts);
      assert.equal(posture.kekPresent, true);
      assert.equal(posture.allSealed, true);
      assert.equal(posture.filesSealed, 3);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('verifies zero-dep libsodium crypto_box_seal / openSwarmSealedKey + NaCl HSalsa20 & Poly1305 RFC test vectors', () => {
    // 1. Official jedisct1/libsodium test/default/core1.c & core2.c HSalsa20 vectors
    const core1Shared = Buffer.from('4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742', 'hex');
    assert.equal(
      hsalsa20(Buffer.alloc(16, 0), core1Shared).toString('hex'),
      '1b27556473e985d462cd51197a9a46c76009549eac6474f206c4ee0844f68389'
    );
    const hsKey = Buffer.from('1b27556473e985d462cd51197a9a46c76009549eac6474f206c4ee0844f68389', 'hex');
    const hsIn = Buffer.from('69696ee955b62b73cd62bda875fc73d6', 'hex');
    assert.equal(
      hsalsa20(hsIn, hsKey).toString('hex'),
      'dc908dda0b9344a953629b733820778880f3ceb421bb61b91cbd4c3e66256ce4'
    );

    // 2. Standard RFC 8439 Section 2.5.2 Poly1305 test vector
    const polyKey = Buffer.from('85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b', 'hex');
    const polyMsg = Buffer.from('Cryptographic Forum Research Group', 'utf8');
    assert.equal(poly1305Mac(polyMsg, polyKey).toString('hex'), 'a8061dc1305136c6c22b8baf0c0127a9');

    // 3. Round-trip SWMKEY-1-... sealed to HotPocket `ed<64-hex>` INSTANCE_PUBKEY (swarm_autolock.py compatible)
    const ownerPriv = crypto.randomBytes(32);
    const ownerPubHex = `ed${Buffer.from(ed25519.getPublicKey(ownerPriv)).toString('hex')}`;
    const swarmKey = 'SWMKEY-1-f7k9m2p4q8r1s5t3v6w0x2y4z7a9b1c3d5e7f9g1h3j5';

    const sealed = sealSwarmKeyForEd25519Pub(swarmKey, ownerPubHex);
    assert.equal(sealed.sealedBytes.length, 48 + Buffer.byteLength(swarmKey, 'utf8'));
    const opened = openSwarmSealedKey(sealed.sealedBase64, ownerPriv);
    assert.equal(opened, swarmKey);

    // Reject wrong Ed25519 private key
    const wrongPriv = crypto.randomBytes(32);
    assert.throws(() => openSwarmSealedKey(sealed.sealedBase64, wrongPriv), /sealed_box_mac_verification_failed/);

    // Reject 1-bit ciphertext tamper
    const badBuf = Buffer.from(sealed.sealedBytes);
    badBuf[badBuf.length - 1] ^= 0x01;
    assert.throws(() => openSwarmSealedKey(badBuf, ownerPriv), /sealed_box_mac_verification_failed/);

    // Reject non-SWMKEY format when validateSwarmKeyFormat is enabled
    const badFmt = sealSwarmKeyForEd25519Pub('not-a-swarm-key', ownerPubHex);
    assert.throws(() => openSwarmSealedKey(badFmt.sealedBase64, ownerPriv), /invalid_swarm_unlock_key_format/);
  });

  it('enforces RSA-PSS hostHardening attestation gate before unlocking Swarm or rotating superdex_kek', async () => {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' });

    const ownerPriv = crypto.randomBytes(32);
    const ownerPubHex = `ed${Buffer.from(ed25519.getPublicKey(ownerPriv)).toString('hex')}`;
    const swarmKey = 'SWMKEY-1-a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0u1v2';
    const sealedSwmKey = sealSwarmKeyForEd25519Pub(swarmKey, ownerPubHex).sealedBase64;
    const kekHex = crypto.randomBytes(32).toString('hex');

    const signReport = (hostHardening) => {
      const payload = { hostHardening, timestamp: Date.now() };
      const rawPayload = JSON.stringify(payload);
      const sig = crypto.sign('sha256', Buffer.from(rawPayload, 'utf8'), {
        key: privateKey,
        padding: crypto.constants.RSA_PKCS1_PSS_PADDING,
        saltLength: crypto.constants.RSA_PSS_SALTLEN_DIGEST,
      });
      return { payload, rawPayload, signature: sig.toString('base64'), publicKeyPem };
    };

    const goodHardening = {
      apparmorEnabled: true,
      apiProfile: 'sashimono-evernode-api (enforce)',
      apiConfined: true,
      sshGuardLoaded: true,
      sshDaemonConfined: true,
      unconfinedAdminSessions: 0,
      ptraceScope: 3,
      ptraceLocked: true,
      apiProfileHash: KNOWN_APPARMOR_PROFILE_HASHES.api[0],
      sshProfileHash: KNOWN_APPARMOR_PROFILE_HASHES.ssh[0],
      teeType: 'none',
    };

    // Unit attestation checks across Ubuntu 24.04, Ubuntu 20.04, tampered hash, unconfined SSH, ptrace drift, TEE requirement
    const goodSigned = signReport(goodHardening);
    assert.equal(verifySafeEnclaveAttestation(goodSigned.payload, {
      signatureBase64: goodSigned.signature,
      publicKeyPem,
      signedRaw: goodSigned.rawPayload,
      requireSignature: true,
    }).ok, true);

    assert.equal(verifySafeEnclaveAttestation({
      hostHardening: {
        ...goodHardening,
        apiProfileHash: KNOWN_APPARMOR_PROFILE_HASHES.api[1],
        sshProfileHash: KNOWN_APPARMOR_PROFILE_HASHES.ssh[1],
        teeType: 'sev-snp',
      },
    }, { requireTee: true }).ok, true);

    assert.equal(verifySafeEnclaveAttestation({
      hostHardening: { ...goodHardening, apiProfileHash: 'deadbeef' },
    }).ok, false);
    assert.equal(verifySafeEnclaveAttestation({
      hostHardening: { ...goodHardening, ptraceScope: 1 },
    }).ok, false);
    assert.equal(verifySafeEnclaveAttestation({
      hostHardening: { ...goodHardening, unconfinedAdminSessions: 1 },
    }).ok, false);
    assert.equal(verifySafeEnclaveAttestation({ hostHardening: goodHardening }, { requireTee: true }).ok, false);

    // End-to-end mock evrPanel host API unlock flow
    let currentHardening = goodHardening;
    const unlockedCalls = [];
    const rotatedSecrets = [];
    const srv = await startJsonServer((req, bodyText) => {
      if (req.method === 'GET' && req.url === '/integrity') {
        return { body: signReport(currentHardening) };
      }
      if (req.method === 'GET' && req.url.startsWith('/api-swarmunlock')) {
        return { body: { swmkey_instanceKey: sealedSwmKey } };
      }
      if (req.method === 'POST' && req.url === '/api-swarmunlock') {
        unlockedCalls.push(JSON.parse(bodyText));
        return { body: { ok: true } };
      }
      if (req.method === 'POST' && req.url === '/api-secrets') {
        rotatedSecrets.push(JSON.parse(bodyText));
        return { body: { ok: true } };
      }
      return { status: 404, body: { error: 'not_found' } };
    });

    try {
      // 1. Valid Safe Enclave host unlocks & receives rotated superdex_kek
      const okRes = await attestAndUnlockSafeEnclaveNode({
        hostUrl: srv.url,
        uriTokenId: 'deadbeef'.repeat(8),
        ownerRawPrivHex: ownerPriv.toString('hex'),
        kekHex,
      });
      assert.equal(okRes.ok, true);
      assert.equal(okRes.unlocked, true);
      assert.equal(okRes.secretsRotated, true);
      assert.equal(unlockedCalls.length, 1);
      assert.equal(unlockedCalls[0].unlockKey, swarmKey);
      assert.equal(rotatedSecrets.length, 1);
      assert.equal(rotatedSecrets[0].secrets.superdex_kek, kekHex);

      // 2. Compromised host (unconfined root SSH session open!) MUST NOT receive SWMKEY or KEK!
      currentHardening = { ...goodHardening, unconfinedAdminSessions: 1 };
      const blockedRes = await attestAndUnlockSafeEnclaveNode({
        hostUrl: srv.url,
        uriTokenId: 'deadbeef'.repeat(8),
        ownerRawPrivHex: ownerPriv.toString('hex'),
        kekHex,
      });
      assert.equal(blockedRes.ok, false);
      assert.equal(blockedRes.unlocked, false);
      assert.ok(blockedRes.error.includes('unconfined_admin_sessions:1'));
      assert.equal(unlockedCalls.length, 1, 'SWMKEY MUST NOT be transmitted to an unconfined host');
      assert.equal(rotatedSecrets.length, 1, 'superdex_kek MUST NOT be transmitted to an unconfined host');
    } finally {
      await srv.close();
    }
  });

  it('builds valid Safe Enclave image-tag settings, prioritizes *.local shared host nodes, and merges /run/secrets/superdex_rpc', () => {
    assert.equal(escapeSashimonoTagValue('https://a-b.io/v1 $x'), 'https:______a..b.io___v1__...x');

    const img = buildSafeEnclaveImageRef({
      baseImage: 'ghcr.io/evrpanel/hpcore:0.6.6-ubt.24-njs.20',
      secLevel: 'high',
      secrets: ['superdex_kek', 'superdex_rpc'],
      volumes: ['keys'],
      extend: 'all',
      env: { NODE_ENV: 'production' },
    });
    assert.equal(
      img,
      'ghcr.io/evrpanel/hpcore:0.6.6-ubt.24-njs.20--seclevel--high--extend--all--vol--keys--sec--superdex_kek--sec--superdex_rpc--env--NODE_ENV-production'
    );

    // Reject reserved host env vars & invalid volumes
    assert.throws(() => buildSafeEnclaveImageRef({ env: { INTERNAL_SECURITY_LEVEL: 'none' } }), /Reserved Sashimono host env key/);
    assert.throws(() => buildSafeEnclaveImageRef({ volumes: ['contract'] }), /Invalid Safe Enclave volume/);

    // Custom round-robin --domain-- switch validation (single hyphens preserved literally per user-install.sh DOMAIN_REGEX)
    assert.equal(normalizeAndValidateCustomDomain('https://Trade.My-Super-Dex.io/'), 'trade.my-super-dex.io');
    assert.throws(() => normalizeAndValidateCustomDomain('localhost'), /publicly routable/);
    assert.throws(() => normalizeAndValidateCustomDomain('node.local'), /publicly routable/);
    assert.throws(() => normalizeAndValidateCustomDomain('1.2.3.4'), /IP literal/);
    assert.throws(() => normalizeAndValidateCustomDomain('bad--dash.example.com'), /"--"/);
    assert.throws(() => normalizeAndValidateCustomDomain('*.example.com'), /bare FQDN/);
    const imgWithDomain = buildSafeEnclaveImageRef({
      baseImage: 'evernode/sashimono:hp.0.6.5-beta-ubt.20.04-njs.20',
      secLevel: 'mid',
      domain: 'my-super-dex.io',
      extend: 'all',
      volumes: ['var'],
      secrets: ['superdex_kek'],
      numberedSwitches: true,
    });
    assert.equal(
      imgWithDomain,
      'evernode/sashimono:hp.0.6.5-beta-ubt.20.04-njs.20--seclevel--mid--domain--my-super-dex.io--extend--all--vol1--var--sec1--superdex_kek'
    );
    assert.throws(() => buildSafeEnclaveImageRef({ secrets: ['high'] }), /Ambiguous legacy secret name/);

    // *.local shared host nodes (xahau.local / xrpl.local) prioritize ahead of public WAN endpoints
    assert.equal(isLocalDaemonUrl('https://xahau.local'), true);
    assert.equal(isLocalDaemonUrl('https://xrpl.local'), true);
    assert.equal(isLocalDaemonUrl('https://xahau.network'), false);
    const ordered = normalizeEndpointList(['https://xahau.network', 'https://xahau.local', 'https://xrplcluster.com'], null);
    assert.equal(ordered[0], 'https://xahau.local');

    // Secret RPC loader & deep-merge outside contract_fs
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'superdex-rpc-sec-'));
    try {
      const rpcSecFile = path.join(tmp, 'superdex_rpc');
      fs.writeFileSync(rpcSecFile, PLACEHOLDER_SECRET);
      assert.deepEqual(loadEnclaveRpcSecrets(rpcSecFile), {});

      fs.writeFileSync(rpcSecFile, JSON.stringify({
        btc: { rpcPassword: 'enclave-only-password' },
        useHostXahauLocal: true,
      }));
      const loaded = loadEnclaveRpcSecrets(rpcSecFile);
      const baseRpc = { btc: { rpcUrl: 'http://127.0.0.1:8332', rpcUser: 'sdex' }, xah: { rpcUrls: ['https://xahau.network'] } };
      const merged = mergeRpcConfigSecrets(baseRpc, loaded, { XAHAU_NODE: 'https://xahau.local' });
      assert.equal(merged.btc.rpcPassword, 'enclave-only-password');
      assert.equal(merged.btc.rpcUser, 'sdex');
      assert.equal(baseRpc.btc.rpcPassword, undefined, 'baseRpc inside contract_fs MUST NOT be mutated');
      assert.equal(merged.xah.rpcUrls[0], 'https://xahau.local');

      // Isolated volume `/keys` preference inside container contract_fs
      const mockIso = path.join(tmp, 'iso-keys');
      fs.mkdirSync(mockIso, { recursive: true });
      const dirs = resolveRuntimeDirs('/contract/contract_fs/mnt', { isolatedVolumeDir: mockIso });
      assert.equal(dirs.keyDir, mockIso);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('runs a 5-node HotPocket cluster with distinct per-node /run/secrets/superdex_kek (requireKek=true) + hpcore-0.6.6 consensus_fallback', async () => {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'superdex-5node-enclave-'));
    try {
      const nodes = Array.from({ length: 5 }, (_, i) => {
        const priv = crypto.randomBytes(32);
        const pub = Buffer.from(ed25519.getPublicKey(priv)).toString('hex');
        const nodeRoot = path.join(tmpRoot, `node-${i + 1}`);
        const stateDir = path.join(nodeRoot, 'contract_fs', 'state');
        const keyDir = path.join(nodeRoot, 'keys');
        const cacheDir = path.join(nodeRoot, 'cache');
        const kekFile = path.join(nodeRoot, 'superdex_kek');
        fs.mkdirSync(stateDir, { recursive: true });
        // Distinct 256-bit wrapping KEK per independent Safe Enclave validator!
        fs.writeFileSync(kekFile, crypto.randomBytes(32).toString('hex'), { mode: 0o400 });
        return { index: i + 1, pub, stateDir, keyDir, cacheDir, kekFile };
      }).sort((a, b) => (a.pub < b.pub ? -1 : 1));

      const bridges = nodes.map(
        (n) => new SuperDexLiveBridge({ keyDir: n.keyDir, cacheDir: n.cacheDir, rpcConfig: {}, timeoutMs: 3000 })
      );

      let lcl = 0;
      let ts = 1_767_000_000_000;
      const runAll = async (extraCtx = {}) => {
        lcl += 1;
        ts += 2000;
        const pipe = new AsyncNplPipe(nodes.map((n) => n.pub));
        return Promise.all(
          nodes.map((n, idx) => {
            const nodeConfig = {
              ...BASE_CONFIG,
              clusterId: 'superdex-safe-enclave-test',
              quorumThreshold: 4,
              quorumSize: 5,
              safeEnclave: {
                requireKek: true,
                kekPath: n.kekFile,
              },
            };
            const ctx = makeRoundCtx({
              nodePubKey: n.pub,
              pipe,
              lclSeqNo: lcl,
              timestamp: ts,
              ...extraCtx,
            });
            return runHotPocketRound(ctx, {
              stateDir: n.stateDir,
              keyDir: n.keyDir,
              config: nodeConfig,
              bridge: bridges[idx],
            }).then((res) => ({ res, replies: ctx._replies }));
          })
        );
      };

      // Round 1: Live 4-of-5 dual-curve FROST DKG across all 9 L1 chains with sealed enclave shares!
      const r1 = await runAll();
      const vaults = r1[0].res.state.vaultAddresses;
      assert.ok(vaults.BTC.startsWith('bc1p'));
      assert.ok(vaults.LTC.startsWith('ltc1p'));
      assert.ok(vaults.SOL);
      assert.ok(vaults.ALGO);
      assert.ok(vaults.NEAR);

      // Every node's on-disk key shares are AES-256-GCM encrypted with its own unique KEK,
      // yet consensus `state.json` SHA-256 is 100% byte-identical across all 5 validators!
      const h0 = hashDir(nodes[0].stateDir);
      for (let i = 0; i < nodes.length; i++) {
        assert.equal(hashDir(nodes[i].stateDir), h0, `Node ${i + 1} stateHash diverged!`);
        for (const fname of ['btc-schnorr.json', 'ed25519.json', 'l1-signer.json', 'cluster-meta.json']) {
          const parsed = JSON.parse(fs.readFileSync(path.join(nodes[i].keyDir, fname), 'utf8'));
          assert.equal(parsed.sealed, true, `${fname} on node ${i + 1} MUST be AES-256-GCM sealed`);
        }
      }

      // Readonly status reports secret-free Safe Enclave posture (`allSealed: true`)
      const statusRound = await runAll({
        readonly: true,
        userMessages: [{ publicKey: 'auditor', payload: { type: 'status' } }],
      });
      const stReply = statusRound[0].replies[0].data;
      assert.equal(stReply.ok, true);
      assert.equal(stReply.safeEnclave.kekPresent, true);
      assert.equal(stReply.safeEnclave.allSealed, true);
      assert.equal(stReply.safeEnclave.requireKek, true);

      // hpcore-0.6.6 `consensus_fallback` round executes safely without mutating state.json!
      const fbRound = await runAll({ mode: 'consensus_fallback', nonConsensusRounds: 3 });
      assert.equal(fbRound[0].res.fallback, true);
      assert.equal(fbRound[0].res.nonConsensusRounds, 3);
      for (let i = 0; i < nodes.length; i++) {
        assert.equal(hashDir(nodes[i].stateDir), h0, `consensus_fallback MUST NOT mutate state.json on node ${i + 1}`);
      }
    } finally {
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });

  it('enforces fail-closed pre-KEK boot, ReadRequest-only tmpfs KEK provisioning, isolated /var/tmp volume, 5/5 sealed files (incl. xmr-view.json) & numbered switches', async () => {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'superdex-enclave-v2-'));
    try {
      // 1. Numbered switches (evrPanel 2.99x & 3.1 compatible, <= 128 chars!)
      const imgV299 = buildSafeEnclaveImageRef({
        baseImage: 'evernode/sashimono:hp.0.6.5-beta-ubt.20.04-njs.20',
        secLevel: null,
        extend: 'all',
        volumes: ['var/tmp'],
        secrets: ['superdex_kek'],
        numberedSwitches: true,
      });
      assert.equal(
        imgV299,
        'evernode/sashimono:hp.0.6.5-beta-ubt.20.04-njs.20--extend--all--vol1--var___tmp--sec1--superdex_kek'
      );
      assert.ok(imgV299.length <= 128, `Expected <= 128 chars, got ${imgV299.length}`);

      const imgV31 = buildSafeEnclaveImageRef({
        baseImage: 'ghcr.io/evrpanel/hpcore:0.6.6-ubt.24-njs.20',
        secLevel: 'mid',
        extend: 'all',
        volumes: ['var/tmp'],
        secrets: ['superdex_kek'],
        numberedSwitches: true,
      });
      assert.equal(
        imgV31,
        'ghcr.io/evrpanel/hpcore:0.6.6-ubt.24-njs.20--seclevel--mid--extend--all--vol1--var___tmp--sec1--superdex_kek'
      );
      assert.ok(imgV31.length <= 128);

      // 2. Public evrPanel telemetry inspection (verified AppArmor + Yama + honest tee=none)
      const pubTel = inspectPublicEvrPanelTelemetry({
        apiVersion: 3.1,
        version: '1.0.1',
        cpuModelName: 'Intel(R) Xeon(R) CPU E5-2699A v4',
        userinstall: { version: '3.1' },
        hostHardening: {
          apparmorEnabled: true,
          apiProfile: 'sashimono-evernode-api (enforce)',
          apiConfined: true,
          sshGuardLoaded: true,
          sshDaemonConfined: true,
          unconfinedAdminSessions: 0,
          ptraceScope: 3,
          ptraceLocked: true,
          apiProfileHash: KNOWN_APPARMOR_PROFILE_HASHES.api[0],
          sshProfileHash: KNOWN_APPARMOR_PROFILE_HASHES.ssh[0],
          teeType: 'none',
        },
        tee: { supported: false, type: 'none', tsmConfigfs: false, provider: null, device: null },
      });
      assert.equal(pubTel.hostHardeningVerified, true);
      assert.equal(pubTel.tee.supported, false);
      assert.equal(pubTel.tee.type, 'none');

      // 3. Isolated /var/tmp mount detection + /contract/env.vars securityLevel parsing
      const mockVarTmp = path.join(tmpRoot, 'var-tmp-vol');
      const mockRamDir = path.join(tmpRoot, 'ram-shm');
      fs.mkdirSync(mockVarTmp, { recursive: true });
      fs.mkdirSync(mockRamDir, { recursive: true });

      const fakeMountInfo = [
        '10 1 8:1 / / rw,relatime - ext4 /dev/sda1 rw',
        `11 10 8:1 /vol1 ${mockVarTmp} rw,relatime - ext4 /dev/sda1 rw`,
        `12 10 0:30 / ${mockRamDir} rw,nosuid,nodev - tmpfs shm rw,size=65536k`,
      ].join('\n');

      const miVar = inspectPathMountInfo(path.join(mockVarTmp, 'superdex-keys'), fakeMountInfo);
      assert.equal(miVar.mountPoint, mockVarTmp);
      assert.equal(isIsolatedKeysDirectory(path.join(mockVarTmp, 'superdex-keys'), { mountInfoText: fakeMountInfo }).isolated, true);

      const resolvedDirs = resolveRuntimeDirs('/contract/contract_fs/mnt', {
        isolatedVolumeDir: path.join(tmpRoot, 'no-such-keys'),
        fallbackIsolatedMountDir: mockVarTmp,
        mountInfoText: fakeMountInfo,
      });
      assert.equal(resolvedDirs.keyDir, path.join(mockVarTmp, 'superdex-keys'));

      // 3b. Verify --vol1--var topology: vol1 mounted at /var with writable 1777 tmp subdir inside vol1
      const mockVarVol = path.join(tmpRoot, 'vol1-var');
      const mockVarSubTmp = path.join(mockVarVol, 'tmp');
      fs.mkdirSync(mockVarSubTmp, { recursive: true });
      const varMountInfo = [
        '10 1 8:1 / / rw,relatime - ext4 /dev/sda1 rw',
        `11 10 8:1 /vol1 ${mockVarVol} rw,relatime - ext4 /dev/sda1 rw`,
        `12 10 0:30 / ${mockRamDir} rw,nosuid,nodev - tmpfs shm rw,size=65536k`,
      ].join('\n');
      const resolvedVarDirs = resolveRuntimeDirs('/contract/contract_fs/mnt/rw/state', {
        isolatedVolumeDir: path.join(tmpRoot, 'no-such-keys'),
        fallbackIsolatedMountDir: mockVarSubTmp,
        mountInfoText: varMountInfo,
      });
      assert.equal(resolvedVarDirs.keyDir, path.join(mockVarSubTmp, 'superdex-keys'));
      const varIso = isIsolatedKeysDirectory(resolvedVarDirs.keyDir, { mountInfoText: varMountInfo });
      assert.equal(varIso.isolated, true);
      assert.equal(varIso.mountPoint, mockVarVol);

      // 4. 3-node cluster: fail-closed pre-KEK -> ReadRequest-only owner-signed sealed KEK -> 5/5 sealed files (15/15)
      const ownerPriv = crypto.randomBytes(32);
      const ownerPubHex = `ed${Buffer.from(ed25519.getPublicKey(ownerPriv)).toString('hex')}`;
      const wrongOwnerPriv = crypto.randomBytes(32);
      const signOwner = (payloadObj, privBytes) =>
        Buffer.from(ed25519.sign(Buffer.from(canonicalStringify(payloadObj), 'utf8'), privBytes)).toString('hex');

      const nodes = Array.from({ length: 3 }, (_, i) => {
        const priv = crypto.randomBytes(32);
        const pubRaw = Buffer.from(ed25519.getPublicKey(priv)).toString('hex');
        const pub = `ed${pubRaw}`;
        const nodeRoot = path.join(tmpRoot, `n${i + 1}`);
        const stateDir = path.join(nodeRoot, 'contract_fs', 'state');
        const volMount = path.join(nodeRoot, 'vol-var-tmp');
        const keyDir = path.join(volMount, 'superdex-keys');
        const cacheDir = path.join(nodeRoot, 'cache');
        const placeholderKek = path.join(nodeRoot, 'swarm_placeholder_kek');
        const ramKek = path.join(mockRamDir, `superdex_kek_n${i + 1}`);
        fs.mkdirSync(stateDir, { recursive: true });
        fs.mkdirSync(keyDir, { recursive: true, mode: 0o700 });
        fs.writeFileSync(path.join(nodeRoot, 'env.vars'), 'INTERNAL_SECURITY_LEVEL=mid\nHOST_DOMAIN_ADDRESS=test.local\n');
        fs.writeFileSync(placeholderKek, PLACEHOLDER_SECRET, { mode: 0o400 });
        const nodeMountInfo = [
          '10 1 8:1 / / rw,relatime - ext4 /dev/sda1 rw',
          `11 10 8:1 /vol1 ${volMount} rw,relatime - ext4 /dev/sda1 rw`,
          `12 10 0:30 / ${mockRamDir} rw,nosuid,nodev - tmpfs shm rw,size=65536k`,
        ].join('\n');
        return {
          index: i + 1,
          pub,
          privHex: `ed${priv.toString('hex')}${pubRaw}`,
          stateDir,
          keyDir,
          cacheDir,
          placeholderKek,
          ramKek,
          nodeMountInfo,
        };
      }).sort((a, b) => (a.pub < b.pub ? -1 : 1));

      const bridges = nodes.map(
        (n) => new SuperDexLiveBridge({ keyDir: n.keyDir, cacheDir: n.cacheDir, rpcConfig: {}, timeoutMs: 3000 })
      );

      const makeNodeCfg = (n) => ({
        ...BASE_CONFIG,
        clusterId: 'superdex-enclave-v2-test',
        quorumThreshold: 2,
        quorumSize: 3,
        genesisBootstrap: { ownerPubKeyHex: ownerPubHex },
        safeEnclave: {
          requireKek: true,
          kekPath: n.placeholderKek,
          ramKekPath: n.ramKek,
          mountInfoText: n.nodeMountInfo,
        },
      });

      let lcl = 0;
      let ts = 1_768_000_000_000;
      const runCluster = async (extraByIdx = () => ({})) => {
        lcl += 1;
        ts += 2000;
        const pipe = new AsyncNplPipe(nodes.map((n) => n.pub));
        return Promise.all(
          nodes.map((n, idx) => {
            const extra = extraByIdx(n, idx) || {};
            const ctx = makeRoundCtx({
              nodePubKey: n.pub,
              nodePrivKey: n.privHex,
              contractId: 'cid-enclave-v2',
              pipe,
              lclSeqNo: lcl,
              timestamp: ts,
              ...extra,
            });
            return runHotPocketRound(ctx, {
              stateDir: n.stateDir,
              keyDir: n.keyDir,
              config: makeNodeCfg(n),
              bridge: bridges[idx],
            }).then((res) => ({ res, replies: ctx._replies }));
          })
        );
      };

      // Round 1 (pre-KEK): MUST fail closed with ZERO key files written to disk!
      await runCluster();
      for (const n of nodes) {
        assert.deepEqual(fs.readdirSync(n.keyDir), [], `Node ${n.index} MUST NOT write any plaintext key files pre-KEK`);
        const p = inspectKeyDirPosture(n.keyDir, { ...makeNodeCfg(n).safeEnclave, stateDir: n.stateDir });
        assert.equal(p.kekPresent, false);
        assert.equal(p.requireKek, true);
        assert.equal(p.isolatedKeysVolume, true);
        assert.equal(p.securityLevel, 'mid');
        assert.equal(p.filesTotal, 0);
      }

      // Reject consensus-channel KEK provisioning attempt!
      const badChanPayload = {
        action: 'enclave_provision_kek',
        contractId: 'cid-enclave-v2',
        nodePublicKey: nodes[0].pub,
        sealedKekBase64: sealKekForValidatorNode(crypto.randomBytes(32), nodes[0].pub).sealedBase64,
        timestampMs: Date.now(),
      };
      const badChanRound = await runCluster((_, idx) => (
        idx === 0
          ? {
              userMessages: [{
                publicKey: ownerPubHex,
                payload: { type: 'enclave_provision_kek', payload: badChanPayload, signatureHex: signOwner(badChanPayload, ownerPriv) },
              }],
            }
          : {}
      ));
      assert.equal(badChanRound[0].replies[0].data.ok, false);
      assert.equal(badChanRound[0].replies[0].data.error, 'kek_provision_requires_readonly_channel');

      // Reject unauthorized signature, wrong nodePublicKey, and expired timestamp over readonly channel!
      const badSigRes = await runCluster((_, idx) => (
        idx === 0
          ? {
              readonly: true,
              userMessages: [{
                publicKey: ownerPubHex,
                payload: { type: 'enclave_provision_kek', payload: badChanPayload, signatureHex: signOwner(badChanPayload, wrongOwnerPriv) },
              }],
            }
          : { readonly: true }
      ));
      assert.equal(badSigRes[0].replies[0].data.ok, false);
      assert.equal(badSigRes[0].replies[0].data.error, 'unauthorized_owner_signature');

      const wrongNodePayload = { ...badChanPayload, nodePublicKey: nodes[1].pub };
      const wrongNodeRes = await runCluster((_, idx) => (
        idx === 0
          ? {
              readonly: true,
              userMessages: [{
                publicKey: ownerPubHex,
                payload: { type: 'enclave_provision_kek', payload: wrongNodePayload, signatureHex: signOwner(wrongNodePayload, ownerPriv) },
              }],
            }
          : { readonly: true }
      ));
      assert.equal(wrongNodeRes[0].replies[0].data.ok, false);
      assert.equal(wrongNodeRes[0].replies[0].data.error, 'enclave_kek_node_mismatch');

      // Valid owner-signed per-validator sealed KEK provisioning over readonly channel!
      const provRes = await runCluster((n) => {
        const kekBuf = crypto.randomBytes(32);
        const sealed = sealKekForValidatorNode(kekBuf, n.pub);
        kekBuf.fill(0);
        const payload = {
          action: 'enclave_provision_kek',
          contractId: 'cid-enclave-v2',
          nodePublicKey: n.pub,
          sealedKekBase64: sealed.sealedBase64,
          timestampMs: Date.now(),
        };
        return {
          readonly: true,
          userMessages: [{
            publicKey: ownerPubHex,
            payload: { type: 'enclave_provision_kek', payload, signatureHex: signOwner(payload, ownerPriv) },
          }],
        };
      });
      for (let i = 0; i < nodes.length; i++) {
        const rep = provRes[i].replies[0].data;
        assert.equal(rep.ok, true);
        assert.equal(rep.kekSource, 'ram_tmpfs');
        assert.equal(rep.safeEnclave.kekPresent, true);
        assert.equal(rep.safeEnclave.kekSource, 'ram_tmpfs');
      }

      // Next consensus round: DKG completes and seals ALL 5/5 key files (including xmr-view.json) on isolated volume!
      const dkgRound = await runCluster();
      assert.ok(dkgRound[0].res.state.vaultAddresses.XMR.startsWith('4'));
      const h0 = hashDir(nodes[0].stateDir);
      let totalSealed = 0;
      for (let i = 0; i < nodes.length; i++) {
        assert.equal(hashDir(nodes[i].stateDir), h0);
        const p = inspectKeyDirPosture(nodes[i].keyDir, { ...makeNodeCfg(nodes[i]).safeEnclave, stateDir: nodes[i].stateDir });
        assert.equal(p.kekPresent, true);
        assert.equal(p.kekSource, 'ram_tmpfs');
        assert.equal(p.requireKek, true);
        assert.equal(p.isolatedKeysVolume, true);
        assert.equal(p.securityLevel, 'mid');
        assert.equal(p.filesTotal, 5);
        assert.equal(p.filesSealed, 5);
        assert.equal(p.allSealed, true);
        totalSealed += p.filesSealed;
        // Confirm loadEnclaveKekWithSource reports ram_tmpfs
        const loaded = loadEnclaveKekWithSource(makeNodeCfg(nodes[i]).safeEnclave);
        assert.equal(loaded.source, 'ram_tmpfs');
        assert.equal(loaded.key.length, 32);
        loaded.key.fill(0);
      }
      assert.equal(totalSealed, 15);
    } finally {
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });

  it('exposes treasuryBalances & rpcDiagnostics on status/vaults reads and skips idle Monero block scans when maxBlocksPerRound=0', async () => {
    const fakeState = {
      clusterId: 'diag-test',
      lastRound: 12,
      lastTimestampMs: 1700000000000,
      vaultAddresses: { XAH: 'rTest' },
      vaultTotals: { EVR: '10000', XMR: '0' },
      treasuryBalances: { EVR: '25' },
      quarantinedUntilRound: {},
      btcUtxos: {},
      ltcUtxos: {},
      adaUtxos: {},
      xmrOutputs: {},
      xmrSubaddressPool: {},
      depositIntents: {},
      rfqIntents: {},
      ilpStreams: {},
      delayedWithdrawals: [],
    };
    const diag = { lclSeqNo: 12, chains: { XAH: { ok: true, lastLedger: 27920800, obsCount: 0 } } };
    const stResp = handleReadRequest(fakeState, BASE_CONFIG, { type: 'status' }, 'abc123', { rpcDiagnostics: diag });
    assert.equal(stResp.ok, true);
    assert.deepEqual(stResp.treasuryBalances, { EVR: '25' });
    assert.deepEqual(stResp.rpcDiagnostics, diag);

    const vResp = handleReadRequest(fakeState, BASE_CONFIG, { type: 'vaults' }, 'abc123', {});
    assert.equal(vResp.ok, true);
    assert.deepEqual(vResp.treasuryBalances, { EVR: '25' });

    // MoneroDaemonRpcAdapter with maxBlocksPerRound: 0 returns [] immediately without touching unreachable network URLs
    const spendPubHex = Buffer.from(ed25519.getPublicKey(crypto.randomBytes(32))).toString('hex');
    const viewPrivHex = crypto.randomBytes(32).toString('hex');
    const xmrAdapter = new MoneroDaemonRpcAdapter({
      rpcUrls: ['http://127.0.0.1:1'],
      spendPubKeyHex: spendPubHex,
      viewPrivKeyHex: viewPrivHex,
      maxBlocksPerRound: 0,
      timeoutMs: 200,
    });
    assert.equal(xmrAdapter.maxBlocksPerRound, 0);
    const obs = await xmrAdapter.syncAndObserve(new Set());
    assert.deepEqual(obs, []);
    assert.equal(typeof xmrAdapter.verifyDirectDelivery, 'function');
  });
});
