'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { ed25519 } = require('@noble/curves/ed25519.js');

const {
  deriveXrplKeypairFromSecret,
  signXrplSingleSigAny,
  verifyXrplSingleSig,
  buildXrplPayment,
  encodeStellarPublicKey,
  buildStellarLockVaultTx,
  signStellarTx,
  verifyStellarEnvelopeSignatures,
} = require('../src/chains/tx-codecs');
const { NplBroker, ensureClusterFrostKeys } = require('../src/bridge/npl-bus');
const {
  buildDeterministicZip,
  encodeBsonUploadDocument,
  decodeFlatBsonDocument,
  buildSashimonoBundle,
} = require('../deploy/testnet/sashimono-bundle');

describe('Testnet L1 Seed/Lock Codecs, Vault Binding & Evernode Sashimono Packager', () => {
  it('derives and signs XRPL/Xahau transactions across raw Ed25519 hex, sEd... seeds, and s... secp256k1 seeds', () => {
    // Verified live Xahau Testnet vector: sh2ZP5t6ZkxFevqgNeA5tvLTAQsLk -> rfkZo9w7cgMtGVbcdMFJULfdTXVwrMjFwQ
    const kpSecp = deriveXrplKeypairFromSecret('sh2ZP5t6ZkxFevqgNeA5tvLTAQsLk');
    assert.equal(kpSecp.keyType, 'secp256k1');
    assert.equal(kpSecp.account, 'rfkZo9w7cgMtGVbcdMFJULfdTXVwrMjFwQ');

    const tx = buildXrplPayment({
      account: kpSecp.account,
      destination: 'rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh',
      amount: '1000000',
      feeDrops: '200',
      sequence: 1,
      networkId: 21338,
    });
    const signedSecp = signXrplSingleSigAny(tx, 'sh2ZP5t6ZkxFevqgNeA5tvLTAQsLk');
    assert.equal(signedSecp.keyType, 'secp256k1');
    assert.equal(verifyXrplSingleSig(signedSecp.tx), true);

    // Raw 32-byte Ed25519 hex key
    const edPriv = crypto.randomBytes(32);
    const kpEd = deriveXrplKeypairFromSecret(edPriv.toString('hex'));
    assert.equal(kpEd.keyType, 'ed25519');
    const signedEd = signXrplSingleSigAny({ ...tx, Account: kpEd.account }, edPriv.toString('hex'));
    assert.equal(signedEd.keyType, 'ed25519');
    assert.equal(verifyXrplSingleSig(signedEd.tx), true);

    // Tampered TxnSignature must fail verification
    assert.equal(verifyXrplSingleSig({ ...signedSecp.tx, Sequence: 2 }), false);
  });

  it('builds a valid atomic multi-op Stellar SetOptions vault lock transaction (N signers + masterWeight=0)', () => {
    const masterPriv = crypto.randomBytes(32);
    const masterPub = Buffer.from(ed25519.getPublicKey(masterPriv));
    const source = encodeStellarPublicKey(masterPub);
    const signers = Array.from({ length: 5 }, () =>
      encodeStellarPublicKey(Buffer.from(ed25519.getPublicKey(crypto.randomBytes(32))))
    );

    const passphrase = 'Test SDF Network ; September 2015';
    const txXdr = buildStellarLockVaultTx({ source, sequence: 42n, signers, quorum: 4 });
    assert.ok(Buffer.isBuffer(txXdr) && txXdr.length > 250);

    const sig = signStellarTx(txXdr, masterPriv, passphrase);
    const check = verifyStellarEnvelopeSignatures(txXdr, [sig], passphrase, new Set([masterPub.toString('hex')]), 1);
    assert.equal(check.ok, true);
  });

  it('binds explicit config.vaultAccounts in ensureClusterFrostKeys while preserving Taproot DKG for BTC', async () => {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'superdex-vault-bind-'));
    try {
      const members = Array.from({ length: 3 }, (_, i) => `ed${(i + 1).toString(16).padStart(64, '0')}`).sort();
      const subs = new Map();
      const queues = new Map();
      const broadcast = (sender, msg) => {
        const buf = Buffer.isBuffer(msg) ? msg : Buffer.from(String(msg), 'utf8');
        for (const t of members) {
          const cb = subs.get(t);
          if (cb) setImmediate(() => cb({ publicKey: sender }, Buffer.from(buf)));
          else {
            if (!queues.has(t)) queues.set(t, []);
            queues.get(t).push([sender, Buffer.from(buf)]);
          }
        }
      };

      const customVaults = {
        XAH: 'rfkZo9w7cgMtGVbcdMFJULfdTXVwrMjFwQ',
        XRP: 'rE72QVi21b6K3tDx2m9Qx91pNdaHmcgpGP',
        XLM: 'GABAGZXGWKWQZXU3DIISHG7Q2ZWB3WOX4ZLTIZMWPL7TBIP22A55KJMO',
      };
      const config = { quorumThreshold: 2, quorumSize: 3, btcNetwork: 'regtest', vaultAccounts: customVaults };

      const results = await Promise.all(
        members.map((pub, idx) => {
          const ctx = {
            publicKey: pub,
            lclSeqNo: 1,
            readonly: false,
            unl: {
              list: () => members.map((k) => ({ publicKey: k })),
              onMessage: (cb) => {
                subs.set(pub, cb);
                for (const [s, b] of queues.get(pub) || []) setImmediate(() => cb({ publicKey: s }, b));
                queues.delete(pub);
              },
              send: async (m) => broadcast(pub, m),
            },
          };
          const broker = new NplBroker(ctx);
          return ensureClusterFrostKeys({
            ctx,
            broker,
            keyDir: path.join(tmpRoot, `node-${idx}`),
            config,
            timeoutMs: 4000,
          });
        })
      );

      for (const r of results) {
        assert.equal(r.ready, true);
        assert.ok(r.vaultAddresses.BTC.startsWith('bcrt1p'));
        assert.equal(r.vaultAddresses.BTC, results[0].vaultAddresses.BTC);
        assert.equal(r.vaultAddresses.XAH, customVaults.XAH);
        assert.equal(r.vaultAddresses.XRP, customVaults.XRP);
        assert.equal(r.vaultAddresses.XLM, customVaults.XLM);
      }
    } finally {
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });

  it('produces byte-deterministic Sashimono ZIP bundles and valid BSON upload documents', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'superdex-sashimono-'));
    try {
      const z1 = buildDeterministicZip([
        { name: 'b.txt', data: 'hello', mode: 0o644 },
        { name: 'a.sh', data: '#!/bin/sh\nexit 0\n', mode: 0o755 },
      ]);
      const z2 = buildDeterministicZip([
        { name: 'a.sh', data: '#!/bin/sh\nexit 0\n', mode: 0o755 },
        { name: 'b.txt', data: 'hello', mode: 0o644 },
      ]);
      assert.ok(z1.equals(z2), 'ZIP entries must sort deterministically');

      const bson = encodeBsonUploadDocument(z1);
      const decoded = decodeFlatBsonDocument(bson);
      assert.equal(decoded.type, 'upload');
      assert.ok(Buffer.isBuffer(decoded.content));
      assert.ok(decoded.content.equals(z1));

      const built = buildSashimonoBundle({
        outDir: path.join(tmpDir, 'dist'),
        outZipPath: path.join(tmpDir, 'dist', 'test-bundle.zip'),
        verifyUnzip: false,
      });
      assert.ok(fs.existsSync(built.zipPath));
      assert.ok(built.zipBuffer.length > 50_000);
      assert.equal(built.codeHash.length, 64);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
