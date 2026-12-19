'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { execFileSync } = require('child_process');
const crypto = require('crypto');
const fs = require('fs');
const http = require('http');
const net = require('net');
const os = require('os');
const path = require('path');
const tls = require('tls');
const { ed25519 } = require('@noble/curves/ed25519.js');
const { schnorr } = require('@noble/curves/secp256k1.js');

const {
  encodeXrplEd25519Seed,
  deriveXrplKeypairFromSecret,
  serializeXrplObject,
  buildXrplTrustSet,
  encodeStellarPublicKey,
  buildStellarCreateAccountTx,
  signStellarTx,
  attachStellarSignatures,
  verifyStellarEnvelopeSignatures,
} = require('../src/chains/tx-codecs');
const { createInitialState, processRound } = require('../src/core/superdex');
const { priceFromHumanDecimal } = require('../src/core/amounts');
const {
  deriveSingleKeyTaprootWallet,
  signSingleKeyTaprootSighash,
  buildOpReturnScript,
  computeTapSighash,
  serializeSegWitTx,
} = require('../src/chains/bitcoin-taproot');
const {
  BitcoinEsploraBinaryAdapter,
  XrplRpcAdapter,
  resolveCanonicalIntentResults,
  SuperDexLiveBridge,
} = require('../src/bridge/rpc-adapters');
const { assessQuorumTrust } = require('../src/bridge/quorum-guard');
const { runHotPocketRound } = require('../src/hp-runtime');
const {
  generateHpOwnerKeypair,
  signHpOwnerPayload,
} = require('../deploy/mainnet/run-mainnet');
const {
  DEFAULT_KNOWN_BROKEN_DOMAINS,
  computeQuorumSecurityPosture,
  extractRegistrableDomain,
  createFleetDiscoveryBlacklist,
  inferCandidateSashimonoUserPorts,
  probeTlsTrustState,
  probeCandidatePreLeaseTls,
  handlePostLeaseVerificationResult,
  canSelectHostForDiversity,
  shouldDisplayOperatorTokenInTerminal,
  verifyCustomDomainTxtAuthorization,
  syncCloudflareClusterDns,
} = require('../deploy/mainnet/spinup-evernode');
const { generateTraderIdentity, signSuperDexAction } = require('../sdk/superdex-client');

const MAINNET_CONFIG = JSON.parse(
  fs.readFileSync(path.join(__dirname, '..', 'config', 'superdex.config.mainnet.json'), 'utf8')
);

function startTextServer(handler) {
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        const body = Buffer.concat(chunks).toString('utf8');
        try {
          const out = handler(req, body);
          res.writeHead(out.status || 200, { 'Content-Type': out.contentType || 'text/plain' });
          res.end(out.body);
        } catch (err) {
          res.writeHead(500, { 'Content-Type': 'text/plain' });
          res.end(err.message);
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
    const pending = this.queues.get(pubKey) || [];
    this.queues.delete(pubKey);
    for (const item of pending) {
      setImmediate(() => cb(item.senderNode, item.buf));
    }
  }

  broadcast(senderPubKey, msg) {
    const buf = Buffer.isBuffer(msg) ? msg : Buffer.from(String(msg), 'utf8');
    for (const target of this.nodePubKeys) {
      const cb = this.subs.get(target);
      const senderNode = { publicKey: senderPubKey };
      if (cb) {
        setImmediate(() => cb(senderNode, buf));
      } else {
        if (!this.queues.has(target)) this.queues.set(target, []);
        this.queues.get(target).push({ senderNode, buf });
      }
    }
  }
}

describe('Mainnet WAN Bootstrap, Zero-Dep Codecs & Esplora Binary Adapter', () => {
  it('verifies encodeXrplEd25519Seed, buildStellarCreateAccountTx, and BIP-341 single-key Taproot signing across parities', () => {
    // 1. XRPL / Xahau sEd... seed generation + derivation
    for (let i = 0; i < 5; i++) {
      const seed = encodeXrplEd25519Seed(crypto.randomBytes(16));
      assert.match(seed, /^sEd[1-9A-HJ-NP-Za-km-z]{25,35}$/);
      const kp = deriveXrplKeypairFromSecret(seed);
      assert.match(kp.account, /^r[1-9A-HJ-NP-Za-km-z]{24,34}$/);
      assert.equal(kp.signingPubKeyHex.length, 66);
      assert.equal(kp.signingPubKeyHex.slice(0, 2), 'ED');
    }

    // 2. Stellar CREATE_ACCOUNT (op type 0) XDR encoding + signature verification
    const srcPriv = crypto.randomBytes(32);
    const srcPub = Buffer.from(ed25519.getPublicKey(srcPriv));
    const dstPriv = crypto.randomBytes(32);
    const dstPub = Buffer.from(ed25519.getPublicKey(dstPriv));
    const srcAddr = encodeStellarPublicKey(srcPub);
    const dstAddr = encodeStellarPublicKey(dstPub);
    const passphrase = 'Public Global Stellar Network ; September 2015';

    const txXdr = buildStellarCreateAccountTx({
      source: srcAddr,
      destination: dstAddr,
      startingBalanceStroops: 50_000_000n,
      feeStroops: 200,
      sequence: 42n,
      memoText: 'INIT-VAULT',
    });
    const sig = signStellarTx(txXdr, srcPriv, passphrase);
    const env = attachStellarSignatures(txXdr, [sig]);
    assert.ok(env.length > txXdr.length + 64);
    const check = verifyStellarEnvelopeSignatures(txXdr, [sig], passphrase, new Set([srcPub.toString('hex')]), 1);
    assert.equal(check.ok, true);
    assert.equal(check.validCount, 1);

    // 3. Single-key BIP-341 Taproot wallet & Schnorr signature verification across 16 keys (covering both Y parities)
    for (let i = 0; i < 16; i++) {
      const priv = crypto.randomBytes(32);
      const w = deriveSingleKeyTaprootWallet(priv, { network: 'mainnet' });
      assert.match(w.address, /^bc1p[0-9a-z]{58}$/);
      assert.equal(w.scriptPubKeyHex.slice(0, 4), '5120');
      const sighash = crypto.randomBytes(32);
      const sig64 = signSingleKeyTaprootSighash(priv, sighash);
      assert.equal(sig64.length, 64);
      assert.equal(
        schnorr.verify(sig64, Uint8Array.from(sighash), Uint8Array.from(Buffer.from(w.outputPubXHex, 'hex'))),
        true
      );
    }
  });

  it('verifies BitcoinEsploraBinaryAdapter raw-binary parsing, txid check, reorg rejection, and broadcast', async () => {
    const traderWallet = deriveSingleKeyTaprootWallet(crypto.randomBytes(32), { network: 'mainnet' });
    const vaultWallet = deriveSingleKeyTaprootWallet(crypto.randomBytes(32), { network: 'mainnet' });

    const inputs = [{
      txid: '11'.repeat(32),
      vout: 0,
      valueSats: 25000n,
      scriptPubKey: Buffer.from(traderWallet.scriptPubKeyHex, 'hex'),
      sequence: 0xfffffffd,
      witness: [],
    }];
    const outputs = [
      { valueSats: 10000n, scriptPubKey: Buffer.from(vaultWallet.scriptPubKeyHex, 'hex') },
      { valueSats: 0n, scriptPubKey: buildOpReturnScript(Buffer.from('SDEX1:tr_alice', 'utf8')) },
      { valueSats: 14500n, scriptPubKey: Buffer.from(traderWallet.scriptPubKeyHex, 'hex') },
    ];
    const sighash = computeTapSighash({ version: 2, locktime: 0, inputs, outputs, inputIndex: 0, hashType: 0x00 });
    inputs[0].witness = [Buffer.alloc(64, 0x22)];
    const validTx = serializeSegWitTx({ version: 2, locktime: 0, inputs, outputs });

    // Tampered tx whose claimed txid does not match raw bytes
    const fakeTxid = 'aa'.repeat(32);
    let canonicalBlockHash = 'bb'.repeat(32);
    let broadcastCalls = 0;

    const srv = await startTextServer((req, body) => {
      if (req.method === 'GET' && req.url === '/blocks/tip/height') {
        return { body: '980600' };
      }
      if (req.method === 'GET' && req.url === `/address/${vaultWallet.address}/txs`) {
        return {
          contentType: 'application/json',
          body: JSON.stringify([
            { txid: validTx.txid, status: { confirmed: true, block_height: 980598, block_hash: 'bb'.repeat(32) } },
            { txid: fakeTxid, status: { confirmed: true, block_height: 980598, block_hash: 'bb'.repeat(32) } },
          ]),
        };
      }
      if (req.method === 'GET' && req.url === '/block-height/980598') {
        return { body: canonicalBlockHash };
      }
      if (req.method === 'GET' && req.url === `/tx/${validTx.txid}/hex`) {
        return { body: validTx.rawHex };
      }
      if (req.method === 'GET' && req.url === `/tx/${fakeTxid}/hex`) {
        return { body: validTx.rawHex }; // mismatch vs fakeTxid -> MUST be rejected!
      }
      if (req.method === 'POST' && req.url === '/tx') {
        broadcastCalls += 1;
        if (broadcastCalls === 1) return { body: validTx.txid };
        return { status: 400, body: 'sendrawtransaction RPC error: Transaction already in block chain' };
      }
      return { status: 404, body: 'not found' };
    });

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sdex-esplora-'));
    try {
      const adapter = new BitcoinEsploraBinaryAdapter({
        esploraUrls: [srv.url],
        vaultAddress: vaultWallet.address,
        vaultScriptPubKeyHex: vaultWallet.scriptPubKeyHex,
        indexFilePath: path.join(tmpDir, 'esplora-cache.json'),
        startHeight: 980590,
      });

      const obs = await adapter.syncAndObserve();
      assert.equal(obs.length, 1, 'Only cryptographically txid-verified tx accepted (fakeTxid rejected)');
      assert.equal(obs[0].txid, validTx.txid);
      assert.equal(obs[0].amountAtomic, '10000');
      assert.equal(obs[0].memo, 'SDEX1:tr_alice');
      assert.equal(obs[0].confirmations, 3);

      // Reorg simulation: canonical block hash at height 980598 changes -> observation evicted!
      canonicalBlockHash = 'cc'.repeat(32);
      const obsAfterReorg = await adapter.syncAndObserve();
      assert.equal(obsAfterReorg.length, 0, 'Reorged block observation must be evicted');

      // Broadcast + idempotent duplicate check
      const b1 = await adapter.broadcastTx(validTx.rawHex);
      assert.equal(b1.ok, true);
      assert.equal(b1.txid, validTx.txid);
      const b2 = await adapter.broadcastTx(validTx.rawHex);
      assert.equal(b2.ok, true);
      assert.equal(b2.duplicate, true);
    } finally {
      await srv.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('simulates 5-node WAN Genesis 1->5 UNL bootstrap, K_5 peer sync, permanent 80% private lock, and 4-of-5 FROST DKG', async () => {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'sdex-wan-genesis-'));
    try {
      const owner = generateHpOwnerKeypair();
      const nodeKeys = Array.from({ length: 5 }, (_, i) => {
        const priv = crypto.randomBytes(32);
        const pub = Buffer.from(ed25519.getPublicKey(priv)).toString('hex');
        return {
          index: i + 1,
          publicKey: `ed${pub}`,
          peerEndpoint: `10.0.${i + 1}.1:22860`,
          stateDir: path.join(tmpRoot, `node-${i + 1}`, 'contract_fs', 'mnt'),
          keyDir: path.join(tmpRoot, `node-${i + 1}`, 'keys'),
          cacheDir: path.join(tmpRoot, `node-${i + 1}`, 'cache'),
          updatedPeers: [],
        };
      }).sort((a, b) => (a.publicKey < b.publicKey ? -1 : 1));

      for (const n of nodeKeys) {
        fs.mkdirSync(n.stateDir, { recursive: true });
        fs.mkdirSync(n.keyDir, { recursive: true });
        fs.mkdirSync(n.cacheDir, { recursive: true });
      }

      const targetUnl = nodeKeys.map((n) => n.publicKey).sort();
      const nodesByPubKey = {};
      for (const n of nodeKeys) {
        nodesByPubKey[n.publicKey] = {
          knownPeers: nodeKeys.filter((o) => o.publicKey !== n.publicKey).map((o) => o.peerEndpoint),
        };
      }

      const cfg = {
        ...MAINNET_CONFIG,
        quorumThreshold: 4,
        quorumSize: 5,
        rpc: { pollEveryRounds: 10 }, // no external network calls in unit test
        genesisBootstrap: {
          ownerPubKeyHex: owner.publicKeyHex,
          targetUnl,
          nodesByPubKey,
          roundtimeMs: 4000,
          midAfterLedgers: 2,
          finalizeAfterLedgers: 4,
          finalThresholdPct: 80,
          finalConsensusMode: 'private',
          finalNplMode: 'private',
        },
      };

      const bridges = new Map(
        nodeKeys.map((n) => [
          n.publicKey,
          new SuperDexLiveBridge({ keyDir: n.keyDir, cacheDir: n.cacheDir, rpcConfig: cfg.rpc, timeoutMs: 3000 }),
        ])
      );

      const makeCtx = (node, { lclSeqNo, unlMembers, pipe = null, readonly = false, userInputs = [] }) => {
        const sent = [];
        const usersList = userInputs.map((u) => ({
          publicKey: u.publicKey,
          inputs: [Buffer.from(JSON.stringify(u.msg), 'utf8')],
          send: async (buf) => sent.push(JSON.parse(Buffer.from(buf).toString('utf8'))),
        }));
        return {
          sent,
          ctx: {
            readonly,
            publicKey: node.publicKey,
            lclSeqNo,
            timestamp: 1765000000000 + lclSeqNo * 4000,
            updatePeers: async (toAdd) => { node.updatedPeers.push(toAdd); },
            users: {
              list: () => usersList,
              read: async (inp) => inp,
            },
            unl: {
              list: () => unlMembers.map((pk) => ({ publicKey: pk })),
              onMessage: (cb) => { if (pipe) pipe.subscribe(node.publicKey, cb); },
              send: async (m) => { if (pipe) pipe.broadcast(node.publicKey, m); },
            },
          },
        };
      };

      // Step 1: Phase A (UNL = [node0] only) -> must NOT run throwaway 1-node DKG!
      const p1 = new AsyncNplPipe([nodeKeys[0].publicKey]);
      const r1 = makeCtx(nodeKeys[0], { lclSeqNo: 10, unlMembers: [nodeKeys[0].publicKey], pipe: p1 });
      await runHotPocketRound(r1.ctx, { stateDir: nodeKeys[0].stateDir, keyDir: nodeKeys[0].keyDir, config: cfg, bridge: bridges.get(nodeKeys[0].publicKey) });
      assert.equal(fs.existsSync(path.join(nodeKeys[0].keyDir, 'btc-schnorr.json')), false, 'Must NOT run 1-node DKG before full UNL lock');

      // Step 2: Phase A.5 readonly sync_peers calls ctx.updatePeers and persists outside stateDir
      for (const n of nodeKeys) {
        const rd = makeCtx(n, { lclSeqNo: 10, unlMembers: [nodeKeys[0].publicKey], readonly: true, userInputs: [{ publicKey: owner.publicKeyHex, msg: { type: 'sync_peers' } }] });
        await runHotPocketRound(rd.ctx, { stateDir: n.stateDir, keyDir: n.keyDir, config: cfg, bridge: bridges.get(n.publicKey) });
        assert.equal(rd.sent[0].ok, true);
        assert.equal(rd.sent[0].knownPeers.length, 4);
        assert.ok(fs.existsSync(path.join(n.keyDir, 'peers-synced.json')));
        assert.equal(fs.existsSync(path.join(n.stateDir, 'peers-synced.json')), false);
      }

      // Step 3: Unauthorized activate_cluster_unl MUST be rejected
      const badCaller = generateHpOwnerKeypair();
      const actPayload = { contractId: 'cid-1', targetUnl, nonce: 'n1' };
      const badSig = signHpOwnerPayload(actPayload, badCaller.rawPrivHex);
      const rUnauth = makeCtx(nodeKeys[0], {
        lclSeqNo: 11,
        unlMembers: [nodeKeys[0].publicKey],
        pipe: new AsyncNplPipe([nodeKeys[0].publicKey]),
        userInputs: [{ publicKey: badCaller.publicKeyHex, msg: { action: 'activate_cluster_unl', payload: actPayload, signatureHex: badSig } }],
      });
      await runHotPocketRound(rUnauth.ctx, { stateDir: nodeKeys[0].stateDir, keyDir: nodeKeys[0].keyDir, config: cfg, bridge: bridges.get(nodeKeys[0].publicKey) });
      assert.equal(rUnauth.sent[0].ok, false);
      assert.equal(rUnauth.sent[0].error, 'unauthorized_owner_signature');

      // Step 4: Owner-signed activate_cluster_unl at LCL 12 -> writes 20% public patch.cfg on all 5 nodes
      const ownerSig = signHpOwnerPayload(actPayload, owner.rawPrivHex);
      const runClusterRound = async (lclSeqNo, unlMembers, userInputs = []) => {
        const pipe = new AsyncNplPipe(unlMembers);
        return Promise.all(
          nodeKeys.map(async (n) => {
            const { ctx, sent } = makeCtx(n, { lclSeqNo, unlMembers, pipe, userInputs });
            const res = await runHotPocketRound(ctx, { stateDir: n.stateDir, keyDir: n.keyDir, config: cfg, bridge: bridges.get(n.publicKey) });
            return { node: n, sent, res };
          })
        );
      };

      const actResults = await runClusterRound(12, targetUnl, [
        { publicKey: owner.publicKeyHex, msg: { action: 'activate_cluster_unl', payload: actPayload, signatureHex: ownerSig } },
      ]);
      for (const r of actResults) {
        assert.equal(r.sent[0].ok, true);
        const patch = JSON.parse(fs.readFileSync(path.resolve(r.node.stateDir, '..', 'patch.cfg'), 'utf8'));
        assert.equal(patch.consensus.threshold, 20);
        assert.equal(patch.consensus.mode, 'public');
        assert.deepEqual(patch.unl, targetUnl);
      }

      // LCL 14 -> mid-step 60% public
      await runClusterRound(14, targetUnl);
      const midPatch = JSON.parse(fs.readFileSync(path.resolve(nodeKeys[0].stateDir, '..', 'patch.cfg'), 'utf8'));
      assert.equal(midPatch.consensus.threshold, 60);
      assert.equal(midPatch.consensus.mode, 'public');

      // LCL 16 -> final step 80% private + clusterLocked=true permanently!
      await runClusterRound(16, targetUnl);
      const finalPatch = JSON.parse(fs.readFileSync(path.resolve(nodeKeys[0].stateDir, '..', 'patch.cfg'), 'utf8'));
      assert.equal(finalPatch.consensus.threshold, 80);
      assert.equal(finalPatch.consensus.mode, 'private');
      assert.equal(finalPatch.npl.mode, 'private');

      // Step 5: First post-lock round (LCL 17) -> runs 4-of-5 schnorr_FROST bc1p... DKG & rejects any re-activation!
      const postLock = await runClusterRound(17, targetUnl, [
        { publicKey: owner.publicKeyHex, msg: { action: 'activate_cluster_unl', payload: actPayload, signatureHex: ownerSig } },
      ]);
      const btcVaults = new Set();
      const stateHashes = new Set();
      for (const r of postLock) {
        assert.equal(r.sent[0].ok, false);
        assert.equal(r.sent[0].error, 'cluster_already_locked');
        assert.equal(r.res.state.clusterLocked, true);
        assert.match(r.res.state.vaultAddresses.BTC, /^bc1p[0-9a-z]{58}$/);
        assert.equal(r.res.state.signerList.xrplSigners.length, 5);
        assert.equal(r.res.state.signerList.quorum, 4);
        btcVaults.add(r.res.state.vaultAddresses.BTC);
        stateHashes.add(crypto.createHash('sha256').update(fs.readFileSync(path.join(r.node.stateDir, 'state.json'))).digest('hex'));
      }
      assert.equal(btcVaults.size, 1, 'All 5 WAN nodes must converge on the exact same bc1p... Taproot vault');
      assert.equal(stateHashes.size, 1, 'All 5 WAN nodes must write byte-identical state.json');
    } finally {
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });

  it('verifies TrustSet canonical binary hex, rejects fake-issuer EVR spoofs, and runs EVR/XAH hybrid CLOB+AMM swap + EVR withdrawal intent', () => {
    // Byte-for-byte match against ripple-binary-codec for Xahau Mainnet EVR TrustSet
    const tsTx = buildXrplTrustSet({
      account: 'r43QTXAFEkZM5vo72yTm6iA2i1ENMg26DH',
      currency: 'EVR',
      issuer: 'rEvernodee8dJLaFsujS6q1EiXvZYmHXr8',
      limitValue: '1000000000',
      feeDrops: '50',
      sequence: 1,
      networkId: 21337,
    });
    const encodedHex = serializeXrplObject(tsTx).toString('hex').toUpperCase();
    assert.equal(
      encodedHex,
      '12001421000053592200020000240000000163D6C38D7EA4C680000000000000000000000000004556520000000000A3B6B1B61181DB9C81EED4F3D5109F6CFC31109B68400000000000003273008114E7C1226EF6BDCE690E9704095AE59763DDA92CAC'
    );

    // Fake-issuer EVR deposit MUST be rejected while official EVR issuer credits cleanly
    let state = createInitialState(MAINNET_CONFIG);
    const mk = generateTraderIdentity();
    const tk = generateTraderIdentity();
    const rDep = processRound(state, MAINNET_CONFIG, {
      lclSeqNo: 1,
      timestampMs: 1765000001000,
      observations: [
        { type: 'l1_deposit', chain: 'XAH', asset: 'EVR', issuer: 'rFakeAttackerIssuer1111111111111', txid: 'fake-evr', vout: 0, amountAtomic: '1000000', confirmations: 1, memo: `SDEX1:CREDIT:${mk.traderId}` },
        { type: 'l1_deposit', chain: 'XAH', asset: 'EVR', issuer: 'rEvernodee8dJLaFsujS6q1EiXvZYmHXr8', txid: 'real-evr', vout: 0, amountAtomic: '1000000', confirmations: 1, memo: `SDEX1:CREDIT:${mk.traderId}` },
        { type: 'l1_deposit', chain: 'XAH', asset: 'XAH', issuer: null, txid: 'real-xah-mk', vout: 0, amountAtomic: '800000', confirmations: 1, memo: `SDEX1:CREDIT:${mk.traderId}` },
        { type: 'l1_deposit', chain: 'XAH', asset: 'XAH', issuer: null, txid: 'real-xah-tk', vout: 0, amountAtomic: '800000', confirmations: 1, memo: `SDEX1:CREDIT:${tk.traderId}` },
      ],
      userInputs: [],
    });
    state = rDep.state;
    assert.ok(rDep.outputs.some((o) => o.type === 'deposit_rejected' && o.txid === 'fake-evr' && o.reason === 'iou_issuer_mismatch'));
    assert.equal(state.balances[mk.traderId].EVR, '1000000');
    assert.equal(state.balances[mk.traderId].XAH, '800000');
    assert.equal(state.balances[tk.traderId].XAH, '800000');

    // EVR/XAH AMM + POST_ONLY CLOB + interleaved swap + EVR withdrawal intent (all Ed25519-signed under mainnet requireUserSignatures: true)
    const rTrade = processRound(state, MAINNET_CONFIG, {
      lclSeqNo: 2,
      timestampMs: 1765000005000,
      observations: [],
      userInputs: [
        signSuperDexAction({ trader: mk.traderId, nonce: 1, action: 'add_liquidity', pair: 'EVR/XAH', baseAmount: '500000', quoteAmount: '500000' }, mk.secretKeyHex),
        signSuperDexAction({ trader: mk.traderId, nonce: 2, action: 'place_order', pair: 'EVR/XAH', side: 'sell', baseAmount: '200000', priceScaled: priceFromHumanDecimal('1', 6, 6).toString(), timeInForce: 'POST_ONLY' }, mk.secretKeyHex),
        signSuperDexAction({ trader: tk.traderId, nonce: 1, action: 'swap', inputAsset: 'XAH', outputAsset: 'EVR', amountIn: '400000', minOut: '1' }, tk.secretKeyHex),
        signSuperDexAction({ trader: tk.traderId, nonce: 2, action: 'withdraw', asset: 'EVR', amount: '300000', destAddr: 'r43QTXAFEkZM5vo72yTm6iA2i1ENMg26DH' }, tk.secretKeyHex),
      ],
    });
    const sw = rTrade.outputs.find((o) => o.type === 'swap_executed');
    assert.ok(sw && sw.ok);
    assert.ok(BigInt(sw.clobOut) > 0n && BigInt(sw.ammOut) > 0n, 'EVR/XAH swap must interleave BOTH CLOB and AMM');
    const evrWd = rTrade.intents.find((i) => i.type === 'xahau_payment' && i.asset === 'EVR');
    assert.ok(evrWd);
    assert.equal(evrWd.issuer, 'rEvernodee8dJLaFsujS6q1EiXvZYmHXr8');
    assert.equal(evrWd.amount, '300000');
  });

  it('prevents 2-vs-3 geo-anycast tefPAST_SEQ stateHash splits via tx-hash lookup and deterministic Phase-2 intent resolution', async () => {
    const expectedHash = '36A945A41B03541F6B09AD2BDD0CE400E9ECDADD13F8D06D3ECF04BE2B4945BC';
    const srv = await startTextServer((req, body) => {
      const parsed = JSON.parse(body);
      if (parsed.method === 'submit') {
        return {
          contentType: 'application/json',
          body: JSON.stringify({
            result: {
              engine_result: 'tefPAST_SEQ',
              engine_result_message: 'This sequence number has already passed.',
              tx_json: { hash: expectedHash },
            },
          }),
        };
      }
      if (parsed.method === 'tx' && parsed.params?.[0]?.transaction === expectedHash) {
        return {
          contentType: 'application/json',
          body: JSON.stringify({
            result: {
              validated: true,
              hash: expectedHash,
              Account: 'rwHQwZVMumbpGis8qPKNxKx2tBUMrbAp2N',
              meta: { TransactionResult: 'tesSUCCESS' },
            },
          }),
        };
      }
      return { status: 404, body: '{}' };
    });

    try {
      const adapter = new XrplRpcAdapter({
        chain: 'XAH',
        rpcUrl: srv.url,
        vaultAccount: 'rwHQwZVMumbpGis8qPKNxKx2tBUMrbAp2N',
      });
      const sub = await adapter.submitMultiSigned('DEADBEEF', expectedHash);
      assert.equal(sub.ok, true, 'tefPAST_SEQ followed by validated tx lookup MUST resolve ok=true');
      assert.equal(sub.duplicate, true);
      assert.equal(sub.txHash, expectedHash);
      assert.equal(sub.error, null);
    } finally {
      await srv.close();
    }

    // Even if 3 nodes had RPC errors while 2 succeeded, all 5 nodes MUST converge on identical intentResults!
    const intents = [{ id: 'xah-pay-227-1', type: 'xahau_payment' }];
    const votes = [
      { sender: 'n1', data: [{ intentId: 'xah-pay-227-1', type: 'xahau_payment', status: 'submitted', txid: expectedHash, error: null }] },
      { sender: 'n2', data: [{ intentId: 'xah-pay-227-1', type: 'xahau_payment', status: 'rejected_pre_broadcast', txid: expectedHash, error: 'tefPAST_SEQ' }] },
      { sender: 'n3', data: [{ intentId: 'xah-pay-227-1', type: 'xahau_payment', status: 'rejected_pre_broadcast', txid: expectedHash, error: 'rpc_timeout' }] },
      { sender: 'n4', data: [{ intentId: 'xah-pay-227-1', type: 'xahau_payment', status: 'submitted', txid: expectedHash, error: null }] },
      { sender: 'n5', data: [{ intentId: 'xah-pay-227-1', type: 'xahau_payment', status: 'rejected_pre_broadcast', txid: expectedHash, error: 'tefPAST_SEQ' }] },
    ];
    const perNodeOutputs = votes.map((v) => resolveCanonicalIntentResults(intents, votes, v.data));
    const uniqueDigests = new Set(perNodeOutputs.map((o) => JSON.stringify(o)));
    assert.equal(uniqueDigests.size, 1, 'All 5 nodes MUST compute byte-identical intentResults under 2-vs-3 RPC split');
    assert.equal(perNodeOutputs[0][0].status, 'submitted');
    assert.equal(perNodeOutputs[0][0].error, null);
  });

  it('extracts registrable parent domains safely across multi-part ccTLDs and raw IPs and infers Sashimono user ports', () => {
    assert.equal(extractRegistrableDomain('evernode5.nodethecode.com'), 'nodethecode.com');
    assert.equal(extractRegistrableDomain('EVERNODE2.NODETHECODE.COM.'), 'nodethecode.com');
    assert.equal(extractRegistrableDomain('snitznode10.snitzcreek.my'), 'snitzcreek.my');
    assert.equal(extractRegistrableDomain('node1.operator.co.uk'), 'operator.co.uk');
    assert.equal(extractRegistrableDomain('host3.fleet.com.au'), 'fleet.com.au');
    assert.equal(extractRegistrableDomain('74.112.118.133'), '');
    assert.equal(extractRegistrableDomain('2001:db8::1'), '');
    assert.equal(extractRegistrableDomain(''), '');

    assert.deepEqual(inferCandidateSashimonoUserPorts('evernode5.nodethecode.com'), [30521, 30522, 30523]);
    assert.deepEqual(inferCandidateSashimonoUserPorts('node18.evernode.online'), [31821, 31822, 31823]);
    assert.deepEqual(inferCandidateSashimonoUserPorts('x133.evernodehub.dev'), [43321, 43322, 43323]);
    assert.deepEqual(inferCandidateSashimonoUserPorts('standalone.example.org'), [26201]);
  });

  it('runs free pre-lease TLS verification against local TLS endpoints and rejects untrusted certs even under NODE_TLS_REJECT_UNAUTHORIZED=0', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sdex-prelease-tls-'));
    const servers = [];
    const prevRejectEnv = process.env.NODE_TLS_REJECT_UNAUTHORIZED;

    const startTlsServer = (keyPem, certPem) =>
      new Promise((resolve) => {
        const srv = tls.createServer({ key: keyPem, cert: certPem }, (sock) => {
          sock.on('error', () => {});
        });
        srv.on('tlsClientError', () => {});
        srv.listen(0, '127.0.0.1', () => {
          servers.push(srv);
          resolve(srv.address().port);
        });
      });

    const getUnusedLocalPort = () =>
      new Promise((resolve, reject) => {
        const srv = net.createServer();
        srv.listen(0, '127.0.0.1', () => {
          const { port } = srv.address();
          srv.close((err) => (err ? reject(err) : resolve(port)));
        });
      });

    try {
      const caKeyPath = path.join(tmpDir, 'ca.key');
      const caCrtPath = path.join(tmpDir, 'ca.crt');
      const leafKeyPath = path.join(tmpDir, 'leaf.key');
      const leafCsrPath = path.join(tmpDir, 'leaf.csr');
      const leafCrtPath = path.join(tmpDir, 'leaf.crt');
      const leafExtPath = path.join(tmpDir, 'leaf.ext');
      const selfKeyPath = path.join(tmpDir, 'self.key');
      const selfCrtPath = path.join(tmpDir, 'self.crt');

      fs.writeFileSync(
        leafExtPath,
        'subjectAltName=DNS:evernode4.sbnodes.org,DNS:evernode5.nodethecode.com\nextendedKeyUsage=serverAuth\n'
      );
      execFileSync('openssl', [
        'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
        '-nodes', '-days', '2', '-subj', '/CN=SuperDex Test Root CA',
        '-keyout', caKeyPath, '-out', caCrtPath,
      ], { stdio: 'ignore' });
      execFileSync('openssl', [
        'req', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
        '-nodes', '-subj', '/CN=evernode4.sbnodes.org',
        '-keyout', leafKeyPath, '-out', leafCsrPath,
      ], { stdio: 'ignore' });
      execFileSync('openssl', [
        'x509', '-req', '-in', leafCsrPath, '-CA', caCrtPath, '-CAkey', caKeyPath,
        '-CAcreateserial', '-out', leafCrtPath, '-days', '2', '-extfile', leafExtPath,
      ], { stdio: 'ignore' });
      execFileSync('openssl', [
        'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
        '-nodes', '-days', '2', '-subj', '/CN=evernode5.nodethecode.com',
        '-addext', 'subjectAltName=DNS:evernode5.nodethecode.com',
        '-keyout', selfKeyPath, '-out', selfCrtPath,
      ], { stdio: 'ignore' });

      const caPem = fs.readFileSync(caCrtPath, 'utf8');
      const validKeyPem = fs.readFileSync(leafKeyPath, 'utf8');
      const validCrtPem = fs.readFileSync(leafCrtPath, 'utf8');
      const selfKeyPem = fs.readFileSync(selfKeyPath, 'utf8');
      const selfCrtPem = fs.readFileSync(selfCrtPath, 'utf8');

      const trusted443Port = await startTlsServer(validKeyPem, validCrtPem);
      const trustedSashimonoPort = await startTlsServer(validKeyPem, validCrtPem);
      const untrustedPort = await startTlsServer(selfKeyPem, selfCrtPem);
      const closedPort = await getUnusedLocalPort();

      // Even if NODE_TLS_REJECT_UNAUTHORIZED='0' is set globally, explicit rejectUnauthorized:true MUST catch untrusted certs
      process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';

      // Case A: Untrusted :443 certificate rejected pre-lease
      const bad443 = await probeCandidatePreLeaseTls(
        { domain: 'evernode5.nodethecode.com', ip: '127.0.0.1' },
        { httpsPort: untrustedPort, ca: caPem, timeoutMs: 2500 }
      );
      assert.equal(bad443.ok, false);
      assert.equal(bad443.stage, 'https_443');
      assert.equal(bad443.sashimonoVerified, false);

      // Case B: Trusted :443 proxy + untrusted Sashimono user_port caught pre-lease (0 EVR cost)
      const badSashimono = await probeCandidatePreLeaseTls(
        { domain: 'evernode5.nodethecode.com', ip: '127.0.0.1', candidateUserPorts: [untrustedPort] },
        { httpsPort: trusted443Port, ca: caPem, timeoutMs: 2500, sashimonoPortTimeoutMs: 1500 }
      );
      assert.equal(badSashimono.ok, false);
      assert.equal(badSashimono.stage, 'sashimono_user_port');
      assert.equal(badSashimono.sashimonoVerified, false);

      // Case C: Trusted :443 + trusted Sashimono user_port passes and sets sashimonoVerified=true
      const goodBoth = await probeCandidatePreLeaseTls(
        { domain: 'evernode4.sbnodes.org', ip: '127.0.0.1', candidateUserPorts: [trustedSashimonoPort] },
        { httpsPort: trusted443Port, ca: caPem, timeoutMs: 2500, sashimonoPortTimeoutMs: 1500 }
      );
      assert.equal(goodBoth.ok, true);
      assert.equal(goodBoth.stage, 'sashimono_user_port');
      assert.equal(goodBoth.sashimonoVerified, true);

      // Case D: Closed TCP port resolves to 'unreachable' (not 'untrusted') and falls back cleanly when :443 is trusted
      const closedProbe = await probeTlsTrustState('127.0.0.1', closedPort, 'evernode4.sbnodes.org', { timeoutMs: 1500, ca: caPem });
      assert.equal(closedProbe.status, 'unreachable');

      const good443Only = await probeCandidatePreLeaseTls(
        { domain: 'evernode4.sbnodes.org', ip: '127.0.0.1', candidateUserPorts: [closedPort] },
        { httpsPort: trusted443Port, ca: caPem, timeoutMs: 2500, sashimonoPortTimeoutMs: 1500 }
      );
      assert.equal(good443Only.ok, true);
      assert.equal(good443Only.stage, 'https_443');
      assert.equal(good443Only.sashimonoVerified, false);
    } finally {
      if (prevRejectEnv === undefined) delete process.env.NODE_TLS_REJECT_UNAUTHORIZED;
      else process.env.NODE_TLS_REJECT_UNAUTHORIZED = prevRejectEnv;
      await Promise.all(servers.map((s) => new Promise((r) => s.close(r))));
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('immediately blacklists parent domain and ASN on caTrustedTls=false or portsOk=false so broken sibling fleets are never retried', () => {
    const fleetBlacklist = createFleetDiscoveryBlacklist();
    const queue = [
      { address: 'rNodeTheCode5', domain: 'evernode5.nodethecode.com', rootDomain: extractRegistrableDomain('evernode5.nodethecode.com'), asn: 'AS11525' },
      { address: 'rNodeTheCode2', domain: 'evernode2.nodethecode.com', rootDomain: extractRegistrableDomain('evernode2.nodethecode.com'), asn: 'AS11525' },
      { address: 'rNodeTheCode3', domain: 'evernode3.nodethecode.com', rootDomain: extractRegistrableDomain('evernode3.nodethecode.com'), asn: 'AS11525' },
      { address: 'rNodeTheCode4', domain: 'evernode4.nodethecode.com', rootDomain: extractRegistrableDomain('evernode4.nodethecode.com'), asn: 'AS11525' },
      { address: 'rNodeTheCode1', domain: 'evernode1.nodethecode.com', rootDomain: extractRegistrableDomain('evernode1.nodethecode.com'), asn: 'AS11525' },
      { address: 'rSameBrokenAsn', domain: 'mirror1.other-nodethecode-domain.net', rootDomain: extractRegistrableDomain('mirror1.other-nodethecode-domain.net'), asn: 'AS11525' },
      { address: 'rBadPorts1', domain: 'brokenport1.badports.org', rootDomain: extractRegistrableDomain('brokenport1.badports.org'), asn: 'AS44444' },
      { address: 'rBadPorts2', domain: 'brokenport2.badports.org', rootDomain: extractRegistrableDomain('brokenport2.badports.org'), asn: 'AS44444' },
      { address: 'rHealthyZerp5', domain: 'evernode5.zerp.network', rootDomain: extractRegistrableDomain('evernode5.zerp.network'), asn: 'AS13037' },
    ];

    const simulatedPostLease = {
      'evernode5.nodethecode.com': { portsOk: true, gpTcpPort: 30533, tlsTrusted: false },
      'brokenport1.badports.org': { portsOk: false, gpTcpPort: 0, tlsTrusted: false },
      'evernode5.zerp.network': { portsOk: true, gpTcpPort: 30531, tlsTrusted: true },
    };

    const attemptedDomains = [];
    const acceptedDomains = [];
    while (queue.length > 0) {
      const host = queue.shift();
      if (fleetBlacklist.isBlocked(host).blocked) continue;
      attemptedDomains.push(host.domain);
      const probe = simulatedPostLease[host.domain];
      assert.ok(probe, `Unexpected lease attempt on blocked sibling host: ${host.domain}`);
      const res = handlePostLeaseVerificationResult(host, probe, fleetBlacklist);
      if (res.accepted) acceptedDomains.push(host.domain);
    }

    assert.deepEqual(attemptedDomains, [
      'evernode5.nodethecode.com',
      'brokenport1.badports.org',
      'evernode5.zerp.network',
    ]);
    assert.deepEqual(acceptedDomains, ['evernode5.zerp.network']);
    assert.equal(fleetBlacklist.domains.has('nodethecode.com'), true);
    assert.equal(fleetBlacklist.asns.has('AS11525'), true);
    assert.equal(fleetBlacklist.domains.has('badports.org'), true);
    assert.equal(fleetBlacklist.asns.has('AS44444'), true);
    assert.equal(fleetBlacklist.isBlocked({ domain: 'evernode99.nodethecode.com', asn: 'AS99999' }).scope, 'domain');
    assert.equal(fleetBlacklist.isBlocked({ domain: 'brandnew.example.org', asn: 'AS11525' }).scope, 'asn');
    assert.equal(fleetBlacklist.isBlocked({ domain: 'evernode5.zerp.network', asn: 'AS13037' }).blocked, false);
  });

  it('treats pre-handshake TCP disconnects as unreachable and completes 10/10 quorum-guard-compliant two-pass diversity across 8 ASNs / 10 /16 subnets', async () => {
    const { EventEmitter } = require('events');

    // 1. Pre-handshake TCP disconnect containing the word "TLS" must be 'unreachable', NOT 'untrusted'
    const disconnectProbe = await probeTlsTrustState('127.0.0.1', 43322, 'x133.evernodehub.dev', {
      tlsConnectFn: () => {
        const ee = new EventEmitter();
        ee.destroy = () => {};
        setImmediate(() => {
          ee.emit('error', new Error('Client network socket disconnected before secure TLS connection was established'));
        });
        return ee;
      },
    });
    assert.equal(disconnectProbe.status, 'unreachable');

    // 2. Pre-lease inferred evrPanel peer_port check catches NAT-firewalled peer_port (e.g. evernodehub.dev 43321 open, 43311 closed)
    const peerPortBlocked = await probeCandidatePreLeaseTls(
      { domain: 'x133.evernodehub.dev', ip: '79.189.90.220', activeInstances: 1 },
      {
        probeTlsFn: async (_host, port) => (port === 443 || port === 43321 ? { status: 'trusted' } : { status: 'unreachable' }),
        checkTcpFn: async (_host, port) => port !== 43311,
      }
    );
    assert.equal(peerPortBlocked.ok, false);
    assert.equal(peerPortBlocked.stage, 'sashimono_peer_port');

    const peerPortOpen = await probeCandidatePreLeaseTls(
      { domain: 'evernode3.sbnodes.org', ip: '104.51.122.17', activeInstances: 1 },
      {
        probeTlsFn: async (_host, port) => (port === 443 || port === 30321 ? { status: 'trusted' } : { status: 'unreachable' }),
        checkTcpFn: async (_host, port) => port === 30311,
      }
    );
    assert.equal(peerPortOpen.ok, true);
    assert.equal(peerPortOpen.stage, 'sashimono_user_port');
    assert.equal(peerPortOpen.sashimonoVerified, true);

    // 3. Default known-broken domains exclude confirmed broken fleets before leasing
    const seededBl = createFleetDiscoveryBlacklist({ initialDomains: DEFAULT_KNOWN_BROKEN_DOMAINS });
    assert.equal(seededBl.isBlocked({ domain: 'uae7.evernode.vip', asn: 'AS62005' }).blocked, true);
    assert.equal(seededBl.isBlocked({ domain: 'evernode2.nodethecode.com', asn: 'AS11525' }).blocked, true);
    assert.equal(seededBl.isBlocked({ domain: 'x75.bitbuster.dev', asn: 'AS5617' }).blocked, true);
    assert.equal(seededBl.isBlocked({ domain: 'x171.evernodehub.dev', asn: 'AS5617' }).blocked, true);
    assert.equal(seededBl.isBlocked({ domain: 'snitznode10.snitzcreek.my', asn: 'AS701' }).blocked, false);

    // 4. 3-pass progressive diversity selector matching live Evernode Mainnet pool (7 ASNs, 9 /16 subnets, 10 distinct IPs & domains)
    const liveLikeQueue = [
      { ip: '162.230.154.155', slash16: '162.230', domain: 'node12.evernode.info', rootDomain: 'evernode.info', asn: 'AS7018' },
      { ip: '104.51.122.17', slash16: '104.51', domain: 'evernode2.sbnodes.org', rootDomain: 'sbnodes.org', asn: 'AS7018' }, // Pass 2: distinct /16 on AS7018
      { ip: '162.230.154.157', slash16: '162.230', domain: 'node9.evernode.net', rootDomain: 'evernode.net', asn: 'AS7018' }, // 3rd on AS7018 (MUST NOT be picked)
      { ip: '74.99.183.180', slash16: '74.99', domain: 'snitznode8.snitzcreek.vip', rootDomain: 'snitzcreek.vip', asn: 'AS701' },
      { ip: '74.99.183.179', slash16: '74.99', domain: 'snitznode10.snitzcreek.my', rootDomain: 'snitzcreek.my', asn: 'AS701' }, // Pass 3: distinct IP & domain on AS701 (2/2)
      { ip: '47.206.91.159', slash16: '47.206', domain: 'evernode7.infoevernode.xyz', rootDomain: 'infoevernode.xyz', asn: 'AS5650' },
      { ip: '82.127.116.50', slash16: '82.127', domain: 'evernode16.jinoevernode.com', rootDomain: 'jinoevernode.com', asn: 'AS3215' },
      { ip: '92.154.80.4', slash16: '92.154', domain: 'evernode9.jinoevr.com', rootDomain: 'jinoevr.com', asn: 'AS3215' }, // Pass 2: distinct /16 on AS3215
      { ip: '168.119.35.215', slash16: '168.119', domain: 'node4.evernodebyvirtum.xyz', rootDomain: 'evernodebyvirtum.xyz', asn: 'AS24940' },
      { ip: '64.223.131.72', slash16: '64.223', domain: 'node28.evernode.online', rootDomain: 'evernode.online', asn: 'AS13977' },
      { ip: '84.203.124.211', slash16: '84.203', domain: 'flow16.theflow123.xyz', rootDomain: 'theflow123.xyz', asn: 'AS31122' },
    ];

    const usedIp = new Set();
    const slash16Counts = new Map();
    const usedDom = new Set();
    const asnCounts = new Map();
    const selected = [];
    let deferred = [];
    const queue = [...liveLikeQueue];
    const passes = [
      { maxPerAsn: 1, maxPerSlash16: 1 },
      { maxPerAsn: 2, maxPerSlash16: 1 },
      { maxPerAsn: 2, maxPerSlash16: 2 },
    ];
    let passIdx = 0;

    while (selected.length < 10) {
      if (queue.length === 0) {
        if (passIdx + 1 < passes.length && deferred.length > 0) {
          passIdx += 1;
          queue.push(...deferred);
          deferred = [];
        } else {
          break;
        }
      }
      const p = passes[passIdx];
      const host = queue.shift();
      if (usedIp.has(host.ip) || usedDom.has(host.rootDomain)) continue;
      if (!canSelectHostForDiversity(host, { usedIp, slash16Counts, usedDom, asnCounts, maxPerAsn: p.maxPerAsn, maxPerSlash16: p.maxPerSlash16 })) {
        if (passIdx + 1 < passes.length) deferred.push(host);
        continue;
      }
      usedIp.add(host.ip);
      slash16Counts.set(host.slash16, (slash16Counts.get(host.slash16) || 0) + 1);
      usedDom.add(host.rootDomain);
      asnCounts.set(host.asn, (asnCounts.get(host.asn) || 0) + 1);
      selected.push(host);
    }

    assert.equal(selected.length, 10, '3-pass selector MUST acquire 10/10 hosts across 7 ASNs, 9 /16 subnets, and 10 distinct IPs & domains');
    assert.equal(new Set(selected.map((s) => s.ip)).size, 10);
    assert.equal(new Set(selected.map((s) => s.rootDomain)).size, 10);
    assert.equal(new Set(selected.map((s) => s.slash16)).size, 9);
    assert.equal(new Set(selected.map((s) => s.asn)).size, 7);
    assert.equal(selected.some((s) => s.domain === 'node9.evernode.net'), false, '3rd host on AS7018 must never be selected');

    // Pass 1 takes all 7 unique ASNs first, Pass 2 takes distinct /16 (sbnodes.org + jinoevr.com), Pass 3 takes snitzcreek.my
    assert.equal(new Set(selected.slice(0, 7).map((s) => s.asn)).size, 7);
    assert.equal(new Set(selected.slice(0, 9).map((s) => s.slash16)).size, 9);
    assert.equal(selected[9].rootDomain, 'snitzcreek.my');

    // Must pass quorum-guard assessQuorumTrust AND computeQuorumSecurityPosture
    const guard = assessQuorumTrust(
      selected.map((s, idx) => ({ pubKeyHex: `ed${String(idx).padStart(64, '0')}`, ip: s.ip, asn: s.asn, domain: s.domain, daemonSynced: true })),
      { quorumThreshold: 7, maxPerSubnet: 2, maxPerDomain: 1, maxPerAsn: 2 }
    );
    assert.equal(guard.trusted, true, `Expected trusted quorum, got violations: ${JSON.stringify(guard.violations)}`);

    const posture = computeQuorumSecurityPosture({ quorumSize: 10, quorumThreshold: 7, nodes: selected });
    assert.equal(posture.productionGrade, true);
    assert.equal(posture.asnDiverse, true);
    assert.equal(posture.uniqueAsns, 7);
    assert.equal(posture.uniqueSubnets, 9);

    // 5. Pass 1-3 with zerp.network (AS13037, v3.1) when evernode.info is offline -> 10 distinct IPs, 10 distinct domains, 8 distinct ASNs!
    const runFourPassSelector = (pool) => {
      const usedAddresses = new Set();
      const ipCounts = new Map();
      const slash16Counts = new Map();
      const domainCounts = new Map();
      const asnCounts = new Map();
      const chosen = [];
      let def = [];
      const q = [...pool];
      const schedule = [
        { maxPerAsn: 1, maxPerSlash16: 1, maxPerDomain: 1, maxPerIp: 1 },
        { maxPerAsn: 2, maxPerSlash16: 1, maxPerDomain: 1, maxPerIp: 1 },
        { maxPerAsn: 2, maxPerSlash16: 2, maxPerDomain: 1, maxPerIp: 1 },
        { maxPerAsn: 2, maxPerSlash16: 2, maxPerDomain: 2, maxPerIp: 2 },
      ];
      let idx = 0;
      while (chosen.length < 10) {
        if (q.length === 0) {
          if (idx + 1 < schedule.length && def.length > 0) {
            idx += 1;
            q.push(...def);
            def = [];
          } else {
            break;
          }
        }
        const p = schedule[idx];
        const h = q.shift();
        if (usedAddresses.has(h.address)) continue;
        if (
          !canSelectHostForDiversity(h, {
            usedAddresses,
            ipCounts,
            slash16Counts,
            domainCounts,
            asnCounts,
            maxPerIp: p.maxPerIp,
            maxPerDomain: p.maxPerDomain,
            maxPerAsn: p.maxPerAsn,
            maxPerSlash16: p.maxPerSlash16,
            primaryIp: chosen[0]?.ip || null,
          })
        ) {
          if (idx + 1 < schedule.length) def.push(h);
          continue;
        }
        usedAddresses.add(h.address);
        ipCounts.set(h.ip, (ipCounts.get(h.ip) || 0) + 1);
        slash16Counts.set(h.slash16, (slash16Counts.get(h.slash16) || 0) + 1);
        domainCounts.set(h.rootDomain, (domainCounts.get(h.rootDomain) || 0) + 1);
        asnCounts.set(h.asn, (asnCounts.get(h.asn) || 0) + 1);
        chosen.push(h);
      }
      return { chosen, finalPass: idx + 1 };
    };

    const withZerpPool = [
      { address: 'rSnitzVip4', ip: '74.99.183.180', slash16: '74.99', domain: 'snitznode4.snitzcreek.vip', rootDomain: 'snitzcreek.vip', asn: 'AS701' },
      { address: 'rZerp4', ip: '51.155.107.33', slash16: '51.155', domain: 'evernode4.zerp.network', rootDomain: 'zerp.network', asn: 'AS13037' },
      { address: 'rOnline21', ip: '64.223.131.72', slash16: '64.223', domain: 'node21.evernode.online', rootDomain: 'evernode.online', asn: 'AS13977' },
      { address: 'rSbnodes13', ip: '104.51.122.17', slash16: '104.51', domain: 'evernode13.sbnodes.org', rootDomain: 'sbnodes.org', asn: 'AS7018' },
      { address: 'rInfoEvr7', ip: '47.206.91.159', slash16: '47.206', domain: 'evernode7.infoevernode.xyz', rootDomain: 'infoevernode.xyz', asn: 'AS5650' },
      { address: 'rFlow16', ip: '84.203.124.211', slash16: '84.203', domain: 'flow16.theflow123.xyz', rootDomain: 'theflow123.xyz', asn: 'AS31122' },
      { address: 'rVirtum4', ip: '168.119.35.215', slash16: '168.119', domain: 'node4.evernodebyvirtum.xyz', rootDomain: 'evernodebyvirtum.xyz', asn: 'AS24940' },
      { address: 'rJino16', ip: '82.127.116.50', slash16: '82.127', domain: 'evernode16.jinoevernode.com', rootDomain: 'jinoevernode.com', asn: 'AS3215' },
      { address: 'rJinoEvr13', ip: '92.154.80.4', slash16: '92.154', domain: 'evernode13.jinoevr.com', rootDomain: 'jinoevr.com', asn: 'AS3215' },
      { address: 'rSnitzMy10', ip: '74.99.183.179', slash16: '74.99', domain: 'snitznode10.snitzcreek.my', rootDomain: 'snitzcreek.my', asn: 'AS701' },
    ];
    const zerpRes = runFourPassSelector(withZerpPool);
    assert.equal(zerpRes.chosen.length, 10);
    assert.equal(zerpRes.finalPass, 3);
    assert.equal(new Set(zerpRes.chosen.map((s) => s.ip)).size, 10);
    assert.equal(new Set(zerpRes.chosen.map((s) => s.rootDomain)).size, 10);
    assert.equal(new Set(zerpRes.chosen.map((s) => s.asn)).size, 8);
    assert.equal(zerpRes.chosen[1].domain, 'evernode4.zerp.network');

    // 6. Dual-outage resilience: if BOTH evernode.info AND zerp.network are offline (only 9 domains online),
    // Pass 4 fills slot #10 on a distinct Xahau host without sharing nodes[0]'s IP and passes assessQuorumTrust!
    const dualOutagePool = [
      ...withZerpPool.filter((h) => h.rootDomain !== 'zerp.network'),
      { address: 'rSnitzVip9', ip: '74.99.183.180', slash16: '74.99', domain: 'snitznode9.snitzcreek.vip', rootDomain: 'snitzcreek.vip', asn: 'AS701' }, // shares primaryIp (MUST skip!)
      { address: 'rOnline18', ip: '64.223.131.72', slash16: '64.223', domain: 'node18.evernode.online', rootDomain: 'evernode.online', asn: 'AS13977' }, // distinct host, non-primary IP -> slot #10!
    ];
    const outageRes = runFourPassSelector(dualOutagePool);
    assert.equal(outageRes.chosen.length, 10);
    assert.equal(outageRes.finalPass, 4);
    assert.equal(outageRes.chosen[9].domain, 'node18.evernode.online');
    assert.equal(outageRes.chosen.some((s) => s.domain === 'snitznode9.snitzcreek.vip'), false, 'Pass 4 must never share WAN IP with primary nodes[0]');
    const outageGuard = assessQuorumTrust(
      outageRes.chosen.map((s, i) => ({ pubKeyHex: `ed${String(i).padStart(64, '0')}`, ip: s.ip, asn: s.asn, domain: s.domain, daemonSynced: true })),
      { quorumThreshold: 7, maxPerSubnet: 2, maxPerDomain: 2, maxPerAsn: 2 }
    );
    assert.equal(outageGuard.trusted, true, `Expected trusted Pass-4 cohort, got: ${JSON.stringify(outageGuard.violations)}`);
  });

  it('controls TTY operator token display, verifies INSTANCE_PUBKEY TXT, and syncs Cloudflare round-robin A + _acme-challenge NS records', async () => {
    // 1. Interactive TTY / flag / CI suppression rules for operator token display
    assert.equal(shouldDisplayOperatorTokenInTerminal({ showOperatorToken: false, isTTY: true, env: {} }), true);
    assert.equal(shouldDisplayOperatorTokenInTerminal({ showOperatorToken: false, isTTY: false, env: {} }), false);
    assert.equal(shouldDisplayOperatorTokenInTerminal({ showOperatorToken: true, isTTY: false, env: { CI: 'true' } }), true);
    assert.equal(shouldDisplayOperatorTokenInTerminal({ showOperatorToken: false, isTTY: true, env: { CI: 'true' } }), false);
    assert.equal(shouldDisplayOperatorTokenInTerminal({ showOperatorToken: false, isTTY: true, env: { SUPERDEX_HIDE_OPERATOR_TOKEN: '1' } }), false);

    // 2. DNS TXT ownership verification
    const ownerPub = 'ed' + 'ab'.repeat(32);
    const txtOk = await verifyCustomDomainTxtAuthorization('dex.superdex.org', ownerPub, {
      resolveTxtFn: async () => [['v=spf1 ~all'], [ownerPub.slice(0, 20), ownerPub.slice(20)]],
    });
    assert.equal(txtOk.ok, true);
    assert.equal(txtOk.domain, 'dex.superdex.org');
    const txtMissing = await verifyCustomDomainTxtAuthorization('dex.superdex.org', ownerPub, {
      resolveTxtFn: async () => [['unrelated-txt-record']],
    });
    assert.equal(txtMissing.ok, false);

    // 3. End-to-end Cloudflare round-robin DNS sync against local mock Cloudflare API v4
    const records = [
      { id: 'rec-a-stale', type: 'A', name: 'dex.superdex.org', content: '203.0.113.99', proxied: false, ttl: 60 },
      { id: 'rec-a-keep', type: 'A', name: 'dex.superdex.org', content: '51.155.107.33', proxied: false, ttl: 60 },
      { id: 'rec-ns-stale', type: 'NS', name: '_acme-challenge.dex.superdex.org', content: 'oldhost.example.net', ttl: 60 },
    ];
    let nextId = 1;
    const cfSrv = await startTextServer((req, body) => {
      assert.equal(req.headers.authorization, 'Bearer cf-test-token');
      const u = new URL(req.url, 'http://127.0.0.1');
      if (req.method === 'GET' && u.pathname === '/zones') {
        assert.equal(u.searchParams.get('name'), 'superdex.org');
        return { contentType: 'application/json', body: JSON.stringify({ success: true, result: [{ id: 'zone-123', name: 'superdex.org' }] }) };
      }
      if (req.method === 'GET' && u.pathname === '/zones/zone-123/dns_records') {
        const type = u.searchParams.get('type');
        const name = u.searchParams.get('name');
        const hits = records.filter((r) => (!type || r.type === type) && (!name || r.name === name));
        return { contentType: 'application/json', body: JSON.stringify({ success: true, result: hits }) };
      }
      if (req.method === 'POST' && u.pathname === '/zones/zone-123/dns_records') {
        const item = { id: `rec-new-${nextId++}`, ...JSON.parse(body) };
        records.push(item);
        return { contentType: 'application/json', body: JSON.stringify({ success: true, result: item }) };
      }
      if (req.method === 'DELETE' && u.pathname.startsWith('/zones/zone-123/dns_records/')) {
        const id = u.pathname.split('/').pop();
        const idx = records.findIndex((r) => r.id === id);
        if (idx >= 0) records.splice(idx, 1);
        return { contentType: 'application/json', body: JSON.stringify({ success: true, result: { id } }) };
      }
      return { status: 404, contentType: 'application/json', body: JSON.stringify({ success: false, errors: [{ message: 'not found' }] }) };
    });

    try {
      const syncRes = await syncCloudflareClusterDns({
        domain: 'dex.superdex.org',
        ownerPublicKeyHex: ownerPub,
        nodes: [
          { ip: '51.155.107.33', domain: 'evernode4.zerp.network' },
          { ip: '74.99.183.180', domain: 'snitznode7.snitzcreek.vip' },
          { ip: '64.223.131.72', domain: 'node27.evernode.online' },
        ],
        apiToken: 'cf-test-token',
        apiBase: cfSrv.url,
        logger: () => {},
      });
      assert.equal(syncRes.ok, true);
      assert.equal(syncRes.zoneId, 'zone-123');
      assert.equal(syncRes.removedA, 1);
      assert.equal(syncRes.removedNs, 1);
      assert.deepEqual(
        records.filter((r) => r.type === 'A').map((r) => r.content).sort(),
        ['51.155.107.33', '64.223.131.72', '74.99.183.180']
      );
      assert.equal(records.filter((r) => r.type === 'A').every((r) => r.proxied === false), true, 'A records must be DNS-only (unproxied)');
      assert.deepEqual(
        records.filter((r) => r.type === 'NS').map((r) => r.content).sort(),
        ['evernode4.zerp.network', 'node27.evernode.online', 'snitznode7.snitzcreek.vip']
      );
      assert.equal(records.some((r) => r.type === 'TXT' && r.content === ownerPub), true);
    } finally {
      await cfSrv.close();
    }
  });

  it('inspectSolverSpendableFloat detects zero-float operator vs funded solver & publishXahauClusterDiscoveryBeacon builds signed 1-drop tx', async () => {
    const {
      inspectSolverSpendableFloat,
      publishXahauClusterDiscoveryBeacon,
    } = require('../deploy/mainnet/spinup-evernode');
    const { generateTraderIdentity } = require('../sdk/superdex-client');
    const {
      XAHAU_DISCOVERY_BEACON_ACCOUNT,
      XAHAU_DISCOVERY_DEST_TAG,
      verifyClusterDiscoveryBeacon,
    } = require('../sdk/solver-federation');
    const { encodeXrplEd25519Seed, deriveXrplKeypairFromSecret } = require('../src/chains/tx-codecs');

    const tenantAddr = 'rUBL6ea9Zp95JRXACnaXAJ63L8YS3YzJGB';
    const mainnetCfg = {
      assets: {
        XAH: { chain: 'XAH' },
        EVR: { chain: 'XAH' },
        XMR: { chain: 'XMR' },
        BTC: { chain: 'BTC' },
      },
    };
    const solverWallets = {
      XAH: { address: tenantAddr },
      XMR: { address: '42xmrTestAddr' },
      BTC: { address: 'bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh' },
    };

    // 1. Fresh regular operator with only 3.8 XAH lease reserve + 0.06 EVR change -> Zero-Float Relay Mode
    const emptyCheck = await inspectSolverSpendableFloat({
      chainStateProvider: {
        async fetchAssetBalance({ asset }) {
          if (asset === 'XAH') return 3_800_000n;
          if (asset === 'EVR') return 60_000n;
          return 0n;
        },
      },
      solverWallets,
      mainnetCfg,
      tenantAddress: tenantAddr,
    });
    assert.equal(emptyCheck.hasFundedFloat, false);
    assert.deepEqual(emptyCheck.fundedAssets, []);

    // 2. Funded LP holding XMR + 25 EVR -> Active Federated Solver Mode
    const fundedCheck = await inspectSolverSpendableFloat({
      chainStateProvider: {
        async fetchAssetBalance({ asset }) {
          if (asset === 'XAH') return 3_800_000n;
          if (asset === 'EVR') return 25_000_000n;
          if (asset === 'XMR') return 250_000_000_000n;
          return 0n;
        },
      },
      solverWallets,
      mainnetCfg,
      tenantAddress: tenantAddr,
    });
    assert.equal(fundedCheck.hasFundedFloat, true);
    assert.deepEqual(fundedCheck.fundedAssets, ['EVR', 'XMR']);

    // 3. publishXahauClusterDiscoveryBeacon signs & submits a valid 1-drop discovery tx
    const ownerId = generateTraderIdentity();
    const tenantSeed = encodeXrplEd25519Seed(crypto.randomBytes(16));
    const tenantKp = deriveXrplKeypairFromSecret(tenantSeed);
    let submittedTx = null;
    const beaconRes = await publishXahauClusterDiscoveryBeacon({
      cluster: {
        clusterId: 'superdex-mainnet-676d9f',
        customDomain: 'dex.superdex.org',
        quorumThreshold: 7,
        quorumSize: 10,
        feeBps: 25,
        codeHash: 'cc'.repeat(32),
        nodes: [{ webUrl: 'https://evernode4.zerp.network:30433' }],
      },
      ownerKeys: { rawPrivHex: ownerId.secretKeyHex },
      tenantWallet: { address: tenantKp.account, seed: tenantSeed },
      queryAccountFn: async () => ({ exists: true, sequence: 77 }),
      submitFn: async (_rpc, chain, signed) => {
        assert.equal(chain, 'XAH');
        submittedTx = signed;
        return { txHash: signed.txHash };
      },
    });
    assert.equal(beaconRes.ok, true);
    assert.equal(beaconRes.beaconAccount, XAHAU_DISCOVERY_BEACON_ACCOUNT);
    assert.equal(beaconRes.destTag, XAHAU_DISCOVERY_DEST_TAG);
    assert.equal(beaconRes.webUrls[0], 'https://dex.superdex.org');
    assert.equal(beaconRes.webUrls[1], 'https://evernode4.zerp.network:30433');
    assert.equal(verifyClusterDiscoveryBeacon(beaconRes.beacon, { minQuorumThreshold: 7 }).ok, true);
    assert.ok(submittedTx && /^[0-9A-F]{64}$/i.test(submittedTx.txHash));
  });

  it('defaults Evernode spin-up to 14 days (336 moments), converts Governor moments accurately, and parses lease:extend CLI flags', () => {
    const {
      DEFAULT_LEASE_MOMENTS,
      MAX_LEASE_MOMENTS,
      momentToUnixTimestampMs,
      currentEvernodeMoment,
    } = require('../deploy/mainnet/spinup-evernode');
    const superdexCli = require('../scripts/superdex');
    const pkg = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'package.json'), 'utf8'));

    assert.equal(DEFAULT_LEASE_MOMENTS, 336);
    assert.ok(MAX_LEASE_MOMENTS >= 4320);
    // Empirically verified against live Evernode Governor baseIdx=1702531862, momentSize=3600
    assert.equal(momentToUnixTimestampMs(26441), 1797719462000);
    assert.equal(currentEvernodeMoment(1797719462000), 26441);
    assert.equal(momentToUnixTimestampMs(0), null);

    const defaultUp = superdexCli.parseSuperdexCli(['up', '--mode', 'evernode']);
    assert.equal(defaultUp.cmd, 'up');
    assert.equal(defaultUp.moments, 336);
    assert.equal(defaultUp.autoRenew, true);

    const customDays = superdexCli.parseSuperdexCli(['up', '--mode', 'evernode', '--days', '30', '--no-auto-renew']);
    assert.equal(customDays.moments, 720);
    assert.equal(customDays.autoRenew, false);

    const extArgs = superdexCli.parseSuperdexCli(['extend-lease', '--days', '21']);
    assert.equal(extArgs.cmd, 'extend-lease');
    assert.equal(extArgs.moments, 504);

    assert.equal(pkg.scripts['lease:extend'], 'node scripts/superdex.js extend-lease');
  });
});
