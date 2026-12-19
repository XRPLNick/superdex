#!/usr/bin/env node
'use strict';

/**
 * SuperDex Live 5-Node HotPocket BFT + Safe Enclave Bidirectional EVR <-> XMR Simulation
 *
 * Executes BOTH swap directions with real cryptography, real 5-node BFT consensus
 * (`runHotPocketRound`), distinct per-node AES-256-GCM Safe Enclave KEK sealing, and
 * local `xahaud` + `monerod` HTTP RPC servers:
 *
 *   Direction 1 (EVR -> XMR): Double-Zero-Prefund JIT Swap (`vaultTotals.XMR = 0` AND
 *     solver XMR balance = 0) -> auto-overflow to Tier-2 JIT RFQ -> 2-leg external sourcing
 *     (`EVR -> XAH [Xahau L1 DEX] -> XMR [Kraken Spot]`) -> real 16-member RingCT v2 +
 *     Bulletproofs+ direct delivery to trader's `8...` stealth subaddress -> tx_key redacted
 *     on public reads -> 5-node BFT settlement at 10/10 confirmations + EVR hosting fee!
 *
 *   Direction 2 (XMR -> EVR): Inbound Stealth Subaddress Monero Swap -> signed
 *     `register_deposit_intent` allocates cluster `8...` subaddress -> trader broadcasts real
 *     RingCT v2 `1.85 XMR` deposit -> 5/5 validators decrypt Pedersen commitment via
 *     Safe-Enclave-sealed `xmr-view.json` at 10/10 confs -> hybrid CLOB+AMM clears `XMR -> EVR`
 *     -> 4-of-5 Xahau MultiSign native `EVR` Payment broadcast directly to trader's `r...` wallet!
 */

const assert = require('node:assert/strict');
const crypto = require('crypto');
const fs = require('fs');
const http = require('http');
const os = require('os');
const path = require('path');
const { ed25519 } = require('@noble/curves/ed25519.js');

const xmr = require('../src/chains/monero');
const txCodecs = require('../src/chains/tx-codecs');
const { formatAtomicToDecimal, priceFromHumanDecimal } = require('../src/core/amounts');
const { computeTotalLiabilities } = require('../src/core/vaults');
const { getBalance } = require('../src/core/superdex');
const { runHotPocketRound, handleReadRequest } = require('../src/hp-runtime');
const { SuperDexLiveBridge } = require('../src/bridge/rpc-adapters');
const sdk = require('../sdk/superdex-client');
const {
  SolverChainStateProvider,
  DirectL1DeliveryExecutor,
  LiquidityAggregatorRouter,
  SuperDexJitSolver,
} = require('../sdk/keeper');

const BASE_CONFIG = JSON.parse(
  fs.readFileSync(path.join(__dirname, '..', 'config', 'superdex.config.example.json'), 'utf8')
);

function startHttpJsonServer(handler) {
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', async () => {
      const bodyText = Buffer.concat(chunks).toString('utf8');
      let json = null;
      try {
        json = bodyText ? JSON.parse(bodyText) : null;
      } catch {
        json = null;
      }
      try {
        const out = await handler({ method: req.method, url: req.url, bodyText, json });
        res.writeHead(out?.status ?? 200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(out?.json ?? out ?? {}));
      } catch (err) {
        res.writeHead(500, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: err.message }));
      }
    });
  });
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      resolve({
        url: `http://127.0.0.1:${server.address().port}`,
        close: () => new Promise((r) => server.close(r)),
      });
    });
  });
}

function buildTestMoneroInputForWallet(wallet, amountPiconero, globalIndex = 650_000n) {
  const dec = xmr.decodeMoneroAddress(wallet.address);
  const r = xmr.hashToScalar(crypto.randomBytes(32));
  const txPub = xmr.pointToBytes(ed25519.Point.BASE.multiply(r));
  const deriv = xmr.generateKeyDerivation(dec.viewPubKey, r);
  const hs = xmr.derivationToScalar(deriv, 0);
  const hsBytes = xmr.scalarToBytesLE(hs);
  const outPub = xmr.pointToBytes(ed25519.Point.BASE.multiply(hs).add(xmr.pointFromBytes(dec.spendPubKey)));
  const mask = xmr.genCommitmentMask(hsBytes);
  const commit = xmr.pointToBytes(xmr.pedersenCommit(mask, amountPiconero));
  const ring = [];
  for (let i = 0; i < 15; i++) {
    ring.push({
      globalIndex: (globalIndex - BigInt(90 + i * 11)).toString(),
      dest: xmr.pointToBytes(ed25519.Point.BASE.multiply(xmr.hashToScalar(crypto.randomBytes(32)))).toString('hex'),
      mask: xmr.pointToBytes(ed25519.Point.BASE.multiply(xmr.hashToScalar(crypto.randomBytes(32)))).toString('hex'),
    });
  }
  ring.push({
    globalIndex: globalIndex.toString(),
    dest: outPub.toString('hex'),
    mask: commit.toString('hex'),
  });
  return {
    key: `${crypto.randomBytes(32).toString('hex')}:0`,
    txid: crypto.randomBytes(32).toString('hex'),
    vout: 0,
    globalIndex: globalIndex.toString(),
    amountPiconero: amountPiconero.toString(),
    outPubKeyHex: outPub.toString('hex'),
    txPubKeyHex: txPub.toString('hex'),
    subaddrMajor: 0,
    subaddrMinor: 0,
    commitmentMaskHex: xmr.scalarToBytesLE(mask).toString('hex'),
    commitmentHex: commit.toString('hex'),
    ring,
  };
}

function createInMemoryHotPocketCluster(nodePubs) {
  const sorted = [...nodePubs].sort();
  const listeners = new Map();
  return {
    makeRoundContexts(lclSeqNo, timestamp, userMessages = []) {
      return sorted.map((myPub) => {
        const usersList = userMessages.map((m, idx) => ({
          publicKey: m.userPubKey || `user_${idx}`,
          inputs: (Array.isArray(m.payloads) ? m.payloads : [m.payload]).map((p) => Buffer.from(JSON.stringify(p), 'utf8')),
          send: async () => {},
        }));
        return {
          publicKey: myPub,
          readonly: false,
          lclSeqNo,
          timestamp,
          unl: {
            list: () => sorted.map((p) => ({ publicKey: p })),
            onMessage: (fn) => listeners.set(myPub, fn),
            send: async (msg) => {
              const buf = Buffer.from(msg, 'utf8');
              setImmediate(() => {
                for (const [, fn] of listeners.entries()) {
                  fn({ publicKey: myPub }, buf);
                }
              });
            },
          },
          users: {
            list: () => usersList,
            read: async (inp) => inp,
          },
        };
      });
    },
  };
}

async function runBidirectionalEvrXmrLiveSim({ quiet = false } = {}) {
  const log = (...args) => { if (!quiet) console.log(...args); };
  const tmpBase = fs.mkdtempSync(path.join(os.tmpdir(), 'sdex-live-evr-xmr-'));
  const nodePubs = ['ed_evrnode_01', 'ed_evrnode_02', 'ed_evrnode_03', 'ed_evrnode_04', 'ed_evrnode_05'];
  const cluster = createInMemoryHotPocketCluster(nodePubs);

  const traderId = sdk.generateTraderIdentity();
  const lpId = sdk.generateTraderIdentity();
  const solverId = sdk.generateTraderIdentity();

  const traderXahAddr = txCodecs.deriveClassicAddressFromEd25519Pub(Buffer.from(traderId.publicKeyHex, 'hex'));
  const lpXahAddr = txCodecs.deriveClassicAddressFromEd25519Pub(Buffer.from(lpId.publicKeyHex, 'hex'));

  const traderXmrPrimary = xmr.generateMoneroStandardWallet({ seed32: Buffer.alloc(32, 0xb1), network: 'mainnet' });
  const traderXmrSub = xmr.deriveMoneroSubaddress({
    spendPubKey: Buffer.from(traderXmrPrimary.spendPubHex, 'hex'),
    viewPrivKey: Buffer.from(traderXmrPrimary.viewPrivHex, 'hex'),
    major: 0,
    minor: 2,
    network: 'mainnet',
  });
  const solverXmrWallet = xmr.generateMoneroStandardWallet({ seed32: Buffer.alloc(32, 0xb2), network: 'mainnet' });
  const senderXmrWallet = xmr.generateMoneroStandardWallet({ seed32: Buffer.alloc(32, 0xb3), network: 'mainnet' });

  // Mock local monerod maintaining real advancing blocks & raw RingCT txs
  const xmrBlocks = [];
  const xmrTxMap = new Map();
  let xmrHeight = 3_840_000;
  const addMoneroBlock = (txs = []) => {
    xmrHeight += 1;
    const txHashes = [];
    for (const t of txs) {
      const parsed = xmr.parseRawMoneroTx(t.rawHex);
      const hash = (t.txid || parsed.txid).toLowerCase();
      txHashes.push(hash);
      xmrTxMap.set(hash, {
        tx_hash: hash,
        as_hex: t.rawHex,
        block_height: xmrHeight,
        in_pool: false,
        double_spend_seen: false,
        output_indices: parsed.vout.map((_, idx) => 800_000 + xmrBlocks.length * 10 + idx),
      });
    }
    xmrBlocks.push({
      height: xmrHeight,
      hash: crypto.createHash('sha256').update(`xmr-blk-${xmrHeight}`).digest('hex'),
      prev_hash: xmrBlocks.length > 0 ? xmrBlocks[xmrBlocks.length - 1].hash : '00'.repeat(32),
      timestamp: Math.floor(Date.now() / 1000),
      tx_hashes: txHashes,
    });
  };
  addMoneroBlock([]);

  const moneroServer = await startHttpJsonServer(({ url, json }) => {
    if (url === '/json_rpc' && json?.method === 'get_info') {
      return { json: { result: { height: xmrHeight + 1 } } };
    }
    if (url === '/json_rpc' && json?.method === 'get_block') {
      const blk = xmrBlocks.find((b) => b.height === Number(json?.params?.height));
      if (!blk) return { json: { error: { message: 'block_not_found' } } };
      return {
        json: {
          result: {
            block_header: { height: blk.height, hash: blk.hash, prev_hash: blk.prev_hash, timestamp: blk.timestamp },
            tx_hashes: blk.tx_hashes,
          },
        },
      };
    }
    if (url === '/json_rpc' && json?.method === 'get_block_header_by_height') {
      const blk = xmrBlocks.find((b) => b.height === Number(json?.params?.height));
      return { json: { result: { block_header: { timestamp: blk?.timestamp ?? Math.floor(Date.now() / 1000) } } } };
    }
    if (url === '/get_transactions') {
      const list = [];
      for (const h of json?.txs_hashes || []) {
        const hit = xmrTxMap.get(String(h).toLowerCase());
        if (hit) list.push(hit);
      }
      return { json: { txs: list } };
    }
    return { json: {} };
  });

  // Mock local xahaud serving validated EVR deposits & accepting 4-of-5 MultiSigned EVR payouts
  let xahLedger = 12_900_000;
  let xahSeq = 100;
  const xahAccountTxs = [];
  const xahSubmittedMultiSigs = [];
  const xahauServer = await startHttpJsonServer(({ json }) => {
    if (json?.method === 'account_info') {
      return { json: { result: { validated: true, ledger_index: xahLedger, account_data: { Sequence: xahSeq } } } };
    }
    if (json?.method === 'account_tx') {
      return { json: { result: { validated: true, ledger_index_max: xahLedger, transactions: xahAccountTxs } } };
    }
    if (json?.method === 'submit_multisigned' || json?.method === 'submit') {
      const blob = json?.params?.[0]?.tx_blob || JSON.stringify(json?.params?.[0]?.tx_json || {});
      const txHash = crypto.createHash('sha256').update(String(blob)).digest('hex').toUpperCase();
      xahSeq += 1;
      xahSubmittedMultiSigs.push({ method: json.method, txHash, blobLen: String(blob).length });
      return { json: { result: { engine_result: 'tesSUCCESS', tx_json: { hash: txHash } } } };
    }
    return { json: { result: { status: 'success' } } };
  });

  const baseConfig = JSON.parse(JSON.stringify(BASE_CONFIG));
  baseConfig.quorumThreshold = 4;
  baseConfig.quorumSize = 5;
  baseConfig.enableJitRfq = true;
  baseConfig.rfqProtocolFeeBps = 25; // 0.25% EVR treasury fee
  baseConfig.rfqDefaultTtlRounds = 30;
  baseConfig.rfqClaimWindowRoundsByChain = { XMR: 25, XAH: 20 };
  baseConfig.rfqSolverBondAtomic = '0';
  baseConfig.maxHourlyOutflowBps = 9000; // generous sim cap

  // Provision 5 independent Safe Enclave validator nodes with distinct 32-byte AES-256-GCM KEKs
  const nodeDirs = nodePubs.map((pub, idx) => {
    const root = path.join(tmpBase, pub);
    const stateDir = path.join(root, 'state');
    const keyDir = path.join(root, 'keys');
    const cacheDir = path.join(root, 'cache');
    const kekPath = path.join(root, 'superdex_kek');
    fs.mkdirSync(stateDir, { recursive: true });
    fs.mkdirSync(keyDir, { recursive: true });
    fs.mkdirSync(cacheDir, { recursive: true });
    fs.writeFileSync(kekPath, crypto.randomBytes(32), { mode: 0o600 });

    const nodeConfig = JSON.parse(JSON.stringify(baseConfig));
    nodeConfig.safeEnclave = { requireKek: true, kekPath };

    const bridge = new SuperDexLiveBridge({
      keyDir,
      cacheDir,
      rpcConfig: {
        xah: { rpcUrl: xahauServer.url, networkId: 21337 },
        xmr: { rpcUrl: moneroServer.url, startHeight: xmrHeight },
      },
      timeoutMs: 5000,
    });
    return { idx, pub, stateDir, keyDir, cacheDir, kekPath, config: nodeConfig, bridge };
  });

  let lclSeqNo = 1;
  const runClusterRound = async (userMessages = [], extraObs = []) => {
    const seq = lclSeqNo++;
    const ts = 1_797_660_000_000 + seq * 4000;
    const ctxs = cluster.makeRoundContexts(seq, ts, userMessages);
    const results = await Promise.all(
      nodeDirs.map((nd, i) => {
        const bridgeWrap = {
          prepareRound: async (ctx, broker, state, cfg) => {
            const prep = await nd.bridge.prepareRound(ctx, broker, state, cfg);
            if (extraObs.length > 0) {
              for (const m of prep.nplObservationMessages) {
                m.observations = [...(m.observations || []), ...extraObs];
              }
            }
            return prep;
          },
          submitIntents: (ctx, broker, intents, st, cfg) => nd.bridge.submitIntents(ctx, broker, intents, st, cfg),
        };
        return runHotPocketRound(ctxs[i], {
          stateDir: nd.stateDir,
          keyDir: nd.keyDir,
          config: nd.config,
          bridge: bridgeWrap,
        });
      })
    );
    // Strict 5/5 BFT consensus convergence check!
    const s0 = JSON.stringify(results[0].state);
    for (let i = 1; i < results.length; i++) {
      assert.equal(JSON.stringify(results[i].state), s0, `Node ${i} state diverged at round ${seq}`);
    }
    return results[0];
  };

  try {
    log('========================================================================');
    log('  SUPERDEX — Live 5-Node BFT + Safe Enclave Bidirectional EVR <-> XMR');
    log('========================================================================\n');

    // Round 1: Bootstrap 5-node DKG + Safe Enclave AES-256-GCM sealing
    const rBoot = await runClusterRound();
    const xahVault = rBoot.state.vaultAddresses.XAH;
    const xmrVault = rBoot.state.vaultAddresses.XMR;
    let sealedKeyFiles = 0;
    for (const nd of nodeDirs) {
      for (const f of fs.readdirSync(nd.keyDir).filter((x) => x.endsWith('.json'))) {
        const parsed = JSON.parse(fs.readFileSync(path.join(nd.keyDir, f), 'utf8'));
        assert.equal(parsed.sealed, true, `Expected sealed key file ${f}`);
        assert.equal(parsed.alg, 'AES-256-GCM-HKDF-SHA256', `Expected AES-256-GCM-HKDF-SHA256 on ${f}`);
        sealedKeyFiles++;
      }
    }
    log(`[Boot] 5-of-5 BFT DKG complete | Safe Enclave sealed key files: ${sealedKeyFiles}/${sealedKeyFiles} (AES-256-GCM)`);
    log(`       Xahau 4-of-5 MultiSign Vault : ${xahVault}`);
    log(`       Monero 4-of-5 FROST Vault    : ${xmrVault.slice(0, 32)}...`);
    log(`       Pre-funded XMR in Vault      : ${rBoot.state.vaultTotals.XMR || '0'} piconero ($0.00)\n`);

    // =========================================================================
    // DIRECTION 1: EVR -> XMR (Double-Zero-Prefund JIT Swap: 5,000 EVR -> XMR)
    // =========================================================================
    log('--- [SWAP 1: EVR -> XMR] Double-Zero-Prefund (Vault XMR = 0, Solver XMR = 0) ---');
    const evrDepositHash = crypto.randomBytes(32).toString('hex').toUpperCase();
    const swap1Memo = sdk.buildSwapMemo({
      outputAsset: 'XMR',
      destChain: 'XMR',
      destAddr: traderXmrSub.address,
      minOutAtomic: '1850000000000', // min 1.85 XMR
    });
    xahLedger += 1;
    xahAccountTxs.push({
      validated: true,
      tx: {
        TransactionType: 'Payment',
        Account: traderXahAddr,
        Destination: xahVault,
        Amount: { currency: 'EVR', issuer: baseConfig.assets.EVR.issuer, value: '5000' },
        Memos: [{ Memo: { MemoData: Buffer.from(swap1Memo, 'utf8').toString('hex').toUpperCase() } }],
        hash: evrDepositHash,
        ledger_index: xahLedger,
      },
      meta: {
        TransactionResult: 'tesSUCCESS',
        delivered_amount: { currency: 'EVR', issuer: baseConfig.assets.EVR.issuer, value: '5000' },
      },
    });

    const rEvrIn = await runClusterRound();
    const rfqEv = rEvrIn.outputs.find((o) => o.type === 'rfq_intent_created');
    assert.ok(rfqEv, 'Expected automatic Tier-2 JIT RFQ overflow when vaultTotals.XMR = 0');
    assert.equal(rfqEv.reason, 'jit_overflow_no_liquidity');
    log(`  1. Xahau L1 Deposit Observed : 5,000.000000 EVR (tx=${evrDepositHash.slice(0, 16)}...)`);
    log(`  2. BFT Zero-Vault Overflow   : Created JIT RFQ intent ${rfqEv.intentId} (vaultTotals.XMR = 0)`);

    // Configure autonomous SuperDexJitSolver with 0 initial XMR balance & 2-leg external sourcing
    const solverBalances = { XMR: 0n, EVR: 5_000_000_000n, XAH: 0n };
    const solverXmrInputs = [];
    const xahDexStub = {
      name: 'xrpl_dex:XAH',
      supportsPair: (a, b) => a === 'EVR' && b === 'XAH',
      quoteAssetPair: async ({ amountInAtomic }) => {
        // 1 EVR = 4.30 XAH (0.1368 / 0.0318) minus 12 bps DEX fee
        const out = (BigInt(amountInAtomic) * 4295n) / 1000n;
        return {
          ok: true, venue: 'xrpl_dex:XAH', inputAsset: 'EVR', outputAsset: 'XAH',
          amountInAtomic: BigInt(amountInAtomic), amountOutAtomic: out,
          route: ['EVR', 'XAH'],
          legs: [{ venue: 'xrpl_dex:XAH', inputAsset: 'EVR', outputAsset: 'XAH', amountInAtomic: String(amountInAtomic), amountOutAtomic: out.toString() }],
        };
      },
      executeSwap: async ({ amountInAtomic }) => {
        const out = (BigInt(amountInAtomic) * 4295n) / 1000n;
        return { ok: true, venue: 'xrpl_dex:XAH', actualOutAtomic: out };
      },
    };
    const krakenBitrueStub = {
      name: 'kraken_public_spot',
      supportsPair: (a, b) => a === 'XAH' && b === 'XMR',
      quoteAssetPair: async ({ amountInAtomic }) => {
        // 1 XAH ($0.0318) -> XMR ($360.89) => 0.00008811 XMR = 88,110,000 piconero per 1 XAH (1e6 drops) = 88.11 piconero/drop
        const out = (BigInt(amountInAtomic) * 8811n) / 100n;
        return {
          ok: true, venue: 'kraken_public_spot', inputAsset: 'XAH', outputAsset: 'XMR',
          amountInAtomic: BigInt(amountInAtomic), amountOutAtomic: out,
          route: ['XAH', 'XMR'],
          legs: [{ venue: 'kraken_public_spot', inputAsset: 'XAH', outputAsset: 'XMR', amountInAtomic: String(amountInAtomic), amountOutAtomic: out.toString() }],
        };
      },
      executeSwap: async ({ amountInAtomic }) => {
        const out = (BigInt(amountInAtomic) * 8811n) / 100n;
        solverBalances.XMR += out;
        solverXmrInputs.push(buildTestMoneroInputForWallet(solverXmrWallet, out, 700_000n));
        return { ok: true, venue: 'kraken_public_spot', actualOutAtomic: out };
      },
    };

    const router = new LiquidityAggregatorRouter({
      config: baseConfig,
      venues: [xahDexStub, krakenBitrueStub],
      protocolFeeBps: 25,
      solverSpreadBps: 20,
    });
    const stateProvider = new SolverChainStateProvider({ config: baseConfig });
    stateProvider.fetchAssetBalance = async ({ asset }) => solverBalances[asset] ?? 0n;
    stateProvider.fetchTxParams = async ({ chain }) => {
      if (chain === 'XMR') {
        assert.ok(solverXmrInputs.length > 0, 'XMR must be sourced before delivery build');
        return { inputs: [solverXmrInputs.shift()], feePiconero: 50_000_000n };
      }
      return {};
    };
    const deliveryExec = new DirectL1DeliveryExecutor({
      config: baseConfig,
      wallets: { XMR: solverXmrWallet },
      chainStateProvider: stateProvider,
      broadcasters: {
        XMR: async (built) => {
          addMoneroBlock([{ txid: built.txid, rawHex: built.rawHex }]);
          return { ok: true, txid: built.txid };
        },
      },
    });
    const clusterAdapter = {
      query: async (q) => {
        const curState = JSON.parse(fs.readFileSync(path.join(nodeDirs[0].stateDir, 'state.json'), 'utf8'));
        return handleReadRequest(curState, baseConfig, q);
      },
      submit: async (signedPayload) => runClusterRound([{ userPubKey: solverId.publicKeyHex, payload: signedPayload }]),
    };

    const solver = new SuperDexJitSolver({
      config: baseConfig,
      trader: solverId.traderId,
      secretKeyHex: solverId.secretKeyHex,
      superdexClient: clusterAdapter,
      router,
      deliveryExecutor: deliveryExec,
      wallets: { XMR: solverXmrWallet },
      chainStateProvider: stateProvider,
      autoSourceOnShortfall: true,
      withdrawSpotToL1: true,
      deliverBestNetOut: true,
      deliveryFeeBufferByAsset: { XMR: 50_000_000n },
      minEdgeBps: 10,
    });

    const solveReport = await solver.runCycle();
    const act1 = solveReport.actions[0];
    assert.equal(act1.status, 'delivery_submitted');
    assert.ok(act1.sourceRes?.ok, 'Expected automatic upstream sourcing when solver XMR = 0');

    // Privacy check: public read MUST redact txKeyNonceHex
    const pubView = await clusterAdapter.query({ type: 'rfq_intent', intentId: rfqEv.intentId });
    assert.equal(pubView.intent.deliveryClaim.txKeyNonceHex, undefined);
    assert.equal(pubView.intent.deliveryClaim.hasMoneroTxKeyProof, true);
    log(`  3. External Auto-Sourcing    : ${act1.venue} (${act1.route.join(' -> ')}) sourced ${formatAtomicToDecimal(act1.sourceRes.finalExpectedOutAtomic, 12)} XMR`);
    log(`  4. Direct RingCT v2 Delivery : ${formatAtomicToDecimal(act1.promisedAmountOut, 12)} XMR -> ${traderXmrSub.address.slice(0, 18)}... (tx=${act1.deliveryTxid.slice(0, 16)}...)`);
    log('  5. Privacy Audit             : txKeyNonceHex redacted on public BFT reads (hasMoneroTxKeyProof=true)');

    // 5 confirmations -> must NOT settle prematurely
    for (let b = 0; b < 4; b++) addMoneroBlock([]);
    const rHold1 = await runClusterRound();
    assert.equal(rHold1.state.rfqIntents[rfqEv.intentId].status, 'delivery_submitted');

    // 10 confirmations -> all 5 BFT nodes independently verify Pedersen commitment & settle!
    for (let b = 0; b < 5; b++) addMoneroBlock([]);
    const rSettle1 = await runClusterRound();
    const settleEv1 = rSettle1.outputs.find((o) => o.type === 'rfq_intent_settled' && o.intentId === rfqEv.intentId);
    assert.ok(settleEv1, 'Expected 5-node BFT settlement at 10/10 Monero confirmations');
    assert.equal(rSettle1.state.vaultTotals.XMR || '0', '0');
    log(`  6. 5/5 BFT Settlement (10/10): Settled! Protocol EVR treasury += ${formatAtomicToDecimal(settleEv1.protocolFeeIn, 6)} EVR, Solver credited ${formatAtomicToDecimal(settleEv1.solverPayoutIn, 6)} EVR`);
    log('                               Vault pre-funded XMR touched: 0 XMR (100% zero-prefund)\n');

    // =========================================================================
    // DIRECTION 2: XMR -> EVR (Inbound Stealth Subaddress 1.85 XMR -> EVR)
    // =========================================================================
    log('--- [SWAP 2: XMR -> EVR] Inbound 8... Subaddress RingCT v2 -> 4-of-5 Xahau MultiSign ---');
    // Seed EVR/XMR Hybrid AMM + CLOB pool via LP (stays cleanly within config's 500,000 EVR maxVaultTvl cap)
    const lpEvrDeposit = 200_000_000_000n; // 200,000 EVR
    const lpXmrDeposit = 80_000_000_000_000n; // 80 XMR
    let lpNonce = 1;
    await runClusterRound([], [
      {
        type: 'l1_deposit',
        chain: 'XAH',
        asset: 'EVR',
        issuer: baseConfig.assets.EVR.issuer,
        txid: 'e1'.repeat(32),
        vout: 0,
        amountAtomic: lpEvrDeposit.toString(),
        confirmations: 1,
        senderAddr: lpXahAddr,
        memo: sdk.buildCreditMemo(lpId.traderId),
      },
      {
        type: 'l1_deposit',
        chain: 'XMR',
        asset: 'XMR',
        txid: 'e2'.repeat(32),
        vout: 0,
        amountAtomic: lpXmrDeposit.toString(),
        confirmations: 10,
        memo: sdk.buildCreditMemo(lpId.traderId),
      },
    ]);
    await runClusterRound([{
      userPubKey: lpId.publicKeyHex,
      payloads: [
        sdk.signSuperDexAction({
          action: 'add_liquidity',
          pair: 'EVR/XMR',
          baseAmount: '150000000000',     // 150,000 EVR
          quoteAmount: '56850000000000',  // 56.85 XMR (~$0.1368 / $360.89 = 0.000379 XMR/EVR)
          nonce: lpNonce++,
        }, lpId.secretKeyHex),
        sdk.signSuperDexAction({
          action: 'place_order',
          pair: 'EVR/XMR',
          side: 'sell', // LP selling EVR for XMR at tighter spread than AMM
          baseAmount: '25000000000', // 25,000 EVR
          priceScaled: priceFromHumanDecimal('0.0003785', 6, 12).toString(),
          timeInForce: 'POST_ONLY',
          nonce: lpNonce++,
        }, lpId.secretKeyHex),
      ],
    }]);

    // Step 2A: Trader registers signed Monero deposit intent -> cluster allocates 8... subaddress
    const rReg = await runClusterRound([{
      userPubKey: traderId.publicKeyHex,
      payload: sdk.signSuperDexAction({
        action: 'register_deposit_intent',
        chain: 'XMR',
        memo: sdk.buildSwapMemo({
          outputAsset: 'EVR',
          destChain: 'XAH',
          destAddr: traderXahAddr,
          minOutAtomic: '4500000000', // min 4,500 EVR
        }),
        refundAddr: traderXmrSub.address,
        nonce: 1,
      }, traderId.secretKeyHex),
    }]);
    const regEv = rReg.outputs.find((o) => o.type === 'deposit_intent_registered' && o.chain === 'XMR');
    assert.ok(regEv && regEv.depositAddress.startsWith('8'), 'Expected 8... Monero deposit subaddress allocation');
    log(`  1. Cluster Subaddress Bound  : ${regEv.depositAddress.slice(0, 22)}... (minor=${regEv.subaddrMinor}, zero tx_extra memo)`);

    // Step 2B: Trader signs & broadcasts real 16-member RingCT v2 1.85 XMR deposit to cluster 8... subaddress!
    const inboundXmrAtomic = 1_850_000_000_000n; // 1.85 XMR
    const xmrFeeAtomic = 50_000_000n; // 0.00005 XMR
    const traderInAtomic = 3_000_000_000_000n; // 3.00 XMR
    const traderInEnote = buildTestMoneroInputForWallet(senderXmrWallet, traderInAtomic, 750_000n);
    const traderXmrTx = xmr.signSingleKeyMoneroRingCtTx({
      inputs: [traderInEnote],
      outputs: [
        { address: regEv.depositAddress, amountPiconero: inboundXmrAtomic, isChange: false },
        { address: senderXmrWallet.address, amountPiconero: traderInAtomic - inboundXmrAtomic - xmrFeeAtomic, isChange: true },
      ],
      feePiconero: xmrFeeAtomic,
      spendPrivKey: senderXmrWallet.spendPrivHex,
      viewPrivKey: senderXmrWallet.viewPrivHex,
      network: 'mainnet',
    });
    addMoneroBlock([{ txid: traderXmrTx.txid, rawHex: traderXmrTx.rawHex }]);
    for (let b = 0; b < 4; b++) addMoneroBlock([]);

    const rHold2 = await runClusterRound();
    const pendEv2 = rHold2.outputs.find((o) => o.type === 'deposit_pending_confirmations' && String(o.txKey || '').startsWith('XMR:'));
    assert.ok(pendEv2 && pendEv2.confirmations === 5, 'Expected Monero deposit held at 5/10 confirmations');
    log(`  2. Monero RingCT v2 Scanned  : 1.850000000000 XMR (tx=${traderXmrTx.txid.slice(0, 16)}...) held at 5/10 confs`);

    // Step 2C: Advance to 10/10 Monero confirmations -> 5/5 BFT hybrid CLOB+AMM clears XMR -> EVR + 4-of-5 Xahau MultiSign payout!
    for (let b = 0; b < 5; b++) addMoneroBlock([]);
    const rExec2 = await runClusterRound();
    const swapEv2 = rExec2.outputs.find((o) => o.type === 'cross_chain_swap_executed' && o.inputAsset === 'XMR');
    assert.ok(swapEv2, 'Expected atomic XMR -> EVR swap execution at 10/10 Monero confirmations');
    const xahPayoutRes = rExec2.intentResults.find((r) => r.type === 'xahau_payment' && r.status === 'submitted');
    assert.ok(xahPayoutRes, 'Expected 4-of-5 Xahau MultiSign EVR payout broadcast');
    assert.ok(xahSubmittedMultiSigs.length >= 1 && xahSubmittedMultiSigs.length <= nodeDirs.length);
    assert.equal(new Set(xahSubmittedMultiSigs.map((s) => s.txHash)).size, 1, 'All validators must produce identical deterministic 4-of-5 Xahau MultiSign tx');

    const evrLiab = computeTotalLiabilities(rExec2.state, 'EVR');
    const xmrLiab = computeTotalLiabilities(rExec2.state, 'XMR');
    assert.ok(BigInt(rExec2.state.vaultTotals.EVR) >= evrLiab, 'EVR vault solvency invariant');
    assert.ok(BigInt(rExec2.state.vaultTotals.XMR) >= xmrLiab, 'XMR vault solvency invariant');

    log(`  3. Hybrid CLOB+AMM Cleared   : 1.850000 XMR -> ${formatAtomicToDecimal(swapEv2.amountOut, 6)} EVR (route=${swapEv2.route.join(' -> ')})`);
    log(`  4. 4-of-5 Xahau MultiSign Out: Broadcast native EVR payment -> ${traderXahAddr} (tx=${xahPayoutRes.txid.slice(0, 16)}...)`);
    log(`  5. BFT Convergence & Solvency: 5/5 nodes byte-identical | EVR Treasury=${formatAtomicToDecimal(rExec2.state.treasuryBalances.EVR, 6)} EVR | 100% solvent\n`);

    return {
      ok: true,
      sealedKeyFiles,
      xahVault,
      xmrVault,
      swap1EvrToXmr: {
        inputEvr: '5000.000000',
        outputXmr: formatAtomicToDecimal(act1.promisedAmountOut, 12),
        route: act1.route,
        venue: act1.venue,
        xahDepositTxid: evrDepositHash,
        xmrDeliveryTxid: act1.deliveryTxid,
        protocolFeeEvr: formatAtomicToDecimal(settleEv1.protocolFeeIn, 6),
        txKeyRedacted: true,
        vaultPrefundXmr: '0',
      },
      swap2XmrToEvr: {
        inputXmr: '1.850000000000',
        outputEvr: formatAtomicToDecimal(swapEv2.amountOut, 6),
        route: swapEv2.route,
        clusterSubaddress: regEv.depositAddress,
        xmrDepositTxid: traderXmrTx.txid,
        xahPayoutTxid: xahPayoutRes.txid,
        traderXahAddr,
      },
      totalEvrTreasury: formatAtomicToDecimal(rExec2.state.treasuryBalances.EVR, 6),
    };
  } finally {
    await Promise.all([moneroServer.close(), xahauServer.close()]);
    fs.rmSync(tmpBase, { recursive: true, force: true });
  }
}

if (require.main === module) {
  runBidirectionalEvrXmrLiveSim().catch((err) => {
    console.error('Bidirectional EVR <-> XMR live simulation failed:', err);
    process.exit(1);
  });
}

module.exports = { runBidirectionalEvrXmrLiveSim };
