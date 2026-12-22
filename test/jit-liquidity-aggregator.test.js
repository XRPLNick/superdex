'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const fs = require('fs');
const http = require('http');
const os = require('os');
const path = require('path');
const { ed25519 } = require('@noble/curves/ed25519.js');

const xmr = require('../src/chains/monero');
const btc = require('../src/chains/bitcoin-taproot');
const zcashDash = require('../src/chains/zcash-dash');
const ada = require('../src/chains/cardano');
const sol = require('../src/chains/solana');
const algo = require('../src/chains/algorand');
const near = require('../src/chains/near');
const txCodecs = require('../src/chains/tx-codecs');
const {
  buildRfqFillMemo,
  computeTotalLiabilities,
  parseSuperDexMemo,
  isValidChainAddress,
} = require('../src/core/vaults');
const { createInitialState, processRound, getBalance } = require('../src/core/superdex');
const { runHotPocketRound, handleReadRequest } = require('../src/hp-runtime');
const {
  httpRequest,
  BitcoindRpcAdapter,
  BitcoinEsploraBinaryAdapter,
  ZcashDashRpcAdapter,
  XrplRpcAdapter,
  StellarHorizonAdapter,
  CardanoKoiosBinaryAdapter,
  SolanaRpcAdapter,
  AlgorandRpcAdapter,
  NearRpcAdapter,
  MoneroDaemonRpcAdapter,
  SuperDexLiveBridge,
} = require('../src/bridge/rpc-adapters');
const sdk = require('../sdk/superdex-client');
const {
  XrplNativeDexVenue,
  NearIntents1ClickVenue,
  ThorchainMayaVenue,
  SolanaJupiterVenue,
  KrakenSpotPrivateClient,
  BitrueSpotPrivateClient,
  PublicSpotOrderbookVenue,
  SolverChainStateProvider,
  DirectL1DeliveryExecutor,
  LiquidityAggregatorRouter,
  SuperDexJitSolver,
} = require('../sdk/keeper');
const browserAgg = require('../sdk/aggregator-browser');
const runKeeperCli = require('../scripts/run-keeper');
const superdexCli = require('../scripts/superdex');

const BASE_CONFIG = JSON.parse(
  fs.readFileSync(path.join(__dirname, '..', 'config', 'superdex.config.example.json'), 'utf8')
);

function startJsonHttpServer(handler) {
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
        const out = await handler({ method: req.method, url: req.url, headers: req.headers, bodyText, json });
        const status = out?.status ?? 200;
        if (out?.text !== undefined) {
          res.writeHead(status, { 'Content-Type': 'text/plain' });
          res.end(String(out.text));
        } else {
          res.writeHead(status, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify(out?.json ?? out ?? {}));
        }
      } catch (err) {
        res.writeHead(500, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: err.message }));
      }
    });
  });
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      resolve({
        url: `http://127.0.0.1:${port}`,
        close: () => new Promise((r) => server.close(r)),
      });
    });
  });
}

function buildTestMoneroInputForWallet(wallet, amountPiconero = 5_000_000_000n) {
  const dec = xmr.decodeMoneroAddress(wallet.address);
  const r = xmr.hashToScalar(crypto.randomBytes(32));
  const txPub = xmr.pointToBytes(ed25519.Point.BASE.multiply(r));
  const deriv = xmr.generateKeyDerivation(dec.viewPubKey, r);
  const hs = xmr.derivationToScalar(deriv, 0);
  const hsBytes = xmr.scalarToBytesLE(hs);
  const outPub = xmr.pointToBytes(ed25519.Point.BASE.multiply(hs).add(xmr.pointFromBytes(dec.spendPubKey)));
  const mask = xmr.genCommitmentMask(hsBytes);
  const commit = xmr.pointToBytes(xmr.pedersenCommit(mask, amountPiconero));
  const realGlobalIdx = 500000n;
  const ring = [];
  for (let i = 0; i < 15; i++) {
    ring.push({
      globalIndex: (realGlobalIdx - BigInt(100 + i * 7)).toString(),
      dest: xmr.pointToBytes(ed25519.Point.BASE.multiply(xmr.hashToScalar(crypto.randomBytes(32)))).toString('hex'),
      mask: xmr.pointToBytes(ed25519.Point.BASE.multiply(xmr.hashToScalar(crypto.randomBytes(32)))).toString('hex'),
    });
  }
  ring.push({
    globalIndex: realGlobalIdx.toString(),
    dest: outPub.toString('hex'),
    mask: commit.toString('hex'),
  });
  return {
    key: `${'ab'.repeat(32)}:0`,
    txid: 'ab'.repeat(32),
    vout: 0,
    globalIndex: realGlobalIdx.toString(),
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
        const sentReplies = [];
        const usersList = userMessages.map((m, idx) => ({
          publicKey: m.userPubKey || `user_${idx}`,
          inputs: [Buffer.from(JSON.stringify(m.payload), 'utf8')],
          send: async (buf) => {
            sentReplies.push(JSON.parse(Buffer.from(buf).toString('utf8')));
          },
        }));
        return {
          publicKey: myPub,
          readonly: false,
          lclSeqNo,
          timestamp,
          sentReplies,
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

describe('Universal 10-Chain / 16-Asset Zero-Prefund JIT Liquidity Aggregator', () => {
  it('verifies zero-footprint Monero intent-bound tx_key direct-delivery proofs for 4... & 8... addresses and rejects tampering', () => {
    const solverWallet = xmr.generateMoneroStandardWallet({ seed32: Buffer.alloc(32, 0x11), network: 'mainnet' });
    const recipientWallet = xmr.generateMoneroStandardWallet({ seed32: Buffer.alloc(32, 0x22), network: 'mainnet' });
    const recipientSub = xmr.deriveMoneroSubaddress({
      spendPubKey: Buffer.from(recipientWallet.spendPubHex, 'hex'),
      viewPrivKey: Buffer.from(recipientWallet.viewPrivHex, 'hex'),
      major: 0,
      minor: 7,
      network: 'mainnet',
    });

    const intentStd = 'rfq-1a-1';
    const nonceStd = crypto.randomBytes(32);
    const in1 = buildTestMoneroInputForWallet(solverWallet, 4_000_000_000n);
    const txStd = xmr.signSingleKeyMoneroRingCtTx({
      inputs: [in1],
      outputs: [
        { address: recipientWallet.address, amountPiconero: 1_250_000_000n, isChange: false },
        { address: solverWallet.address, amountPiconero: 2_700_000_000n, isChange: true },
      ],
      feePiconero: 50_000_000n,
      spendPrivKey: solverWallet.spendPrivHex,
      viewPrivKey: solverWallet.viewPrivHex,
      intentId: intentStd,
      txKeyNonce32: nonceStd,
    });

    const okStd = xmr.verifyMoneroDirectDelivery({
      rawTxOrParsed: txStd.rawHex,
      destAddress: recipientWallet.address,
      minAmountPiconero: 1_250_000_000n,
      txKeyNonceHex: txStd.txKeyNonceHex,
      intentId: intentStd,
    });
    assert.equal(okStd.ok, true);
    assert.equal(okStd.intentBound, true);
    assert.equal(okStd.amountPiconero, 1_250_000_000n);

    // Subaddress (8...) delivery with intent-bound txKeyNonce
    const intentSub = 'rfq-1a-2';
    const nonceSub = crypto.randomBytes(32);
    const in2 = buildTestMoneroInputForWallet(solverWallet, 4_000_000_000n);
    const txSub = xmr.signSingleKeyMoneroRingCtTx({
      inputs: [in2],
      outputs: [
        { address: recipientSub.address, amountPiconero: 900_000_000n, isChange: false },
        { address: solverWallet.address, amountPiconero: 3_050_000_000n, isChange: true },
      ],
      feePiconero: 50_000_000n,
      spendPrivKey: solverWallet.spendPrivHex,
      viewPrivKey: solverWallet.viewPrivHex,
      intentId: intentSub,
      txKeyNonce32: nonceSub,
    });

    const okSub = xmr.verifyMoneroDirectDelivery({
      rawTxOrParsed: txSub.rawHex,
      destAddress: recipientSub.address,
      minAmountPiconero: 900_000_000n,
      txKeyNonceHex: txSub.txKeyNonceHex,
      intentId: intentSub,
    });
    assert.equal(okSub.ok, true);
    assert.equal(okSub.intentBound, true);
    assert.equal(okSub.amountPiconero, 900_000_000n);

    // Raw txKeyPrivHex (monero-wallet-rpc fallback mode) also verifies when matching
    const okRawKey = xmr.verifyMoneroDirectDelivery({
      rawTxOrParsed: txSub.rawHex,
      destAddress: recipientSub.address,
      minAmountPiconero: 900_000_000n,
      txKeyPrivHex: txSub.txKeyPrivHex,
    });
    assert.equal(okRawKey.ok, true);
    assert.equal(okRawKey.intentBound, false);

    // Tamper rejections: wrong intentId, wrong nonce, wrong recipient, insufficient Pedersen amount
    assert.equal(
      xmr.verifyMoneroDirectDelivery({
        rawTxOrParsed: txSub.rawHex,
        destAddress: recipientSub.address,
        minAmountPiconero: 900_000_000n,
        txKeyNonceHex: txSub.txKeyNonceHex,
        intentId: 'rfq-other-99',
      }).ok,
      false
    );
    assert.equal(
      xmr.verifyMoneroDirectDelivery({
        rawTxOrParsed: txSub.rawHex,
        destAddress: recipientWallet.address, // wrong recipient (primary instead of subaddress 8...)
        minAmountPiconero: 900_000_000n,
        txKeyNonceHex: txSub.txKeyNonceHex,
        intentId: intentSub,
      }).ok,
      false
    );
    assert.equal(
      xmr.verifyMoneroDirectDelivery({
        rawTxOrParsed: txSub.rawHex,
        destAddress: recipientSub.address,
        minAmountPiconero: 900_000_001n, // 1 piconero above delivered amount
        txKeyNonceHex: txSub.txKeyNonceHex,
        intentId: intentSub,
      }).ok,
      false
    );
  });

  it('verifies direct L1 delivery across ALL 10 chains & regulated stablecoins and rejects memo/mint/issuer/replay attacks', async () => {
    const config = JSON.parse(JSON.stringify(BASE_CONFIG));
    config.assets.NEAR_USDC = {
      chain: 'NEAR',
      decimals: 6,
      tokenContract: '17208628f84f5d6ad33f0da3bbbeb27ffcb398eac501a31bd6ad2011e36133a1',
    };

    // Assert compact RFQ fill memo ALWAYS fits within Stellar's strict 28-byte MEMO_TEXT limit
    const compactId = `rfq-${(1_000_000_000).toString(36)}-${(500_000).toString(36)}`;
    const compactFillMemo = buildRfqFillMemo(compactId);
    assert.ok(Buffer.byteLength(compactFillMemo, 'utf8') <= 28, `Fill memo exceeded 28 bytes: ${compactFillMemo}`);
    assert.deepEqual(parseSuperDexMemo(compactFillMemo), { action: 'FILL', intentId: compactId });
    assert.equal(sdk.buildRfqFillMemo(compactId), compactFillMemo);

    // Derive valid test wallets for every single L1 chain
    const btcWallet = btc.deriveSingleKeyTaprootWallet(Buffer.alloc(32, 0x31), { network: 'mainnet' });
    const btcSegwitV0Addr = btc.encodeBech32V0('bc', Buffer.alloc(20, 0x42));
    const ltcWallet = btc.deriveSingleKeyTaprootWallet(Buffer.alloc(32, 0x32), { network: 'ltc' });
    const ltcSegwitV0Addr = btc.encodeBech32V0('ltc', Buffer.alloc(20, 0x43));
    const xmrSolver = xmr.generateMoneroStandardWallet({ seed32: Buffer.alloc(32, 0x33), network: 'mainnet' });
    const xmrDest = xmr.generateMoneroStandardWallet({ seed32: Buffer.alloc(32, 0x34), network: 'mainnet' });
    const adaPriv = Buffer.alloc(32, 0x35);
    const adaDestAddr = ada.cardanoEnterpriseAddressFromEd25519Pub(Buffer.from(ed25519.getPublicKey(Buffer.alloc(32, 0x36))), 'mainnet').address;
    const solDestAddr = sol.solanaAddressFromEd25519Pub(Buffer.from(ed25519.getPublicKey(Buffer.alloc(32, 0x37))));
    const algoDestAddr = algo.encodeAlgorandAddress(Buffer.from(ed25519.getPublicKey(Buffer.alloc(32, 0x38))));
    const nearSolverAddr = near.nearImplicitAccountFromEd25519Pub(Buffer.from(ed25519.getPublicKey(Buffer.alloc(32, 0x39))));
    const nearDestAddr = near.nearImplicitAccountFromEd25519Pub(Buffer.from(ed25519.getPublicKey(Buffer.alloc(32, 0x3a))));
    const xrpDestAddr = txCodecs.deriveClassicAddressFromEd25519Pub(Buffer.from(ed25519.getPublicKey(Buffer.alloc(32, 0x3b))));
    const xahDestAddr = txCodecs.deriveClassicAddressFromEd25519Pub(Buffer.from(ed25519.getPublicKey(Buffer.alloc(32, 0x3c))));
    const xlmDestAddr = txCodecs.encodeStellarPublicKey(Buffer.from(ed25519.getPublicKey(Buffer.alloc(32, 0x3d))));

    // Verify 10-chain address validator accepts all 10 chains (including SegWit v0 bc1q & ltc1q!)
    for (const [c, a] of [
      ['BTC', btcWallet.address],
      ['BTC', btcSegwitV0Addr],
      ['LTC', ltcWallet.address],
      ['LTC', ltcSegwitV0Addr],
      ['XMR', xmrDest.address],
      ['ADA', adaDestAddr],
      ['SOL', solDestAddr],
      ['ALGO', algoDestAddr],
      ['NEAR', nearDestAddr],
      ['XRP', xrpDestAddr],
      ['XAH', xahDestAddr],
      ['XLM', xlmDestAddr],
    ]) {
      assert.equal(isValidChainAddress(c, a), true, `Expected valid ${c} address: ${a}`);
    }

    const executor = new DirectL1DeliveryExecutor({
      config,
      wallets: {
        BTC: btcWallet,
        LTC: ltcWallet,
        XMR: xmrSolver,
        ADA: { privKey32: adaPriv },
      },
    });

    // 1. BTC (Taproot bc1p via BitcoindRpcAdapter & SegWit v0 bc1q via BitcoinEsploraBinaryAdapter)
    const btcBuilt = executor.buildSignedDeliveryTx({
      intentId: 'rfq-1-1',
      outputAsset: 'BTC',
      destChain: 'BTC',
      destAddr: btcSegwitV0Addr,
      amountAtomic: 25_000n,
      txParams: { utxos: [{ txid: '11'.repeat(32), vout: 0, valueSats: 100_000n }], feeSats: 500n },
    });
    const btcServer = await startJsonHttpServer(({ method, url, json }) => {
      if (method === 'POST' && json?.method === 'getrawtransaction') {
        return { json: { result: { hex: btcBuilt.rawHex, confirmations: 3 }, error: null } };
      }
      if (url === '/blocks/tip/height') return { text: '890005' };
      if (url === `/tx/${btcBuilt.txid}`) {
        return { json: { txid: btcBuilt.txid, status: { confirmed: true, block_height: 890003, block_hash: 'aa'.repeat(32) } } };
      }
      if (url === '/block-height/890003') return { text: 'aa'.repeat(32) };
      if (url === `/tx/${btcBuilt.txid}/hex`) return { text: btcBuilt.rawHex };
      return { status: 404, text: 'not found' };
    });

    // 2. LTC (ltc1q via Esplora)
    const ltcBuilt = executor.buildSignedDeliveryTx({
      intentId: 'rfq-1-2',
      outputAsset: 'LTC',
      destChain: 'LTC',
      destAddr: ltcSegwitV0Addr,
      amountAtomic: 500_000n,
      txParams: { utxos: [{ txid: '22'.repeat(32), vout: 0, valueSats: 1_000_000n }], feeSats: 1000n },
    });
    const ltcServer = await startJsonHttpServer(({ url }) => {
      if (url === '/blocks/tip/height') return { text: '2800010' };
      if (url === `/tx/${ltcBuilt.txid}`) {
        return { json: { txid: ltcBuilt.txid, status: { confirmed: true, block_height: 2800005, block_hash: 'bb'.repeat(32) } } };
      }
      if (url === '/block-height/2800005') return { text: 'bb'.repeat(32) };
      if (url === `/tx/${ltcBuilt.txid}/hex`) return { text: ltcBuilt.rawHex };
      return { status: 404, text: 'not found' };
    });

    // 3. XMR (monerod intent-bound + raw key timestamp check)
    const xmrBuilt = executor.buildSignedDeliveryTx({
      intentId: 'rfq-1-3',
      outputAsset: 'XMR',
      destChain: 'XMR',
      destAddr: xmrDest.address,
      amountAtomic: 1_000_000_000n,
      txParams: { inputs: [buildTestMoneroInputForWallet(xmrSolver, 3_000_000_000n)], feePiconero: 50_000_000n },
    });
    let mockXmrBlockTs = Math.floor(Date.now() / 1000);
    const xmrServer = await startJsonHttpServer(({ url, json }) => {
      if (url === '/json_rpc' && json?.method === 'get_info') return { json: { result: { height: 3830510 } } };
      if (url === '/json_rpc' && json?.method === 'get_block_header_by_height') {
        return { json: { result: { block_header: { timestamp: mockXmrBlockTs } } } };
      }
      if (url === '/get_transactions') {
        return {
          json: {
            txs: [{ tx_hash: xmrBuilt.txid, as_hex: xmrBuilt.rawHex, block_height: 3830500, in_pool: false, double_spend_seen: false }],
          },
        };
      }
      return { status: 404, json: {} };
    });

    // 4. ADA (Cardano Conway CBOR + CIP-20)
    const adaBuilt = executor.buildSignedDeliveryTx({
      intentId: 'rfq-1-4',
      outputAsset: 'ADA',
      destChain: 'ADA',
      destAddr: adaDestAddr,
      amountAtomic: 2_500_000n,
      txParams: { utxos: [{ txid: '44'.repeat(32), vout: 0, valueLovelace: 10_000_000n }], feeLovelace: 180_000n },
    });
    const adaServer = await startJsonHttpServer(({ url }) => {
      if (url === '/tip') return { json: [{ block_no: 14350010 }] };
      if (url === '/tx_cbor') return { json: [{ tx_hash: adaBuilt.txid, block_height: 14350008, cbor: adaBuilt.rawHex }] };
      return { status: 404, json: [] };
    });

    // 5 & 6. XRP/RLUSD and XAH/EVR (including tfPartialPayment spoof test!)
    let xrplMockMode = 'rlusd_ok';
    const xrpTxHash = '55'.repeat(32);
    const rlusdHex = '524C555344000000000000000000000000000000';
    const xrplServer = await startJsonHttpServer(({ json }) => {
      if (json?.method !== 'tx') return { json: { result: { status: 'error' } } };
      const fillMemoHex = Buffer.from(buildRfqFillMemo('rfq-1-5'), 'utf8').toString('hex').toUpperCase();
      if (xrplMockMode === 'rlusd_ok') {
        return {
          json: {
            result: {
              validated: true,
              TransactionType: 'Payment',
              Destination: xrpDestAddr,
              Amount: { currency: rlusdHex, issuer: config.assets.RLUSD.issuer, value: '10' },
              Memos: [{ Memo: { MemoData: fillMemoHex } }],
              meta: {
                TransactionResult: 'tesSUCCESS',
                delivered_amount: { currency: rlusdHex, issuer: config.assets.RLUSD.issuer, value: '10' },
              },
            },
          },
        };
      }
      if (xrplMockMode === 'partial_payment_spoof') {
        return {
          json: {
            result: {
              validated: true,
              TransactionType: 'Payment',
              Flags: txCodecs.TF_PARTIAL_PAYMENT,
              Destination: xrpDestAddr,
              Amount: { currency: rlusdHex, issuer: config.assets.RLUSD.issuer, value: '10' },
              Memos: [{ Memo: { MemoData: fillMemoHex } }],
              meta: {
                TransactionResult: 'tesSUCCESS',
                delivered_amount: { currency: rlusdHex, issuer: config.assets.RLUSD.issuer, value: '0.0001' },
              },
            },
          },
        };
      }
      if (xrplMockMode === 'fake_issuer') {
        return {
          json: {
            result: {
              validated: true,
              TransactionType: 'Payment',
              Destination: xrpDestAddr,
              Memos: [{ Memo: { MemoData: fillMemoHex } }],
              meta: {
                TransactionResult: 'tesSUCCESS',
                delivered_amount: { currency: rlusdHex, issuer: xahDestAddr, value: '10' },
              },
            },
          },
        };
      }
      // EVR on Xahau
      const evrMemoHex = Buffer.from(buildRfqFillMemo('rfq-1-6'), 'utf8').toString('hex').toUpperCase();
      return {
        json: {
          result: {
            validated: true,
            TransactionType: 'Payment',
            Destination: xahDestAddr,
            Memos: [{ Memo: { MemoData: evrMemoHex } }],
            meta: {
              TransactionResult: 'tesSUCCESS',
              delivered_amount: { currency: 'EVR', issuer: config.assets.EVR.issuer, value: '25' },
            },
          },
        },
      };
    });

    // 7. XLM & USDC_XLM
    const xlmTxHash = '77'.repeat(32);
    const xlmServer = await startJsonHttpServer(({ url }) => {
      if (url === `/transactions/${xlmTxHash}`) {
        return { json: { hash: xlmTxHash, successful: true, memo: buildRfqFillMemo('rfq-1-7') } };
      }
      if (url.startsWith(`/transactions/${xlmTxHash}/operations`)) {
        return {
          json: {
            _embedded: {
              records: [{
                type: 'payment',
                transaction_successful: true,
                to: xlmDestAddr,
                asset_type: 'credit_alphanum4',
                asset_code: 'USDC',
                asset_issuer: config.assets.USDC_XLM.issuer,
                amount: '15.0000000',
              }],
            },
          },
        };
      }
      return { status: 404, json: {} };
    });

    // 8. SOL, USDC_SOL & EURC_SOL (Base58 case-sensitive signature + fake mint rejection!)
    const solSig = '5VERv8NMvzbJMEkV8xnrLkEaWRtSz9CosKDYjCJjBRnbJLgp8uirBgmQpjKhoR4tjF3ZpRzrFmBV6UjKdiSZkQUW';
    let solMintReturned = config.assets.USDC_SOL.mint;
    const solServer = await startJsonHttpServer(({ json }) => {
      if (json?.method !== 'getTransaction') return { json: { result: null } };
      const memo = json.params[0] === solSig ? buildRfqFillMemo('rfq-1-8') : buildRfqFillMemo('rfq-1-8b');
      return {
        json: {
          result: {
            slot: 330000000,
            transaction: {
              message: {
                accountKeys: [{ pubkey: '11111111111111111111111111111111' }, { pubkey: solDestAddr }],
                instructions: [{ program: 'spl-memo', parsed: memo }],
              },
            },
            meta: {
              err: null,
              preBalances: [5_000_000_000, 1_000_000_000],
              postBalances: [4_000_000_000, 2_000_000_000],
              preTokenBalances: [{ accountIndex: 2, owner: solDestAddr, mint: solMintReturned, uiTokenAmount: { amount: '1000000' } }],
              postTokenBalances: [{ accountIndex: 2, owner: solDestAddr, mint: solMintReturned, uiTokenAmount: { amount: '11000000' } }],
            },
          },
        },
      };
    });

    // 9. ALGO & USDC_ALGO (Base32 case-sensitive txid + wrong ASA rejection!)
    const algoTxid = '7X2K4P9QWERTYUIOPASDFGHJKLZXCVBNM234567234567234567A';
    let algoAsaReturned = config.assets.USDC_ALGO.asaId;
    const algoServer = await startJsonHttpServer(({ url }) => {
      if (!url.includes('/v2/transactions/')) return { status: 404, json: {} };
      return {
        json: {
          transaction: {
            id: algoTxid,
            'confirmed-round': 49000123,
            'tx-type': 'axfer',
            note: Buffer.from(buildRfqFillMemo('rfq-1-9'), 'utf8').toString('base64'),
            'asset-transfer-transaction': {
              receiver: algoDestAddr,
              'asset-id': algoAsaReturned,
              amount: 12_000_000,
            },
          },
        },
      };
    });

    // 10. NEAR native Transfer (with block timestamp freshness!) + NEP-141 ft_transfer
    const nearTxHash = '9kLmNoPqRsTuVwXyZ123456789ABCDEFGHJKLMNPQRSTUVWX';
    let nearBlockTsMs = Date.now();
    const nearServer = await startJsonHttpServer(({ json }) => {
      if (json?.method === 'block') {
        return { json: { result: { header: { timestamp: (BigInt(nearBlockTsMs) * 1000000n).toString() } } } };
      }
      if (json?.method === 'EXPERIMENTAL_tx_status') {
        if (json.params.tx_hash === nearTxHash) {
          return {
            json: {
              result: {
                status: { SuccessValue: '' },
                transaction_outcome: { block_hash: 'NearBlockHash111' },
                transaction: {
                  signer_id: nearSolverAddr,
                  receiver_id: nearDestAddr,
                  actions: [{ Transfer: { deposit: (3n * 10n ** 24n).toString() } }],
                },
              },
            },
          };
        }
        return {
          json: {
            result: {
              status: { SuccessValue: '' },
              transaction_outcome: { block_hash: 'NearBlockHash222' },
              transaction: {
                signer_id: nearSolverAddr,
                receiver_id: config.assets.NEAR_USDC.tokenContract,
                actions: [{
                  FunctionCall: {
                    method_name: 'ft_transfer',
                    args: Buffer.from(JSON.stringify({
                      receiver_id: nearDestAddr,
                      amount: '8000000',
                      memo: buildRfqFillMemo('rfq-1-10b'),
                    })).toString('base64'),
                  },
                }],
              },
            },
          },
        };
      }
      return { status: 404, json: {} };
    });

    try {
      // Verify BTC (Bitcoind & Esplora) + LTC (Esplora)
      const bitcoind = new BitcoindRpcAdapter({ rpcUrl: btcServer.url, vaultScriptPubKeyHex: btcWallet.scriptPubKeyHex });
      const btcEsplora = new BitcoinEsploraBinaryAdapter({ esploraUrl: btcServer.url, vaultAddress: btcWallet.address, vaultScriptPubKeyHex: btcWallet.scriptPubKeyHex });
      const btcIntent = { id: 'rfq-1-1', destChain: 'BTC', outputAsset: 'BTC', destAddr: btcSegwitV0Addr, promisedAmountOut: '25000', deliveryClaim: { txid: btcBuilt.txid, vout: 0 } };
      assert.equal((await bitcoind.verifyDirectDelivery(btcIntent, config))?.verified, true);
      assert.equal((await btcEsplora.verifyDirectDelivery(btcIntent, config))?.verified, true);
      // Wrong intent ID must fail OP_RETURN check
      assert.equal(await btcEsplora.verifyDirectDelivery({ ...btcIntent, id: 'rfq-9-9' }, config), null);

      const ltcEsplora = new BitcoinEsploraBinaryAdapter({ esploraUrl: ltcServer.url, chain: 'LTC', asset: 'LTC', vaultAddress: ltcWallet.address, vaultScriptPubKeyHex: ltcWallet.scriptPubKeyHex });
      const ltcIntent = { id: 'rfq-1-2', destChain: 'LTC', outputAsset: 'LTC', destAddr: ltcSegwitV0Addr, promisedAmountOut: '500000', deliveryClaim: { txid: ltcBuilt.txid, vout: 0 } };
      assert.equal((await ltcEsplora.verifyDirectDelivery(ltcIntent, config))?.verified, true);

      // Verify XMR (intent-bound + stale timestamp rejection for raw txKeyPrivHex)
      const xmrAdapter = new MoneroDaemonRpcAdapter({ rpcUrl: xmrServer.url, spendPubKeyHex: xmrSolver.spendPubHex, viewPrivKeyHex: xmrSolver.viewPrivHex });
      const xmrIntent = { id: 'rfq-1-3', destChain: 'XMR', outputAsset: 'XMR', destAddr: xmrDest.address, promisedAmountOut: '1000000000', createdTimestampMs: Date.now(), deliveryClaim: { txid: xmrBuilt.txid, vout: 0, txKeyNonceHex: xmrBuilt.txKeyNonceHex } };
      assert.equal((await xmrAdapter.verifyDirectDelivery(xmrIntent, config))?.verified, true);
      // Raw txKeyPrivHex with stale block timestamp (yesterday) must be REJECTED!
      mockXmrBlockTs = Math.floor((Date.now() - 86400_000) / 1000);
      const staleXmrIntent = { ...xmrIntent, deliveryClaim: { txid: xmrBuilt.txid, vout: 0, txKeyPrivHex: xmrBuilt.txKeyPrivHex } };
      assert.equal(await xmrAdapter.verifyDirectDelivery(staleXmrIntent, config), null);

      // Verify ADA
      const adaAdapter = new CardanoKoiosBinaryAdapter({ koiosUrl: adaServer.url, vaultAddress: adaDestAddr, vaultAddressHex: ada.rawAddressBytesFromCardanoBech32(adaDestAddr).toString('hex') });
      const adaIntent = { id: 'rfq-1-4', destChain: 'ADA', outputAsset: 'ADA', destAddr: adaDestAddr, promisedAmountOut: '2500000', deliveryClaim: { txid: adaBuilt.txid, vout: 0 } };
      assert.equal((await adaAdapter.verifyDirectDelivery(adaIntent, config))?.verified, true);

      // Verify XRP/RLUSD + tfPartialPayment + fake issuer rejections + XAH/EVR
      const xrpAdapter = new XrplRpcAdapter({ chain: 'XRP', rpcUrl: xrplServer.url, vaultAccount: xrpDestAddr, config });
      const rlusdIntent = { id: 'rfq-1-5', destChain: 'XRP', outputAsset: 'RLUSD', destAddr: xrpDestAddr, promisedAmountOut: '10000000', deliveryClaim: { txid: xrpTxHash } };
      assert.equal((await xrpAdapter.verifyDirectDelivery(rlusdIntent, config))?.verified, true);
      xrplMockMode = 'partial_payment_spoof';
      assert.equal(await xrpAdapter.verifyDirectDelivery(rlusdIntent, config), null);
      xrplMockMode = 'fake_issuer';
      assert.equal(await xrpAdapter.verifyDirectDelivery(rlusdIntent, config), null);
      xrplMockMode = 'evr_ok';
      const xahAdapter = new XrplRpcAdapter({ chain: 'XAH', rpcUrl: xrplServer.url, vaultAccount: xahDestAddr, config });
      const evrIntent = { id: 'rfq-1-6', destChain: 'XAH', outputAsset: 'EVR', destAddr: xahDestAddr, promisedAmountOut: '25000000', deliveryClaim: { txid: xrpTxHash } };
      assert.equal((await xahAdapter.verifyDirectDelivery(evrIntent, config))?.verified, true);

      // Verify XLM / USDC_XLM
      const xlmAdapter = new StellarHorizonAdapter({ horizonUrl: xlmServer.url, vaultAccount: xlmDestAddr, config });
      const xlmIntent = { id: 'rfq-1-7', destChain: 'XLM', outputAsset: 'USDC_XLM', destAddr: xlmDestAddr, promisedAmountOut: '150000000', deliveryClaim: { txid: xlmTxHash } };
      assert.equal((await xlmAdapter.verifyDirectDelivery(xlmIntent, config))?.verified, true);

      // Verify SOL + USDC_SOL + fake mint rejection
      const solAdapter = new SolanaRpcAdapter({ rpcUrl: solServer.url, vaultAddress: solDestAddr, config });
      const solUsdcIntent = { id: 'rfq-1-8', destChain: 'SOL', outputAsset: 'USDC_SOL', destAddr: solDestAddr, promisedAmountOut: '10000000', deliveryClaim: { txid: solSig } };
      assert.equal((await solAdapter.verifyDirectDelivery(solUsdcIntent, config))?.verified, true);
      solMintReturned = 'FakeMint11111111111111111111111111111111111';
      assert.equal(await solAdapter.verifyDirectDelivery(solUsdcIntent, config), null);
      const solNativeIntent = { id: 'rfq-1-8', destChain: 'SOL', outputAsset: 'SOL', destAddr: solDestAddr, promisedAmountOut: '1000000000', deliveryClaim: { txid: solSig } };
      assert.equal((await solAdapter.verifyDirectDelivery(solNativeIntent, config))?.verified, true);

      // Verify ALGO / USDC_ALGO + wrong ASA rejection
      const algoAdapter = new AlgorandRpcAdapter({ algodUrl: algoServer.url, indexerUrl: algoServer.url, vaultAddress: algoDestAddr, config });
      const algoIntent = { id: 'rfq-1-9', destChain: 'ALGO', outputAsset: 'USDC_ALGO', destAddr: algoDestAddr, promisedAmountOut: '12000000', deliveryClaim: { txid: algoTxid } };
      assert.equal((await algoAdapter.verifyDirectDelivery(algoIntent, config))?.verified, true);
      algoAsaReturned = 99999999;
      assert.equal(await algoAdapter.verifyDirectDelivery(algoIntent, config), null);

      // Verify NEAR native Transfer (fresh vs stale block timestamp) + NEP-141 ft_transfer
      const nearAdapter = new NearRpcAdapter({ rpcUrl: nearServer.url, vaultAddress: nearDestAddr, config });
      const nearNativeIntent = {
        id: 'rfq-1-10',
        destChain: 'NEAR',
        outputAsset: 'NEAR',
        destAddr: nearDestAddr,
        promisedAmountOut: '300000000',
        createdTimestampMs: Date.now(),
        solverSourceAddr: nearSolverAddr,
        deliveryClaim: { txid: nearTxHash, senderAccountId: nearSolverAddr },
      };
      assert.equal((await nearAdapter.verifyDirectDelivery(nearNativeIntent, config))?.verified, true);
      nearBlockTsMs = Date.now() - 3600_000; // stale historical tx must be rejected
      assert.equal(await nearAdapter.verifyDirectDelivery(nearNativeIntent, config), null);
      const nearFtIntent = {
        id: 'rfq-1-10b',
        destChain: 'NEAR',
        outputAsset: 'NEAR_USDC',
        destAddr: nearDestAddr,
        promisedAmountOut: '8000000',
        deliveryClaim: { txid: 'NearFtTxHash222222222222222222222222222222', senderAccountId: nearSolverAddr },
      };
      assert.equal((await nearAdapter.verifyDirectDelivery(nearFtIntent, config))?.verified, true);
    } finally {
      await Promise.all([
        btcServer.close(),
        ltcServer.close(),
        xmrServer.close(),
        adaServer.close(),
        xrplServer.close(),
        xlmServer.close(),
        solServer.close(),
        algoServer.close(),
        nearServer.close(),
      ]);
    }
  });

  it('settles zero-prefund RLUSD->XMR & EVR->USDC_SOL swaps across a live 5-node HotPocket BFT cluster + enforces solver bond slashing & user auto-refund', async () => {
    const tmpBase = fs.mkdtempSync(path.join(os.tmpdir(), 'sdex-jit-5node-'));
    const nodePubs = ['ed_node_01', 'ed_node_02', 'ed_node_03', 'ed_node_04', 'ed_node_05'];
    const cluster = createInMemoryHotPocketCluster(nodePubs);

    const traderXmrWallet = xmr.generateMoneroStandardWallet({ seed32: Buffer.alloc(32, 0x51), network: 'mainnet' });
    const traderXmrSub = xmr.deriveMoneroSubaddress({
      spendPubKey: Buffer.from(traderXmrWallet.spendPubHex, 'hex'),
      viewPrivKey: Buffer.from(traderXmrWallet.viewPrivHex, 'hex'),
      major: 0,
      minor: 3,
      network: 'mainnet',
    });
    const solverXmrWallet = xmr.generateMoneroStandardWallet({ seed32: Buffer.alloc(32, 0x52), network: 'mainnet' });
    const traderSolAddr = sol.solanaAddressFromEd25519Pub(Buffer.from(ed25519.getPublicKey(Buffer.alloc(32, 0x53))));
    const solverSolPriv = Buffer.alloc(32, 0x54);
    const traderBtcAddr = btc.deriveSingleKeyTaprootWallet(Buffer.alloc(32, 0x55), { network: 'mainnet' }).address;
    const traderAdaRefund = ada.cardanoEnterpriseAddressFromEd25519Pub(Buffer.from(ed25519.getPublicKey(Buffer.alloc(32, 0x56))), 'mainnet').address;

    const config = JSON.parse(JSON.stringify(BASE_CONFIG));
    config.quorumThreshold = 4;
    config.enableJitRfq = true;
    config.rfqProtocolFeeBps = 25; // 0.25%
    config.rfqDefaultTtlRounds = 20;
    config.rfqClaimWindowRounds = 5;
    config.rfqClaimWindowRoundsByChain = { XMR: 20, SOL: 20, BTC: 5 };
    config.rfqSolverBondAtomic = '0';

    // Mock monerod & solana RPCs that accept solver direct-delivery txs and serve 10-conf / finalized status
    const xmrMinedTxs = new Map();
    let xmrHeight = 3831000;
    const xmrServer = await startJsonHttpServer(({ url, json }) => {
      if (url === '/json_rpc' && json?.method === 'get_info') {
        return { json: { result: { height: xmrHeight + 1 } } };
      }
      if (url === '/json_rpc' && json?.method === 'get_block') {
        return { json: { result: { block_header: { hash: `blk_${json.params.height}`, prev_hash: `blk_${json.params.height - 1}` }, tx_hashes: [] } } };
      }
      if (url === '/get_transactions') {
        const list = [];
        for (const h of json?.txs_hashes || []) {
          const hit = xmrMinedTxs.get(String(h).toLowerCase());
          if (hit) list.push(hit);
        }
        return { json: { txs: list } };
      }
      return { json: {} };
    });

    const solMinedTxs = new Map();
    const solServer = await startJsonHttpServer(({ json }) => {
      if (json?.method === 'getSignaturesForAddress') return { json: { result: [] } };
      if (json?.method === 'getTransaction') {
        return { json: { result: solMinedTxs.get(json.params[0]) || null } };
      }
      return { json: { result: null } };
    });

    const nodeDirs = nodePubs.map((pub) => {
      const stateDir = path.join(tmpBase, pub, 'state');
      const keyDir = path.join(tmpBase, pub, 'keys');
      const cacheDir = path.join(tmpBase, pub, 'cache');
      fs.mkdirSync(stateDir, { recursive: true });
      fs.mkdirSync(keyDir, { recursive: true });
      fs.mkdirSync(cacheDir, { recursive: true });
      const bridge = new SuperDexLiveBridge({
        keyDir,
        cacheDir,
        rpcConfig: {
          xmr: { rpcUrl: xmrServer.url, startHeight: xmrHeight },
          sol: { rpcUrl: solServer.url },
        },
        timeoutMs: 4000,
      });
      return { pub, stateDir, keyDir, cacheDir, bridge };
    });

    const runClusterRound = async (lclSeqNo, userMessages = [], extraObs = []) => {
      const ts = 1_770_000_000_000 + lclSeqNo * 4000;
      const ctxs = cluster.makeRoundContexts(lclSeqNo, ts, userMessages);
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
            config,
            bridge: bridgeWrap,
          });
        })
      );
      // Assert all 5 BFT nodes converged on identical consensus state!
      const s0 = JSON.stringify(results[0].state);
      for (let i = 1; i < results.length; i++) {
        assert.equal(JSON.stringify(results[i].state), s0, `Node ${i} state diverged at round ${lclSeqNo}`);
      }
      return results[0];
    };

    try {
      // Round 1: Bootstrap 5-node DKG (0 XMR, 0 USDC_SOL, 0 BTC pre-funded in vaults!)
      const r1 = await runClusterRound(1);
      assert.equal(r1.state.vaultTotals.XMR || '0', '0');
      assert.equal(r1.state.vaultTotals.USDC_SOL || '0', '0');

      // Round 2: Swap A (RLUSD -> XMR) via standard SDEX1:SWAP memo!
      // Because XMR vault/pool is 0 and enableJitRfq=true, it AUTOMATICALLY overflows into state.rfqIntents!
      const r2 = await runClusterRound(2, [], [{
        type: 'l1_deposit',
        chain: 'XRP',
        asset: 'RLUSD',
        issuer: config.assets.RLUSD.issuer,
        txid: 'a1'.repeat(32),
        vout: 0,
        amountAtomic: '100000000', // 100 RLUSD
        confirmations: 1,
        senderAddr: 'rTraderSource111111111111111111111',
        memo: sdk.buildSwapMemo({
          outputAsset: 'XMR',
          destChain: 'XMR',
          destAddr: traderXmrSub.address,
          minOutAtomic: '500000000000', // 0.5 XMR
        }),
      }]);
      const createdXmr = r2.outputs.find((o) => o.type === 'rfq_intent_created');
      assert.ok(createdXmr, 'Expected automatic Tier-2 JIT RFQ creation on 0-liquidity XMR swap');
      assert.equal(createdXmr.reason, 'jit_overflow_no_liquidity');
      assert.equal(r2.state.vaultTotals.RLUSD, '100000000');
      assert.equal(computeTotalLiabilities(r2.state, 'RLUSD'), 100000000n);

      // Run SuperDexJitSolver with Kraken public spot mock pricing XMR at $190 (so 100 RLUSD -> ~0.523 XMR > 0.50 XMR minOut!)
      const solverId = sdk.generateTraderIdentity();
      const krakenVenue = new PublicSpotOrderbookVenue({
        config,
        httpTransport: async () => ({
          error: [],
          result: { XXMRZUSD: { asks: [['190.00', '10.0', 1]], bids: [['189.00', '10.0', 1]] } },
        }),
      });
      const router = new LiquidityAggregatorRouter({ config, venues: [krakenVenue], protocolFeeBps: 25, solverSpreadBps: 20 });
      const deliveryExecutor = new DirectL1DeliveryExecutor({
        config,
        wallets: { XMR: solverXmrWallet, SOL: { privKey32: solverSolPriv } },
        broadcasters: {
          XMR: async (built) => {
            // Mine solver's RingCT v2 tx in mock monerod at current height
            xmrMinedTxs.set(built.txid, {
              tx_hash: built.txid,
              as_hex: built.rawHex,
              block_height: xmrHeight,
              in_pool: false,
              double_spend_seen: false,
            });
            return { ok: true, txid: built.txid };
          },
          SOL: async (built, params) => {
            solMinedTxs.set(built.txid, {
              slot: 330000100,
              transaction: {
                message: {
                  accountKeys: [{ pubkey: '11111111111111111111111111111111' }, { pubkey: params.destAddr }],
                  instructions: [{ program: 'spl-memo', parsed: built.fillMemo }],
                },
              },
              meta: {
                err: null,
                preBalances: [1_000_000_000, 1_000_000_000],
                postBalances: [999_995_000, 1_000_000_000],
                preTokenBalances: [{ accountIndex: 2, owner: params.destAddr, mint: config.assets.USDC_SOL.mint, uiTokenAmount: { amount: '0' } }],
                postTokenBalances: [{ accountIndex: 2, owner: params.destAddr, mint: config.assets.USDC_SOL.mint, uiTokenAmount: { amount: BigInt(params.amountAtomic).toString() } }],
              },
            });
            return { ok: true, txid: built.txid };
          },
        },
      });

      let roundCounter = 3;
      const clusterClientAdapter = {
        query: async (q) => {
          const curState = JSON.parse(fs.readFileSync(path.join(nodeDirs[0].stateDir, 'state.json'), 'utf8'));
          return handleReadRequest(curState, config, q);
        },
        submit: async (signedPayload) => {
          return runClusterRound(roundCounter++, [{ userPubKey: solverId.publicKeyHex, payload: signedPayload }]);
        },
      };

      const solver = new SuperDexJitSolver({
        config,
        trader: solverId.traderId,
        secretKeyHex: solverId.secretKeyHex,
        superdexClient: clusterClientAdapter,
        router,
        deliveryExecutor,
        minEdgeBps: 10,
      });

      const cycleA = await solver.runCycle({
        txParamsByChain: {
          XMR: {
            inputs: [buildTestMoneroInputForWallet(solverXmrWallet, 2_000_000_000_000n)], // 2.0 XMR input
            feePiconero: 50_000_000n,
          },
        },
      });
      assert.equal(cycleA.actions.length, 1);
      assert.equal(cycleA.actions[0].status, 'delivery_submitted');

      // Privacy audit: public readonly query MUST redact txKeyNonceHex & txKeyPrivHex!
      const pubIntentView = await clusterClientAdapter.query({ type: 'rfq_intent', intentId: createdXmr.intentId });
      assert.equal(pubIntentView.ok, true);
      assert.equal(pubIntentView.intent.deliveryClaim.txKeyNonceHex, undefined);
      assert.equal(pubIntentView.intent.deliveryClaim.txKeyPrivHex, undefined);
      assert.equal(pubIntentView.intent.deliveryClaim.hasMoneroTxKeyProof, true);

      // Before 10 Monero confirmations (only 5 confs), BFT cluster MUST NOT settle!
      xmrHeight += 4;
      const rPremature = await runClusterRound(roundCounter++);
      assert.equal(rPremature.state.rfqIntents[createdXmr.intentId].status, 'delivery_submitted');
      assert.equal(getBalance(rPremature.state, solverId.traderId, 'RLUSD'), 0n);

      // Advance Monero height to 10 confirmations -> all 5 BFT nodes independently verify & settle!
      xmrHeight += 5;
      const rSettledXmr = await runClusterRound(roundCounter++);
      const settledEvA = rSettledXmr.outputs.find((o) => o.type === 'rfq_intent_settled' && o.intentId === createdXmr.intentId);
      assert.ok(settledEvA, 'Expected 5-node BFT settlement after 10 Monero confirmations');
      assert.equal(settledEvA.protocolFeeIn, '250000'); // 0.25% of 100 RLUSD
      assert.equal(settledEvA.solverPayoutIn, '99750000');
      assert.equal(getBalance(rSettledXmr.state, solverId.traderId, 'RLUSD'), 99_750_000n);
      assert.equal(rSettledXmr.state.treasuryBalances.RLUSD, '250000');
      assert.equal(rSettledXmr.state.vaultTotals.XMR || '0', '0'); // ZERO pre-funded XMR ever touched!
      assert.equal(BigInt(rSettledXmr.state.vaultTotals.RLUSD), computeTotalLiabilities(rSettledXmr.state, 'RLUSD'));

      // Swap B (EVR -> USDC_SOL) via explicit SDEX1:RFQ memo -> Solver delivers USDC_SOL SPL token!
      const rEvrDeposit = await runClusterRound(roundCounter++, [], [{
        type: 'l1_deposit',
        chain: 'XAH',
        asset: 'EVR',
        issuer: config.assets.EVR.issuer,
        txid: 'b2'.repeat(32),
        vout: 0,
        amountAtomic: '50000000', // 50 EVR
        confirmations: 1,
        senderAddr: 'rEvrTrader111111111111111111111111',
        memo: sdk.buildRfqMemo({
          outputAsset: 'USDC_SOL',
          destChain: 'SOL',
          destAddr: traderSolAddr,
          minOutAtomic: '4500000', // 4.50 USDC_SOL
          ttlRounds: 30,
        }),
      }]);
      const createdSol = rEvrDeposit.outputs.find((o) => o.type === 'rfq_intent_created');
      assert.ok(createdSol);

      // Register a direct EVR->USDC_SOL venue quote for the solver
      router.venues.push({
        supportsPair: (a, b) => a === 'EVR' && b === 'USDC_SOL',
        quoteAssetPair: async ({ amountInAtomic }) => ({
          ok: true,
          venue: 'xahau_dex+solana_jupiter',
          inputAsset: 'EVR',
          outputAsset: 'USDC_SOL',
          amountInAtomic,
          amountOutAtomic: 5_000_000n, // $5.00 USDC_SOL for 50 EVR
          route: ['EVR', 'XAH', 'USDC_SOL'],
        }),
      });

      const cycleB = await solver.runCycle({});
      assert.equal(cycleB.actions.length, 1);
      assert.equal(cycleB.actions[0].status, 'delivery_submitted');

      // Next BFT round verifies Solana finalized SPL token mint + memo -> EVR protocol fee feeds hosting treasury!
      const rSettledSol = await runClusterRound(roundCounter++);
      const settledEvB = rSettledSol.outputs.find((o) => o.type === 'rfq_intent_settled' && o.intentId === createdSol.intentId);
      assert.ok(settledEvB, 'Expected 5-node BFT settlement of EVR -> USDC_SOL direct delivery');
      assert.equal(rSettledSol.state.treasuryBalances.EVR, '125000'); // 0.25% of 50 EVR directly in EVR treasury!
      assert.equal(getBalance(rSettledSol.state, solverId.traderId, 'EVR'), 49_875_000n);
      assert.equal(rSettledSol.state.vaultTotals.USDC_SOL || '0', '0'); // ZERO pre-funded USDC_SOL!

      // Replay attack check: re-feeding exact same SOL delivery observation for a NEW intent MUST be ignored!
      const replayCheckState = createInitialState(config);
      replayCheckState.processedDirectFills = [...rSettledSol.state.processedDirectFills];
      assert.ok(replayCheckState.processedDirectFills.some((k) => k.startsWith('SOL:')));

      // Swap C (Adversarial Griefing Solver Bond Slashing + Automatic User Refund on ADA -> BTC)
      const bondConfig = JSON.parse(JSON.stringify(config));
      bondConfig.rfqSolverBondAtomic = '1000000'; // 1.0 ADA bond
      bondConfig.rfqClaimWindowRoundsByChain = { BTC: 3 };
      const adaVaultAddrObj = ada.cardanoEnterpriseAddressFromEd25519Pub(Buffer.from(ed25519.getPublicKey(Buffer.alloc(32, 0x57))), 'mainnet');
      let s = createInitialState(bondConfig, {
        vaultAddresses: { ADA: adaVaultAddrObj.address },
        vaultAdaAddressHex: adaVaultAddrObj.addressHex,
      });
      const griefSolver = sdk.generateTraderIdentity();

      // Seed griefing solver with 2.0 ADA balance & user deposits 10.0 ADA with SDEX1:RFQ:BTC:... (ttl=6)
      let res = processRound(s, bondConfig, {
        lclSeqNo: 10,
        timestampMs: 1_770_000_000_000,
        observations: [
          {
            type: 'l1_deposit',
            chain: 'ADA',
            asset: 'ADA',
            txid: 'c1'.repeat(32),
            vout: 0,
            amountAtomic: '2000000',
            confirmations: 2,
            memo: sdk.buildCreditMemo(griefSolver.traderId),
          },
          {
            type: 'l1_deposit',
            chain: 'ADA',
            asset: 'ADA',
            txid: 'c2'.repeat(32),
            vout: 0,
            amountAtomic: '10000000',
            confirmations: 2,
            senderAddr: traderAdaRefund,
            memo: sdk.buildRfqMemo({
              outputAsset: 'BTC',
              destChain: 'BTC',
              destAddr: traderBtcAddr,
              minOutAtomic: '5000',
              ttlRounds: 6,
            }),
          },
        ],
        userInputs: [],
      });
      s = res.state;
      const adaIntentId = res.outputs.find((o) => o.type === 'rfq_intent_created').intentId;

      // Round 11: Griefing solver locks ADA->BTC intent (posts 1.0 ADA bond) and vanishes
      res = processRound(s, bondConfig, {
        lclSeqNo: 11,
        timestampMs: 1_770_000_004_000,
        observations: [],
        userInputs: [
          sdk.signSuperDexAction({
            action: 'lock_rfq_intent',
            trader: griefSolver.traderId,
            intentId: adaIntentId,
            promisedAmountOut: '5000',
            nonce: 1,
          }, griefSolver.secretKeyHex),
        ],
      });
      s = res.state;
      assert.equal(getBalance(s, griefSolver.traderId, 'ADA'), 1_000_000n); // 1 ADA bond locked

      // Round 15: Claim window (11+3=14) expired -> bond slashed 50/50 (0.5 ADA to trader, 0.5 ADA to treasury) & intent re-opens!
      res = processRound(s, bondConfig, {
        lclSeqNo: 15,
        timestampMs: 1_770_000_020_000,
        observations: [],
        userInputs: [],
      });
      s = res.state;
      const slashEv = res.outputs.find((o) => o.type === 'rfq_lock_expired');
      assert.equal(slashEv?.slashedBond, '1000000');
      assert.equal(s.rfqIntents[adaIntentId].status, 'open');
      assert.equal(getBalance(s, traderAdaRefund, 'ADA'), 500_000n);
      assert.equal(s.treasuryBalances.ADA, '500000');

      // Round 17: Intent expires (10+6=16) -> trader's 10.0 ADA is auto-refunded minus L1 miner fee buffer, preserving 100% vault solvency!
      res = processRound(s, bondConfig, {
        lclSeqNo: 17,
        timestampMs: 1_770_000_028_000,
        observations: [],
        userInputs: [],
      });
      s = res.state;
      const expEv = res.outputs.find((o) => o.type === 'rfq_intent_expired_refunded');
      assert.equal(expEv?.amount, '10000000');
      assert.equal(s.rfqIntents[adaIntentId].status, 'expired');
      const adaRefundIntent = res.intents.find((i) => i.type === 'ada_frost_payout' && i.destAddr === traderAdaRefund);
      assert.ok(adaRefundIntent, 'Expected outbound ADA refund payout intent');
      assert.ok(BigInt(adaRefundIntent.amount) + BigInt(adaRefundIntent.feeLovelace) <= 10_000_000n);
      assert.equal(computeTotalLiabilities(s, 'ADA'), 2_000_000n);
      assert.ok(BigInt(s.vaultTotals.ADA) >= computeTotalLiabilities(s, 'ADA'));
    } finally {
      await Promise.all([xmrServer.close(), solServer.close()]);
      fs.rmSync(tmpBase, { recursive: true, force: true });
    }
  });

  it('aggregates quotes across XRPL/Xahau DEX, NEAR Intents, THORChain, Jupiter & Kraken Spot (incl. 2-leg EVR->XAH->XMR) and builds signed delivery txs for all 10 chains', async () => {
    const config = JSON.parse(JSON.stringify(BASE_CONFIG));

    // Mock Xahau L1 DEX orderbook for EVR/XAH (1 EVR = 0.25 XAH)
    const xahDex = new XrplNativeDexVenue({
      chain: 'XAH',
      rpcUrl: 'http://127.0.0.1:1',
      config,
    });
    xahDex.fetchBook = async () => ({
      bids: [{ baseAtomic: 500_000_000n, quoteAtomic: 125_000_000n, priceScaled: 250_000_000_000n }],
      asks: [{ baseAtomic: 500_000_000n, quoteAtomic: 130_000_000n, priceScaled: 260_000_000_000n }],
    });

    // Mock NEAR Intents 1Click, THORChain, Jupiter, and Kraken Public Depth
    const nearIntents = new NearIntents1ClickVenue({
      config,
      httpTransport: async (_url, { body }) => {
        if (body.originAsset.includes('xrp') && body.destinationAsset.includes('btc')) {
          return { quote: { amountOut: '105000', depositAddress: 'rNearIntentsDeposit' } };
        }
        return { quote: { amountOut: '90000' } };
      },
    });
    const thorchain = new ThorchainMayaVenue({
      config,
      httpTransport: async () => ({ expected_amount_out: '108000', inbound_address: 'rThorVault', memo: '=:BTC.BTC:bc1p...' }),
    });
    const jupiter = new SolanaJupiterVenue({
      config,
      httpTransport: async () => ({ outAmount: '92500000' }), // 92.5 EURC_SOL for 100 USDC_SOL
    });
    const kraken = new PublicSpotOrderbookVenue({
      config,
      usdPairMap: { XAH: 'XAHUSD' }, // add XAH/USD spot pair for 2-leg EVR->XAH->XMR composition
      httpTransport: async (url) => {
        if (url.includes('XAHUSD')) {
          return { error: [], result: { XAHUSD: { bids: [['0.10', '100000', 1]], asks: [['0.11', '100000', 1]] } } };
        }
        if (url.includes('XMRUSD')) {
          return { error: [], result: { XXMRZUSD: { bids: [['199.0', '50', 1]], asks: [['200.0', '50', 1]] } } };
        }
        if (url.includes('XRPUSD')) {
          return { error: [], result: { XXRPZUSD: { bids: [['2.00', '100000', 1]], asks: [['2.01', '100000', 1]] } } };
        }
        if (url.includes('XBTUSD')) {
          return { error: [], result: { XXBTZUSD: { bids: [['95000.0', '10', 1]], asks: [['95100.0', '10', 1]] } } };
        }
        return { error: ['unknown pair'], result: {} };
      },
    });

    const router = new LiquidityAggregatorRouter({
      config,
      venues: [xahDex, nearIntents, thorchain, jupiter, kraken],
      pivotAssets: ['XAH', 'RLUSD', 'XRP', 'BTC', 'USDC_SOL'],
      protocolFeeBps: 20,
      solverSpreadBps: 25,
    });

    // 1. XRP -> BTC: THORChain (108,000 sats) beats NEAR Intents (105,000 sats) & Kraken!
    const qXrpBtc = await router.quoteBestRoute({ inputAsset: 'XRP', outputAsset: 'BTC', amountInAtomic: 50_000_000n });
    assert.equal(qXrpBtc.ok, true);
    assert.equal(qXrpBtc.best.venue, 'thorchain_maya');
    assert.ok(qXrpBtc.candidates.length >= 2);

    // 2. USDC_SOL -> EURC_SOL: Solana Jupiter quotes cleanly
    const qEur = await router.quoteBestRoute({ inputAsset: 'USDC_SOL', outputAsset: 'EURC_SOL', amountInAtomic: 100_000_000n });
    assert.equal(qEur.ok, true);
    assert.equal(qEur.best.venue, 'solana_jupiter');

    // 3. 2-Leg Cross-Venue Composition: EVR -> XAH [Xahau L1 DEX] -> XMR [Kraken Spot]!
    const qEvrXmr = await router.quoteBestRoute({ inputAsset: 'EVR', outputAsset: 'XMR', amountInAtomic: 200_000_000n }); // 200 EVR -> 50 XAH -> $5 -> ~0.0248 XMR
    assert.equal(qEvrXmr.ok, true);
    assert.deepEqual(qEvrXmr.best.route, ['EVR', 'XAH', 'XMR']);
    assert.equal(qEvrXmr.best.venue, 'xrpl_dex:XAH+kraken_public_spot');
    assert.ok(qEvrXmr.best.netSolverOutAtomic > 20_000_000_000n);

    // 3b. Verify secondary Bitrue XAHUSDT/EVRUSDT + Kraken XMRUSD public orderbook pricing across all 16 assets!
    const dualSpot = new PublicSpotOrderbookVenue({
      config,
      httpTransport: async (url) => {
        if (url.includes('symbol=EVRUSDT')) {
          return { bids: [['0.14', '500', []]], asks: [['0.142', '500', []]] };
        }
        if (url.includes('symbol=XAHUSDT')) {
          return { bids: [['0.03', '5000', []]], asks: [['0.031', '5000', []]] };
        }
        if (url.includes('pair=XMRUSD')) {
          return { error: [], result: { XXMRZUSD: { bids: [['350.0', '50', 1]], asks: [['352.0', '50', 1]] } } };
        }
        return { error: ['unknown pair'], result: {} };
      },
    });
    assert.equal(dualSpot.supportsPair('EVR', 'XMR'), true);
    assert.equal(dualSpot.supportsPair('XAH', 'XMR'), true);
    const qBitrueEvrXmr = await dualSpot.quoteAssetPair({ inputAsset: 'EVR', outputAsset: 'XMR', amountInAtomic: 10_000_000n }); // 10 EVR -> $1.40 -> ~0.00395 XMR
    assert.equal(qBitrueEvrXmr.ok, true);
    assert.ok(qBitrueEvrXmr.amountOutAtomic > 3_500_000_000n);
    const qBitrueXahXmr = await dualSpot.quoteAssetPair({ inputAsset: 'XAH', outputAsset: 'XMR', amountInAtomic: 100_000_000n }); // 100 XAH -> $3.00 -> ~0.0084 XMR
    assert.equal(qBitrueXahXmr.ok, true);
    assert.ok(qBitrueXahXmr.amountOutAtomic > 7_500_000_000n);

    // 4. Verify DirectL1DeliveryExecutor builds valid signed wire transactions for ALL 10 L1 chains!
    const priv = (b) => Buffer.alloc(32, b);
    const xrplSeed = txCodecs.encodeXrplEd25519Seed(Buffer.alloc(16, 0x61));
    const xrplKp = txCodecs.deriveXrplKeypairFromSecret(xrplSeed);
    const xmrW = xmr.generateMoneroStandardWallet({ seed32: priv(0x62), network: 'mainnet' });
    const xmrDest = xmr.generateMoneroStandardWallet({ seed32: priv(0x63), network: 'mainnet' });
    const btcW = btc.deriveSingleKeyTaprootWallet(priv(0x64), { network: 'mainnet' });
    const ltcW = btc.deriveSingleKeyTaprootWallet(priv(0x65), { network: 'ltc' });

    const exec = new DirectL1DeliveryExecutor({
      config,
      wallets: {
        BTC: btcW,
        LTC: ltcW,
        XMR: xmrW,
        ADA: { privKey32: priv(0x66) },
        XRP: { address: xrplKp.account, seed: xrplSeed },
        XAH: { address: xrplKp.account, seed: xrplSeed },
        XLM: { privKey32: priv(0x67) },
        SOL: { privKey32: priv(0x68) },
        ALGO: { privKey32: priv(0x69) },
        NEAR: { privKey32: priv(0x6a) },
      },
    });

    const all10Specs = [
      { outputAsset: 'BTC', destAddr: btcW.address, amountAtomic: 20_000n, txParams: { utxos: [{ txid: '10'.repeat(32), vout: 0, valueSats: 100_000n }] } },
      { outputAsset: 'LTC', destAddr: ltcW.address, amountAtomic: 50_000n, txParams: { utxos: [{ txid: '20'.repeat(32), vout: 0, valueSats: 200_000n }] } },
      { outputAsset: 'XMR', destAddr: xmrDest.address, amountAtomic: 500_000_000n, txParams: { inputs: [buildTestMoneroInputForWallet(xmrW, 2_000_000_000n)] } },
      { outputAsset: 'ADA', destAddr: ada.cardanoEnterpriseAddressFromEd25519Pub(Buffer.from(ed25519.getPublicKey(priv(0x71))), 'mainnet').address, amountAtomic: 2_000_000n, txParams: { utxos: [{ txid: '30'.repeat(32), vout: 0, valueLovelace: 5_000_000n }] } },
      { outputAsset: 'RLUSD', destAddr: txCodecs.deriveClassicAddressFromEd25519Pub(Buffer.from(ed25519.getPublicKey(priv(0x72)))), amountAtomic: 5_000_000n, txParams: { sequence: 10 } },
      { outputAsset: 'EVR', destAddr: txCodecs.deriveClassicAddressFromEd25519Pub(Buffer.from(ed25519.getPublicKey(priv(0x73)))), amountAtomic: 5_000_000n, txParams: { sequence: 11 } },
      { outputAsset: 'USDC_XLM', destAddr: txCodecs.encodeStellarPublicKey(Buffer.from(ed25519.getPublicKey(priv(0x74)))), amountAtomic: 50_000_000n, txParams: { sequence: 12n } },
      { outputAsset: 'USDC_SOL', destAddr: sol.solanaAddressFromEd25519Pub(Buffer.from(ed25519.getPublicKey(priv(0x75)))), amountAtomic: 5_000_000n, txParams: {} },
      { outputAsset: 'USDC_ALGO', destAddr: algo.encodeAlgorandAddress(Buffer.from(ed25519.getPublicKey(priv(0x76)))), amountAtomic: 5_000_000n, txParams: {} },
      { outputAsset: 'NEAR', destAddr: near.nearImplicitAccountFromEd25519Pub(Buffer.from(ed25519.getPublicKey(priv(0x77)))), amountAtomic: 100_000_000n, txParams: { nonce: 5n } },
    ];

    for (let i = 0; i < all10Specs.length; i++) {
      const built = exec.buildSignedDeliveryTx({ intentId: `rfq-z-${i + 1}`, ...all10Specs[i] });
      assert.ok(built.txid && built.txid.length >= 16, `Missing txid for ${all10Specs[i].outputAsset}`);
      assert.ok(built.rawHex || built.rawBase64, `Missing signed wire bytes for ${all10Specs[i].outputAsset}`);
    }
  });

  it('signs Legacy and Versioned v0 Solana wire transactions, preserves co-signatures, and rejects tampering', () => {
    const priv1 = Buffer.alloc(32, 0x81);
    const pub1 = Buffer.from(ed25519.getPublicKey(Uint8Array.from(priv1)));
    const priv2 = Buffer.alloc(32, 0x82);
    const pub2 = Buffer.from(ed25519.getPublicKey(Uint8Array.from(priv2)));
    const progId = Buffer.alloc(32, 0x05);
    const blockhash = Buffer.alloc(32, 0xaa);
    const prefilledCoSig = Buffer.alloc(64, 0xcd);

    // 1. Legacy 2-signer transaction (slot 0 = blank, slot 1 = pre-filled co-signature)
    const legacyMsg = Buffer.concat([
      Buffer.from([2, 0, 1]), // numRequiredSignatures=2, roSigned=0, roUnsigned=1
      Buffer.from([3]),       // 3 static account keys
      pub1, pub2, progId,
      blockhash,
      Buffer.from([1, 2, 1, 0, 2, 0xde, 0xad]), // 1 instruction
    ]);
    const legacyWire = Buffer.concat([
      Buffer.from([2]),
      Buffer.alloc(64, 0x00),
      prefilledCoSig,
      legacyMsg,
    ]);
    const signedLegacy = sol.signSolanaWireTransaction({
      wireBase64: legacyWire.toString('base64'),
      signerPriv32: priv1,
      expectedSignerPub32: pub1,
      requireFeePayer: true,
    });
    assert.equal(signedLegacy.version, 'legacy');
    assert.equal(signedLegacy.signerIndex, 0);
    const decodedLegacy = Buffer.from(signedLegacy.signedBase64, 'base64');
    const legacySig0 = decodedLegacy.subarray(1, 65);
    assert.equal(legacySig0.length, 64);
    assert.equal(ed25519.verify(Uint8Array.from(legacySig0), Uint8Array.from(legacyMsg), Uint8Array.from(pub1)), true);
    assert.deepEqual(decodedLegacy.subarray(1 + 64, 1 + 128), prefilledCoSig, 'Must preserve existing co-signature slot');
    assert.equal(signedLegacy.txid, sol.encodeSolanaBase58(legacySig0));

    // 2. Versioned v0 (ALT) wire transaction (0x80 version prefix + 1 address table lookup)
    const altAccount = Buffer.alloc(32, 0xef);
    const v0Msg = Buffer.concat([
      Buffer.from([0x80]),     // version 0
      Buffer.from([2, 0, 1]),  // header
      Buffer.from([3]),        // 3 static keys
      pub1, pub2, progId,
      blockhash,
      Buffer.from([1, 2, 1, 0, 1, 0x42]), // 1 instruction
      Buffer.from([1]),        // 1 ALT lookup
      altAccount,
      Buffer.from([1, 0]),     // writableIndexes=[0]
      Buffer.from([1, 1]),     // readonlyIndexes=[1]
    ]);
    const v0Wire = Buffer.concat([
      Buffer.from([2]),
      Buffer.alloc(64, 0x00),
      prefilledCoSig,
      v0Msg,
    ]);
    const signedV0 = sol.signSolanaWireTransaction({
      wireBase64: v0Wire.toString('base64'),
      signerPriv32: priv1,
      expectedSignerPub32: pub1,
      requireFeePayer: true,
    });
    assert.equal(signedV0.version, 'v0');
    const decodedV0 = Buffer.from(signedV0.signedBase64, 'base64');
    const v0Sig0 = decodedV0.subarray(1, 65);
    assert.equal(ed25519.verify(Uint8Array.from(v0Sig0), Uint8Array.from(v0Msg), Uint8Array.from(pub1)), true);
    assert.deepEqual(decodedV0.subarray(1 + 64, 1 + 128), prefilledCoSig);

    // 3. Reject fee-payer mismatch
    assert.throws(() => sol.signSolanaWireTransaction({
      wireBase64: v0Wire.toString('base64'),
      signerPriv32: priv2,
      expectedSignerPub32: pub2,
      requireFeePayer: true,
    }), /fee.?payer/i);

    // 4. Reject signature count mismatch (envelope says 1, message header says 2)
    const badCountWire = Buffer.concat([Buffer.from([1]), Buffer.alloc(64, 0), v0Msg]);
    assert.throws(() => sol.signSolanaWireTransaction({
      wireBase64: badCountWire.toString('base64'),
      signerPriv32: priv1,
    }), /mismatch/i);

    // 5. Reject unsupported future version (0x81 = v1)
    const v1Msg = Buffer.from(v0Msg);
    v1Msg[0] = 0x81;
    const v1Wire = Buffer.concat([Buffer.from([2]), Buffer.alloc(64, 0), prefilledCoSig, v1Msg]);
    assert.throws(() => sol.signSolanaWireTransaction({
      wireBase64: v1Wire.toString('base64'),
      signerPriv32: priv1,
    }), /unsupported/i);
  });

  it('executes upstream swaps across ALL 5 external venues (XRPL/Xahau DEX, Jupiter v0, THORChain, NEAR 1Click, Kraken HMAC-SHA512 & Bitrue HMAC-SHA256)', async () => {
    const config = JSON.parse(JSON.stringify(BASE_CONFIG));
    const priv = (b) => Buffer.alloc(32, b);

    const xrplSeed = txCodecs.encodeXrplEd25519Seed(Buffer.alloc(16, 0x91));
    const xrplKp = txCodecs.deriveXrplKeypairFromSecret(xrplSeed);
    const btcSolver = btc.deriveSingleKeyTaprootWallet(priv(0x92), { network: 'mainnet' });
    const btcInbound = btc.deriveSingleKeyTaprootWallet(priv(0x93), { network: 'mainnet' });
    const solPriv = priv(0x94);
    const solPub = Buffer.from(ed25519.getPublicKey(Uint8Array.from(solPriv)));
    const solAddr = sol.solanaAddressFromEd25519Pub(solPub);

    // 1. Mock XRPL/Xahau DEX RPC server
    const xahSubmitted = [];
    const xahServer = await startJsonHttpServer(({ json }) => {
      if (json?.method === 'book_offers') {
        return {
          json: {
            result: {
              offers: [{
                TakerGets: '250000000', // 250 XAH
                TakerPays: { currency: 'EVR', issuer: config.assets.EVR.issuer, value: '1000' },
              }],
            },
          },
        };
      }
      if (json?.method === 'account_info') {
        return { json: { result: { account_data: { Sequence: 42 }, ledger_index: 900000 } } };
      }
      if (json?.method === 'fee') {
        return { json: { result: { drops: { open_ledger_fee: '12', base_fee: '10' } } } };
      }
      if (json?.method === 'submit') {
        xahSubmitted.push(json.params[0].tx_blob);
        return { json: { result: { engine_result: 'tesSUCCESS', tx_json: { hash: 'ab'.repeat(32) } } } };
      }
      if (json?.method === 'tx') {
        return { json: { result: { validated: true, ledger_index: 900001, meta: { TransactionResult: 'tesSUCCESS' } } } };
      }
      return { status: 404, json: {} };
    });

    // 2. Mock Solana Jupiter v0 + Solana RPC server
    const jupV0Msg = Buffer.concat([
      Buffer.from([0x80, 1, 0, 1, 2]),
      solPub,
      Buffer.alloc(32, 0x07),
      Buffer.alloc(32, 0xbb),
      Buffer.from([1, 1, 1, 0, 1, 0x99, 0]),
    ]);
    const jupUnsignedWire = Buffer.concat([Buffer.from([1]), Buffer.alloc(64, 0), jupV0Msg]);
    let sentSolTxBase64 = null;
    const jupServer = await startJsonHttpServer(({ method, url, json }) => {
      if (method === 'GET' && url.startsWith('/quote')) {
        return { json: { outAmount: '95000000', inputMint: 'So11111111111111111111111111111111111111112' } };
      }
      if (method === 'POST' && url === '/swap') {
        assert.equal(json.userPublicKey, solAddr);
        return { json: { swapTransaction: jupUnsignedWire.toString('base64') } };
      }
      if (method === 'POST' && json?.method === 'sendTransaction') {
        sentSolTxBase64 = json.params[0];
        const raw = Buffer.from(sentSolTxBase64, 'base64');
        const sig = raw.subarray(1, 65);
        assert.equal(ed25519.verify(Uint8Array.from(sig), Uint8Array.from(jupV0Msg), Uint8Array.from(solPub)), true);
        return { json: { result: sol.encodeSolanaBase58(sig) } };
      }
      if (method === 'POST' && json?.method === 'getSignatureStatuses') {
        return { json: { result: { value: [{ confirmationStatus: 'confirmed', err: null }] } } };
      }
      return { status: 404, json: {} };
    });

    // 3. Mock THORChain server (supports normal, expired, and dust checks)
    let thorMode = 'ok';
    const thorServer = await startJsonHttpServer(({ url }) => {
      if (url.startsWith('/thorchain/quote/swap')) {
        const expSec = thorMode === 'expired' ? Math.floor(Date.now() / 1000) - 60 : Math.floor(Date.now() / 1000) + 600;
        const dust = thorMode === 'dust' ? '1000000' : '10000';
        return {
          json: {
            expected_amount_out: '200000000', // 2.0 SOL in 1e8
            inbound_address: btcInbound.address,
            memo: `=:SOL.SOL:${solAddr}`,
            expiry: expSec,
            dust_threshold: dust,
          },
        };
      }
      if (url.startsWith('/thorchain/tx/status/')) {
        return { json: { stages: { outbound_signed: { completed: true } }, out_txs: [{ id: 'sol_out_tx_1' }] } };
      }
      return { status: 404, json: {} };
    });

    // 4. Mock NEAR Intents 1Click server
    let nearDepositSubmitted = null;
    const near1ClickServer = await startJsonHttpServer(({ method, url, json }) => {
      if (method === 'POST' && url === '/v0/quote') {
        assert.equal(json.dry, false);
        return {
          json: {
            quote: {
              amountOut: '2100000000', // 2.1 SOL
              depositAddress: btcInbound.address,
              depositMemo: null,
            },
          },
        };
      }
      if (method === 'POST' && url === '/v0/deposit/submit') {
        nearDepositSubmitted = json;
        return { json: { ok: true } };
      }
      if (method === 'GET' && url.startsWith('/v0/status')) {
        return { json: { status: 'SUCCESS', swapDetails: { destinationChainTxHashes: ['near1click_sol_dest_hash'] } } };
      }
      return { status: 404, json: {} };
    });

    // 5. Mock Kraken Private/Public + Bitrue Private/Public servers with REAL HMAC verification!
    const krakenApiKey = 'kraken-test-key-001';
    const krakenApiSecret = Buffer.from('super-secret-kraken-hmac-key-bytes-123456', 'utf8').toString('base64');
    const krakenCalls = [];
    const krakenServer = await startJsonHttpServer(({ method, url, headers, bodyText }) => {
      if (method === 'GET' && url.startsWith('/0/public/Depth')) {
        return {
          json: {
            error: [],
            result: { XXMRZUSD: { bids: [['349.0', '50', 1]], asks: [['350.0', '50', 1]] } },
          },
        };
      }
      if (method === 'POST' && url.startsWith('/0/private/')) {
        assert.equal(headers['api-key'], krakenApiKey);
        const params = new URLSearchParams(bodyText);
        const nonce = params.get('nonce');
        const expectedSign = KrakenSpotPrivateClient.computeSignature(url, nonce, bodyText, krakenApiSecret);
        assert.equal(headers['api-sign'], expectedSign, `Kraken API-Sign mismatch on ${url}`);
        krakenCalls.push({ url, params: Object.fromEntries(params.entries()) });
        if (url === '/0/private/Balance') return { json: { error: [], result: { ZUSD: '5000.00', XXMR: '12.5' } } };
        if (url === '/0/private/AddOrder') return { json: { error: [], result: { txid: ['OKRK-12345'] } } };
        if (url === '/0/private/Withdraw') return { json: { error: [], result: { refid: 'WDR-XMR-999' } } };
      }
      return { status: 404, json: {} };
    });

    const bitrueApiKey = 'bitrue-test-key-001';
    const bitrueApiSecret = 'bitrue-hmac-sha256-secret-xyz';
    const bitrueCalls = [];
    const bitrueServer = await startJsonHttpServer(({ method, url, headers, bodyText }) => {
      if (method === 'GET' && url.startsWith('/api/v1/depth')) {
        return { json: { bids: [['0.14', '50000', []]], asks: [['0.142', '50000', []]] } };
      }
      const [apiPath, rawQs] = url.split('?');
      const signedPayload = method === 'GET' ? rawQs : bodyText;
      const idx = signedPayload.lastIndexOf('&signature=');
      assert.ok(idx > 0, 'Missing Bitrue signature parameter');
      assert.equal(headers['x-mbx-apikey'], bitrueApiKey);
      const unsignedQs = signedPayload.slice(0, idx);
      const sig = signedPayload.slice(idx + '&signature='.length);
      assert.equal(sig, BitrueSpotPrivateClient.computeSignature(unsignedQs, bitrueApiSecret));
      const parsed = Object.fromEntries(new URLSearchParams(unsignedQs).entries());
      bitrueCalls.push({ method, apiPath, params: parsed });
      if (apiPath === '/api/v1/account') return { json: { balances: [{ asset: 'EVR', free: '10000' }] } };
      if (apiPath === '/api/v1/order') return { json: { orderId: 778899, status: 'FILLED' } };
      if (apiPath === '/api/v1/withdraw/commit') return { json: { id: 'BTR-WDR-444' } };
      return { status: 404, json: {} };
    });

    try {
      const broadcastedL1 = [];
      const deliveryExec = new DirectL1DeliveryExecutor({
        config,
        wallets: { BTC: btcSolver, XAH: { address: xrplKp.account, seed: xrplSeed }, SOL: { privKey32: solPriv, address: solAddr } },
        broadcasters: {
          BTC: async (built) => {
            broadcastedL1.push({ chain: 'BTC', built });
            return { ok: true, txid: built.txid };
          },
        },
      });

      // Execute Venue 1: Xahau L1 DEX
      const xahVenue = new XrplNativeDexVenue({ chain: 'XAH', rpcUrl: xahServer.url, config });
      assert.equal(xahVenue.name, 'xrpl_dex:XAH');
      const xahRes = await xahVenue.executeSwap({
        inputAsset: 'EVR',
        outputAsset: 'XAH',
        amountInAtomic: 100_000_000n, // 100 EVR -> 25 XAH
        minOutAtomic: 20_000_000n,
        wallet: { address: xrplKp.account, seed: xrplSeed },
      });
      assert.equal(xahRes.ok, true);
      assert.equal(xahSubmitted.length, 1);

      // Execute Venue 2: Solana Jupiter v0
      const jupVenue = new SolanaJupiterVenue({ baseUrl: jupServer.url, config });
      const jupRes = await jupVenue.executeSwap({
        inputAsset: 'SOL',
        outputAsset: 'USDC_SOL',
        amountInAtomic: 1_000_000_000n,
        minOutAtomic: 90_000_000n,
        wallet: { privKey32: solPriv, address: solAddr },
        solanaRpcUrl: jupServer.url,
        confirm: true,
        pollIntervalMs: 10,
      });
      assert.equal(jupRes.ok, true);
      assert.equal(jupRes.version, 'v0');
      assert.equal(jupRes.confirmed, true);
      assert.ok(sentSolTxBase64);

      // Execute Venue 3: THORChain (plus expiry & dust rejections)
      const thorVenue = new ThorchainMayaVenue({ baseUrl: thorServer.url, config });
      const thorRes = await thorVenue.executeSwap({
        inputAsset: 'BTC',
        outputAsset: 'SOL',
        amountInAtomic: 200_000n,
        minOutAtomic: 1_500_000_000n,
        destinationAddress: solAddr,
        deliveryExecutor: deliveryExec,
        txParams: { utxos: [{ txid: '11'.repeat(32), vout: 0, valueSats: 500_000n }], feeSats: 600n },
        pollSettlement: true,
        pollIntervalMs: 10,
      });
      assert.equal(thorRes.ok, true);
      assert.equal(thorRes.outboundCompleted, true);
      assert.equal(thorRes.outboundTxid, 'sol_out_tx_1');
      assert.equal(broadcastedL1[0].built.fillMemo, `=:SOL.SOL:${solAddr}`);
      const parsedThorBtc = btc.parseRawBitcoinTx(broadcastedL1[0].built.rawHex);
      assert.equal(parsedThorBtc.opReturns.length, 1);
      assert.equal(parsedThorBtc.opReturns[0].toString('utf8'), `=:SOL.SOL:${solAddr}`);

      thorMode = 'expired';
      await assert.rejects(() => thorVenue.executeSwap({
        inputAsset: 'BTC',
        outputAsset: 'SOL',
        amountInAtomic: 200_000n,
        destinationAddress: solAddr,
        deliveryExecutor: deliveryExec,
        txParams: { utxos: [{ txid: '11'.repeat(32), vout: 0, valueSats: 500_000n }] },
      }), /expired/i);

      thorMode = 'dust';
      await assert.rejects(() => thorVenue.executeSwap({
        inputAsset: 'BTC',
        outputAsset: 'SOL',
        amountInAtomic: 200_000n,
        destinationAddress: solAddr,
        deliveryExecutor: deliveryExec,
        txParams: { utxos: [{ txid: '11'.repeat(32), vout: 0, valueSats: 500_000n }] },
      }), /dust/i);
      thorMode = 'ok';

      // Execute Venue 4: NEAR Intents 1Click (null depositMemo -> BTC tx with no OP_RETURN!)
      const nearVenue = new NearIntents1ClickVenue({ baseUrl: near1ClickServer.url, config });
      const nearRes = await nearVenue.executeSwap({
        inputAsset: 'BTC',
        outputAsset: 'SOL',
        amountInAtomic: 200_000n,
        minOutAtomic: 2_000_000_000n,
        recipientAddress: solAddr,
        refundAddress: btcSolver.address,
        deliveryExecutor: deliveryExec,
        txParams: { utxos: [{ txid: '22'.repeat(32), vout: 0, valueSats: 500_000n }], feeSats: 600n },
        pollSettlement: true,
        pollIntervalMs: 10,
      });
      assert.equal(nearRes.ok, true);
      assert.equal(nearRes.status, 'SUCCESS');
      assert.equal(nearDepositSubmitted.txHash, nearRes.inboundTxid);
      assert.equal(broadcastedL1[1].built.fillMemo, null);
      assert.equal(btc.parseRawBitcoinTx(broadcastedL1[1].built.rawHex).opReturns.length, 0);

      // Execute Venue 5: Kraken HMAC-SHA512 + Bitrue HMAC-SHA256 Spot + Withdraw
      const krakenClient = new KrakenSpotPrivateClient({
        apiKey: krakenApiKey,
        apiSecret: krakenApiSecret,
        baseUrl: krakenServer.url,
        withdrawalKeys: { XMR: 'solver-xmr-vault-key' },
      });
      const bitrueClient = new BitrueSpotPrivateClient({
        apiKey: bitrueApiKey,
        apiSecret: bitrueApiSecret,
        baseUrl: bitrueServer.url,
      });
      assert.equal((await krakenClient.getBalances()).XXMR, '12.5');
      assert.equal((await bitrueClient.getBalances()).balances[0].asset, 'EVR');

      const spotVenue = new PublicSpotOrderbookVenue({
        config,
        baseUrl: krakenServer.url,
        bitrueBaseUrl: bitrueServer.url,
        krakenClient,
        bitrueClient,
      });
      const spotRes = await spotVenue.executeSwap({
        inputAsset: 'EVR',
        outputAsset: 'XMR',
        amountInAtomic: 1_000_000_000n, // 1000 EVR -> $140 -> ~0.398 XMR
        minOutAtomic: 350_000_000_000n,
        withdraw: true,
      });
      assert.equal(spotRes.ok, true);
      assert.equal(spotRes.orders.length, 2);
      assert.equal(spotRes.orders[0].exchange, 'bitrue');
      assert.equal(spotRes.orders[0].symbol, 'EVRUSDT');
      assert.equal(spotRes.orders[1].exchange, 'kraken');
      assert.equal(spotRes.orders[1].pair, 'XMRUSD');
      assert.equal(spotRes.withdrawal.refid, 'WDR-XMR-999');
      assert.equal(krakenCalls.filter((c) => c.url === '/0/private/AddOrder').length, 1);
      assert.equal(krakenCalls.filter((c) => c.url === '/0/private/Withdraw').length, 1);
      assert.equal(bitrueCalls.filter((c) => c.apiPath === '/api/v1/order').length, 1);

      // Direct Bitrue withdrawToL1 HMAC verification
      const btrWdr = await bitrueClient.withdrawToL1({ coin: 'EVR', address: xrplKp.account, amount: '50' });
      assert.equal(btrWdr.id, 'BTR-WDR-444');
      assert.equal(bitrueCalls.filter((c) => c.apiPath === '/api/v1/withdraw/commit').length, 1);
    } finally {
      await Promise.all([
        xahServer.close(),
        jupServer.close(),
        thorServer.close(),
        near1ClickServer.close(),
        krakenServer.close(),
        bitrueServer.close(),
      ]);
    }
  });

  it('executes 2-leg cross-venue routes via LiquidityAggregatorRouter.executeRoute (EVR->XAH->XMR and BTC->SOL->EURC_SOL)', async () => {
    const config = JSON.parse(JSON.stringify(BASE_CONFIG));
    const trace = [];

    const makeStubVenue = (name, supportsFn, outFn) => ({
      name,
      supportsPair: supportsFn,
      quoteAssetPair: async ({ inputAsset, outputAsset, amountInAtomic }) => {
        const out = outFn(inputAsset, outputAsset, BigInt(amountInAtomic));
        return {
          ok: true,
          venue: name,
          inputAsset,
          outputAsset,
          amountInAtomic: BigInt(amountInAtomic),
          amountOutAtomic: out,
          route: [inputAsset, outputAsset],
          legs: [{ venue: name, inputAsset, outputAsset, amountInAtomic: String(amountInAtomic), amountOutAtomic: out.toString() }],
        };
      },
      executeSwap: async ({ inputAsset, outputAsset, amountInAtomic, minOutAtomic, withdraw }) => {
        const out = outFn(inputAsset, outputAsset, BigInt(amountInAtomic));
        assert.ok(out >= BigInt(minOutAtomic));
        trace.push({ name, inputAsset, outputAsset, inAmt: BigInt(amountInAtomic), outAmt: out, withdraw });
        return { ok: true, venue: name, inputAsset, outputAsset, amountInAtomic: BigInt(amountInAtomic), actualOutAtomic: out };
      },
    });

    const xahDex = makeStubVenue('xrpl_dex:XAH', (a, b) => a === 'EVR' && b === 'XAH', (_a, _b, amt) => amt / 2n);
    const krakenSpot = makeStubVenue('kraken_public_spot', (a, b) => a === 'XAH' && b === 'XMR', (_a, _b, amt) => amt * 1000n);
    const thorchain = makeStubVenue('thorchain_maya', (a, b) => a === 'BTC' && b === 'SOL', (_a, _b, amt) => amt * 10_000n);
    const jupiter = makeStubVenue('solana_jupiter', (a, b) => a === 'SOL' && b === 'EURC_SOL', (_a, _b, amt) => amt / 10n);

    const router = new LiquidityAggregatorRouter({
      config,
      venues: [xahDex, krakenSpot, thorchain, jupiter],
    });

    // Route 1: EVR -> XAH -> XMR
    const q1 = await router.quoteBestRoute({ inputAsset: 'EVR', outputAsset: 'XMR', amountInAtomic: 1_000_000_000n });
    assert.equal(q1.ok, true);
    assert.deepEqual(q1.best.route, ['EVR', 'XAH', 'XMR']);
    assert.equal(q1.best.venue, 'xrpl_dex:XAH+kraken_public_spot');
    const r1 = await router.executeRoute({ quote: q1.best, withdrawSpotToL1: true });
    assert.equal(r1.ok, true);
    assert.equal(r1.legReceipts.length, 2);
    assert.equal(trace[0].name, 'xrpl_dex:XAH');
    assert.equal(trace[0].withdraw, false); // only final leg withdraws!
    assert.equal(trace[1].name, 'kraken_public_spot');
    assert.equal(trace[1].inAmt, trace[0].outAmt);
    assert.equal(trace[1].withdraw, true);

    // Route 2: BTC -> SOL -> EURC_SOL (verifies SOL is in default pivotAssets!)
    const q2 = await router.quoteBestRoute({ inputAsset: 'BTC', outputAsset: 'EURC_SOL', amountInAtomic: 100_000n });
    assert.equal(q2.ok, true);
    assert.deepEqual(q2.best.route, ['BTC', 'SOL', 'EURC_SOL']);
    assert.equal(q2.best.venue, 'thorchain_maya+solana_jupiter');
    const r2 = await router.executeRoute({ quote: q2.best });
    assert.equal(r2.ok, true);
    assert.equal(r2.legReceipts.length, 2);
    assert.equal(trace[2].name, 'thorchain_maya');
    assert.equal(trace[3].name, 'solana_jupiter');
    assert.equal(trace[3].inAmt, trace[2].outAmt);
  });

  it('proves double-zero-prefund JIT auto-sourcing (vault=0 AND solver XMR=0), post-fill auto-rebalance, and fleet rebalanceInventory()', async () => {
    const config = JSON.parse(JSON.stringify(BASE_CONFIG));
    const solverId = sdk.generateTraderIdentity();
    const solverXmr = xmr.generateMoneroStandardWallet({ seed32: Buffer.alloc(32, 0xa1), network: 'mainnet' });
    const traderXmr = xmr.generateMoneroStandardWallet({ seed32: Buffer.alloc(32, 0xa2), network: 'mainnet' });
    const traderXmrSub = xmr.deriveMoneroSubaddress({
      spendPubKey: Buffer.from(traderXmr.spendPubHex, 'hex'),
      viewPrivKey: Buffer.from(traderXmr.viewPrivHex, 'hex'),
      major: 0,
      minor: 4,
      network: 'mainnet',
    });
    const solverSolAddr = sol.solanaAddressFromEd25519Pub(Buffer.from(ed25519.getPublicKey(Buffer.alloc(32, 0xa3))));

    // Simulated live solver L1 balances (XMR starts strictly at ZERO!)
    const liveBalances = {
      XMR: 0n,
      SOL: 500_000_000n,       // 0.5 SOL
      USDC_SOL: 500_000_000n,  // 500 USDC_SOL surplus
      EVR: 5_000_000_000n,
    };
    const xmrSpendableInputs = [];
    const executedUpstream = [];

    const xahDexStub = {
      name: 'xrpl_dex:XAH',
      supportsPair: (a, b) => a === 'EVR' && b === 'XAH',
      quoteAssetPair: async ({ amountInAtomic }) => {
        const out = (BigInt(amountInAtomic) * 4n) / 10n;
        return {
          ok: true,
          venue: 'xrpl_dex:XAH',
          inputAsset: 'EVR',
          outputAsset: 'XAH',
          amountInAtomic: BigInt(amountInAtomic),
          amountOutAtomic: out,
          route: ['EVR', 'XAH'],
          legs: [{ venue: 'xrpl_dex:XAH', inputAsset: 'EVR', outputAsset: 'XAH', amountInAtomic: String(amountInAtomic), amountOutAtomic: out.toString() }],
        };
      },
      executeSwap: async ({ amountInAtomic }) => {
        const out = (BigInt(amountInAtomic) * 4n) / 10n;
        executedUpstream.push({ venue: 'xrpl_dex:XAH', inAmt: BigInt(amountInAtomic), outAmt: out });
        return { ok: true, venue: 'xrpl_dex:XAH', actualOutAtomic: out };
      },
    };

    const spotStub = {
      name: 'kraken_public_spot',
      supportsPair: (a, b) => (a === 'XAH' && b === 'XMR') || (a === 'USDC_SOL' && (b === 'XMR' || b === 'SOL')),
      quoteAssetPair: async ({ inputAsset, outputAsset, amountInAtomic }) => {
        const amt = BigInt(amountInAtomic);
        let out = 0n;
        if (inputAsset === 'XAH' && outputAsset === 'XMR') out = amt * 1500n; // 200 XAH -> 0.30 XMR
        else if (inputAsset === 'USDC_SOL' && outputAsset === 'XMR') out = amt * 3_000n; // 100 USDC -> 0.30 XMR
        else if (inputAsset === 'USDC_SOL' && outputAsset === 'SOL') out = amt * 10n; // 100 USDC -> 1.0 SOL
        return {
          ok: true,
          venue: 'kraken_public_spot',
          inputAsset,
          outputAsset,
          amountInAtomic: amt,
          amountOutAtomic: out,
          route: [inputAsset, outputAsset],
          legs: [{ venue: 'kraken_public_spot', inputAsset, outputAsset, amountInAtomic: amt.toString(), amountOutAtomic: out.toString() }],
        };
      },
      executeSwap: async ({ inputAsset, outputAsset, amountInAtomic }) => {
        const amt = BigInt(amountInAtomic);
        let out = 0n;
        if (inputAsset === 'XAH' && outputAsset === 'XMR') out = amt * 1500n;
        else if (inputAsset === 'USDC_SOL' && outputAsset === 'XMR') out = amt * 3_000n;
        else if (inputAsset === 'USDC_SOL' && outputAsset === 'SOL') out = amt * 10n;
        executedUpstream.push({ venue: 'kraken_public_spot', inputAsset, outputAsset, inAmt: amt, outAmt: out });
        // Simulate L1 arrival of sourced XMR/SOL into solver wallet!
        liveBalances[outputAsset] = (liveBalances[outputAsset] || 0n) + out;
        if (outputAsset === 'XMR') {
          xmrSpendableInputs.push(buildTestMoneroInputForWallet(solverXmr, out));
        }
        return { ok: true, venue: 'kraken_public_spot', actualOutAtomic: out };
      },
    };

    const router = new LiquidityAggregatorRouter({ config, venues: [xahDexStub, spotStub] });
    const chainStateProvider = new SolverChainStateProvider({ config });
    chainStateProvider.fetchAssetBalance = async ({ asset }) => liveBalances[asset] ?? 0n;
    chainStateProvider.fetchTxParams = async ({ chain }) => {
      if (chain === 'XMR') {
        assert.ok(xmrSpendableInputs.length > 0, 'XMR inputs must have been sourced before delivery tx build');
        return { inputs: [xmrSpendableInputs.shift()], feePiconero: 50_000_000n };
      }
      return {};
    };

    const deliveredTxs = [];
    const deliveryExecutor = new DirectL1DeliveryExecutor({
      config,
      wallets: { XMR: solverXmr, SOL: { address: solverSolAddr } },
      chainStateProvider,
      broadcasters: {
        XMR: async (built) => {
          deliveredTxs.push(built);
          liveBalances.XMR = liveBalances.XMR > 150_000_000_000n ? liveBalances.XMR - 150_000_000_000n : 0n;
          return { ok: true, txid: built.txid };
        },
      },
    });

    const submittedActions = [];
    let openIntents = [{
      id: 'rfq-double-zero-1',
      inputAsset: 'EVR',
      inputChain: 'XAH',
      outputAsset: 'XMR',
      destChain: 'XMR',
      destAddr: traderXmrSub.address,
      amountIn: '500000000', // 500 EVR -> ~200 XAH -> ~0.299 XMR
      minAmountOut: '150000000000', // 0.15 XMR
    }];

    const mockClient = {
      query: async (q) => (q.type === 'rfq_intents' ? { intents: openIntents } : {}),
      submit: async (payload) => {
        submittedActions.push(payload);
        if (payload.action === 'lock_rfq_intent') {
          openIntents = openIntents.map((i) =>
            i.id === payload.intentId
              ? { ...i, status: 'locked', winningSolver: payload.trader, promisedAmountOut: payload.promisedAmountOut }
              : i
          );
          return {
            ok: true,
            outputs: [{ type: 'rfq_intent_locked', intentId: payload.intentId, solver: payload.trader }],
          };
        }
        if (payload.action === 'submit_rfq_delivery') {
          openIntents = openIntents.map((i) =>
            i.id === payload.intentId
              ? { ...i, status: 'delivery_submitted', deliveryClaim: { txid: payload.txid, vout: payload.vout ?? 0 } }
              : i
          );
          return {
            ok: true,
            outputs: [{ type: 'rfq_delivery_submitted', intentId: payload.intentId, solver: payload.trader }],
          };
        }
        return { ok: true };
      },
    };

    const solver = new SuperDexJitSolver({
      config,
      trader: solverId.traderId,
      secretKeyHex: solverId.secretKeyHex,
      superdexClient: mockClient,
      router,
      deliveryExecutor,
      wallets: { XMR: solverXmr, SOL: { address: solverSolAddr } },
      chainStateProvider,
      autoSourceOnShortfall: true,
      autoRebalanceAfterFill: true,
      withdrawSpotToL1: true,
      deliveryFeeBufferByAsset: { XMR: 50_000_000n },
      minEdgeBps: 10,
    });

    // Cycle 1: Solver XMR balance is 0 -> MUST auto-source via 2-leg EVR->XAH->XMR BEFORE delivering RingCT tx!
    assert.equal(liveBalances.XMR, 0n);
    const c1 = await solver.runCycle();
    assert.equal(c1.actions.length, 1);
    assert.equal(c1.actions[0].status, 'delivery_submitted');
    assert.ok(c1.actions[0].sourceRes?.ok, 'Expected automatic upstream sourcing on shortfall');
    assert.equal(c1.actions[0].rebalanceRes, null, 'Must not double-hedge when pre-fill sourceRes already ran');
    assert.equal(executedUpstream.length, 2); // xrpl_dex:XAH + kraken_public_spot
    assert.equal(deliveredTxs.length, 1);
    // Verify the delivered Monero RingCT tx proves payment directly to trader's subaddress!
    const xmrVerify = xmr.verifyMoneroDirectDelivery({
      rawTxOrParsed: deliveredTxs[0].rawHex,
      destAddress: traderXmrSub.address,
      minAmountPiconero: 150_000_000_000n,
      txKeyNonceHex: deliveredTxs[0].txKeyNonceHex,
      intentId: 'rfq-double-zero-1',
    });
    assert.equal(xmrVerify.ok, true);
    assert.equal(xmrVerify.intentBound, true);

    // Cycle 2: Solver now HAS enough XMR float -> delivers directly from float AND executes post-fill autoRebalanceAfterFill!
    liveBalances.XMR = 500_000_000_000n;
    xmrSpendableInputs.push(buildTestMoneroInputForWallet(solverXmr, 500_000_000_000n));
    openIntents = [{
      ...openIntents[0],
      id: 'rfq-float-hedge-2',
      status: 'open',
      winningSolver: null,
      deliveryClaim: null,
    }];
    const c2 = await solver.runCycle();
    assert.equal(c2.actions[0].status, 'delivery_submitted');
    assert.equal(c2.actions[0].sourceRes, null, 'Should deliver directly from float without pre-sourcing');
    assert.ok(c2.actions[0].rebalanceRes?.ok, 'Should auto-hedge upstream after delivering from float');
    assert.equal(executedUpstream.length, 4);

    // Cycle 3: Fleet-wide rebalanceInventory() refills deficit XMR & SOL from surplus USDC_SOL
    liveBalances.XMR = 100_000_000_000n; // below target 400_000_000_000n
    liveBalances.SOL = 500_000_000n;     // below target 1_500_000_000n
    const reb = await solver.rebalanceInventory({
      targetBalancesByAsset: {
        XMR: '400000000000',
        SOL: '1500000000',
      },
      fundingAssets: ['USDC_SOL'],
      dryRun: false,
    });
    assert.equal(reb.ok, true);
    assert.equal(reb.rebalances.length, 2);
    assert.equal(reb.rebalances[0].status, 'executed');
    assert.equal(reb.rebalances[0].asset, 'XMR');
    assert.equal(reb.rebalances[1].status, 'executed');
    assert.equal(reb.rebalances[1].asset, 'SOL');
    assert.ok(liveBalances.XMR >= 400_000_000_000n);
    assert.ok(liveBalances.SOL >= 1_500_000_000n);
  });

  it('routes all 306 asset pairs in browser aggregator (deterministic + live fetch probe) and parses keeper CLI flags', async () => {
    const prices = {
      BTC: 45684.38, LTC: 42.13, XMR: 360.89, ZEC: 679.17, DASH: 29.21,
      SOL: 57.99, ALGO: 0.056, NEAR: 0.99,
      ADA: 0.25, XRP: 1.41, XAH: 0.0155, XLM: 0.163, EVR: 0.1364,
      RLUSD: 1.0, USDC_SOL: 1.0, EURC_SOL: 1.09, USDC_XLM: 1.0, USDC_ALGO: 1.0,
    };
    const assets = Object.keys(prices);
    const getUsdPrice = (a) => prices[a];
    const getDecimals = (a) => BASE_CONFIG.assets[a]?.decimals ?? 6;

    // 1. All 18 x 17 = 306 directed pairs succeed deterministically with pure BigInt
    let pairCount = 0;
    for (const a of assets) {
      for (const b of assets) {
        if (a === b) continue;
        pairCount++;
        const scaleA = 10n ** BigInt(getDecimals(a));
        const amtIn = a === 'BTC' ? scaleA : 1000n * scaleA;
        const res = browserAgg.quoteDeterministicMatrix({
          inputAsset: a,
          outputAsset: b,
          amountInAtomic: amtIn,
          getUsdPrice,
          getDecimals,
        });
        assert.equal(res.ok, true, `Expected deterministic quote for ${a} -> ${b}`);
        assert.ok(res.best.netSolverOutAtomic > 0n, `Zero output for ${a} -> ${b}`);
      }
    }
    assert.equal(pairCount, 306);

    const qEvrZec = browserAgg.quoteDeterministicMatrix({
      inputAsset: 'EVR',
      outputAsset: 'ZEC',
      amountInAtomic: 5_000_000_000n,
      getUsdPrice,
      getDecimals,
    });
    assert.equal(qEvrZec.ok, true);
    assert.ok(qEvrZec.best.netSolverOutAtomic > 0n);

    const qEvrDash = browserAgg.quoteDeterministicMatrix({
      inputAsset: 'EVR',
      outputAsset: 'DASH',
      amountInAtomic: 5_000_000_000n,
      getUsdPrice,
      getDecimals,
    });
    assert.equal(qEvrDash.ok, true);
    assert.ok(qEvrDash.best.netSolverOutAtomic > 0n);

    // 2. Verify realistic 2-leg winners & multi-venue competition
    const qEvrXmr = browserAgg.quoteDeterministicMatrix({
      inputAsset: 'EVR',
      outputAsset: 'XMR',
      amountInAtomic: 5_000_000_000n, // 5000 EVR
      getUsdPrice,
      getDecimals,
    });
    assert.deepEqual(qEvrXmr.best.route, ['EVR', 'XAH', 'XMR']);
    assert.equal(qEvrXmr.best.venue, 'xrpl_dex:XAH+kraken_public_spot');
    assert.ok(qEvrXmr.candidates.length >= 2);

    const qBtcEurc = browserAgg.quoteDeterministicMatrix({
      inputAsset: 'BTC',
      outputAsset: 'EURC_SOL',
      amountInAtomic: 100_000_000n, // 1 BTC
      getUsdPrice,
      getDecimals,
    });
    assert.deepEqual(qBtcEurc.best.route, ['BTC', 'SOL', 'EURC_SOL']);
    assert.equal(qBtcEurc.best.venue, 'thorchain_maya+solana_jupiter');
    assert.ok(qBtcEurc.candidates.length >= 2);

    const qSolUsdc = browserAgg.quoteDeterministicMatrix({
      inputAsset: 'SOL',
      outputAsset: 'USDC_SOL',
      amountInAtomic: 10_000_000_000n, // 10 SOL
      getUsdPrice,
      getDecimals,
    });
    assert.equal(qSolUsdc.best.venue, 'solana_jupiter');
    assert.equal(qSolUsdc.best.hopsCount, 1);

    // 3. Verify opt-in quoteLiveMatrix with mocked fetchImpl (including one failing endpoint!)
    const mockFetch = async (url) => {
      if (url.includes('thorchain/quote/swap')) {
        return { ok: true, json: async () => ({ expected_amount_out: '80000000000' }) }; // 800 SOL in 1e8
      }
      if (url.includes('jup.ag/swap/v1/quote')) {
        return { ok: true, json: async () => ({ outAmount: '42000000000' }) }; // 42,000 EURC_SOL
      }
      if (url.includes('api.kraken.com')) {
        return { ok: false, status: 503, json: async () => ({}) }; // simulate transient outage
      }
      return { ok: false, status: 404, json: async () => ({}) };
    };
    const liveRes = await browserAgg.quoteLiveMatrix({
      inputAsset: 'BTC',
      outputAsset: 'EURC_SOL',
      amountInAtomic: 100_000_000n,
      getDecimals,
      fetchImpl: mockFetch,
      timeoutMs: 2000,
    });
    assert.equal(liveRes.ok, true);
    assert.deepEqual(liveRes.best.route, ['BTC', 'SOL', 'EURC_SOL']);
    assert.equal(liveRes.best.venue, 'thorchain_maya+solana_jupiter');
    assert.ok(liveRes.best.netSolverOutAtomic > 40_000_000_000n);

    // 4. Verify scripts/run-keeper.js CLI parser & env-backed private client wiring
    const parsed = runKeeperCli.parseCli([
      '--solve-rfq',
      '--wallets', 'wallets.json',
      '--auto-source',
      '--auto-rebalance',
      '--withdraw-spot',
      '--poll-upstream',
      '--rebalance-targets', '{"XMR":"500000000000"}',
    ]);
    assert.equal(parsed.solveRfq, true);
    assert.equal(parsed.walletsFile, 'wallets.json');
    assert.equal(parsed.autoSource, true);
    assert.equal(parsed.autoRebalance, true);
    assert.equal(parsed.withdrawSpot, true);
    assert.equal(parsed.pollUpstream, true);
    assert.equal(parsed.rebalanceTargets, '{"XMR":"500000000000"}');

    const envRouter = runKeeperCli.buildDefaultAggregatorRouter(BASE_CONFIG, {
      env: {
        KRAKEN_API_KEY: 'k-key',
        KRAKEN_API_SECRET: Buffer.from('k-sec').toString('base64'),
        BITRUE_API_KEY: 'b-key',
        BITRUE_API_SECRET: 'b-sec',
      },
    });
    const spotV = envRouter.getVenue('kraken_public_spot');
    assert.ok(spotV.krakenClient instanceof KrakenSpotPrivateClient);
    assert.ok(spotV.bitrueClient instanceof BitrueSpotPrivateClient);
  });

  it('validates Zcash (ZIP-243 v4 BLAKE2b-256 + t1/t3/tex1/u1) & Dash (ECDSA P2PKH) direct L1 delivery, GitHub operator update notifications, and delayed-withdrawal regression', async () => {
    // 1. Zcash address validation (t1, t3, ZIP-320 tex1, ZIP-316 u1, bad checksum rejected)
    const zecSolverWallet = zcashDash.deriveZcashTransparentWallet(Buffer.alloc(32, 0x71), { network: 'mainnet' });
    const zecDestWallet = zcashDash.deriveZcashTransparentWallet(Buffer.alloc(32, 0x72), { network: 'mainnet' });
    const zecT3 = zcashDash.encodeBase58Check(Buffer.from([0x1c, 0xbd]), Buffer.alloc(20, 0x22));
    const zecTex1 = zcashDash.encodeBech32Generic('tex', Buffer.alloc(20, 0x33), 'bech32');
    const zecU1 = zcashDash.encodeBech32Generic('u', Buffer.alloc(48, 0x44), 'bech32m');

    assert.equal(zcashDash.isValidZcashAddress(zecSolverWallet.address), true);
    assert.equal(zcashDash.isValidZcashAddress(zecDestWallet.address), true);
    assert.equal(zcashDash.isValidZcashAddress(zecT3), true);
    assert.equal(zcashDash.isValidZcashAddress(zecTex1), true);
    // HIGH-06: ZIP-316 u1... Unified Addresses rejected until F4Jumble TLV transparent-receiver extraction exists
    assert.equal(zcashDash.isValidZcashAddress(zecU1), false);
    assert.equal(isValidChainAddress('ZEC', zecDestWallet.address), true);
    assert.equal(zcashDash.isValidZcashAddress(zecDestWallet.address.slice(0, -1) + (zecDestWallet.address.endsWith('1') ? '2' : '1')), false);

    // 2. Dash address validation (X... P2PKH, 7... P2SH, bad checksum rejected)
    const dashSolverWallet = zcashDash.deriveDashSingleKeyWallet(Buffer.alloc(32, 0x73), { network: 'mainnet' });
    const dashDestWallet = zcashDash.deriveDashSingleKeyWallet(Buffer.alloc(32, 0x74), { network: 'mainnet' });
    const dashP2sh = zcashDash.encodeBase58Check(Buffer.from([0x10]), Buffer.alloc(20, 0x55));

    assert.equal(dashSolverWallet.address.startsWith('X'), true);
    assert.equal(zcashDash.isValidDashAddress(dashSolverWallet.address), true);
    assert.equal(zcashDash.isValidDashAddress(dashP2sh), true);
    assert.equal(isValidChainAddress('DASH', dashDestWallet.address), true);
    assert.equal(zcashDash.isValidDashAddress(dashDestWallet.address.slice(0, -1) + (dashDestWallet.address.endsWith('1') ? '2' : '1')), false);

    // 3. DirectL1DeliveryExecutor + ZcashDashRpcAdapter.verifyDirectDelivery for ZEC & DASH (plus tamper rejection)
    const zecTxs = new Map();
    const dashTxs = new Map();
    const zecServer = await startJsonHttpServer(({ json }) => {
      if (json?.method === 'sendrawtransaction') {
        const rawHex = String(json.params[0]);
        const parsed = zcashDash.parseRawZcashTransparentTx(rawHex);
        zecTxs.set(parsed.txid, { hex: rawHex, confirmations: 8 });
        return { json: { result: parsed.txid, error: null } };
      }
      if (json?.method === 'getrawtransaction') {
        const rec = zecTxs.get(String(json.params[0]).toLowerCase());
        return rec ? { json: { result: rec, error: null } } : { json: { result: null, error: { message: 'not found' } } };
      }
      return { json: { result: null } };
    });
    const dashServer = await startJsonHttpServer(({ json }) => {
      if (json?.method === 'sendrawtransaction') {
        const rawHex = String(json.params[0]);
        const parsed = btc.parseRawBitcoinTx(rawHex);
        dashTxs.set(parsed.txid, { hex: rawHex, confirmations: 4 });
        return { json: { result: parsed.txid, error: null } };
      }
      if (json?.method === 'getrawtransaction') {
        const rec = dashTxs.get(String(json.params[0]).toLowerCase());
        return rec ? { json: { result: rec, error: null } } : { json: { result: null, error: { message: 'not found' } } };
      }
      return { json: { result: null } };
    });

    // 4. Local mock GitHub API + webhook HTTP server for scripts/superdex.js checkGithubUpdate
    const localSha = superdexCli.readLocalGitSha(path.join(__dirname, '..'));
    let mockRemoteSha = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
    const webhookPayloads = [];
    const ghServer = await startJsonHttpServer(({ url, method, json }) => {
      if (method === 'POST' && url === '/webhook') {
        webhookPayloads.push(json);
        return { json: { ok: true } };
      }
      if (url.includes('/commits/main')) {
        return {
          json: {
            sha: mockRemoteSha,
            commit: {
              message: 'feat: ZEC + DASH + one-command launcher',
              committer: { date: '2026-12-19T05:00:00Z' },
            },
          },
        };
      }
      if (url.includes('/releases/latest')) {
        return {
          json: {
            tag_name: 'v1.4.0',
            html_url: 'https://github.com/XRPLNick/superdex/releases/tag/v1.4.0',
          },
        };
      }
      return { status: 404, json: {} };
    });

    try {
      const zecAdapter = new ZcashDashRpcAdapter({ chain: 'ZEC', rpcUrl: zecServer.url });
      const dashAdapter = new ZcashDashRpcAdapter({ chain: 'DASH', rpcUrl: dashServer.url });
      const executor = new DirectL1DeliveryExecutor({
        config: BASE_CONFIG,
        wallets: { ZEC: zecSolverWallet, DASH: dashSolverWallet },
        broadcasters: { ZEC: zecAdapter, DASH: dashAdapter },
      });

      const zecIntentId = 'rfq-zec-1';
      const zecDelivered = await executor.deliver({
        intentId: zecIntentId,
        outputAsset: 'ZEC',
        destChain: 'ZEC',
        destAddr: zecDestWallet.address,
        amountAtomic: 150_000_000n, // 1.5 ZEC
        txParams: {
          utxos: [{ txid: 'aa'.repeat(32), vout: 0, valueSats: 200_000_000n, scriptPubKey: zecSolverWallet.scriptPubKeyHex }],
          feeSats: 10_000n,
        },
      });
      assert.equal(zecDelivered.broadcastRes.ok, true);
      const parsedZec = zcashDash.parseRawZcashTransparentTx(zecDelivered.rawHex);
      assert.equal(parsedZec.isOverwintered, true);
      assert.equal(parsedZec.version, 4);
      assert.equal(parsedZec.opReturns[0].toString('utf8'), buildRfqFillMemo(zecIntentId));

      const zecVerifyOk = await zecAdapter.verifyDirectDelivery({
        id: zecIntentId,
        destChain: 'ZEC',
        outputAsset: 'ZEC',
        destAddr: zecDestWallet.address,
        promisedAmountOut: '150000000',
        deliveryClaim: { txid: zecDelivered.txid },
      }, BASE_CONFIG);
      assert.equal(zecVerifyOk?.verified, true);
      assert.equal(zecVerifyOk.amountAtomic, '150000000');

      // Tamper rejection: wrong intent memo or inflated promised amount must fail
      const zecWrongMemo = await zecAdapter.verifyDirectDelivery({
        id: 'rfq-zec-wrong',
        destChain: 'ZEC',
        outputAsset: 'ZEC',
        destAddr: zecDestWallet.address,
        promisedAmountOut: '150000000',
        deliveryClaim: { txid: zecDelivered.txid },
      }, BASE_CONFIG);
      assert.equal(zecWrongMemo, null);
      const zecShortAmt = await zecAdapter.verifyDirectDelivery({
        id: zecIntentId,
        destChain: 'ZEC',
        outputAsset: 'ZEC',
        destAddr: zecDestWallet.address,
        promisedAmountOut: '160000000',
        deliveryClaim: { txid: zecDelivered.txid },
      }, BASE_CONFIG);
      assert.equal(zecShortAmt, null);

      const dashIntentId = 'rfq-dash-1';
      const dashDelivered = await executor.deliver({
        intentId: dashIntentId,
        outputAsset: 'DASH',
        destChain: 'DASH',
        destAddr: dashDestWallet.address,
        amountAtomic: 500_000_000n, // 5 DASH
        txParams: {
          utxos: [{ txid: 'bb'.repeat(32), vout: 1, valueSats: 800_000_000n, scriptPubKey: dashSolverWallet.scriptPubKeyHex }],
          feeSats: 1_000n,
        },
      });
      assert.equal(dashDelivered.broadcastRes.ok, true);
      const parsedDash = btc.parseRawBitcoinTx(dashDelivered.rawHex);
      assert.equal(parsedDash.opReturns[0].toString('utf8'), buildRfqFillMemo(dashIntentId));

      const dashVerifyOk = await dashAdapter.verifyDirectDelivery({
        id: dashIntentId,
        destChain: 'DASH',
        outputAsset: 'DASH',
        destAddr: dashDestWallet.address,
        promisedAmountOut: '500000000',
        deliveryClaim: { txid: dashDelivered.txid },
      }, BASE_CONFIG);
      assert.equal(dashVerifyOk?.verified, true);
      assert.equal(dashVerifyOk.amountAtomic, '500000000');

      const dashWrongMemo = await dashAdapter.verifyDirectDelivery({
        id: 'rfq-dash-tampered',
        destChain: 'DASH',
        outputAsset: 'DASH',
        destAddr: dashDestWallet.address,
        promisedAmountOut: '500000000',
        deliveryClaim: { txid: dashDelivered.txid },
      }, BASE_CONFIG);
      assert.equal(dashWrongMemo, null);

      // Verify GitHub update check detects update + delivers webhook alert
      const upd1 = await superdexCli.checkGithubUpdate({
        rootDir: path.join(__dirname, '..'),
        repo: 'XRPLNick/superdex',
        branch: 'main',
        apiBase: ghServer.url,
        webhook: `${ghServer.url}/webhook`,
      });
      assert.equal(upd1.upToDate, false);
      assert.equal(upd1.remoteSha, mockRemoteSha);
      assert.equal(upd1.latestRelease?.tagName, 'v1.4.0');
      assert.equal(upd1.webhookDelivered, true);
      assert.equal(webhookPayloads.length, 1);

      // Matching local SHA reports upToDate: true
      if (localSha) {
        mockRemoteSha = localSha;
        const upd2 = await superdexCli.checkGithubUpdate({
          rootDir: path.join(__dirname, '..'),
          repo: 'XRPLNick/superdex',
          branch: 'main',
          apiBase: ghServer.url,
        });
        assert.equal(upd2.upToDate, true);
      }

      // 5. Regression test: deferred UTXO/enote withdrawal in processRound must NOT infinite-loop or duplicate entries
      const xmrWallet = xmr.generateMoneroStandardWallet({ seed32: Buffer.alloc(32, 0x79), network: 'mainnet' });
      const regState = createInitialState(BASE_CONFIG, {
        vaultAddresses: { XMR: xmrWallet.address },
      });
      regState.vaultTotals.XMR = '5000000000000';
      regState.delayedWithdrawals.push({
        id: 'delay-xmr-reg-1',
        asset: 'XMR',
        destChain: 'XMR',
        destAddr: xmrWallet.address,
        amount: '1000000000000', // no available xmrOutputs in vault -> selectXmrOutputsForPayout fails
        reason: 'insufficient_xmr_outputs',
        trader: 'trader-reg',
        queuedAtMs: 1_797_660_000_000,
      });
      const rReg1 = processRound(regState, BASE_CONFIG, {
        lclSeqNo: 2,
        timestampMs: 1_797_660_004_000,
        observations: [],
        userInputs: [],
      });
      assert.equal(rReg1.state.delayedWithdrawals.length, 1);
      assert.equal(rReg1.state.delayedWithdrawals[0].id, 'delay-xmr-reg-1');

      const rReg2 = processRound(rReg1.state, BASE_CONFIG, {
        lclSeqNo: 3,
        timestampMs: 1_797_660_008_000,
        observations: [],
        userInputs: [],
      });
      assert.equal(rReg2.state.delayedWithdrawals.length, 1);
      assert.equal(rReg2.state.delayedWithdrawals[0].id, 'delay-xmr-reg-1');
    } finally {
      await Promise.all([zecServer.close(), dashServer.close(), ghServer.close()]);
    }
  });

  it('supports atomic Xahau Remit (XLS-55d) wallet activation, +ACT memos, solver Remit delivery & verifyDirectDelivery', async () => {
    const { parseSuperDexMemo, buildRfqFillMemo } = require('../src/core/vaults');
    const { buildRfqMemo, buildSwapMemo } = require('../sdk/superdex-client');
    const browserAgg = require('../sdk/aggregator-browser');

    const destAddr = 'rav1YoqiMGQhhSKAKDEPoqbDHkNoFYNJPL';
    const evrIssuer = BASE_CONFIG.assets.EVR.issuer;

    // 1. +ACT memo round-trip & non-XAH rejection
    const rfqMemo = buildRfqMemo({
      outputAsset: 'EVR',
      destChain: 'XAH',
      destAddr,
      minOutAtomic: '500000',
      activateXahAccount: true,
    });
    assert.ok(rfqMemo.includes(':EVR+ACT:XAH:'));
    const parsedRfq = parseSuperDexMemo(rfqMemo);
    assert.equal(parsedRfq.action, 'RFQ');
    assert.equal(parsedRfq.outAsset, 'EVR');
    assert.equal(parsedRfq.activateXahAccount, true);

    const swapMemo = buildSwapMemo({
      outputAsset: 'EVR',
      destChain: 'XAH',
      destAddr,
      minOutAtomic: '500000',
      activateXahAccount: true,
    });
    assert.ok(swapMemo.includes(':EVR+ACT:XAH:'));
    const parsedSwap = parseSuperDexMemo(swapMemo);
    assert.equal(parsedSwap.action, 'SWAP');
    assert.equal(parsedSwap.outAsset, 'EVR');
    assert.equal(parsedSwap.activateXahAccount, true);

    // +ACT must be rejected on non-XAH chains
    assert.equal(parseSuperDexMemo(`SDEX1:RFQ:XRP+ACT:XRP:${destAddr}:1000`), null);
    assert.throws(() => buildRfqMemo({ outputAsset: 'XRP', destChain: 'XRP', destAddr, minOutAtomic: '1000', activateXahAccount: true }));

    // 2. Xahau Remit (XLS-55d) codec + DirectL1DeliveryExecutor + XrplRpcAdapter.verifyDirectDelivery
    const seed = txCodecs.encodeXrplEd25519Seed(Buffer.alloc(16, 0x44));
    const kp = txCodecs.deriveXrplKeypairFromSecret(seed);
    const exec = new DirectL1DeliveryExecutor({
      config: BASE_CONFIG,
      wallets: { XAH: { address: kp.account, seed } },
    });
    const intentId = 'rfq-remit-test-1';
    const built = exec.buildSignedDeliveryTx({
      intentId,
      outputAsset: 'EVR',
      destChain: 'XAH',
      destAddr,
      amountAtomic: 1_250_000n,
      activateXahAccount: true,
      txParams: { sequence: 7, starterXahDrops: '1500000', feeDrops: '205000', networkId: 21337 },
    });
    assert.equal(built.txType, 'Remit');
    assert.equal(built.txid.length, 64);
    assert.ok(built.rawHex.length > 200);

    // Verify extractDeliveredAmount + XrplRpcAdapter.verifyDirectDelivery on multi-asset Remit [XAH, EVR]
    const mockRemitTx = txCodecs.buildXahauRemit({
      account: kp.account,
      destination: destAddr,
      amounts: ['1500000', { currency: 'EVR', issuer: evrIssuer, value: '1.25' }],
      feeDrops: '205000',
      sequence: 7,
      networkId: 21337,
      memoText: buildRfqFillMemo(intentId),
    });
    const xahServer = await startJsonHttpServer(({ json }) => {
      if (json?.method === 'tx') {
        return {
          json: {
            result: {
              validated: true,
              tx_json: mockRemitTx,
              meta: { TransactionResult: 'tesSUCCESS' },
            },
          },
        };
      }
      return { json: { result: { status: 'error' } } };
    });
    try {
      const adapter = new XrplRpcAdapter({ chain: 'XAH', rpcUrl: xahServer.url, vaultAccount: kp.account, config: BASE_CONFIG });
      const v = await adapter.verifyDirectDelivery({
        id: intentId,
        outputAsset: 'EVR',
        destChain: 'XAH',
        destAddr,
        promisedAmountOut: '1250000',
        minAmountOut: '1200000',
        deliveryClaim: { txid: built.txid, vout: 0 },
      }, BASE_CONFIG);
      assert.equal(v?.verified, true);
      assert.equal(v?.amountAtomic, '1250000');

      // Wrong issuer must fail verification
      const badIssuer = await adapter.verifyDirectDelivery({
        id: intentId,
        outputAsset: 'RLUSD',
        destChain: 'XAH',
        destAddr,
        promisedAmountOut: '100',
        minAmountOut: '100',
        deliveryClaim: { txid: built.txid, vout: 0 },
      }, BASE_CONFIG);
      assert.equal(badIssuer, null);
    } finally {
      await xahServer.close();
    }

    // 3. Browser aggregator Xahau activation bundle math
    const aggRes = browserAgg.quoteDeterministicMatrix({
      inputAsset: 'XMR',
      outputAsset: 'EVR',
      amountInAtomic: 100_000_000_000n, // 0.10 XMR (~$36 -> ~260 EVR, covers 1.70 XAH activation easily)
      getUsdPrice: (a) => ({ XMR: 360, EVR: 0.14, XAH: 0.032, RLUSD: 1, XRP: 0.77, BTC: 45000, SOL: 58, USDC_SOL: 1 }[a] || 1),
      activateXahWallet: true,
    });
    assert.equal(aggRes.ok, true);
    assert.equal(aggRes.xahActivationBundle?.enabled, true);
    assert.equal(aggRes.xahActivationBundle?.protocol, 'XLS-55d Remit');
    assert.equal(aggRes.xahActivationBundle?.totalXah, '1.70');
    assert.equal(aggRes.xahActivationBundle?.coversActivation, true);
    assert.ok(BigInt(aggRes.xahActivationBundle.netEvrAfterActivationAtomic) > 0n);
  });

  it('executes web/superdex-browser.js in a Buffer-free VM (Xahau Remit, Monero RingCT v2 & HotPocket 0.6.x handshake)', async () => {
    const vm = require('vm');
    const { buildWebBundle } = require('../scripts/build-web');
    const built = buildWebBundle({ rootDir: path.join(__dirname, '..') });
    const bundleCode = fs.readFileSync(built.outFile, 'utf8');

    const ctx = vm.createContext({
      TextEncoder,
      TextDecoder,
      Uint8Array,
      ArrayBuffer,
      DataView,
      BigInt,
      Math,
      Number,
      String,
      Boolean,
      Object,
      Array,
      Map,
      Set,
      RegExp,
      Error,
      RangeError,
      TypeError,
      JSON,
      Promise,
      Date,
      setTimeout,
      clearTimeout,
      crypto: { getRandomValues: (arr) => crypto.randomFillSync(arr) },
      Buffer: undefined,
    });
    vm.runInContext(bundleCode, ctx);
    const sdk = ctx.SuperDexSDK;

    // 1. Xahau Payment & Remit signing without Node Buffer
    const seed = sdk.txCodecs.encodeXrplEd25519Seed();
    const kp = sdk.txCodecs.deriveXrplKeypairFromSecret(seed);
    const remitTx = sdk.txCodecs.buildXahauRemit({
      account: kp.account,
      destination: 'rav1YoqiMGQhhSKAKDEPoqbDHkNoFYNJPL',
      amounts: ['100', { currency: 'EVR', issuer: BASE_CONFIG.assets.EVR.issuer, value: '0.000512' }],
      feeDrops: '50',
      sequence: 2,
      networkId: 21337,
      memoText: 'SDEX1:FILL:rfq-vm-1',
    });
    const signedRemit = sdk.txCodecs.signXrplSingleSigAny(remitTx, seed);
    assert.equal(signedRemit.tx.TransactionType, 'Remit');
    assert.equal(signedRemit.txHash.length, 64);

    // 2. Monero 16-member RingCT v2 + Bulletproofs+ signing inside Buffer-free VM, verified by Node monero verifier
    const xmrW = xmr.generateMoneroStandardWallet({ seed32: Buffer.alloc(32, 0x51), network: 'mainnet' });
    const xmrDest = xmr.generateMoneroStandardWallet({ seed32: Buffer.alloc(32, 0x52), network: 'mainnet' });
    const testInp = buildTestMoneroInputForWallet(xmrW, 2_000_000_000n);
    const sortedRing = [...testInp.ring].sort((a, b) => (BigInt(a.globalIndex) < BigInt(b.globalIndex) ? -1 : 1));
    const signedXmr = sdk.monero.signSingleKeyMoneroRingCtTx({
      inputs: [{ ...testInp, ring: sortedRing }],
      outputs: [
        { address: xmrDest.address, amountPiconero: 500_000_000n, isChange: false },
        { address: xmrW.address, amountPiconero: 1_440_000_000n, isChange: true },
      ],
      feePiconero: 60_000_000n,
      spendPrivKey: xmrW.spendPrivHex,
      viewPrivKey: xmrW.viewPrivHex,
      network: 'mainnet',
    });
    assert.equal(signedXmr.txid.length, 64);
    const verified = xmr.verifyMoneroRingCtTx({ rawTxOrParsed: signedXmr.rawHex, inputRings: [sortedRing] });
    assert.equal(verified.ok, true, `Browser VM RingCT v2 failed verification: ${verified.error}`);

    // 3. HotPocket 0.6.x Ed25519 WebSocket handshake (read + consensus write)
    const srvPriv = Buffer.alloc(32, 0x99);
    const srvPub = Buffer.from(ed25519.getPublicKey(Uint8Array.from(srvPriv)));
    const srvPubHp = `ed${srvPub.toString('hex')}`;

    class MockHpWebSocket {
      constructor(url) {
        this.url = url;
        this.challenge = 'hp_chal_test_0001';
        this.contractId = 'cid-1';
        this.contractVersion = '0.1';
        setTimeout(() => {
          if (this.onmessage) {
            this.onmessage({
              data: new TextEncoder().encode(JSON.stringify({
                type: 'user_challenge',
                hp_version: '0.6.5',
                contract_id: this.contractId,
                contract_version: this.contractVersion,
                challenge: this.challenge,
              })),
            });
          }
        }, 5);
      }
      send(raw) {
        const text = typeof raw === 'string' ? raw : new TextDecoder().decode(raw);
        const m = JSON.parse(text);
        if (m.type === 'user_challenge_response') {
          const clientPub = Buffer.from(String(m.pubkey).slice(2), 'hex');
          assert.equal(ed25519.verify(Buffer.from(m.sig, 'hex'), Buffer.from(this.challenge, 'utf8'), clientPub), true);
          const srvSig = Buffer.from(ed25519.sign(Buffer.from(m.server_challenge + this.contractId + this.contractVersion, 'utf8'), srvPriv)).toString('hex');
          setTimeout(() => this.onmessage({
            data: new TextEncoder().encode(JSON.stringify({
              type: 'server_challenge_response',
              pubkey: srvPubHp,
              sig: srvSig,
              unl: [srvPubHp],
            })),
          }), 5);
        } else if (m.type === 'contract_read_request') {
          setTimeout(() => this.onmessage({
            data: new TextEncoder().encode(JSON.stringify({
              type: 'contract_read_response',
              reply_for: m.id,
              content: JSON.stringify({ ok: true, type: 'status', lastRound: 42 }),
            })),
          }), 5);
        } else if (m.type === 'lcl') {
          setTimeout(() => this.onmessage({
            data: new TextEncoder().encode(JSON.stringify({ type: 'lcl_response', ledger_seq_no: 42 })),
          }), 5);
        } else if (m.type === 'contract_input') {
          setTimeout(() => this.onmessage({
            data: new TextEncoder().encode(JSON.stringify({
              type: 'contract_output',
              ledger_seq_no: 43,
              outputs: [JSON.stringify({ ok: true, outputs: [{ type: 'deposit_intent_registered', chain: 'XMR', depositAddress: '8MockSubaddr', subaddrMinor: 1 }] })],
            })),
          }), 5);
        }
      }
      close() {}
    }

    const qClient = new sdk.client.SuperDexQuorumClient({
      endpoints: ['wss://mock-hp-node:8081'],
      quorumThreshold: 1,
      timeoutMs: 3000,
      WebSocketImpl: MockHpWebSocket,
    });
    const readRes = await qClient.queryReadQuorum({ type: 'status' });
    assert.equal(readRes.ok, true);
    assert.equal(readRes.value.lastRound, 42);

    const id = sdk.client.generateTraderIdentity();
    const writeRes = await qClient.submitSignedAction({ action: 'register_deposit_intent', chain: 'XMR', memo: 'SDEX1:CREDIT:t1', nonce: 1 }, id.secretKeyHex);
    assert.equal(writeRes.ok, true);
    assert.equal(writeRes.accepted[0].response.outputs[0].depositAddress, '8MockSubaddr');
  });

  it('serves all-in-one Evernode web daemon with strict SHA-256 /operator auth gate and zero secret leakage', async () => {
    const { createSashimonoWebServer, sha256Hex } = require('../deploy/sashimono-web-daemon');
    const { buildSashimonoBundle } = require('../deploy/testnet/sashimono-bundle');

    const opToken = crypto.randomBytes(32).toString('hex');
    const opTokenSha = sha256Hex(opToken);
    const rootDir = path.join(__dirname, '..');

    const srv = createSashimonoWebServer({
      webDir: path.join(rootDir, 'web'),
      operatorTokenSha256: opTokenSha,
      clusterWebMeta: {
        version: '0.1.0',
        commitSha: '1111111111111111111111111111111111111111',
        repo: 'XRPLNick/superdex',
        branch: 'main',
        mode: 'evernode',
        clusterId: 'superdex-test-web',
        quorumThreshold: 2,
        endpoints: ['wss://v1.example:8081', 'wss://v2.example:8081'],
        operatorTokenSha256: opTokenSha,
        operatorToken: opToken, // must NEVER leak on /superdex-meta.json!
      },
    });
    const { port } = await srv.listen(0, '127.0.0.1');
    const base = `http://127.0.0.1:${port}`;
    try {
      // 1. Public index.html -> 200
      const idx = await httpRequest(`${base}/`, { method: 'GET' });
      assert.equal(idx.statusCode, 200);
      assert.ok(idx.text.includes('SuperDex'));

      // 2. /superdex-meta.json -> 200, ZERO operatorToken or operatorTokenSha256 leakage
      const meta = await httpRequest(`${base}/superdex-meta.json`, { method: 'GET' });
      assert.equal(meta.statusCode, 200);
      assert.equal(meta.text.includes(opToken), false);
      assert.equal(meta.text.includes(opTokenSha), false);
      const metaObj = JSON.parse(meta.text);
      assert.equal(metaObj.endpoints.length, 2);

      // 3. /operator & /api/operator/overview unauthenticated -> 401
      const unauthOp = await httpRequest(`${base}/operator`, { method: 'GET' });
      assert.equal(unauthOp.statusCode, 401);
      const unauthApi = await httpRequest(`${base}/api/operator/overview`, { method: 'GET' });
      assert.equal(unauthApi.statusCode, 401);

      // 4. /operator?token=<valid> -> 302 redirect + HttpOnly; SameSite=Strict cookie
      const loginRes = await new Promise((resolve, reject) => {
        http.get(`${base}/operator?token=${opToken}`, (r) => {
          r.resume();
          resolve({ statusCode: r.statusCode, headers: r.headers });
        }).on('error', reject);
      });
      assert.equal(loginRes.statusCode, 302);
      assert.equal(loginRes.headers.location, '/operator');
      const setCookie = Array.isArray(loginRes.headers['set-cookie'])
        ? loginRes.headers['set-cookie'].join('; ')
        : String(loginRes.headers['set-cookie'] || '');
      assert.ok(setCookie.includes('HttpOnly'));
      assert.ok(setCookie.includes('SameSite=Strict'));
      const cookiePair = setCookie.split(';')[0];

      // 5. Authenticated /operator & /api/operator/overview -> 200
      const authedOp = await httpRequest(`${base}/operator`, { method: 'GET', headers: { Cookie: cookiePair } });
      assert.equal(authedOp.statusCode, 200);
      assert.ok(authedOp.text.includes('SuperDex Private Operator Dashboard'));

      const authedApi = await httpRequest(`${base}/api/operator/overview`, { method: 'GET', headers: { Cookie: cookiePair } });
      assert.equal(authedApi.statusCode, 200);
      const overview = JSON.parse(authedApi.text);
      assert.equal(overview.ok, true);
      assert.equal(overview.clusterId, 'superdex-test-web');

      // 6. All-in-one Sashimono bundle packs .superdex-web/** and strips plaintext operatorToken
      const tmpOut = path.join(os.tmpdir(), `sdex-web-zip-${Date.now()}`);
      const z = buildSashimonoBundle({
        rootDir,
        outDir: tmpOut,
        outZipPath: path.join(tmpOut, 'bundle.zip'),
        includeWebTerminal: true,
        clusterWebMeta: { clusterId: 'superdex-test-web', operatorTokenSha256: opTokenSha, operatorToken: opToken },
      });
      assert.ok(z.zipBuffer.includes(Buffer.from('.superdex-web/sashimono-web-daemon.js')));
      assert.ok(z.zipBuffer.includes(Buffer.from('.superdex-web/web/operator.html')));
      assert.equal(z.zipBuffer.includes(Buffer.from(opToken)), false);
      fs.rmSync(tmpOut, { recursive: true, force: true });
    } finally {
      await srv.close();
    }
  });

  it('generates ISO/IEC 18004 SVG QR codes (v1..v12) offline and resolves generalized solver wallets + xahaud Remit defaults', () => {
    const qrMod = require('../sdk/qrcode-svg');
    const { resolveSolverWallets } = require('../sdk/keeper');

    // 1. Short payload -> Version 1 (21x21)
    const m1 = qrMod.encodeQrMatrix('r43QTXAFEkZM5vo72yTm6iA2i1ENMg26DH');
    assert.ok(m1.version >= 2 && m1.size === m1.version * 4 + 17);
    // Verify all three 7x7 finder corners (top-left, top-right, bottom-left center dark)
    assert.equal(m1.modules[3][3], 1);
    assert.equal(m1.modules[3][m1.size - 4], 1);
    assert.equal(m1.modules[m1.size - 4][3], 1);
    // Dark module invariant at (dim - 8, 8)
    assert.equal(m1.modules[m1.size - 8][8], 1);

    // 2. Full 95-char Monero stealth 8... URI + full SDEX1 Xahau memo URI -> valid crisp SVG
    const xmrUri = 'monero:8C95vA4mGL9Q6auYe6YnwuWop53kM5hhU1PCtgGX25PuiD49DojrM2b5jfiKvjyDk3U5jaPYQ1Ymv5fz6c9k7XvgG1847yh?tx_amount=0.00016';
    const xmrSvg = qrMod.renderQrSvg(xmrUri, { size: 152 });
    assert.ok(xmrSvg.startsWith('<svg xmlns="http://www.w3.org/2000/svg"'));
    assert.ok(xmrSvg.includes('shape-rendering="crispEdges"'));
    assert.ok(xmrSvg.includes('<path d="M'));

    const longMemoUri = 'xrpl:rsCbmjKCT4wcn7owXQxf4c4EQ2XQ8KGnME?amount=0.005&currency=EVR&issuer=rEvernodee8dJLaFsujS6q1EiXvZYmHXr8&memo=SDEX1:SWAP:XMR:XMR:8C95vA4mGL9Q6auYe6YnwuWop53kM5hhU1PCtgGX25PuiD49DojrM2b5jfiKvjyDk3U5jaPYQ1Ymv5fz6c9k7XvgG1847yh:100';
    const mLong = qrMod.encodeQrMatrix(longMemoUri);
    assert.ok(mLong.version >= 8 && mLong.version <= 12);
    assert.ok(qrMod.renderQrSvg(longMemoUri).includes('<path d="M'));

    // 3. Generalized wallets.mainnet.json normalization & xahaud-calibrated Remit defaults (0.50 XAH starter gas + 200 drops fee)
    const norm = resolveSolverWallets({
      tenant: { address: 'rTenant111111111111111111111111111', seed: 'sEdTest' },
      trader: { XMR: { address: '49uvug...', spendPrivHex: 'aa'.repeat(32) } },
    });
    assert.equal(norm.XAH.address, 'rTenant111111111111111111111111111');
    assert.equal(norm.EVR.address, 'rTenant111111111111111111111111111');
    assert.equal(norm.XMR.address, '49uvug...');

    const seed = txCodecs.encodeXrplEd25519Seed(Buffer.alloc(16, 0x33));
    const kp = txCodecs.deriveXrplKeypairFromSecret(seed);
    const exec = new DirectL1DeliveryExecutor({
      config: BASE_CONFIG,
      wallets: { tenant: { address: kp.account, seed } },
    });
    const remitBuilt = exec.buildSignedDeliveryTx({
      intentId: 'rfq-remit-default-1',
      outputAsset: 'EVR',
      destChain: 'XAH',
      destAddr: 'rav1YoqiMGQhhSKAKDEPoqbDHkNoFYNJPL',
      amountAtomic: 25_000n,
      activateXahAccount: true,
      txParams: { sequence: 11 },
    });
    assert.equal(remitBuilt.txType, 'Remit');
    assert.equal(remitBuilt.txid.length, 64);
    // Fee=200 drops (0x40000000000000C8) & Amounts[0]=500000 drops (0x400000000007A120) encoded in canonical binary hex
    assert.ok(remitBuilt.rawHex.toUpperCase().includes('40000000000000C8'));
    assert.ok(remitBuilt.rawHex.toUpperCase().includes('400000000007A120'));
  });

  it('defaults to 7-of-10 production BFT quorum, supports 5-of-7/4-of-5/3-of-4/2-of-2 profiles & evaluates ASN fault-tolerance posture', () => {
    const { resolveQuorumProfile, computeQuorumSecurityPosture } = require('../deploy/mainnet/spinup-evernode');
    const { parseSuperdexCli } = require('../scripts/superdex');

    // Default production profile is 7-of-10 (f=3 fault tolerance, 7-ASN collusion bound)
    const defProf = resolveQuorumProfile();
    assert.equal(defProf.profile, 'production');
    assert.equal(defProf.clusterSize, 10);
    assert.equal(defProf.quorumThreshold, 7);
    assert.equal(defProf.hpThresholdPct, 70);

    // Sovereign 5-of-7 (f=2), Compact 4-of-5 (f=1), Standard 3-of-4 (f=1), Canary 2-of-2 (f=0)
    const sov = resolveQuorumProfile({ quorumProfile: 'sovereign' });
    assert.equal(sov.clusterSize, 7);
    assert.equal(sov.quorumThreshold, 5);
    const cmp = resolveQuorumProfile({ quorumProfile: 'compact' });
    assert.equal(cmp.clusterSize, 5);
    assert.equal(cmp.quorumThreshold, 4);
    const std = resolveQuorumProfile({ quorumProfile: 'standard' });
    assert.equal(std.clusterSize, 4);
    assert.equal(std.quorumThreshold, 3);
    const can = resolveQuorumProfile({ quorumProfile: 'canary' });
    assert.equal(can.clusterSize, 2);
    assert.equal(can.quorumThreshold, 2);

    // Explicit replicas up to 15 (e.g. 10 -> 7-of-10, 15 -> 11-of-15)
    const r10 = resolveQuorumProfile({ replicas: 10 });
    assert.equal(r10.clusterSize, 10);
    assert.equal(r10.quorumThreshold, 7);
    const r15 = resolveQuorumProfile({ replicas: 15 });
    assert.equal(r15.clusterSize, 15);
    assert.equal(r15.quorumThreshold, 11);

    // Security posture distinguishes canary (0 crash tolerance) from 5-of-7 (f=2) & 7-of-10 (f=3)
    const pCanary = computeQuorumSecurityPosture({
      quorumSize: 2,
      quorumThreshold: 2,
      nodes: [{ asn: 'AS7018' }, { asn: 'AS701' }],
    });
    assert.equal(pCanary.productionGrade, false);
    assert.equal(pCanary.crashFaultTolerance, 0);
    assert.equal(pCanary.byzantineFaultTolerance, 0);
    assert.ok(pCanary.recommendation.includes('7-of-10'));

    const pSov = computeQuorumSecurityPosture({
      quorumSize: 7,
      quorumThreshold: 5,
      nodes: Array.from({ length: 7 }, (_, i) => ({ asn: `AS${i + 1}` })),
    });
    assert.equal(pSov.productionGrade, true);
    assert.equal(pSov.byzantineFaultTolerance, 2);
    assert.equal(pSov.crashFaultTolerance, 2);

    const pProd = computeQuorumSecurityPosture({
      quorumSize: 10,
      quorumThreshold: 7,
      nodes: Array.from({ length: 10 }, (_, i) => ({ asn: `AS${i + 1}` })),
    });
    assert.equal(pProd.productionGrade, true);
    assert.equal(pProd.tier, 'production');
    assert.equal(pProd.crashFaultTolerance, 3);
    assert.equal(pProd.byzantineFaultTolerance, 3);
    assert.equal(pProd.uniqueAsns, 10);

    // CLI parses --quorum-profile & --federation-peers cleanly
    const cli = parseSuperdexCli([
      'up', '--mode', 'evernode', '--quorum-profile', 'production',
      '--federation-peers', 'https://a.evernode.info:34231,https://b.evernode.info:30333',
    ]);
    assert.equal(cli.quorumProfile, 'production');
    assert.equal(cli.replicas, null);
    assert.deepEqual(cli.federationPeers, ['https://a.evernode.info:34231', 'https://b.evernode.info:30333']);
  });

  it('supports contract Shared Solver Federation: register_solver, competitive RFQ outbidding with bond refund, and solver_federation read query', () => {
    const { generateTraderIdentity, signSuperDexAction } = require('../sdk/superdex-client');
    const { handleReadRequest } = require('../src/hp-runtime');
    const cfg = {
      ...BASE_CONFIG,
      rfqAuctionWindowRounds: 3,
      rfqMinOutbidBps: 50, // 0.50% minimum price improvement
      rfqSolverBondAtomic: '1000',
      rfqSolverBondAsset: 'EVR',
    };
    const trader = generateTraderIdentity();
    const solverA = generateTraderIdentity();
    const solverB = generateTraderIdentity();
    const destSeed = txCodecs.encodeXrplEd25519Seed(Buffer.alloc(16, 0x44));
    const destAddr = txCodecs.deriveXrplKeypairFromSecret(destSeed).account;

    let state = createInitialState(cfg);
    state.balances[trader.traderId] = { EVR: '100000' };
    state.balances[solverA.traderId] = { EVR: '5000' };
    state.balances[solverB.traderId] = { EVR: '5000' };

    // Round 1: Both solvers register + trader opens RFQ intent
    const r1 = processRound(state, cfg, {
      lclSeqNo: 1,
      timestampMs: 1_700_000_001_000,
      userInputs: [
        signSuperDexAction({
          action: 'register_solver',
          label: 'alpha-solver',
          supportedAssets: ['EVR', 'XAH', 'XMR'],
          venues: ['xrpl_dex:XAH', 'kraken'],
          minEdgeBps: 10,
          nonce: 1,
        }, solverA.secretKeyHex),
        signSuperDexAction({
          action: 'register_solver',
          label: 'beta-solver',
          supportedAssets: ['EVR', 'XAH'],
          venues: ['xrpl_dex:XAH'],
          minEdgeBps: 5,
          nonce: 1,
        }, solverB.secretKeyHex),
        signSuperDexAction({
          action: 'create_rfq_intent',
          inputAsset: 'EVR',
          amountIn: '50000',
          outputAsset: 'XAH',
          destChain: 'XAH',
          destAddr,
          minAmountOut: '100000',
          nonce: 1,
        }, trader.secretKeyHex),
      ],
    });
    state = r1.state;
    const created = r1.outputs.find((o) => o.type === 'rfq_intent_created');
    assert.ok(created && created.intentId);

    // Round 2: Solver A locks at minAmountOut (100,000); bond (1,000 EVR) debited
    const r2 = processRound(state, cfg, {
      lclSeqNo: 2,
      timestampMs: 1_700_000_002_000,
      userInputs: [
        signSuperDexAction({
          action: 'lock_rfq_intent',
          intentId: created.intentId,
          promisedAmountOut: '100000',
          nonce: 2,
        }, solverA.secretKeyHex),
      ],
    });
    state = r2.state;
    assert.equal(state.rfqIntents[created.intentId].winningSolver, solverA.traderId);
    assert.equal(state.rfqIntents[created.intentId].auctionEndsAtRound, 5);
    assert.equal(state.balances[solverA.traderId].EVR, '4000');

    // Round 3: Solver B tries weak outbid (+10 bps < 50 bps) -> rejected; then valid outbid (+100 bps = 101,000) -> wins & refunds Solver A bond!
    const r3 = processRound(state, cfg, {
      lclSeqNo: 3,
      timestampMs: 1_700_000_003_000,
      userInputs: [
        signSuperDexAction({
          action: 'bid_rfq_intent',
          intentId: created.intentId,
          promisedAmountOut: '100100',
          nonce: 2,
        }, solverB.secretKeyHex),
        signSuperDexAction({
          action: 'bid_rfq_intent',
          intentId: created.intentId,
          promisedAmountOut: '101000',
          nonce: 3,
        }, solverB.secretKeyHex),
      ],
    });
    state = r3.state;
    assert.ok(r3.outputs.some((o) => o.type === 'action_rejected' && /bid_below_min_outbid_increment/.test(o.error)));
    const outbidEvt = r3.outputs.find((o) => o.type === 'rfq_intent_outbid');
    assert.ok(outbidEvt);
    assert.equal(outbidEvt.previousSolver, solverA.traderId);
    assert.equal(outbidEvt.solver, solverB.traderId);
    assert.equal(outbidEvt.promisedAmountOut, '101000');
    assert.equal(state.rfqIntents[created.intentId].winningSolver, solverB.traderId);
    assert.equal(state.rfqIntents[created.intentId].bidCount, 2);
    // Solver A bond fully refunded; Solver B bond locked
    assert.equal(state.balances[solverA.traderId].EVR, '5000');
    assert.equal(state.balances[solverB.traderId].EVR, '4000');

    // Readonly `solver_federation` query exposes registered solvers & outbid counters
    const fedQuery = handleReadRequest(state, cfg, { type: 'solver_federation' });
    assert.equal(fedQuery.ok, true);
    assert.equal(fedQuery.rfqAuctionWindowRounds, 3);
    assert.equal(fedQuery.solvers.length, 2);
    const recB = fedQuery.solvers.find((s) => s.solverId === solverB.traderId);
    assert.equal(recB.totalOutbidImprovements, 1);
  });

  it('serves federation RFQ discovery, Ed25519-verified solver announcements, Railway telemetry & executes FederatedSolverMesh end-to-end', async () => {
    const os = require('os');
    const fs = require('fs');
    const path = require('path');
    const crypto = require('crypto');
    const { createSashimonoWebServer, sha256Hex } = require('../deploy/sashimono-web-daemon');
    const { generateTraderIdentity } = require('../sdk/superdex-client');
    const { FederatedSolverMesh, signFederationAnnouncement } = require('../sdk/keeper');
    const { httpRequest } = require('../src/bridge/rpc-adapters');

    const rootDir = path.resolve(__dirname, '..');
    const tmpDir = path.join(os.tmpdir(), `sdex-fed-test-${Date.now()}`);
    fs.mkdirSync(tmpDir, { recursive: true });

    const opToken = crypto.randomBytes(32).toString('hex');
    const solverId = generateTraderIdentity();
    const destSeed = txCodecs.encodeXrplEd25519Seed(Buffer.alloc(16, 0x55));
    const destAddr = txCodecs.deriveXrplKeypairFromSecret(destSeed).account;
    const solverPayoutSeed = txCodecs.encodeXrplEd25519Seed(Buffer.alloc(16, 0x66));
    const solverPayoutAddr = txCodecs.deriveXrplKeypairFromSecret(solverPayoutSeed).account;
    const stateFile = path.join(tmpDir, 'state.json');

    const remoteIntent = {
      id: 'rfq-fed-1',
      status: 'open',
      trader: 'sdex_trader001',
      inputAsset: 'EVR',
      inputChain: 'XAH',
      amountIn: '100000',
      outputAsset: 'XAH',
      destChain: 'XAH',
      destAddr,
      minAmountOut: '200000',
      activateXahAccount: false,
      createdRound: 12,
      expiresAtRound: 200,
      winningSolver: null,
      promisedAmountOut: null,
    };
    fs.writeFileSync(stateFile, JSON.stringify({
      clusterId: 'superdex-remote-4of5',
      lastRound: 12,
      clusterLocked: true,
      rfqIntents: { [remoteIntent.id]: remoteIntent },
      solverRegistry: {},
      treasuryBalances: { EVR: '500' },
    }));

    const srv = createSashimonoWebServer({
      webDir: path.join(rootDir, 'web'),
      stateFile,
      operatorTokenSha256: sha256Hex(opToken),
      clusterWebMeta: {
        clusterId: 'superdex-remote-4of5',
        codeHash: 'aa'.repeat(32),
        mode: 'evernode',
        quorumSize: 5,
        quorumThreshold: 4,
        feeBps: 25,
        endpoints: [
          'wss://v1.example.org:34221',
          'wss://v2.example.org:34221',
          'wss://v3.example.org:34221',
          'wss://v4.example.org:34221',
          'wss://v5.example.org:34221',
        ],
        nodes: [
          { index: 1, domain: 'v1.example.org', asn: 'AS1', country: 'US', evrPanelVersion: '3.1', wsUrl: 'wss://v1.example.org:34221', webUrl: 'https://v1.example.org:34231', expiryMoment: 26500 },
          { index: 2, domain: 'v2.example.org', asn: 'AS2', country: 'DE', evrPanelVersion: '3.1', wsUrl: 'wss://v2.example.org:34221', webUrl: 'https://v2.example.org:34231', expiryMoment: 26500 },
          { index: 3, domain: 'v3.example.org', asn: 'AS3', country: 'NL', evrPanelVersion: '3.1', wsUrl: 'wss://v3.example.org:34221', webUrl: 'https://v3.example.org:34231', expiryMoment: 26500 },
          { index: 4, domain: 'v4.example.org', asn: 'AS4', country: 'SG', evrPanelVersion: '3.1', wsUrl: 'wss://v4.example.org:34221', webUrl: 'https://v4.example.org:34231', expiryMoment: 26500 },
          { index: 5, domain: 'v5.example.org', asn: 'AS5', country: 'CA', evrPanelVersion: '3.1', wsUrl: 'wss://v5.example.org:34221', webUrl: 'https://v5.example.org:34231', expiryMoment: 26500 },
        ],
      },
    });
    const info = await srv.listen(0, '127.0.0.1');
    const base = `http://127.0.0.1:${info.port}`;

    try {
      // 1. Public /api/federation/rfqs returns open intents without secrets
      const rfqFeed = await httpRequest(`${base}/api/federation/rfqs`, { method: 'GET' });
      assert.equal(rfqFeed.statusCode, 200);
      assert.equal(rfqFeed.text.includes(opToken), false);
      const feedJson = JSON.parse(rfqFeed.text);
      assert.equal(feedJson.quorumThreshold, 4);
      assert.equal(feedJson.openIntents.length, 1);

      // 2. /api/federation/announce rejects forged Ed25519 signature & stale timestamp, accepts valid signature
      const goodAnn = signFederationAnnouncement({
        clusterId: 'superdex-remote-4of5',
        label: 'mesh-solver-1',
        supportedAssets: ['EVR', 'XAH', 'XMR'],
        venues: ['xrpl_dex:XAH'],
        minEdgeBps: 15,
      }, solverId.secretKeyHex);

      const badSigAnn = { ...goodAnn, minEdgeBps: 999 };
      const badSigRes = await httpRequest(`${base}/api/federation/announce`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(badSigAnn),
      });
      assert.equal(badSigRes.statusCode, 400);
      assert.match(badSigRes.text, /invalid_ed25519_signature/);

      const staleAnn = signFederationAnnouncement({
        clusterId: 'superdex-remote-4of5',
        timestampMs: Date.now() - 600_000,
      }, solverId.secretKeyHex);
      const staleRes = await httpRequest(`${base}/api/federation/announce`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(staleAnn),
      });
      assert.equal(staleRes.statusCode, 400);
      assert.match(staleRes.text, /stale_timestamp/);

      // 3. Operator peer management + Railway enriched /api/operator/overview
      const peerAdd = await httpRequest(`${base}/api/operator/federation-peers`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${opToken}` },
        body: JSON.stringify({ action: 'add', peerUrl: 'https://peer-cluster.evernode.info:34231' }),
      });
      assert.equal(peerAdd.statusCode, 200);

      const ovRes = await httpRequest(`${base}/api/operator/overview`, {
        method: 'GET',
        headers: { Authorization: `Bearer ${opToken}` },
      });
      assert.equal(ovRes.statusCode, 200);
      assert.equal(ovRes.text.includes(opToken), false);
      const ov = JSON.parse(ovRes.text);
      assert.equal(ov.quorumSecurity.productionGrade, true);
      assert.equal(ov.quorumSecurity.quorumThreshold, 4);
      assert.equal(ov.quorumSecurity.uniqueAsns, 5);
      assert.ok(ov.runtimeMetrics.rssMb > 0);
      assert.ok(Array.isArray(ov.metricsHistory) && ov.metricsHistory.length >= 1);
      assert.ok(Array.isArray(ov.recentLogs) && ov.recentLogs.length >= 1);
      assert.deepEqual(ov.federation.knownPeers, ['https://peer-cluster.evernode.info:34231']);

      // 4. End-to-end FederatedSolverMesh: rejects 2-of-2 canary remote cluster, discovers & settles 4-of-5 remote cluster with solverPayoutMode='l1'
      const submittedActions = [];
      let liveIntent = { ...remoteIntent };
      const mockRemoteQuorumClient = {
        async queryReadQuorum(q) {
          if (q.type === 'status') return { ok: true, value: { lastRound: 12 } };
          if (q.type === 'rfq_intents') return { ok: true, value: { intents: [liveIntent] } };
          if (q.type === 'rfq_intent') return { ok: true, value: { intent: liveIntent } };
          return { ok: true, value: {} };
        },
        async submitSignedAction(payload) {
          submittedActions.push(payload);
          if (payload.action === 'lock_rfq_intent') {
            liveIntent = {
              ...liveIntent,
              status: 'locked',
              winningSolver: payload.trader,
              promisedAmountOut: payload.promisedAmountOut,
              solverPayoutMode: payload.solverPayoutMode,
              solverPayoutAddr: payload.solverPayoutAddr,
            };
          } else if (payload.action === 'submit_rfq_delivery') {
            liveIntent = { ...liveIntent, status: 'delivery_submitted', deliveryClaim: { txid: payload.txid, vout: payload.vout } };
          }
          return { ok: true };
        },
      };

      const deliveredTxs = [];
      const mesh = new FederatedSolverMesh({
        secretKeyHex: solverId.secretKeyHex,
        label: 'mesh-solver-1',
        router: {
          config: BASE_CONFIG,
          venues: [{ name: 'xrpl_dex:XAH' }],
          async quoteBestRoute() {
            return {
              ok: true,
              best: { venue: 'xrpl_dex:XAH', amountOutAtomic: 250_000n, netSolverOutAtomic: 240_000n },
            };
          },
        },
        deliveryExecutor: {
          wallets: { XAH: { address: solverPayoutAddr, seed: solverPayoutSeed } },
          async deliver(args) {
            deliveredTxs.push(args);
            return { txid: 'AB'.repeat(32), vout: 0 };
          },
        },
        wallets: { XAH: { address: solverPayoutAddr, seed: solverPayoutSeed } },
        clusters: [{
          clusterId: 'unsafe-canary-2of2',
          endpoints: ['wss://canary1:1', 'wss://canary2:2'],
          quorumThreshold: 2,
          isLocal: false,
        }],
        peerUrls: [base],
        minRemoteQuorumThreshold: 3,
        allowedCodeHashes: ['aa'.repeat(32)],
        createQuorumClient: () => mockRemoteQuorumClient,
      });

      const cycle = await mesh.runCycle({ dryRun: false });
      assert.equal(cycle.clustersScanned, 2);
      const canaryReport = cycle.perCluster.find((c) => c.clusterId === 'unsafe-canary-2of2');
      assert.equal(canaryReport.skipped, true);
      assert.match(canaryReport.reason, /remote_quorum_below_minimum/);

      const remoteReport = cycle.perCluster.find((c) => c.clusterId === 'superdex-remote-4of5');
      assert.equal(remoteReport.skipped, false);
      assert.equal(remoteReport.actions.length, 1);
      assert.equal(remoteReport.actions[0].status, 'delivery_submitted');
      assert.equal(remoteReport.actions[0].solverPayoutMode, 'l1');
      assert.equal(submittedActions[0].action, 'lock_rfq_intent');
      assert.equal(submittedActions[0].solverPayoutMode, 'l1');
      assert.equal(submittedActions[0].solverPayoutAddr, solverPayoutAddr);
      assert.equal(submittedActions[1].action, 'submit_rfq_delivery');
      assert.equal(deliveredTxs.length, 1);
      assert.equal(deliveredTxs[0].amountAtomic, 240_000n);

      // Confirm daemon recorded the verified solver heartbeat from FederatedSolverMesh
      const afterFeed = JSON.parse((await httpRequest(`${base}/api/federation/rfqs`, { method: 'GET' })).text);
      assert.equal(afterFeed.activeSolvers.length, 1);
      assert.equal(afterFeed.activeSolvers[0].solverId, solverId.traderId);
      assert.equal(afterFeed.activeSolvers[0].verifiedEd25519, true);
    } finally {
      await srv.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('ExecutableSolverQuote Ed25519 sign/verify enforces parameter binding, tamper detection & TTL expiry', () => {
    const {
      generateTraderIdentity,
      signExecutableSolverQuote,
      verifyExecutableSolverQuote,
    } = require('../sdk/superdex-client');
    const solverId = generateTraderIdentity();
    const nowMs = 1_750_000_000_000;

    const signed = signExecutableSolverQuote(
      {
        clusterId: 'superdex-mainnet-7of10',
        inputAsset: 'EVR',
        outputAsset: 'XMR',
        amountInAtomic: '100000000', // 100 EVR
        guaranteedOutAtomic: '38500000000', // 0.0385 XMR
        activateXahAccount: false,
        venue: 'kraken_l2+bitrue_l2',
        route: ['EVR', 'USD', 'XMR'],
        issuedAtMs: nowMs,
        ttlMs: 45_000,
      },
      solverId.secretKeyHex
    );

    const okRes = verifyExecutableSolverQuote(signed, {
      nowMs: nowMs + 5_000,
      minRemainingTtlMs: 2_000,
      expectedClusterId: 'superdex-mainnet-7of10',
      expectedInputAsset: 'EVR',
      expectedOutputAsset: 'XMR',
      expectedAmountInAtomic: '100000000',
      expectedActivateXahAccount: false,
    });
    assert.equal(okRes.ok, true);
    assert.equal(okRes.solverId, solverId.traderId);
    assert.equal(okRes.guaranteedOutAtomic, '38500000000');

    // Tampered guaranteedOutAtomic must fail Ed25519 verification
    const tampered = { ...signed, guaranteedOutAtomic: '99999999999' };
    const tamperedRes = verifyExecutableSolverQuote(tampered, { nowMs: nowMs + 5_000 });
    assert.equal(tamperedRes.ok, false);
    assert.equal(tamperedRes.error, 'invalid_ed25519_signature');

    // Parameter mismatches must fail
    const badAmt = verifyExecutableSolverQuote(signed, { nowMs: nowMs + 5_000, expectedAmountInAtomic: '200000000' });
    assert.equal(badAmt.ok, false);
    assert.equal(badAmt.error, 'amount_in_mismatch');

    const badAsset = verifyExecutableSolverQuote(signed, { nowMs: nowMs + 5_000, expectedOutputAsset: 'BTC' });
    assert.equal(badAsset.ok, false);
    assert.equal(badAsset.error, 'output_asset_mismatch');

    const badRemit = verifyExecutableSolverQuote(signed, { nowMs: nowMs + 5_000, expectedActivateXahAccount: true });
    assert.equal(badRemit.ok, false);
    assert.equal(badRemit.error, 'activate_xah_mismatch');

    // Expired TTL must fail
    const expiredRes = verifyExecutableSolverQuote(signed, { nowMs: nowMs + 46_000, minRemainingTtlMs: 0 });
    assert.equal(expiredRes.ok, false);
    assert.equal(expiredRes.error, 'solver_quote_expired');
  });

  it('Contract create_rfq_intent deterministically verifies signed solverQuote & enforces requireExecutableSolverQuote gate', () => {
    const {
      generateTraderIdentity,
      signSuperDexAction,
      signExecutableSolverQuote,
    } = require('../sdk/superdex-client');
    const { createInitialState, processRound } = require('../src/core/superdex');
    const { generateMoneroStandardWallet } = require('../src/chains/monero');

    const trader = generateTraderIdentity();
    const solver = generateTraderIdentity();
    const strictConfig = {
      ...BASE_CONFIG,
      clusterId: 'superdex-strict-quote-test',
      enableJitRfq: true,
      requireExecutableSolverQuote: true,
      maxExecutableQuoteSlippageBps: 500,
    };
    const state = createInitialState(strictConfig, { vaultAddresses: {} });
    state.balances[trader.traderId] = { EVR: '500000000' };
    state.vaultTotals.EVR = '500000000';

    const validDestXmr = generateMoneroStandardWallet().address;
    const roundTs = 1_750_000_010_000;

    // 1. Missing solverQuote -> rejected when requireExecutableSolverQuote=true
    const rMissing = processRound(state, strictConfig, {
      lclSeqNo: 1,
      timestampMs: roundTs,
      observations: [],
      userInputs: [
        signSuperDexAction(
          {
            action: 'create_rfq_intent',
            trader: trader.traderId,
            nonce: 1,
            inputAsset: 'EVR',
            amountIn: '100000000',
            outputAsset: 'XMR',
            destChain: 'XMR',
            destAddr: validDestXmr,
            minAmountOut: '38000000000',
          },
          trader.secretKeyHex
        ),
      ],
    });
    const rejMissing = rMissing.outputs.find((o) => o.type === 'action_rejected');
    assert.ok(rejMissing, 'Expected action_rejected when solverQuote missing');
    assert.equal(rejMissing.error, 'executable_solver_quote_required');

    // 2. Expired solverQuote -> rejected
    const expiredQuote = signExecutableSolverQuote(
      {
        clusterId: strictConfig.clusterId,
        inputAsset: 'EVR',
        outputAsset: 'XMR',
        amountInAtomic: '100000000',
        guaranteedOutAtomic: '38500000000',
        issuedAtMs: roundTs - 60_000,
        ttlMs: 30_000,
      },
      solver.secretKeyHex
    );
    const rExpired = processRound(rMissing.state, strictConfig, {
      lclSeqNo: 2,
      timestampMs: roundTs,
      observations: [],
      userInputs: [
        signSuperDexAction(
          {
            action: 'create_rfq_intent',
            trader: trader.traderId,
            nonce: 2,
            inputAsset: 'EVR',
            amountIn: '100000000',
            outputAsset: 'XMR',
            destChain: 'XMR',
            destAddr: validDestXmr,
            minAmountOut: '38307500000',
            solverQuote: expiredQuote,
          },
          trader.secretKeyHex
        ),
      ],
    });
    const rejExpired = rExpired.outputs.find((o) => o.type === 'action_rejected');
    assert.ok(rejExpired);
    assert.equal(rejExpired.error, 'solver_quote_expired');

    // 3. minAmountOut > guaranteedOutAtomic -> rejected
    const validQuote = signExecutableSolverQuote(
      {
        clusterId: strictConfig.clusterId,
        inputAsset: 'EVR',
        outputAsset: 'XMR',
        amountInAtomic: '100000000',
        guaranteedOutAtomic: '38500000000',
        venue: 'kraken_l2',
        route: ['EVR', 'USD', 'XMR'],
        issuedAtMs: roundTs - 5_000,
        ttlMs: 45_000,
      },
      solver.secretKeyHex
    );
    const rTooHigh = processRound(rExpired.state, strictConfig, {
      lclSeqNo: 3,
      timestampMs: roundTs,
      observations: [],
      userInputs: [
        signSuperDexAction(
          {
            action: 'create_rfq_intent',
            trader: trader.traderId,
            nonce: 3,
            inputAsset: 'EVR',
            amountIn: '100000000',
            outputAsset: 'XMR',
            destChain: 'XMR',
            destAddr: validDestXmr,
            minAmountOut: '39000000000',
            solverQuote: validQuote,
          },
          trader.secretKeyHex
        ),
      ],
    });
    const rejHigh = rTooHigh.outputs.find((o) => o.type === 'action_rejected');
    assert.ok(rejHigh);
    assert.equal(rejHigh.error, 'min_amount_out_exceeds_solver_quote');

    // 4. Valid signed solverQuote with 0.5% slippage minAmountOut -> accepted & bound on rfqIntent
    const rOk = processRound(rTooHigh.state, strictConfig, {
      lclSeqNo: 4,
      timestampMs: roundTs,
      observations: [],
      userInputs: [
        signSuperDexAction(
          {
            action: 'create_rfq_intent',
            trader: trader.traderId,
            nonce: 4,
            inputAsset: 'EVR',
            amountIn: '100000000',
            outputAsset: 'XMR',
            destChain: 'XMR',
            destAddr: validDestXmr,
            minAmountOut: '38307500000', // 99.5% of 38500000000
            solverQuote: validQuote,
          },
          trader.secretKeyHex
        ),
      ],
    });
    const created = rOk.outputs.find((o) => o.type === 'rfq_intent_created');
    assert.ok(created, `Expected rfq_intent_created, got: ${JSON.stringify(rOk.outputs)}`);
    assert.equal(created.quoteId, validQuote.quoteId);
    assert.equal(created.quotedSolver, solver.traderId);
    const stored = rOk.state.rfqIntents[created.intentId];
    assert.equal(stored.quoteId, validQuote.quoteId);
    assert.equal(stored.quotedSolver, solver.traderId);
    assert.equal(stored.quotedAmountOut, '38500000000');
  });

  it('End-to-end sashimono-web-daemon reverse-long-poll POST /api/federation/quote <-> SolverQuoteResponder', async () => {
    const {
      generateTraderIdentity,
      verifyExecutableSolverQuote,
    } = require('../sdk/superdex-client');
    const { SolverQuoteResponder } = require('../sdk/solver-federation');
    const { createSashimonoWebServer } = require('../deploy/sashimono-web-daemon');

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sdex-quote-broker-'));
    const webDir = path.join(tmpDir, 'web');
    fs.mkdirSync(webDir, { recursive: true });
    fs.writeFileSync(path.join(webDir, 'index.html'), '<h1>ok</h1>');

    // Mock upstream HTTP client inside daemon so test runs strictly offline & deterministically
    const mockDaemonHttp = async () => ({ statusCode: 503, headers: {}, text: '{}' });
    const srv = createSashimonoWebServer({
      webDir,
      clusterWebMeta: {
        clusterId: 'superdex-quote-e2e',
        quorumThreshold: 7,
        quorumSize: 10,
        feeBps: 25,
        endpoints: ['wss://127.0.0.1:9999'],
      },
      httpClient: mockDaemonHttp,
    });

    let responder = null;
    try {
      const info = await srv.listen(0, '127.0.0.1');
      const base = `http://127.0.0.1:${info.port}`;

      // 1. With ZERO solvers online, daemon MUST return executable: false (never fabricates a solver quote!)
      const noSolverRes = JSON.parse(
        (
          await httpRequest(`${base}/api/federation/quote`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              inputAsset: 'EVR',
              outputAsset: 'XMR',
              amountInAtomic: '100000000',
              timeoutMs: 250,
            }),
          })
        ).text
      );
      assert.equal(noSolverRes.ok, true);
      assert.equal(noSolverRes.executable, false);
      assert.equal(noSolverRes.bestSolverQuote, null);
      assert.equal(noSolverRes.reason, 'no_active_solver_quote');

      // 2. Start SolverQuoteResponder reverse-long-polling the daemon
      const solverId = generateTraderIdentity();
      const mockRouter = {
        async quoteBestRoute({ inputAsset, outputAsset, amountInAtomic }) {
          if (inputAsset === 'EVR' && outputAsset === 'XMR') {
            return {
              ok: true,
              best: {
                venue: 'bitrue_l2+kraken_l2',
                route: ['EVR', 'USD', 'XMR'],
                amountOutAtomic: 39_000_000_000n,
                netSolverOutAtomic: 38_600_000_000n,
              },
            };
          }
          if (inputAsset === 'XMR' && outputAsset === 'EVR') {
            return {
              ok: true,
              best: {
                venue: 'kraken_l2+bitrue_l2',
                route: ['XMR', 'USD', 'EVR'],
                amountOutAtomic: 25_000_000n, // 25 EVR
                netSolverOutAtomic: 24_500_000n,
              },
            };
          }
          if (inputAsset === 'XAH' && outputAsset === 'EVR') {
            return {
              ok: true,
              best: {
                venue: 'xahau_dex',
                route: ['XAH', 'EVR'],
                amountOutAtomic: 250_000n, // 1 XAH = 0.25 EVR
                netSolverOutAtomic: 245_000n,
              },
            };
          }
          return { ok: false, error: `unsupported:${inputAsset}->${outputAsset}:${amountInAtomic}` };
        },
      };

      responder = new SolverQuoteResponder({
        secretKeyHex: solverId.secretKeyHex,
        router: mockRouter,
        peerUrls: [base],
        clusterId: 'superdex-quote-e2e',
        minEdgeBps: 10,
        quoteTtlMs: 45_000,
        waitMs: 1500,
      });
      responder.start();
      await new Promise((r) => setTimeout(r, 60));

      // 3. Request EVR -> XMR executable solver quote and assert sub-300ms signed turnaround
      const t0 = Date.now();
      const q1 = JSON.parse(
        (
          await httpRequest(`${base}/api/federation/quote`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              inputAsset: 'EVR',
              outputAsset: 'XMR',
              amountInAtomic: '100000000',
              timeoutMs: 1400,
            }),
          })
        ).text
      );
      const elapsedMs = Date.now() - t0;
      assert.equal(q1.ok, true);
      assert.equal(q1.executable, true);
      assert.ok(q1.bestSolverQuote, 'Expected signed bestSolverQuote');
      assert.equal(q1.solverQuotesCount, 1);
      assert.ok(elapsedMs < 350, `Expected fast reverse-long-poll turnaround (< 350ms), got ${elapsedMs}ms`);
      const ver1 = verifyExecutableSolverQuote(q1.bestSolverQuote, {
        expectedClusterId: 'superdex-quote-e2e',
        expectedInputAsset: 'EVR',
        expectedOutputAsset: 'XMR',
        expectedAmountInAtomic: '100000000',
        expectedActivateXahAccount: false,
        minRemainingTtlMs: 5000,
      });
      assert.equal(ver1.ok, true);
      assert.equal(ver1.solverId, solverId.traderId);
      // 38_600_000_000 * 9990 / 10000 = 38_561_400_000
      assert.equal(ver1.guaranteedOutAtomic, '38561400000');

      // 4. Request XMR -> EVR with activateXahAccount=true (XLS-55d Remit deduction)
      const q2 = JSON.parse(
        (
          await httpRequest(`${base}/api/federation/quote`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              inputAsset: 'XMR',
              outputAsset: 'EVR',
              amountInAtomic: '10000000000',
              activateXahAccount: true,
              timeoutMs: 1400,
            }),
          })
        ).text
      );
      assert.equal(q2.ok, true);
      assert.equal(q2.executable, true);
      const ver2 = verifyExecutableSolverQuote(q2.bestSolverQuote, {
        expectedClusterId: 'superdex-quote-e2e',
        expectedInputAsset: 'XMR',
        expectedOutputAsset: 'EVR',
        expectedAmountInAtomic: '10000000000',
        expectedActivateXahAccount: true,
        minRemainingTtlMs: 5000,
      });
      assert.equal(ver2.ok, true);
      assert.ok(BigInt(ver2.guaranteedOutAtomic) > 0n && BigInt(ver2.guaranteedOutAtomic) < 24_500_000n);
    } finally {
      if (responder) responder.stop();
      await srv.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('Mainnet config enables requireExecutableSolverQuote=true and blocks unsigned create_rfq_intent & swap RFQ fallback', () => {
    const {
      generateTraderIdentity,
      signSuperDexAction,
      signExecutableSolverQuote,
    } = require('../sdk/superdex-client');
    const { createInitialState, processRound } = require('../src/core/superdex');
    const { generateMoneroStandardWallet } = require('../src/chains/monero');

    const mainnetCfg = JSON.parse(
      fs.readFileSync(path.join(__dirname, '..', 'config', 'superdex.config.mainnet.json'), 'utf8')
    );
    assert.equal(mainnetCfg.requireExecutableSolverQuote, true);
    assert.equal(mainnetCfg.maxExecutableQuoteSlippageBps, 500);

    const trader = generateTraderIdentity();
    const solver = generateTraderIdentity();
    const state = createInitialState(mainnetCfg, { vaultAddresses: {} });
    state.balances[trader.traderId] = { EVR: '500000000' };
    state.vaultTotals.EVR = '500000000';
    const destXmr = generateMoneroStandardWallet().address;
    const roundTs = 1_750_100_000_000;

    // 1. Direct create_rfq_intent without solverQuote MUST fail under mainnet config
    const rCreateNoQuote = processRound(state, mainnetCfg, {
      lclSeqNo: 1,
      timestampMs: roundTs,
      observations: [],
      userInputs: [
        signSuperDexAction(
          {
            action: 'create_rfq_intent',
            trader: trader.traderId,
            nonce: 1,
            inputAsset: 'EVR',
            amountIn: '100000000',
            outputAsset: 'XMR',
            destChain: 'XMR',
            destAddr: destXmr,
            minAmountOut: '38000000000',
          },
          trader.secretKeyHex
        ),
      ],
    });
    const rejCreate = rCreateNoQuote.outputs.find((o) => o.type === 'action_rejected');
    assert.ok(rejCreate);
    assert.equal(rejCreate.error, 'executable_solver_quote_required');

    // 2. action='swap' with allowRfqFallback=true without solverQuote MUST NOT bypass requireExecutableSolverQuote
    const rSwapFallbackNoQuote = processRound(rCreateNoQuote.state, mainnetCfg, {
      lclSeqNo: 2,
      timestampMs: roundTs,
      observations: [],
      userInputs: [
        signSuperDexAction(
          {
            action: 'swap',
            trader: trader.traderId,
            nonce: 2,
            inputAsset: 'EVR',
            outputAsset: 'XMR',
            amountIn: '100000000',
            minOut: '38000000000',
            allowRfqFallback: true,
            destChain: 'XMR',
            destAddr: destXmr,
          },
          trader.secretKeyHex
        ),
      ],
    });
    const rejSwapFallback = rSwapFallbackNoQuote.outputs.find((o) => o.type === 'action_rejected');
    assert.ok(rejSwapFallback);
    assert.equal(rejSwapFallback.error, 'executable_solver_quote_required');

    // 3. Signed solverQuote on swap RFQ fallback succeeds and binds quoteId/quotedSolver on consensus intent
    const validQuote = signExecutableSolverQuote(
      {
        clusterId: mainnetCfg.clusterId,
        inputAsset: 'EVR',
        outputAsset: 'XMR',
        amountInAtomic: '100000000',
        guaranteedOutAtomic: '38500000000',
        venue: 'bitrue_l2+kraken_l2',
        route: ['EVR', 'USD', 'XMR'],
        issuedAtMs: roundTs - 2_000,
        ttlMs: 45_000,
      },
      solver.secretKeyHex
    );
    const rSwapFallbackOk = processRound(rSwapFallbackNoQuote.state, mainnetCfg, {
      lclSeqNo: 3,
      timestampMs: roundTs,
      observations: [],
      userInputs: [
        signSuperDexAction(
          {
            action: 'swap',
            trader: trader.traderId,
            nonce: 3,
            inputAsset: 'EVR',
            outputAsset: 'XMR',
            amountIn: '100000000',
            minOut: '38307500000', // 99.5% of guaranteedOutAtomic
            allowRfqFallback: true,
            destChain: 'XMR',
            destAddr: destXmr,
            solverQuote: validQuote,
          },
          trader.secretKeyHex
        ),
      ],
    });
    const created = rSwapFallbackOk.outputs.find((o) => o.type === 'rfq_intent_created');
    assert.ok(created, `Expected rfq_intent_created, got: ${JSON.stringify(rSwapFallbackOk.outputs)}`);
    assert.equal(created.quoteId, validQuote.quoteId);
    assert.equal(created.quotedSolver, solver.traderId);
    assert.equal(rSwapFallbackOk.state.rfqIntents[created.intentId].quotedAmountOut, '38500000000');
  });

  it('SolverQuoteResponder checks live spendable inventory (unlocked XMR & free XAH+EVR) and soft-reserves quoted amounts for quote TTL', async () => {
    const {
      generateTraderIdentity,
      verifyExecutableSolverQuote,
    } = require('../sdk/superdex-client');
    const { SolverQuoteResponder } = require('../sdk/solver-federation');
    const { SolverChainStateProvider } = require('../sdk/keeper');
    const { generateMoneroStandardWallet } = require('../src/chains/monero');

    const mainnetCfg = JSON.parse(
      fs.readFileSync(path.join(__dirname, '..', 'config', 'superdex.config.mainnet.json'), 'utf8')
    );
    const solverId = generateTraderIdentity();
    const xmrWallet = generateMoneroStandardWallet();
    const xahSolverAddr = 'rSolverXahInventoryTest11111111111';

    let clockMs = 1_750_200_000_000;
    let mockUnlockedXmr = 1_000_000_000_000n; // 1.0 XMR unlocked
    let mockXahBalanceDrops = 2_500_000n;     // 2.50 XAH total (with OwnerCount=2 -> 1.45 XAH reserve -> 1.05 XAH free)
    let mockEvrBalanceStr = '500.000000';     // 500 EVR

    const chainStateProvider = new SolverChainStateProvider({
      config: mainnetCfg,
      wallets: {
        XMR: xmrWallet,
        XAH: { address: xahSolverAddr },
      },
      xmrOutputsProvider: async () => ({ spendableAtomic: mockUnlockedXmr.toString() }),
      httpReq: async (_url, opts) => {
        const reqBody = JSON.parse(opts.body || '{}');
        if (reqBody.method === 'account_info') {
          return {
            statusCode: 200,
            text: JSON.stringify({
              result: {
                account_data: {
                  Account: xahSolverAddr,
                  Balance: mockXahBalanceDrops.toString(),
                  OwnerCount: 2, // reserve = 1_050_000 + 2 * 200_000 = 1_450_000 drops (1.45 XAH)
                },
              },
            }),
          };
        }
        if (reqBody.method === 'account_lines') {
          return {
            statusCode: 200,
            text: JSON.stringify({
              result: {
                lines: [
                  {
                    account: mainnetCfg.assets.EVR.issuer,
                    currency: 'EVR',
                    balance: mockEvrBalanceStr,
                  },
                ],
              },
            }),
          };
        }
        return { statusCode: 404, text: '{}' };
      },
    });

    const mockRouter = {
      config: mainnetCfg,
      async quoteBestRoute({ inputAsset, outputAsset }) {
        if (inputAsset === 'EVR' && outputAsset === 'XMR') {
          return {
            ok: true,
            best: {
              venue: 'bitrue_l2+kraken_l2',
              route: ['EVR', 'USD', 'XMR'],
              amountOutAtomic: 600_000_000_000n,    // 0.60 XMR
              netSolverOutAtomic: 600_000_000_000n,
            },
          };
        }
        if (inputAsset === 'XMR' && outputAsset === 'EVR') {
          return {
            ok: true,
            best: {
              venue: 'kraken_l2+bitrue_l2',
              route: ['XMR', 'USD', 'EVR'],
              amountOutAtomic: 30_000_000n,    // 30 EVR gross
              netSolverOutAtomic: 30_000_000n,
            },
          };
        }
        if (inputAsset === 'XAH' && outputAsset === 'EVR') {
          return {
            ok: true,
            best: {
              venue: 'xahau_dex',
              route: ['XAH', 'EVR'],
              amountOutAtomic: 250_000n, // 1 XAH = 0.25 EVR
              netSolverOutAtomic: 250_000n,
            },
          };
        }
        return { ok: false, error: 'unsupported' };
      },
    };

    const responder = new SolverQuoteResponder({
      secretKeyHex: solverId.secretKeyHex,
      router: mockRouter,
      clusterId: mainnetCfg.clusterId,
      chainStateProvider,
      wallets: { XMR: xmrWallet, XAH: { address: xahSolverAddr } },
      config: mainnetCfg,
      minEdgeBps: 0,
      quoteTtlMs: 30_000,
      inventoryCacheTtlMs: 0,
      nowFn: () => clockMs,
    });

    // --- Part A: Unlocked XMR + Concurrent Check-and-Reserve + TTL Expiry ---
    // With 1.0 XMR unlocked, 2 concurrent 0.60 XMR quote requests must ONLY sign 1 (zero double-commit!)
    const [qXmrA, qXmrB] = await Promise.all([
      responder.quoteAndSignRequest({
        inputAsset: 'EVR',
        outputAsset: 'XMR',
        amountInAtomic: '1500000000',
      }),
      responder.quoteAndSignRequest({
        inputAsset: 'EVR',
        outputAsset: 'XMR',
        amountInAtomic: '1500000000',
      }),
    ]);
    const signedXmrQuotes = [qXmrA, qXmrB].filter(Boolean);
    assert.equal(signedXmrQuotes.length, 1, 'Exactly 1 of 2 concurrent 0.60 XMR quotes should succeed against 1.0 XMR unlocked');
    const firstXmrQuote = signedXmrQuotes[0];
    assert.equal(
      verifyExecutableSolverQuote(firstXmrQuote, { nowMs: clockMs + 1000 }).ok,
      true
    );
    // Soft-reservation includes guaranteedOut (0.60 XMR) + XMR delivery fee buffer (0.00006 XMR)
    assert.equal(responder.getReservedAtomic('XMR', clockMs), 600_060_000_000n);

    // Advance clock past quoteTtlMs (30s): reservation expires automatically and next 0.60 XMR quote succeeds
    clockMs += 31_000;
    assert.equal(responder.getReservedAtomic('XMR', clockMs), 0n);
    const qXmrAfterExpiry = await responder.quoteAndSignRequest({
      inputAsset: 'EVR',
      outputAsset: 'XMR',
      amountInAtomic: '1500000000',
    });
    assert.ok(qXmrAfterExpiry, 'Expected new XMR quote to succeed after prior TTL reservation expired');
    responder.releaseReservation(qXmrAfterExpiry.quoteId);
    assert.equal(responder.getReservedAtomic('XMR', clockMs), 0n);

    // --- Part B: Free XAH + EVR check for XLS-55d Remit activation ---
    // Currently XAH total = 2.50 XAH, OwnerCount = 2 -> reserve = 1.45 XAH -> free XAH = 1.05 XAH (< 1.715 XAH needed for Remit!)
    const qRemitNoFreeXah = await responder.quoteAndSignRequest({
      inputAsset: 'XMR',
      outputAsset: 'EVR',
      amountInAtomic: '12000000000',
      activateXahAccount: true,
    });
    assert.equal(qRemitNoFreeXah, null, 'Must refuse EVR+XAH Remit quote when free XAH above reserve < 1.715 XAH');

    // Raise XAH balance to 3.50 XAH (free = 2.05 XAH > 1.715 XAH) and set EVR balance to 40 EVR
    mockXahBalanceDrops = 3_500_000n;
    mockEvrBalanceStr = '40.000000';
    const qRemit1 = await responder.quoteAndSignRequest({
      inputAsset: 'XMR',
      outputAsset: 'EVR',
      amountInAtomic: '12000000000',
      activateXahAccount: true,
    });
    assert.ok(qRemit1, 'Expected EVR+XAH Remit quote to succeed when free XAH >= 1.715 XAH and EVR covers output');
    assert.equal(qRemit1.activateXahAccount, true);
    assert.equal(responder.getReservedAtomic('XAH', clockMs), 1_715_000n);
    assert.equal(responder.getReservedAtomic('EVR', clockMs), BigInt(qRemit1.guaranteedOutAtomic));

    // A second overlapping EVR+XAH Remit quote must be blocked (only 0.335 XAH free unreserved + ~10.4 EVR unreserved)
    const qRemit2Blocked = await responder.quoteAndSignRequest({
      inputAsset: 'XMR',
      outputAsset: 'EVR',
      amountInAtomic: '12000000000',
      activateXahAccount: true,
    });
    assert.equal(qRemit2Blocked, null, 'Second overlapping Remit quote must fail due to active XAH+EVR soft-reservation');

    // Releasing the first reservation frees both XAH and EVR immediately
    assert.equal(responder.releaseReservation(qRemit1.quoteId), true);
    assert.equal(responder.getReservedAtomic('XAH', clockMs), 0n);
    assert.equal(responder.getReservedAtomic('EVR', clockMs), 0n);
    const qRemitAfterRelease = await responder.quoteAndSignRequest({
      inputAsset: 'XMR',
      outputAsset: 'EVR',
      amountInAtomic: '12000000000',
      activateXahAccount: true,
    });
    assert.ok(qRemitAfterRelease, 'Expected Remit quote to succeed after releasing prior reservation');

    // Fail-closed guard: requireSpendableInventory=true without any provider refuses to sign
    const failClosedResponder = new SolverQuoteResponder({
      secretKeyHex: solverId.secretKeyHex,
      router: mockRouter,
      requireSpendableInventory: true,
    });
    const refused = await failClosedResponder.quoteAndSignRequest({
      inputAsset: 'EVR',
      outputAsset: 'XMR',
      amountInAtomic: '1500000000',
    });
    assert.equal(refused, null, 'Must fail closed when requireSpendableInventory=true without chainStateProvider');
  });

  it('Offline Live Mode daemon returns zero fallback spot prices and zero offline quotes when upstream & solvers are unreachable', async () => {
    const { createSashimonoWebServer } = require('../deploy/sashimono-web-daemon');

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sdex-offline-live-'));
    const webDir = path.join(tmpDir, 'web');
    fs.mkdirSync(webDir, { recursive: true });
    fs.writeFileSync(path.join(webDir, 'index.html'), '<h1>offline-live-test</h1>');

    const offlineHttp = async () => ({ statusCode: 503, headers: {}, text: '{}' });
    const srv = createSashimonoWebServer({
      webDir,
      clusterWebMeta: {
        clusterId: 'superdex-offline-live-test',
        mode: 'evernode',
        quorumThreshold: 7,
        quorumSize: 10,
        endpoints: ['wss://127.0.0.1:9999'],
      },
      httpClient: offlineHttp,
    });

    try {
      const info = await srv.listen(0, '127.0.0.1');
      const base = `http://127.0.0.1:${info.port}`;

      const pxRes = JSON.parse((await httpRequest(`${base}/api/l1/live-prices`, { method: 'GET' })).text);
      assert.equal(pxRes.ok, false);
      assert.deepEqual(pxRes.prices, {});

      const qRes = JSON.parse(
        (
          await httpRequest(`${base}/api/federation/quote`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              inputAsset: 'EVR',
              outputAsset: 'XMR',
              amountInAtomic: '100000000',
              timeoutMs: 200,
            }),
          })
        ).text
      );
      assert.equal(qRes.ok, true);
      assert.equal(qRes.executable, false);
      assert.equal(qRes.bestSolverQuote, null);
      assert.equal(qRes.liveMarketQuote, null);
      assert.equal(qRes.reason, 'no_active_solver_quote');

      // Static verification: web/app.js must strictly gate quoteDeterministicMatrix & SEED_USD_PRICES out of Live Mode
      const appSrc = fs.readFileSync(path.join(__dirname, '..', 'web', 'app.js'), 'utf8');
      const jitFnStart = appSrc.indexOf('function computeJitRfqQuote(');
      const detIdx = appSrc.indexOf('aggregator.quoteDeterministicMatrix(', jitFnStart);
      const liveCutIdx = appSrc.indexOf("if (currentMode === 'live') {", jitFnStart);
      assert.ok(liveCutIdx > jitFnStart && liveCutIdx < detIdx, 'Live Mode must return before quoteDeterministicMatrix');
    } finally {
      await srv.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('SolverQuoteResponder persists 0600 reservations across restarts, prunes expired entries, and retains locked/delivery_submitted swaps until settlement', async () => {
    const { generateTraderIdentity } = require('../sdk/superdex-client');
    const {
      SolverQuoteResponder,
      AtomicFileReservationStore,
      computeSolverWalletScopeKey,
    } = require('../sdk/solver-federation');
    const { generateMoneroStandardWallet } = require('../src/chains/monero');

    const mainnetCfg = JSON.parse(
      fs.readFileSync(path.join(__dirname, '..', 'config', 'superdex.config.mainnet.json'), 'utf8')
    );
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sdex-res-persist-'));
    const walletPath = path.join(tmpDir, 'wallets.mainnet.json');
    const solverId = generateTraderIdentity();
    const xmrWallet = generateMoneroStandardWallet();
    fs.writeFileSync(walletPath, JSON.stringify({ XMR: { address: xmrWallet.primaryAddress } }), { mode: 0o600 });

    let clockMs = 1_750_300_000_000;
    const mockRouter = {
      config: mainnetCfg,
      async quoteBestRoute({ inputAsset, outputAsset }) {
        if (inputAsset === 'EVR' && outputAsset === 'XMR') {
          return {
            ok: true,
            best: {
              venue: 'bitrue_l2+kraken_l2',
              route: ['EVR', 'USD', 'XMR'],
              amountOutAtomic: 600_000_000_000n,
              netSolverOutAtomic: 600_000_000_000n,
            },
          };
        }
        return { ok: false, error: 'unsupported' };
      },
    };

    const makeResponder = (idObj = solverId) => new SolverQuoteResponder({
      secretKeyHex: idObj.secretKeyHex,
      router: mockRouter,
      clusterId: 'cluster-persist-test',
      inventoryProvider: async ({ asset }) => (asset === 'XMR' ? 1_000_000_000_000n : 0n),
      wallets: { XMR: xmrWallet },
      config: mainnetCfg,
      stateDir: tmpDir,
      walletFilePath: walletPath,
      minEdgeBps: 0,
      quoteTtlMs: 20_000,
      lockedSwapHoldMs: 120_000,
      slowChainLockedHoldMs: 180_000,
      inventoryCacheTtlMs: 0,
      nowFn: () => clockMs,
    });

    try {
      const r1 = makeResponder();
      assert.ok(r1.reservationStore instanceof AtomicFileReservationStore);
      assert.equal(
        r1.scopeKey,
        computeSolverWalletScopeKey({ wallets: { XMR: xmrWallet }, walletFilePath: walletPath })
      );

      // Seed an already-expired entry on disk to confirm startup pruning
      await r1.reservationStore.upsert({
        quoteId: 'stale-quote-pre-restart',
        status: 'quoted',
        createdAtMs: clockMs - 50_000,
        updatedAtMs: clockMs - 50_000,
        expiresAtMs: clockMs - 1_000,
        inputAsset: 'EVR',
        outputAsset: 'XMR',
        amountsByAsset: { XMR: '900000000000' },
      });

      const initRes = await r1.init();
      assert.equal(initRes.pruned, 1, 'Expired persisted reservation must be pruned on startup');
      assert.equal(r1.getReservedAtomic('XMR', clockMs), 0n);

      // Sign a live 0.60 XMR quote and verify atomic 0600 file on disk
      const q1 = await r1.quoteAndSignRequest({
        inputAsset: 'EVR',
        outputAsset: 'XMR',
        amountInAtomic: '1500000000',
      });
      assert.ok(q1, 'First 0.60 XMR quote must succeed');
      assert.equal(fs.existsSync(r1.reservationFilePath), true);
      const stat = fs.statSync(r1.reservationFilePath);
      assert.equal(stat.mode & 0o777, 0o600, 'Reservation JSON file must have 0600 permissions');

      // Simulate restart with a brand-new ephemeral solverId sharing the same wallet -> reservation survives!
      const freshEphemeralId = generateTraderIdentity();
      const r2 = makeResponder(freshEphemeralId);
      const restartInit = await r2.init();
      assert.equal(restartInit.loaded, 1);
      assert.equal(r2.getReservedAtomic('XMR', clockMs), 600_060_000_000n);
      const blockedAfterRestart = await r2.quoteAndSignRequest({
        inputAsset: 'EVR',
        outputAsset: 'XMR',
        amountInAtomic: '1500000000',
      });
      assert.equal(blockedAfterRestart, null, 'Restarted responder must retain active commitment and prevent double-commit');

      // Promote reservation when swap locks, then advance clock past original 20s quote TTL
      const lockedRec = await r2.lockReservationForIntent(
        {
          id: 'rfq-persist-1',
          quoteId: q1.quoteId,
          inputAsset: 'EVR',
          outputAsset: 'XMR',
          promisedAmountOut: q1.guaranteedOutAtomic,
          activateXahAccount: false,
        },
        { clusterId: 'cluster-persist-test', promisedAmountOut: q1.guaranteedOutAtomic }
      );
      assert.equal(lockedRec.status, 'locked');
      assert.equal(lockedRec.intentId, 'rfq-persist-1');

      clockMs += 45_000; // Well past original 20s quote TTL
      assert.equal(
        r2.getReservedAtomic('XMR', clockMs),
        600_060_000_000n,
        'Locked swap reservation must remain alive past original quote TTL'
      );

      // Mark delivery submitted (waiting on Monero 10-conf finality) and simulate another restart
      const delivRec = await r2.markDeliverySubmitted('rfq-persist-1', {
        clusterId: 'cluster-persist-test',
        quoteId: q1.quoteId,
        txid: 'aa'.repeat(32),
        outputAsset: 'XMR',
      });
      assert.equal(delivRec.status, 'delivery_submitted');
      assert.equal(delivRec.deliveryTxid, 'aa'.repeat(32));

      const r3 = makeResponder();
      await r3.init();
      assert.equal(r3.getReservedAtomic('XMR', clockMs), 600_060_000_000n);
      assert.equal(r3.getReservationSummary(clockMs).deliverySubmittedCount, 1);

      // Reconcile while still delivery_submitted -> keeps alive & extends hold lease
      clockMs += 100_000;
      const keepStats = await r3.reconcileClusterIntents({
        clusterId: 'cluster-persist-test',
        solverId: solverId.traderId,
        intents: [{
          id: 'rfq-persist-1',
          quoteId: q1.quoteId,
          status: 'delivery_submitted',
          winningSolver: solverId.traderId,
          inputAsset: 'EVR',
          outputAsset: 'XMR',
          promisedAmountOut: q1.guaranteedOutAtomic,
        }],
      });
      assert.equal(keepStats.extended, 1);
      assert.equal(keepStats.released, 0);
      assert.equal(r3.getReservedAtomic('XMR', clockMs), 600_060_000_000n);

      // Reconcile once BFT cluster marks intent settled -> releases memory + disk reservation
      const settleStats = await r3.reconcileClusterIntents({
        clusterId: 'cluster-persist-test',
        solverId: solverId.traderId,
        intents: [{
          id: 'rfq-persist-1',
          quoteId: q1.quoteId,
          status: 'settled',
          winningSolver: solverId.traderId,
          inputAsset: 'EVR',
          outputAsset: 'XMR',
          promisedAmountOut: q1.guaranteedOutAtomic,
        }],
      });
      assert.equal(settleStats.released, 1);
      assert.equal(r3.getReservedAtomic('XMR', clockMs), 0n);

      const diskAfterSettle = JSON.parse(fs.readFileSync(r3.reservationFilePath, 'utf8'));
      assert.deepEqual(diskAfterSettle.reservations, {});

      const qAfterSettle = await r3.quoteAndSignRequest({
        inputAsset: 'EVR',
        outputAsset: 'XMR',
        amountInAtomic: '1500000000',
      });
      assert.ok(qAfterSettle, 'New quote must succeed after settled swap releases reservation');
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('WalletScopedLock blocks concurrent uncoordinated processes, reclaims stale dead-PID/expired locks, and supports pluggable shared reservationStore', async () => {
    const { generateTraderIdentity } = require('../sdk/superdex-client');
    const {
      WalletScopedLock,
      SolverQuoteResponder,
    } = require('../sdk/solver-federation');
    const { generateMoneroStandardWallet } = require('../src/chains/monero');

    const mainnetCfg = JSON.parse(
      fs.readFileSync(path.join(__dirname, '..', 'config', 'superdex.config.mainnet.json'), 'utf8')
    );
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sdex-wallet-lock-'));
    const xmrWallet = generateMoneroStandardWallet();
    const walletPath = path.join(tmpDir, 'wallets.mainnet.json');
    fs.writeFileSync(walletPath, JSON.stringify({ XMR: { address: xmrWallet.primaryAddress } }), { mode: 0o600 });

    let clockMs = 1_750_400_000_000;
    const locks = [];
    try {
      // 1. Live lock prevents second uncoordinated solver process against same wallet
      const lockA = new WalletScopedLock({
        stateDir: tmpDir,
        walletFilePath: walletPath,
        wallets: { XMR: xmrWallet },
        leaseTtlMs: 30_000,
        heartbeatMs: 60_000,
        nowFn: () => clockMs,
        pid: process.pid,
        hostname: 'solver-host-1',
        isPidAliveFn: (p) => p === process.pid,
      });
      locks.push(lockA);
      const infoA = lockA.acquire();
      assert.equal(infoA.pid, process.pid);
      assert.equal(fs.statSync(lockA.lockFilePath).mode & 0o777, 0o600);

      const lockB = new WalletScopedLock({
        stateDir: tmpDir,
        walletFilePath: walletPath,
        wallets: { XMR: xmrWallet },
        leaseTtlMs: 30_000,
        heartbeatMs: 60_000,
        nowFn: () => clockMs + 5_000,
        pid: process.pid + 1,
        hostname: 'solver-host-1',
        isPidAliveFn: (p) => p === process.pid,
      });
      locks.push(lockB);
      assert.throws(
        () => lockB.acquire(),
        (err) => err && err.code === 'SOLVER_WALLET_LOCKED' && err.lockInfo?.instanceId === infoA.instanceId
      );

      // 2. Clean release allows lockB to acquire immediately
      assert.equal(lockA.release(), true);
      assert.equal(fs.existsSync(lockA.lockFilePath), false);
      const infoB = lockB.acquire();
      assert.equal(infoB.pid, process.pid + 1);
      lockB.release();

      // 3. Stale lock reclamation on dead PID (same host)
      fs.writeFileSync(
        lockA.lockFilePath,
        JSON.stringify({
          version: 1,
          scopeKey: lockA.scopeKey,
          instanceId: 'crashed-dead-pid-instance',
          pid: 999999,
          hostname: 'solver-host-1',
          acquiredAtMs: clockMs,
          heartbeatAtMs: clockMs,
          leaseTtlMs: 30_000,
        }),
        { mode: 0o600 }
      );
      const lockC = new WalletScopedLock({
        stateDir: tmpDir,
        walletFilePath: walletPath,
        wallets: { XMR: xmrWallet },
        leaseTtlMs: 30_000,
        heartbeatMs: 60_000,
        nowFn: () => clockMs + 2_000,
        pid: process.pid,
        hostname: 'solver-host-1',
        isPidAliveFn: (p) => p !== 999999,
      });
      locks.push(lockC);
      const infoC = lockC.acquire();
      assert.equal(infoC.instanceId, lockC.instanceId);
      lockC.release();

      // 4. Stale lock reclamation on expired lease (different host)
      fs.writeFileSync(
        lockA.lockFilePath,
        JSON.stringify({
          version: 1,
          scopeKey: lockA.scopeKey,
          instanceId: 'expired-remote-host-instance',
          pid: 12345,
          hostname: 'other-host-9',
          acquiredAtMs: clockMs - 60_000,
          heartbeatAtMs: clockMs - 40_000,
          leaseTtlMs: 30_000,
        }),
        { mode: 0o600 }
      );
      const lockD = new WalletScopedLock({
        stateDir: tmpDir,
        walletFilePath: walletPath,
        wallets: { XMR: xmrWallet },
        leaseTtlMs: 30_000,
        heartbeatMs: 60_000,
        nowFn: () => clockMs,
        pid: process.pid,
        hostname: 'solver-host-1',
        isPidAliveFn: () => true,
      });
      locks.push(lockD);
      const infoD = lockD.acquire();
      assert.equal(infoD.instanceId, lockD.instanceId);
      lockD.release();

      // 5. Pluggable async transactional shared reservationStore (CAS Redis/DB style) coordinates two separate responders
      const { createCasReservationStore } = require('../sdk/solver-federation');
      const casState = new Map();
      let casCommits = 0;
      const sharedCasStore = createCasReservationStore({
        async loadVersioned(scopeKey) {
          await new Promise((r) => setTimeout(r, 2));
          const cur = casState.get(scopeKey) || { version: 0, reservations: {} };
          return { version: cur.version, reservations: JSON.parse(JSON.stringify(cur.reservations)) };
        },
        async saveVersioned(scopeKey, expectedVersion, nextReservations) {
          await new Promise((r) => setTimeout(r, 2));
          const cur = casState.get(scopeKey) || { version: 0, reservations: {} };
          if (cur.version !== expectedVersion) return false;
          casCommits += 1;
          casState.set(scopeKey, {
            version: cur.version + 1,
            reservations: JSON.parse(JSON.stringify(nextReservations)),
          });
          return true;
        },
      });

      const sharedRouter = {
        config: mainnetCfg,
        async quoteBestRoute() {
          return {
            ok: true,
            best: {
              venue: 'bitrue_l2+kraken_l2',
              route: ['EVR', 'USD', 'XMR'],
              amountOutAtomic: 600_000_000_000n,
              netSolverOutAtomic: 600_000_000_000n,
            },
          };
        },
      };

      const id1 = generateTraderIdentity();
      const id2 = generateTraderIdentity();
      const resp1 = new SolverQuoteResponder({
        secretKeyHex: id1.secretKeyHex,
        router: sharedRouter,
        inventoryProvider: async () => 1_000_000_000_000n,
        wallets: { XMR: xmrWallet },
        config: mainnetCfg,
        reservationStore: sharedCasStore,
        minEdgeBps: 0,
        quoteTtlMs: 30_000,
        inventoryCacheTtlMs: 0,
        nowFn: () => clockMs,
      });
      const resp2 = new SolverQuoteResponder({
        secretKeyHex: id2.secretKeyHex,
        router: sharedRouter,
        inventoryProvider: async () => 1_000_000_000_000n,
        wallets: { XMR: xmrWallet },
        config: mainnetCfg,
        reservationStore: sharedCasStore,
        minEdgeBps: 0,
        quoteTtlMs: 30_000,
        inventoryCacheTtlMs: 0,
        nowFn: () => clockMs,
      });

      const qFromServer1 = await resp1.quoteAndSignRequest({
        inputAsset: 'EVR',
        outputAsset: 'XMR',
        amountInAtomic: '1500000000',
      });
      assert.ok(qFromServer1, 'Server 1 must sign first 0.60 XMR quote');
      assert.equal(casCommits, 1);

      const qFromServer2Blocked = await resp2.quoteAndSignRequest({
        inputAsset: 'EVR',
        outputAsset: 'XMR',
        amountInAtomic: '1500000000',
      });
      assert.equal(qFromServer2Blocked, null, 'Server 2 must see Server 1 reservation via shared store and refuse double-commit');

      await resp1.completeIntentReservation(null, { quoteId: qFromServer1.quoteId });
      const qFromServer2AfterRelease = await resp2.quoteAndSignRequest({
        inputAsset: 'EVR',
        outputAsset: 'XMR',
        amountInAtomic: '1500000000',
      });
      assert.ok(qFromServer2AfterRelease, 'Server 2 must succeed once Server 1 releases reservation in shared store');
    } finally {
      for (const l of locks) {
        try { l.release(); } catch {}
      }
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('Distributed atomic tryReserve prevents simultaneous multi-server double-reservation (CAS + SQL tx) and fails closed on non-transactional shared stores', async () => {
    const { generateTraderIdentity } = require('../sdk/superdex-client');
    const {
      SolverQuoteResponder,
      createCasReservationStore,
    } = require('../sdk/solver-federation');
    const { generateMoneroStandardWallet } = require('../src/chains/monero');

    const mainnetCfg = JSON.parse(
      fs.readFileSync(path.join(__dirname, '..', 'config', 'superdex.config.mainnet.json'), 'utf8')
    );
    const xmrWallet = generateMoneroStandardWallet();
    const clockMs = 1_750_500_000_000;

    const router = {
      config: mainnetCfg,
      async quoteBestRoute() {
        return {
          ok: true,
          best: {
            venue: 'bitrue_l2+kraken_l2',
            route: ['EVR', 'USD', 'XMR'],
            amountOutAtomic: 600_000_000_000n, // 0.60 XMR
            netSolverOutAtomic: 600_000_000_000n,
          },
        };
      },
    };

    // --- Part A: 3 concurrent servers racing against a CAS store with real async latency ---
    const casStoreMap = new Map();
    let casConflicts = 0;
    const casStore = createCasReservationStore({
      maxRetries: 24,
      retryBaseDelayMs: 2,
      async loadVersioned(scopeKey) {
        await new Promise((r) => setTimeout(r, 8)); // Forces all 3 servers to read version 0 simultaneously
        const row = casStoreMap.get(scopeKey) || { version: 0, reservations: {} };
        return { version: row.version, reservations: JSON.parse(JSON.stringify(row.reservations)) };
      },
      async saveVersioned(scopeKey, expectedVersion, nextReservations) {
        await new Promise((r) => setTimeout(r, 5));
        const row = casStoreMap.get(scopeKey) || { version: 0, reservations: {} };
        if (row.version !== expectedVersion) {
          casConflicts += 1;
          return false;
        }
        casStoreMap.set(scopeKey, {
          version: row.version + 1,
          reservations: JSON.parse(JSON.stringify(nextReservations)),
        });
        return true;
      },
    });

    const casServers = [0, 1, 2].map(() => {
      const id = generateTraderIdentity();
      return new SolverQuoteResponder({
        secretKeyHex: id.secretKeyHex,
        router,
        inventoryProvider: async () => 1_000_000_000_000n, // 1.00 XMR spendable -> only 1 of 3 can win!
        wallets: { XMR: xmrWallet },
        config: mainnetCfg,
        reservationStore: casStore,
        minEdgeBps: 0,
        quoteTtlMs: 30_000,
        inventoryCacheTtlMs: 0,
        nowFn: () => clockMs,
      });
    });

    const casResults = await Promise.all(
      casServers.map((s) =>
        s.quoteAndSignRequest({
          inputAsset: 'EVR',
          outputAsset: 'XMR',
          amountInAtomic: '1500000000',
        })
      )
    );
    const casWinners = casResults.filter(Boolean);
    assert.equal(casWinners.length, 1, `Expected exactly 1 winner out of 3 simultaneous CAS servers, got ${casWinners.length}`);
    assert.ok(casConflicts >= 1, `Expected real CAS conflict retries under concurrency, got ${casConflicts}`);
    const persistedCas = await casStore.loadAll(casServers[0].scopeKey);
    assert.equal(persistedCas.length, 1);
    assert.equal(persistedCas[0].quoteId, casWinners[0].quoteId);

    // --- Part B: 3 concurrent servers racing against a SQL-style serialized FOR UPDATE tryReserve store ---
    const sqlRows = new Map();
    let sqlTxLock = Promise.resolve();
    let tryReserveCalls = 0;
    const withSqlTx = (fn) => {
      const run = sqlTxLock.then(fn, fn);
      sqlTxLock = run.then(() => undefined, () => undefined);
      return run;
    };
    const sqlTxStore = {
      shared: true,
      async loadAll() {
        return [...sqlRows.values()];
      },
      async tryReserve({ reservation, spendableByAsset, maxActiveReservations, nowMs }) {
        return withSqlTx(async () => {
          tryReserveCalls += 1;
          await new Promise((r) => setTimeout(r, 5));
          for (const [k, rec] of sqlRows.entries()) {
            if (Number(rec.expiresAtMs || 0) <= nowMs) sqlRows.delete(k);
          }
          if (sqlRows.size >= maxActiveReservations) {
            return { ok: false, reason: 'max_active_reservations_reached' };
          }
          for (const [asset, neededStr] of Object.entries(reservation.amountsByAsset)) {
            let reserved = 0n;
            for (const rec of sqlRows.values()) {
              if (rec.amountsByAsset?.[asset]) reserved += BigInt(rec.amountsByAsset[asset]);
            }
            if (reserved + BigInt(neededStr) > BigInt(spendableByAsset[asset] || '0')) {
              return {
                ok: false,
                reason: 'insufficient_spendable_inventory',
                asset,
                liveSpendable: spendableByAsset[asset] || '0',
                reserved: reserved.toString(),
                needed: neededStr,
              };
            }
          }
          sqlRows.set(reservation.quoteId, reservation);
          return { ok: true, reservation };
        });
      },
      async upsert(rec) {
        return withSqlTx(() => {
          sqlRows.set(rec.quoteId, rec);
          return rec;
        });
      },
      async remove(quoteId) {
        return withSqlTx(() => sqlRows.delete(quoteId));
      },
      async pruneExpired(nowMs) {
        return withSqlTx(() => {
          const out = [];
          for (const [k, rec] of sqlRows.entries()) {
            if (Number(rec.expiresAtMs || 0) <= nowMs) {
              sqlRows.delete(k);
              out.push(k);
            }
          }
          return out;
        });
      },
      async close() {},
    };

    const sqlServers = [0, 1, 2].map(() => {
      const id = generateTraderIdentity();
      return new SolverQuoteResponder({
        secretKeyHex: id.secretKeyHex,
        router,
        inventoryProvider: async () => 1_000_000_000_000n,
        wallets: { XMR: xmrWallet },
        config: mainnetCfg,
        reservationStore: sqlTxStore,
        minEdgeBps: 0,
        quoteTtlMs: 30_000,
        inventoryCacheTtlMs: 0,
        nowFn: () => clockMs,
      });
    });

    const sqlResults = await Promise.all(
      sqlServers.map((s) =>
        s.quoteAndSignRequest({
          inputAsset: 'EVR',
          outputAsset: 'XMR',
          amountInAtomic: '1500000000',
        })
      )
    );
    assert.equal(sqlResults.filter(Boolean).length, 1, 'Expected exactly 1 winner out of 3 simultaneous SQL-tx servers');
    assert.equal(tryReserveCalls, 3);
    assert.equal(sqlRows.size, 1);

    // --- Part C: Fail-closed rejection when a shared=true store omits atomic tryReserve ---
    const unsafeSharedStore = {
      shared: true,
      async loadAll() { return []; },
      async upsert(rec) { return rec; },
      async remove() { return false; },
      async pruneExpired() { return []; },
    };
    const unsafeResponder = new SolverQuoteResponder({
      secretKeyHex: generateTraderIdentity().secretKeyHex,
      router,
      inventoryProvider: async () => 1_000_000_000_000n,
      wallets: { XMR: xmrWallet },
      config: mainnetCfg,
      reservationStore: unsafeSharedStore,
      minEdgeBps: 0,
      nowFn: () => clockMs,
    });
    const initUnsafe = await unsafeResponder.init();
    assert.equal(initUnsafe.paused, true);
    assert.equal(unsafeResponder.isQuotingPaused(), true);
    assert.equal(unsafeResponder.pauseReason, 'non_transactional_shared_store');
    const refusedQuote = await unsafeResponder.quoteAndSignRequest({
      inputAsset: 'EVR',
      outputAsset: 'XMR',
      amountInAtomic: '1500000000',
    });
    assert.equal(refusedQuote, null, 'Non-transactional shared=true store must refuse to sign quotes');
  });

  it('Corrupted reservation file pauses quoting fail-closed without overwriting disk state and recovers via forensic archive + live BFT adoption', async () => {
    const { generateTraderIdentity } = require('../sdk/superdex-client');
    const {
      SolverQuoteResponder,
      RESERVATION_STORE_CORRUPTED,
    } = require('../sdk/solver-federation');
    const { generateMoneroStandardWallet } = require('../src/chains/monero');

    const mainnetCfg = JSON.parse(
      fs.readFileSync(path.join(__dirname, '..', 'config', 'superdex.config.mainnet.json'), 'utf8')
    );
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sdex-corrupt-res-'));
    const xmrWallet = generateMoneroStandardWallet();
    const solverId = generateTraderIdentity();
    const clockMs = 1_750_600_000_000;

    const router = {
      config: mainnetCfg,
      async quoteBestRoute() {
        return {
          ok: true,
          best: {
            venue: 'bitrue_l2+kraken_l2',
            route: ['EVR', 'USD', 'XMR'],
            amountOutAtomic: 600_000_000_000n,
            netSolverOutAtomic: 600_000_000_000n,
          },
        };
      },
    };

    try {
      const corruptCases = [
        { name: 'malformed_json', content: '{"version":1,"reservations":{"q1":' },
        { name: 'empty_truncated', content: '' },
        {
          name: 'invalid_bigint_schema',
          content: JSON.stringify({
            version: 1,
            reservations: {
              q_bad: {
                quoteId: 'q_bad',
                status: 'quoted',
                expiresAtMs: clockMs + 60_000,
                amountsByAsset: { XMR: 'NaN' },
              },
            },
          }),
        },
      ];

      for (const tc of corruptCases) {
        const caseFile = path.join(tmpDir, `${tc.name}.json`);
        fs.writeFileSync(caseFile, tc.content, { mode: 0o600 });

        let httpCalled = false;
        const responder = new SolverQuoteResponder({
          secretKeyHex: solverId.secretKeyHex,
          router,
          httpClient: async () => {
            httpCalled = true;
            return { statusCode: 200, text: '{"requests":[]}' };
          },
          inventoryProvider: async () => 1_000_000_000_000n,
          wallets: { XMR: xmrWallet },
          config: mainnetCfg,
          reservationFilePath: caseFile,
          minEdgeBps: 0,
          quoteTtlMs: 30_000,
          inventoryCacheTtlMs: 0,
          nowFn: () => clockMs,
        });

        const initRes = await responder.init();
        assert.equal(initRes.paused, true, `${tc.name}: init must pause quoting`);
        assert.equal(responder.isQuotingPaused(), true);
        assert.equal(responder.pauseReason, 'corrupted_reservation_store');
        assert.equal(responder.getReservationSummary(clockMs).quotingPaused, true);

        // Must refuse to sign quotes AND skip peer polling while paused
        const blocked = await responder.quoteAndSignRequest({
          inputAsset: 'EVR',
          outputAsset: 'XMR',
          amountInAtomic: '1500000000',
        });
        assert.equal(blocked, null, `${tc.name}: quoting must stay paused and return null`);

        const pollRes = await responder.pollPeerOnce('http://127.0.0.1:8420');
        assert.equal(pollRes.paused, true);
        assert.equal(httpCalled, false, `${tc.name}: paused responder must not poll peer for quotes`);

        // Must refuse manual resumeQuoting() while the underlying store is still corrupted
        assert.throws(
          () => responder.resumeQuoting(),
          (err) => err && err.code === RESERVATION_STORE_CORRUPTED
        );

        // Reconciling cluster intents must NOT overwrite the corrupted file on disk!
        await responder.reconcileClusterIntents({
          clusterId: 'cluster-corrupt-test',
          solverId: solverId.traderId,
          intents: [{
            id: 'rfq-inflight-1',
            status: 'delivery_submitted',
            winningSolver: solverId.traderId,
            inputAsset: 'EVR',
            outputAsset: 'XMR',
            promisedAmountOut: '600000000000',
          }],
        });
        assert.equal(
          fs.readFileSync(caseFile, 'utf8'),
          tc.content,
          `${tc.name}: corrupted file on disk must remain completely untouched for forensics`
        );

        // Recover safely: archive corrupted file -> adopt live BFT delivery_submitted swap -> resume quoting
        const recov = await responder.recoverCorruptedStore({
          intentsByCluster: {
            'cluster-corrupt-test': [{
              id: 'rfq-inflight-1',
              status: 'delivery_submitted',
              winningSolver: solverId.traderId,
              inputAsset: 'EVR',
              outputAsset: 'XMR',
              promisedAmountOut: '600000000000',
              deliveryTxid: 'bb'.repeat(32),
            }],
          },
        });
        assert.equal(recov.ok, true);
        assert.equal(recov.adoptedCount, 1);
        assert.ok(recov.backupFilePath && fs.existsSync(recov.backupFilePath));
        assert.equal(fs.readFileSync(recov.backupFilePath, 'utf8'), tc.content);
        assert.equal(fs.statSync(recov.backupFilePath).mode & 0o777, 0o600);
        assert.equal(fs.statSync(caseFile).mode & 0o777, 0o600);
        assert.equal(responder.isQuotingPaused(), false);

        // Because the 0.60 XMR in-flight swap was adopted during recovery, another 0.60 XMR quote is STILL blocked!
        assert.equal(responder.getReservedAtomic('XMR', clockMs), 600_060_000_000n);
        const stillBlockedByAdopted = await responder.quoteAndSignRequest({
          inputAsset: 'EVR',
          outputAsset: 'XMR',
          amountInAtomic: '1500000000',
        });
        assert.equal(stillBlockedByAdopted, null, 'Adopted in-flight swap must remain reserved after recovery');

        // Once the adopted in-flight swap settles, quoting immediately succeeds on the clean 0600 file
        await responder.completeIntentReservation('rfq-inflight-1', { clusterId: 'cluster-corrupt-test' });
        const qAfterRecovery = await responder.quoteAndSignRequest({
          inputAsset: 'EVR',
          outputAsset: 'XMR',
          amountInAtomic: '1500000000',
        });
        assert.ok(qAfterRecovery, `${tc.name}: quoting must work normally after recovery and settlement`);
      }
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('fetchLiveUsdPricesDaemon resolves all 18/18 assets (including EVR, XAH & EURC_SOL) via Kraken EURCUSD, per-symbol Bitrue 24hr, and CoinGecko fallback', async () => {
    const { fetchLiveUsdPricesDaemon } = require('../deploy/sashimono-web-daemon');

    const krakenPayload = {
      error: [],
      result: {
        XXBTZUSD: { c: ['47220.6'], o: '46000.0', v: ['100', '2500'], p: ['47000', '46900'] },
        XLTCZUSD: { c: ['43.97'], o: '43.00', v: ['100', '5000'], p: ['43.5', '43.5'] },
        XXMRZUSD: { c: ['377.01'], o: '360.0', v: ['100', '4000'], p: ['370', '370'] },
        XZECZUSD: { c: ['680.6'], o: '650.0', v: ['100', '1000'], p: ['670', '670'] },
        DASHUSD:  { c: ['29.357'], o: '28.5', v: ['100', '3000'], p: ['29', '29'] },
        SOLUSD:   { c: ['60.20'], o: '58.0', v: ['100', '150000'], p: ['59.5', '59.5'] },
        ALGOUSD:  { c: ['0.10424'], o: '0.101', v: ['100', '2000000'], p: ['0.103', '0.103'] },
        NEARUSD:  { c: ['2.3974'], o: '2.31', v: ['100', '500000'], p: ['2.35', '2.35'] },
        ADAUSD:   { c: ['0.133665'], o: '0.13', v: ['100', '8000000'], p: ['0.132', '0.132'] },
        XXRPZUSD: { c: ['0.79344'], o: '0.78', v: ['100', '20000000'], p: ['0.79', '0.79'] },
        XXLMZUSD: { c: ['0.119221'], o: '0.115', v: ['100', '9000000'], p: ['0.118', '0.118'] },
        EURCUSD:  { c: ['1.06665'], o: '1.06683', v: ['100', '1154667'], p: ['1.0666', '1.06665'] },
      },
    };

    // Case 1: Kraken + Bitrue per-symbol 24hr succeed (must NEVER call deprecated parameterless /api/v1/ticker/price!)
    const mockHttpPrimary = async (url) => {
      assert.equal(url.includes('/api/v1/ticker/price'), false, 'Must not call deprecated HTTP-412 parameterless Bitrue endpoint');
      if (url.includes('api.kraken.com/0/public/Ticker')) {
        assert.ok(url.includes('EURCUSD'), 'Kraken Ticker query must request EURCUSD');
        return { statusCode: 200, headers: {}, text: JSON.stringify(krakenPayload) };
      }
      if (url.includes('ticker/24hr?symbol=EVRUSDT')) {
        return { statusCode: 200, headers: {}, text: JSON.stringify([{ symbol: 'EVRUSDT', lastPrice: '0.1546', priceChangePercent: '12.60', quoteVolume: '6220.72' }]) };
      }
      if (url.includes('ticker/24hr?symbol=XAHUSDT')) {
        return { statusCode: 200, headers: {}, text: JSON.stringify([{ symbol: 'XAHUSDT', lastPrice: '0.03181', priceChangePercent: '0.82', quoteVolume: '17701.39' }]) };
      }
      return { statusCode: 503, headers: {}, text: '{}' };
    };

    const res1 = await fetchLiveUsdPricesDaemon({ httpClient: mockHttpPrimary });
    assert.equal(res1.ok, true);
    const expected18 = [
      'BTC', 'LTC', 'XMR', 'ZEC', 'DASH', 'SOL', 'ALGO', 'NEAR', 'ADA',
      'XRP', 'XLM', 'EVR', 'XAH', 'RLUSD', 'USDC_XRP', 'USDC_SOL', 'USDC_XLM', 'USDC_ALGO', 'EURC_SOL',
    ];
    for (const sym of expected18) {
      assert.ok(res1.prices[sym] > 0, `Expected positive live price for ${sym}, got ${res1.prices[sym]}`);
    }
    assert.equal(res1.prices.EVR, 0.1546);
    assert.equal(res1.sources.EVR, 'bitrue');
    assert.equal(res1.changes24h.EVR, 12.6);
    assert.equal(res1.prices.XAH, 0.03181);
    assert.equal(res1.sources.XAH, 'bitrue');
    assert.equal(res1.prices.EURC_SOL, 1.06665);
    assert.equal(res1.sources.EURC_SOL, 'kraken');

    // Case 2: Bitrue blocked (412/503) -> CoinGecko backup supplies EVR, XAH & EURC_SOL cleanly!
    const mockHttpCgBackup = async (url) => {
      if (url.includes('api.coingecko.com/api/v3/simple/price')) {
        return {
          statusCode: 200,
          headers: {},
          text: JSON.stringify({
            evernode: { usd: 0.1545, usd_24h_change: 12.62, usd_24h_vol: 986.23 },
            xahau: { usd: 0.03179, usd_24h_change: 0.84, usd_24h_vol: 2676.22 },
            'euro-coin': { usd: 1.067, usd_24h_change: -0.01, usd_24h_vol: 11576406 },
          }),
        };
      }
      return { statusCode: 412, headers: {}, text: '{}' };
    };
    const res2 = await fetchLiveUsdPricesDaemon({ httpClient: mockHttpCgBackup });
    assert.equal(res2.ok, true);
    assert.equal(res2.prices.EVR, 0.1545);
    assert.equal(res2.sources.EVR, 'coingecko');
    assert.equal(res2.prices.XAH, 0.03179);
    assert.equal(res2.sources.XAH, 'coingecko');
    assert.equal(res2.prices.EURC_SOL, 1.067);
    assert.equal(res2.sources.EURC_SOL, 'coingecko');
  });

  it('Direct $0-float pass-through quotes (Xahau/XRPL/Jupiter/1Click/THORChain), dry=false deposit binding, RFQ competition & strict no-fabrication on EVR->XMR', async () => {
    const { createSashimonoWebServer } = require('../deploy/sashimono-web-daemon');
    const { generateTraderIdentity, verifyExecutableSolverQuote } = require('../sdk/superdex-client');
    const { SolverQuoteResponder } = require('../sdk/solver-federation');

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sdex-pt-test-'));
    const btcDepositAddr = 'bc1q62jdkwdwxhuxrtdz85e2gftc50fshnf3u7ze8w';
    const dashDepositAddr = 'XekiLaxnqpFb2m4NQAEcsKutZcZgcyfo6W';
    const userSolDest = 'So11111111111111111111111111111111111111112';
    const userXrpDest = 'rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe';
    const userBtcRefund = 'bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh';
    const userDashRefund = 'XekiLaxnqpFb2m4NQAEcsKutZcZgcyfo6W';

    const mockHttp = async (url, opts = {}) => {
      // Xahau Native DEX EVR <-> XAH book_offers
      if (url.includes('xahau.mock')) {
        return {
          statusCode: 200,
          headers: {},
          text: JSON.stringify({
            result: {
              offers: [{ TakerPays: { currency: 'EVR', value: '500' }, TakerGets: '2500000000' }], // 1 EVR = 5 XAH
            },
          }),
        };
      }
      // XRPL Native DEX XRP <-> RLUSD book_offers
      if (url.includes('xrpl.mock')) {
        return {
          statusCode: 200,
          headers: {},
          text: JSON.stringify({
            result: {
              offers: [{ TakerPays: '500000000', TakerGets: { currency: '524C555344000000000000000000000000000000', value: '400' } }], // 1 XRP = 0.80 RLUSD
            },
          }),
        };
      }
      // Solana Jupiter v1 /quote
      if (url.includes('jupiter.mock/quote')) {
        return {
          statusCode: 200,
          headers: {},
          text: JSON.stringify({
            inputMint: 'So11111111111111111111111111111111111111112',
            outputMint: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v',
            inAmount: '1000000000',
            outAmount: '60150000', // 60.15 USDC_SOL
          }),
        };
      }
      // NEAR Intents 1Click /v0/quote
      if (url.includes('1click.mock/v0/quote')) {
        const body = JSON.parse(opts.body || '{}');
        if (body.originAsset === 'nep141:btc.omft.near' && body.destinationAsset === 'nep141:sol.omft.near') {
          return {
            statusCode: 201,
            headers: {},
            text: JSON.stringify({
              quote: {
                amountOut: '7850000000',
                minAmountOut: '7800000000', // 7.80 SOL (beats THORChain 7.50 SOL)
                depositAddress: body.dry ? undefined : btcDepositAddr,
                depositMemo: null,
              },
            }),
          };
        }
        if (body.originAsset === 'nep141:dash.omft.near' && body.destinationAsset === 'nep141:xrp.omft.near') {
          return {
            statusCode: 201,
            headers: {},
            text: JSON.stringify({
              quote: {
                amountOut: '37000000',
                minAmountOut: '36500000', // 36.5 XRP
                depositAddress: body.dry ? undefined : dashDepositAddr,
                depositMemo: null,
              },
            }),
          };
        }
        return { statusCode: 400, headers: {}, text: '{"message":"unsupported"}' };
      }
      // THORChain v3 /thorchain/quote/swap
      if (url.includes('thor.mock/thorchain/quote/swap')) {
        return {
          statusCode: 200,
          headers: {},
          text: JSON.stringify({
            expected_amount_out: '750000000', // 7.50 SOL (1e8)
            inbound_address: btcDepositAddr,
            memo: `=:SOL.SOL:${userSolDest}`,
            dust_threshold: '10000',
            expiry: Math.floor(Date.now() / 1000) + 600,
          }),
        };
      }
      return { statusCode: 503, headers: {}, text: '{}' };
    };

    const srv = createSashimonoWebServer({
      webDir: tmpDir,
      clusterWebMeta: {
        clusterId: 'superdex-pt-cluster',
        mode: 'evernode',
        quorumThreshold: 7,
        quorumSize: 10,
        feeBps: 25,
        endpoints: ['wss://127.0.0.1:9999'],
      },
      xahauRpcUrls: ['https://xahau.mock'],
      xrplRpcUrls: ['https://xrpl.mock'],
      near1ClickBaseUrl: 'https://1click.mock',
      thornodeBaseUrl: 'https://thor.mock',
      jupiterBaseUrl: 'https://jupiter.mock',
      httpClient: mockHttp,
    });

    let responder = null;
    try {
      const info = await srv.listen(0, '127.0.0.1');
      const base = `http://127.0.0.1:${info.port}`;

      // 1. EVR -> XAH with 0 RFQ solvers -> Atomic Xahau Native DEX quote!
      const qEvrXah = JSON.parse((await httpRequest(`${base}/api/federation/quote`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ inputAsset: 'EVR', outputAsset: 'XAH', amountInAtomic: '10000000', timeoutMs: 300 }),
      })).text);
      assert.equal(qEvrXah.executable, true);
      assert.equal(qEvrXah.executionMode, 'native_l1_dex');
      assert.equal(qEvrXah.bestSolverQuote.venue, 'xahau_dex');
      assert.equal(qEvrXah.bestSolverQuote.guaranteedOutAtomic, '50000000');
      assert.equal(verifyExecutableSolverQuote(qEvrXah.bestSolverQuote, { expectedInputAsset: 'EVR', expectedOutputAsset: 'XAH' }).ok, true);

      // 2. XRP -> RLUSD with 0 RFQ solvers -> Atomic XRPL Native DEX quote!
      const qXrpRlusd = JSON.parse((await httpRequest(`${base}/api/federation/quote`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ inputAsset: 'XRP', outputAsset: 'RLUSD', amountInAtomic: '10000000', timeoutMs: 300 }),
      })).text);
      assert.equal(qXrpRlusd.executable, true);
      assert.equal(qXrpRlusd.executionMode, 'native_l1_dex');
      assert.equal(qXrpRlusd.bestSolverQuote.venue, 'xrpl_dex');
      assert.equal(qXrpRlusd.bestSolverQuote.guaranteedOutAtomic, '8000000');

      // 3. SOL -> USDC_SOL with 0 RFQ solvers -> Atomic Solana Jupiter quote!
      const qSolUsdc = JSON.parse((await httpRequest(`${base}/api/federation/quote`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ inputAsset: 'SOL', outputAsset: 'USDC_SOL', amountInAtomic: '1000000000', timeoutMs: 300 }),
      })).text);
      assert.equal(qSolUsdc.executable, true);
      assert.equal(qSolUsdc.executionMode, 'native_l1_dex');
      assert.equal(qSolUsdc.bestSolverQuote.venue, 'solana_jupiter');
      assert.equal(qSolUsdc.bestSolverQuote.guaranteedOutAtomic, '60150000');
      assert.ok(qSolUsdc.bestSolverQuote.jupiterQuote);

      // 4. BTC -> SOL competes NEAR 1Click (7.80 SOL) vs THORChain (7.50 SOL) -> picks 1Click!
      const qBtcSol = JSON.parse((await httpRequest(`${base}/api/federation/quote`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ inputAsset: 'BTC', outputAsset: 'SOL', amountInAtomic: '1000000', timeoutMs: 400 }),
      })).text);
      assert.equal(qBtcSol.executable, true);
      assert.equal(qBtcSol.executionMode, 'passthrough_upstream');
      assert.equal(qBtcSol.bestSolverQuote.venue, 'near_intents_1click');
      assert.equal(qBtcSol.bestSolverQuote.guaranteedOutAtomic, '7800000000');

      // 5. DASH -> XRP dry=false WITHOUT refundAddr MUST fail closed (non-custodial refund safety!)
      const qDashNoRefund = JSON.parse((await httpRequest(`${base}/api/federation/quote`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          inputAsset: 'DASH',
          outputAsset: 'XRP',
          amountInAtomic: '100000000',
          dry: false,
          destAddr: userXrpDest,
          preferredExecutionMode: 'passthrough_upstream',
        }),
      })).text);
      assert.equal(qDashNoRefund.executable, false);
      assert.equal(qDashNoRefund.reason, 'refund_address_required');

      // 6. DASH -> XRP dry=false WITH valid refundAddr & destAddr returns signed bound depositAddress!
      const qDashLive = JSON.parse((await httpRequest(`${base}/api/federation/quote`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          inputAsset: 'DASH',
          outputAsset: 'XRP',
          amountInAtomic: '100000000',
          dry: false,
          destAddr: userXrpDest,
          refundAddr: userDashRefund,
          preferredExecutionMode: 'passthrough_upstream',
        }),
      })).text);
      assert.equal(qDashLive.executable, true);
      assert.equal(qDashLive.executionMode, 'passthrough_upstream');
      const dashVer = verifyExecutableSolverQuote(qDashLive.bestSolverQuote, {
        expectedInputAsset: 'DASH',
        expectedOutputAsset: 'XRP',
        expectedDestAddr: userXrpDest,
        requireDepositAddress: true,
        minRemainingTtlMs: 5000,
      });
      assert.equal(dashVer.ok, true);
      assert.equal(dashVer.depositAddress, dashDepositAddr);
      assert.equal(dashVer.boundRefundAddr, userDashRefund);

      // 7. BTC -> SOL dry=false WITH refundAddr binds 1Click depositAddress & userSolDest
      const qBtcLive = JSON.parse((await httpRequest(`${base}/api/federation/quote`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          inputAsset: 'BTC',
          outputAsset: 'SOL',
          amountInAtomic: '1000000',
          dry: false,
          destAddr: userSolDest,
          refundAddr: userBtcRefund,
          preferredExecutionMode: 'passthrough_upstream',
        }),
      })).text);
      assert.equal(qBtcLive.executable, true);
      assert.equal(
        verifyExecutableSolverQuote(qBtcLive.bestSolverQuote, {
          expectedInputAsset: 'BTC',
          expectedOutputAsset: 'SOL',
          expectedDestAddr: userSolDest,
          requireDepositAddress: true,
        }).ok,
        true
      );

      // 8. EVR -> XMR with 0 RFQ solvers MUST still return executable: false (never fabricates from CEX!)
      const qEvrXmr = JSON.parse((await httpRequest(`${base}/api/federation/quote`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ inputAsset: 'EVR', outputAsset: 'XMR', amountInAtomic: '100000000', timeoutMs: 250 }),
      })).text);
      assert.equal(qEvrXmr.executable, false);
      assert.equal(qEvrXmr.bestSolverQuote, null);
      assert.equal(qEvrXmr.reason, 'no_active_solver_quote');

      // 9. Competition: when an RFQ solver offers HIGHER output on BTC -> SOL (8.10 SOL > 7.80 SOL), rfq_vault wins!
      const solverId = generateTraderIdentity();
      responder = new SolverQuoteResponder({
        secretKeyHex: solverId.secretKeyHex,
        router: {
          async quoteBestRoute({ inputAsset, outputAsset }) {
            if (inputAsset === 'BTC' && outputAsset === 'SOL') {
              return { ok: true, best: { venue: 'direct_l1_solver', route: ['BTC', 'SOL'], amountOutAtomic: 8_100_000_000n, netSolverOutAtomic: 8_100_000_000n } };
            }
            return { ok: false };
          },
        },
        peerUrls: [base],
        clusterId: 'superdex-pt-cluster',
        minEdgeBps: 0,
        waitMs: 1200,
      });
      responder.start();
      await new Promise((r) => setTimeout(r, 60));

      const qCompete = JSON.parse((await httpRequest(`${base}/api/federation/quote`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ inputAsset: 'BTC', outputAsset: 'SOL', amountInAtomic: '1000000', timeoutMs: 900 }),
      })).text);
      assert.equal(qCompete.executable, true);
      assert.equal(qCompete.executionMode, 'rfq_vault');
      assert.equal(qCompete.bestSolverQuote.solverId, solverId.traderId);
      assert.equal(qCompete.bestSolverQuote.guaranteedOutAtomic, '8100000000');
      assert.ok(qCompete.allSolverQuotes.length >= 2, 'Expected both RFQ solver and pass-through quote in competition');
    } finally {
      if (responder) responder.stop();
      await srv.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('Xahau on-chain cluster discovery beacon round-trip & FederatedSolverMesh zero-config auto-attachment', async () => {
    const { createSashimonoWebServer } = require('../deploy/sashimono-web-daemon');
    const { generateTraderIdentity, verifyExecutableSolverQuote } = require('../sdk/superdex-client');
    const {
      XAHAU_DISCOVERY_BEACON_ACCOUNT,
      XAHAU_DISCOVERY_DEST_TAG,
      signClusterDiscoveryBeacon,
      verifyClusterDiscoveryBeacon,
      buildXahauDiscoveryBeaconTx,
      discoverClustersFromXahau,
      FederatedSolverMesh,
    } = require('../sdk/solver-federation');

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sdex-xahau-disc-'));
    const ownerId = generateTraderIdentity();
    const solverId = generateTraderIdentity();
    const srv = createSashimonoWebServer({
      webDir: tmpDir,
      clusterWebMeta: {
        clusterId: 'superdex-auto-disc-7of10',
        mode: 'evernode',
        quorumThreshold: 7,
        quorumSize: 10,
        feeBps: 25,
        codeHash: 'aa'.repeat(32),
        endpoints: ['wss://127.0.0.1:9991', 'wss://127.0.0.1:9992'],
      },
      enableDirectPassthrough: false,
    });

    let mesh = null;
    try {
      const info = await srv.listen(0, '127.0.0.1');
      const clusterWebUrl = `http://127.0.0.1:${info.port}`;

      // 1. Sign a valid cluster beacon + build 1-drop Xahau Payment tx to ACCOUNT_ONE
      const nowMs = Date.now();
      const validBeacon = signClusterDiscoveryBeacon(
        {
          clusterId: 'superdex-auto-disc-7of10',
          webUrls: [clusterWebUrl],
          quorumThreshold: 7,
          quorumSize: 10,
          feeBps: 25,
          codeHash: 'aa'.repeat(32),
          issuedAtMs: nowMs,
          expiresAtMs: nowMs + 3600_000,
        },
        ownerId.secretKeyHex
      );
      assert.equal(verifyClusterDiscoveryBeacon(validBeacon, { nowMs, minQuorumThreshold: 7 }).ok, true);

      const beaconTx = buildXahauDiscoveryBeaconTx({
        account: 'rUBL6ea9Zp95JRXACnaXAJ63L8YS3YzJGB',
        signedBeacon: validBeacon,
        sequence: 42,
      });
      assert.equal(beaconTx.Destination, XAHAU_DISCOVERY_BEACON_ACCOUNT);
      assert.equal(beaconTx.DestinationTag, XAHAU_DISCOVERY_DEST_TAG);
      assert.equal(beaconTx.Amount, '1');
      assert.equal(beaconTx.NetworkID, 21337);

      // Build noise/attack txs: tampered signature, expired beacon, wrong DestinationTag
      const tamperedBeacon = { ...validBeacon, clusterId: 'superdex-spoofed' };
      const tamperedTx = {
        ...beaconTx,
        hash: 'BB'.repeat(32),
        Memos: [{ Memo: { MemoType: beaconTx.Memos[0].Memo.MemoType, MemoData: Buffer.from(JSON.stringify(tamperedBeacon), 'utf8').toString('hex').toUpperCase() } }],
      };
      const expiredBeacon = signClusterDiscoveryBeacon(
        {
          clusterId: 'superdex-expired',
          webUrls: ['https://expired.example.com'],
          quorumThreshold: 7,
          quorumSize: 10,
          issuedAtMs: nowMs - 7200_000,
          expiresAtMs: nowMs - 1000,
        },
        ownerId.secretKeyHex
      );
      const expiredTx = buildXahauDiscoveryBeaconTx({
        account: 'rUBL6ea9Zp95JRXACnaXAJ63L8YS3YzJGB',
        signedBeacon: expiredBeacon,
        sequence: 41,
      });
      const wrongTagTx = { ...beaconTx, DestinationTag: 999999 };

      // 2. Mock Xahau JSON-RPC `account_tx` returning mixed real + attack txs
      const mockXahauAndClusterHttp = async (url, opts) => {
        if (String(url).includes('xahau-rpc.mock')) {
          return {
            statusCode: 200,
            headers: {},
            text: JSON.stringify({
              result: {
                transactions: [
                  { validated: true, meta: { TransactionResult: 'tesSUCCESS' }, tx: tamperedTx },
                  { validated: true, meta: { TransactionResult: 'tesSUCCESS' }, tx: expiredTx },
                  { validated: true, meta: { TransactionResult: 'tesSUCCESS' }, tx: wrongTagTx },
                  { validated: true, meta: { TransactionResult: 'tesSUCCESS' }, tx: { ...beaconTx, hash: 'AA'.repeat(32), ledger_index: 27952000 } },
                ],
              },
            }),
          };
        }
        return httpRequest(url, opts);
      };

      const discRes = await discoverClustersFromXahau({
        rpcUrls: ['https://xahau-rpc.mock'],
        minQuorumThreshold: 3,
        nowMs,
        httpClient: mockXahauAndClusterHttp,
      });
      assert.equal(discRes.ok, true);
      assert.equal(discRes.clusters.length, 1, 'Tampered, expired, and wrong-tag beacons must be filtered out');
      assert.equal(discRes.clusters[0].clusterId, 'superdex-auto-disc-7of10');
      assert.deepEqual(discRes.clusters[0].webUrls, [clusterWebUrl]);

      // 3. FederatedSolverMesh with ZERO static peerUrls auto-discovers cluster via Xahau & serves EVR -> XMR quotes!
      mesh = new FederatedSolverMesh({
        secretKeyHex: solverId.secretKeyHex,
        router: {
          async quoteBestRoute({ inputAsset, outputAsset }) {
            if (inputAsset === 'EVR' && outputAsset === 'XMR') {
              return { ok: true, best: { venue: 'bitrue_l2+kraken_l2', route: ['EVR', 'USD', 'XMR'], amountOutAtomic: 40_000_000_000n, netSolverOutAtomic: 39_500_000_000n } };
            }
            return { ok: false };
          },
        },
        peerUrls: [],
        enableXahauDiscovery: true,
        xahauDiscoveryRpcUrls: ['https://xahau-rpc.mock'],
        minRemoteQuorumThreshold: 7,
        minEdgeBps: 10,
        httpClient: mockXahauAndClusterHttp,
      });

      const found = await mesh.discoverClusters();
      assert.equal(found.length, 1);
      assert.equal(found[0].clusterId, 'superdex-auto-disc-7of10');
      mesh.startQuoteResponder();
      await new Promise((r) => setTimeout(r, 80));

      const qEvrXmr = JSON.parse((await httpRequest(`${clusterWebUrl}/api/federation/quote`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ inputAsset: 'EVR', outputAsset: 'XMR', amountInAtomic: '100000000', timeoutMs: 1200 }),
      })).text);
      assert.equal(qEvrXmr.ok, true);
      assert.equal(qEvrXmr.executable, true);
      assert.equal(qEvrXmr.bestSolverQuote.solverId, solverId.traderId);
      assert.equal(
        verifyExecutableSolverQuote(qEvrXmr.bestSolverQuote, {
          expectedClusterId: 'superdex-auto-disc-7of10',
          expectedInputAsset: 'EVR',
          expectedOutputAsset: 'XMR',
        }).ok,
        true
      );
    } finally {
      if (mesh) mesh.stopQuoteResponder();
      await srv.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('tracks Evernode lease shutoff countdown, live Xahau evnExtendSuccess extensions, EVR fuel shortfall, and automatic webhook watchdog alerts in Operator Dashboard', async () => {
    const {
      createSashimonoWebServer,
      sha256Hex,
      EVN_EXTEND_SUCCESS_HEX,
      momentToUnixTimestampMsDaemon,
      computeClusterLeaseTelemetry,
    } = require('../deploy/sashimono-web-daemon');

    const nowMs = Date.now();
    const curMoment = Math.floor((Math.floor(nowMs / 1000) - 1702531862) / 3600);
    const opAddr = 'rUBL6ea9Zp95JRXACnaXAJ63L8YS3YzJGB';
    const host1 = 'rN7n7otQDd6FczFgLdSqtcsAUxDkw6fzRH';
    const host2 = 'rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe';

    // 1. Pure unit check on 7-of-10 quorumLossTimestampMs & EVR fuel math
    const tenNodes = Array.from({ length: 10 }, (_, i) => ({
      index: i + 1,
      domain: `node${i + 1}.evernode.test`,
      hostAddress: i === 0 ? host1 : (i === 1 ? host2 : `rHost${String(i).padStart(26, 'A')}`),
      leaseAmountEvr: 0.001,
      expiryMoment: curMoment + (i < 3 ? 200 : 336), // 3 hosts expire at +200h, 4th+ at +336h
    }));
    const unitTelemetry = computeClusterLeaseTelemetry({
      clusterWebMeta: {
        clusterId: 'superdex-14d-unit',
        quorumSize: 10,
        quorumThreshold: 7,
        operatorAddress: opAddr,
        nodes: tenNodes,
      },
      liveOperator: { ok: true, address: opAddr, xahBalance: 25, ownerCount: 12, evrBalance: 4.0 },
      evrXahRate: 5.0,
      nowMs,
    });
    assert.equal(unitTelemetry.tracked, true);
    assert.equal(unitTelemetry.status, 'healthy');
    assert.equal(unitTelemetry.minExpiryMoment, curMoment + 200);
    assert.equal(unitTelemetry.shutoffTimestampMs, momentToUnixTimestampMsDaemon(curMoment + 200));
    // For 7-of-10 (f=3), quorum is only lost when the 4th earliest host expires (+336h)
    assert.equal(unitTelemetry.quorumLossTimestampMs, momentToUnixTimestampMsDaemon(curMoment + 336));
    assert.equal(unitTelemetry.evrBurnPerHour, 0.01);
    assert.equal(unitTelemetry.evrBurnPerDay, 0.24);
    assert.equal(unitTelemetry.evrNeeded14d, 3.36);
    assert.equal(unitTelemetry.needsMoreEvr, false);
    assert.equal(unitTelemetry.evrShortfallFor14d, 0);

    // 2. End-to-end Operator Dashboard HTTP test with live Xahau RPC + webhook delivery + live extension detection
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sdex-lease-dash-'));
    const webDir = path.join(tmpDir, 'web');
    const cacheDir = path.join(tmpDir, 'cache');
    fs.mkdirSync(webDir, { recursive: true });
    fs.mkdirSync(cacheDir, { recursive: true });
    fs.writeFileSync(path.join(webDir, 'index.html'), '<html>ok</html>');
    fs.writeFileSync(path.join(webDir, 'operator.html'), '<html>operator</html>');

    const opToken = crypto.randomBytes(32).toString('hex');
    const opTokenSha = sha256Hex(opToken);

    let mockExtendedTxs = [];
    const webhookHits = [];
    const mockHttp = async (url, opts) => {
      if (String(url).includes('xahau-lease.mock')) {
        const reqBody = JSON.parse(opts.body || '{}');
        const method = reqBody.method;
        if (method === 'account_info') {
          return {
            statusCode: 200,
            headers: {},
            text: JSON.stringify({
              result: {
                account_data: {
                  Account: opAddr,
                  Balance: '2500000', // 2.5 XAH (mostly reserve -> very low free XAH)
                  OwnerCount: 4,
                },
              },
            }),
          };
        }
        if (method === 'account_lines') {
          return {
            statusCode: 200,
            headers: {},
            text: JSON.stringify({
              result: {
                lines: [{ currency: 'EVR', balance: '0.15' }],
              },
            }),
          };
        }
        if (method === 'account_tx') {
          return {
            statusCode: 200,
            headers: {},
            text: JSON.stringify({
              result: { transactions: mockExtendedTxs },
            }),
          };
        }
      }
      if (String(url).includes('127.0.0.1/lease-hook')) {
        webhookHits.push(JSON.parse(opts.body || '{}'));
        return { statusCode: 200, headers: {}, text: '{"ok":true}' };
      }
      return httpRequest(url, opts);
    };

    const srv = createSashimonoWebServer({
      webDir,
      cacheDir,
      operatorTokenSha256: opTokenSha,
      xahauRpcUrls: ['https://xahau-lease.mock'],
      httpClient: mockHttp,
      clusterWebMeta: {
        clusterId: 'superdex-lease-e2e',
        mode: 'evernode',
        quorumSize: 2,
        quorumThreshold: 2,
        targetLeaseMoments: 336,
        operatorAddress: opAddr,
        nodes: [
          { index: 1, domain: 'n1.evernode.test', hostAddress: host1, uriTokenId: 'AA'.repeat(32), leaseAmountEvr: 0.001, expiryMoment: curMoment + 10 },
          { index: 2, domain: 'n2.evernode.test', hostAddress: host2, uriTokenId: 'BB'.repeat(32), leaseAmountEvr: 0.001, expiryMoment: curMoment + 10 },
        ],
      },
    });
    const info = await srv.listen(0, '127.0.0.1');
    const baseUrl = `http://127.0.0.1:${info.port}`;

    try {
      // Public /superdex-meta.json MUST NOT leak operatorAddress
      const pubMeta = JSON.parse((await httpRequest(`${baseUrl}/superdex-meta.json`)).text);
      assert.equal(pubMeta.operatorAddress, undefined);

      // Authenticated /api/operator/overview sees critical 10h remaining + low EVR shortfall
      const ov1 = JSON.parse((await httpRequest(`${baseUrl}/api/operator/overview`, {
        headers: { Authorization: `Bearer ${opToken}` },
      })).text);
      assert.equal(ov1.ok, true);
      assert.equal(ov1.operatorAddress, opAddr);
      assert.equal(ov1.leaseTelemetry.tracked, true);
      assert.equal(ov1.leaseTelemetry.status, 'critical');
      assert.equal(ov1.leaseTelemetry.needsMoreEvr, true);
      assert.ok(ov1.leaseTelemetry.evrShortfallFor14d > 0.4);
      assert.equal(ov1.leaseTelemetry.extendCommand14d, 'npm run lease:extend');

      // Saving webhook alert policy immediately triggers webhook because 10h <= 24h threshold
      const saveRes = JSON.parse((await httpRequest(`${baseUrl}/api/operator/lease-alerts`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${opToken}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          webhookUrl: 'http://127.0.0.1/lease-hook',
          warnHours: [72, 24, 6, 2],
        }),
      })).text);
      assert.equal(saveRes.ok, true);
      assert.equal(saveRes.checkResult.alertsFired, 1);
      assert.equal(saveRes.checkResult.webhookSent, true);
      assert.equal(webhookHits.length, 1);
      assert.equal(webhookHits[0].event, 'superdex_lease_alert');
      assert.equal(webhookHits[0].thresholdHours, 24);
      assert.equal(webhookHits[0].needsMoreEvr, true);
      assert.equal(webhookHits[0].extendCommand, 'npm run lease:extend');

      // Now simulate live `npm run lease:extend` confirmed by hosts via Xahau `evnExtendSuccess` memos (4-byte UInt32BE)
      const newExpiryMoment = curMoment + 336;
      const newExpiryHex = Buffer.alloc(4);
      newExpiryHex.writeUInt32BE(newExpiryMoment, 0);
      mockExtendedTxs = [host1, host2].map((h) => ({
        meta: { TransactionResult: 'tesSUCCESS' },
        tx: {
          TransactionType: 'Payment',
          Account: h,
          Destination: opAddr,
          Memos: [
            {
              Memo: {
                MemoType: EVN_EXTEND_SUCCESS_HEX,
                MemoData: newExpiryHex.toString('hex').toUpperCase(),
              },
            },
          ],
        },
      }));

      const ov2 = JSON.parse((await httpRequest(`${baseUrl}/api/operator/overview?refresh=1`, {
        headers: { Authorization: `Bearer ${opToken}` },
      })).text);
      assert.equal(ov2.ok, true);
      assert.equal(ov2.leaseTelemetry.minExpiryMoment, newExpiryMoment);
      assert.equal(ov2.leaseTelemetry.status, 'healthy');
      assert.equal(ov2.leaseTelemetry.extendedLiveCount, 2);
      assert.ok(ov2.leaseTelemetry.remainingHours > 330);
    } finally {
      await srv.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('supports all 39 assets across 27 chains (contract, configs, icons, aliases, colon-safe KAS/CC memos, 18-dec pricing & 1,482 aggregator pairs)', () => {
    const vm = require('vm');
    const { DEFAULT_ASSETS, priceFromHumanDecimal, parsePair } = require('../src/core/amounts');
    const {
      SUPPORTED_CHAINS: VAULT_CHAINS,
      isValidChainAddress: isValidVaultAddr,
      parseSuperDexMemo,
    } = require('../src/core/vaults');
    const client = require('../sdk/superdex-client');
    const browserAgg = require('../sdk/aggregator-browser');
    const mainnetCfg = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'config', 'superdex.config.mainnet.json'), 'utf8'));
    const exampleCfg = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'config', 'superdex.config.example.json'), 'utf8'));

    const NEW_21 = [
      'ETH', 'QNT', 'LINK', 'ONDO', 'WLFI', 'HBAR', 'XDC', 'SHX', 'ZBCN', 'XPR',
      'DOGE', 'AVAX', 'CC', 'SUI', 'ATOM', 'DOT', 'FLR', 'NIGHT', 'VET', 'KAS', 'IOTA',
    ];
    const ALL_39 = Object.keys(DEFAULT_ASSETS);
    assert.equal(ALL_39.length, 39);
    assert.equal(VAULT_CHAINS.length, 27);
    assert.equal(client.SUPPORTED_CHAINS.length, 27);

    // Load web/icons.js in a lightweight window sandbox and verify all 39 icons are non-fallback SVGs
    const iconSandbox = { window: {} };
    vm.runInNewContext(fs.readFileSync(path.join(__dirname, '..', 'web', 'icons.js'), 'utf8'), iconSandbox);
    const Icons = iconSandbox.window.SuperDexIcons;
    const fallbackSvg = Icons.getAssetSvg('__UNKNOWN_SYM__', 28);

    for (const sym of NEW_21) {
      assert.ok(DEFAULT_ASSETS[sym], `DEFAULT_ASSETS missing ${sym}`);
      assert.ok(mainnetCfg.assets[sym], `mainnet config missing ${sym}`);
      assert.ok(exampleCfg.assets[sym], `example config missing ${sym}`);
      assert.equal(mainnetCfg.assets[sym].decimals, DEFAULT_ASSETS[sym].decimals);
      assert.equal(mainnetCfg.assets[sym].chain, DEFAULT_ASSETS[sym].chain);
      assert.ok(client.SUPERDEX_COMPLIANT_CATALOG[sym], `SDK catalog missing ${sym}`);
      assert.ok(mainnetCfg.confirmations[DEFAULT_ASSETS[sym].chain], `confirmations missing ${DEFAULT_ASSETS[sym].chain}`);
      const svg = Icons.getAssetSvg(sym, 28);
      assert.ok(svg.startsWith('<svg') && svg !== fallbackSvg, `Expected dedicated official SVG for ${sym}`);
      assert.ok(Icons.CHAIN_NAMES[DEFAULT_ASSETS[sym].chain], `CHAIN_NAMES missing ${DEFAULT_ASSETS[sym].chain}`);
    }

    // Verify requested search aliases (zbec -> ZBCN, wfi -> WLFI, canton -> CC, midnight -> NIGHT, proton -> XPR)
    assert.ok(client.SUPERDEX_COMPLIANT_CATALOG.ZBCN.aliases.includes('zbec'));
    assert.ok(client.SUPERDEX_COMPLIANT_CATALOG.WLFI.aliases.includes('wfi'));
    assert.ok(client.SUPERDEX_COMPLIANT_CATALOG.CC.aliases.includes('canton'));
    assert.ok(client.SUPERDEX_COMPLIANT_CATALOG.NIGHT.aliases.includes('midnight'));
    assert.ok(client.SUPERDEX_COMPLIANT_CATALOG.XPR.aliases.includes('proton'));
    assert.ok(client.SUPERDEX_COMPLIANT_CATALOG.ONDO.aliases.includes('ondo finance'));

    // Verify 15 new chain addresses validate consistently in contract & SDK and build clean L1 URIs
    const validSamples = {
      ETH: '0x71C7656EC7ab88b098defB751B7401B5f6d8976F',
      HBAR: '0.0.1000001',
      XDC: 'xdc71C7656EC7ab88b098defB751B7401B5f6d8976F',
      XPR: 'traderacct',
      DOGE: 'D8vFz4p1L37jdg47HXKtSujChhP9f3doTK',
      AVAX: '0x71C7656EC7ab88b098defB751B7401B5f6d8976F',
      CC: 'trader::12209876543210fedcba9876543210fedcba9876543210fedcba9876543210fedcba',
      SUI: '0x71c7656ec7ab88b098defb751b7401b5f6d8976f71c7656ec7ab88b098defb75',
      ATOM: 'cosmos1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqnrql8a',
      DOT: '15oF4uVJwmo4TdGW7VfQxNLavjCXviqxT9S1MgbjMNHr6Sp5',
      FLR: '0x71C7656EC7ab88b098defB751B7401B5f6d8976F',
      NIGHT: 'addr1vxsw85yqhkrcqavcgy96s2sc455rm84hln29vnc5k03tgjgjcxues',
      VET: '0x71C7656EC7ab88b098defB751B7401B5f6d8976F',
      KAS: 'kaspa:qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqkx9awp4e',
      IOTA: '0x71c7656ec7ab88b098defb751b7401b5f6d8976f71c7656ec7ab88b098defb76',
    };
    for (const [chain, addr] of Object.entries(validSamples)) {
      assert.equal(isValidVaultAddr(chain, addr), true, `vaults.isValidChainAddress failed for ${chain}`);
      assert.equal(client.isValidChainAddress(chain, addr), true, `sdk.isValidChainAddress failed for ${chain}`);
      assert.equal(isValidVaultAddr(chain, 'INVALID_ADDR!!'), false, `vaults accepted invalid ${chain}`);
      assert.equal(client.isValidChainAddress(chain, 'INVALID_ADDR!!'), false, `sdk accepted invalid ${chain}`);
      const uriRes = client.buildL1DepositUri({
        chain,
        vaultAddress: addr,
        amountDecimal: '12.5',
        memo: 'SDEX1:CREDIT:trader1',
      });
      assert.equal(uriRes.chain, chain);
      assert.ok(uriRes.uri.length > 10);
      if (chain === 'KAS') {
        assert.equal(uriRes.uri.startsWith('kaspa:kaspa:'), false, 'KAS URI must not double-prefix kaspa:');
      }
    }
    // ERC-20 EIP-681 transfer URI includes contract address for QNT/LINK/ONDO/WLFI
    const wlfiUri = client.buildL1DepositUri({
      chain: 'ETH',
      vaultAddress: validSamples.ETH,
      amountDecimal: '100',
      assetConfig: client.SUPERDEX_COMPLIANT_CATALOG.WLFI,
    });
    assert.ok(wlfiUri.uri.includes('0xdA5e1988097297dCdc1f90D4dFE7909e847CBeF6'));

    // Colon-bearing KAS (1 colon) & CC (2 colons) memos round-trip cleanly through parseSuperDexMemo
    const kasRfqMemo = client.buildRfqMemo({ outputAsset: 'KAS', destChain: 'KAS', destAddr: validSamples.KAS, minOutAtomic: '500000000', ttlRounds: 200 });
    const kasParsed = parseSuperDexMemo(kasRfqMemo);
    assert.equal(kasParsed?.action, 'RFQ');
    assert.equal(kasParsed?.destChain, 'KAS');
    assert.equal(kasParsed?.destAddr, validSamples.KAS);
    assert.equal(kasParsed?.minOut, 500000000n);
    assert.equal(kasParsed?.ttlRounds, 200);

    const ccSwapMemo = client.buildSwapMemo({ outputAsset: 'CC', destChain: 'CC', destAddr: validSamples.CC, minOutAtomic: '10000000000', slices: 4 });
    const ccParsed = parseSuperDexMemo(ccSwapMemo);
    assert.equal(ccParsed?.action, 'SWAP');
    assert.equal(ccParsed?.destChain, 'CC');
    assert.equal(ccParsed?.destAddr, validSamples.CC);
    assert.equal(ccParsed?.minOut, 10000000000n);
    assert.equal(ccParsed?.slices, 4);

    // Every configured pair in mainnet config produces strictly positive priceScaled (no 18-decimal truncation!)
    const usdPrices = {
      BTC: 45684.38, LTC: 42.13, XMR: 360.89, ZEC: 679.17, DASH: 29.21, SOL: 57.72, ALGO: 0.1048,
      NEAR: 2.34, ADA: 0.1304, XRP: 0.7703, XAH: 0.0318, XLM: 0.1177, EVR: 0.1368, RLUSD: 1.0,
      USDC_SOL: 1.0, EURC_SOL: 1.067, USDC_XLM: 1.0, USDC_ALGO: 1.0,
      ETH: 1546.15, QNT: 123.50, LINK: 7.952, ONDO: 0.1945, WLFI: 0.00684, HBAR: 0.04741,
      XDC: 0.02452, SHX: 0.002826, ZBCN: 0.00148, XPR: 0.001329, DOGE: 0.04939, AVAX: 6.02,
      CC: 0.07625, SUI: 0.5921, ATOM: 0.9548, DOT: 0.5863, FLR: 0.00417, NIGHT: 0.04099,
      VET: 0.004572, KAS: 0.02133, IOTA: 0.0244,
    };
    assert.equal(mainnetCfg.pairs.length, 71);
    for (const pair of mainnetCfg.pairs) {
      const { baseAsset, quoteAsset } = parsePair(pair);
      const mid = usdPrices[baseAsset] / usdPrices[quoteAsset];
      const prec = mid >= 10 ? 4 : (mid >= 0.01 ? 6 : (mid >= 0.0001 ? 9 : 11));
      const pScaled = priceFromHumanDecimal(mid.toFixed(prec), DEFAULT_ASSETS[baseAsset].decimals, DEFAULT_ASSETS[quoteAsset].decimals);
      assert.ok(pScaled > 0n, `priceScaled truncated to 0n on pair ${pair}`);
    }

    // All 39 * 38 = 1,482 directed cross-chain pairs route cleanly in browser aggregator
    let routedCount = 0;
    for (const inA of ALL_39) {
      for (const outA of ALL_39) {
        if (inA === outA) continue;
        const dec = DEFAULT_ASSETS[inA].decimals;
        const amtIn = 100n * (10n ** BigInt(dec));
        const res = browserAgg.quoteDeterministicMatrix({
          inputAsset: inA,
          outputAsset: outA,
          amountInAtomic: amtIn,
          getUsdPrice: (s) => usdPrices[s],
        });
        assert.equal(res.ok, true, `Browser aggregator failed to route ${inA} -> ${outA}`);
        assert.ok(res.best.netSolverOutAtomic > 0n, `Zero output on ${inA} -> ${outA}`);
        routedCount += 1;
      }
    }
    assert.equal(routedCount, 39 * 38);
  });

  it('prices all 39 assets via Kraken/Bitrue/Gate/CoinGecko and routes new $0-float pass-through rails (ZBCN Jupiter, SHX SDEX, ETH/LINK/DOGE/AVAX/SUI/ATOM 1Click & THORChain)', async () => {
    const {
      fetchLiveUsdPricesDaemon,
      quoteDirectPassthroughFromDaemon,
    } = require('../deploy/sashimono-web-daemon');
    const { PublicSpotOrderbookVenue } = require('../sdk/keeper');
    const { SolverQuoteResponder } = require('../sdk/solver-federation');
    const client = require('../sdk/superdex-client');

    // 1. Live price daemon test across all 39/39 assets (Kraken + Bitrue EVR/XAH/IOTA + Gate XPR)
    const kraken31 = {
      XXBTZUSD: { c: ['45684.38'], o: '45000', v: ['10', '100'], p: ['45500', '45500'] },
      XLTCZUSD: { c: ['42.13'], o: '41', v: ['10', '100'], p: ['42', '42'] },
      XXMRZUSD: { c: ['360.89'], o: '355', v: ['10', '100'], p: ['360', '360'] },
      XZECZUSD: { c: ['679.17'], o: '660', v: ['10', '100'], p: ['670', '670'] },
      DASHUSD:  { c: ['29.21'], o: '28', v: ['10', '100'], p: ['29', '29'] },
      SOLUSD:   { c: ['57.72'], o: '56', v: ['10', '100'], p: ['57', '57'] },
      ALGOUSD:  { c: ['0.1048'], o: '0.10', v: ['10', '100'], p: ['0.10', '0.10'] },
      NEARUSD:  { c: ['2.34'], o: '2.2', v: ['10', '100'], p: ['2.3', '2.3'] },
      ADAUSD:   { c: ['0.1304'], o: '0.12', v: ['10', '100'], p: ['0.13', '0.13'] },
      XXRPZUSD: { c: ['0.7703'], o: '0.75', v: ['10', '100'], p: ['0.76', '0.76'] },
      XXLMZUSD: { c: ['0.1177'], o: '0.11', v: ['10', '100'], p: ['0.115', '0.115'] },
      EURCUSD:  { c: ['1.067'], o: '1.06', v: ['10', '100'], p: ['1.065', '1.065'] },
      XETHZUSD: { c: ['1546.15'], o: '1500', v: ['10', '100'], p: ['1530', '1530'] },
      QNTUSD:   { c: ['123.50'], o: '120', v: ['10', '100'], p: ['122', '122'] },
      LINKUSD:  { c: ['7.952'], o: '7.8', v: ['10', '100'], p: ['7.9', '7.9'] },
      HBARUSD:  { c: ['0.04741'], o: '0.046', v: ['10', '100'], p: ['0.047', '0.047'] },
      XDCUSD:   { c: ['0.02452'], o: '0.024', v: ['10', '100'], p: ['0.024', '0.024'] },
      SHXUSD:   { c: ['0.002826'], o: '0.0027', v: ['10', '100'], p: ['0.0028', '0.0028'] },
      ZBCNUSD:  { c: ['0.00148'], o: '0.0014', v: ['10', '100'], p: ['0.00145', '0.00145'] },
      XDGUSD:   { c: ['0.04939'], o: '0.048', v: ['10', '100'], p: ['0.049', '0.049'] },
      AVAXUSD:  { c: ['6.02'], o: '5.9', v: ['10', '100'], p: ['6.0', '6.0'] },
      CCUSD:    { c: ['0.07625'], o: '0.075', v: ['10', '100'], p: ['0.076', '0.076'] },
      SUIUSD:   { c: ['0.5921'], o: '0.58', v: ['10', '100'], p: ['0.59', '0.59'] },
      ONDOUSD:  { c: ['0.1945'], o: '0.19', v: ['10', '100'], p: ['0.192', '0.192'] },
      ATOMUSD:  { c: ['0.9548'], o: '0.94', v: ['10', '100'], p: ['0.95', '0.95'] },
      DOTUSD:   { c: ['0.5863'], o: '0.57', v: ['10', '100'], p: ['0.58', '0.58'] },
      FLRUSD:   { c: ['0.00417'], o: '0.004', v: ['10', '100'], p: ['0.0041', '0.0041'] },
      NIGHTUSD: { c: ['0.04099'], o: '0.04', v: ['10', '100'], p: ['0.0405', '0.0405'] },
      VETUSD:   { c: ['0.004572'], o: '0.0044', v: ['10', '100'], p: ['0.0045', '0.0045'] },
      KASUSD:   { c: ['0.02133'], o: '0.020', v: ['10', '100'], p: ['0.021', '0.021'] },
      WLFIUSD:  { c: ['0.00684'], o: '0.0065', v: ['10', '100'], p: ['0.0067', '0.0067'] },
    };
    const mockPriceHttp = async (url) => {
      if (url.includes('api.kraken.com/0/public/Ticker')) {
        return { statusCode: 200, headers: {}, text: JSON.stringify({ error: [], result: kraken31 }) };
      }
      if (url.includes('symbol=EVRUSDT')) {
        return { statusCode: 200, headers: {}, text: JSON.stringify([{ lastPrice: '0.1368', priceChangePercent: '2.1', quoteVolume: '8500' }]) };
      }
      if (url.includes('symbol=XAHUSDT')) {
        return { statusCode: 200, headers: {}, text: JSON.stringify([{ lastPrice: '0.0318', priceChangePercent: '1.4', quoteVolume: '14000' }]) };
      }
      if (url.includes('symbol=IOTAUSDT')) {
        return { statusCode: 200, headers: {}, text: JSON.stringify([{ lastPrice: '0.0244', priceChangePercent: '3.2', quoteVolume: '92000' }]) };
      }
      if (url.includes('api.gateio.ws/api/v4/spot/tickers?currency_pair=XPR_USDT')) {
        return { statusCode: 200, headers: {}, text: JSON.stringify([{ currency_pair: 'XPR_USDT', last: '0.001329', change_percentage: '4.5', quote_volume: '65000' }]) };
      }
      return { statusCode: 503, headers: {}, text: '{}' };
    };
    const pxRes = await fetchLiveUsdPricesDaemon({ httpClient: mockPriceHttp });
    assert.equal(pxRes.ok, true);
    assert.equal(pxRes.prices.IOTA, 0.0244);
    assert.equal(pxRes.sources.IOTA, 'bitrue');
    assert.equal(pxRes.prices.XPR, 0.001329);
    assert.equal(pxRes.sources.XPR, 'gateio');
    assert.equal(pxRes.prices.WLFI, 0.00684);
    assert.equal(pxRes.prices.ZBCN, 0.00148);
    assert.equal(pxRes.prices.CC, 0.07625);
    assert.equal(pxRes.prices.NIGHT, 0.04099);
    assert.ok(Object.keys(pxRes.prices).length >= 39, `Expected >= 39 live prices, got ${Object.keys(pxRes.prices).length}`);

    // 2. Direct $0-float pass-through quoting on new rails
    const mockPassHttp = async (url, opts) => {
      if (url.includes('/quote?inputMint=ZBCNpuD7YMXzTHB2fhGkGi78MNsHGLRXUhRewNRm9RU')) {
        return { statusCode: 200, headers: {}, text: JSON.stringify({ outAmount: '25000000' }) };
      }
      if (url.includes('/paths/strict-send') && url.includes('source_asset_code=SHX')) {
        return { statusCode: 200, headers: {}, text: JSON.stringify({ _embedded: { records: [{ destination_amount: '24.5000000' }] } }) };
      }
      if (url.includes('/v0/quote') && opts?.method === 'POST') {
        const body = JSON.parse(opts.body);
        assert.equal(body.originAsset, 'nep141:eth.omft.near');
        assert.equal(body.destinationAsset, 'nep141:sui.omft.near');
        return { statusCode: 200, headers: {}, text: JSON.stringify({ quote: { amountOut: '2580000000000', minAmountOut: '2550000000000' } }) };
      }
      if (url.includes('/thorchain/quote/swap') && url.includes('from_asset=AVAX.AVAX') && url.includes('to_asset=GAIA.ATOM')) {
        return { statusCode: 200, headers: {}, text: JSON.stringify({ expected_amount_out: '620000000', dust_threshold: '10000', expiry: Math.floor(Date.now() / 1000) + 600 }) };
      }
      return { statusCode: 404, headers: {}, text: '{}' };
    };

    const zbcnQ = await quoteDirectPassthroughFromDaemon({ inputAsset: 'ZBCN', outputAsset: 'SOL', amountInAtomic: '1000000000', httpClient: mockPassHttp });
    assert.equal(zbcnQ.ok, true);
    assert.equal(zbcnQ.best.venue, 'solana_jupiter');
    assert.equal(zbcnQ.best.executionMode, 'native_l1_dex');

    const shxQ = await quoteDirectPassthroughFromDaemon({ inputAsset: 'SHX', outputAsset: 'XLM', amountInAtomic: '10000000000', httpClient: mockPassHttp });
    assert.equal(shxQ.ok, true);
    assert.equal(shxQ.best.venue, 'stellar_sdex');
    assert.equal(shxQ.best.guaranteedOutAtomic, 245000000n);

    const ethSuiQ = await quoteDirectPassthroughFromDaemon({ inputAsset: 'ETH', outputAsset: 'SUI', amountInAtomic: '1000000000000000000', httpClient: mockPassHttp });
    assert.equal(ethSuiQ.ok, true);
    assert.equal(ethSuiQ.best.venue, 'near_intents_1click');
    assert.equal(ethSuiQ.best.guaranteedOutAtomic, 2550000000000n);

    const avaxAtomQ = await quoteDirectPassthroughFromDaemon({ inputAsset: 'AVAX', outputAsset: 'ATOM', amountInAtomic: '1000000000000000000', httpClient: mockPassHttp });
    assert.equal(avaxAtomQ.ok, true);
    assert.equal(avaxAtomQ.best.venue, 'thorchain_maya');
    assert.equal(avaxAtomQ.best.guaranteedOutAtomic, 6200000n); // 6.20 ATOM (6 decimals) scaled cleanly from 1e8 THOR units

    // 3. PublicSpotOrderbookVenue walks Gate.io L2 depth for XPR -> USDC_SOL
    const gateSpot = new PublicSpotOrderbookVenue({
      httpTransport: async (url) => {
        if (url.includes('order_book?currency_pair=XPR_USDT')) {
          return { bids: [['0.00133', '500000']], asks: [['0.00134', '500000']] };
        }
        throw new Error(`unexpected url ${url}`);
      },
    });
    const xprSpotQ = await gateSpot.quoteAssetPair({ inputAsset: 'XPR', outputAsset: 'USDC_SOL', amountInAtomic: 10000_0000n });
    assert.equal(xprSpotQ.ok, true);
    assert.ok(xprSpotQ.amountOutAtomic > 13_000_000n);

    // 4. SolverQuoteResponder refuses rfq_vault quote for $0-vault input chain (DOGE) while allowing vaulted input (EVR)
    const solverId = client.generateTraderIdentity();
    const responder = new SolverQuoteResponder({
      secretKeyHex: solverId.secretKeyHex,
      requireSpendableInventory: false,
      router: {
        quoteBestRoute: async ({ inputAsset, outputAsset }) => ({
          ok: true,
          best: { venue: 'kraken_public_spot', route: [inputAsset, outputAsset], amountOutAtomic: '500000000', netSolverOutAtomic: '495000000' },
        }),
      },
    });
    const refusedDogeVault = await responder.quoteAndSignRequest({ inputAsset: 'DOGE', outputAsset: 'XMR', amountInAtomic: '10000000000' });
    assert.equal(refusedDogeVault, null);
    const allowedEvrOut = await responder.quoteAndSignRequest({ inputAsset: 'EVR', outputAsset: 'DOGE', amountInAtomic: '100000000' });
    assert.ok(allowedEvrOut && allowedEvrOut.signatureHex);
  });
});
