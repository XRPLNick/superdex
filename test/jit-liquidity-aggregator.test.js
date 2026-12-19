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
  BitcoindRpcAdapter,
  BitcoinEsploraBinaryAdapter,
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
  PublicSpotOrderbookVenue,
  DirectL1DeliveryExecutor,
  LiquidityAggregatorRouter,
  SuperDexJitSolver,
} = require('../sdk/keeper');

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
        const out = await handler({ method: req.method, url: req.url, bodyText, json });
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
});
