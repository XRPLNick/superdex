'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const fs = require('fs');
const http = require('http');
const os = require('os');
const path = require('path');

const { ed25519 } = require('@noble/curves/ed25519.js');

const { PRICE_SCALE, priceFromHumanDecimal } = require('../src/core/amounts');
const { creditBalance } = require('../src/core/orderbook');
const { addLiquidity } = require('../src/core/amm');
const {
  TF_IMMEDIATE_OR_CANCEL,
  TF_SELL,
  encodeXrplEd25519Seed,
  deriveXrplKeypairFromSecret,
  buildXrplOfferCreate,
  buildXrplOfferCancel,
  buildXrplPayChannelCreate,
  buildXrplPayChannelClaim,
  signXrplSingleSigAny,
  verifyXrplSingleSig,
  signPayChannelClaimAny,
  signEverlinkChannelBind,
} = require('../src/chains/tx-codecs');
const {
  serializeIlpPrepare,
  deserializeIlpPacket,
  deriveStreamFulfillment,
  verifyStreamReceipt,
  buildSuperDexIlpDestination,
} = require('../src/chains/ilp-stream');
const { parseXrplPayChannelObservation } = require('../src/bridge/mesh-bridge');
const { SuperDexLiveBridge } = require('../src/bridge/rpc-adapters');
const { runHotPocketRound } = require('../src/hp-runtime');
const {
  parseL1OrderbookOffers,
  XrplNativeDexVenue,
  planMakerQuotes,
  planArbitrageOpportunity,
  SuperDexKeeper,
} = require('../sdk/keeper');
const { generateTraderIdentity, signSuperDexAction } = require('../sdk/superdex-client');

const BASE_CONFIG = JSON.parse(
  fs.readFileSync(path.join(__dirname, '..', 'config', 'superdex.config.example.json'), 'utf8')
);

function generateSecp256k1Seed() {
  const entropy = crypto.randomBytes(16);
  const payload = Buffer.concat([Buffer.from([0x21]), entropy]);
  const chk = crypto
    .createHash('sha256')
    .update(crypto.createHash('sha256').update(payload).digest())
    .digest()
    .subarray(0, 4);
  const ALPHABET = 'rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz';
  let num = 0n;
  for (const b of Buffer.concat([payload, chk])) num = (num << 8n) | BigInt(b);
  let out = '';
  while (num > 0n) {
    out = ALPHABET[Number(num % 58n)] + out;
    num /= 58n;
  }
  return out;
}

class AsyncNplPipe {
  constructor(members) {
    this.members = [...members].sort();
    this.listeners = new Map();
    this.backlog = new Map();
    for (const m of this.members) this.backlog.set(m, []);
  }
  subscribe(pubKey, fn) {
    this.listeners.set(pubKey, fn);
    const queued = this.backlog.get(pubKey) || [];
    this.backlog.set(pubKey, []);
    for (const item of queued) setImmediate(() => fn({ publicKey: item.sender, activeOn: 0 }, Buffer.from(item.msg)));
  }
  send(senderPub, msg) {
    const raw = Buffer.isBuffer(msg) ? Buffer.from(msg) : Buffer.from(String(msg), 'utf8');
    for (const m of this.members) {
      const fn = this.listeners.get(m);
      if (fn) setImmediate(() => fn({ publicKey: senderPub, activeOn: 0 }, Buffer.from(raw)));
      else this.backlog.get(m).push({ sender: senderPub, msg: Buffer.from(raw) });
    }
  }
}

function makeRoundCtx({ nodePubKey, pipe, lclSeqNo, timestamp, userMessages = [], readonly = false }) {
  const replies = [];
  const usersArr = userMessages.map((u) => ({
    publicKey: u.publicKey,
    inputs: (Array.isArray(u.payloads) ? u.payloads : [u.payload]).map((p) =>
      Buffer.from(typeof p === 'string' ? p : JSON.stringify(p), 'utf8')
    ),
    send: async (buf) => {
      replies.push({ to: u.publicKey, data: JSON.parse(Buffer.from(buf).toString('utf8')) });
    },
  }));
  return {
    readonly,
    publicKey: nodePubKey,
    lclSeqNo,
    timestamp,
    users: {
      list: () => usersArr,
      read: async (inp) => inp,
    },
    unl: {
      list: () => pipe.members.map((pk) => ({ publicKey: pk, activeOn: 0 })),
      onMessage: (fn) => pipe.subscribe(nodePubKey, fn),
      send: async (msg) => pipe.send(nodePubKey, msg),
    },
    _replies: replies,
  };
}

function startRawServer(handler) {
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        try {
          const out = handler(req, Buffer.concat(chunks));
          res.statusCode = out.status || 200;
          res.setHeader('Content-Type', 'application/json');
          res.end(typeof out.body === 'string' ? out.body : JSON.stringify(out.body));
        } catch (err) {
          res.statusCode = 500;
          res.end(JSON.stringify({ error: err.message }));
        }
      });
    });
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve({
        port: addr.port,
        url: `http://127.0.0.1:${addr.port}`,
        close: () => new Promise((r) => server.close(() => r())),
      });
    });
  });
}

describe('Native-DEX Arbitrage/MM Keeper & On-Ledger PayChannel Observation', () => {
  it('serializes & verifies OfferCreate, OfferCancel, PaymentChannelCreate, dual-curve PayChannelClaim & parseXrplPayChannelObservation', () => {
    const edSeed = encodeXrplEd25519Seed(crypto.randomBytes(16));
    const edKp = deriveXrplKeypairFromSecret(edSeed);
    const secpSeed = generateSecp256k1Seed();
    const secpKp = deriveXrplKeypairFromSecret(secpSeed);
    const vaultKp = deriveXrplKeypairFromSecret(encodeXrplEd25519Seed(crypto.randomBytes(16)));

    // 1. OfferCreate (selling XRP drops for RLUSD IOU, IoC | Sell + OfferSequence)
    const offerTx = buildXrplOfferCreate({
      account: edKp.account,
      takerGets: '5000000',
      takerPays: { currency: 'RLUSD', issuer: BASE_CONFIG.assets.RLUSD.issuer, value: '3.95' },
      flags: TF_IMMEDIATE_OR_CANCEL | TF_SELL,
      offerSequence: 41,
      expiration: 850000000,
      feeDrops: '50',
      sequence: 42,
    });
    const signedOffer = signXrplSingleSigAny(offerTx, edSeed);
    assert.equal(verifyXrplSingleSig(signedOffer.tx), true);
    assert.equal(signedOffer.tx.OfferSequence, 41);

    // 2. OfferCancel on Xahau (NetworkID 21337, secp256k1)
    const cancelTx = buildXrplOfferCancel({
      account: secpKp.account,
      offerSequence: 12,
      feeDrops: '50',
      sequence: 13,
      networkId: 21337,
    });
    const signedCancel = signXrplSingleSigAny(cancelTx, secpSeed);
    assert.equal(verifyXrplSingleSig(signedCancel.tx), true);

    // 3. PaymentChannelCreate on Xahau (both Ed25519 and secp256k1 channel keys)
    const chCreateTx = buildXrplPayChannelCreate({
      account: secpKp.account,
      destination: vaultKp.account,
      amountDrops: '2000000',
      settleDelay: 3600,
      publicKeyHex: secpKp.signingPubKeyHex,
      feeDrops: '50',
      sequence: 14,
      networkId: 21337,
      memoText: 'SDX1:CREDIT:alice_trilogy',
    });
    const signedChCreate = signXrplSingleSigAny(chCreateTx, secpSeed);
    assert.equal(verifyXrplSingleSig(signedChCreate.tx), true);
    assert.equal(signedChCreate.tx.SettleDelay, 3600);

    // 4. Dual-curve buildXrplPayChannelClaim (secp256k1 channel pubkey must NOT throw!)
    const channelIdHex = crypto.randomBytes(32).toString('hex').toUpperCase();
    const secpClaimSig = signPayChannelClaimAny(channelIdHex, 1_500_000n, secpSeed);
    const claimTx = buildXrplPayChannelClaim({
      account: vaultKp.account,
      channelIdHex,
      balanceDrops: '1500000',
      amountDrops: '1500000',
      signatureHex: secpClaimSig,
      publicKeyHex: secpKp.signingPubKeyHex,
      sequence: 9,
      networkId: 21337,
    });
    assert.equal(claimTx.PublicKey, secpKp.signingPubKeyHex);

    // 5. parseXrplPayChannelObservation (CreatedNode, ModifiedNode, and wrong-destination rejection)
    const obsCreated = parseXrplPayChannelObservation({
      chain: 'XAH',
      vaultAccount: vaultKp.account,
      validated: true,
      tx: {
        TransactionType: 'PaymentChannelCreate',
        Account: secpKp.account,
        Destination: vaultKp.account,
        Amount: '2000000',
        PublicKey: secpKp.signingPubKeyHex,
        Memos: [{ Memo: { MemoData: Buffer.from('SDX1:CREDIT:alice_trilogy', 'utf8').toString('hex').toUpperCase() } }],
      },
      meta: {
        TransactionResult: 'tesSUCCESS',
        AffectedNodes: [
          {
            CreatedNode: {
              LedgerEntryType: 'PayChannel',
              LedgerIndex: channelIdHex,
              NewFields: {
                Account: secpKp.account,
                Destination: vaultKp.account,
                Amount: '2000000',
                PublicKey: secpKp.signingPubKeyHex,
              },
            },
          },
        ],
      },
    });
    assert.deepEqual(obsCreated, {
      type: 'paychannel_state',
      channelIdHex,
      chain: 'XAH',
      asset: 'XAH',
      trader: 'alice_trilogy',
      account: secpKp.account,
      publicKeyHex: secpKp.signingPubKeyHex,
      capacityAtomic: '2000000',
    });

    const obsSpoof = parseXrplPayChannelObservation({
      chain: 'XAH',
      vaultAccount: vaultKp.account,
      validated: true,
      tx: { TransactionType: 'PaymentChannelCreate', Account: secpKp.account, Destination: edKp.account, Amount: '2000000', PublicKey: secpKp.signingPubKeyHex },
      meta: {
        TransactionResult: 'tesSUCCESS',
        AffectedNodes: [{ CreatedNode: { LedgerEntryType: 'PayChannel', LedgerIndex: channelIdHex, NewFields: { Account: secpKp.account, Destination: edKp.account, Amount: '2000000', PublicKey: secpKp.signingPubKeyHex } } }],
      },
    });
    assert.equal(obsSpoof, null, 'PayChannel targeting a different destination MUST be ignored');
  });

  it('parses L1 book_offers with funded clamps, plans POST_ONLY maker quotes, and solves pure-BigInt cross-venue arbitrage in both directions', () => {
    const RLUSD_HEX = '524C555344000000000000000000000000000000';
    const RLUSD_ISSUER = BASE_CONFIG.assets.RLUSD.issuer;

    // Pair = XRP/RLUSD (both 6 decimals): L1 market around 1 XRP = 0.80 RLUSD (bid 0.798, ask 0.802)
    const refBook = parseL1OrderbookOffers({
      pair: 'XRP/RLUSD',
      baseDecimals: 6,
      quoteDecimals: 6,
      // Asks: L1 makers give XRP (TakerGets) and receive RLUSD (TakerPays)
      askOffers: [
        // Phantom zero-funded offer must be skipped!
        { TakerGets: '10000000', TakerPays: { currency: RLUSD_HEX, issuer: RLUSD_ISSUER, value: '5.0' }, taker_gets_funded: '0', taker_pays_funded: { currency: RLUSD_HEX, issuer: RLUSD_ISSUER, value: '0' } },
        // Real partially-funded ask: 20 XRP at 0.802 RLUSD/XRP
        { TakerGets: '100000000', TakerPays: { currency: RLUSD_HEX, issuer: RLUSD_ISSUER, value: '80.2' }, taker_gets_funded: '20000000', taker_pays_funded: { currency: RLUSD_HEX, issuer: RLUSD_ISSUER, value: '16.04' } },
      ],
      // Bids: L1 makers give RLUSD (TakerGets) and receive XRP (TakerPays)
      bidOffers: [
        { TakerGets: { currency: RLUSD_HEX, issuer: RLUSD_ISSUER, value: '15.96' }, TakerPays: '20000000' },
      ],
    });

    assert.equal(refBook.asks.length, 1, 'Zero-funded phantom offer must be dropped');
    assert.equal(refBook.bestAskPriceScaled, priceFromHumanDecimal('0.802', 6, 6));
    assert.equal(refBook.bestBidPriceScaled, priceFromHumanDecimal('0.798', 6, 6));
    assert.equal(refBook.midPriceScaled, priceFromHumanDecimal('0.800', 6, 6));
    assert.equal(refBook.askDepthBaseAtomic, 20_000_000n);
    assert.equal(refBook.bidDepthBaseAtomic, 20_000_000n);

    // 1. Two-sided POST_ONLY Maker Quoter + stale drift cancel
    const staleBook = {
      bids: [{ id: 'ord-1', owner: 'keeper-1', priceScaled: priceFromHumanDecimal('0.700', 6, 6).toString(), remainingBase: '1000000', lockedRemaining: '700000' }],
      asks: [],
    };
    const mkPlan = planMakerQuotes({
      pair: 'XRP/RLUSD',
      referenceBook: refBook,
      currentBook: staleBook,
      balances: { XRP: '5000000', RLUSD: '5000000' },
      trader: 'keeper-1',
      halfSpreadBps: 50,
      orderSizeBaseAtomic: '1000000',
      requoteThresholdBps: 15,
    });
    assert.equal(mkPlan.cancels.length, 1, 'Stale drifted bid must be cancelled');
    assert.equal(mkPlan.orders.length, 2, 'Must post both bid and ask POST_ONLY quotes');
    assert.ok(BigInt(mkPlan.orders[0].priceScaled) < refBook.bestBidPriceScaled);
    assert.ok(BigInt(mkPlan.orders[1].priceScaled) > refBook.bestAskPriceScaled);
    assert.equal(mkPlan.orders[0].timeInForce, 'POST_ONLY');
    assert.equal(mkPlan.orders[1].timeInForce, 'POST_ONLY');

    // 2. Arbitrage Direction A (BUY_SUPERDEX_SELL_L1): SuperDex pool cheap at 0.70 RLUSD/XRP vs L1 bid 0.798!
    const cheapPool = { pair: 'XRP/RLUSD', baseAsset: 'XRP', quoteAsset: 'RLUSD', baseReserve: '100000000', quoteReserve: '70000000' };
    const arbA = planArbitrageOpportunity({
      pair: 'XRP/RLUSD',
      config: BASE_CONFIG,
      pool: cheapPool,
      referenceBook: refBook,
      superdexBalances: { XRP: '20000000', RLUSD: '20000000' },
      l1Balances: { XRP: '20000000', RLUSD: '20000000' },
      minEdgeBps: 25,
    });
    assert.equal(arbA.profitable, true);
    assert.equal(arbA.direction, 'BUY_SUPERDEX_SELL_L1');
    assert.ok(arbA.netProfitQuoteAtomic > 0n);
    assert.ok(arbA.edgeBps >= 25);

    // 3. Arbitrage Direction B (BUY_L1_SELL_SUPERDEX): SuperDex pool rich at 0.92 RLUSD/XRP vs L1 ask 0.802!
    const richPool = { pair: 'XRP/RLUSD', baseAsset: 'XRP', quoteAsset: 'RLUSD', baseReserve: '100000000', quoteReserve: '92000000' };
    const arbB = planArbitrageOpportunity({
      pair: 'XRP/RLUSD',
      config: BASE_CONFIG,
      pool: richPool,
      referenceBook: refBook,
      superdexBalances: { XRP: '20000000', RLUSD: '20000000' },
      l1Balances: { XRP: '20000000', RLUSD: '20000000' },
      minEdgeBps: 25,
    });
    assert.equal(arbB.profitable, true);
    assert.equal(arbB.direction, 'BUY_L1_SELL_SUPERDEX');
    assert.ok(arbB.netProfitQuoteAtomic > 0n);
    assert.ok(arbB.edgeBps >= 25);

    // 4. Aligned pool (0.80 RLUSD/XRP) -> NO unprofitable arbitrage emitted!
    const alignedPool = { pair: 'XRP/RLUSD', baseAsset: 'XRP', quoteAsset: 'RLUSD', baseReserve: '100000000', quoteReserve: '80000000' };
    const arbNone = planArbitrageOpportunity({
      pair: 'XRP/RLUSD',
      config: BASE_CONFIG,
      pool: alignedPool,
      referenceBook: refBook,
      superdexBalances: { XRP: '20000000', RLUSD: '20000000' },
      l1Balances: { XRP: '20000000', RLUSD: '20000000' },
      minEdgeBps: 25,
    });
    assert.equal(arbNone.profitable, false);
  });

  it('runs a live 5-node HotPocket cluster observing PaymentChannelCreate + Everlink ILP/STREAM + SuperDexKeeper arbitrage converging pool & funding EVR treasury', async () => {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'superdex-keeper-5node-'));
    const xahTxs = [];
    const submittedOffers = [];
    const submittedClaims = [];
    const xahSeed = encodeXrplEd25519Seed(crypto.randomBytes(16));
    const xahKp = deriveXrplKeypairFromSecret(xahSeed);
    const channelIdHex = crypto.randomBytes(32).toString('hex').toUpperCase();

    const xahServer = await startRawServer((req, bodyBuf) => {
      const rpc = JSON.parse(bodyBuf.toString('utf8'));
      if (rpc.method === 'account_tx') {
        return { body: { result: { status: 'success', ledger_index_max: 200, transactions: xahTxs } } };
      }
      if (rpc.method === 'account_info') {
        return { body: { result: { status: 'success', account_data: { Sequence: 10, Balance: '20000000', OwnerCount: 1 } } } };
      }
      if (rpc.method === 'account_lines') {
        return { body: { result: { status: 'success', lines: [{ currency: 'EVR', account: BASE_CONFIG.assets.EVR.issuer, balance: '50' }] } } };
      }
      if (rpc.method === 'book_offers') {
        const gets = rpc.params[0].taker_gets;
        // Live Xahau EVR/XAH L1 book at ~4.00 XAH per EVR (bid 3.98, ask 4.02)
        if (gets.currency === 'EVR') {
          return {
            body: {
              result: {
                status: 'success',
                offers: [{ TakerGets: { currency: 'EVR', issuer: BASE_CONFIG.assets.EVR.issuer, value: '20' }, TakerPays: '80400000' }],
              },
            },
          };
        }
        return {
          body: {
            result: {
              status: 'success',
              offers: [{ TakerGets: '79600000', TakerPays: { currency: 'EVR', issuer: BASE_CONFIG.assets.EVR.issuer, value: '20' } }],
            },
          },
        };
      }
      if (rpc.method === 'submit') {
        const blob = rpc.params[0].tx_blob;
        const hash = crypto.createHash('sha256').update(blob).digest('hex').toUpperCase();
        // Track whether it's an OfferCreate (keeper L1 hedge) or MultiSigned PayChannelClaim
        if (blob.includes(channelIdHex)) {
          if (!submittedClaims.includes(blob)) submittedClaims.push(blob);
        } else {
          if (!submittedOffers.includes(hash)) submittedOffers.push(hash);
        }
        return { body: { result: { engine_result: 'tesSUCCESS', tx_json: { hash } } } };
      }
      if (rpc.method === 'tx') {
        return { body: { result: { validated: true, ledger_index: 205, meta: { TransactionResult: 'tesSUCCESS' } } } };
      }
      return { body: { result: { status: 'success' } } };
    });

    try {
      const nodes = Array.from({ length: 5 }, (_, i) => {
        const priv = crypto.randomBytes(32);
        const pub = Buffer.from(ed25519.getPublicKey(priv)).toString('hex');
        const nodeRoot = path.join(tmpRoot, `node-${i + 1}`);
        const stateDir = path.join(nodeRoot, 'contract_fs', 'state');
        const keyDir = path.join(nodeRoot, 'keys');
        const cacheDir = path.join(nodeRoot, 'cache');
        fs.mkdirSync(stateDir, { recursive: true });
        return { pub, stateDir, keyDir, cacheDir };
      }).sort((a, b) => (a.pub < b.pub ? -1 : 1));

      const config = {
        ...BASE_CONFIG,
        clusterId: 'superdex-keeper-cluster-test',
        quorumThreshold: 4,
        quorumSize: 5,
        requireUserSignatures: true,
        payChannelSweepThresholdAtomic: '1000000',
        rpc: { pollEveryRounds: 1, xah: { rpcUrls: [xahServer.url], networkId: 21337 } },
      };

      const bridges = nodes.map(
        (n) => new SuperDexLiveBridge({ keyDir: n.keyDir, cacheDir: n.cacheDir, rpcConfig: config.rpc, timeoutMs: 3000 })
      );

      let lcl = 0;
      let ts = 1_767_700_000_000;
      const runCluster = async ({ userMessages = [], readonly = false } = {}) => {
        lcl += 1;
        ts += 2000;
        const pipe = new AsyncNplPipe(nodes.map((n) => n.pub));
        return Promise.all(
          nodes.map((n, idx) => {
            const ctx = makeRoundCtx({ nodePubKey: n.pub, pipe, lclSeqNo: lcl, timestamp: ts, userMessages, readonly });
            return runHotPocketRound(ctx, { stateDir: n.stateDir, keyDir: n.keyDir, config, bridge: bridges[idx] }).then(
              (res) => ({ res, replies: ctx._replies })
            );
          })
        );
      };

      // Round 1: 4-of-5 FROST DKG
      const r1 = await runCluster();
      const xahVault = r1[0].res.state.vaultAddresses.XAH;
      assert.ok(xahVault.startsWith('r'));

      // Seed skewed EVR/XAH pool (3.20 XAH/EVR on SuperDex vs 4.00 XAH/EVR on L1!) + Keeper balances
      const keeperId = generateTraderIdentity();
      for (const n of nodes) {
        const sf = path.join(n.stateDir, 'state.json');
        const st = JSON.parse(fs.readFileSync(sf, 'utf8'));
        creditBalance(st, 'mm', 'EVR', 200_000_000n);
        creditBalance(st, 'mm', 'XAH', 640_000_000n);
        addLiquidity(st, { owner: 'mm', pair: 'EVR/XAH', baseAmount: 100_000_000n, quoteAmount: 320_000_000n });
        creditBalance(st, keeperId.traderId, 'EVR', 20_000_000n);
        creditBalance(st, keeperId.traderId, 'XAH', 40_000_000n);
        st.vaultTotals = { EVR: '220000000', XAH: '680000000' };
        fs.writeFileSync(sf, JSON.stringify(st, null, 2));
      }

      // Inject validated on-ledger PaymentChannelCreate into mock Xahau daemon!
      xahTxs.push({
        validated: true,
        tx: {
          TransactionType: 'PaymentChannelCreate',
          Account: xahKp.account,
          Destination: xahVault,
          Amount: '5000000',
          PublicKey: xahKp.signingPubKeyHex,
          ledger_index: 199,
        },
        meta: {
          TransactionResult: 'tesSUCCESS',
          AffectedNodes: [
            {
              CreatedNode: {
                LedgerEntryType: 'PayChannel',
                LedgerIndex: channelIdHex,
                NewFields: {
                  Account: xahKp.account,
                  Destination: xahVault,
                  Amount: '5000000',
                  PublicKey: xahKp.signingPubKeyHex,
                },
              },
            },
          ],
        },
      });

      // Round 2: Validators BFT-observe the live on-ledger PaymentChannelCreate automatically via account_tx!
      const r2 = await runCluster();
      assert.equal(r2[0].res.state.payChannels[channelIdHex]?.capacityAtomic, '5000000');

      // Round 3: Everlink peer opens ILP/STREAM session + sends EVLB claim + ILP packet clearing XAH -> EVR!
      const aliceId = generateTraderIdentity();
      const aliceHpPub = `ed${aliceId.publicKeyHex}`;
      const sharedSecretHex = crypto.randomBytes(32).toString('hex');
      const receiptSeedHex = crypto.randomBytes(32).toString('hex');
      const sessionId = 'observed-paychan-stream';

      const signedOpen = signSuperDexAction(
        {
          action: 'open_ilp_stream',
          trader: aliceHpPub,
          nonce: 1,
          sessionId,
          inputAsset: 'XAH',
          outputAsset: 'EVR',
          destChain: 'XAH',
          creditInternal: true,
          sharedSecretHex,
          receiptSeedHex,
          maxPacketAtomic: '2000000',
        },
        aliceId.secretKeyHex
      );
      await runCluster({ userMessages: [{ publicKey: aliceHpPub, payload: signedOpen }] });

      const bindSig = signEverlinkChannelBind(channelIdHex, aliceHpPub, xahSeed);
      const claimSig = signPayChannelClaimAny(channelIdHex, 1_500_000n, xahSeed);
      const frame = Buffer.from('xah-to-evr-pkt');
      const { executionCondition } = deriveStreamFulfillment(sharedSecretHex, frame);
      const prepBuf = serializeIlpPrepare({
        amount: '1000000',
        expiresAt: ts + 60_000,
        executionCondition,
        destination: buildSuperDexIlpDestination({ mode: 'stream', sessionId }),
        data: frame,
      });

      const rStream = await runCluster({
        userMessages: [
          {
            publicKey: aliceHpPub,
            payloads: [
              { t: 'claim', ch: channelIdHex, amt: '1500000', sig: claimSig, bind: bindSig },
              { t: 'ilp', id: 'p1', p: prepBuf.toString('base64') },
            ],
          },
        ],
      });
      const ilpReply = rStream[0].replies.find((r) => r.data.t === 'ilp')?.data;
      assert.ok(ilpReply, 'Expected Everlink ILP fulfill reply');
      const ful = deserializeIlpPacket(Buffer.from(ilpReply.p, 'base64'));
      assert.equal(ful.type, 'fulfill');
      assert.equal(verifyStreamReceipt({ receipt: ful.data.data, seed: receiptSeedHex }).valid, true);
      assert.equal(submittedClaims.length, 1, '4-of-5 MultiSigned PaymentChannelClaim MUST broadcast on Xahau');

      // Now run SuperDexKeeper live against the 5-node cluster + mock Xahau L1 DEX!
      const preSpotScaled =
        (BigInt(rStream[0].res.state.pools['EVR/XAH'].quoteReserve) * PRICE_SCALE) /
        BigInt(rStream[0].res.state.pools['EVR/XAH'].baseReserve);
      const preEvrTreasury = BigInt(rStream[0].res.state.treasuryBalances.EVR || '0');

      const l1Venue = new XrplNativeDexVenue({ chain: 'XAH', rpcUrl: xahServer.url, config, confirmTimeoutMs: 5000 });
      const clusterAdapter = {
        queryRead: async (q) => {
          const rr = await runCluster({ readonly: true, userMessages: [{ publicKey: `ed${keeperId.publicKeyHex}`, payload: q }] });
          return rr[0].replies[0].data;
        },
        submitAction: async (signed) => {
          const rr = await runCluster({ userMessages: [{ publicKey: `ed${keeperId.publicKeyHex}`, payload: signed }] });
          return rr[0].replies[0].data;
        },
      };

      const keeper = new SuperDexKeeper({
        pair: 'EVR/XAH',
        config,
        trader: keeperId.traderId,
        secretKeyHex: keeperId.secretKeyHex,
        superdexClient: clusterAdapter,
        l1Venue,
        l1Wallet: { address: xahKp.account, seed: xahSeed },
        halfSpreadBps: 45,
        orderSizeBaseAtomic: '2000000',
        minEdgeBps: 25,
      });

      const cycle = await keeper.runCycle({ dryRun: false });
      assert.equal(cycle.arbPlan.profitable, true);
      assert.equal(cycle.arbPlan.direction, 'BUY_SUPERDEX_SELL_L1');
      assert.equal(cycle.arbExecution.sdxOk, true);
      assert.equal(cycle.arbExecution.l1Res.ok, true);
      assert.equal(submittedOffers.length, 1, 'Keeper MUST submit offsetting L1 OfferCreate on Xahau');
      assert.equal(cycle.makerPlan.ordersCount, 2, 'Keeper MUST post two-sided POST_ONLY maker quotes');

      const postState = JSON.parse(fs.readFileSync(path.join(nodes[0].stateDir, 'state.json'), 'utf8'));
      const postSpotScaled =
        (BigInt(postState.pools['EVR/XAH'].quoteReserve) * PRICE_SCALE) /
        BigInt(postState.pools['EVR/XAH'].baseReserve);
      const postEvrTreasury = BigInt(postState.treasuryBalances.EVR || '0');

      assert.ok(postSpotScaled > preSpotScaled, 'Keeper arbitrage MUST pull SuperDex EVR/XAH price closer to L1 4.00 XAH/EVR');
      assert.ok(postEvrTreasury > preEvrTreasury, 'Keeper arbitrage MUST accrue protocol EVR treasury fees for self-funding leases');
      assert.equal(postState.orderbooks['EVR/XAH'].bids.length, 1);
      assert.equal(postState.orderbooks['EVR/XAH'].asks.length, 1);
    } finally {
      await xahServer.close();
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });
});
