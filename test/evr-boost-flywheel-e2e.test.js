'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const http = require('http');
const os = require('os');
const path = require('path');
const vm = require('vm');
const crypto = require('crypto');

const MAINNET_CONFIG = require('../config/superdex.config.mainnet.json');
const { createInitialState, processRound } = require('../src/core/superdex');
const { quoteAmmSwap } = require('../src/core/amm');
const { handleReadRequest } = require('../src/hp-runtime');
const { parseSuperdexCli } = require('../scripts/superdex');
const { createSashimonoWebServer } = require('../deploy/sashimono-web-daemon');
const { SolverQuoteResponder } = require('../sdk/solver-federation');
const {
  generateTraderIdentity,
  signSuperDexAction,
} = require('../sdk/superdex-client');
const { deriveXrplKeypairFromSecret, encodeXrplEd25519Seed } = require('../src/chains/tx-codecs');

function httpJson(url, { method = 'GET', body = null } = {}) {
  return new Promise((resolve, reject) => {
    const parsed = new URL(url);
    const data = body !== null ? JSON.stringify(body) : null;
    const req = http.request(
      {
        hostname: parsed.hostname,
        port: parsed.port,
        path: parsed.pathname + parsed.search,
        method,
        headers: data !== null
          ? { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(data) }
          : {},
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          try {
            resolve({ statusCode: res.statusCode, json: JSON.parse(text) });
          } catch {
            resolve({ statusCode: res.statusCode, text });
          }
        });
      }
    );
    req.on('error', reject);
    if (data !== null) req.write(data);
    req.end();
  });
}

function makeTestConfig(overrides = {}) {
  const cfg = JSON.parse(JSON.stringify(MAINNET_CONFIG));
  cfg.requireUserSignatures = true;
  cfg.requireExecutableSolverQuote = false;
  cfg.rfqProtocolFeeBps = 25;
  cfg.zeroFeeEvrXahAcquisition = true;
  cfg.continuousEvrBuyback = true;
  cfg.evrTreasuryReserveTargetAtomic = '5000000000';
  cfg.evrBuybackMaxPerRoundAtomic = '25000000';
  cfg.rfqSolverBondAtomic = '0';
  return { ...cfg, ...overrides };
}

function deriveRAddr(byteFill) {
  const seed = encodeXrplEd25519Seed(Buffer.alloc(16, byteFill));
  return deriveXrplKeypairFromSecret(seed).account;
}

describe('EVR & Xahau Boost Flywheel E2E', () => {
  it('applies 0 bps protocol fee on -> EVR / -> XAH (AMM + RFQ) while keeping 25 bps on -> XRP and records evrFlywheelStats', () => {
    const config = makeTestConfig({
      ammBaseFeeBps: 15,
      protocolTreasuryShareBps: 2000,
    });

    // 1. AMM treasury fee check
    const evrXahPool = {
      pair: 'EVR/XAH',
      baseAsset: 'EVR',
      quoteAsset: 'XAH',
      baseReserve: '100000000000',
      quoteReserve: '400000000000',
    };
    const buyEvrQuote = quoteAmmSwap(evrXahPool, 'XAH', '1000000000', config);
    assert.equal(buyEvrQuote.treasuryFee, 0n);
    assert.ok(buyEvrQuote.amountOut > 0n);

    const buyXahQuote = quoteAmmSwap(evrXahPool, 'EVR', '1000000000', config);
    assert.equal(buyXahQuote.treasuryFee, 0n);
    assert.ok(buyXahQuote.amountOut > 0n);

    const xrpRlusdPool = {
      pair: 'XRP/RLUSD',
      baseAsset: 'XRP',
      quoteAsset: 'RLUSD',
      baseReserve: '100000000000',
      quoteReserve: '250000000000',
    };
    const buyXrpQuote = quoteAmmSwap(xrpRlusdPool, 'RLUSD', '1000000000', config);
    assert.ok(buyXrpQuote.treasuryFee > 0n, 'non-EVR/XAH AMM swap must retain treasury fee');

    // 2. BFT RFQ settlement checks (rfq_delivery_verified + internal fill_rfq_intent)
    const trader = generateTraderIdentity();
    const solver = generateTraderIdentity();
    const xahDest = deriveRAddr(0x21);
    const xrpDest = deriveRAddr(0x22);

    let state = createInitialState(config, {
      vaultAddresses: { XAH: deriveRAddr(0x01), XRP: deriveRAddr(0x02) },
    });
    // Fund trader & solver balances cleanly
    state.balances[trader.traderId] = {
      XRP: '100000000', // 100 XRP
      SOL: '5000000000', // 5 SOL
      BTC: '10000000', // 0.1 BTC
    };
    state.balances[solver.traderId] = {
      XAH: '5000000000', // 5000 XAH for internal fill
    };
    state.vaultTotals = {
      XRP: '100000000',
      SOL: '5000000000',
      BTC: '10000000',
      XAH: '5000000000',
    };

    const ts = 1_790_000_000_000;
    // Open 3 RFQ intents: XRP->EVR (activateXahAccount:true), SOL->XAH (internal fill), BTC->XRP (control 25 bps)
    const r1 = processRound(state, config, {
      lclSeqNo: 1,
      timestampMs: ts,
      userInputs: [
        signSuperDexAction({
          action: 'create_rfq_intent',
          trader: trader.traderId,
          nonce: 1,
          inputAsset: 'XRP',
          amountIn: '50000000', // 50 XRP
          outputAsset: 'EVR',
          destChain: 'XAH',
          destAddr: xahDest,
          minAmountOut: '100000000', // 100 EVR
          activateXahAccount: true,
        }, trader.secretKeyHex),
        signSuperDexAction({
          action: 'create_rfq_intent',
          trader: trader.traderId,
          nonce: 2,
          inputAsset: 'SOL',
          amountIn: '1000000000', // 1 SOL
          outputAsset: 'XAH',
          destChain: 'XAH',
          destAddr: xahDest,
          minAmountOut: '200000000', // 200 XAH
        }, trader.secretKeyHex),
        signSuperDexAction({
          action: 'create_rfq_intent',
          trader: trader.traderId,
          nonce: 3,
          inputAsset: 'BTC',
          amountIn: '1000000', // 0.01 BTC
          outputAsset: 'XRP',
          destChain: 'XRP',
          destAddr: xrpDest,
          minAmountOut: '10000000', // 10 XRP
        }, trader.secretKeyHex),
      ],
    });
    state = r1.state;
    const created = r1.outputs.filter((o) => o.type === 'rfq_intent_created');
    assert.equal(created.length, 3);
    const evrIntentId = created.find((c) => c.outputAsset === 'EVR').intentId;
    const xahIntentId = created.find((c) => c.outputAsset === 'XAH').intentId;
    const xrpIntentId = created.find((c) => c.outputAsset === 'XRP').intentId;

    // Lock EVR & XRP intents with solver; settle XAH intent internally
    const r2 = processRound(state, config, {
      lclSeqNo: 2,
      timestampMs: ts + 1000,
      userInputs: [
        signSuperDexAction({
          action: 'lock_rfq_intent',
          trader: solver.traderId,
          nonce: 1,
          intentId: evrIntentId,
          promisedAmountOut: '150000000',
        }, solver.secretKeyHex),
        signSuperDexAction({
          action: 'lock_rfq_intent',
          trader: solver.traderId,
          nonce: 2,
          intentId: xrpIntentId,
          promisedAmountOut: '15000000',
        }, solver.secretKeyHex),
        signSuperDexAction({
          action: 'fill_rfq_internal',
          trader: solver.traderId,
          nonce: 3,
          intentId: xahIntentId,
          amountOut: '250000000',
        }, solver.secretKeyHex),
      ],
    });
    state = r2.state;
    const xahSettled = r2.outputs.find((o) => o.type === 'rfq_intent_settled' && o.intentId === xahIntentId);
    assert.ok(xahSettled, 'internal SOL->XAH fill must settle');
    assert.equal(xahSettled.protocolFeeIn, '0');

    // Verify direct L1 delivery for XRP->EVR (0 bps) and BTC->XRP (25 bps)
    const r3 = processRound(state, config, {
      lclSeqNo: 3,
      timestampMs: ts + 2000,
      observations: [
        {
          type: 'rfq_delivery_verified',
          intentId: evrIntentId,
          destChain: 'XAH',
          asset: 'EVR',
          destAddr: xahDest,
          txid: 'aa'.repeat(32),
          vout: 0,
          amountAtomic: '150000000',
        },
        {
          type: 'rfq_delivery_verified',
          intentId: xrpIntentId,
          destChain: 'XRP',
          asset: 'XRP',
          destAddr: xrpDest,
          txid: 'bb'.repeat(32),
          vout: 0,
          amountAtomic: '15000000',
        },
      ],
    });
    state = r3.state;

    const evrSettled = r3.outputs.find((o) => o.type === 'rfq_intent_settled' && o.intentId === evrIntentId);
    const xrpSettled = r3.outputs.find((o) => o.type === 'rfq_intent_settled' && o.intentId === xrpIntentId);
    assert.equal(evrSettled.protocolFeeIn, '0');
    assert.equal(xrpSettled.protocolFeeIn, '2500'); // 0.25% of 1_000_000 sat

    const fw = handleReadRequest(state, config, { type: 'evr_flywheel' });
    assert.equal(fw.ok, true);
    assert.equal(fw.zeroFeeEvrXahAcquisition, true);
    assert.equal(fw.evrFlywheelStats.totalEvrVolumeOutAtomic, '150000000');
    assert.equal(fw.evrFlywheelStats.totalXahVolumeOutAtomic, '250000000');
    assert.equal(fw.evrFlywheelStats.totalXahActivatedAccounts, 1);
    assert.equal(fw.evrFlywheelStats.totalXahLockedReserveDrops, '1200000');
    assert.equal(fw.evrFlywheelStats.zeroFeePromoSwapsCount, 2);
  });

  it('runs continuous bounded EVR buyback with zero leases AND blocks dust-pool treasury drain (Scotty #3B)', () => {
    const config = makeTestConfig({
      pairs: ['EVR/XAH'],
      continuousEvrBuyback: true,
      evrTreasuryReserveTargetAtomic: '5000000000',
      evrBuybackMaxPerRoundAtomic: '25000000', // 25 EVR/round max
      leaseRenewalCostEvrAtomic: '5000000',
      treasuryMinEvrPoolReserveAtomic: '50000000',
    });

    const state = createInitialState(config, { vaultAddresses: { XAH: deriveRAddr(0x11) } });
    assert.equal(Object.keys(state.nodeLeases).length, 0);

    // Deep canonical EVR/XAH pool (100k EVR / 400k XAH)
    state.pools['EVR/XAH'] = {
      pair: 'EVR/XAH',
      baseAsset: 'EVR',
      quoteAsset: 'XAH',
      baseReserve: '100000000000',
      quoteReserve: '400000000000',
      totalShares: '100000000000',
      lpShares: {},
      cumulativeLpFeesBase: '0',
      cumulativeLpFeesQuote: '0',
    };
    // Attacker-seeded unconfigured dust BTC/EVR pool (should NEVER drain treasury BTC!)
    state.pools['BTC/EVR'] = {
      pair: 'BTC/EVR',
      baseAsset: 'BTC',
      quoteAsset: 'EVR',
      baseReserve: '1000000',
      quoteReserve: '100', // dust EVR
      totalShares: '1000',
      lpShares: {},
      cumulativeLpFeesBase: '0',
      cumulativeLpFeesQuote: '0',
    };
    state.treasuryBalances = {
      XAH: '500000000', // 500 XAH
      BTC: '50000000', // 0.5 BTC
      EVR: '0',
    };

    const res = processRound(state, config, {
      lclSeqNo: 10,
      timestampMs: 1_790_000_010_000,
    });
    const convs = res.outputs.filter((o) => o.type === 'treasury_converted_to_evr');
    assert.equal(convs.length, 1);
    assert.equal(convs[0].assetSpent, 'XAH');
    assert.equal(convs[0].continuousBuyback, true);
    const evrBought = BigInt(convs[0].evrAcquired);
    assert.ok(evrBought > 0n && evrBought <= 30_000_000n, `expected bounded buyback around 25 EVR cap, got ${evrBought}`);
    assert.equal(res.state.treasuryBalances.BTC, '50000000', 'attacker dust BTC/EVR pool must NOT drain treasury BTC');
    assert.equal(res.state.evrFlywheelStats.totalFeesConvertedToEvrAtomic, convs[0].evrAcquired);
  });

  it('daemon serves zeroFeeEvrPromo, GET /api/evr-flywheel, and GET /api/l1/detect-inbound-tx (XRP & Xahau EVR IOU)', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sdex-evr-boost-'));
    const stateFile = path.join(tmpDir, 'state.json');
    fs.writeFileSync(stateFile, JSON.stringify({
      lastRound: 42,
      treasuryBalances: { EVR: '125000000', XAH: '90000000' },
      evrFlywheelStats: {
        totalEvrVolumeOutAtomic: '5000000000',
        totalXahVolumeOutAtomic: '1000000000',
        totalXahActivatedAccounts: 4,
        totalXahLockedReserveDrops: '4800000',
        totalFeesConvertedToEvrAtomic: '75000000',
        totalEvrLeaseMomentsFundedAtomic: '15000000',
        zeroFeePromoSwapsCount: 12,
      },
    }));

    const xrpDest = deriveRAddr(0x31);
    const xahDest = deriveRAddr(0x32);
    const senderAddr = deriveRAddr(0x33);
    const evrMemoHex = Buffer.from('SDEX1:IN:sq_test123', 'utf8').toString('hex').toUpperCase();

    const mockHttpClient = async (url, opts = {}) => {
      let reqBody = null;
      try { reqBody = opts.body ? JSON.parse(opts.body) : null; } catch { reqBody = null; }
      if (reqBody?.method === 'account_tx' && reqBody.params?.[0]?.account === xrpDest) {
        return {
          statusCode: 200,
          text: JSON.stringify({
            result: {
              status: 'success',
              transactions: [
                {
                  validated: true,
                  meta: { TransactionResult: 'tecPATH_DRY', delivered_amount: '20000000' },
                  tx: { TransactionType: 'Payment', Account: senderAddr, Destination: xrpDest, DestinationTag: 777, Amount: '20000000', hash: '11'.repeat(32) },
                },
                {
                  validated: true,
                  ledger_index: 99123,
                  meta: { TransactionResult: 'tesSUCCESS', delivered_amount: '15000000' },
                  tx: { TransactionType: 'Payment', Account: senderAddr, Destination: xrpDest, DestinationTag: 777, Amount: '15000000', hash: '22'.repeat(32) },
                },
              ],
            },
          }),
        };
      }
      if (reqBody?.method === 'account_tx' && reqBody.params?.[0]?.account === xahDest) {
        return {
          statusCode: 200,
          text: JSON.stringify({
            result: {
              status: 'success',
              transactions: [
                {
                  validated: true,
                  ledger_index: 55123,
                  meta: {
                    TransactionResult: 'tesSUCCESS',
                    delivered_amount: {
                      currency: 'EVR',
                      issuer: 'rFakeIssuer11111111111111111111111',
                      value: '100',
                    },
                  },
                  tx: {
                    TransactionType: 'Payment',
                    Account: senderAddr,
                    Destination: xahDest,
                    Memos: [{ Memo: { MemoData: evrMemoHex } }],
                    hash: '33'.repeat(32),
                  },
                },
                {
                  validated: true,
                  ledger_index: 55124,
                  meta: {
                    TransactionResult: 'tesSUCCESS',
                    delivered_amount: {
                      currency: 'EVR',
                      issuer: 'rEvernodee8dJLaFsujS6q1EiXvZYmHXr8',
                      value: '50.25',
                    },
                  },
                  tx: {
                    TransactionType: 'Payment',
                    Account: senderAddr,
                    Destination: xahDest,
                    Memos: [{ Memo: { MemoData: evrMemoHex } }],
                    hash: '44'.repeat(32),
                  },
                },
              ],
            },
          }),
        };
      }
      return { statusCode: 404, text: '{}' };
    };

    const srv = createSashimonoWebServer({
      webDir: path.join(__dirname, '..', 'web'),
      stateFile,
      cacheDir: tmpDir,
      clusterWebMeta: { clusterId: 'evr-boost-test', mode: 'evernode', feeBps: 25 },
      enableDirectPassthrough: false,
      httpClient: mockHttpClient,
    });
    const info = await srv.listen(0, '127.0.0.1');
    const base = `http://127.0.0.1:${info.port}`;

    try {
      const qEvr = await httpJson(`${base}/api/federation/quote`, {
        method: 'POST',
        body: { inputAsset: 'XRP', outputAsset: 'EVR', amountInAtomic: '10000000', activateXahAccount: true, timeoutMs: 200 },
      });
      assert.equal(qEvr.statusCode, 200);
      assert.equal(qEvr.json.zeroFeeEvrPromo, true);
      assert.equal(qEvr.json.protocolFeeBpsApplied, 0);

      const qBtc = await httpJson(`${base}/api/federation/quote`, {
        method: 'POST',
        body: { inputAsset: 'BTC', outputAsset: 'XRP', amountInAtomic: '100000', timeoutMs: 200 },
      });
      assert.equal(qBtc.statusCode, 200);
      assert.equal(qBtc.json.zeroFeeEvrPromo, false);
      assert.equal(qBtc.json.protocolFeeBpsApplied, 25);

      const fw = await httpJson(`${base}/api/evr-flywheel`);
      assert.equal(fw.statusCode, 200);
      assert.equal(fw.json.ok, true);
      assert.equal(fw.json.zeroFeeEvrXahPromo, true);
      assert.equal(fw.json.treasuryEvrAtomic, '125000000');
      assert.equal(fw.json.bftStats.totalXahActivatedAccounts, 4);
      assert.ok(fw.json.widgetUrl.includes('widget=buy-evr'));
      assert.ok(fw.json.iframeSnippet.includes('<iframe '));

      // Native XRP watcher: positive + negative cases
      const xrpOk = await httpJson(`${base}/api/l1/detect-inbound-tx?chain=XRP&destination=${xrpDest}&asset=XRP&minAmountAtomic=10000000&memo=777`);
      assert.equal(xrpOk.json.found, true);
      assert.equal(xrpOk.json.txHash, '22'.repeat(32));
      assert.equal(xrpOk.json.deliveredAtomic, '15000000');

      const xrpBadMemo = await httpJson(`${base}/api/l1/detect-inbound-tx?chain=XRP&destination=${xrpDest}&asset=XRP&minAmountAtomic=10000000&memo=999`);
      assert.equal(xrpBadMemo.json.found, false);

      const xrpTooLow = await httpJson(`${base}/api/l1/detect-inbound-tx?chain=XRP&destination=${xrpDest}&asset=XRP&minAmountAtomic=50000000&memo=777`);
      assert.equal(xrpTooLow.json.found, false);

      // Xahau EVR IOU watcher: must skip fake issuer and match official EVR_ISSUER + MemoData
      const evrOk = await httpJson(`${base}/api/l1/detect-inbound-tx?chain=XAH&destination=${xahDest}&asset=EVR&minAmountAtomic=50000000&memo=SDEX1:IN:sq_test123`);
      assert.equal(evrOk.json.found, true);
      assert.equal(evrOk.json.txHash, '44'.repeat(32));
      assert.equal(evrOk.json.deliveredAtomic, '50250000');
    } finally {
      await srv.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('EVR Boost Anchor Solver CLI preset & SolverQuoteResponder cap spread at 5 bps and JIT-source EVR from XAH', async () => {
    const cli1 = parseSuperdexCli(['solver', '--preset', 'evr-boost']);
    const cli2 = parseSuperdexCli(['solver', '--evr-boost']);
    assert.equal(cli1.preset, 'evr-boost');
    assert.equal(cli2.preset, 'evr-boost');

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sdex-evr-solver-'));
    const solverId = generateTraderIdentity();
    const xahAddr = deriveRAddr(0x41);
    const xrpAddr = deriveRAddr(0x42);

    const mockRouter = {
      config: makeTestConfig(),
      quoteBestRoute: async ({ inputAsset, outputAsset, amountInAtomic }) => {
        const amt = BigInt(amountInAtomic);
        if (inputAsset === 'XRP' && outputAsset === 'EVR') {
          return {
            ok: true,
            best: {
              venue: 'xrpl_dex:XRP+xrpl_dex:XAH',
              route: ['XRP', 'XAH', 'EVR'],
              hopCount: 2,
              amountOutAtomic: (amt * 10n).toString(),
              netSolverOutAtomic: (amt * 10n).toString(),
            },
          };
        }
        if (inputAsset === 'XAH' && outputAsset === 'EVR') {
          return {
            ok: true,
            best: {
              venue: 'xrpl_dex:XAH',
              route: ['XAH', 'EVR'],
              hopCount: 1,
              amountOutAtomic: (amt / 4n).toString(), // 4 XAH = 1 EVR
              netSolverOutAtomic: (amt / 4n).toString(),
            },
          };
        }
        if (inputAsset === 'XRP' && outputAsset === 'XMR') {
          return {
            ok: true,
            best: {
              venue: 'kraken_public_spot',
              route: ['XRP', 'XMR'],
              hopCount: 1,
              amountOutAtomic: (amt * 100n).toString(),
              netSolverOutAtomic: (amt * 100n).toString(),
            },
          };
        }
        return { ok: false };
      },
    };

    const responder = new SolverQuoteResponder({
      secretKeyHex: solverId.secretKeyHex,
      router: mockRouter,
      config: mockRouter.config,
      minEdgeBps: 25,
      evrBoostMode: true,
      evrBoostEdgeBps: 5,
      wallets: { XAH: { address: xahAddr }, XRP: { address: xrpAddr } },
      solverSourceAddresses: { XAH: xahAddr, XRP: xrpAddr },
      stateDir: tmpDir,
      // Solver holds 0 EVR directly, 1000 XAH, and plenty of XMR
      inventoryProvider: async ({ asset }) => {
        if (asset === 'EVR') return 0n;
        if (asset === 'XAH') return 1_000_000_000n;
        if (asset === 'XMR') return 100_000_000_000_000n;
        return 0n;
      },
    });

    try {
      await responder.init();
      assert.equal(responder.allowBondedInbound, true);
      assert.equal(responder.allowJitSourcingQuote, true);
      assert.ok(responder.jitFundingAssets.includes('XAH'));

      const qEvr = await responder.quoteAndSignRequest({
        inputAsset: 'XRP',
        outputAsset: 'EVR',
        amountInAtomic: '10000000', // 10 XRP -> 100 EVR gross -> 99.95 EVR (5 bps cap!)
        vaultAddresses: { XRP: deriveRAddr(0x02) },
      });
      assert.ok(qEvr, 'expected XRP->EVR JIT-sourced quote backed by XAH float');
      assert.equal(qEvr.guaranteedOutAtomic, '99950000'); // 5 bps spread cap applied
      assert.ok(String(qEvr.venue).includes('jit(XAH)'), `expected jit(XAH) venue, got ${qEvr.venue}`);

      const qXmr = await responder.quoteAndSignRequest({
        inputAsset: 'XRP',
        outputAsset: 'XMR',
        amountInAtomic: '10000000', // 10 XRP -> 1e9 gross -> 997,500,000 (full 25 bps edge!)
        vaultAddresses: { XRP: deriveRAddr(0x02) },
      });
      assert.ok(qXmr, 'expected XRP->XMR quote');
      assert.equal(qXmr.guaranteedOutAtomic, '997500000'); // 25 bps edge preserved for non-EVR/XAH
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('browser bundle exports resolveEffectiveProtocolFeeBps, Xahau wallet generator, and QR SVG renderer', () => {
    const bundlePath = path.join(__dirname, '..', 'web', 'superdex-browser.js');
    const code = fs.readFileSync(bundlePath, 'utf8');
    const sandbox = {
      console,
      crypto: crypto.webcrypto,
      TextEncoder,
      TextDecoder,
      Uint8Array,
      ArrayBuffer,
      DataView,
      BigInt,
      Date,
      Math,
      JSON,
      RegExp,
      Error,
      Map,
      Set,
      Promise,
      setTimeout,
      clearTimeout,
      atob: (s) => Buffer.from(s, 'base64').toString('binary'),
      btoa: (s) => Buffer.from(s, 'binary').toString('base64'),
    };
    sandbox.globalThis = sandbox;
    sandbox.self = sandbox;
    sandbox.window = sandbox;
    vm.runInNewContext(code, sandbox, { filename: 'superdex-browser.js' });

    const sdk = sandbox.SuperDexSDK;
    assert.ok(sdk, 'SuperDexSDK global missing');
    assert.equal(sdk.aggregator.resolveEffectiveProtocolFeeBps('EVR', 25), 0);
    assert.equal(sdk.aggregator.resolveEffectiveProtocolFeeBps('XAH', 25), 0);
    assert.equal(sdk.aggregator.resolveEffectiveProtocolFeeBps('XMR', 25), 25);

    const entropy = new Uint8Array(16).fill(0x5a);
    const seed = sdk.txCodecs.encodeXrplEd25519Seed(entropy);
    const kp = sdk.txCodecs.deriveXrplKeypairFromSecret(seed);
    const xahAddr = kp.account || kp.address;
    assert.match(seed, /^sEd[1-9A-HJ-NP-Za-km-z]+$/);
    assert.match(xahAddr, /^r[1-9A-HJ-NP-Za-km-z]{24,34}$/);

    const svg = sdk.qr.renderQrSvg(seed, { size: 156, margin: 2 });
    assert.ok(svg.startsWith('<svg') && svg.includes('</svg>'), 'expected valid QR SVG');
  });
});
