#!/usr/bin/env node
'use strict';

/**
 * SuperDex Permissionless Native-DEX Arbitrage & Market-Maker Keeper CLI
 *
 * Connects to a live SuperDex HotPocket cluster (`wss://...`) and XRPL/Xahau native L1
 * orderbook (`book_offers`), quoting two-sided `POST_ONLY` maker spreads and capturing
 * cross-venue arbitrage with zero external price oracles.
 *
 * Usage:
 *   node scripts/run-keeper.js --pair XRP/RLUSD --endpoints wss://h1:26201,wss://h2:26201 --dry-run
 *   node scripts/run-keeper.js --pair EVR/XAH --cluster deploy/mainnet/out/cluster.mainnet.json --once
 *   node scripts/run-keeper.js --quote RLUSD/XMR --amount 100000000
 *   node scripts/run-keeper.js --solve-rfq --cluster deploy/mainnet/out/cluster.mainnet.json --dry-run
 */

const fs = require('fs');
const path = require('path');

const { SuperDexQuorumClient, deriveTraderIdentity } = require('../sdk/superdex-client');
const {
  XrplNativeDexVenue,
  NearIntents1ClickVenue,
  ThorchainMayaVenue,
  SolanaJupiterVenue,
  PublicSpotOrderbookVenue,
  LiquidityAggregatorRouter,
  SuperDexJitSolver,
  SuperDexKeeper,
} = require('../sdk/keeper');

const ROOT = path.resolve(__dirname, '..');

function parseCli(argv) {
  const opts = {
    pair: 'XRP/RLUSD',
    chain: null,
    rpcUrl: null,
    endpoints: [],
    clusterFile: null,
    configPath: path.join(ROOT, 'config', 'superdex.config.example.json'),
    trader: process.env.SUPERDEX_KEEPER_TRADER || null,
    secretKeyHex: process.env.SUPERDEX_KEEPER_SECRET_HEX || null,
    l1Address: process.env.SUPERDEX_L1_ADDRESS || null,
    l1Seed: process.env.SUPERDEX_L1_SEED || null,
    halfSpreadBps: 40,
    orderSizeBaseAtomic: '500000',
    minEdgeBps: 25,
    solveRfq: false,
    quotePair: null,
    quoteAmountAtomic: '1000000',
    dryRun: false,
    once: false,
    intervalMs: 10000,
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--pair' && argv[i + 1]) opts.pair = argv[++i].toUpperCase();
    else if (a === '--chain' && argv[i + 1]) opts.chain = argv[++i].toUpperCase();
    else if (a === '--rpc' && argv[i + 1]) opts.rpcUrl = argv[++i];
    else if (a === '--endpoints' && argv[i + 1]) opts.endpoints = argv[++i].split(',').map((s) => s.trim()).filter(Boolean);
    else if (a === '--cluster' && argv[i + 1]) opts.clusterFile = argv[++i];
    else if (a === '--config' && argv[i + 1]) opts.configPath = argv[++i];
    else if (a === '--half-spread-bps' && argv[i + 1]) opts.halfSpreadBps = Number(argv[++i]);
    else if (a === '--order-size' && argv[i + 1]) opts.orderSizeBaseAtomic = argv[++i];
    else if (a === '--min-edge-bps' && argv[i + 1]) opts.minEdgeBps = Number(argv[++i]);
    else if (a === '--interval-ms' && argv[i + 1]) opts.intervalMs = Math.max(2000, Number(argv[++i]));
    else if (a === '--solve-rfq') opts.solveRfq = true;
    else if (a === '--quote' && argv[i + 1]) opts.quotePair = argv[++i].toUpperCase();
    else if (a === '--amount' && argv[i + 1]) opts.quoteAmountAtomic = argv[++i];
    else if (a === '--dry-run') { opts.dryRun = true; opts.once = true; }
    else if (a === '--once') opts.once = true;
  }
  return opts;
}

function buildDefaultAggregatorRouter(config) {
  const venues = [
    new XrplNativeDexVenue({ chain: 'XRP', rpcUrl: 'https://xrplcluster.com', config }),
    new XrplNativeDexVenue({ chain: 'XAH', rpcUrl: 'https://xahau.network', config }),
    new NearIntents1ClickVenue({ config }),
    new ThorchainMayaVenue({ config }),
    new SolanaJupiterVenue({ config }),
    new PublicSpotOrderbookVenue({ config }),
  ];
  return new LiquidityAggregatorRouter({ config, venues });
}

async function main() {
  const opts = parseCli(process.argv.slice(2));
  const config = JSON.parse(fs.readFileSync(opts.configPath, 'utf8'));

  if (opts.clusterFile && fs.existsSync(opts.clusterFile)) {
    const cluster = JSON.parse(fs.readFileSync(opts.clusterFile, 'utf8'));
    if (opts.endpoints.length === 0 && Array.isArray(cluster.nodes)) {
      opts.endpoints = cluster.nodes.map((n) => n.wsUrl).filter(Boolean);
    }
  }

  if (opts.quotePair) {
    const [inputAsset, outputAsset] = opts.quotePair.split('/');
    if (!inputAsset || !outputAsset) throw new Error('--quote requires IN_ASSET/OUT_ASSET (e.g. RLUSD/XMR)');
    const router = buildDefaultAggregatorRouter(config);
    const q = await router.quoteBestRoute({
      inputAsset,
      outputAsset,
      amountInAtomic: BigInt(opts.quoteAmountAtomic),
    });
    console.log(JSON.stringify({
      mode: 'aggregator_quote',
      inputAsset,
      outputAsset,
      amountInAtomic: opts.quoteAmountAtomic,
      ok: q.ok,
      best: q.best ? {
        venue: q.best.venue,
        route: q.best.route,
        amountOutAtomic: q.best.amountOutAtomic.toString(),
        netSolverOutAtomic: q.best.netSolverOutAtomic.toString(),
      } : null,
      candidatesCount: q.candidates.length,
      candidates: q.candidates.map((c) => ({
        venue: c.venue,
        route: c.route,
        amountOutAtomic: c.amountOutAtomic.toString(),
        netSolverOutAtomic: c.netSolverOutAtomic.toString(),
      })),
    }, null, 2));
    return;
  }

  if (opts.solveRfq) {
    if (opts.endpoints.length === 0) {
      throw new Error('--solve-rfq requires --endpoints or --cluster');
    }
    const trader = opts.trader || (opts.secretKeyHex ? deriveTraderIdentity(opts.secretKeyHex).traderId : 'solver-readonly');
    const superdexClient = new SuperDexQuorumClient({ endpoints: opts.endpoints });
    const router = buildDefaultAggregatorRouter(config);
    const solver = new SuperDexJitSolver({
      config,
      trader,
      secretKeyHex: opts.secretKeyHex,
      superdexClient,
      router,
      minEdgeBps: opts.minEdgeBps,
      logger: (msg) => console.log(msg),
    });
    const runSolve = async () => {
      const report = await solver.runCycle({ dryRun: opts.dryRun });
      console.log(JSON.stringify(report, null, 2));
    };
    await runSolve();
    if (!opts.once) {
      setInterval(() => {
        runSolve().catch((err) => console.error('[jit-solver] cycle error:', err.message));
      }, opts.intervalMs);
    }
    return;
  }

  const inferredChain = opts.chain || (opts.pair.includes('XAH') || opts.pair.includes('EVR') ? 'XAH' : 'XRP');
  const l1Venue = new XrplNativeDexVenue({
    chain: inferredChain,
    rpcUrl: opts.rpcUrl || (inferredChain === 'XAH' ? 'https://xahau.network' : 'https://xrplcluster.com'),
    config,
  });

  // L1-only dry-run inspection if no SuperDex cluster endpoints are provided
  if (opts.endpoints.length === 0) {
    const book = await l1Venue.fetchBook({ pair: opts.pair });
    console.log(JSON.stringify({
      mode: 'l1_book_snapshot',
      chain: inferredChain,
      pair: opts.pair,
      bestBidPriceScaled: book.bestBidPriceScaled?.toString() || null,
      bestAskPriceScaled: book.bestAskPriceScaled?.toString() || null,
      midPriceScaled: book.midPriceScaled?.toString() || null,
      spreadBps: book.spreadBps,
      bidLevels: book.bids.length,
      askLevels: book.asks.length,
      bidDepthBaseAtomic: book.bidDepthBaseAtomic.toString(),
      askDepthBaseAtomic: book.askDepthBaseAtomic.toString(),
    }, null, 2));
    return;
  }

  const trader = opts.trader || (opts.secretKeyHex ? deriveTraderIdentity(opts.secretKeyHex).traderId : 'keeper-readonly');
  const superdexClient = new SuperDexQuorumClient({ endpoints: opts.endpoints });
  const keeper = new SuperDexKeeper({
    pair: opts.pair,
    config,
    trader,
    secretKeyHex: opts.secretKeyHex,
    superdexClient,
    l1Venue,
    l1Wallet: opts.l1Address && opts.l1Seed ? { address: opts.l1Address, seed: opts.l1Seed } : null,
    halfSpreadBps: opts.halfSpreadBps,
    orderSizeBaseAtomic: opts.orderSizeBaseAtomic,
    minEdgeBps: opts.minEdgeBps,
    logger: (msg) => console.log(msg),
  });

  const runOnce = async () => {
    const report = await keeper.runCycle({ dryRun: opts.dryRun });
    console.log(JSON.stringify(report, null, 2));
  };

  await runOnce();
  if (!opts.once) {
    setInterval(() => {
      runOnce().catch((err) => console.error('[keeper] cycle error:', err.message));
    }, opts.intervalMs);
  }
}

if (require.main === module) {
  main().catch((err) => {
    console.error('run-keeper failed:', err.message);
    process.exit(1);
  });
}

module.exports = { parseCli };
