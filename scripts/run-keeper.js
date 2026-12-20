#!/usr/bin/env node
'use strict';

/**
 * SuperDex Permissionless Native-DEX Arbitrage, Aggregator & JIT Solver CLI
 *
 * Connects to a live SuperDex HotPocket cluster (`wss://...`) and external cross-chain
 * liquidity venues (XRPL/Xahau native L1 DEX, NEAR Intents 1Click, THORChain/Maya,
 * Solana Jupiter, Kraken & Bitrue Spot) with zero external price oracles inside src/.
 *
 * Usage:
 *   node scripts/run-keeper.js --help
 *   node scripts/run-keeper.js --quote EVR/XMR --amount 5000000000
 *   node scripts/run-keeper.js --solve-rfq --cluster cluster.json --wallets wallets.json --auto-source --auto-rebalance
 *   node scripts/run-keeper.js --rebalance-targets '{"XMR":"500000000000"}' --wallets wallets.json --dry-run
 *   node scripts/run-keeper.js --pair XRP/RLUSD --endpoints wss://h1:26201,wss://h2:26201 --dry-run
 */

const fs = require('fs');
const path = require('path');

const { SuperDexQuorumClient, deriveTraderIdentity } = require('../sdk/superdex-client');
const {
  XrplNativeDexVenue,
  StellarNativeSdexVenue,
  EvmDexAggregatorVenue,
  LifiCrossChainVenue,
  SkipGoCosmosVenue,
  AlgorandVestigeDexVenue,
  CardanoMinswapDexVenue,
  ChainflipVenue,
  NearIntents1ClickVenue,
  ThorchainMayaVenue,
  SolanaJupiterVenue,
  KrakenSpotPrivateClient,
  BitrueSpotPrivateClient,
  PublicSpotOrderbookVenue,
  resolveSolverWallets,
  SolverChainStateProvider,
  createDefaultBroadcasters,
  DirectL1DeliveryExecutor,
  LiquidityAggregatorRouter,
  SuperDexJitSolver,
  SolverQuoteResponder,
  FederatedSolverMesh,
  WalletScopedLock,
  SuperDexKeeper,
} = require('../sdk/keeper');

const ROOT = path.resolve(__dirname, '..');

function printHelp() {
  console.log([
    'SuperDex External Liquidity Aggregator, JIT Solver & Market-Maker Keeper CLI',
    '',
    'Commands:',
    '  --quote <IN/OUT> --amount <ATOMIC>   Quote best 1-leg or 2-leg external route across all 6 venues',
    '  --solve-rfq                          Run autonomous 0-prefund JIT RFQ solver loop',
    '  --rebalance-targets <FILE|JSON>      Rebalance solver L1 inventory to target atomic balances',
    '  --pair <BASE/QUOTE>                  Run XRPL/Xahau native DEX maker + arbitrage keeper (default)',
    '',
    'Solver & Aggregator Options:',
    '  --cluster <FILE>                     Cluster manifest JSON with HotPocket wss:// endpoints',
    '  --endpoints <URL1,URL2,...>          Comma-separated HotPocket wss:// node URLs',
    '  --federation-peers <URL1,URL2,...>   Comma-separated peer SuperDex HTTPS URLs for Shared Solver Federation',
    '  --min-remote-quorum <N>              Minimum BFT quorum threshold required on remote federation clusters (default: 3)',
    '  --config <FILE>                      SuperDex config JSON (default: config/superdex.config.example.json)',
    '  --wallets <FILE|JSON>                Per-chain solver L1 wallets JSON ({ BTC, LTC, XMR, SOL, ALGO, NEAR, ADA, XRP, XAH, XLM })',
    '  --state-dir <DIR>                    Directory for persistent 0600 reservation JSON & wallet lockfile (default: .solver-state)',
    '  --reservation-file <FILE>            Explicit 0600 JSON file path for persistent solver quote reservations',
    '  --no-wallet-lock                     Disable wallet-scoped PID/lease lockfile (only when using a coordinated external reservationStore)',
    '  --auto-source                        Pre-delivery JIT upstream sourcing when solver L1 balance is below required amount',
    '  --auto-rebalance                     Post-fill automatic upstream hedge/replenishment after delivering from float',
    '  --withdraw-spot                      Withdraw sourced Kraken/Bitrue spot proceeds directly to solver L1 wallet',
    '  --poll-upstream                      Wait for upstream venue settlement confirmation (NEAR 1Click / THORChain / Jupiter)',
    '  --min-edge-bps <BPS>                 Minimum solver edge in basis points (default: 25)',
    '  --interval-ms <MS>                   Polling interval in milliseconds (default: 10000, min: 2000)',
    '  --dry-run                            Plan/simulate without broadcasting L1 or cluster transactions (implies --once)',
    '  --once                               Run a single cycle and exit',
    '  -h, --help                           Show this help text',
    '',
    'Environment Variables:',
    '  SUPERDEX_KEEPER_TRADER               Solver/keeper trader ID (optional if SUPERDEX_KEEPER_SECRET_HEX is set)',
    '  SUPERDEX_KEEPER_SECRET_HEX           Ed25519 32-byte hex secret key for signed HotPocket submissions',
    '  KRAKEN_API_KEY / KRAKEN_API_SECRET   Optional Kraken private API credentials (HMAC-SHA512) for automated spot fills',
    '  KRAKEN_WITHDRAW_KEYS_JSON            Optional JSON map of asset -> pre-whitelisted Kraken withdrawal key label',
    '  BITRUE_API_KEY / BITRUE_API_SECRET   Optional Bitrue private API credentials (HMAC-SHA256) for EVR/XAH spot fills',
  ].join('\n'));
}

function loadJsonArg(spec, label = 'JSON argument') {
  if (!spec) return null;
  const trimmed = String(spec).trim();
  if (fs.existsSync(trimmed)) {
    return JSON.parse(fs.readFileSync(trimmed, 'utf8'));
  }
  try {
    return JSON.parse(trimmed);
  } catch (err) {
    throw new Error(`Invalid ${label}: neither an existing file nor valid JSON (${err.message})`);
  }
}

function parseCli(argv) {
  const opts = {
    help: false,
    pair: 'XRP/RLUSD',
    chain: null,
    rpcUrl: null,
    endpoints: [],
    federationPeers: [],
    minRemoteQuorum: 3,
    clusterFile: null,
    configPath: path.join(ROOT, 'config', 'superdex.config.example.json'),
    walletsFile: null,
    stateDir: path.join(ROOT, '.solver-state'),
    reservationFile: null,
    noWalletLock: false,
    rebalanceTargets: null,
    autoSource: false,
    autoRebalance: false,
    withdrawSpot: false,
    pollUpstream: false,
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
    if (a === '--help' || a === '-h') opts.help = true;
    else if (a === '--pair' && argv[i + 1]) opts.pair = argv[++i].toUpperCase();
    else if (a === '--chain' && argv[i + 1]) opts.chain = argv[++i].toUpperCase();
    else if (a === '--rpc' && argv[i + 1]) opts.rpcUrl = argv[++i];
    else if (a === '--endpoints' && argv[i + 1]) opts.endpoints = argv[++i].split(',').map((s) => s.trim()).filter(Boolean);
    else if (a === '--federation-peers' && argv[i + 1]) opts.federationPeers = argv[++i].split(',').map((s) => s.trim()).filter(Boolean);
    else if (a === '--min-remote-quorum' && argv[i + 1]) opts.minRemoteQuorum = Math.max(1, Number(argv[++i]));
    else if (a === '--cluster' && argv[i + 1]) opts.clusterFile = argv[++i];
    else if (a === '--config' && argv[i + 1]) opts.configPath = argv[++i];
    else if (a === '--wallets' && argv[i + 1]) opts.walletsFile = argv[++i];
    else if (a === '--state-dir' && argv[i + 1]) opts.stateDir = argv[++i];
    else if (a === '--reservation-file' && argv[i + 1]) opts.reservationFile = argv[++i];
    else if (a === '--no-wallet-lock') opts.noWalletLock = true;
    else if (a === '--rebalance-targets' && argv[i + 1]) opts.rebalanceTargets = argv[++i];
    else if (a === '--auto-source') opts.autoSource = true;
    else if (a === '--auto-rebalance') opts.autoRebalance = true;
    else if (a === '--withdraw-spot') opts.withdrawSpot = true;
    else if (a === '--poll-upstream') opts.pollUpstream = true;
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

function buildDefaultAggregatorRouter(config, { env = process.env } = {}) {
  let krakenClient = null;
  if (env.KRAKEN_API_KEY && env.KRAKEN_API_SECRET) {
    let withdrawalKeys = {};
    if (env.KRAKEN_WITHDRAW_KEYS_JSON) {
      withdrawalKeys = JSON.parse(env.KRAKEN_WITHDRAW_KEYS_JSON);
    }
    krakenClient = new KrakenSpotPrivateClient({
      apiKey: env.KRAKEN_API_KEY,
      apiSecret: env.KRAKEN_API_SECRET,
      withdrawalKeys,
    });
  }
  let bitrueClient = null;
  if (env.BITRUE_API_KEY && env.BITRUE_API_SECRET) {
    bitrueClient = new BitrueSpotPrivateClient({
      apiKey: env.BITRUE_API_KEY,
      apiSecret: env.BITRUE_API_SECRET,
    });
  }

  const venues = [
    new XrplNativeDexVenue({ chain: 'XRP', rpcUrl: config?.rpcUrls?.XRP || 'https://xrplcluster.com', config }),
    new XrplNativeDexVenue({ chain: 'XAH', rpcUrl: config?.rpcUrls?.XAH || 'https://xahau.network', config }),
    new StellarNativeSdexVenue({ horizonUrl: config?.rpcUrls?.XLM || 'https://horizon.stellar.org', config }),
    new SolanaJupiterVenue({ config }),
    new EvmDexAggregatorVenue({ config }),
    new AlgorandVestigeDexVenue({ algodUrl: config?.rpcUrls?.ALGO || 'https://mainnet-api.algonode.cloud', config }),
    new CardanoMinswapDexVenue({ koiosUrl: config?.rpcUrls?.ADA || 'https://api.koios.rest/api/v1', config }),
    new NearIntents1ClickVenue({ config }),
    new ThorchainMayaVenue({ config }),
    new ChainflipVenue({ config }),
    new LifiCrossChainVenue({ config }),
    new SkipGoCosmosVenue({ config }),
    new PublicSpotOrderbookVenue({ config, krakenClient, bitrueClient }),
  ];
  return new LiquidityAggregatorRouter({
    config,
    venues,
    pivotAssets: ['XAH', 'RLUSD', 'XRP', 'SOL', 'BTC', 'USDC_SOL', 'ETH', 'XLM', 'ADA', 'AVAX', 'ATOM'],
  });
}

async function main() {
  const opts = parseCli(process.argv.slice(2));
  if (opts.help) {
    printHelp();
    return;
  }

  const config = JSON.parse(fs.readFileSync(opts.configPath, 'utf8'));
  const rawWallets = opts.walletsFile ? (loadJsonArg(opts.walletsFile, '--wallets') || {}) : {};
  const wallets = resolveSolverWallets(rawWallets);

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

  if (opts.rebalanceTargets) {
    const targets = loadJsonArg(opts.rebalanceTargets, '--rebalance-targets');
    const router = buildDefaultAggregatorRouter(config);
    const chainStateProvider = new SolverChainStateProvider({ config, wallets });
    const broadcasters = createDefaultBroadcasters({ config });
    const deliveryExecutor = new DirectL1DeliveryExecutor({
      config,
      wallets,
      broadcasters,
      chainStateProvider,
    });
    const trader = opts.trader || (opts.secretKeyHex ? deriveTraderIdentity(opts.secretKeyHex).traderId : 'solver-rebalancer');
    const superdexClient = opts.endpoints.length > 0
      ? new SuperDexQuorumClient({ endpoints: opts.endpoints })
      : { query: async () => ({ intents: [] }), submit: async () => ({ ok: true }) };
    const solver = new SuperDexJitSolver({
      config,
      trader,
      secretKeyHex: opts.secretKeyHex,
      superdexClient,
      router,
      wallets,
      chainStateProvider,
      deliveryExecutor,
      pollUpstreamSettlement: opts.pollUpstream,
      withdrawSpotToL1: opts.withdrawSpot,
      minEdgeBps: opts.minEdgeBps,
      logger: (msg) => console.log(msg),
    });
    const report = await solver.rebalanceInventory({
      targetBalancesByAsset: targets,
      dryRun: opts.dryRun,
    });
    console.log(JSON.stringify({ mode: 'inventory_rebalance', ...report }, null, 2));
    return;
  }

  if (opts.solveRfq) {
    if (opts.endpoints.length === 0 && opts.federationPeers.length === 0) {
      throw new Error('--solve-rfq requires --endpoints, --cluster, or --federation-peers');
    }
    const trader = opts.trader || (opts.secretKeyHex ? deriveTraderIdentity(opts.secretKeyHex).traderId : 'solver-readonly');
    const walletFilePath = opts.walletsFile && fs.existsSync(opts.walletsFile) ? path.resolve(opts.walletsFile) : null;
    let walletLock = null;
    if (!opts.dryRun && !opts.noWalletLock) {
      walletLock = new WalletScopedLock({
        stateDir: opts.stateDir,
        walletFilePath,
        solverId: trader,
        wallets,
        logger: (msg) => console.log(msg),
      });
      walletLock.acquire();
    }
    const releaseAll = (responder) => {
      if (responder) responder.stop();
      if (walletLock) {
        try {
          walletLock.release();
        } catch {
          // ignore release error
        }
      }
    };

    const router = buildDefaultAggregatorRouter(config);
    const chainStateProvider = new SolverChainStateProvider({ config, wallets });
    const broadcasters = createDefaultBroadcasters({ config });
    const deliveryExecutor = Object.keys(wallets).length > 0 || !opts.dryRun
      ? new DirectL1DeliveryExecutor({ config, wallets, broadcasters, chainStateProvider })
      : null;

    if (opts.federationPeers.length > 0) {
      const localClusters = opts.endpoints.length > 0
        ? [{ clusterId: config.clusterId || 'local', endpoints: opts.endpoints, quorumThreshold: opts.endpoints.length, isLocal: true }]
        : [];
      const mesh = new FederatedSolverMesh({
        trader,
        secretKeyHex: opts.secretKeyHex,
        router,
        wallets,
        chainStateProvider,
        deliveryExecutor,
        clusters: localClusters,
        peerUrls: opts.federationPeers,
        minRemoteQuorumThreshold: opts.minRemoteQuorum,
        autoSourceOnShortfall: opts.autoSource,
        autoRebalanceAfterFill: opts.autoRebalance,
        pollUpstreamSettlement: opts.pollUpstream,
        withdrawSpotToL1: opts.withdrawSpot,
        minEdgeBps: opts.minEdgeBps,
        stateDir: opts.stateDir,
        reservationFilePath: opts.reservationFile,
        walletFilePath,
        logger: (msg) => console.log(msg),
      });
      await mesh.quoteResponder.init();
      if (mesh.quoteResponder.isQuotingPaused()) {
        console.warn(
          `[WARN] Solver quoting is PAUSED (${mesh.quoteResponder.pauseReason}): ` +
          `${mesh.quoteResponder.pauseError || mesh.quoteResponder.reservationFilePath}. ` +
          'Inspect or recover the reservation store before quoting resumes.'
        );
      }
      if (!opts.dryRun && !opts.once) {
        mesh.startQuoteResponder();
      }
      const onShutdown = () => {
        releaseAll(mesh.quoteResponder);
        process.exit(0);
      };
      process.once('SIGINT', onShutdown);
      process.once('SIGTERM', onShutdown);

      const runMesh = async () => {
        const report = await mesh.runCycle({ dryRun: opts.dryRun });
        console.log(JSON.stringify(report, null, 2));
      };
      try {
        await runMesh();
        if (!opts.once) {
          setInterval(() => {
            runMesh().catch((err) => console.error('[federation-mesh] cycle error:', err.message));
          }, opts.intervalMs);
        } else {
          releaseAll(mesh.quoteResponder);
        }
      } catch (err) {
        releaseAll(mesh.quoteResponder);
        throw err;
      }
      return;
    }

    const superdexClient = new SuperDexQuorumClient({ endpoints: opts.endpoints });
    let quoteResponder = null;
    if (opts.secretKeyHex) {
      quoteResponder = new SolverQuoteResponder({
        secretKeyHex: opts.secretKeyHex,
        router,
        clusterId: config.clusterId || null,
        chainStateProvider,
        wallets,
        config,
        stateDir: opts.stateDir,
        reservationFilePath: opts.reservationFile,
        walletFilePath,
        minEdgeBps: opts.minEdgeBps,
        logger: (msg) => console.log(msg),
      });
      await quoteResponder.init();
      if (quoteResponder.isQuotingPaused()) {
        console.warn(
          `[WARN] Solver quoting is PAUSED (${quoteResponder.pauseReason}): ` +
          `${quoteResponder.pauseError || quoteResponder.reservationFilePath}. ` +
          'Inspect or recover the reservation store before quoting resumes.'
        );
      }
    }
    const solver = new SuperDexJitSolver({
      config,
      trader,
      secretKeyHex: opts.secretKeyHex,
      superdexClient,
      router,
      wallets,
      chainStateProvider,
      deliveryExecutor,
      quoteResponder,
      autoSourceOnShortfall: opts.autoSource,
      autoRebalanceAfterFill: opts.autoRebalance,
      pollUpstreamSettlement: opts.pollUpstream,
      withdrawSpotToL1: opts.withdrawSpot,
      minEdgeBps: opts.minEdgeBps,
      logger: (msg) => console.log(msg),
    });
    const onShutdown = () => {
      releaseAll(quoteResponder);
      process.exit(0);
    };
    process.once('SIGINT', onShutdown);
    process.once('SIGTERM', onShutdown);

    const runSolve = async () => {
      const report = await solver.runCycle({ dryRun: opts.dryRun });
      console.log(JSON.stringify(report, null, 2));
    };
    try {
      await runSolve();
      if (!opts.once) {
        setInterval(() => {
          runSolve().catch((err) => console.error('[jit-solver] cycle error:', err.message));
        }, opts.intervalMs);
      } else {
        releaseAll(quoteResponder);
      }
    } catch (err) {
      releaseAll(quoteResponder);
      throw err;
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

module.exports = { parseCli, buildDefaultAggregatorRouter, loadJsonArg };
