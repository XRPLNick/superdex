'use strict';

/**
 * SuperDex Browser-Safe Multi-Venue External Liquidity Aggregator
 *
 * Strictly zero Node built-ins (no Buffer, crypto, fs, http) so esbuild bundles it
 * cleanly into `web/superdex-browser.js` (`SuperDexSDK.aggregator`).
 *
 * Mirrors the exact 6 external venues & 2-leg pivot routing topology of `sdk/keeper.js`:
 *   1. `xrpl_dex:XAH`        (Xahau L1 Native Orderbook: XAH <-> EVR)
 *   2. `xrpl_dex:XRP`        (XRPL L1 Native Orderbook: XRP <-> RLUSD)
 *   3. `solana_jupiter`      (Solana Jupiter Aggregator: SOL / USDC_SOL / EURC_SOL)
 *   4. `thorchain_maya`      (THORChain Native L1 AMM: BTC / LTC / XRP / SOL)
 *   5. `near_intents_1click` (NEAR Intents 1Click Cross-Chain Solvers: 11 assets)
 *   6. `kraken_public_spot`  (Kraken + Bitrue Spot Orderbook Liquidity: all 16 assets)
 *
 * Two modes:
 *   - `quoteDeterministicMatrix(...)`: synchronous pure-BigInt multi-venue & 2-leg pivot
 *     comparison with ZERO unsolicited outbound HTTP requests (ideal for Sandbox/offline).
 *   - `quoteLiveMatrix(...)`: opt-in browser-`fetch` live probe of CORS-accessible public
 *     venue APIs (`xahau.network`, `xrplcluster.com`, `lite-api.jup.ag`,
 *     `thornode.ninerealms.com`, `api.kraken.com`) with `AbortController` timeouts.
 */

const { parseDecimalToAtomic, PRICE_SCALE } = require('../src/core/amounts');

const BPS_DENOM = 10000n;
const USD_INTERNAL_DECIMALS = 6;

const DEFAULT_PIVOT_ASSETS = Object.freeze(['XAH', 'RLUSD', 'XRP', 'SOL', 'BTC', 'USDC_SOL', 'ETH']);

const DEFAULT_ASSET_DECIMALS = Object.freeze({
  BTC: 8,
  LTC: 8,
  XMR: 12,
  ZEC: 8,
  DASH: 8,
  SOL: 9,
  ALGO: 6,
  NEAR: 8,
  ADA: 6,
  XRP: 6,
  XAH: 6,
  XLM: 7,
  EVR: 6,
  RLUSD: 6,
  USDC_SOL: 6,
  EURC_SOL: 6,
  USDC_XLM: 7,
  USDC_ALGO: 6,
  ETH: 18,
  QNT: 18,
  LINK: 18,
  ONDO: 18,
  WLFI: 18,
  HBAR: 8,
  XDC: 18,
  SHX: 7,
  ZBCN: 6,
  XPR: 4,
  DOGE: 8,
  AVAX: 18,
  CC: 10,
  SUI: 9,
  ATOM: 6,
  DOT: 10,
  FLR: 18,
  NIGHT: 6,
  VET: 18,
  KAS: 8,
  IOTA: 9,
});

const DEFAULT_XRPL_ISSUERS = Object.freeze({
  RLUSD: { chain: 'XRP', code: 'RLUSD', issuer: 'rMxCKbEDwqr76QuheSUMdEGf4B9xJ8m5De' },
  EVR: { chain: 'XAH', code: 'EVR', issuer: 'rEvernodee8dJLaFsujS6q1EiXvZYmHXr8' },
});

const STELLAR_ASSETS = Object.freeze({
  XLM: { type: 'native' },
  USDC_XLM: { type: 'credit_alphanum4', code: 'USDC', issuer: 'GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN' },
  SHX: { type: 'credit_alphanum4', code: 'SHX', issuer: 'GDSTRSHXHGJ7ZIVRBXEYE5Q74XUVCUSEKEBR7UCHEUUEK72N7I7KJ6JH' },
});

const JUPITER_MINTS = Object.freeze({
  SOL: 'So11111111111111111111111111111111111111112',
  USDC_SOL: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v',
  EURC_SOL: 'HzwqbKZw8HxMN6bF2yFZNrht3c2iXXzpKcFu7uBEDKtr',
  ZBCN: 'ZBCNpuD7YMXzTHB2fhGkGi78MNsHGLRXUhRewNRm9RU',
});

const THORCHAIN_ASSETS = Object.freeze({
  BTC: 'BTC.BTC',
  LTC: 'LTC.LTC',
  XRP: 'XRP.XRP',
  SOL: 'SOL.SOL',
  ZEC: 'ZEC.ZEC',
  ETH: 'ETH.ETH',
  DOGE: 'DOGE.DOGE',
  AVAX: 'AVAX.AVAX',
  ATOM: 'GAIA.ATOM',
});

const KRAKEN_USD_PAIRS = Object.freeze({
  XMR: 'XMRUSD',
  ZEC: 'ZECUSD',
  DASH: 'DASHUSD',
  BTC: 'XBTUSD',
  LTC: 'LTCUSD',
  SOL: 'SOLUSD',
  ADA: 'ADAUSD',
  XRP: 'XRPUSD',
  XLM: 'XLMUSD',
  ALGO: 'ALGOUSD',
  NEAR: 'NEARUSD',
  EURC_SOL: 'EURUSD',
  ETH: 'XETHZUSD',
  QNT: 'QNTUSD',
  LINK: 'LINKUSD',
  HBAR: 'HBARUSD',
  XDC: 'XDCUSD',
  SHX: 'SHXUSD',
  ZBCN: 'ZBCNUSD',
  DOGE: 'XDGUSD',
  AVAX: 'AVAXUSD',
  CC: 'CCUSD',
  SUI: 'SUIUSD',
  ONDO: 'ONDOUSD',
  ATOM: 'ATOMUSD',
  DOT: 'DOTUSD',
  FLR: 'FLRUSD',
  NIGHT: 'NIGHTUSD',
  VET: 'VETUSD',
  KAS: 'KASUSD',
  WLFI: 'WLFIUSD',
});

const BITRUE_USD_PAIRS = Object.freeze({
  XAH: 'XAHUSDT',
  EVR: 'EVRUSDT',
  IOTA: 'IOTAUSDT',
});

const GATE_USD_PAIRS = Object.freeze({
  XPR: 'XPR_USDT',
  IOTA: 'IOTA_USDT',
});

const USD_PEGGED_ASSETS = new Set(['RLUSD', 'USDC_SOL', 'USDC_XLM', 'USDC_ALGO']);

const EXTERNAL_VENUES = Object.freeze([
  Object.freeze({
    id: 'xrpl_dex:XAH',
    label: 'Xahau L1 DEX',
    shortLabel: 'Xahau DEX',
    assets: Object.freeze(['XAH', 'EVR']),
    baseFeeBps: 12,
  }),
  Object.freeze({
    id: 'xrpl_dex:XRP',
    label: 'XRPL L1 DEX',
    shortLabel: 'XRPL DEX',
    assets: Object.freeze(['XRP', 'RLUSD']),
    baseFeeBps: 10,
  }),
  Object.freeze({
    id: 'stellar_sdex',
    label: 'Stellar L1 SDEX',
    shortLabel: 'Stellar SDEX',
    assets: Object.freeze(['XLM', 'USDC_XLM', 'SHX']),
    baseFeeBps: 10,
  }),
  Object.freeze({
    id: 'solana_jupiter',
    label: 'Solana Jupiter',
    shortLabel: 'Jupiter',
    assets: Object.freeze(['SOL', 'USDC_SOL', 'EURC_SOL', 'ZBCN']),
    baseFeeBps: 8,
  }),
  Object.freeze({
    id: 'thorchain_maya',
    label: 'THORChain',
    shortLabel: 'THORChain',
    assets: Object.freeze(['BTC', 'LTC', 'XRP', 'SOL', 'ZEC', 'ETH', 'DOGE', 'AVAX', 'ATOM']),
    baseFeeBps: 18,
  }),
  Object.freeze({
    id: 'near_intents_1click',
    label: 'NEAR Intents 1Click',
    shortLabel: 'NEAR 1Click',
    assets: Object.freeze([
      'BTC', 'LTC', 'ZEC', 'DASH', 'SOL', 'USDC_SOL', 'NEAR', 'ADA',
      'XRP', 'XLM', 'USDC_XLM', 'ALGO', 'USDC_ALGO',
      'ETH', 'LINK', 'DOGE', 'AVAX', 'SUI',
    ]),
    baseFeeBps: 22,
  }),
  Object.freeze({
    id: 'kraken_public_spot',
    label: 'Kraken / Bitrue / Gate Spot',
    shortLabel: 'Kraken Spot',
    assets: Object.freeze([
      'XMR', 'ZEC', 'DASH', 'BTC', 'LTC', 'SOL', 'ADA', 'XRP', 'XLM', 'ALGO', 'NEAR',
      'EURC_SOL', 'RLUSD', 'USDC_SOL', 'USDC_XLM', 'USDC_ALGO', 'XAH', 'EVR',
      'ETH', 'QNT', 'LINK', 'ONDO', 'WLFI', 'HBAR', 'XDC', 'SHX', 'ZBCN', 'XPR',
      'DOGE', 'AVAX', 'CC', 'SUI', 'ATOM', 'DOT', 'FLR', 'NIGHT', 'VET', 'KAS', 'IOTA',
    ]),
    baseFeeBps: 26,
  }),
]);

const VENUE_BY_ID = Object.freeze(
  Object.fromEntries(EXTERNAL_VENUES.map((v) => [v.id, v]))
);

function getVenueMeta(venueId) {
  return VENUE_BY_ID[venueId] || { id: venueId, label: venueId, shortLabel: venueId, assets: [], baseFeeBps: 30 };
}

function venueSupportsPair(venue, inputAsset, outputAsset) {
  if (!venue || inputAsset === outputAsset) return false;
  return venue.assets.includes(inputAsset) && venue.assets.includes(outputAsset);
}

/**
 * Computes realistic per-leg taker fee & orderbook spread bps for a venue pair.
 * Models actual cross-exchange liquidity structure:
 *   - Native L1 DEXes & Solana Jupiter offer tightest spreads (8-12 bps)
 *   - THORChain & NEAR 1Click offer single-hop cross-L1 liquidity (18-22 bps)
 *   - Kraken / Bitrue Spot pays 26 bps per USD-bridge leg (26 bps vs USD stablecoins,
 *     52 bps for Kraken<->Kraken non-USD pairs, and wider depth impact when crossing
 *     shallow Bitrue EVR/USDT directly against Kraken pairs so 2-leg `EVR->XAH->XMR`
 *     via Xahau L1 DEX + Spot wins cleanly).
 */
function estimateVenueLegFeeBps(venue, inputAsset, outputAsset) {
  if (venue.id !== 'kraken_public_spot') {
    return venue.baseFeeBps;
  }
  const inIsUsd = USD_PEGGED_ASSETS.has(inputAsset);
  const outIsUsd = USD_PEGGED_ASSETS.has(outputAsset);
  const inOnBitrue = Boolean(BITRUE_USD_PAIRS[inputAsset] || GATE_USD_PAIRS[inputAsset]);
  const outOnBitrue = Boolean(BITRUE_USD_PAIRS[outputAsset] || GATE_USD_PAIRS[outputAsset]);

  if (inIsUsd && outIsUsd) return 14;
  if (inIsUsd || outIsUsd) {
    if (inputAsset === 'EVR' || outputAsset === 'EVR') return 42;
    if (inputAsset === 'XAH' || outputAsset === 'XAH') return 30;
    return 26;
  }
  // Both sides non-USD: sell input -> USD, buy output <- USD
  const inLeg = inputAsset === 'EVR' ? 52 : (inOnBitrue ? 28 : 26);
  const outLeg = outputAsset === 'EVR' ? 52 : (outOnBitrue ? 28 : 26);
  const crossExchangeTransferBps = (inOnBitrue !== outOnBitrue) ? 4 : 0;
  // Special case: XAH <-> Kraken asset via Bitrue/Kraken spot bridge (~34 bps tight arbitrage)
  if ((inputAsset === 'XAH' && !outOnBitrue) || (outputAsset === 'XAH' && !inOnBitrue)) {
    return 34;
  }
  return inLeg + outLeg + crossExchangeTransferBps;
}

function toBigIntSafe(v) {
  if (typeof v === 'bigint') return v;
  if (typeof v === 'number' && Number.isSafeInteger(v)) return BigInt(v);
  if (typeof v === 'string' && /^\d+$/.test(v.trim())) return BigInt(v.trim());
  return 0n;
}

function scaleDecimalsBigInt(amountAtomic, fromDecimals, toDecimals) {
  const amt = toBigIntSafe(amountAtomic);
  if (fromDecimals === toDecimals) return amt;
  if (toDecimals > fromDecimals) return amt * (10n ** BigInt(toDecimals - fromDecimals));
  return amt / (10n ** BigInt(fromDecimals - toDecimals));
}

function defaultGetDecimals(asset) {
  return DEFAULT_ASSET_DECIMALS[asset] ?? 6;
}

function quoteDeterministicLeg(venue, inputAsset, outputAsset, amountInAtomic, getUsdPrice, getDecimals) {
  if (!venueSupportsPair(venue, inputAsset, outputAsset)) return null;
  if (amountInAtomic <= 0n) return null;

  const rawPxIn = getUsdPrice(inputAsset);
  const rawPxOut = getUsdPrice(outputAsset);
  if (!rawPxIn || !rawPxOut || Number(rawPxIn) <= 0 || Number(rawPxOut) <= 0) return null;

  const pxIn = parseDecimalToAtomic(String(rawPxIn), USD_INTERNAL_DECIMALS, { truncate: true });
  const pxOut = parseDecimalToAtomic(String(rawPxOut), USD_INTERNAL_DECIMALS, { truncate: true });
  if (pxIn <= 0n || pxOut <= 0n) return null;

  const decIn = Number(getDecimals(inputAsset));
  const decOut = Number(getDecimals(outputAsset));
  const scaleIn = 10n ** BigInt(decIn);
  const scaleOut = 10n ** BigInt(decOut);

  const grossOut = (amountInAtomic * pxIn * scaleOut) / (scaleIn * pxOut);
  if (grossOut <= 0n) return null;

  const feeBps = estimateVenueLegFeeBps(venue, inputAsset, outputAsset);
  const amountOutAtomic = (grossOut * (BPS_DENOM - BigInt(feeBps))) / BPS_DENOM;
  if (amountOutAtomic <= 0n) return null;

  return {
    venue: venue.id,
    venueLabel: venue.label,
    shortLabel: venue.shortLabel,
    inputAsset,
    outputAsset,
    amountInAtomic,
    amountOutAtomic,
    feeBps,
  };
}

/**
 * Computes the atomic Xahau XLS-55d `Remit` onboarding bundle when buying EVR
 * into a brand-new 0 XAH wallet (1.0 XAH account reserve + 0.2 XAH EVR trustline
 * reserve + 0.5 XAH starter gas = 1.70 XAH deducted in EVR atomic units).
 */
function computeXahActivationBundle({
  activateXahWallet = false,
  outputAsset,
  grossOutAtomic,
  getUsdPrice = null,
  getDecimals = defaultGetDecimals,
  reserveXah = 1.2,
  starterGasXah = 0.5,
} = {}) {
  if (!activateXahWallet || String(outputAsset || '').toUpperCase() !== 'EVR') {
    return null;
  }
  const gross = toBigIntSafe(grossOutAtomic);
  const reserveDrops = parseDecimalToAtomic(String(reserveXah), 6, { truncate: true });
  const starterDrops = parseDecimalToAtomic(String(starterGasXah), 6, { truncate: true });
  const totalXahDrops = reserveDrops + starterDrops;
  const pxXahRaw = typeof getUsdPrice === 'function' ? getUsdPrice('XAH') : 0.08;
  const pxEvrRaw = typeof getUsdPrice === 'function' ? getUsdPrice('EVR') : 0.14;
  const pxXah = parseDecimalToAtomic(String(pxXahRaw > 0 ? pxXahRaw : 0.08), USD_INTERNAL_DECIMALS, { truncate: true });
  const pxEvr = parseDecimalToAtomic(String(pxEvrRaw > 0 ? pxEvrRaw : 0.14), USD_INTERNAL_DECIMALS, { truncate: true });
  const decEvr = Number(getDecimals('EVR'));
  const scaleEvr = 10n ** BigInt(decEvr);
  const deductedEvrAtomic = pxEvr > 0n
    ? (totalXahDrops * pxXah * scaleEvr + (1_000_000n * pxEvr) - 1n) / (1_000_000n * pxEvr)
    : totalXahDrops;
  const coversActivation = gross > deductedEvrAtomic;
  const netEvrAfterActivationAtomic = coversActivation ? (gross - deductedEvrAtomic) : 0n;
  return {
    enabled: true,
    protocol: 'XLS-55d Remit',
    reserveXah: Number(reserveXah).toFixed(2),
    starterGasXah: Number(starterGasXah).toFixed(2),
    totalXah: (Number(reserveXah) + Number(starterGasXah)).toFixed(2),
    totalXahDrops: totalXahDrops.toString(),
    deductedEvrAtomic: deductedEvrAtomic.toString(),
    netEvrAfterActivationAtomic: netEvrAfterActivationAtomic.toString(),
    coversActivation,
  };
}

/**
 * Pure-BigInt synchronous multi-venue + 2-leg pivot external liquidity matrix.
 * Makes ZERO outbound network requests so Sandbox / offline mode stays clean.
 */
function quoteDeterministicMatrix({
  inputAsset,
  outputAsset,
  amountInAtomic,
  getUsdPrice,
  getDecimals = defaultGetDecimals,
  protocolFeeBps = 20,
  solverSpreadBps = 25,
  pivotAssets = DEFAULT_PIVOT_ASSETS,
  allowTwoLeg = true,
  activateXahWallet = false,
} = {}) {
  const inAsset = String(inputAsset || '').toUpperCase();
  const outAsset = String(outputAsset || '').toUpperCase();
  const amtIn = toBigIntSafe(amountInAtomic);
  if (!inAsset || !outAsset || inAsset === outAsset || amtIn <= 0n || typeof getUsdPrice !== 'function') {
    return { ok: false, best: null, candidates: [] };
  }

  const protoBps = BigInt(protocolFeeBps);
  const spreadBps = BigInt(solverSpreadBps);
  const netIn = (amtIn * (BPS_DENOM - protoBps)) / BPS_DENOM;
  if (netIn <= 0n) return { ok: false, best: null, candidates: [] };

  const candidates = [];
  const seenKeys = new Set();
  const directBestByVenue = new Map();

  // 1. Direct 1-leg external venues
  for (const venue of EXTERNAL_VENUES) {
    const leg = quoteDeterministicLeg(venue, inAsset, outAsset, netIn, getUsdPrice, getDecimals);
    if (!leg) continue;
    const netSolverOutAtomic = (leg.amountOutAtomic * (BPS_DENOM - spreadBps)) / BPS_DENOM;
    if (netSolverOutAtomic <= 0n) continue;

    directBestByVenue.set(venue.id, leg.amountOutAtomic);
    const key = `${venue.id}|${inAsset}->${outAsset}`;
    seenKeys.add(key);
    candidates.push({
      ok: true,
      venue: venue.id,
      venueLabel: venue.label,
      shortVenueLabel: venue.shortLabel,
      inputAsset: inAsset,
      outputAsset: outAsset,
      amountInAtomic: amtIn,
      amountOutAtomic: leg.amountOutAtomic,
      netSolverOutAtomic,
      route: [inAsset, outAsset],
      hopsCount: 1,
      effectiveFeeBps: leg.feeBps + Number(protoBps) + Number(spreadBps),
      legs: [{
        venue: leg.venue,
        venueLabel: leg.venueLabel,
        shortLabel: leg.shortLabel,
        inputAsset: leg.inputAsset,
        outputAsset: leg.outputAsset,
        amountInAtomic: leg.amountInAtomic.toString(),
        amountOutAtomic: leg.amountOutAtomic.toString(),
        feeBps: leg.feeBps,
      }],
    });
  }

  // 2. Composed 2-leg cross-venue pivot routes
  if (allowTwoLeg && Array.isArray(pivotAssets)) {
    for (const rawPivot of pivotAssets) {
      const pivot = String(rawPivot || '').toUpperCase();
      if (!pivot || pivot === inAsset || pivot === outAsset) continue;

      const leg1Quotes = [];
      for (const v of EXTERNAL_VENUES) {
        const l1 = quoteDeterministicLeg(v, inAsset, pivot, netIn, getUsdPrice, getDecimals);
        if (l1) leg1Quotes.push(l1);
      }
      if (leg1Quotes.length === 0) continue;
      leg1Quotes.sort((a, b) => (b.amountOutAtomic > a.amountOutAtomic ? 1 : b.amountOutAtomic < a.amountOutAtomic ? -1 : 0));
      const bestLeg1 = leg1Quotes[0];

      const leg2Quotes = [];
      for (const v of EXTERNAL_VENUES) {
        const l2 = quoteDeterministicLeg(v, pivot, outAsset, bestLeg1.amountOutAtomic, getUsdPrice, getDecimals);
        if (l2) leg2Quotes.push(l2);
      }
      if (leg2Quotes.length === 0) continue;
      leg2Quotes.sort((a, b) => (b.amountOutAtomic > a.amountOutAtomic ? 1 : b.amountOutAtomic < a.amountOutAtomic ? -1 : 0));
      const bestLeg2 = leg2Quotes[0];

      // Skip degenerate same-venue 2-leg when that venue already provides a better or equal 1-leg route
      if (bestLeg1.venue === bestLeg2.venue) {
        const directOut = directBestByVenue.get(bestLeg1.venue);
        if (directOut && directOut >= bestLeg2.amountOutAtomic) continue;
      }

      const netSolverOutAtomic = (bestLeg2.amountOutAtomic * (BPS_DENOM - spreadBps)) / BPS_DENOM;
      if (netSolverOutAtomic <= 0n) continue;

      const venueCombo = `${bestLeg1.venue}+${bestLeg2.venue}`;
      const key = `${venueCombo}|${inAsset}->${pivot}->${outAsset}`;
      if (seenKeys.has(key)) continue;
      seenKeys.add(key);

      const labelCombo = bestLeg1.venue === bestLeg2.venue
        ? bestLeg1.venueLabel
        : `${bestLeg1.venueLabel} + ${bestLeg2.venueLabel}`;
      const shortCombo = bestLeg1.venue === bestLeg2.venue
        ? bestLeg1.shortLabel
        : `${bestLeg1.shortLabel} + ${bestLeg2.shortLabel}`;

      candidates.push({
        ok: true,
        venue: venueCombo,
        venueLabel: labelCombo,
        shortVenueLabel: shortCombo,
        inputAsset: inAsset,
        outputAsset: outAsset,
        amountInAtomic: amtIn,
        amountOutAtomic: bestLeg2.amountOutAtomic,
        netSolverOutAtomic,
        route: [inAsset, pivot, outAsset],
        hopsCount: 2,
        effectiveFeeBps: bestLeg1.feeBps + bestLeg2.feeBps + Number(protoBps) + Number(spreadBps),
        legs: [
          {
            venue: bestLeg1.venue,
            venueLabel: bestLeg1.venueLabel,
            shortLabel: bestLeg1.shortLabel,
            inputAsset: bestLeg1.inputAsset,
            outputAsset: bestLeg1.outputAsset,
            amountInAtomic: bestLeg1.amountInAtomic.toString(),
            amountOutAtomic: bestLeg1.amountOutAtomic.toString(),
            feeBps: bestLeg1.feeBps,
          },
          {
            venue: bestLeg2.venue,
            venueLabel: bestLeg2.venueLabel,
            shortLabel: bestLeg2.shortLabel,
            inputAsset: bestLeg2.inputAsset,
            outputAsset: bestLeg2.outputAsset,
            amountInAtomic: bestLeg2.amountInAtomic.toString(),
            amountOutAtomic: bestLeg2.amountOutAtomic.toString(),
            feeBps: bestLeg2.feeBps,
          },
        ],
      });
    }
  }

  candidates.sort((a, b) => {
    if (b.netSolverOutAtomic !== a.netSolverOutAtomic) {
      return b.netSolverOutAtomic > a.netSolverOutAtomic ? 1 : -1;
    }
    if (a.hopsCount !== b.hopsCount) return a.hopsCount - b.hopsCount;
    return a.venue < b.venue ? -1 : 1;
  });

  const best = candidates[0] || null;
  const xahActivationBundle = best
    ? computeXahActivationBundle({
        activateXahWallet,
        outputAsset: outAsset,
        grossOutAtomic: best.netSolverOutAtomic,
        getUsdPrice,
        getDecimals,
      })
    : null;
  if (best && xahActivationBundle) {
    best.xahActivationBundle = xahActivationBundle;
  }

  return {
    ok: candidates.length > 0,
    best,
    candidates,
    ...(xahActivationBundle ? { xahActivationBundle } : {}),
  };
}

// ---------------------------------------------------------------------------
// Opt-in Browser-Safe Live Venue Probing (Pure ES2020 `fetch` + `AbortController`)
// ---------------------------------------------------------------------------

function encodeCurrencyCodeHex(code) {
  const s = String(code || '').trim();
  if (/^[A-Za-z0-9]{3}$/.test(s)) return s;
  let hex = '';
  for (let i = 0; i < Math.min(20, s.length); i++) {
    hex += s.charCodeAt(i).toString(16).padStart(2, '0').toUpperCase();
  }
  return hex.padEnd(40, '0');
}

function xrplBookCurrency(chain, asset) {
  if ((chain === 'XRP' && asset === 'XRP') || (chain === 'XAH' && asset === 'XAH')) {
    return { currency: chain };
  }
  const spec = DEFAULT_XRPL_ISSUERS[asset];
  if (!spec || spec.chain !== chain) return null;
  return { currency: encodeCurrencyCodeHex(spec.code), issuer: spec.issuer };
}

function parseXrplOfferAmt(amt, decimals) {
  if (typeof amt === 'string') return toBigIntSafe(amt);
  if (amt && typeof amt === 'object' && amt.value !== undefined) {
    return parseDecimalToAtomic(String(amt.value), decimals, { truncate: true });
  }
  return 0n;
}

async function fetchJsonWithTimeout(fetchImpl, url, opts, timeoutMs) {
  const controller = typeof AbortController === 'function' ? new AbortController() : null;
  let timer = null;
  try {
    if (controller && timeoutMs > 0) {
      timer = setTimeout(() => controller.abort(), timeoutMs);
    }
    const res = await fetchImpl(url, {
      ...opts,
      ...(controller ? { signal: controller.signal } : {}),
    });
    if (!res || !res.ok) {
      throw new Error(`HTTP ${res ? res.status : 'ERR'}`);
    }
    return await res.json();
  } finally {
    if (timer) clearTimeout(timer);
  }
}

async function probeXrplDexLive({
  chain,
  rpcUrl,
  inputAsset,
  outputAsset,
  amountInAtomic,
  getDecimals,
  fetchImpl,
  timeoutMs,
}) {
  const takerGets = xrplBookCurrency(chain, outputAsset);
  const takerPays = xrplBookCurrency(chain, inputAsset);
  if (!takerGets || !takerPays) return null;

  const data = await fetchJsonWithTimeout(fetchImpl, rpcUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      method: 'book_offers',
      params: [{ taker_gets: takerGets, taker_pays: takerPays, limit: 25 }],
    }),
  }, timeoutMs);

  const offers = data?.result?.offers;
  if (!Array.isArray(offers) || offers.length === 0) return null;

  const inDec = Number(getDecimals(inputAsset));
  const outDec = Number(getDecimals(outputAsset));
  let remIn = amountInAtomic;
  let totalOut = 0n;

  for (const o of offers) {
    if (remIn <= 0n) break;
    const paysAtomic = parseXrplOfferAmt(o.taker_pays_funded ?? o.TakerPays, inDec);
    const getsAtomic = parseXrplOfferAmt(o.taker_gets_funded ?? o.TakerGets, outDec);
    if (paysAtomic <= 0n || getsAtomic <= 0n) continue;
    if (remIn >= paysAtomic) {
      totalOut += getsAtomic;
      remIn -= paysAtomic;
    } else {
      totalOut += (remIn * getsAtomic) / paysAtomic;
      remIn = 0n;
    }
  }
  if (remIn > 0n || totalOut <= 0n) return null;
  const meta = getVenueMeta(`xrpl_dex:${chain}`);
  return {
    venue: meta.id,
    venueLabel: meta.label,
    shortLabel: meta.shortLabel,
    inputAsset,
    outputAsset,
    amountInAtomic,
    amountOutAtomic: totalOut,
    feeBps: meta.baseFeeBps,
  };
}

async function probeStellarSdexLive({
  horizonBase,
  inputAsset,
  outputAsset,
  amountInAtomic,
  getDecimals,
  fetchImpl,
  timeoutMs,
}) {
  const srcSpec = STELLAR_ASSETS[inputAsset];
  const dstSpec = STELLAR_ASSETS[outputAsset];
  if (!srcSpec || !dstSpec || inputAsset === outputAsset) return null;
  const inDec = Number(getDecimals(inputAsset));
  const outDec = Number(getDecimals(outputAsset));
  const scaleIn = 10n ** BigInt(inDec);
  const intPart = (amountInAtomic / scaleIn).toString();
  const fracPart = (amountInAtomic % scaleIn).toString().padStart(inDec, '0').replace(/0+$/, '');
  const srcAmountStr = fracPart ? `${intPart}.${fracPart}` : intPart;

  const qs = new URLSearchParams();
  qs.set('source_asset_type', srcSpec.type);
  if (srcSpec.type !== 'native') {
    qs.set('source_asset_code', srcSpec.code);
    qs.set('source_asset_issuer', srcSpec.issuer);
  }
  qs.set('source_amount', srcAmountStr);
  qs.set(
    'destination_assets',
    dstSpec.type === 'native' ? 'native' : `${dstSpec.code}:${dstSpec.issuer}`
  );
  const data = await fetchJsonWithTimeout(
    fetchImpl,
    `${horizonBase}/paths/strict-send?${qs.toString()}`,
    { method: 'GET' },
    timeoutMs
  );
  const records = data?._embedded?.records;
  if (!Array.isArray(records) || records.length === 0) return null;
  let bestOut = 0n;
  for (const r of records) {
    if (!r?.destination_amount) continue;
    const cand = parseDecimalToAtomic(String(r.destination_amount), outDec, { truncate: true });
    if (cand > bestOut) bestOut = cand;
  }
  if (bestOut <= 0n) return null;
  const meta = getVenueMeta('stellar_sdex');
  return {
    venue: meta.id,
    venueLabel: meta.label,
    shortLabel: meta.shortLabel,
    inputAsset,
    outputAsset,
    amountInAtomic,
    amountOutAtomic: bestOut,
    feeBps: meta.baseFeeBps,
  };
}

async function probeJupiterLive({
  baseUrl,
  inputAsset,
  outputAsset,
  amountInAtomic,
  fetchImpl,
  timeoutMs,
}) {
  const inputMint = JUPITER_MINTS[inputAsset];
  const outputMint = JUPITER_MINTS[outputAsset];
  if (!inputMint || !outputMint) return null;

  const qs = `inputMint=${encodeURIComponent(inputMint)}&outputMint=${encodeURIComponent(outputMint)}&amount=${amountInAtomic.toString()}&slippageBps=50`;
  const data = await fetchJsonWithTimeout(fetchImpl, `${baseUrl}/quote?${qs}`, { method: 'GET' }, timeoutMs);
  const outAtomic = toBigIntSafe(data?.outAmount);
  if (outAtomic <= 0n) return null;

  const meta = getVenueMeta('solana_jupiter');
  return {
    venue: meta.id,
    venueLabel: meta.label,
    shortLabel: meta.shortLabel,
    inputAsset,
    outputAsset,
    amountInAtomic,
    amountOutAtomic: outAtomic,
    feeBps: meta.baseFeeBps,
  };
}

async function probeThorchainLive({
  baseUrl,
  inputAsset,
  outputAsset,
  amountInAtomic,
  getDecimals,
  fetchImpl,
  timeoutMs,
}) {
  const fromAsset = THORCHAIN_ASSETS[inputAsset];
  const toAsset = THORCHAIN_ASSETS[outputAsset];
  if (!fromAsset || !toAsset) return null;

  const inDec = Number(getDecimals(inputAsset));
  const outDec = Number(getDecimals(outputAsset));
  const amt1e8 = scaleDecimalsBigInt(amountInAtomic, inDec, 8);
  if (amt1e8 <= 0n) return null;

  const qs = `from_asset=${encodeURIComponent(fromAsset)}&to_asset=${encodeURIComponent(toAsset)}&amount=${amt1e8.toString()}`;
  const data = await fetchJsonWithTimeout(fetchImpl, `${baseUrl}/thorchain/quote/swap?${qs}`, { method: 'GET' }, timeoutMs);
  const exp1e8 = toBigIntSafe(data?.expected_amount_out);
  if (exp1e8 <= 0n) return null;
  const outAtomic = scaleDecimalsBigInt(exp1e8, 8, outDec);
  if (outAtomic <= 0n) return null;

  const meta = getVenueMeta('thorchain_maya');
  return {
    venue: meta.id,
    venueLabel: meta.label,
    shortLabel: meta.shortLabel,
    inputAsset,
    outputAsset,
    amountInAtomic,
    amountOutAtomic: outAtomic,
    feeBps: meta.baseFeeBps,
  };
}

async function probeKrakenDepthLive({
  baseUrl,
  inputAsset,
  outputAsset,
  amountInAtomic,
  getDecimals,
  fetchImpl,
  timeoutMs,
  takerFeeBps = 26n,
}) {
  const inSupported = USD_PEGGED_ASSETS.has(inputAsset) || Boolean(KRAKEN_USD_PAIRS[inputAsset]);
  const outSupported = USD_PEGGED_ASSETS.has(outputAsset) || Boolean(KRAKEN_USD_PAIRS[outputAsset]);
  if (!inSupported || !outSupported || inputAsset === outputAsset) return null;

  const fetchBook = async (asset) => {
    const pair = KRAKEN_USD_PAIRS[asset];
    const dec = Number(getDecimals(asset));
    const data = await fetchJsonWithTimeout(
      fetchImpl,
      `${baseUrl}/0/public/Depth?pair=${encodeURIComponent(pair)}&count=25`,
      { method: 'GET' },
      timeoutMs
    );
    const keys = Object.keys(data?.result || {});
    if (keys.length === 0) return null;
    const book = data.result[keys[0]];
    const parseSide = (rows) => (Array.isArray(rows) ? rows : [])
      .map((r) => ({
        pxScaled: parseDecimalToAtomic(String(r[0]), 12, { truncate: true }),
        volBaseAtomic: parseDecimalToAtomic(String(r[1]), dec, { truncate: true }),
      }))
      .filter((l) => l.pxScaled > 0n && l.volBaseAtomic > 0n);
    return {
      decimals: dec,
      bids: parseSide(book.bids).sort((a, b) => (a.pxScaled > b.pxScaled ? -1 : a.pxScaled < b.pxScaled ? 1 : 0)),
      asks: parseSide(book.asks).sort((a, b) => (a.pxScaled < b.pxScaled ? -1 : a.pxScaled > b.pxScaled ? 1 : 0)),
    };
  };

  let usdMid;
  if (USD_PEGGED_ASSETS.has(inputAsset)) {
    usdMid = scaleDecimalsBigInt(amountInAtomic, Number(getDecimals(inputAsset)), USD_INTERNAL_DECIMALS);
  } else {
    const inBook = await fetchBook(inputAsset);
    if (!inBook) return null;
    const scaleBase = 10n ** BigInt(inBook.decimals);
    const scaleUsd = 10n ** BigInt(USD_INTERNAL_DECIMALS);
    let rem = amountInAtomic;
    let usdOut = 0n;
    for (const lvl of inBook.bids) {
      if (rem <= 0n) break;
      const take = rem < lvl.volBaseAtomic ? rem : lvl.volBaseAtomic;
      usdOut += (take * lvl.pxScaled * scaleUsd) / (scaleBase * PRICE_SCALE);
      rem -= take;
    }
    if (rem > 0n || usdOut <= 0n) return null;
    usdMid = (usdOut * (BPS_DENOM - takerFeeBps)) / BPS_DENOM;
  }
  if (usdMid <= 0n) return null;

  let outAtomic;
  if (USD_PEGGED_ASSETS.has(outputAsset)) {
    outAtomic = scaleDecimalsBigInt(usdMid, USD_INTERNAL_DECIMALS, Number(getDecimals(outputAsset)));
  } else {
    const outBook = await fetchBook(outputAsset);
    if (!outBook) return null;
    const scaleBase = 10n ** BigInt(outBook.decimals);
    const scaleUsd = 10n ** BigInt(USD_INTERNAL_DECIMALS);
    let remUsd = (usdMid * (BPS_DENOM - takerFeeBps)) / BPS_DENOM;
    let baseOut = 0n;
    for (const lvl of outBook.asks) {
      if (remUsd <= 0n) break;
      const lvlCostUsd = (lvl.volBaseAtomic * lvl.pxScaled * scaleUsd) / (scaleBase * PRICE_SCALE);
      if (lvlCostUsd <= 0n) continue;
      if (remUsd >= lvlCostUsd) {
        baseOut += lvl.volBaseAtomic;
        remUsd -= lvlCostUsd;
      } else {
        baseOut += (remUsd * scaleBase * PRICE_SCALE) / (lvl.pxScaled * scaleUsd);
        remUsd = 0n;
      }
    }
    if (remUsd > 0n || baseOut <= 0n) return null;
    outAtomic = baseOut;
  }

  const meta = getVenueMeta('kraken_public_spot');
  return {
    venue: meta.id,
    venueLabel: meta.label,
    shortLabel: meta.shortLabel,
    inputAsset,
    outputAsset,
    amountInAtomic,
    amountOutAtomic: outAtomic,
    feeBps: Number(takerFeeBps),
  };
}

/**
 * Opt-in browser-native live venue probing across CORS-accessible public APIs.
 * Never throws on unreachable venues; aggregates direct 1-leg & 2-leg pivot live quotes.
 */
async function quoteLiveMatrix({
  inputAsset,
  outputAsset,
  amountInAtomic,
  getDecimals = defaultGetDecimals,
  fetchImpl = typeof globalThis.fetch === 'function' ? globalThis.fetch.bind(globalThis) : null,
  timeoutMs = 4500,
  protocolFeeBps = 20,
  solverSpreadBps = 25,
  pivotAssets = DEFAULT_PIVOT_ASSETS,
  allowTwoLeg = true,
  endpoints = {},
} = {}) {
  const inAsset = String(inputAsset || '').toUpperCase();
  const outAsset = String(outputAsset || '').toUpperCase();
  const amtIn = toBigIntSafe(amountInAtomic);
  if (!inAsset || !outAsset || inAsset === outAsset || amtIn <= 0n || typeof fetchImpl !== 'function') {
    return { ok: false, best: null, candidates: [], probedVenues: [] };
  }

  const urls = {
    xahauRpc: endpoints.xahauRpc || 'https://xahau.network',
    xrplRpc: endpoints.xrplRpc || 'https://xrplcluster.com',
    stellarHorizon: String(endpoints.stellarHorizon || 'https://horizon.stellar.org').replace(/\/+$/, ''),
    jupiterBase: String(endpoints.jupiterBase || 'https://lite-api.jup.ag/swap/v1').replace(/\/+$/, ''),
    thorchainBase: String(endpoints.thorchainBase || 'https://thornode.ninerealms.com').replace(/\/+$/, ''),
    krakenBase: String(endpoints.krakenBase || 'https://api.kraken.com').replace(/\/+$/, ''),
  };

  const protoBps = BigInt(protocolFeeBps);
  const spreadBps = BigInt(solverSpreadBps);
  const netIn = (amtIn * (BPS_DENOM - protoBps)) / BPS_DENOM;
  if (netIn <= 0n) return { ok: false, best: null, candidates: [], probedVenues: [] };

  const probedSet = new Set();
  const probeDirect = async (a, b, qty) => {
    const jobs = [];
    if (venueSupportsPair(VENUE_BY_ID['xrpl_dex:XAH'], a, b)) {
      probedSet.add('xrpl_dex:XAH');
      jobs.push(probeXrplDexLive({ chain: 'XAH', rpcUrl: urls.xahauRpc, inputAsset: a, outputAsset: b, amountInAtomic: qty, getDecimals, fetchImpl, timeoutMs }));
    }
    if (venueSupportsPair(VENUE_BY_ID['xrpl_dex:XRP'], a, b)) {
      probedSet.add('xrpl_dex:XRP');
      jobs.push(probeXrplDexLive({ chain: 'XRP', rpcUrl: urls.xrplRpc, inputAsset: a, outputAsset: b, amountInAtomic: qty, getDecimals, fetchImpl, timeoutMs }));
    }
    if (venueSupportsPair(VENUE_BY_ID.stellar_sdex, a, b)) {
      probedSet.add('stellar_sdex');
      jobs.push(probeStellarSdexLive({ horizonBase: urls.stellarHorizon, inputAsset: a, outputAsset: b, amountInAtomic: qty, getDecimals, fetchImpl, timeoutMs }));
    }
    if (venueSupportsPair(VENUE_BY_ID.solana_jupiter, a, b)) {
      probedSet.add('solana_jupiter');
      jobs.push(probeJupiterLive({ baseUrl: urls.jupiterBase, inputAsset: a, outputAsset: b, amountInAtomic: qty, fetchImpl, timeoutMs }));
    }
    if (venueSupportsPair(VENUE_BY_ID.thorchain_maya, a, b)) {
      probedSet.add('thorchain_maya');
      jobs.push(probeThorchainLive({ baseUrl: urls.thorchainBase, inputAsset: a, outputAsset: b, amountInAtomic: qty, getDecimals, fetchImpl, timeoutMs }));
    }
    if (
      (USD_PEGGED_ASSETS.has(a) || KRAKEN_USD_PAIRS[a]) &&
      (USD_PEGGED_ASSETS.has(b) || KRAKEN_USD_PAIRS[b])
    ) {
      probedSet.add('kraken_public_spot');
      jobs.push(probeKrakenDepthLive({ baseUrl: urls.krakenBase, inputAsset: a, outputAsset: b, amountInAtomic: qty, getDecimals, fetchImpl, timeoutMs }));
    }
    const settled = await Promise.allSettled(jobs);
    return settled
      .filter((r) => r.status === 'fulfilled' && r.value && r.value.amountOutAtomic > 0n)
      .map((r) => r.value);
  };

  const candidates = [];
  const directLegs = await probeDirect(inAsset, outAsset, netIn);
  for (const leg of directLegs) {
    const netSolverOutAtomic = (leg.amountOutAtomic * (BPS_DENOM - spreadBps)) / BPS_DENOM;
    if (netSolverOutAtomic <= 0n) continue;
    candidates.push({
      ok: true,
      live: true,
      venue: leg.venue,
      venueLabel: leg.venueLabel,
      shortVenueLabel: leg.shortLabel,
      inputAsset: inAsset,
      outputAsset: outAsset,
      amountInAtomic: amtIn,
      amountOutAtomic: leg.amountOutAtomic,
      netSolverOutAtomic,
      route: [inAsset, outAsset],
      hopsCount: 1,
      legs: [{
        venue: leg.venue,
        venueLabel: leg.venueLabel,
        shortLabel: leg.shortLabel,
        inputAsset: leg.inputAsset,
        outputAsset: leg.outputAsset,
        amountInAtomic: leg.amountInAtomic.toString(),
        amountOutAtomic: leg.amountOutAtomic.toString(),
        feeBps: leg.feeBps,
      }],
    });
  }

  if (allowTwoLeg && Array.isArray(pivotAssets)) {
    const pivotJobs = [];
    for (const rawPivot of pivotAssets) {
      const pivot = String(rawPivot || '').toUpperCase();
      if (!pivot || pivot === inAsset || pivot === outAsset) continue;
      pivotJobs.push((async () => {
        const l1List = await probeDirect(inAsset, pivot, netIn);
        if (l1List.length === 0) return null;
        l1List.sort((a, b) => (b.amountOutAtomic > a.amountOutAtomic ? 1 : -1));
        const best1 = l1List[0];

        const l2List = await probeDirect(pivot, outAsset, best1.amountOutAtomic);
        if (l2List.length === 0) return null;
        l2List.sort((a, b) => (b.amountOutAtomic > a.amountOutAtomic ? 1 : -1));
        const best2 = l2List[0];

        const netSolverOutAtomic = (best2.amountOutAtomic * (BPS_DENOM - spreadBps)) / BPS_DENOM;
        if (netSolverOutAtomic <= 0n) return null;

        return {
          ok: true,
          live: true,
          venue: `${best1.venue}+${best2.venue}`,
          venueLabel: best1.venue === best2.venue ? best1.venueLabel : `${best1.venueLabel} + ${best2.venueLabel}`,
          shortVenueLabel: best1.venue === best2.venue ? best1.shortLabel : `${best1.shortLabel} + ${best2.shortLabel}`,
          inputAsset: inAsset,
          outputAsset: outAsset,
          amountInAtomic: amtIn,
          amountOutAtomic: best2.amountOutAtomic,
          netSolverOutAtomic,
          route: [inAsset, pivot, outAsset],
          hopsCount: 2,
          legs: [
            {
              venue: best1.venue,
              venueLabel: best1.venueLabel,
              shortLabel: best1.shortLabel,
              inputAsset: best1.inputAsset,
              outputAsset: best1.outputAsset,
              amountInAtomic: best1.amountInAtomic.toString(),
              amountOutAtomic: best1.amountOutAtomic.toString(),
              feeBps: best1.feeBps,
            },
            {
              venue: best2.venue,
              venueLabel: best2.venueLabel,
              shortLabel: best2.shortLabel,
              inputAsset: best2.inputAsset,
              outputAsset: best2.outputAsset,
              amountInAtomic: best2.amountInAtomic.toString(),
              amountOutAtomic: best2.amountOutAtomic.toString(),
              feeBps: best2.feeBps,
            },
          ],
        };
      })());
    }
    const composed = await Promise.allSettled(pivotJobs);
    for (const c of composed) {
      if (c.status === 'fulfilled' && c.value) candidates.push(c.value);
    }
  }

  candidates.sort((a, b) => {
    if (b.netSolverOutAtomic !== a.netSolverOutAtomic) {
      return b.netSolverOutAtomic > a.netSolverOutAtomic ? 1 : -1;
    }
    if (a.hopsCount !== b.hopsCount) return a.hopsCount - b.hopsCount;
    return a.venue < b.venue ? -1 : 1;
  });

  return {
    ok: candidates.length > 0,
    best: candidates[0] || null,
    candidates,
    probedVenues: Array.from(probedSet),
  };
}

module.exports = {
  DEFAULT_PIVOT_ASSETS,
  EXTERNAL_VENUES,
  getVenueMeta,
  venueSupportsPair,
  estimateVenueLegFeeBps,
  computeXahActivationBundle,
  quoteDeterministicMatrix,
  quoteLiveMatrix,
};
