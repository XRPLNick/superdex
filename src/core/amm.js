'use strict';

const { PRICE_SCALE, toBigInt, isqrt, parsePair } = require('./amounts');
const { debitBalance, creditBalance } = require('./orderbook');

const MINIMUM_LIQUIDITY = 1000n;
const BPS_DENOM = 10000n;

function ensurePool(state, pair) {
  if (!state.pools[pair]) {
    const { baseAsset, quoteAsset } = parsePair(pair);
    state.pools[pair] = {
      pair,
      baseAsset,
      quoteAsset,
      baseReserve: '0',
      quoteReserve: '0',
      totalShares: '0',
      lpShares: {},
      cumulativeLpFeesBase: '0',
      cumulativeLpFeesQuote: '0',
    };
  }
  return state.pools[pair];
}

function creditTreasury(state, asset, amount) {
  const amt = toBigInt(amount, 'treasuryCredit');
  if (amt <= 0n) return;
  state.treasuryBalances[asset] = (BigInt(state.treasuryBalances[asset] || '0') + amt).toString();
}

/**
 * Pure constant-product quote with THORChain-style slip-based dynamic fee:
 *   yRaw     = floor(dx * Y / (X + dx))
 *   slipFee  = floor(dx * yRaw / (X + dx))
 *   baseFee  = floor(yRaw * baseFeeBps / 10000)
 *   totalFee = min(yRaw, slipFee + baseFee)
 *   amountOut = yRaw - totalFee
 *   treasuryFee = floor(totalFee * protocolTreasuryShareBps / 10000)
 *   lpFee = totalFee - treasuryFee   (remains inside reserve Y!)
 */
function quoteAmmSwap(pool, inputAsset, amountIn, config = {}) {
  const dx = toBigInt(amountIn, 'amountIn');
  const baseReserve = BigInt(pool.baseReserve);
  const quoteReserve = BigInt(pool.quoteReserve);
  const isBaseIn = inputAsset === pool.baseAsset;
  if (!isBaseIn && inputAsset !== pool.quoteAsset) {
    throw new Error(`Asset ${inputAsset} not in pool ${pool.pair}`);
  }
  const X = isBaseIn ? baseReserve : quoteReserve;
  const Y = isBaseIn ? quoteReserve : baseReserve;
  const outAsset = isBaseIn ? pool.quoteAsset : pool.baseAsset;

  if (dx <= 0n || X <= 0n || Y <= 0n) {
    return {
      inputAsset,
      outputAsset: outAsset,
      amountIn: dx,
      amountOut: 0n,
      yRaw: 0n,
      slipFee: 0n,
      baseFee: 0n,
      totalFee: 0n,
      treasuryFee: 0n,
      lpFee: 0n,
      newX: X,
      newY: Y,
    };
  }

  const isEvrXahOut = outAsset === 'EVR' || outAsset === 'XAH';
  const baseFeeBps = BigInt(config.ammBaseFeeBps ?? 15);
  const treasuryShareBps = (config.zeroFeeEvrXahAcquisition === true && isEvrXahOut)
    ? 0n
    : BigInt(config.protocolTreasuryShareBps ?? 2000);

  const denom = X + dx;
  const yRaw = (dx * Y) / denom;
  const slipFee = (dx * yRaw) / denom;
  const baseFee = (yRaw * baseFeeBps) / BPS_DENOM;
  const rawFee = slipFee + baseFee;
  const totalFee = rawFee > yRaw ? yRaw : rawFee;
  const amountOut = yRaw - totalFee;
  const treasuryFee = (totalFee * treasuryShareBps) / BPS_DENOM;
  const lpFee = totalFee - treasuryFee;

  return {
    inputAsset,
    outputAsset: outAsset,
    amountIn: dx,
    amountOut,
    yRaw,
    slipFee,
    baseFee,
    totalFee,
    treasuryFee,
    lpFee,
    newX: X + dx,
    newY: Y - amountOut - treasuryFee,
  };
}

function applyAmmSwap(state, pair, inputAsset, amountIn, config = {}) {
  const pool = state.pools[pair];
  if (!pool) throw new Error(`Pool not found: ${pair}`);
  const quote = quoteAmmSwap(pool, inputAsset, amountIn, config);
  if (quote.amountOut <= 0n) return quote;

  if (inputAsset === pool.baseAsset) {
    pool.baseReserve = quote.newX.toString();
    pool.quoteReserve = quote.newY.toString();
    pool.cumulativeLpFeesQuote = (BigInt(pool.cumulativeLpFeesQuote || '0') + quote.lpFee).toString();
  } else {
    pool.quoteReserve = quote.newX.toString();
    pool.baseReserve = quote.newY.toString();
    pool.cumulativeLpFeesBase = (BigInt(pool.cumulativeLpFeesBase || '0') + quote.lpFee).toString();
  }
  creditTreasury(state, quote.outputAsset, quote.treasuryFee);
  return quote;
}

/**
 * Marginal quote-per-base price (scaled by PRICE_SCALE) at infinitesimal dx -> 0
 * including the AMM base fee (slip fee vanishes at dx -> 0).
 * - takerSide === 'sell' (selling base -> quote): marginal bid price = (Y/X) * (1 - baseFee)
 * - takerSide === 'buy'  (buying base w/ quote): marginal ask price = (Y/X) / (1 - baseFee)
 */
function getAmmMarginalPriceScaled(pool, takerSide, config = {}) {
  if (!pool) return null;
  const X = BigInt(pool.baseReserve);
  const Y = BigInt(pool.quoteReserve);
  if (X <= 0n || Y <= 0n) return null;
  const baseFeeBps = BigInt(config.ammBaseFeeBps ?? 15);
  const netFactor = BPS_DENOM - baseFeeBps;
  if (takerSide === 'sell') {
    return (Y * PRICE_SCALE * netFactor) / (X * BPS_DENOM);
  }
  // takerSide === 'buy'
  const denom = X * netFactor;
  return (Y * PRICE_SCALE * BPS_DENOM + denom - 1n) / denom;
}

/**
 * Exact binary search finding the largest input slice dx in [0, maxIn]
 * to sweep on the AMM before the AMM's marginal execution price crosses `targetPriceScaled`.
 *
 * - For takerSide === 'sell' (base -> quote): we want marginal output per base >= targetPriceScaled.
 * - For takerSide === 'buy'  (quote -> base): we want marginal quote per base <= targetPriceScaled.
 *
 * Crucially, we evaluate the exact discrete marginal slope of `quoteAmmSwap` (which accounts for
 * the slip-based fee!) so an AMM slice NEVER executes worse than the resting CLOB price.
 */
function computeAmmInputToReachPrice(pool, takerSide, targetPriceScaled, maxIn, config = {}) {
  const cap = toBigInt(maxIn, 'maxIn');
  const target = toBigInt(targetPriceScaled, 'targetPriceScaled');
  if (!pool || cap <= 0n || target <= 0n) return 0n;

  const X = BigInt(pool.baseReserve);
  const Y = BigInt(pool.quoteReserve);
  if (X <= 0n || Y <= 0n) return 0n;

  const inputAsset = takerSide === 'sell' ? pool.baseAsset : pool.quoteAsset;
  const marginal0 = getAmmMarginalPriceScaled(pool, takerSide, config);
  if (marginal0 === null) return 0n;
  if (takerSide === 'sell' && marginal0 <= target) return 0n;
  if (takerSide === 'buy' && marginal0 >= target) return 0n;

  function marginalBeatsTarget(dx) {
    if (dx <= 0n) return true;
    const step = dx > 1000n ? dx / 1000n : 1n;
    const prev = dx > step ? quoteAmmSwap(pool, inputAsset, dx - step, config).amountOut : 0n;
    const cur = quoteAmmSwap(pool, inputAsset, dx, config).amountOut;
    const dOut = cur - prev;
    if (dOut <= 0n) return false;
    if (takerSide === 'sell') {
      // Marginal quote per base = (dOut / step) * PRICE_SCALE >= target
      return dOut * PRICE_SCALE >= step * target;
    }
    // takerSide === 'buy': quote input `step`, base output `dOut`
    // Marginal quote per base = (step / dOut) * PRICE_SCALE <= target
    return step * PRICE_SCALE <= dOut * target;
  }

  // Also ensure the average execution price of the full slice beats target
  function averageBeatsTarget(dx) {
    const out = quoteAmmSwap(pool, inputAsset, dx, config).amountOut;
    if (out <= 0n) return false;
    if (takerSide === 'sell') return out * PRICE_SCALE >= dx * target;
    return dx * PRICE_SCALE <= out * target;
  }

  let lo = 0n;
  let hi = cap;
  for (let i = 0; i < 64 && lo < hi; i++) {
    const mid = (lo + hi + 1n) >> 1n;
    if (marginalBeatsTarget(mid) && averageBeatsTarget(mid)) {
      lo = mid;
    } else {
      hi = mid - 1n;
    }
  }
  return lo;
}

function addLiquidity(state, { owner, pair, baseAmount, quoteAmount }, config = null) {
  const bAmt = toBigInt(baseAmount, 'baseAmount');
  const qAmt = toBigInt(quoteAmount, 'quoteAmount');
  if (bAmt <= 0n || qAmt <= 0n) throw new Error('Liquidity amounts must be positive');

  const { baseAsset, quoteAsset } = parsePair(pair);
  if (baseAsset === quoteAsset) throw new Error(`Identical base and quote asset: ${pair}`);
  if (config?.assets) {
    if (!config.assets[baseAsset] || !config.assets[quoteAsset]) {
      throw new Error(`Unsupported pool asset: ${pair}`);
    }
  }
  const inversePair = `${quoteAsset}/${baseAsset}`;
  if (state.pools?.[inversePair] || state.orderbooks?.[inversePair]) {
    throw new Error(`Inverted pair ${pair}; canonical market ${inversePair} already exists`);
  }
  if (Array.isArray(config?.pairs) && config.pairs.length > 0) {
    if (config.pairs.includes(inversePair) && !config.pairs.includes(pair)) {
      throw new Error(`Inverted pair ${pair}; use canonical pair ${inversePair}`);
    }
    if (config.allowPermissionlessPools === false && !config.pairs.includes(pair)) {
      throw new Error(`Unconfigured pair ${pair}`);
    }
  }

  // Validate liquidity thresholds and debit balances BEFORE mutating state.pools[pair]
  const existing = state.pools[pair] || null;
  const X = existing ? BigInt(existing.baseReserve) : 0n;
  const Y = existing ? BigInt(existing.quoteReserve) : 0n;
  const S = existing ? BigInt(existing.totalShares) : 0n;

  let usedBase = bAmt;
  let usedQuote = qAmt;
  let mintedShares;
  let nextTotalShares;
  let lockInitial = false;

  if (S === 0n) {
    const root = isqrt(bAmt * qAmt);
    if (root <= MINIMUM_LIQUIDITY) {
      throw new Error(`Initial liquidity sqrt(x*y) must exceed ${MINIMUM_LIQUIDITY}`);
    }
    mintedShares = root - MINIMUM_LIQUIDITY;
    nextTotalShares = root;
    lockInitial = true;
  } else {
    // Mint proportional to tighter side and refund unused surplus on the other side
    const sharesByBase = (bAmt * S) / X;
    const sharesByQuote = (qAmt * S) / Y;
    mintedShares = sharesByBase < sharesByQuote ? sharesByBase : sharesByQuote;
    if (mintedShares <= 0n) throw new Error('Liquidity deposit too small to mint shares');
    usedBase = (mintedShares * X + S - 1n) / S;
    usedQuote = (mintedShares * Y + S - 1n) / S;
    if (usedBase > bAmt) usedBase = bAmt;
    if (usedQuote > qAmt) usedQuote = qAmt;
    nextTotalShares = S + mintedShares;
  }

  debitBalance(state, owner, baseAsset, usedBase);
  try {
    debitBalance(state, owner, quoteAsset, usedQuote);
  } catch (err) {
    creditBalance(state, owner, baseAsset, usedBase);
    throw err;
  }

  const pool = ensurePool(state, pair);
  if (lockInitial) {
    pool.lpShares.__locked__ = MINIMUM_LIQUIDITY.toString();
  }
  pool.totalShares = nextTotalShares.toString();
  pool.baseReserve = (X + usedBase).toString();
  pool.quoteReserve = (Y + usedQuote).toString();
  pool.lpShares[owner] = (BigInt(pool.lpShares[owner] || '0') + mintedShares).toString();

  return {
    pair,
    owner,
    usedBase,
    usedQuote,
    mintedShares,
    totalShares: BigInt(pool.totalShares),
  };
}

function removeLiquidity(state, { owner, pair, shares }) {
  const burn = toBigInt(shares, 'shares');
  if (burn <= 0n) throw new Error('Shares to remove must be positive');
  const pool = state.pools[pair];
  if (!pool) throw new Error(`Pool not found: ${pair}`);

  const owned = BigInt(pool.lpShares[owner] || '0');
  if (owned < burn) throw new Error(`Insufficient LP shares: have ${owned}, want ${burn}`);

  const X = BigInt(pool.baseReserve);
  const Y = BigInt(pool.quoteReserve);
  const S = BigInt(pool.totalShares);
  const baseOut = (burn * X) / S;
  const quoteOut = (burn * Y) / S;

  pool.lpShares[owner] = (owned - burn).toString();
  if (pool.lpShares[owner] === '0') delete pool.lpShares[owner];
  pool.totalShares = (S - burn).toString();
  pool.baseReserve = (X - baseOut).toString();
  pool.quoteReserve = (Y - quoteOut).toString();

  creditBalance(state, owner, pool.baseAsset, baseOut);
  creditBalance(state, owner, pool.quoteAsset, quoteOut);

  return { pair, owner, burnedShares: burn, baseOut, quoteOut };
}

module.exports = {
  MINIMUM_LIQUIDITY,
  ensurePool,
  creditTreasury,
  quoteAmmSwap,
  applyAmmSwap,
  getAmmMarginalPriceScaled,
  computeAmmInputToReachPrice,
  addLiquidity,
  removeLiquidity,
};
